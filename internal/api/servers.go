package api

import (
	"encoding/json"
	"net/http"

	"github.com/pratapdalai/vantage-nms/internal/devconf"
	"github.com/pratapdalai/vantage-nms/internal/flow"
	"github.com/pratapdalai/vantage-nms/internal/ingest"
	"github.com/pratapdalai/vantage-nms/internal/model"
	"github.com/pratapdalai/vantage-nms/internal/notify"
	"github.com/pratapdalai/vantage-nms/internal/store"
)

// A page is about the product and not about the server that a request happened to reach. What
// is running is therefore answered from what the servers say about themselves in the database,
// where there are several.

// EventQueue is how full the queue of received events is, as a server tells the others.
func EventQueue(p *ingest.Pipeline) Queue {
	depth, capacity := p.Depth()
	return Queue{Depth: depth, Capacity: capacity}
}

// FlowReceiver is where a server receives flow data and how full its queue is.
func FlowReceiver(c *flow.Collector) Queue {
	depth, capacity := c.Depth()
	q := Queue{Depth: depth, Capacity: capacity, Listening: []string{}}
	for _, a := range c.Addrs() {
		q.Listening = append(q.Listening, a.String())
	}
	return q
}

// Queue is what a server that is sent something says about receiving it.
type Queue struct {
	Listening []string `json:"listening,omitempty"`
	Depth     int      `json:"queue_depth"`
	Capacity  int      `json:"queue_capacity"`
}

// serverStatus is the part of store.ClusterNode.Status that pages are made from.
type serverStatus struct {
	Notify *notify.Report     `json:"notify"`
	Events *Queue             `json:"events"`
	Flow   *Queue             `json:"flow"`
	Push   *devconf.PushRules `json:"push"`
}

// servers are the ones that are running, at the moment of a request.
type servers struct {
	s *Server
	// others is whether there are any besides this one. If not, this one answers for itself:
	// it knows better than what it last wrote down, and goes on answering while it stops.
	others bool
	nodes  []store.ClusterNode
}

// servers asks once which servers are running. A handler asks once and uses the answer for
// everything it says.
func (s *Server) servers(r *http.Request) servers {
	out := servers{s: s}
	if s.d.Node == nil {
		return out
	}
	nodes, err := s.d.Store.RunningNodes(r.Context())
	if err != nil {
		// What this server does is a better answer than none.
		s.d.Log.Warn("cannot ask which servers are running", "error", err)
		return out
	}
	out.nodes = nodes
	for _, n := range nodes {
		out.others = out.others || n.ID != s.d.Node.ID()
	}
	return out
}

// do says whether any server is set up for one of these kinds of work.
func (v servers) do(work ...string) bool {
	for _, w := range work {
		if !v.others {
			if v.s.does(w) {
				return true
			}
			continue
		}
		for _, n := range v.nodes {
			if n.Has(w) {
				return true
			}
		}
	}
	return false
}

// does says whether this very server is set up for something.
func (s *Server) does(work string) bool {
	switch work {
	case model.WorkNotify:
		return s.d.Notify != nil
	case model.WorkReporting:
		return s.d.Reports != nil && s.d.Reports.Enabled()
	case model.WorkBackup:
		return s.d.Backup != nil && s.d.Backup.ScheduleEnabled()
	case model.WorkPush:
		return s.d.Push != nil && s.d.Push.Enabled()
	case model.WorkCompliance:
		return s.d.Compliance != nil && s.d.Compliance.Enabled()
	case model.WorkSyslog, model.WorkTrap:
		return s.d.Ingest != nil
	case model.WorkFlow:
		return s.d.Flows != nil
	}
	return false
}

// status calls fn with what each server says about itself. This server's own is of now, and
// that of the others as old as their last heartbeat.
func (v servers) status(fn func(name string, st serverStatus)) {
	if !v.others {
		fn("", v.s.status())
		return
	}
	for _, n := range v.nodes {
		if n.ID == v.s.d.Node.ID() {
			fn(n.Name, v.s.status())
			continue
		}
		var st serverStatus
		if err := json.Unmarshal(n.Status, &st); err != nil {
			v.s.d.Log.Debug("cannot read what a server says about itself", "name", n.Name, "error", err)
		}
		fn(n.Name, st)
	}
}

func (s *Server) status() serverStatus {
	var st serverStatus
	if s.d.Notify != nil {
		r := s.d.Notify.LastReport()
		st.Notify = &r
	}
	if s.d.Ingest != nil {
		q := EventQueue(s.d.Ingest)
		st.Events = &q
	}
	if s.d.Flows != nil {
		q := FlowReceiver(s.d.Flows)
		st.Flow = &q
	}
	if s.does(model.WorkPush) {
		st.Push = &devconf.PushRules{FourEyes: s.d.Push.FourEyes(), MaxDevices: s.d.Push.MaxDevices()}
	}
	return st
}

// lastDispatch adds up the last round of deliveries of every server that delivers.
func (v servers) lastDispatch() *notify.Report {
	var sum *notify.Report
	v.status(func(_ string, st serverStatus) {
		r := st.Notify
		if r == nil {
			return
		}
		if sum == nil {
			sum = &notify.Report{}
		}
		sum.Claimed += r.Claimed
		sum.Messages += r.Messages
		sum.Delivered += r.Delivered
		sum.Retried += r.Retried
		sum.Failed += r.Failed
		sum.Dropped += r.Dropped
		sum.Blocked += r.Blocked
		sum.Reconciled += r.Reconciled
		sum.Duration = max(sum.Duration, r.Duration)
	})
	return sum
}

// pushRules are the rules for a change that is approved here, whichever server applies it: the
// strictest of any of them. Otherwise it would take no second person where a request happens
// to reach a server that was not told to ask for one.
func (v servers) pushRules() devconf.PushRules {
	var out devconf.PushRules
	any := false
	v.status(func(_ string, st serverStatus) {
		if st.Push == nil {
			return
		}
		out.FourEyes = out.FourEyes || st.Push.FourEyes
		m := st.Push.MaxDevices
		if m <= 0 || m > model.MaxPushDevices {
			m = model.MaxPushDevices
		}
		if out.MaxDevices == 0 || m < out.MaxDevices {
			out.MaxDevices = m
		}
		any = true
	})
	if !any && v.s.d.Push != nil {
		// Nobody applies changes, and one can be planned all the same.
		out = devconf.PushRules{FourEyes: v.s.d.Push.FourEyes(), MaxDevices: v.s.d.Push.MaxDevices()}
	}
	return out
}
