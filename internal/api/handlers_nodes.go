package api

import (
	"encoding/json"
	"net/http"
	"time"

	"github.com/pratapdalai/vantage-nms/internal/alerting"
	"github.com/pratapdalai/vantage-nms/internal/cluster"
	"github.com/pratapdalai/vantage-nms/internal/poller"
	"github.com/pratapdalai/vantage-nms/internal/store"
)

// handleReady is what a load balancer asks: whether to send people here. It says no while the
// server is stopping, and when it has not reached the database for so long that the other
// servers have taken its work over.
//
// It does not ask the database itself. Every server would then fail this at the same moment
// for one slow answer, and a load balancer without a server has nothing to show.
func (s *Server) handleReady(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if s.d.Node != nil {
		if ok, why := s.d.Node.Ready(); !ok {
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{"ready": false, "reason": why})
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ready": true})
}

type nodeView struct {
	store.ClusterNode
	This         bool     `json:"this"`
	SeenAgoSec   int      `json:"seen_ago_sec"`
	DeadAfterSec int      `json:"dead_after_sec"`
	ClockMS      int64    `json:"clock_offset_ms"`
	Leads        []string `json:"leads"`
}

// goneShown is how long a server that is gone stays on the page.
const goneShown = 7 * 24 * time.Hour

// handleNodes lists the servers that run on this database, what each of them does, and what
// is wrong with them together.
func (s *Server) handleNodes(w http.ResponseWriter, r *http.Request) {
	nodes, err := s.d.Store.ListNodes(r.Context(), goneShown)
	if err != nil {
		s.d.Log.Error("list the servers", "error", err)
		writeError(w, http.StatusInternalServerError, "could not list the servers; the server log has the reason")
		return
	}
	leases, err := s.d.Store.ListLeases(r.Context())
	if err != nil {
		s.d.Log.Error("list the servers", "error", err)
		writeError(w, http.StatusInternalServerError, "could not list the servers; the server log has the reason")
		return
	}
	alive := map[string]bool{}
	for _, n := range nodes {
		if n.Alive {
			alive[n.Name] = true
		}
	}
	out := make([]nodeView, 0, len(nodes))
	seen := map[string]bool{}
	for _, n := range nodes {
		// Every restart is a run of its own. Of those that have ended, only the last of a
		// server that is not running now says anything.
		if !n.Alive && (alive[n.Name] || seen[n.Name]) {
			continue
		}
		seen[n.Name] = true
		v := nodeView{ClusterNode: n, This: s.d.Node != nil && s.d.Node.ID() == n.ID,
			SeenAgoSec: int(n.SeenAgo.Seconds()), DeadAfterSec: int(n.DeadAfter.Seconds()),
			ClockMS: n.ClockOffset.Milliseconds(), Leads: []string{}}
		for _, l := range leases {
			if l.Held && l.Holder == n.ID {
				v.Leads = append(v.Leads, l.Name)
			}
		}
		out = append(out, v)
	}
	problems := cluster.Problems(nodes, leases)
	older, err := s.d.Store.OlderServers(r.Context())
	if err != nil {
		s.d.Log.Warn("look for servers of an older version", "error", err)
	}
	for _, from := range older {
		problems = append(problems, cluster.Older(from))
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"nodes":    out,
		"problems": problems,
	})
}

// statsOfAll replaces what this server says about polling and alerting by what all of them
// say. Which server a request lands on must not decide what the page shows.
func (s *Server) statsOfAll(r *http.Request, resp map[string]any) {
	nodes, err := s.d.Store.RunningNodes(r.Context())
	if err != nil {
		return
	}
	var sum poller.Stats
	var pollMS float64
	for _, n := range nodes {
		var st struct {
			Poller   *poller.Stats    `json:"poller"`
			Alerting *alerting.Report `json:"alerting"`
		}
		if json.Unmarshal(n.Status, &st) != nil {
			continue
		}
		if st.Alerting != nil && (s.d.Node == nil || n.ID != s.d.Node.ID()) {
			resp["alerting"] = st.Alerting
		}
		if p := st.Poller; p != nil {
			sum.CyclesRun += p.CyclesRun
			sum.DevicesPolled += p.DevicesPolled
			sum.PollsFailed += p.PollsFailed
			sum.SamplesWritten += p.SamplesWritten
			sum.LastCycleDevices += p.LastCycleDevices
			sum.LastCycleMillis = max(sum.LastCycleMillis, p.LastCycleMillis)
			sum.CountersCached += p.CountersCached
			sum.ICMPAvailable = sum.ICMPAvailable || p.ICMPAvailable
			sum.Running = sum.Running || p.Running
			pollMS += p.AvgPollMillis * float64(p.DevicesPolled)
		}
	}
	resp["servers"] = len(nodes)
	if len(nodes) > 1 {
		if sum.DevicesPolled > 0 {
			sum.AvgPollMillis = pollMS / float64(sum.DevicesPolled)
		}
		resp["poller"] = sum
	}
}
