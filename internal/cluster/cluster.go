// Package cluster lets several servers share one database and take over from each other.
//
// There is nothing between the servers but the database: no ports to open, no quorum to
// configure, and no second opinion about who is alive. A server that cannot reach the
// database can neither poll usefully nor evaluate anything, so losing the database is the
// same as being dead, and the others treat it so.
//
// Work is divided in three ways, and each is used where it fits:
//
//   - Queues (discovery, backups, changes, notifications) are claimed row by row. Any
//     server takes the next one, and what a dead server had claimed is handed back.
//   - Polling is divided by hashing, see store.ListPollableDevices.
//   - What has to be done by one server at a time (alerts, scheduled reports, housekeeping)
//     is done by whoever holds its lease, see Node.Lead.
package cluster

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"math"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/pratapdalai/vantage-nms/internal/model"
	"github.com/pratapdalai/vantage-nms/internal/store"
)

// Config is what an installation decides about running several servers.
type Config struct {
	// NodeName is what this server is called in the UI and in messages. The host's name if
	// empty. It has to be different on each server, and the same after a restart.
	NodeName string `yaml:"node_name"`
	// Heartbeat is how often this server says that it is alive.
	Heartbeat time.Duration `yaml:"heartbeat"`
	// DeadAfter is how long it may be silent before the others take its work over. Shorter is
	// a faster takeover, and takeovers for nothing when the database is slow for a moment.
	DeadAfter time.Duration `yaml:"dead_after"`
	// ShutdownDelay is how long the server goes on answering after it has been told to stop,
	// while /api/v1/ready already says no, so that a load balancer can send people elsewhere.
	ShutdownDelay time.Duration `yaml:"shutdown_delay"`
	// AnnounceChannel is the notification channel that is told when a server is lost.
	AnnounceChannel string `yaml:"announce_channel"`
}

// DefaultConfig suits one server and several.
func DefaultConfig() Config {
	return Config{Heartbeat: 5 * time.Second, DeadAfter: 20 * time.Second}
}

// Validate refuses settings with which servers would take each other for dead.
func (c Config) Validate() error {
	switch {
	case c.Heartbeat < 200*time.Millisecond:
		return fmt.Errorf("cluster.heartbeat is %s; the floor is 200ms", c.Heartbeat)
	case c.DeadAfter < 3*c.Heartbeat:
		return fmt.Errorf("cluster.dead_after is %s; it has to be at least three times cluster.heartbeat (%s), "+
			"or one late heartbeat is taken for a dead server", c.DeadAfter, c.Heartbeat)
	case c.ShutdownDelay < 0 || c.ShutdownDelay > 5*time.Minute:
		return fmt.Errorf("cluster.shutdown_delay is %s; it has to be between 0 and 5m", c.ShutdownDelay)
	case len(c.NodeName) > 100 || strings.ContainsAny(c.NodeName, "/\r\n\t"):
		return fmt.Errorf("cluster.node_name %q has to be one short word or name without a slash", c.NodeName)
	}
	return nil
}

// Info is what a server tells the others about itself when it starts.
type Info struct {
	Version, Listen  string
	Roles            []string
	KeyID, SessionID string
	// Fingerprints are of what has to be the same on every server, by the keys of Agreements.
	Fingerprints map[string]string
	// Status is asked for what the server is doing, each time it reports.
	Status func() map[string]any
}

// Node is this server.
type Node struct {
	st  *store.Store
	cfg Config
	log *slog.Logger
	me  store.ClusterNode

	status func() map[string]any

	mu       sync.Mutex
	leases   map[string]*lead
	last     time.Time // when the last heartbeat that was answered was sent
	database string
	missed   int
	draining bool
}

// lead is a lease that this server holds.
type lead struct {
	lease store.Lease
	until time.Time // by this server's clock, when it has to have stopped
	stop  context.CancelFunc
}

// Join announces this server to the others.
func Join(ctx context.Context, st *store.Store, cfg Config, info Info, log *slog.Logger) (*Node, error) {
	host, _ := os.Hostname()
	if cfg.NodeName == "" {
		cfg.NodeName = strings.ReplaceAll(host, "/", "-")
	}
	if cfg.NodeName == "" {
		cfg.NodeName = "server"
	}
	r := make([]byte, 4)
	if _, err := rand.Read(r); err != nil {
		return nil, err
	}
	n := &Node{st: st, cfg: cfg, log: log, status: info.Status, leases: map[string]*lead{},
		me: store.ClusterNode{
			ID: cfg.NodeName + "/" + hex.EncodeToString(r), Name: cfg.NodeName, Hostname: host,
			Listen: info.Listen, Version: info.Version, PID: os.Getpid(), Roles: info.Roles,
			DeadAfter: cfg.DeadAfter, KeyID: info.KeyID, SessionID: info.SessionID,
			Fingerprints: info.Fingerprints,
		}}
	// A database that is slow at this moment, because everything has just been started, say, is
	// no reason not to start. Nothing depends on this server yet.
	const patience = 30 * time.Second
	if err := n.beatWithin(ctx, patience); err != nil {
		return nil, fmt.Errorf("announce this server: %w", err)
	}
	// The first answer is what the clocks are compared by, and the second carries it.
	if err := n.beatWithin(ctx, patience); err != nil {
		return nil, fmt.Errorf("announce this server: %w", err)
	}
	if err := n.recordStart(ctx); err != nil {
		log.Error("could not write to the audit log that this server has started", "error", err)
	}
	return n, nil
}

// recordStart writes to the audit log that there is another server that acts for all of them.
func (n *Node) recordStart(ctx context.Context) error {
	tenantID, err := n.st.DefaultTenantID(ctx)
	if err != nil {
		return err
	}
	return n.st.Audit(ctx, store.AuditEntry{
		TenantID: tenantID, Actor: "system", Action: model.AuditServerStart, ObjectKind: "server", ObjectID: n.me.Name,
		Detail: map[string]any{"node_id": n.me.ID, "hostname": n.me.Hostname, "version": n.me.Version,
			"listen": n.me.Listen, "work": n.me.Roles, "key": n.me.KeyID},
	})
}

// ID identifies this run of the server. It is what work is claimed under.
func (n *Node) ID() string { return n.me.ID }

// Name is what the server is called.
func (n *Node) Name() string { return n.me.Name }

// Ready says whether requests should be sent here: the database answers, and the server has
// not been told to stop.
func (n *Node) Ready() (bool, string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	switch {
	case n.draining:
		return false, "shutting down"
	case time.Since(n.last) > n.cfg.DeadAfter:
		return false, "the database does not answer"
	}
	return true, ""
}

// Drain has Ready say no from now on, and leaves this server's work to the others while it
// is still answering requests.
func (n *Node) Drain() {
	n.mu.Lock()
	n.draining = true
	n.me.Roles = nil
	n.mu.Unlock()
	c, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := n.beat(c); err != nil {
		n.log.Warn("could not tell the other servers that this one is stopping", "error", err)
	}
}

// Leading says whether this server holds a lease.
func (n *Node) Leading(name string) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	l := n.leases[name]
	return l != nil && time.Now().Before(l.until)
}

// Run keeps the server alive in the eyes of the others until ctx is done.
func (n *Node) Run(ctx context.Context) {
	tick := time.NewTicker(n.cfg.Heartbeat)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			if err := n.beat(ctx); err != nil && ctx.Err() == nil {
				n.log.Warn("the database did not answer the heartbeat", "error", err)
			}
		}
	}
}

// margin is how much earlier than the database this server considers a lease over. What is
// running then has that long to stop.
func (n *Node) margin() time.Duration { return n.cfg.DeadAfter / 4 }

func (n *Node) beat(ctx context.Context) error {
	return n.beatWithin(ctx, max(n.cfg.Heartbeat, time.Second))
}

func (n *Node) beatWithin(ctx context.Context, patience time.Duration) error {
	n.mu.Lock()
	h := store.Heartbeat{ClusterNode: n.me}
	for name := range n.leases {
		h.Leases = append(h.Leases, name)
	}
	draining := n.draining
	n.mu.Unlock()
	if n.status != nil {
		if s := n.status(); s != nil {
			s["draining"] = draining
			if b, err := json.Marshal(s); err == nil {
				h.Status = b
			}
		}
	}

	c, cancel := context.WithTimeout(ctx, patience)
	defer cancel()
	sent := time.Now()
	ans, err := n.st.Beat(c, h)
	back := time.Now()

	n.mu.Lock()
	defer n.mu.Unlock()
	if err != nil {
		n.missed++
		if store.ReadOnly(err) {
			// Another one may have taken its place, and connecting anew finds it. Not after
			// other errors: a connection that did not answer in time is closed already, and
			// this would throw away the one that is being made, which takes a while where the
			// first of several databases is silent.
			n.st.ResetHeartbeat()
		}
		return err
	}

	if n.database != "" && ans.Database != n.database {
		// Asked for by the connections of before, the old database would be waited for in vain,
		// or would answer that it cannot be written to.
		dropped := n.st.DropConnections()
		n.log.Warn("the database has restarted or failed over", "connections_dropped", dropped,
			"heartbeats_missed", n.missed)
	} else if n.missed >= 2 {
		n.log.Info("the database answers again", "heartbeats_missed", n.missed)
	}
	n.database, n.missed, n.last = ans.Database, 0, sent
	n.me.ClockOffset = sent.Add(back.Sub(sent) / 2).Sub(ans.Now).Round(time.Millisecond)

	for _, name := range h.Leases {
		l := n.leases[name]
		switch {
		case l == nil:
		case ans.Kept[name]:
			l.until = sent.Add(n.cfg.DeadAfter - n.margin())
		default:
			// Taken over, or run out while this server was not looking.
			l.stop()
		}
	}
	return nil
}

// Lead runs fn for as long as this server holds a lease, and waits for the lease the rest of
// the time. It returns when ctx is done and fn has ended.
//
// The context fn gets ends before the lease does, and everything fn writes to alerts is
// refused by the database once it has ended, see store.WithLease.
func (n *Node) Lead(ctx context.Context, name string, fn func(context.Context)) {
	waiting := false
	for ctx.Err() == nil {
		sent := time.Now()
		c, cancel := context.WithTimeout(ctx, max(n.cfg.Heartbeat, time.Second))
		lease, got, err := n.st.AcquireLease(c, name, n.me.ID, n.cfg.DeadAfter)
		cancel()
		switch {
		case got:
			waiting = false
			n.log.Info("this server now does the work", "work", name, "term", lease.Epoch)
			n.hold(ctx, lease, sent, fn)
			continue
		case err != nil && ctx.Err() == nil:
			n.log.Warn("cannot ask who does the work", "work", name, "error", err)
		case !waiting && ctx.Err() == nil:
			waiting = true
			n.log.Info("another server does the work; ready to take it over", "work", name)
		}
		select {
		case <-ctx.Done():
		case <-time.After(n.cfg.Heartbeat):
		}
	}
}

func (n *Node) hold(ctx context.Context, lease store.Lease, sent time.Time, fn func(context.Context)) {
	work, stop := context.WithCancel(store.WithLease(ctx, lease))
	l := &lead{lease: lease, stop: stop, until: sent.Add(n.cfg.DeadAfter - n.margin())}
	n.mu.Lock()
	n.leases[lease.Name] = l
	n.mu.Unlock()

	done := make(chan struct{})
	go func() {
		defer close(done)
		fn(work)
	}()

	check := time.NewTicker(n.margin() / 5)
	defer check.Stop()
	lost := false
wait:
	for {
		select {
		case <-done:
			break wait
		case <-check.C:
			n.mu.Lock()
			over := !time.Now().Before(l.until)
			n.mu.Unlock()
			if over && !lost && ctx.Err() == nil {
				stop()
			}
			if work.Err() != nil && !lost && ctx.Err() == nil {
				lost = true
				n.log.Warn("this server no longer does the work", "work", lease.Name,
					"why", "its lease could not be renewed in time, or another server has taken it over")
			}
		}
	}
	stop()
	n.mu.Lock()
	delete(n.leases, lease.Name)
	n.mu.Unlock()

	c, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer cancel()
	if err := n.st.ReleaseLease(c, lease); err != nil && !lost {
		n.log.Warn("could not hand the work over; it is taken over when the lease runs out", "work", lease.Name, "error", err)
	}
	if !lost && ctx.Err() == nil {
		// fn has given up of its own accord. Not at once again.
		select {
		case <-ctx.Done():
		case <-time.After(n.cfg.Heartbeat):
		}
	}
}

// Leave tells the others that this server has stopped, so that they need not wait to be sure.
func (n *Node) Leave() {
	c, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := n.st.StopNode(c, n.me.ID); err != nil {
		n.log.Warn("could not tell the other servers that this one has stopped", "error", err)
	}
}

// Problem is something about the servers together that somebody should know.
type Problem struct {
	Level string `json:"level"` // error, warning or info
	Text  string `json:"text"`
	Node  string `json:"node,omitempty"`
}

// Older is the problem of a server that is too old to know of the others.
func Older(from string) Problem {
	return Problem{Level: "error", Text: fmt.Sprintf("An older version of Vantage is still running on this database, connected from %s. "+
		"It polls every device a second time and does not notice what the other servers are doing. Stop it.", from)}
}

// clockTolerance is how far clocks may be apart. Samples carry the time of the server that
// took them, and rules look at the last few minutes.
const clockTolerance = 5 * time.Second

// Leases, by what they are for.
const (
	LeaseAlerting     = "alerting"
	LeaseReporting    = "reporting"
	LeaseHousekeeping = "housekeeping"
)

// lostIsNews is how long a server that was lost is an error.
const lostIsNews = 6 * time.Hour

// Problems says what is wrong with a set of servers, given the newest run of each name first.
func Problems(nodes []store.ClusterNode, leases []store.LeaseView) []Problem {
	out := []Problem{}
	add := func(level, node, format string, args ...any) {
		out = append(out, Problem{Level: level, Node: node, Text: fmt.Sprintf(format, args...)})
	}
	var alive []store.ClusterNode
	byName := map[string]int{}
	for _, n := range nodes {
		if n.Alive {
			alive = append(alive, n)
			byName[n.Name]++
		}
	}
	does := func(role string) int {
		c := 0
		for _, n := range alive {
			if n.Has(role) {
				c++
			}
		}
		return c
	}
	var running []string
	for _, n := range alive {
		running = append(running, n.Roles...)
	}
	undone := map[string]bool{}
	judged := map[string]bool{}
	for _, n := range nodes {
		// Of the runs of one server only the last counts, which comes first. One that is gone for
		// good is an error for some hours and a remark after that: it may have been retired.
		if judged[n.Name] || byName[n.Name] > 0 {
			continue
		}
		judged[n.Name] = true
		if n.Alive || n.StoppedAt != nil {
			continue
		}
		// What it did is known. A server that is stopped in good order takes its work back before
		// it goes, so that work nobody has any more because of that is not a loss, and neither is
		// a listener that there never was.
		level, became := "error", ""
		if len(alive) > 0 {
			left := model.LeftBehind(n.Roles, running)
			for _, r := range left.Undone {
				undone[r] = true
			}
			if s := left.String(); s != "" {
				became = " " + s
			}
			if n.SeenAgo > lostIsNews && len(left.Undone) == 0 {
				level = "warning"
			}
		}
		add(level, n.Name, "%s has not been heard from for %s.%s", n.Name, words(n.SeenAgo), became)
	}
	if len(alive) == 0 {
		return out
	}

	// These two are what the product is for, whether or not there was ever a server that did
	// them. Said once is enough.
	if does("poller") == 0 && !undone["poller"] {
		add("error", "", "No running server polls devices. Set poller.enabled on at least one.")
	}
	if does("alerting") == 0 && !undone["alerting"] {
		add("error", "", "No running server evaluates alerts. Set alerting.enabled on at least one.")
	}
	for _, l := range leases {
		if l.Name == LeaseAlerting && !l.Held && does("alerting") > 0 {
			add("warning", "", "No server is evaluating alerts at this moment. One of them takes this up within seconds.")
		}
	}

	newest := alive[0]
	for _, n := range alive {
		if n.StartedAt.After(newest.StartedAt) {
			newest = n
		}
	}
	differs := func(what func(store.ClusterNode) string) bool {
		for _, n := range alive {
			if what(n) != what(newest) {
				return true
			}
		}
		return false
	}
	if differs(func(n store.ClusterNode) string { return n.Version }) {
		add("warning", "", "The servers run different versions. That is meant to last only for as long as an upgrade takes.")
	}
	if differs(func(n store.ClusterNode) string { return n.KeyID }) {
		add("error", "", "The servers have different key files. Those with the wrong one cannot read the stored credentials.")
	}
	if differs(func(n store.ClusterNode) string { return n.SessionID }) {
		add("error", "", "The servers sign sessions with different secrets, so people are signed out when they are sent to another one. Remove session_secret everywhere, or set it to the same value.")
	}
	out = append(out, disagreements(alive)...)
	for name, c := range byName {
		if c > 1 {
			add("warning", name, "%d running servers are called %s. Set cluster.node_name to tell them apart.", c, name)
		}
	}
	for _, n := range alive {
		if d := n.ClockOffset; time.Duration(math.Abs(float64(d))) > clockTolerance {
			way := "ahead of"
			if d < 0 {
				way = "behind"
			}
			add("error", n.Name, "The clock of %s is %s %s the database's. What it measures is recorded at the wrong time.", n.Name, words(d.Abs()), way)
		}
		if n.PollingOffUntil != nil {
			add("warning", n.Name, "%s has left polling to the others for now: %s", n.Name, n.PollingOffReason)
		}
	}
	if can, cannot := pingers(alive); can && cannot {
		add("warning", "", "Some servers can ping and some cannot. A device is judged differently depending on which one polls it.")
	}
	return out
}

func pingers(alive []store.ClusterNode) (can, cannot bool) {
	for _, n := range alive {
		var s struct {
			Poller struct {
				ICMP    bool `json:"icmp_available"`
				Checked bool `json:"icmp_checked"`
			} `json:"poller"`
		}
		if n.Has("poller") && json.Unmarshal(n.Status, &s) == nil && s.Poller.Checked {
			can, cannot = can || s.Poller.ICMP, cannot || !s.Poller.ICMP
		}
	}
	return can, cannot
}

// words is a duration for a sentence.
func words(d time.Duration) string {
	unit := func(n int, what string) string {
		if n == 1 {
			return "1 " + what
		}
		return fmt.Sprintf("%d %ss", n, what)
	}
	switch {
	case d < 2*time.Minute:
		return unit(int(d.Seconds()), "second")
	case d < 2*time.Hour:
		return unit(int(d.Minutes()), "minute")
	case d < 48*time.Hour:
		return unit(int(d.Hours()), "hour")
	}
	return unit(int(d.Hours()/24), "day")
}
