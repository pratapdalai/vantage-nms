package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/pratapdalai/vantage-nms/internal/auth"
	"github.com/pratapdalai/vantage-nms/internal/cluster"
	"github.com/pratapdalai/vantage-nms/internal/config"
	"github.com/pratapdalai/vantage-nms/internal/devconf"
	"github.com/pratapdalai/vantage-nms/internal/drivers"
	"github.com/pratapdalai/vantage-nms/internal/flow"
	"github.com/pratapdalai/vantage-nms/internal/ingest"
	"github.com/pratapdalai/vantage-nms/internal/model"
	"github.com/pratapdalai/vantage-nms/internal/notify"
	"github.com/pratapdalai/vantage-nms/internal/reporting"
	"github.com/pratapdalai/vantage-nms/internal/store"
)

// estate is several servers on one database, reached through their handlers.
type estate struct {
	t      *testing.T
	ctx    context.Context
	st     *store.Store
	reg    *drivers.Registry
	signer *auth.Signer
	tenant int64
	as     string // who asks
	users  map[string]string
}

func newEstate(t *testing.T) *estate {
	t.Helper()
	base := os.Getenv("VANTAGE_TEST_DATABASE_URL")
	if base == "" {
		t.Skip("VANTAGE_TEST_DATABASE_URL is not set")
	}
	name := fmt.Sprintf("api_%d", time.Now().UnixNano())
	admin := func(sql string) error {
		c, err := pgx.Connect(context.Background(), base)
		if err != nil {
			return err
		}
		defer c.Close(context.Background())
		_, err = c.Exec(context.Background(), sql)
		return err
	}
	if err := admin(`CREATE DATABASE ` + name); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = admin(`DROP DATABASE IF EXISTS ` + name + ` WITH (FORCE)`) })
	u, err := url.Parse(base)
	if err != nil {
		t.Fatal(err)
	}
	u.Path = "/" + name
	e := &estate{t: t, ctx: context.Background(), users: map[string]string{}}
	if e.st, err = store.Open(e.ctx, u.String(), quiet); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(e.st.Close)
	if err := e.st.Migrate(e.ctx); err != nil {
		t.Fatal(err)
	}
	if e.tenant, err = e.st.DefaultTenantID(e.ctx); err != nil {
		t.Fatal(err)
	}
	if e.signer, err = auth.NewSigner([]byte(strings.Repeat("s", 32))); err != nil {
		t.Fatal(err)
	}
	if e.reg, err = drivers.Load(""); err != nil {
		t.Fatal(err)
	}
	for _, email := range []string{"ann@example.com", "bob@example.com"} {
		u, err := e.st.EnsureUser(e.ctx, store.User{TenantID: e.tenant, Email: email, Role: store.RoleAdmin}, "")
		if err != nil {
			t.Fatal(err)
		}
		var v int
		if err := e.st.Pool().QueryRow(e.ctx, `SELECT sessions_version FROM users WHERE id = $1`, u.ID).Scan(&v); err != nil {
			t.Fatal(err)
		}
		if e.users[email], _, err = e.signer.Issue(u.ID, e.tenant, email, string(store.RoleAdmin), v); err != nil {
			t.Fatal(err)
		}
	}
	e.as = "ann@example.com"
	return e
}

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

// server is one of the servers. With works it is set up for everything, and otherwise it only
// answers requests. status is what it last told the others about itself.
func (e *estate) server(name string, works bool, joined bool, status map[string]any) (*Server, *cluster.Node) {
	e.t.Helper()
	enq := notify.NewEnqueuer(e.st, notify.DefaultConfig(), quiet)
	backup := devconf.Config{Enabled: works}
	push := devconf.PushConfig{Enabled: works, FourEyes: works, MaxDevices: 100}
	d := Deps{
		Store: e.st, Drivers: e.reg, Signer: e.signer, Log: quiet, Enqueuer: enq, StartedAt: time.Now(),
		Reports: reporting.New(e.st, reporting.Config{Enabled: works}, quiet),
	}
	d.Backup = devconf.New(e.st, nil, e.reg, e.tenant, backup, quiet)
	d.Push = devconf.NewPush(e.st, nil, e.reg, d.Backup, push, devconf.DefaultSSHOptions(), quiet)
	d.Compliance = devconf.NewComplianceService(e.st, nil, e.reg, devconf.ComplianceConfig{Enabled: works}, quiet)
	var roles []string
	if works {
		d.Push.SetNode(name)
		d.Notify = notify.NewDispatcher(e.st, nil, enq, e.tenant, notify.DefaultConfig(), quiet)
		d.Ingest = ingest.New(e.st, e.tenant, config.Default().Ingest, quiet)
		d.Flows = flow.New(e.st, e.tenant, config.Default().Flow, quiet)
		roles = []string{"poller", "alerting", "notify", "reporting", "backup", "push", "compliance", "syslog", "flow"}
	}
	if joined {
		cfg := cluster.DefaultConfig()
		cfg.NodeName, cfg.DeadAfter = name, time.Hour
		var err error
		if d.Node, err = cluster.Join(e.ctx, e.st, cfg, cluster.Info{Roles: roles,
			Status: func() map[string]any { return status }}, quiet); err != nil {
			e.t.Fatal(err)
		}
	}
	return NewServer(d), d.Node
}

func (e *estate) ask(s *Server, method, path, body string) (int, map[string]any) {
	e.t.Helper()
	r := httptest.NewRequest(method, "/api/v1"+path, bytes.NewBufferString(body))
	r.Header.Set("Authorization", "Bearer "+e.users[e.as])
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	out := map[string]any{}
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}

// flags are every answer about what is running, by the page it is on.
var flags = []struct{ path, field string }{
	{"/notify/summary", "dispatcher_running"},
	{"/config/summary", "scheduler_enabled"},
	{"/push/capabilities", "enabled"}, {"/push/overview", "enabled"},
	{"/push/capabilities", "four_eyes"}, {"/push/overview", "four_eyes"},
	{"/reports/catalog", "scheduler_running"}, {"/reports/defs", "scheduler_running"},
	{"/sla/catalog", "evaluator_running"}, {"/sla/overview", "evaluator_running"}, {"/sla/objectives", "evaluator_running"},
	{"/compliance/overview", "sweep_running"}, {"/compliance/policies", "sweep_running"}, {"/compliance/runs", "sweep_running"},
	{"/events/health", "enabled"}, {"/flow/status", "enabled"},
}

func (e *estate) expect(when string, s *Server, want bool) {
	e.t.Helper()
	for _, f := range flags {
		code, got := e.ask(s, "GET", f.path, "")
		if code != http.StatusOK || got[f.field] != want {
			e.t.Errorf("%s: %s answers %d and %s is %v, want %v", when, f.path, code, f.field, got[f.field], want)
		}
	}
}

func TestPagesSayTheSameOnEveryServer(t *testing.T) {
	e := newEstate(t)

	// One server on its own, with and without a row in the database.
	for _, works := range []bool{true, false} {
		s, _ := e.server("alone", works, false, nil)
		e.expect("no servers in the database", s, works)
		s, n := e.server("alone", works, true, nil)
		e.expect("one server", s, works)
		n.Drain()
		e.expect("one server that is stopping", s, works)
		n.Leave()
	}

	a, nodeA := e.server("a", true, true, map[string]any{
		"push":   devconf.PushRules{FourEyes: true, MaxDevices: 7},
		"notify": notify.Report{Delivered: 5},
		"events": Queue{Depth: 60, Capacity: 100},
		"flow":   Queue{Depth: 1, Capacity: 10, Listening: []string{"[::]:2055"}},
	})
	b, _ := e.server("b", false, true, nil)
	e.expect("the one that does the work", a, true)
	e.expect("the one that only answers", b, true)
	if _, got := e.ask(b, "GET", "/notify/summary", ""); got["last_cycle"] == nil || got["last_cycle"].(map[string]any)["delivered"] != 5.0 {
		t.Errorf("the last deliveries of the other server are missing: %v", got["last_cycle"])
	}
	if _, got := e.ask(b, "GET", "/events/health", ""); got["queue_used_pct"] != 60.0 {
		t.Errorf("the queue of the other server is missing: %v", got)
	}
	if _, got := e.ask(b, "GET", "/flow/status", ""); fmt.Sprint(got["listening"]) != "[a [::]:2055]" || got["queue_capacity"] != 10.0 {
		t.Errorf("where the other server listens is missing: %v", got)
	}
	if _, got := e.ask(b, "GET", "/push/capabilities", ""); got["max_devices"] != 7.0 {
		t.Errorf("the limit of the server that applies changes is missing: %v", got["max_devices"])
	}

	// A test message, asked for on the server that does not deliver.
	ch, err := e.st.SaveChannel(e.ctx, model.Channel{TenantID: e.tenant, Name: "ops", Kind: model.ChannelWebhook,
		Enabled: true, Config: model.ChannelConfig{URL: "https://example.com/hook"}}, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	test := fmt.Sprintf("/notify/channels/%d/test", ch.ID)
	if code, got := e.ask(b, "POST", test, ""); code != http.StatusAccepted {
		t.Errorf("a test message is refused although another server delivers: %d %v", code, got)
	}

	// A change that is approved on the server that does not apply any.
	job := func() (id int64) {
		if err := e.st.Pool().QueryRow(e.ctx, `INSERT INTO config_push_jobs (tenant_id, name, kind, state, requested_by, body_enc)
			VALUES ($1, 'c', 'snippet', 'planned', 'ann@example.com', '\x00') RETURNING id`, e.tenant).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	id := job()
	apply := fmt.Sprintf("/push/jobs/%d/apply", id)
	if code, got := e.ask(b, "POST", apply, ""); code != http.StatusForbidden {
		t.Errorf("the second person that one server demands can be avoided on the other: %d %v", code, got)
	}
	e.as = "bob@example.com"
	if code, got := e.ask(b, "POST", apply, ""); code != http.StatusAccepted || got["waiting"] != true {
		t.Errorf("a change cannot be approved on a server that does not apply it, or it does not say that it waits for one: %d %v", code, got)
	}
	waits := func() any {
		_, got := e.ask(b, "GET", fmt.Sprintf("/push/jobs/%d", id), "")
		_, all := e.ask(b, "GET", "/push/jobs?state=applying", "")
		one, listed := got["job"].(map[string]any)["waiting"], all["jobs"].([]any)[0].(map[string]any)["waiting"]
		if one != listed {
			t.Errorf("the page of the change says %v and the list %v", one, listed)
		}
		return one
	}
	if waits() != true {
		t.Error("nothing says that no server has taken up the change")
	}
	jobs, err := e.st.ClaimPushJobs(e.ctx, 5, "a", time.Hour)
	if err != nil || len(jobs) != 1 || jobs[0].ID != id || jobs[0].State != model.PushJobApplying || jobs[0].ApprovedBy != e.as {
		t.Errorf("nothing for the other server to take up: %+v, %v", jobs, err)
	}
	if waits() != nil {
		t.Error("it still waits for a server after one has taken it up")
	}
	e.as = "ann@example.com"

	// The one that did all the work is lost, or has stopped.
	nodeA.Leave()
	e.expect("nobody is left to do it", b, false)
	if _, err := e.st.Pool().Exec(e.ctx, `DELETE FROM notify_outbox`); err != nil {
		t.Fatal(err)
	}
	if code, _ := e.ask(b, "POST", test, ""); code != http.StatusServiceUnavailable {
		t.Errorf("a test message that nobody sends is accepted: %d", code)
	}
	if code, _ := e.ask(b, "POST", fmt.Sprintf("/push/jobs/%d/apply", job()), ""); code != http.StatusServiceUnavailable {
		t.Errorf("a change that nobody applies is accepted: %d", code)
	}

	// Killed, and started again as something else a moment later. The old run is not over by
	// the clock, but it is not running either.
	_, _ = e.server("c", true, true, nil)
	if _, err := e.st.Pool().Exec(e.ctx, `UPDATE cluster_nodes SET last_seen_at = now() - interval '1 second' WHERE name = 'c'`); err != nil {
		t.Fatal(err)
	}
	c, _ := e.server("c", false, true, nil)
	e.expect("started again without the work", c, false)
	if _, got := e.ask(c, "GET", "/system/stats", ""); got["servers"] != 2.0 {
		t.Errorf("%v servers are running, want 2", got["servers"])
	}
}

func TestAChannelIsCheckedOnEveryServer(t *testing.T) {
	e := newEstate(t)
	_, _ = e.server("a", true, true, nil)
	b, _ := e.server("b", false, true, nil)
	if code, _ := e.ask(b, "POST", "/notify/channels", `{"name":"x","kind":"webhook","config":{"url":"ftp://example.com"}}`); code != http.StatusBadRequest {
		t.Errorf("a channel that cannot work is accepted: %d", code)
	}
	// A name that only the server that delivers can resolve is not for this one to judge.
	if code, got := e.ask(b, "POST", "/notify/channels", `{"name":"y","kind":"webhook","config":{"url":"https://hooks.invalid/y"}}`); code >= 300 {
		t.Errorf("a channel is refused by a server that does not deliver: %d %v", code, got)
	}
}
