package cluster

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/pratapdalai/vantage-nms/internal/model"
	"github.com/pratapdalai/vantage-nms/internal/store"
)

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

// lab is a database for these tests alone, emptied for each: who is alive is a question about
// the whole of it.
type lab struct {
	*store.Store
	t      *testing.T
	ctx    context.Context
	dsn    string
	tenant int64
}

var shared struct {
	once sync.Once
	name string
	err  error
}

func admin(sql string) error {
	ctx := context.Background()
	c, err := pgx.Connect(ctx, os.Getenv("VANTAGE_TEST_DATABASE_URL"))
	if err != nil {
		return err
	}
	defer c.Close(ctx)
	_, err = c.Exec(ctx, sql)
	return err
}

func dsnOf(name string) string {
	u, _ := url.Parse(os.Getenv("VANTAGE_TEST_DATABASE_URL"))
	u.Path = "/" + name
	return u.String()
}

func TestMain(m *testing.M) {
	code := m.Run()
	if shared.name != "" {
		_ = admin(`DROP DATABASE IF EXISTS ` + shared.name + ` WITH (FORCE)`)
	}
	os.Exit(code)
}

func newLab(t *testing.T) *lab {
	t.Helper()
	if os.Getenv("VANTAGE_TEST_DATABASE_URL") == "" {
		t.Skip("VANTAGE_TEST_DATABASE_URL is not set")
	}
	shared.once.Do(func() {
		shared.name = fmt.Sprintf("cluster_%d", time.Now().UnixNano())
		if shared.err = admin(`CREATE DATABASE ` + shared.name); shared.err != nil {
			return
		}
		st, err := store.Open(context.Background(), dsnOf(shared.name), quiet)
		if err != nil {
			shared.err = err
			return
		}
		defer st.Close()
		shared.err = st.Migrate(context.Background())
	})
	if shared.err != nil {
		t.Fatal(shared.err)
	}
	l := &lab{t: t, ctx: context.Background(), dsn: dsnOf(shared.name)}
	l.Store = l.open()
	var err error
	if l.tenant, err = l.DefaultTenantID(l.ctx); err != nil {
		t.Fatal(err)
	}
	l.exec(`TRUNCATE cluster_nodes, cluster_leases, cluster_secrets, devices, discovery_jobs, report_defs,
		report_runs, config_push_jobs, credentials, alerts, incidents, notify_outbox CASCADE`)
	return l
}

// open is another server's connection to the same database.
func (l *lab) open() *store.Store {
	l.t.Helper()
	st, err := store.Open(l.ctx, l.dsn, quiet)
	if err != nil {
		l.t.Fatal(err)
	}
	l.t.Cleanup(st.Close)
	return st
}

func (l *lab) exec(sql string, args ...any) {
	l.t.Helper()
	if _, err := l.Pool().Exec(l.ctx, sql, args...); err != nil {
		l.t.Fatalf("%v\n%s", err, sql)
	}
}

func one[T any](l *lab, sql string, args ...any) (v T) {
	l.t.Helper()
	if err := l.Pool().QueryRow(l.ctx, sql, args...).Scan(&v); err != nil {
		l.t.Fatalf("%v\n%s", err, sql)
	}
	return v
}

// quick makes takeovers take one second.
var quick = Config{Heartbeat: 250 * time.Millisecond, DeadAfter: time.Second}

func (l *lab) join(name string, roles ...string) *Node {
	l.t.Helper()
	cfg := quick
	cfg.NodeName = name
	n, err := Join(l.ctx, l.open(), cfg, Info{Version: "1", KeyID: "k", SessionID: "s", Roles: roles}, quiet)
	if err != nil {
		l.t.Fatal(err)
	}
	return n
}

// row is a server that only exists in the table, last heard from some time ago.
func (l *lab) row(id string, silent time.Duration, stopped bool, roles ...string) {
	l.t.Helper()
	if roles == nil {
		roles = []string{}
	}
	l.exec(`INSERT INTO cluster_nodes (id, name, roles, dead_after, started_at, last_seen_at, stopped_at)
		VALUES ($1, split_part($1, '/', 1), $2, '20 seconds', now() - interval '1 day', now() - $3::interval,
		        CASE WHEN $4 THEN now() END)`, id, roles, silent.String(), stopped)
}

// spans records when somebody was at work.
type spans struct {
	mu   sync.Mutex
	busy int
	most int
	runs []string
}

func (s *spans) work(who string) func(context.Context) {
	return func(ctx context.Context) {
		s.mu.Lock()
		s.busy++
		s.most = max(s.most, s.busy)
		s.runs = append(s.runs, who)
		s.mu.Unlock()
		<-ctx.Done()
		s.mu.Lock()
		s.busy--
		s.mu.Unlock()
	}
}

func (s *spans) list() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return strings.Join(s.runs, " ")
}

func eventually(t *testing.T, within time.Duration, what string, ok func() bool) time.Duration {
	t.Helper()
	start := time.Now()
	for !ok() {
		if time.Since(start) > within {
			t.Fatalf("not within %s: %s", within, what)
		}
		time.Sleep(10 * time.Millisecond)
	}
	return time.Since(start)
}

func TestOneServerAtATime(t *testing.T) {
	l := newLab(t)
	var s spans
	start := func(n *Node, beats bool) (stop func()) {
		ctx, cancel := context.WithCancel(l.ctx)
		var wg sync.WaitGroup
		if beats {
			wg.Go(func() { n.Run(ctx) })
		}
		wg.Go(func() { n.Lead(ctx, "alerting", s.work(n.Name())) })
		return func() { cancel(); wg.Wait() }
	}

	// The first one is cut off from the database as soon as it has begun.
	a, b := l.join("a"), l.join("b")
	stopA := start(a, false)
	eventually(t, time.Second, "a starts", func() bool { return s.list() == "a" })
	a.st.Close()
	stopB := start(b, true)
	took := eventually(t, 4*time.Second, "b takes over from a server that cannot renew", func() bool { return strings.HasPrefix(s.list(), "a b") })
	if took < 500*time.Millisecond {
		t.Errorf("took over after %s, while the lease was still good", took)
	}
	if !b.Leading("alerting") || a.Leading("alerting") {
		t.Error("the servers do not agree with the database on who leads")
	}
	stopA()

	// In good order it is handed over at once, and it is not taken away from one that renews.
	c := l.join("c")
	stopC := start(c, true)
	time.Sleep(1500 * time.Millisecond)
	if got := s.list(); got != "a b" {
		t.Fatalf("the lease moved while its holder was well: %s", got)
	}
	stopB()
	eventually(t, 600*time.Millisecond, "c takes over at the next heartbeat", func() bool { return s.list() == "a b c" })
	stopC()
	if s.most != 1 {
		t.Errorf("%d servers were at work at the same time", s.most)
	}
}

func TestAWriteUnderALostLeaseIsRefused(t *testing.T) {
	l := newLab(t)
	dev := one[int64](l, `INSERT INTO devices (tenant_id, hostname, mgmt_ip) VALUES ($1, 'r1', '10.0.0.1') RETURNING id`, l.tenant)
	rule := one[int64](l, `INSERT INTO alert_rules (tenant_id, name, target_kind, metric, comparison, threshold) VALUES ($1, 'r' || clock_timestamp(), 'device', 'm', 'gt', 1) RETURNING id`, l.tenant)
	asOf := one[time.Time](l, `SELECT updated_at FROM alert_rules WHERE id = $1`, rule)
	old, ok, err := l.AcquireLease(l.ctx, "alerting", "a", time.Minute)
	if err != nil || !ok {
		t.Fatal(ok, err)
	}
	if _, ok, _ := l.AcquireLease(l.ctx, "alerting", "b", time.Minute); ok {
		t.Fatal("two servers hold the same lease")
	}
	insert := func(lease store.Lease, fp string) (model.Alert, error) {
		return l.InsertAlert(store.WithLease(l.ctx, lease), model.Alert{TenantID: l.tenant, RuleID: rule, DeviceID: dev, Fingerprint: fp,
			Severity: model.SevMajor, State: model.AlertFiring, StartsAt: time.Now(), LastSeenAt: time.Now()}, asOf)
	}
	alert, err := insert(old, "one")
	if err != nil || alert.ID == 0 {
		t.Fatal(alert.ID, err)
	}

	// a is suspended, and b takes over.
	l.exec(`UPDATE cluster_leases SET expires_at = now() - interval '1 second'`)
	now, ok, err := l.AcquireLease(l.ctx, "alerting", "b", time.Minute)
	if err != nil || !ok || now.Epoch != old.Epoch+1 {
		t.Fatal(now, ok, err)
	}
	was := store.WithLease(l.ctx, old)
	if _, err := insert(old, "two"); !errors.Is(err, store.ErrLeaseLost) {
		t.Errorf("an alert was stored under a lost lease: %v", err)
	}
	if err := l.ResolveAlert(was, alert.ID); !errors.Is(err, store.ErrLeaseLost) {
		t.Errorf("an alert was resolved under a lost lease: %v", err)
	}
	if err := l.RefreshAlert(was, alert.ID, 1, model.AlertFiring, "", nil, nil); !errors.Is(err, store.ErrLeaseLost) {
		t.Errorf("an alert was refreshed under a lost lease: %v", err)
	}
	if _, _, err := l.OpenIncident(was, model.Incident{TenantID: l.tenant, Title: "x", Severity: model.SevMajor}); !errors.Is(err, store.ErrLeaseLost) {
		t.Errorf("an incident was opened under a lost lease: %v", err)
	}
	if n := one[int](l, `SELECT count(*) FROM alerts WHERE state = 'firing'`); n != 1 {
		t.Errorf("%d alerts, want the first and no other", n)
	}
	if err := l.ResolveAlert(store.WithLease(l.ctx, now), alert.ID); err != nil {
		t.Errorf("the server that holds the lease cannot write: %v", err)
	}
	// The same server gets no more out of the old number after it has the lease again.
	l.exec(`UPDATE cluster_leases SET expires_at = now() - interval '1 second'`)
	if again, ok, _ := l.AcquireLease(l.ctx, "alerting", "a", time.Minute); !ok || again.Epoch == old.Epoch {
		t.Fatal("a does not get the lease back")
	}
	if _, err := insert(old, "three"); !errors.Is(err, store.ErrLeaseLost) {
		t.Errorf("a write from before a takeover was let through: %v", err)
	}
}

func (l *lab) shares(ids ...string) map[int64]string {
	l.t.Helper()
	out := map[int64]string{}
	for _, id := range ids {
		devs, err := l.ListPollableDevices(l.ctx, 10000, id)
		if err != nil {
			l.t.Fatal(err)
		}
		for _, d := range devs {
			if other, twice := out[d.ID]; twice {
				l.t.Fatalf("device %d is polled by %s and by %s", d.ID, other, id)
			}
			out[d.ID] = id
		}
	}
	return out
}

func TestEveryDeviceIsPolledByExactlyOneServer(t *testing.T) {
	l := newLab(t)
	const n = 600
	l.exec(`INSERT INTO devices (tenant_id, hostname, mgmt_ip) SELECT $1, 'd' || i, ('10.0.0.0'::inet + i) FROM generate_series(1, $2::int) i`, l.tenant, n)
	count := func(got map[int64]string) map[string]int {
		c := map[string]int{}
		for _, id := range got {
			c[id]++
		}
		return c
	}

	l.row("a/1", 0, false, "poller")
	if got := l.shares("a/1"); len(got) != n {
		t.Fatalf("a server on its own polls %d of %d devices", len(got), n)
	}
	l.row("b/1", 0, false, "poller")
	l.row("c/1", 0, false, "poller")
	l.row("web/1", 0, false, "alerting")
	three := l.shares("a/1", "b/1", "c/1", "web/1")
	if len(three) != n {
		t.Fatalf("%d of %d devices are polled", len(three), n)
	}
	for id, c := range count(three) {
		if id == "web/1" || c < n/3-60 || c > n/3+60 {
			t.Errorf("%s has %d of %d devices", id, c, n)
		}
	}

	// One goes, and only what it had moves.
	l.exec(`UPDATE cluster_nodes SET last_seen_at = now() - interval '1 minute' WHERE id = 'b/1'`)
	two := l.shares("a/1", "b/1", "c/1")
	if len(two) != n {
		t.Fatalf("with one server gone %d of %d devices are polled", len(two), n)
	}
	for d, id := range three {
		if id != "b/1" && two[d] != id {
			t.Fatalf("device %d moved from %s to %s, and neither had gone", d, id, two[d])
		}
	}
	// It comes back as another process and has the same devices.
	l.row("b/2", 0, false, "poller")
	for d, id := range l.shares("a/1", "b/2", "c/1") {
		if want := three[d]; id != want && !(id == "b/2" && want == "b/1") {
			t.Fatalf("after a restart device %d is with %s and not with %s", d, id, want)
		}
	}
	// Two that were given the same name still do not poll the same devices.
	l.row("b/3", 0, false, "poller")
	if got := l.shares("a/1", "b/2", "b/3", "c/1"); len(got) != n {
		t.Fatalf("with two servers of the same name %d of %d devices are polled", len(got), n)
	}

	// One that has lost its own network leaves its share to the others, and the last does not.
	l.exec(`DELETE FROM cluster_nodes WHERE id LIKE 'b/%'`)
	l.exec(`UPDATE devices SET last_polled = now()`)
	lost := []int64{one[int64](l, `SELECT min(id) FROM devices`)}
	if done, err := l.StepAside(l.ctx, "a/1", "why", time.Minute, lost); err != nil || !done {
		t.Fatal(done, err)
	}
	if got := l.shares("a/1", "c/1"); len(got) != 1 || got[lost[0]] != "c/1" {
		t.Fatalf("the device it lost is not looked at again at once by the other: %v", got)
	}
	l.exec(`UPDATE devices SET last_polled = NULL`)
	if done, err := l.StepAside(l.ctx, "c/1", "why", time.Minute, lost); err != nil || done {
		t.Fatal("the last server that polls stepped aside", done, err)
	}
	if c := count(l.shares("a/1", "c/1")); c["c/1"] != n {
		t.Fatalf("shares while one has stepped aside: %v", c)
	}
	// And if the one that is left goes, the other does it all the same.
	l.exec(`UPDATE cluster_nodes SET last_seen_at = now() - interval '1 minute' WHERE id = 'c/1'`)
	if got := l.shares("a/1"); len(got) != n {
		t.Fatalf("nobody polls: %d of %d", len(got), n)
	}
	// A server that is not alive in the eyes of the others does not poll on the side.
	if got := l.shares("nobody/1"); len(got) != 0 {
		t.Fatalf("an unknown server polls %d devices", len(got))
	}
}

func TestTwoServersDoNotStepAsideTogether(t *testing.T) {
	l := newLab(t)
	for i := range 15 {
		l.exec(`DELETE FROM cluster_nodes`)
		l.row("a/1", 0, false, "poller")
		l.row("b/1", 0, false, "poller")
		var wg sync.WaitGroup
		var did [2]bool
		for k, id := range []string{"a/1", "b/1"} {
			wg.Go(func() { did[k], _ = l.StepAside(l.ctx, id, "", time.Minute, nil) })
		}
		wg.Wait()
		if did[0] == did[1] {
			t.Fatalf("round %d: %v, want exactly one", i, did)
		}
	}
}

func TestWorkOfAServerThatIsGone(t *testing.T) {
	l := newLab(t)
	l.row("live/1", 0, false)
	l.row("lost/1", 2*time.Minute, false)
	l.row("stopped/1", 0, true)
	o := store.RecoverOptions{Push: 10 * time.Minute, Notify: time.Minute, Backup: 5 * time.Minute, Report: time.Hour}
	recover := func() store.Recovered {
		t.Helper()
		r, err := l.Recover(l.ctx, o)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}

	t.Run("discovery", func(t *testing.T) {
		add := func(name, by string, claims int, ago string) {
			l.exec(`INSERT INTO discovery_jobs (tenant_id, name, state, claimed_by, claims, started_at) VALUES ($1,$2,'running',$3,$4,now()-$5::interval)`, l.tenant, name, by, claims, ago)
		}
		add("live for hours", "live/1", 1, "9 hours")
		add("lost", "lost/1", 1, "3 minutes")
		add("lost three times", "lost/1", 3, "3 minutes")
		add("before the upgrade", "", 0, "2 hours")
		add("before the upgrade, recent", "", 0, "2 minutes")
		if r := recover(); r.Discovery != 2 || r.DiscoveryFailed != 1 {
			t.Errorf("%+v", r)
		}
		if got := one[string](l, `SELECT string_agg(name || '=' || state, ',' ORDER BY id) FROM discovery_jobs`); got != "live for hours=running,lost=pending,lost three times=failed,before the upgrade=pending,before the upgrade, recent=running" {
			t.Error(got)
		}
		// The one that lost the job has nothing more to say about it.
		j, err := l.ClaimNextDiscoveryJob(l.ctx, "live/1")
		if err != nil || j.Name != "lost" {
			t.Fatal(j.Name, err)
		}
		zombie := j
		zombie.ClaimedBy = "lost/1"
		_ = l.FinishDiscoveryJob(l.ctx, zombie, store.DiscoveryFailed, store.DiscoveryProgress{}, "zombie")
		if s := one[string](l, `SELECT state FROM discovery_jobs WHERE id = $1`, j.ID); s != "running" {
			t.Errorf("a server that had lost the job ended it: %s", s)
		}
		if err := l.FinishDiscoveryJob(l.ctx, j, store.DiscoveryDone, store.DiscoveryProgress{}, ""); err != nil {
			t.Fatal(err)
		}
		if s := one[string](l, `SELECT state FROM discovery_jobs WHERE id = $1`, j.ID); s != string(store.DiscoveryDone) {
			t.Errorf("the server working on it could not end it: %s", s)
		}
	})

	t.Run("backups", func(t *testing.T) {
		for i, by := range []string{"live/1", "lost/1", "stopped/1", "older/77"} {
			d := one[int64](l, `INSERT INTO devices (tenant_id, hostname, mgmt_ip) VALUES ($1, $2, ('10.9.0.0'::inet + $3::int)) RETURNING id`, l.tenant, by, i)
			l.exec(`INSERT INTO config_state (device_id, tenant_id, claimed_by, claimed_at) VALUES ($1,$2,$3,now() - interval '10 minutes')`, d, l.tenant, by)
		}
		if r := recover(); r.Backups != 3 {
			t.Errorf("%+v", r)
		}
		if got := one[string](l, `SELECT string_agg(claimed_by, ',') FROM config_state WHERE claimed_at IS NOT NULL`); got != "live/1" {
			t.Error(got)
		}
	})

	t.Run("changes", func(t *testing.T) {
		add := func(name, state, by, ago string) int64 {
			return one[int64](l, `INSERT INTO config_push_jobs (tenant_id, name, kind, body_enc, body_key_id, state, claimed_by, claimed_at) VALUES ($1,$2,'snippet','x','k',$3,$4,now()-$5::interval) RETURNING id`, l.tenant, name, state, by, ago)
		}
		add("live", "applying", "live/1", "3 hours")
		applying := add("lost, applying", "applying", "lost/1", "3 minutes")
		add("lost, planning", "planning", "lost/1", "3 minutes")
		add("stopped", "applying", "stopped/1", "1 minute")
		if r := recover(); r.Pushes != 2 {
			t.Errorf("%+v", r)
		}
		if got := one[string](l, `SELECT string_agg(name, ';' ORDER BY id) FROM config_push_jobs WHERE claimed_by IS NOT NULL`); got != "live;lost, applying" {
			t.Errorf("still claimed: %s", got)
		}
		// Only after as long as one device can take, for it may still be talking to one.
		l.exec(`UPDATE cluster_nodes SET last_seen_at = now() - interval '11 minutes' WHERE id = 'lost/1'`)
		if r := recover(); r.Pushes != 1 {
			t.Errorf("%+v", r)
		}
		l.exec(`UPDATE cluster_nodes SET last_seen_at = now() - interval '2 minutes' WHERE id = 'lost/1'`)

		dev := one[int64](l, `INSERT INTO devices (tenant_id, hostname, mgmt_ip) VALUES ($1, 'push', '10.8.0.1') RETURNING id`, l.tenant)
		task := one[int64](l, `INSERT INTO config_push_tasks (job_id, tenant_id, device_id, seq, hostname, platform, state) VALUES ($1,$2,$3,1,'push','x','planned') RETURNING id`, applying, l.tenant, dev)
		if err := l.StartPushTask(l.ctx, task, "lost/1", time.Hour); !errors.Is(err, store.ErrPushClaimLost) {
			t.Errorf("a server that has lost the job may begin on a device: %v", err)
		}
		l.exec(`UPDATE config_push_jobs SET claimed_by = 'live/1' WHERE id = $1`, applying)
		for range 2 { // the first answer may have been lost
			if err := l.StartPushTask(l.ctx, task, "live/1", time.Hour); err != nil {
				t.Errorf("the server that has the job may not begin: %v", err)
			}
		}
		if n, err := l.AbandonedPushTasks(l.ctx, applying, "lost/1", "why"); !errors.Is(err, store.ErrPushClaimLost) || n != 0 {
			t.Errorf("a server that has lost the job says what became of the devices of the one that has it: %d, %v", n, err)
		}
		if n, err := l.AbandonedPushTasks(l.ctx, applying, "live/1", "why"); err != nil || n != 1 {
			t.Error(n, err)
		}
		if s := one[string](l, `SELECT state || ' ' || reason FROM config_push_tasks WHERE id = $1`, task); s != "unverified why" {
			t.Error(s)
		}
		l.exec(`UPDATE config_push_tasks SET state = 'planned' WHERE id = $1`, task)
		l.exec(`UPDATE config_push_jobs SET state = 'cancelled' WHERE id = $1`, applying)
		if err := l.StartPushTask(l.ctx, task, "live/1", time.Hour); !errors.Is(err, store.ErrPushClaimLost) {
			t.Errorf("a device of a cancelled job may be begun on: %v", err)
		}

		// A server that was taken for gone while it was planning has nothing more to say.
		planning := one[int64](l, `SELECT id FROM config_push_jobs WHERE name = 'lost, planning'`)
		l.exec(`UPDATE config_push_jobs SET claimed_by = 'live/1' WHERE id = $1`, planning)
		l.exec(`UPDATE config_push_tasks SET job_id = $1, state = 'pending', reason = '' WHERE id = $2`, planning, task)
		plan := func(who string) map[string]error {
			ctx := store.WithPlanning(l.ctx, planning, who)
			return map[string]error{
				"plan":  l.SavePushTaskPlan(ctx, task, model.PushTaskPlanned, "", "none", store.StoredPlan{}, store.StoredPlan{}, who),
				"task":  l.FinishPushTask(ctx, store.PushTaskResult{TaskID: task, State: model.PushTaskPlanned, Reason: who}),
				"risk":  l.SetPushJobRisk(ctx, l.tenant, planning, model.RiskSafe),
				"state": l.SetPushJobState(ctx, l.tenant, planning, model.PushJobPlanned, ""),
			}
		}
		for what, err := range plan("lost/1") {
			if !errors.Is(err, store.ErrPushClaimLost) {
				t.Errorf("%s: a server that lost the job goes on planning it: %v", what, err)
			}
		}
		if err := l.FinishPushJob(store.WithPlanning(l.ctx, planning, "lost/1"), l.tenant, planning, model.PushJobFailed, ""); !errors.Is(err, store.ErrPushClaimLost) {
			t.Errorf("it ends it: %v", err)
		}
		if s := one[string](l, `SELECT j.state || ' ' || t.state || ' ' || t.reason FROM config_push_jobs j JOIN config_push_tasks t ON t.job_id = j.id WHERE j.id = $1`, planning); s != "planning pending " {
			t.Errorf("it left %q", s)
		}
		for _, what := range []string{"plan", "task", "risk", "state"} {
			if err := plan("live/1")[what]; err != nil && what != "state" && !errors.Is(err, store.ErrPushClaimLost) {
				t.Errorf("%s: %v", what, err)
			}
		}
		if s := one[string](l, `SELECT j.state || ' ' || t.state || ' ' || t.reason FROM config_push_jobs j JOIN config_push_tasks t ON t.job_id = j.id WHERE j.id = $1`, planning); s != "planned planned live/1" {
			t.Errorf("the server that has the job left %q", s)
		}
	})

	t.Run("a change cancelled after its server died", func(t *testing.T) {
		l.exec(`DELETE FROM config_push_jobs`)
		add := func(state string, by *string) int64 {
			return one[int64](l, `INSERT INTO config_push_jobs (tenant_id, name, kind, body_enc, body_key_id, state, claimed_by, claimed_at) VALUES ($1,'x','snippet','x','k',$2,$3,now()) RETURNING id`, l.tenant, state, by)
		}
		lost := "lost/1"
		applying, paused, planned := add("applying", &lost), add("paused", nil), add("planned", nil)
		for _, id := range []int64{applying, paused, planned} {
			if _, err := l.CancelPushJob(l.ctx, l.tenant, id); err != nil {
				t.Fatal(err)
			}
		}
		if s := one[string](l, `SELECT state || ' ' || claimed_by || ' ' || (finished_at IS NULL) FROM config_push_jobs WHERE id = $1`, applying); s != "cancelled lost/1 true" {
			t.Error(s)
		}
		claimed := func() (ids []int64) {
			jobs, err := l.ClaimPushEndings(l.ctx, 9, "live/1", time.Hour, false)
			if err != nil {
				t.Fatal(err)
			}
			for _, j := range jobs {
				ids = append(ids, j.ID)
			}
			return ids
		}
		if got := claimed(); len(got) != 1 || got[0] != paused {
			t.Errorf("claimed %v, want the paused one", got)
		}
		l.exec(`UPDATE cluster_nodes SET last_seen_at = now() - interval '11 minutes' WHERE id = 'lost/1'`)
		recover()
		if got := claimed(); len(got) != 1 || got[0] != applying {
			t.Errorf("claimed %v, want the one whose server died", got)
		}
		for _, id := range []int64{applying, paused} {
			if err := l.FinishPushJob(l.ctx, l.tenant, id, model.PushJobPartial, ""); err != nil {
				t.Fatal(err)
			}
		}
		if got := claimed(); len(got) != 0 {
			t.Errorf("claimed again: %v", got)
		}
		l.exec(`UPDATE cluster_nodes SET last_seen_at = now() - interval '2 minutes' WHERE id = 'lost/1'`)
	})

	t.Run("a change that is not this server's any more", func(t *testing.T) {
		l.exec(`DELETE FROM config_push_jobs`)
		job := one[int64](l, `INSERT INTO config_push_jobs (tenant_id, name, kind, body_enc, body_key_id, state, claimed_by, claimed_at) VALUES ($1,'x','snippet','x','k','applying','live/1',now()) RETURNING id`, l.tenant)
		l.exec(`INSERT INTO config_push_tasks (job_id, tenant_id, seq, hostname, state) VALUES ($1,$2,1,'a','applying'), ($1,$2,2,'b','planned')`, job, l.tenant)
		all := func() string {
			return one[string](l, `SELECT state || ' ' || COALESCE(claimed_by, '') || ' ' || (SELECT string_agg(state, ' ' ORDER BY seq) FROM config_push_tasks WHERE job_id = $1) FROM config_push_jobs WHERE id = $1`, job)
		}
		named := store.PushEnding{Name: func(map[model.PushTaskState]int) model.PushJobState { return model.PushJobPartial }}
		if _, err := l.PausePushJob(l.ctx, job, "lost/1"); !errors.Is(err, store.ErrPushClaimLost) {
			t.Errorf("paused by a server that has lost it: %v", err)
		}
		if _, err := l.SettlePushJob(l.ctx, job, "lost/1", named); !errors.Is(err, store.ErrPushClaimLost) {
			t.Errorf("ended by a server that has lost it: %v", err)
		}
		if _, err := l.SettlePushJob(l.ctx, job, "live/1", named); !errors.Is(err, store.ErrPushUnfinished) {
			t.Errorf("ended with a device left to change: %v", err)
		}
		if got := all(); got != "applying live/1 applying planned" {
			t.Errorf("they left %q", got)
		}
		task := one[int64](l, `SELECT id FROM config_push_tasks WHERE job_id = $1 AND seq = 2`, job)
		if err := l.FinishPushTask(l.ctx, store.PushTaskResult{TaskID: task, State: model.PushTaskBlocked}); !errors.Is(err, store.ErrPushClaimLost) {
			t.Errorf("a result for a device that was not begun on: %v", err)
		}
		if _, err := l.CancelPushJob(l.ctx, l.tenant, job); err != nil {
			t.Fatal(err)
		}
		if _, err := l.PausePushJob(l.ctx, job, "live/1"); !errors.Is(err, store.ErrPushClaimLost) {
			t.Errorf("a cancelled job was paused: %v", err)
		}
		if got := all(); got != "cancelled live/1 applying cancelled" {
			t.Errorf("after the cancellation: %q", got)
		}
		l.exec(`DELETE FROM config_push_jobs`)
	})

	t.Run("a plan that nobody can finish", func(t *testing.T) {
		add := func(by *string, ago string) {
			l.exec(`INSERT INTO config_push_jobs (tenant_id, name, kind, body_enc, body_key_id, state, claimed_by, claimed_at, requested_at) VALUES ($1,'x','snippet','x','k','planning',$2,now(),now()-$3::interval)`, l.tenant, by, ago)
		}
		live := "live/1"
		add(nil, "1 hour")
		add(nil, "1 minute")
		add(&live, "1 hour")
		l.row("push/1", 0, false, "push")
		if r := recover(); r.PlansGivenUp != 0 {
			t.Errorf("given up although there is a server that will take it: %+v", r)
		}
		// It is only being restarted, perhaps.
		l.exec(`UPDATE cluster_nodes SET stopped_at = now() - interval '14 minutes', last_seen_at = now() - interval '14 minutes' WHERE id = 'push/1'`)
		if r := recover(); r.PlansGivenUp != 0 {
			t.Errorf("given up minutes after the server that would take it was stopped: %+v", r)
		}
		l.exec(`UPDATE cluster_nodes SET last_seen_at = now() - interval '16 minutes' WHERE id = 'push/1'`)
		if r := recover(); r.PlansGivenUp != 1 {
			t.Errorf("%+v", r)
		}
		if got := one[string](l, `SELECT string_agg(state, ' ' ORDER BY id) FROM config_push_jobs`); got != "failed planning planning" {
			t.Error(got)
		}
		l.exec(`DELETE FROM cluster_nodes WHERE id = 'push/1'`)
		l.exec(`DELETE FROM config_push_jobs`)
	})

	t.Run("a pause after the first devices", func(t *testing.T) {
		job := one[int64](l, `INSERT INTO config_push_jobs (tenant_id, name, kind, body_enc, body_key_id, state, claimed_by, claimed_at) VALUES ($1,'canary','snippet','x','k','applying','live/1',now()) RETURNING id`, l.tenant)
		due := func() bool {
			n, passed, err := l.PushCanary(l.ctx, job)
			if err != nil {
				t.Fatal(err)
			}
			return !passed && n >= 1
		}
		if due() {
			t.Error("before anything was sent")
		}
		dev := one[int64](l, `SELECT id FROM devices WHERE hostname = 'push'`)
		l.exec(`INSERT INTO config_push_tasks (job_id, tenant_id, device_id, seq, hostname, platform, state) VALUES ($1,$2,$3,1,'push','x','applied')`, job, l.tenant, dev)
		if !due() {
			t.Error("not after the first device")
		}
		l.exec(`UPDATE config_push_jobs SET state = 'paused' WHERE id = $1`, job)
		if err := l.ApprovePushJob(l.ctx, l.tenant, job, "asha", "live/1"); err != nil {
			t.Fatal(err)
		}
		if due() {
			t.Error("again, although somebody let it go on")
		}
		l.exec(`DELETE FROM config_push_jobs`)
	})

	t.Run("notifications", func(t *testing.T) {
		ch := one[int64](l, `INSERT INTO notify_channels (tenant_id, name, kind, enabled) VALUES ($1, 'c' || random(), 'webhook', true) RETURNING id`, l.tenant)
		l.exec(`INSERT INTO notify_outbox (tenant_id, channel_id, kind, payload) SELECT $1, $2, 'test', '{}' FROM generate_series(1, 3)`, l.tenant, ch)
		items, err := l.ClaimDue(l.ctx, l.tenant, ch, 9, "live/1")
		if err != nil || len(items) != 3 {
			t.Fatal(len(items), err)
		}
		ids := []int64{items[0].ID, items[1].ID, items[2].ID}
		l.exec(`UPDATE notify_outbox SET claimed_at = now() - interval '10 minutes'`)
		if n, err := l.ReleaseStaleClaims(l.ctx, l.tenant, 5*time.Minute, "other/1", nil); err != nil || n != 0 {
			t.Errorf("a server that is there and slow has %d of its messages given to another: %v", n, err)
		}
		// One of them is somebody else's by now.
		l.exec(`UPDATE notify_outbox SET claimed_by = 'other/1' WHERE id = $1`, ids[0])
		kept, err := l.KeepClaims(l.ctx, ids, "live/1")
		if _, still := kept[ids[0]]; err != nil || len(kept) != 2 || still {
			t.Error(kept, err)
		}
		if err := errors.Join(l.MarkRetry(l.ctx, "live/1", ids[:2], time.Now(), "why"),
			l.MarkTerminal(l.ctx, "live/1", []int64{ids[0], ids[2]}, model.OutboxFailed, "why")); err != nil {
			t.Fatal(err)
		}
		if s := one[string](l, `SELECT string_agg(state || ':' || claimed_by, ' ' ORDER BY id) FROM notify_outbox`); s != "pending:other/1 pending: failed:" {
			t.Error(s)
		}
		l.exec(`DELETE FROM notify_channels WHERE id = $1`, ch)
	})

	t.Run("reports", func(t *testing.T) {
		def := one[int64](l, `INSERT INTO report_defs (tenant_id, name, kind, schedule, next_run_at) VALUES ($1,'monthly','availability','monthly', now() + interval '20 days') RETURNING id`, l.tenant)
		add := func(node, trigger string, def *int64, ago string) {
			l.exec(`INSERT INTO report_runs (tenant_id, def_id, name, kind, period_start, period_end, state, trigger, node, started_at)
				VALUES ($1,$2,'r','availability',now()-interval '1 day',now(),'running',$3,$4,now()-$5::interval)`, l.tenant, def, trigger, node, ago)
		}
		due := func() bool { return one[bool](l, `SELECT next_run_at <= now() FROM report_defs WHERE id = $1`, def) }
		add("live/1", "manual", nil, "5 minutes")
		add("lost/1", "manual", nil, "5 minutes")
		add("live/1", "manual", nil, "2 hours")
		if r := recover(); r.Reports != 2 || due() {
			t.Errorf("%+v, due %v", r, due())
		}
		add("lost/1", "schedule", &def, "5 minutes")
		if r := recover(); r.Reports != 1 || !due() {
			t.Errorf("a scheduled report is not run again: %+v", r)
		}
		l.exec(`UPDATE report_defs SET next_run_at = now() + interval '20 days'`)
		add("lost/1", "schedule", &def, "3 minutes")
		if r := recover(); r.Reports != 1 || due() {
			t.Errorf("a report that keeps failing is run again and again: %+v", r)
		}

		// Several are due at once, and the server that takes them stops after the first.
		l.exec(`DELETE FROM report_runs`)
		l.exec(`DELETE FROM report_defs`)
		l.exec(`INSERT INTO report_defs (tenant_id, name, kind, schedule, next_run_at) SELECT $1, 'r' || i, 'inventory', 'monthly', now() - interval '1 minute' FROM generate_series(1, 3) i`, l.tenant)
		def1, run, found, err := l.StartDueReport(l.ctx, time.Now().UTC(), "lost/1")
		if err != nil || !found || run == nil || run.ID == 0 || def1.Name != "r1" {
			t.Fatal(def1.Name, run, found, err)
		}
		if n := one[int](l, `SELECT count(*) FROM report_defs WHERE next_run_at <= now()`); n != 2 {
			t.Errorf("%d reports are still due, want 2", n)
		}
		if r := recover(); r.Reports != 1 {
			t.Errorf("%+v", r)
		}
		names := map[string]bool{}
		for range 9 {
			d, run, found, err := l.StartDueReport(l.ctx, time.Now().UTC(), "live/1")
			if err != nil {
				t.Fatal(err)
			}
			if !found {
				break
			}
			if run == nil || names[d.Name] {
				t.Errorf("%s: %v", d.Name, run)
			}
			names[d.Name] = true
		}
		if len(names) != 3 {
			t.Errorf("run: %v, want all three", names)
		}
		// One whose last run is not over is left out, and is no longer due.
		l.exec(`UPDATE report_defs SET next_run_at = now() - interval '1 minute' WHERE name = 'r1'`)
		if _, run, found, err := l.StartDueReport(l.ctx, time.Now().UTC(), "live/1"); err != nil || !found || run != nil {
			t.Error(run, found, err)
		}
		if _, _, found, _ := l.StartDueReport(l.ctx, time.Now().UTC(), "live/1"); found {
			t.Error("it is still due")
		}
		l.exec(`DELETE FROM report_runs`)
	})

	if r := recover(); r.Any() {
		t.Errorf("work is taken back twice: %+v", r)
	}
}

type told struct {
	mu      sync.Mutex
	what    []string
	fail    error
	notices []store.NodeNotice
}

func (a *told) AnnounceNode(_ context.Context, channel string, n store.NodeNotice) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.fail != nil {
		return a.fail
	}
	a.notices = append(a.notices, n)
	word := "lost"
	if n.Back {
		word = "back"
	}
	a.what = append(a.what, channel+":"+n.Name+":"+word)
	return nil
}

func TestALostServerIsAnnouncedOnce(t *testing.T) {
	l := newLab(t)
	a := &told{}
	k := &Keeper{Store: l.Store, Channel: "ops", Announce: a, Log: quiet}
	expect := func(when, want string) {
		t.Helper()
		k.Once(l.ctx)
		k.Once(l.ctx)
		if got := strings.Join(a.what, " "); got != want {
			t.Errorf("%s: %q, want %q", when, got, want)
		}
	}
	l.row("a/1", 0, false)
	l.row("b/1", 0, false)
	l.row("c/1", 0, true)
	expect("all is well", "")
	l.exec(`UPDATE cluster_nodes SET last_seen_at = now() - interval '1 minute' WHERE id = 'b/1'`)
	expect("b is lost", "ops:b:lost")
	l.exec(`UPDATE cluster_nodes SET last_seen_at = now() WHERE id = 'b/1'`)
	expect("b was only away", "ops:b:lost ops:b:back")
	l.exec(`UPDATE cluster_nodes SET last_seen_at = now() - interval '1 minute' WHERE id = 'b/1'`)
	expect("b is lost again", "ops:b:lost ops:b:back ops:b:lost")
	l.exec(`INSERT INTO cluster_nodes (id, name, dead_after) VALUES ('b/2', 'b', '20 seconds')`)
	expect("b has been started again", "ops:b:lost ops:b:back ops:b:lost ops:b:back")
	// Killed and started again before anybody noticed.
	l.exec(`UPDATE cluster_nodes SET last_seen_at = now() - interval '1 minute' WHERE id = 'a/1'`)
	l.exec(`INSERT INTO cluster_nodes (id, name, dead_after) VALUES ('a/2', 'a', '20 seconds')`)
	expect("a restart", "ops:b:lost ops:b:back ops:b:lost ops:b:back")

	l.exec(`UPDATE cluster_nodes SET last_seen_at = now() - interval '8 days'`)
	k.Once(l.ctx)
	if n := one[int](l, `SELECT count(*) FROM cluster_nodes`); n != 0 {
		t.Errorf("%d servers of last week are still listed", n)
	}
}

func TestTheAuditLogTellsOfServers(t *testing.T) {
	l := newLab(t)
	l.exec(`DELETE FROM audit_log`)
	a := &told{}
	k := &Keeper{Store: l.Store, Channel: "ops", Announce: a, Log: quiet}
	entry := func(action, name string) (n int, detail map[string]any) {
		t.Helper()
		if err := l.Pool().QueryRow(l.ctx, `SELECT count(*), COALESCE((array_agg(detail))[1], '{}') FROM audit_log
			WHERE action = $1 AND object_kind = 'server' AND object_id = $2 AND actor = 'system' AND tenant_id = $3`,
			action, name, l.tenant).Scan(&n, &detail); err != nil {
			t.Fatal(err)
		}
		return n, detail
	}
	l.join("a", "poller")
	l.join("b", "poller", "notify", "syslog")
	if n, d := entry(model.AuditServerStart, "b"); n != 1 || fmt.Sprint(d["work"]) != "[poller notify syslog]" {
		t.Errorf("%d entries about b joining: %v", n, d)
	}
	l.exec(`UPDATE cluster_nodes SET last_seen_at = now() - interval '1 minute', dead_after = '10 seconds' WHERE name = 'b'`)
	l.exec(`UPDATE cluster_nodes SET dead_after = '1 hour' WHERE name = 'a'`)
	k.Once(l.ctx)
	k.Once(l.ctx)
	n, d := entry(model.AuditServerLost, "b")
	if n != 1 || fmt.Sprint(d["done_by_nobody"]) != "[notify syslog]" || fmt.Sprint(d["devices_not_heard"]) != "[syslog]" {
		t.Errorf("%d entries about b being lost: %v", n, d)
	}
	if len(a.notices) != 1 || fmt.Sprint(a.notices[0].Roles, a.notices[0].Running) != "[poller notify syslog] [poller]" {
		t.Errorf("what is announced does not say what it did: %+v", a.notices)
	}
	l.exec(`UPDATE cluster_nodes SET last_seen_at = now() WHERE name = 'b'`)
	k.Once(l.ctx)
	k.Once(l.ctx)
	if n, _ := entry(model.AuditServerBack, "b"); n != 1 {
		t.Errorf("%d entries about b being back", n)
	}
}

func TestFingerprintsReachTheOthers(t *testing.T) {
	l := newLab(t)
	for name, print := range map[string]string{"a": "1", "b": "2"} {
		cfg := DefaultConfig()
		cfg.NodeName = name
		if _, err := Join(l.ctx, l.open(), cfg, Info{Roles: []string{"poller", "alerting"},
			Fingerprints: map[string]string{"drivers": print}}, quiet); err != nil {
			t.Fatal(err)
		}
	}
	nodes, err := l.ListNodes(l.ctx, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, p := range Problems(nodes, nil) {
		found = found || strings.HasPrefix(p.Text, "The device drivers are not the same on a as on b.")
	}
	if !found {
		t.Errorf("nobody notices: %+v", Problems(nodes, nil))
	}
}

func TestAServerThatWasStartedAgainCountsOnce(t *testing.T) {
	l := newLab(t)
	l.exec(`INSERT INTO cluster_nodes (id, name, dead_after, last_seen_at, started_at, roles) VALUES
		('a/1', 'a', '20 seconds', now() - interval '3 seconds', now() - interval '1 hour', '{notify}'),
		('a/2', 'a', '20 seconds', now(), now() - interval '1 second', '{poller}'),
		('b/1', 'b', '20 seconds', now(), now() - interval '1 hour', '{poller}'),
		('b/2', 'b', '20 seconds', now(), now() - interval '1 minute', '{poller}')`)
	nodes, err := l.RunningNodes(l.ctx)
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, n := range nodes {
		ids = append(ids, n.ID)
	}
	// Two that both go on reporting are two servers under one name.
	if got := strings.Join(ids, " "); got != "a/2 b/2 b/1" {
		t.Errorf("running: %s", got)
	}
}

func TestUnlock(t *testing.T) {
	l := newLab(t)
	dir := t.TempDir()
	key := func(n string) string { return filepath.Join(dir, n) }
	unlock := func(file, session string, newKey bool) (Secrets, error) {
		return Unlock(l.ctx, l.Store, key(file), session, newKey, quiet)
	}
	copyKey := func(from, to string) {
		b, err := os.ReadFile(key(from))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(key(to), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// An installation from before sessions were kept in the database.
	const legacy = "a-secret-from-before-that-is-long-enough"
	if err := os.WriteFile(key("one.session"), []byte(legacy+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	first, err := unlock("one", "", false)
	if err != nil || first.Session != legacy {
		t.Fatal(first.Session, err)
	}
	if n := one[int](l, `SELECT count(*) FROM cluster_secrets WHERE position($1::bytea in secret_enc) > 0`, []byte(legacy)); n != 0 {
		t.Error("the session secret is in the database in clear")
	}

	// A second server without the key file, and one with another.
	if _, err := unlock("two", "", false); err == nil || !strings.Contains(err.Error(), "no key file") {
		t.Errorf("a server without the key started: %v", err)
	}
	if _, err := os.Stat(key("two")); !os.IsNotExist(err) {
		t.Error("it left a key file of its own behind")
	}
	if err := os.WriteFile(key("other"), []byte(strings.Repeat("ab", 32)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := unlock("other", "", false); err == nil || !strings.Contains(err.Error(), first.KeyID) {
		t.Errorf("a server with another key started: %v", err)
	}
	copyKey("one", "two")
	second, err := unlock("two", "", false)
	if err != nil || second.Session != legacy || second.KeyID != first.KeyID {
		t.Error("a second server with the same key does not share the session secret", err)
	}
	if s, err := unlock("two", "set by hand, and long enough for a secret", false); err != nil || s.Session == legacy {
		t.Error("what is in the configuration does not come first", err)
	}

	// The key is lost.
	masking, err := l.RedactionKey(l.ctx, l.tenant, first.Vault)
	if err != nil {
		t.Fatal(err)
	}
	newKeys := func() int {
		return one[int](l, `SELECT count(*) FROM audit_log WHERE action = 'credential.new_key'
			AND detail->>'previous_key' = $1 AND detail->>'host' <> ''`, first.KeyID)
	}
	if _, err := unlock("one", "", true); err != nil || newKeys() != 0 {
		t.Errorf("asking for a new key and having the old one was recorded as a new one: %v", err)
	}
	third, err := unlock("other", "", true)
	if err != nil || third.KeyID == first.KeyID || third.Session == legacy || len(third.Session) < 32 {
		t.Error("a new key is not accepted when it is asked for", err)
	}
	if n := newKeys(); n != 1 {
		t.Errorf("%d entries in the audit log for the new key, want 1", n)
	}
	if _, err := unlock("other", "", false); err != nil {
		t.Error("nor afterwards", err)
	}

	if k, err := l.RedactionKey(l.ctx, l.tenant, third.Vault); err != nil || string(k) == string(masking) {
		t.Error("secrets cannot be masked with the new key", err)
	}

	// From before keys were recorded: what is sealed says which one it is.
	l.exec(`DELETE FROM cluster_secrets`)
	l.exec(`DELETE FROM config_redaction_keys`)
	l.exec(`INSERT INTO credentials (tenant_id, name, kind, secret_enc, key_id) VALUES ($1, 'c', 'snmp_v2c', '\x00', $2)`, l.tenant, first.KeyID)
	if _, err := unlock("fresh", "", false); err == nil {
		t.Error("a new key was made although there are credentials under another")
	}
	if _, err := unlock("other", "", false); err == nil {
		t.Error("a key was accepted that the stored credentials were not sealed with")
	}
	if _, err := unlock("one", "", false); err != nil {
		t.Error(err)
	}
	// Or the key that is here, if anything is: more may be left from one lost long ago.
	l.exec(`DELETE FROM cluster_secrets`)
	l.exec(`INSERT INTO credentials (tenant_id, name, kind, secret_enc, key_id) SELECT $1, 'old' || i, 'snmp_v2c', '\x00', 'local:gone' FROM generate_series(1, 5) i`, l.tenant)
	if _, err := unlock("one", "", false); err != nil {
		t.Error("the key in use is outvoted by one that is lost:", err)
	}
}

func TestAClockThatIsYearsOff(t *testing.T) {
	l := newLab(t)
	n := l.join("a")
	n.me.ClockOffset = -50 * 365 * 24 * time.Hour
	if err := n.beat(l.ctx); err != nil {
		t.Fatal(err)
	}
}

func TestNobodyIsJudgedRightAfterTheDatabaseIsBack(t *testing.T) {
	l := newLab(t)
	l.row("b/1", time.Minute, false) // as everybody is then
	a := &told{}
	k := &Keeper{Store: l.Store, Channel: "ops", Announce: a, Log: quiet, Every: 10 * time.Millisecond, Settle: 300 * time.Millisecond}
	ctx, stop := context.WithTimeout(l.ctx, 700*time.Millisecond)
	defer stop()
	go func() {
		time.Sleep(100 * time.Millisecond)
		_, _ = l.Pool().Exec(l.ctx, `UPDATE cluster_nodes SET last_seen_at = now()`)
	}()
	k.Run(ctx)
	if len(a.what) != 0 {
		t.Errorf("told %v about a server that is there", a.what)
	}
}

func TestServersStartedTogetherOnAnEmptyDatabase(t *testing.T) {
	if os.Getenv("VANTAGE_TEST_DATABASE_URL") == "" {
		t.Skip("VANTAGE_TEST_DATABASE_URL is not set")
	}
	name := fmt.Sprintf("cluster_empty_%d", time.Now().UnixNano())
	if err := admin(`CREATE DATABASE ` + name); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = admin(`DROP DATABASE IF EXISTS ` + name + ` WITH (FORCE)`) })
	dsn := dsnOf(name)
	dir := t.TempDir()
	ctx := context.Background()
	errs := make([]error, 4)
	keys := make([]Secrets, 4)
	var wg sync.WaitGroup
	for i := range errs {
		wg.Go(func() {
			st, err := store.Open(ctx, dsn, quiet)
			if err != nil {
				errs[i] = err
				return
			}
			defer st.Close()
			if errs[i] = st.Migrate(ctx); errs[i] != nil {
				return
			}
			keys[i], errs[i] = Unlock(ctx, st, filepath.Join(dir, fmt.Sprint(i)), "", false, quiet)
		})
	}
	wg.Wait()
	settled := 0
	for i, err := range errs {
		switch {
		case err == nil:
			settled++
			if len(keys[i].Session) < 32 {
				t.Error("no session secret")
			}
		case !strings.Contains(err.Error(), "no key file"):
			t.Errorf("server %d: %v", i, err)
		}
	}
	if settled != 1 {
		t.Errorf("%d servers settled on a key of their own, want one", settled)
	}
}

func TestConnectionsToADatabaseThatIsGone(t *testing.T) {
	l := newLab(t)
	hung := make(chan error, 1)
	go func() { _, err := l.Pool().Exec(l.ctx, `SELECT pg_sleep(60)`); hung <- err }()
	eventually(t, 3*time.Second, "the query runs", func() bool {
		return one[int](l, `SELECT count(*) FROM pg_stat_activity WHERE query LIKE 'SELECT pg_sleep%' AND state = 'active' AND datname = current_database()`) == 1
	})
	if n := l.DropConnections(); n < 1 {
		t.Fatal("no connections known")
	}
	select {
	case err := <-hung:
		if !store.Broken(err) {
			t.Errorf("got %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("a query to a database that is gone goes on waiting")
	}
	if !l.Reachable(l.ctx) {
		t.Error("connections that were closed are still handed out")
	}

	// The heartbeat finds out by itself.
	n := l.join("a")
	st := n.st
	before := one[int](l, `SELECT count(*) FROM cluster_nodes`)
	n.database = "10.0.0.1:5432 another time"
	if _, err := st.Pool().Exec(l.ctx, `SELECT 1`); err != nil || before != 1 {
		t.Fatal(before, err)
	}
	if err := n.beat(l.ctx); err != nil {
		t.Fatal(err)
	}
	if n.database == "10.0.0.1:5432 another time" || n.database == "" {
		t.Errorf("the database is still thought to be %q", n.database)
	}
}

func TestReady(t *testing.T) {
	l := newLab(t)
	n := l.join("a", "poller")
	if ok, why := n.Ready(); !ok {
		t.Fatal(why)
	}
	n.last = time.Now().Add(-2 * time.Second)
	if ok, _ := n.Ready(); ok {
		t.Error("ready without the database")
	}
	_ = n.beat(l.ctx)
	n.Drain()
	if ok, why := n.Ready(); ok || why != "shutting down" {
		t.Error("ready while stopping", why)
	}
	nodes, err := l.ListNodes(l.ctx, time.Hour)
	if err != nil || len(nodes) != 1 || !nodes[0].Alive || len(nodes[0].Roles) != 0 {
		t.Errorf("a server that is stopping keeps its work: %+v, %v", nodes, err)
	}
	n.Leave()
	if nodes, _ = l.ListNodes(l.ctx, time.Hour); nodes[0].Alive || nodes[0].StoppedAt == nil {
		t.Error("a server that has stopped is alive")
	}
	if nodes[0].ClockOffset.Abs() > 2*time.Second {
		t.Errorf("the clock of this computer is %s off itself", nodes[0].ClockOffset)
	}
}
