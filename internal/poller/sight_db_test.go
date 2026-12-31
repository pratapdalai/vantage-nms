package poller

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"net/url"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/pratapdalai/vantage-nms/internal/config"
	"github.com/pratapdalai/vantage-nms/internal/icmpx"
	"github.com/pratapdalai/vantage-nms/internal/model"
	"github.com/pratapdalai/vantage-nms/internal/snmpx"
	"github.com/pratapdalai/vantage-nms/internal/store"
)

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

// site is two servers on a database of its own and a number of devices, with a say in which
// server sees which of them.
type site struct {
	t    *testing.T
	ctx  context.Context
	st   *store.Store
	conn *pgx.Conn
	mu   sync.Mutex
	sees map[string]bool // whether a server sees anything
	down map[int64]bool  // devices that are down for everybody
	node map[string]*Poller

	asked int                                 // how often a device was only tried
	polls func(context.Context, model.Device) // called for each poll, if set
	tries func(context.Context)               // called for each try, if set
}

// answers is whether a device answers a server.
func (s *site) answers(node string, d model.Device) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sees[node] && !s.down[d.ID]
}

func newSite(t *testing.T, devices int) *site {
	t.Helper()
	dsn := os.Getenv("VANTAGE_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("VANTAGE_TEST_DATABASE_URL is not set")
	}
	ctx := context.Background()
	admin, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	name := fmt.Sprintf("poller_%d", time.Now().UnixNano())
	if _, err := admin.Exec(ctx, `CREATE DATABASE `+name); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = admin.Exec(ctx, `DROP DATABASE IF EXISTS `+name+` WITH (FORCE)`)
		_ = admin.Close(ctx)
	})
	u, _ := url.Parse(dsn)
	u.Path = "/" + name
	s := &site{t: t, ctx: ctx, sees: map[string]bool{"a/1": true, "b/1": true}, down: map[int64]bool{}, node: map[string]*Poller{}}
	if s.st, err = store.Open(ctx, u.String(), quiet); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.st.Close)
	if err := s.st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if err := s.st.EnsureMetricPartitions(ctx, 1); err != nil {
		t.Fatal(err)
	}
	if s.conn, err = pgx.Connect(ctx, u.String()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.conn.Close(ctx) })
	tenant, err := s.st.DefaultTenantID(ctx)
	if err != nil {
		t.Fatal(err)
	}
	s.exec(`INSERT INTO devices (tenant_id, hostname, mgmt_ip, status, last_seen) SELECT $1, 'd' || i, '10.0.0.0'::inet + i, 'up', now() - interval '1 day' FROM generate_series(1, $2::int) i`, tenant, devices)
	for id := range s.sees {
		s.exec(`INSERT INTO cluster_nodes (id, name, roles, dead_after) VALUES ($1, left($1, 1), '{poller}', '1 hour')`, id)
		p := New(s.st, nil, nil, icmpx.New(icmpx.Options{}), config.PollerConfig{Workers: 4, BatchSize: 500, Timeout: 10 * time.Second, Interval: time.Minute}, quiet)
		p.SetNode(id)
		p.reach = func(ctx context.Context, d model.Device) (bool, error) {
			s.mu.Lock()
			s.asked++
			s.mu.Unlock()
			if s.tries != nil {
				s.tries(ctx)
			}
			return s.answers(id, d), nil
		}
		p.measure = func(ctx context.Context, d model.Device) (reading, error) {
			if s.polls != nil {
				s.polls(ctx, d)
			}
			r := reading{dev: d, status: model.StatusDown}
			v := 0.0
			if s.answers(id, d) {
				r.status, v = model.StatusUp, 1
			}
			r.samples = []model.Sample{{Time: time.Now(), TenantID: d.TenantID, DeviceID: d.ID, Metric: model.MetricICMPReachable, Value: v}}
			return r, nil
		}
		s.node[id] = p
	}
	return s
}

func (s *site) exec(sql string, args ...any) {
	s.t.Helper()
	if _, err := s.conn.Exec(s.ctx, sql, args...); err != nil {
		s.t.Fatal(err)
	}
}

func (s *site) count(sql string) (n int) {
	s.t.Helper()
	if err := s.conn.QueryRow(s.ctx, sql).Scan(&n); err != nil {
		s.t.Fatal(err)
	}
	return n
}

func (s *site) down0() int { return s.count(`SELECT count(*) FROM devices WHERE status = 'down'`) }
func (s *site) aside(id string) bool {
	return s.count(`SELECT count(*) FROM cluster_nodes WHERE polling_off_until > now() AND id = '`+id+`'`) == 1
}

// noneDown fails if a device is, or was at any time, said to be down.
func (s *site) noneDown(when string) {
	s.t.Helper()
	if n := s.down0(); n != 0 {
		s.t.Fatalf("%s: %d devices are said to be down", when, n)
	}
	if n := s.count(`SELECT count(*) FROM metrics WHERE value = 0`); n != 0 {
		s.t.Fatalf("%s: %d samples say that a device could not be reached", when, n)
	}
}

// due makes some or all devices due.
func (s *site) due(where string) {
	s.exec(`UPDATE devices SET last_polled = NULL WHERE ` + where)
}

func TestAServerThatIsCutOffDoesNotReportDevicesDown(t *testing.T) {
	s := newSite(t, 40)
	a, b := s.node["a/1"], s.node["b/1"]
	a.runCycle(s.ctx)
	b.runCycle(s.ctx)
	if n := s.count(`SELECT count(*) FROM devices WHERE last_polled IS NULL`); n != 0 {
		t.Fatalf("%d devices were not polled", n)
	}

	s.sees["a/1"] = false
	s.due(`TRUE`)
	a.runCycle(s.ctx)
	if !s.aside("a/1") {
		t.Fatal("it does not step aside")
	}
	b.runCycle(s.ctx)
	if n := s.down0(); n != 0 {
		t.Fatalf("%d devices are said to be down", n)
	}
	if n := s.count(`SELECT count(*) FROM metrics WHERE value = 0`); n != 0 {
		t.Fatalf("%d samples say that a device could not be reached", n)
	}
	if n := s.count(`SELECT count(*) FROM devices WHERE last_polled IS NULL`); n != 0 {
		t.Fatalf("the other server left %d devices alone", n)
	}

	// The time is up, and it is still cut off.
	s.exec(`UPDATE cluster_nodes SET polling_off_until = now()`)
	s.due(`TRUE`)
	a.runCycle(s.ctx)
	if !s.aside("a/1") {
		t.Fatal("it went back to polling without being able to see anything")
	}
	b.runCycle(s.ctx)
	if n := s.count(`SELECT count(*) FROM metrics WHERE value = 0`) + s.down0(); n != 0 {
		t.Fatal("the second time it did report devices down")
	}

	// Its network is back.
	s.sees["a/1"] = true
	s.exec(`UPDATE cluster_nodes SET polling_off_until = now()`)
	s.due(`TRUE`)
	a.runCycle(s.ctx)
	if n := s.count(`SELECT count(*) FROM devices WHERE last_polled IS NOT NULL`); n < 10 || s.aside("a/1") {
		t.Fatalf("it polls %d devices after it is back", n)
	}
}

func TestDevicesThatAreLostFewAtATime(t *testing.T) {
	s := newSite(t, 60)
	a, b := s.node["a/1"], s.node["b/1"]
	a.runCycle(s.ctx)
	b.runCycle(s.ctx)
	s.sees["a/1"] = false
	stepped := false
	for i := range 30 {
		s.due(fmt.Sprintf(`id %% 30 = %d`, i))
		a.runCycle(s.ctx)
		// B sees them, and nobody may have been told otherwise in the meantime.
		s.noneDown(fmt.Sprintf("cycle %d", i+1))
		stepped = stepped || s.aside("a/1")
		b.runCycle(s.ctx)
	}
	if !stepped {
		t.Fatal("it never steps aside")
	}
	if n := s.count(`SELECT count(*) FROM devices WHERE last_polled IS NULL`); n != 0 {
		t.Fatalf("%d devices were left alone", n)
	}
	s.noneDown("in the end")
}

// Most of a large share is not due, so what one cycle loses is a small part of it, and there
// are more of them than are polled at once.
func TestALongCycleOfAServerThatIsCutOff(t *testing.T) {
	s := newSite(t, 200)
	a, b := s.node["a/1"], s.node["b/1"]
	a.runCycle(s.ctx)
	b.runCycle(s.ctx)
	s.sees["a/1"] = false
	s.due(`id % 3 = 0`)
	want := s.count(`SELECT count(*) FROM devices WHERE last_polled IS NULL`)

	var polled atomic.Int64
	s.polls = func(context.Context, model.Device) { polled.Add(1); time.Sleep(20 * time.Millisecond) }
	s.tries = func(context.Context) { time.Sleep(60 * time.Millisecond) }
	a.runCycle(s.ctx)
	s.noneDown("after the cycle")
	if !s.aside("a/1") {
		t.Fatal("it does not step aside")
	}
	// What it had not come to yet, and what it had lost, is all left to the other one.
	if n := s.count(`SELECT count(*) FROM devices WHERE last_polled IS NULL`); n != want {
		t.Fatalf("%d devices are due, want %d", n, want)
	}
	s.polls, s.tries = nil, nil
	b.runCycle(s.ctx)
	s.noneDown("after the other server's cycle")
	if n := s.count(`SELECT count(*) FROM devices WHERE last_polled IS NULL`); n != 0 {
		t.Fatalf("the other server left %d devices alone", n)
	}
}

func TestDevicesThatReallyAreDown(t *testing.T) {
	s := newSite(t, 40)
	a, b := s.node["a/1"], s.node["b/1"]
	a.runCycle(s.ctx)
	b.runCycle(s.ctx)

	// A few: said at the end of the cycle.
	s.down[1], s.down[2] = true, true
	s.due(`TRUE`)
	a.runCycle(s.ctx)
	b.runCycle(s.ctx)
	if n := s.down0(); n != 2 || s.aside("a/1") || s.aside("b/1") {
		t.Fatalf("%d devices are down, want 2", n)
	}
	// And again, when nothing else is due.
	s.due(`id < 3`)
	a.runCycle(s.ctx)
	b.runCycle(s.ctx)
	if n := s.count(`SELECT count(*) FROM metrics WHERE value = 0`); n != 4 {
		t.Fatalf("%d samples say that a device could not be reached, want 4", n)
	}

	// All of them, and the last server that is left says so.
	for i := range int64(40) {
		s.down[i+1] = true
	}
	s.due(`TRUE`)
	for range 3 {
		a.runCycle(s.ctx)
		b.runCycle(s.ctx)
	}
	if n := s.down0(); n != 40 {
		t.Fatalf("%d devices are down, want 40", n)
	}
	// And whoever stepped aside does not go on doing so.
	for range 3 {
		s.exec(`UPDATE cluster_nodes SET polling_off_until = NULL`)
		s.due(`TRUE`)
		a.runCycle(s.ctx)
		b.runCycle(s.ctx)
	}
	if s.aside("a/1") || s.aside("b/1") {
		t.Fatal("a site that is down has the servers step aside for ever")
	}

	// On its own a server has nobody to leave it to, and says it at once.
	s.down = map[int64]bool{}
	s.due(`TRUE`)
	a.runCycle(s.ctx)
	b.runCycle(s.ctx)
	s.exec(`DELETE FROM cluster_nodes WHERE id = 'b/1'`)
	s.sees["a/1"] = false
	s.due(`TRUE`)
	a.runCycle(s.ctx)
	if n := s.down0(); n != 40 {
		t.Fatalf("%d devices are down, want 40", n)
	}
	// Until another one is there.
	s.exec(`INSERT INTO cluster_nodes (id, name, roles, dead_after) VALUES ('b/1', 'b', '{poller}', '1 hour')`)
	a.runCycle(s.ctx)
	if !s.aside("a/1") {
		t.Fatal("it does not step aside once there is somebody to leave it to")
	}
	b.runCycle(s.ctx)
	if n := s.down0(); n != 0 {
		t.Fatalf("%d devices are still said to be down", n)
	}
}

// waitDown waits until so many devices are stored as down, in the middle of a cycle.
func (s *site) waitDown(ctx context.Context, n int) bool {
	for end := time.Now().Add(20 * time.Second); time.Now().Before(end) && ctx.Err() == nil; time.Sleep(20 * time.Millisecond) {
		var got int
		if s.st.Pool().QueryRow(ctx, `SELECT count(*) FROM devices WHERE status = 'down'`).Scan(&got) == nil && got == n {
			return true
		}
	}
	return false
}

// "Down" is stored when it is known, and not when the last device of the cycle has been polled.
func TestDownIsNotKeptBackForLong(t *testing.T) {
	for _, alone := range []bool{true, false} {
		t.Run(fmt.Sprintf("alone=%v", alone), func(t *testing.T) {
			s := newSite(t, 12)
			a := s.node["a/1"]
			if alone {
				s.exec(`DELETE FROM cluster_nodes WHERE id = 'b/1'`)
			}
			a.runCycle(s.ctx)
			s.node["b/1"].runCycle(s.ctx)
			s.due(`TRUE`)
			devs, err := s.st.ListPollableDevices(s.ctx, 100, "a/1")
			if err != nil || len(devs) < 2 {
				t.Fatalf("%d devices, %v", len(devs), err)
			}
			gone := devs[0].ID
			s.down[gone] = true
			var late atomic.Bool
			s.polls = func(ctx context.Context, d model.Device) {
				if d.ID != gone && !s.waitDown(ctx, 1) {
					late.Store(true)
				}
			}
			a.runCycle(s.ctx)
			if late.Load() {
				t.Fatal("it was not stored before the others had answered")
			}
			if alone && s.asked != 0 {
				t.Fatalf("a server on its own has nobody to leave it to, and tried %d devices", s.asked)
			}
		})
	}
}

// Nobody has seen anything yet, so there is nothing to try. How many are lost says it then, and
// that is known once enough of them have been polled and not after the first.
func TestAServerThatIsCutOffFromTheStart(t *testing.T) {
	s := newSite(t, 40)
	a, b := s.node["a/1"], s.node["b/1"]
	s.sees["a/1"] = false
	a.runCycle(s.ctx)
	s.noneDown("after the first cycle")
	if !s.aside("a/1") {
		t.Fatal("it does not step aside")
	}
	b.runCycle(s.ctx)
	if n := s.count(`SELECT count(*) FROM devices WHERE last_polled IS NULL`); n != 0 {
		t.Fatalf("the other server left %d devices alone", n)
	}
	s.noneDown("in the end")
}

// With too few to tell, what was found out is what is stored, in the same cycle.
func TestAFewDevicesThatNobodyEverSaw(t *testing.T) {
	s := newSite(t, 3)
	s.down[1], s.down[2], s.down[3] = true, true, true
	s.node["a/1"].runCycle(s.ctx)
	s.node["b/1"].runCycle(s.ctx)
	if n := s.down0(); n != 3 || s.aside("a/1") || s.aside("b/1") {
		t.Fatalf("%d devices are down, want 3", n)
	}
}

// Half of the devices are at a site that has lost its power, and the servers are not.
func TestASiteThatIsDown(t *testing.T) {
	s := newSite(t, 60)
	a, b := s.node["a/1"], s.node["b/1"]
	a.runCycle(s.ctx)
	b.runCycle(s.ctx)
	for i := range int64(30) {
		s.down[i+1] = true
	}
	s.due(`TRUE`)
	a.runCycle(s.ctx)
	b.runCycle(s.ctx)
	if s.aside("a/1") { // the devices it tried happened to be there
		b.runCycle(s.ctx)
	} else {
		a.runCycle(s.ctx)
	}
	if n := s.down0(); n != 30 {
		t.Fatalf("%d devices are down, want 30", n)
	}
	if s.aside("a/1") && s.aside("b/1") {
		t.Fatal("nobody polls")
	}
}

func TestStoppedInTheMiddleOfACycle(t *testing.T) {
	s := newSite(t, 40)
	a, b := s.node["a/1"], s.node["b/1"]
	a.runCycle(s.ctx)
	b.runCycle(s.ctx)
	s.due(`TRUE`)
	for i := range int64(40) {
		s.down[i+1] = i%8 == 0
	}

	// While it is not clear yet what the first silent device means.
	ctx, stop := context.WithCancel(s.ctx)
	s.tries = func(ctx context.Context) { stop(); <-ctx.Done() }
	a.runCycle(ctx)
	if s.asked == 0 {
		t.Fatal("none of its devices was silent, so this shows nothing")
	}
	s.noneDown("stopped")
	if s.aside("a/1") {
		t.Fatal("being told to stop was taken for a network that is gone")
	}
	// The other one is left with them, and says it.
	s.exec(`UPDATE cluster_nodes SET stopped_at = now() WHERE id = 'a/1'`)
	b.runCycle(s.ctx)
	if n := s.down0(); n != 5 {
		t.Fatalf("%d devices are down, want 5", n)
	}
}

// The server that the devices were to be left to goes while this one is finding out.
func TestTheOtherServerGoesMeanwhile(t *testing.T) {
	s := newSite(t, 20)
	a, b := s.node["a/1"], s.node["b/1"]
	a.runCycle(s.ctx)
	b.runCycle(s.ctx)
	s.sees["a/1"] = false
	s.due(`TRUE`)
	mine, err := s.st.ListPollableDevices(s.ctx, 100, "a/1")
	if err != nil {
		t.Fatal(err)
	}
	s.tries = func(ctx context.Context) {
		_, _ = s.st.Pool().Exec(ctx, `UPDATE cluster_nodes SET stopped_at = now() WHERE id = 'b/1'`)
	}
	a.runCycle(s.ctx)
	if n := s.down0(); n != len(mine) || s.aside("a/1") {
		t.Fatalf("%d devices are down, want %d", n, len(mine))
	}
}

// A device that is silent for all the time a poll may take is stored as down all the same.
func TestASilentDeviceThatUsesUpItsTime(t *testing.T) {
	s := newSite(t, 1)
	a := s.node["a/1"]
	s.exec(`DELETE FROM cluster_nodes WHERE id = 'b/1'`)
	a.cfg.Timeout = 50 * time.Millisecond
	s.down[1] = true
	s.polls = func(ctx context.Context, _ model.Device) { <-ctx.Done() }
	a.runCycle(s.ctx)
	if n := s.count(`SELECT count(*) FROM metrics WHERE value = 0`); n != 1 || s.down0() != 1 {
		t.Fatalf("%d samples and %d devices say so", n, s.down0())
	}
	// Nor is it the database that did not answer.
	ctx, cancel := context.WithCancel(s.ctx)
	cancel()
	id := int64(1)
	if _, err := a.dial(ctx, model.Device{CredentialID: &id}); err == nil || errors.Is(err, errDatabase) {
		t.Fatalf("got %v", err)
	}
}

// What is tried is what a poll goes by: an answer to a ping is enough, with or without a
// credential, and silence is silence where there is nothing else to ask with.
func TestAnswers(t *testing.T) {
	ping := icmpx.New(icmpx.DefaultOptions())
	p := New(nil, nil, nil, ping, config.PollerConfig{Timeout: 5 * time.Second}, quiet)
	here := model.Device{MgmtIP: netip.MustParseAddr("127.0.0.1")}
	// Not every account may send a ping, and not every system answers itself.
	res, err := ping.Probe(context.Background(), here.MgmtIP)
	can := err == nil && res.Reachable
	t.Logf("a ping to this computer: %v, %v", can, err)
	if got, err := p.reach(context.Background(), here); err != nil || got != can {
		t.Fatalf("this computer: %v, %v, want %v", got, err, can)
	}
	over, cancel := context.WithCancel(context.Background())
	cancel()
	id := int64(1)
	if got, err := p.reach(over, model.Device{MgmtIP: netip.MustParseAddr("192.0.2.1"), CredentialID: &id}); err != nil || got {
		t.Fatalf("nothing there: %v, %v", got, err)
	}
}

// A walk of the interfaces that takes the whole of the time is not lost either.
func TestInterfacesOfASlowDevice(t *testing.T) {
	s := newSite(t, 1)
	a := s.node["a/1"]
	devs, err := s.st.ListPollableDevices(s.ctx, 10, "")
	if err != nil || len(devs) != 1 {
		t.Fatal(devs, err)
	}
	over, cancel := measuring(s.ctx, 0)
	defer cancel()
	<-over.Done()
	var got []model.Sample
	if err := a.addInterfaces(over, devs[0], time.Now(), []snmpx.IfRow{{IfIndex: 7, Name: "ge-0/0/7"}}, &got); err != nil {
		t.Fatal(err)
	}
	if n := s.count(`SELECT count(*) FROM interfaces WHERE ifindex = 7`); n != 1 || len(got) == 0 {
		t.Fatalf("%d interfaces and %d samples", n, len(got))
	}
}

func TestTheDatabaseHasTimeOfItsOwn(t *testing.T) {
	cycle, stop := context.WithCancel(context.Background())
	poll, cancel := measuring(cycle, 0)
	defer cancel()
	<-poll.Done()
	c, done := withDatabase(poll)
	defer done()
	if c.Err() != nil {
		t.Fatal("it ends with the time for the device")
	}
	if _, limited := c.Deadline(); !limited {
		t.Fatal("it has no limit")
	}
	stop()
	if c.Err() == nil {
		t.Fatal("being told to stop does not end it")
	}
}
