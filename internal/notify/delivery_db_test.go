package notify

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pratapdalai/vantage-nms/internal/model"
	"github.com/pratapdalai/vantage-nms/internal/notifysim"
	"github.com/pratapdalai/vantage-nms/internal/store"
)

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

// lab is a tenant of its own, with one device, one rule, and one channel that is a receiver.
type lab struct {
	*store.Store
	t       *testing.T
	ctx     context.Context
	rx      *notifysim.Receiver
	cfg     Config
	enq     *Enqueuer
	tenant  int64
	device  int64
	rule    int64
	channel int64
	route   int64
	n       int
}

func newLab(t *testing.T) *lab {
	t.Helper()
	dsn := os.Getenv("VANTAGE_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("VANTAGE_TEST_DATABASE_URL is not set")
	}
	ctx := context.Background()
	st, err := store.Open(ctx, dsn, quiet)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	rx, err := notifysim.NewReceiver()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rx.Close() })

	l := &lab{Store: st, t: t, ctx: ctx, rx: rx, cfg: DefaultConfig()}
	l.cfg.AllowPrivateTargets, l.cfg.AllowHosts = true, []string{"127.0.0.1"}
	l.cfg.Tick = 20 * time.Millisecond
	l.enq = NewEnqueuer(st, l.cfg, quiet)
	l.tenant = one[int64](l, `INSERT INTO tenants (name, slug) VALUES ('delivery lab', $1) RETURNING id`, fmt.Sprintf("delivery-%d", time.Now().UnixNano()))
	t.Cleanup(func() { l.exec(`DELETE FROM tenants WHERE id = $1`, l.tenant) })
	l.device = one[int64](l, `INSERT INTO devices (tenant_id, hostname, mgmt_ip) VALUES ($1, 'r1', '10.0.0.1') RETURNING id`, l.tenant)
	l.rule = one[int64](l, `INSERT INTO alert_rules (tenant_id, name, target_kind, metric, comparison, threshold) VALUES ($1, 'r', 'device', 'm', 'gt', 1) RETURNING id`, l.tenant)
	l.channel = l.addChannel("ops")
	l.route = l.addRoute("ops", l.channel)
	return l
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

func (l *lab) addChannel(name string) int64 {
	l.t.Helper()
	return one[int64](l, `INSERT INTO notify_channels (tenant_id, name, kind, config) VALUES ($1, $2, 'webhook', jsonb_build_object('url', $3::text)) RETURNING id`,
		l.tenant, name, l.rx.URL()+"/"+name)
}

// addRoute adds one that wants everything, at once, in messages of their own.
func (l *lab) addRoute(name string, channel int64) int64 {
	l.t.Helper()
	return one[int64](l, `INSERT INTO notify_routes (tenant_id, channel_id, name, min_severity, on_ack, group_window_sec, max_per_message, updated_at)
		VALUES ($1, $2, $3, 'warning', true, 0, 1, now() - interval '1 day') RETURNING id`, l.tenant, channel, name)
}

// alert adds a firing one and, unless fire is empty, what became of its announcement.
func (l *lab) alert(fire string) int64 {
	l.t.Helper()
	l.n++
	id := one[int64](l, `INSERT INTO alerts (tenant_id, rule_id, device_id, fingerprint, severity, state, summary, starts_at, fired_at)
		VALUES ($1, $2, $3, $4, 'major', 'firing', $4, now() - interval '5 days', now() - interval '5 days') RETURNING id`,
		l.tenant, l.rule, l.device, fmt.Sprintf("alert %d", l.n))
	if fire != "" {
		l.fire(id, fire)
	}
	return id
}

func (l *lab) fire(alert int64, state string) {
	l.t.Helper()
	l.exec(`INSERT INTO notify_outbox (tenant_id, channel_id, route_id, kind, alert_id, payload, state, created_at, sent_at, next_attempt_at)
		VALUES ($1, $2, $3, 'alert.fire', $4, '{"kind":"alert.fire"}', $5, now() - interval '5 days',
		        CASE WHEN $5 = 'sent' THEN now() - interval '5 days' END, now() + interval '1 hour')`,
		l.tenant, l.channel, l.route, alert, state)
}

// resolve ends an alert and omits what should follow, as a server does that is stopped there.
func (l *lab) resolve(alert int64) {
	l.t.Helper()
	if err := l.ResolveAlert(l.ctx, alert); err != nil {
		l.t.Fatal(err)
	}
}

// rows lists the outbox rows about an alert, without its announcement.
func (l *lab) rows(alert int64) string {
	l.t.Helper()
	return one[string](l, `SELECT COALESCE(string_agg(kind || '@' || r.name, ' ' ORDER BY o.id), '') FROM notify_outbox o
		JOIN notify_routes r ON r.id = o.route_id WHERE alert_id = $1 AND kind <> 'alert.fire'`, alert)
}

func (l *lab) dispatcher(node string) *Dispatcher {
	d := NewDispatcher(l.Store, nil, l.enq, l.tenant, l.cfg, quiet)
	d.SetNode(node)
	return d
}

func (l *lab) dispatch(d *Dispatcher) Report {
	l.t.Helper()
	rep, err := d.DispatchOnce(l.ctx)
	if err != nil {
		l.t.Fatal(err)
	}
	return rep
}

// got is what the receiver was sent, in order.
func (l *lab) got() string {
	kinds := []string{}
	for _, r := range l.rx.Received() {
		kinds = append(kinds, fmt.Sprint(r.Parsed["kind"]))
	}
	return strings.Join(kinds, " ")
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for start := time.Now(); !ok(); time.Sleep(5 * time.Millisecond) {
		if time.Since(start) > 30*time.Second {
			t.Fatalf("not within half a minute: %s", what)
		}
	}
}

func TestAResolveThatWasNeverRecordedIsSentLater(t *testing.T) {
	l := newLab(t)
	d := l.dispatcher("a")
	const none, resolve = "", "alert.resolve@ops"

	type check struct {
		what  string
		alert int64
		want  string
	}
	var checks []check
	add := func(what, want, fire string, then func(id int64)) int64 {
		id := l.alert(fire)
		then(id)
		checks = append(checks, check{what, id, want})
		return id
	}

	add("announced and over", resolve, "sent", l.resolve)
	add("announced, then withheld, then over", resolve, "sent", func(id int64) {
		l.exec(`UPDATE alerts SET state = 'suppressed', suppress_reason = 'upstream_down' WHERE id = $1`, id)
		l.resolve(id)
	})
	add("announced and acknowledged", "alert.ack@ops", "sent", func(id int64) {
		if err := l.AckAlert(l.ctx, l.tenant, id, "asha@example.net"); err != nil {
			t.Fatal(err)
		}
	})
	add("over before its announcement was sent, a moment ago", resolve, "sent", func(id int64) {
		l.exec(`UPDATE alerts SET state = 'resolved', resolved_at = now() - interval '2 days' WHERE id = $1`, id)
		l.exec(`UPDATE notify_outbox SET sent_at = now() WHERE alert_id = $1`, id)
	})
	add("of less severity than the route asks for by now", resolve, "sent", func(id int64) {
		l.exec(`UPDATE alerts SET severity = 'info' WHERE id = $1`, id)
		l.resolve(id)
	})

	add("never announced", none, "", l.resolve)
	add("withheld all along", none, "", func(id int64) {
		l.exec(`UPDATE alerts SET state = 'suppressed', suppress_reason = 'maintenance_window' WHERE id = $1`, id)
		l.resolve(id)
	})
	add("announcement failed", none, "failed", l.resolve)
	add("announcement dropped", none, "dropped", l.resolve)
	add("over long ago", none, "sent", func(id int64) {
		l.exec(`UPDATE alerts SET state = 'resolved', resolved_at = now() - interval '3 hours' WHERE id = $1`, id)
	})
	add("still going on", none, "sent", func(int64) {})
	add("announced to a channel the route no longer has", none, "sent", func(id int64) {
		other := l.addChannel("other")
		l.exec(`UPDATE notify_outbox SET channel_id = $2 WHERE alert_id = $1`, id, other)
		l.resolve(id)
	})
	waiting := add("announcement still waiting", none, "pending", l.resolve)

	// Neither a route that is new nor one that does not ask for resolves is told anything.
	l.addRoute("new", l.channel)
	l.exec(`UPDATE notify_routes SET on_resolve = false WHERE id = $1`, l.addRoute("no resolves", l.channel))

	verify := func() {
		t.Helper()
		for _, c := range checks {
			if got := l.rows(c.alert); got != c.want {
				t.Errorf("%s: recorded %q, want %q", c.what, got, c.want)
			}
		}
	}
	if n := d.reconcile(l.ctx); n != 5 {
		t.Errorf("queued %d messages, want 5", n)
	}
	verify()
	if n := d.reconcile(l.ctx); n != 0 {
		t.Errorf("queued %d messages a second time", n)
	}

	// Once the announcement has gone out, its resolve is owed.
	l.exec(`UPDATE notify_outbox SET state = 'sent', sent_at = now() WHERE alert_id = $1`, waiting)
	checks[len(checks)-1].want = resolve
	if n := d.reconcile(l.ctx); n != 1 {
		t.Errorf("queued %d messages, want 1", n)
	}
	verify()

	// And they are sent, with the name of the person who acknowledged.
	l.dispatch(d)
	if got := strings.Count(l.got(), "alert.resolve"); got != 5 {
		t.Errorf("%d resolves were sent, want 5: %s", got, l.got())
	}
	var acks int
	for _, r := range l.rx.Received() {
		if r.Parsed["kind"] == "alert.ack" && strings.Contains(string(r.Body), "Acknowledged by asha@example.net") {
			acks++
		}
	}
	if acks != 1 {
		t.Errorf("%d acknowledgements were sent, want 1: %s", acks, l.got())
	}
	l.dispatch(d)
	if n := l.rx.Count(); n != 6 {
		t.Errorf("%d messages were sent, want 6: %s", n, l.got())
	}
}

func TestTheAlertsOfAnEditedRuleAreResolvedForThePagerToo(t *testing.T) {
	l := newLab(t)
	id := l.alert("sent")
	if err := l.ResolveAlertsForRule(l.ctx, l.rule); err != nil {
		t.Fatal(err)
	}
	l.dispatch(l.dispatcher("a"))
	if got := l.got(); got != "alert.resolve" {
		t.Errorf("sent %q for alert %d", got, id)
	}
}

func TestAnIncidentWhoseMessageWasNeverRecordedIsSentLater(t *testing.T) {
	l := newLab(t)
	d := l.dispatcher("a")
	open := func(title string) int64 {
		t.Helper()
		inc, opened, err := l.OpenIncident(l.ctx, model.Incident{TenantID: l.tenant, Title: title, Severity: model.SevCritical})
		if err != nil || !opened {
			t.Fatal(opened, err)
		}
		return inc.ID
	}
	over := func(title string) {
		t.Helper()
		if ok, err := l.ResolveIncidentByTitle(l.ctx, l.tenant, title); err != nil || !ok {
			t.Fatal(ok, err)
		}
	}
	open("collector")
	open("over before anybody heard of it")
	over("over before anybody heard of it")
	l.exec(`UPDATE incidents SET starts_at = now() - interval '3 hours' WHERE id = $1`, open("older than the route"))
	l.exec(`UPDATE incidents SET severity = 'info' WHERE id = $1`, open("less than the route asks for"))

	l.dispatch(d)
	l.dispatch(d)
	if got := l.got(); got != "incident.open" {
		t.Fatalf("sent %q, want the one incident that is news", got)
	}
	over("collector")
	over("older than the route")
	l.dispatch(d)
	l.dispatch(d)
	if got := l.got(); got != "incident.open incident.resolve" {
		t.Errorf("sent %q", got)
	}
	last, _ := l.rx.Last()
	if !strings.Contains(string(last.Body), "Resolved: collector") {
		t.Errorf("the resolve is about something else: %s", last.Body)
	}
}

func TestAResolveWaitsForItsAnnouncement(t *testing.T) {
	for _, together := range []bool{false, true} {
		t.Run(fmt.Sprintf("both due at first %v", together), func(t *testing.T) {
			l := newLab(t)
			d := l.dispatcher("a")
			record := func(kind model.NotifyKind, id int64) {
				t.Helper()
				s, err := l.AlertForNotify(l.ctx, l.tenant, id)
				if err != nil {
					t.Fatal(err)
				}
				l.enq.NotifyAlert(l.ctx, kind, s.Alert, s.Device, nil, "r", "")
			}
			l.rx.SetBehaviour(notifysim.Behaviour{Status: 503, FailTimes: 1})
			id := l.alert("")
			record(model.NotifyAlertFire, id)
			if !together {
				l.dispatch(d) // fails, and is due again in half a minute
			}
			l.resolve(id)
			record(model.NotifyAlertResolve, id)
			l.dispatch(d)
			l.dispatch(d)
			if got := l.got(); got != "alert.fire" {
				t.Fatalf("sent %q; the resolve has to wait for the announcement", got)
			}
			if n := one[int](l, `SELECT count(*) FROM notify_outbox WHERE tenant_id = $1 AND state = 'pending' AND claimed_at IS NULL AND next_attempt_at > now()`, l.tenant); n != 2 {
				t.Errorf("%d messages wait for the next attempt, want both", n)
			}

			// Meanwhile another server has it in hand.
			l.exec(`UPDATE notify_outbox SET next_attempt_at = now() WHERE tenant_id = $1`, l.tenant)
			l.exec(`UPDATE notify_outbox SET claimed_by = 'other', claimed_at = now() WHERE tenant_id = $1 AND kind = 'alert.fire'`, l.tenant)
			l.dispatch(d)
			if got := l.got(); got != "alert.fire" {
				t.Fatalf("sent %q while another server was sending the announcement", got)
			}
			l.exec(`UPDATE notify_outbox SET claimed_by = '', claimed_at = NULL WHERE tenant_id = $1`, l.tenant)
			l.dispatch(d)
			if got := l.got(); got != "alert.fire alert.fire alert.resolve" {
				t.Errorf("sent %q", got)
			}
		})
	}
}

// A resolve can be due before the announcement, where that has been put off.
func TestWithinOneMessageTheAnnouncementComesFirst(t *testing.T) {
	l := newLab(t)
	l.exec(`UPDATE notify_routes SET max_per_message = 20 WHERE id = $1`, l.route)
	id := l.alert("pending")
	l.exec(`INSERT INTO notify_outbox (tenant_id, channel_id, route_id, kind, alert_id, payload, next_attempt_at)
		VALUES ($1, $2, $3, 'alert.resolve', $4, '{"kind":"alert.resolve"}', now() - interval '1 minute')`, l.tenant, l.channel, l.route, id)
	l.exec(`UPDATE notify_outbox SET next_attempt_at = now() WHERE tenant_id = $1 AND kind = 'alert.fire'`, l.tenant)
	l.dispatch(l.dispatcher("a"))
	last, _ := l.rx.Last()
	body := string(last.Body)
	if fire, resolve := strings.Index(body, `"alert.fire"`), strings.Index(body, `"alert.resolve"`); l.rx.Count() != 1 || fire < 0 || resolve < fire {
		t.Errorf("%d messages, the last one %s", l.rx.Count(), body)
	}
}

func TestNothingIsAnnouncedThatEndedAMomentAgo(t *testing.T) {
	l := newLab(t)
	item := model.OutboxItem{TenantID: l.tenant, ChannelID: l.channel, RouteID: l.route, Kind: model.NotifyAlertFire}
	id := l.alert("")
	item.AlertID = &id
	l.resolve(id)
	if ok, err := l.EnqueueWhileOpen(l.ctx, item); ok || err != nil {
		t.Errorf("announced an alert that is over: %v, %v", ok, err)
	}
	id = l.alert("")
	if ok, err := l.EnqueueWhileOpen(l.ctx, item); !ok || err != nil {
		t.Errorf("did not announce an alert that is firing: %v, %v", ok, err)
	}
	if ok, err := l.EnqueueWhileOpen(l.ctx, item); ok || err != nil {
		t.Errorf("announced it twice: %v, %v", ok, err)
	}
}

func TestAMessageIsGivenUpByItsOwnCount(t *testing.T) {
	l := newLab(t)
	l.rx.SetBehaviour(notifysim.Behaviour{Status: 503})
	l.exec(`UPDATE notify_routes SET max_per_message = 20 WHERE id = $1`, l.route)
	last, first := l.alert("pending"), l.alert("pending")
	l.exec(`UPDATE notify_outbox SET next_attempt_at = now(), attempts = CASE alert_id WHEN $2 THEN 4 ELSE 0 END WHERE tenant_id = $1`, l.tenant, last)
	l.dispatch(l.dispatcher("a"))
	state := func(id int64) string {
		return one[string](l, `SELECT state || ' ' || attempts FROM notify_outbox WHERE alert_id = $1`, id)
	}
	if a, b := state(last), state(first); l.rx.Count() != 1 || a != "failed 5" || b != "pending 1" {
		t.Errorf("%d messages; the one on its last attempt is %q, the one on its first %q", l.rx.Count(), a, b)
	}
}

// ---------------------------------------------------------------------------
// Stopping
// ---------------------------------------------------------------------------

// start runs a dispatcher, and returns what stops it and waits for it.
func (l *lab) start(d *Dispatcher) (stop func() time.Duration) {
	ctx, cancel := context.WithCancel(l.ctx)
	done := make(chan struct{})
	go func() { defer close(done); d.Run(ctx) }()
	l.t.Cleanup(func() { cancel(); <-done })
	return func() time.Duration {
		at := time.Now()
		cancel()
		<-done
		return time.Since(at)
	}
}

func (l *lab) due(n int) {
	l.t.Helper()
	for range n {
		l.alert("pending")
	}
	l.exec(`UPDATE notify_outbox SET next_attempt_at = now() WHERE tenant_id = $1`, l.tenant)
}

func (l *lab) outbox() string {
	l.t.Helper()
	return one[string](l, `SELECT string_agg(state || ' ' || attempts || ' ' || claimed_by, ',' ORDER BY id) FROM notify_outbox WHERE tenant_id = $1`, l.tenant)
}

func TestWhatIsBeingSentDuringAStopIsFinishedAndNotSentTwice(t *testing.T) {
	l := newLab(t)
	l.due(2)
	l.rx.SetBehaviour(notifysim.Behaviour{Delay: time.Second})
	stop := l.start(l.dispatcher("a"))
	eventually(t, "the receiver has the first message and has not answered", func() bool { return l.rx.Count() == 1 })
	stop()
	if got := l.outbox(); got != "sent 1 ,pending 0 " {
		t.Fatalf("after the stop the messages are %q, want the first sent, and the second left for others", got)
	}
	if n := l.rx.Count(); n != 1 {
		t.Fatalf("%d messages were sent; none may be begun after the stop", n)
	}

	// The next server sends the second one and not the first.
	l.rx.SetBehaviour(notifysim.Behaviour{})
	l.dispatch(l.dispatcher("b"))
	if got := l.outbox(); got != "sent 1 ,sent 1 " || l.rx.Count() != 2 {
		t.Errorf("%d messages were sent, and they are %q", l.rx.Count(), got)
	}
}

func TestAStopDoesNotWaitForAnEndpointForEver(t *testing.T) {
	l := newLab(t)
	l.due(1)
	l.rx.SetBehaviour(notifysim.Behaviour{Delay: 20 * time.Second})
	d := l.dispatcher("a")
	d.sendFor = 100 * time.Millisecond
	stop := l.start(d)
	eventually(t, "the receiver has the message", func() bool { return l.rx.Count() == 1 })
	if took := stop(); took > 10*time.Second {
		t.Errorf("the stop took %s", took)
	}
	// Not given up, and not counted against it.
	if got := l.outbox(); got != "pending 0 " {
		t.Errorf("the message is %q", got)
	}
}

func TestADeliveryIsRecordedAlthoughTheDatabaseFailsRightAfterIt(t *testing.T) {
	l := newLab(t)
	name := fmt.Sprintf("refuse_sent_%d", l.tenant)
	l.exec(fmt.Sprintf(`CREATE FUNCTION %s() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN RAISE EXCEPTION 'not now' USING ERRCODE = '25006'; END $$`, name))
	l.exec(fmt.Sprintf(`CREATE TRIGGER %s BEFORE UPDATE ON notify_outbox FOR EACH ROW
		WHEN (NEW.tenant_id = %d AND NEW.state = 'sent') EXECUTE FUNCTION %s()`, name, l.tenant, name))
	comesBack := sync.OnceFunc(func() { l.exec(fmt.Sprintf(`DROP FUNCTION %s CASCADE`, name)) })
	t.Cleanup(comesBack)
	l.cfg.StaleClaimAfter = 0 // anything claimed counts as left behind at once
	l.due(1)

	d := l.dispatcher("a")
	l.dispatch(d)
	if got := l.outbox(); l.rx.Count() != 1 || got != "pending 0 a" {
		t.Fatalf("%d messages sent, recorded as %q", l.rx.Count(), got)
	}
	if _, err := d.DispatchOnce(l.ctx); err == nil {
		t.Error("a cycle went on, although what was delivered cannot be recorded")
	}

	// The database comes back while the server is being stopped.
	stop := l.start(d)
	go func() { time.Sleep(300 * time.Millisecond); comesBack() }()
	stop()
	if got := l.outbox(); l.rx.Count() != 1 || got != "sent 1 " {
		t.Errorf("%d messages sent, recorded as %q", l.rx.Count(), got)
	}
}

func TestAMailServerThatSaysNothingIsGivenUp(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	target := Target{Kind: model.ChannelEmail, Config: model.ChannelConfig{SMTPHost: "127.0.0.1", SMTPPort: ln.Addr().(*net.TCPAddr).Port,
		From: "a@example.net", To: []string{"b@example.net"}, TLSMode: tlsNone}}
	send := func(ctx context.Context, timeout time.Duration) {
		t.Helper()
		done := make(chan Result, 1)
		go func() {
			done <- emailSender{guard: testGuard(), timeout: timeout}.Send(ctx, target, []model.Notification{sampleAlert(model.SevMajor, "x")})
		}()
		select {
		case r := <-done:
			if r.Outcome != model.DeliveryRetrying || !r.Retryable {
				t.Errorf("%+v", r)
			}
		case <-time.After(20 * time.Second):
			t.Fatal("still waiting")
		}
	}
	send(t.Context(), 200*time.Millisecond)
	ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer cancel()
	send(ctx, time.Hour)
}
