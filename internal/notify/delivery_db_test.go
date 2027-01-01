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
	l.cfg.MaxAttempts = 5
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
	l.exec(`INSERT INTO notify_outbox (tenant_id, channel_id, route_id, kind, alert_id, dedup_key, payload, state, created_at, sent_at, next_attempt_at)
		VALUES ($1, $2, $3, 'alert.fire', $4, 'vantage-alert-' || $4::bigint, '{"kind":"alert.fire"}', $5, now() - interval '5 days',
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
	add("announcement failed, and may have arrived", resolve, "failed", func(id int64) {
		l.exec(`UPDATE notify_outbox SET sent_at = now() - interval '1 hour' WHERE alert_id = $1`, id)
		l.resolve(id)
	})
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
	if n := d.reconcile(l.ctx); n != 6 {
		t.Errorf("queued %d messages, want 6", n)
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
	if got := strings.Count(l.got(), "alert.resolve"); got != 6 {
		t.Errorf("%d resolves were sent, want 6: %s", got, l.got())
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
	if n := l.rx.Count(); n != 7 {
		t.Errorf("%d messages were sent, want 7: %s", n, l.got())
	}
}

// page turns the lab's channel into one that pages somebody.
func (l *lab) page(url string) {
	l.t.Helper()
	l.exec(`UPDATE notify_channels SET kind = 'pagerduty', config = jsonb_build_object('pagerduty_url', $2::text) WHERE id = $1`, l.channel, url)
}

func TestTheAlertsOfAnEditedRuleAreResolvedForThePagerToo(t *testing.T) {
	for _, c := range []struct {
		fire, want string
		pager      bool
	}{
		{fire: "sent", want: "alert.resolve@ops"},
		{fire: "failed"},
		{fire: "failed", pager: true, want: "alert.resolve@ops"}, // it may have the request
		{fire: "dropped", pager: true},
	} {
		l := newLab(t)
		if c.pager {
			l.page(l.rx.URL())
		}
		id := l.alert(c.fire)
		rule, err := l.GetAlertRule(l.ctx, l.tenant, l.rule)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := l.SaveAlertRule(l.ctx, rule); err != nil {
			t.Fatal(err)
		}
		l.dispatch(l.dispatcher("a"))
		if got := l.rows(id); got != c.want || (l.rx.Count() == 1) != (c.want != "") {
			t.Errorf("announcement %s, pager %v: recorded %q and sent %d, want %q", c.fire, c.pager, got, l.rx.Count(), c.want)
		}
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

// notify reports a change of an alert, as the engine and the pages do.
func (l *lab) notify(kind model.NotifyKind, id int64) {
	l.t.Helper()
	s, err := l.AlertForNotify(l.ctx, l.tenant, id)
	if err != nil {
		l.t.Fatal(err)
	}
	l.enq.NotifyAlert(l.ctx, kind, s.Alert, s.Device, nil, "r", "")
}

func TestNobodyHearsTheEndOfWhatTheyWereNotTold(t *testing.T) {
	l := newLab(t)
	pager := one[int64](l, `INSERT INTO notify_channels (tenant_id, name, kind) VALUES ($1, 'pager', 'pagerduty') RETURNING id`, l.tenant)
	for _, c := range []struct {
		what, fire, route string
		channel           int64
		maybe, told       bool
	}{
		{what: "announced", fire: "sent", told: true},
		{what: "about to be announced", fire: "pending", told: true},
		{what: "firing since before there was a route"},
		{what: "announcement failed", fire: "failed"},
		{what: "announcement dropped", fire: "dropped"},
		{what: "a route that asks for endings alone", route: "on_fire = false, on_incident = false", told: true},
		{what: "a route that asks for incidents alone", route: "on_fire = false"},
		{what: "a route that announced it, and asks for incidents alone since", fire: "sent", route: "on_fire = false", told: true},
		{what: "a message that failed and may have arrived", fire: "failed", route: "name = 'ops'", maybe: true, told: true},
		{what: "announced to a channel the route no longer has", fire: "sent", channel: pager},
		{what: "a pager that may have the request that failed", fire: "failed", route: "channel_id = (SELECT max(id) FROM notify_channels WHERE kind = 'pagerduty')", channel: pager, told: true},
		{what: "a pager that was sent nothing", fire: "dropped", route: "channel_id = (SELECT max(id) FROM notify_channels WHERE kind = 'pagerduty')", channel: pager},
	} {
		l.exec(`UPDATE notify_routes SET on_fire = true, on_incident = true, channel_id = $2 WHERE id = $1`, l.route, l.channel)
		if c.route != "" {
			l.exec(`UPDATE notify_routes SET `+c.route+` WHERE id = $1`, l.route)
		}
		id := l.alert(c.fire)
		if c.channel != 0 {
			l.exec(`UPDATE notify_outbox SET channel_id = $2 WHERE alert_id = $1`, id, c.channel)
		}
		if c.maybe {
			l.exec(`UPDATE notify_outbox SET sent_at = now() WHERE alert_id = $1`, id)
		}
		if err := l.AckAlert(l.ctx, l.tenant, id, "asha@example.net"); err != nil {
			t.Fatal(err)
		}
		l.notify(model.NotifyAlertAck, id)
		l.resolve(id)
		l.notify(model.NotifyAlertResolve, id)
		want := ""
		if c.told {
			want = "alert.ack@ops alert.resolve@ops"
		}
		if got := l.rows(id); got != want {
			t.Errorf("%s: recorded %q, want %q", c.what, got, want)
		}
	}
	l.exec(`UPDATE notify_routes SET on_fire = true, on_incident = true, channel_id = $2 WHERE id = $1`, l.route, l.channel)

	for _, told := range []bool{false, true} {
		inc, _, err := l.OpenIncident(l.ctx, model.Incident{TenantID: l.tenant, Title: fmt.Sprint(told), Severity: model.SevCritical})
		if err != nil {
			t.Fatal(err)
		}
		if told {
			l.enq.NotifyIncident(l.ctx, model.NotifyIncidentOpen, inc)
		}
		l.enq.NotifyIncident(l.ctx, model.NotifyIncidentResolve, inc)
		if got := one[bool](l, `SELECT EXISTS (SELECT 1 FROM notify_outbox WHERE incident_id = $1 AND kind = 'incident.resolve')`, inc.ID); got != told {
			t.Errorf("the end of an incident is recorded: %v, and its beginning: %v", got, told)
		}
	}
}

// The end can be recorded while the announcement is still being tried.
func TestWhatFollowsUpOnAnAnnouncementThatFailedIsDropped(t *testing.T) {
	for what, c := range map[string]struct {
		pager     bool
		behaviour notifysim.Behaviour
		want      string
	}{
		"refused":              {behaviour: notifysim.Behaviour{Status: 503}, want: "failed dropped"},
		"refused, to a pager":  {behaviour: notifysim.Behaviour{Status: 503}, pager: true, want: "failed pending"},
		"taken and unanswered": {behaviour: notifysim.Behaviour{Delay: 5 * time.Minute}, want: "failed pending"},
	} {
		l := newLab(t)
		l.rx.SetBehaviour(c.behaviour)
		if c.behaviour.Delay > 0 {
			l.cfg.HTTPTimeout = 2 * time.Second
		}
		if c.pager {
			l.page(l.rx.URL())
		}
		id, other := l.alert("pending"), l.alert("sent")
		for _, a := range []int64{id, other} {
			l.resolve(a)
			l.notify(model.NotifyAlertResolve, a)
		}
		l.exec(`UPDATE notify_outbox SET next_attempt_at = now(), attempts = 4 WHERE alert_id = $1 AND kind = 'alert.fire'`, id)
		l.exec(`UPDATE notify_outbox SET next_attempt_at = now() + interval '1 hour' WHERE tenant_id = $1 AND kind = 'alert.resolve'`, l.tenant)
		l.dispatch(l.dispatcher("a"))
		states := func(id int64) string {
			return one[string](l, `SELECT string_agg(state, ' ' ORDER BY id) FROM notify_outbox WHERE alert_id = $1`, id)
		}
		if got := states(id); got != c.want {
			t.Errorf("%s: the announcement and the resolve are %q, want %q", what, got, c.want)
		}
		if got := states(other); got != "sent pending" {
			t.Errorf("%s: the resolve of another alert is %q", what, got)
		}
	}
}

// An acknowledgement that is late must not have the last word about an alert that is over.
func TestAnAcknowledgementIsNotSentAfterTheEnd(t *testing.T) {
	for _, deleted := range []bool{false, true} {
		l := newLab(t)
		d := l.dispatcher("a")
		id := l.alert("sent")
		if err := l.AckAlert(l.ctx, l.tenant, id, "asha@example.net"); err != nil {
			t.Fatal(err)
		}
		l.notify(model.NotifyAlertAck, id)
		l.rx.SetBehaviour(notifysim.Behaviour{Status: 503, FailTimes: 1})
		l.dispatch(d) // fails, and is due again in half a minute
		if deleted {
			if err := l.DeleteAlertRule(l.ctx, l.tenant, l.rule, l.enq.LastWord(l.ctx, l.tenant, "", "")); err != nil {
				t.Fatal(err)
			}
		} else {
			l.resolve(id)
			l.notify(model.NotifyAlertResolve, id)
		}
		l.dispatch(d)
		l.exec(`UPDATE notify_outbox SET next_attempt_at = now() WHERE tenant_id = $1`, l.tenant)
		l.dispatch(d)
		if got := l.got(); got != "alert.ack alert.resolve" {
			t.Errorf("deleted %v: sent %q", deleted, got)
		}
		if got := one[string](l, `SELECT string_agg(state, ' ' ORDER BY id) FROM notify_outbox WHERE tenant_id = $1`, l.tenant); got != "sent dropped sent" {
			t.Errorf("deleted %v: recorded %q", deleted, got)
		}
	}
}

// A channel is switched off to correct it, and on again.
func TestAChannelThatWasSwitchedOffIsToldWhatIsStillTrue(t *testing.T) {
	l := newLab(t)
	d := l.dispatcher("a")
	enable := func(on bool) {
		t.Helper()
		l.exec(`UPDATE notify_channels SET enabled = $2 WHERE id = $1`, l.channel, on)
		l.dispatch(d)
	}
	firing, over, told, before, partly := l.alert("pending"), l.alert("pending"), l.alert("sent"), l.alert("sent"), l.alert("pending")
	l.exec(`UPDATE alerts SET starts_at = now(), fired_at = now() WHERE tenant_id = $1`, l.tenant)
	l.resolve(told)
	l.notify(model.NotifyAlertResolve, told)
	l.exec(`UPDATE notify_outbox SET next_attempt_at = now() + interval '1 hour' WHERE tenant_id = $1 AND kind = 'alert.resolve'`, l.tenant)
	l.exec(`UPDATE notify_outbox SET retry_to = '{b@example.net}', sent_at = now() WHERE alert_id = $1`, partly)
	l.exec(`INSERT INTO notify_outbox (tenant_id, channel_id, kind, payload, next_attempt_at) VALUES ($1, $2, 'test', '{}', now() + interval '1 hour')`, l.tenant, l.channel)

	enable(false)
	if got := one[string](l, `SELECT string_agg(kind || ' ' || state, ', ' ORDER BY id) FROM notify_outbox WHERE tenant_id = $1`, l.tenant); got != "alert.fire sent, alert.fire sent, alert.fire sent, test dropped" {
		t.Errorf("while the channel is off there is %q", got)
	}
	l.resolve(over)
	l.resolve(before)
	enable(true)
	for _, c := range []struct {
		what  string
		alert int64
		want  string
	}{
		{"was to be announced and is still firing", firing, "alert.fire sent"},
		{"was to be announced and is over", over, ""},
		{"was announced, and its end was to be told", told, "alert.fire sent, alert.resolve sent"},
		{"was announced, and ended while the channel was off", before, "alert.fire sent, alert.resolve sent"},
		{"was announced to all but one recipient", partly, "alert.fire sent"},
	} {
		if got := l.all(c.alert); got != c.want {
			t.Errorf("%s: %q, want %q", c.what, got, c.want)
		}
	}
}

// The far end was given an announcement and did not answer, and then the channel was switched off.
func TestAnAnnouncementThatMayHaveArrivedOutlivesTheSwitch(t *testing.T) {
	for _, c := range []struct{ kind, tried string }{
		{"webhook", `attempts = 1, sent_at = now()`},
		{"pagerduty", `attempts = 1`}, // tried, and the answer was an error
	} {
		l := newLab(t)
		d := l.dispatcher("a")
		if c.kind == "pagerduty" {
			l.exec(`UPDATE notify_channels SET kind = 'pagerduty', config = jsonb_build_object('pagerduty_url', $2::text) WHERE id = $1`, l.channel, l.rx.URL())
		}
		enable := func(on bool) {
			t.Helper()
			l.exec(`UPDATE notify_channels SET enabled = $2 WHERE id = $1`, l.channel, on)
			l.exec(`UPDATE notify_outbox SET next_attempt_at = now() WHERE tenant_id = $1`, l.tenant)
			l.dispatch(d)
		}
		ends, goesOn := l.alert("pending"), l.alert("pending")
		l.exec(`UPDATE alerts SET starts_at = now(), fired_at = now() WHERE tenant_id = $1`, l.tenant)
		l.exec(`UPDATE notify_outbox SET `+c.tried+` WHERE tenant_id = $1`, l.tenant)
		enable(false)
		if got := l.all(ends) + ", " + l.all(goesOn); got != "alert.fire pending, alert.fire pending" {
			t.Errorf("%s: while both are firing there is %q", c.kind, got)
		}
		l.resolve(ends)
		l.dispatch(d)
		if got := l.all(ends); got != "alert.fire failed" {
			t.Errorf("%s: of the one that has ended there is %q", c.kind, got)
		}
		if n := l.rx.Count(); n != 0 {
			t.Fatalf("%s: %d messages were sent to a channel that is off", c.kind, n)
		}
		enable(true)
		l.dispatch(d)
		if got := l.all(ends); got != "alert.fire failed, alert.resolve sent" {
			t.Errorf("%s: the one that ended meanwhile: %q", c.kind, got)
		}
		if got := l.all(goesOn); got != "alert.fire sent" {
			t.Errorf("%s: the one that goes on: %q", c.kind, got)
		}
		if n := l.rx.Count(); n != 2 {
			t.Errorf("%s: %d messages were sent, want 2", c.kind, n)
		}
	}
}

// What is on its way when the channel is switched off is recorded for what it was, and what has
// not been sent by then is not sent.
func TestSwitchingAChannelOffDuringADelivery(t *testing.T) {
	l := newLab(t)
	l.due(2)
	items, err := l.ClaimDue(l.ctx, l.tenant, l.channel, 10, "a")
	if err != nil || len(items) != 2 {
		t.Fatal(len(items), err)
	}
	l.exec(`UPDATE notify_channels SET enabled = false WHERE id = $1`, l.channel)
	if n, err := l.DropForDisabledChannels(l.ctx, l.tenant); n != 0 || err != nil {
		t.Errorf("%d messages were taken from whoever delivers them, %v", n, err)
	}
	if err := l.MarkSent(l.ctx, []int64{items[0].ID}); err != nil {
		t.Fatal(err)
	}
	if kept, err := l.KeepClaims(l.ctx, []int64{items[1].ID}, "a"); len(kept) != 0 || err != nil {
		t.Errorf("%v, %v", kept, err)
	}
	if n, err := l.DropForDisabledChannels(l.ctx, l.tenant); n != 1 || err != nil {
		t.Errorf("%d messages were given up, want 1, %v", n, err)
	}
	if got := l.outbox(); got != "sent 1 " {
		t.Errorf("%q is left", got)
	}
}

func TestAnAlertThatWasWithheldForHoursIsNewsWhenItFires(t *testing.T) {
	l := newLab(t)
	const ago = `now() - interval '4 hours'`
	var ids [3]int64
	for i, was := range []string{
		`state = 'suppressed', fired_at = NULL`,   // fires now for the first time
		`state = 'suppressed', fired_at = ` + ago, // and this one again
		`state = 'firing', fired_at = ` + ago,     // and this has been going on all the time
	} {
		ids[i] = l.alert("")
		l.exec(`UPDATE alerts SET starts_at = `+ago+`, `+was+` WHERE id = $1`, ids[i])
		if err := l.RefreshAlert(l.ctx, ids[i], 1, model.AlertFiring, model.SuppressNone, nil, nil); err != nil {
			t.Fatal(err)
		}
	}
	l.dispatcher("a").reconcile(l.ctx)
	if a, b, c := l.all(ids[0]), l.all(ids[1]), l.all(ids[2]); a != "alert.fire pending" || b != a || c != "" {
		t.Errorf("recorded %q for one that fires for the first time, %q for one that fires again and %q for an old one", a, b, c)
	}
}

func TestWhoWasToldIsRememberedForAsLongAsTheAlertIsOpen(t *testing.T) {
	l := newLab(t)
	open, over, gone := l.alert("sent"), l.alert("sent"), l.alert("sent")
	l.resolve(over)
	l.exec(`DELETE FROM alerts WHERE id = $1`, gone)
	inc, _, err := l.OpenIncident(l.ctx, model.Incident{TenantID: l.tenant, Title: "open", Severity: model.SevCritical})
	if err != nil {
		t.Fatal(err)
	}
	l.enq.NotifyIncident(l.ctx, model.NotifyIncidentOpen, inc)
	l.exec(`UPDATE notify_outbox SET state = 'sent', sent_at = now(), created_at = now() - interval '100 years' WHERE tenant_id = $1`, l.tenant)
	if _, err := l.PruneNotifications(l.ctx, 99*365*24*time.Hour); err != nil {
		t.Fatal(err)
	}
	if got, want := one[string](l, `SELECT string_agg(dedup_key, ' ' ORDER BY id) FROM notify_outbox WHERE tenant_id = $1`, l.tenant),
		fmt.Sprintf("vantage-alert-%d vantage-incident-%d", open, inc.ID); got != want {
		t.Errorf("kept %q, want %q", got, want)
	}
}

// Where each route is for a few devices, nearly every pair of a route and an alert is one that
// nobody wants.
func TestTheSweepIsNotFilledByWhatNoRouteWants(t *testing.T) {
	l := newLab(t)
	const sites, alerts = 10, 25
	scoped := func(selector string) int64 {
		id := l.addRoute(selector, l.channel)
		l.exec(`UPDATE notify_routes SET selector = $2 WHERE id = $1`, id, selector)
		return id
	}
	l.exec(`UPDATE notify_routes SET selector = jsonb_build_object('device_ids', jsonb_build_array($2::bigint)) WHERE id = $1`, l.route, l.device)
	for i := range sites {
		scoped(fmt.Sprintf(`{"device_ids":[%d]}`, 1<<40+i))
	}
	for range alerts {
		l.alert("sent")
	}
	l.exec(`UPDATE alerts SET starts_at = now() - interval '1 hour', fired_at = now() - interval '1 hour' WHERE tenant_id = $1`, l.tenant)

	l.device = one[int64](l, `INSERT INTO devices (tenant_id, hostname, mgmt_ip, labels) VALUES ($1, 'r2', '10.0.0.2', '{"team":"night"}') RETURNING id`, l.tenant)
	last := l.alert("")
	l.exec(`UPDATE alerts SET starts_at = now(), fired_at = now() WHERE id = $1`, last)
	want := scoped(`{"labels":{"team":"night"}}`)

	got, err := l.UnnotifiedFiringAlerts(l.ctx, l.tenant, 2*time.Hour, sites)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0] != (store.PendingNotification{RouteID: want, Kind: model.NotifyAlertFire, AlertID: last}) {
		t.Errorf("found %+v, want alert %d for route %d", got, last, want)
	}
	if n := l.dispatcher("a").reconcile(l.ctx); n != 1 {
		t.Errorf("%d messages were queued, want 1", n)
	}

	// What is wanted counts, the most severe first.
	l.exec(`DELETE FROM notify_outbox WHERE tenant_id = $1`, l.tenant)
	l.exec(`UPDATE alerts SET severity = 'critical' WHERE id = $1`, last)
	got, err = l.UnnotifiedFiringAlerts(l.ctx, l.tenant, 2*time.Hour, sites)
	if err != nil || len(got) != sites || got[0].AlertID != last {
		t.Errorf("%d found, want %d, with alert %d first: %+v, %v", len(got), sites, last, got, err)
	}
}

// ---------------------------------------------------------------------------
// Endpoints that do not answer
// ---------------------------------------------------------------------------

// queue has n messages of their own for a new route and channel at url.
func (l *lab) queue(name, url string, n int) (channel int64) {
	l.t.Helper()
	was, wasRoute := l.channel, l.route
	defer func() { l.channel, l.route = was, wasRoute }()
	l.channel = l.addChannel(name)
	l.exec(`UPDATE notify_channels SET config = jsonb_build_object('url', $2::text) WHERE id = $1`, l.channel, url)
	l.route = l.addRoute(name, l.channel)
	for range n {
		l.alert("pending")
	}
	l.exec(`UPDATE notify_outbox SET next_attempt_at = now() WHERE channel_id = $1`, l.channel)
	return l.channel
}

// of lists the states of a channel's messages.
func (l *lab) of(channel int64) string {
	l.t.Helper()
	return one[string](l, `SELECT string_agg(state || ' ' || attempts || ' ' || claimed_by, ',' ORDER BY id) FROM notify_outbox WHERE channel_id = $1`, channel)
}

func TestAnEndpointThatDoesNotAnswerHoldsUpNobodyElse(t *testing.T) {
	l := newLab(t)
	silent, err := notifysim.NewReceiver()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = silent.Close() })
	silent.SetBehaviour(notifysim.Behaviour{Delay: 5 * time.Minute})
	l.cfg.HTTPTimeout = time.Hour
	l.cfg.StaleClaimAfter = 0 // anything that nobody is busy with counts as left behind
	l.exec(`UPDATE notify_routes SET enabled = false WHERE id = $1`, l.route)
	stuck := l.queue("stuck", silent.URL(), 3)
	l.queue("first", l.rx.URL(), 1)

	d := l.dispatcher("a")
	d.sendFor = 100 * time.Millisecond
	stop := l.start(d)
	eventually(t, "both have a message", func() bool { return silent.Count() == 1 && l.rx.Count() == 1 })
	l.queue("second", l.rx.URL(), 1)
	eventually(t, "an alert that comes later is told while the first endpoint is still waited for", func() bool { return l.rx.Count() == 2 })
	// Several cycles have passed, and took nothing from the one that is still at it.
	if got := l.of(stuck); got != "pending 0 a,pending 0 a,pending 0 a" || silent.Count() != 1 {
		t.Errorf("%d requests to the endpoint that does not answer, whose messages are %q", silent.Count(), got)
	}
	stop()
	if got := l.of(stuck); got != "pending 0 ,pending 0 ,pending 0 " {
		t.Errorf("after the stop its messages are %q, want them left for others", got)
	}
}

func TestAnEndpointThatCannotBeReachedIsTriedOnceInACycle(t *testing.T) {
	l := newLab(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln.Close()
	// With the end of the first alert, which has to wait for its announcement and is not tried.
	l.exec(`UPDATE notify_routes SET enabled = false WHERE id = $1`, l.route)
	gone := l.queue("gone", "http://"+ln.Addr().String(), 3)
	first := one[int64](l, `SELECT min(alert_id) FROM notify_outbox WHERE channel_id = $1`, gone)
	l.resolve(first)
	l.notify(model.NotifyAlertResolve, first)
	l.exec(`UPDATE notify_outbox SET attempts = 4 WHERE id = (SELECT max(id) FROM notify_outbox WHERE channel_id = $1 AND kind = 'alert.fire')`, gone)

	rep := l.dispatch(l.dispatcher("a"))
	if rep.Messages != 1 || rep.Claimed != 4 {
		t.Errorf("%d requests for %d messages, want 1 for 4", rep.Messages, rep.Claimed)
	}
	if got := l.of(gone); got != "pending 1 ,pending 1 ,failed 5 ,pending 0 " {
		t.Errorf("the messages are %q", got)
	}
	if n := one[int](l, `SELECT count(*) FROM notify_outbox WHERE channel_id = $1 AND kind = 'alert.fire' AND last_error LIKE '%dial tcp%'`, gone); n != 3 {
		t.Errorf("%d messages say why they were not delivered, want 3", n)
	}
	// All of it can be read in the delivery log, and it was one failure.
	if got := l.log(gone); got != "retrying 1 , failed 1 gave up, retrying 1 not tried" {
		t.Errorf("the delivery log has %q", got)
	}
	if n := one[int](l, `SELECT consec_failures FROM notify_channels WHERE id = $1`, gone); n != 1 {
		t.Errorf("%d consecutive failures for one connection that was refused", n)
	}
}

// log lists the attempts of a channel: what came of them, with how many messages, and whether
// they were attempts at all.
func (l *lab) log(channel int64) string {
	l.t.Helper()
	return one[string](l, `SELECT string_agg(outcome || ' ' || batched || ' ' || COALESCE(substring(error FROM '^(gave up|not tried)'), ''), ', ' ORDER BY id) FROM notify_deliveries WHERE channel_id = $1`, channel)
}

func TestAPageThatIsLostCanBeFoundByItsName(t *testing.T) {
	l := newLab(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln.Close()
	l.page("http://" + ln.Addr().String())
	l.due(2)
	l.exec(`UPDATE notify_outbox SET attempts = 4, payload = payload || jsonb_build_object('title', 'Page ' || alert_id) WHERE tenant_id = $1`, l.tenant)
	l.dispatch(l.dispatcher("a"))
	if n := one[int](l, `SELECT count(*) FROM notify_outbox o JOIN notify_deliveries d ON d.outbox_id = o.id
		WHERE o.tenant_id = $1 AND o.state = 'failed' AND d.outcome = 'failed' AND d.error LIKE '%Page ' || o.alert_id`, l.tenant); n != 2 {
		t.Errorf("%d of 2 lost pages are named in the delivery log: %s", n, l.log(l.channel))
	}
}

func TestWhatHasNoLimitHasTheUsual(t *testing.T) {
	if n := (Config{}).attempts(); n != DefaultConfig().MaxAttempts || n == 0 {
		t.Errorf("%d attempts", n)
	}
	s := senders(Config{}, Guard{})
	if s[model.ChannelEmail].(emailSender).timeout <= 0 || s[model.ChannelPagerDuty].(pagerDutySender).timeout <= 0 {
		t.Error("an endpoint that never answers is waited for without end")
	}
}

// A relay is slow for all the channels that use it, and there can be more of them than places.
func TestSlowMailServersDoNotHoldUpAPage(t *testing.T) {
	l := newLab(t)
	l.cfg.Workers = 1
	l.cfg.SMTPTimeout = time.Hour
	asked := make(chan struct{}, 100)
	at := mailServer(t, func(string) string { asked <- struct{}{}; return silence })
	d := l.dispatcher("a")
	d.sendFor = 100 * time.Millisecond
	l.exec(`UPDATE notify_routes SET enabled = false WHERE id = $1`, l.route)
	for _, name := range []string{"mail 1", "mail 2"} {
		l.exec(`UPDATE notify_channels SET kind = 'email', config = $2 WHERE id = $1`, l.queue(name, "", 1), mailConfig(at.Port, "a@example.net"))
	}
	pager := l.queue("pager", "", 1)
	l.exec(`UPDATE notify_channels SET kind = 'pagerduty', config = jsonb_build_object('pagerduty_url', $2::text) WHERE id = $1`, pager, l.rx.URL())
	l.exec(`UPDATE notify_outbox SET next_attempt_at = now() + interval '1 hour' WHERE channel_id = $1`, pager)
	l.start(d)
	select {
	case <-asked:
	case <-time.After(30 * time.Second):
		t.Fatal("no mail was begun")
	}
	l.exec(`UPDATE notify_outbox SET next_attempt_at = now() WHERE channel_id = $1`, pager)
	eventually(t, "the page goes out while every place for mail is taken", func() bool { return l.rx.Count() == 1 })
}

func TestTheDatabaseComingBackIsAllThatAPageWaitsFor(t *testing.T) {
	l := newLab(t)
	name := fmt.Sprintf("refuse_renewal_%d", l.tenant)
	l.exec(fmt.Sprintf(`CREATE FUNCTION %s() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN RAISE EXCEPTION 'not now' USING ERRCODE = '25006'; END $$`, name))
	l.exec(fmt.Sprintf(`CREATE TRIGGER %s BEFORE UPDATE ON notify_outbox FOR EACH ROW
		WHEN (NEW.tenant_id = %d AND OLD.claimed_by = 'a' AND NEW.claimed_by = 'a') EXECUTE FUNCTION %s()`, name, l.tenant, name))
	comesBack := sync.OnceFunc(func() { l.exec(fmt.Sprintf(`DROP FUNCTION %s CASCADE`, name)) })
	t.Cleanup(comesBack)
	l.due(3)
	d := l.dispatcher("a")
	l.dispatch(d)
	if got := l.outbox(); got != "pending 0 a,pending 0 a,pending 0 a" {
		t.Fatalf("the messages are %q, want them claimed and not sent", got)
	}
	comesBack()
	l.dispatch(d)
	if got := l.outbox(); got != "sent 1 ,sent 1 ,sent 1 " {
		t.Errorf("with the database back the messages are %q", got)
	}
}

func TestASlowEndpointLetsOthersHaveTheirTurn(t *testing.T) {
	l := newLab(t)
	l.due(3)
	d := l.dispatcher("a")
	d.turnFor = 0
	for _, want := range []string{"sent 1 ,pending 0 ,pending 0 ", "sent 1 ,sent 1 ,pending 0 ", "sent 1 ,sent 1 ,sent 1 "} {
		l.dispatch(d)
		if got := l.outbox(); got != want {
			t.Fatalf("the messages are %q, want %q", got, want)
		}
	}
}

func TestOnlyWhatWasNeverSeenCountsAsUnreached(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	hook := Target{Kind: model.ChannelWebhook, Config: model.ChannelConfig{URL: "http://" + ln.Addr().String()}}
	send := func() Result {
		return webhookSender{guard: testGuard(), timeout: 5 * time.Second}.Send(t.Context(), hook, []model.Notification{sampleAlert(model.SevMajor, "x")})
	}
	go func() {
		if conn, err := ln.Accept(); err == nil {
			_, _ = conn.Read(make([]byte, 1))
			conn.Close()
		}
	}()
	if r := send(); r.Unreached || !r.Retryable {
		t.Errorf("an endpoint that took the request and hung up: %+v", r)
	}
	ln.Close()
	if r := send(); !r.Unreached || !r.Retryable {
		t.Errorf("an endpoint that is not there: %+v", r)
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

func TestADeliveryThatIsNotedWhileOthersAreRecordedIsKept(t *testing.T) {
	l := newLab(t)
	l.due(2)
	ids := one[[]int64](l, `SELECT array_agg(id ORDER BY id) FROM notify_outbox WHERE tenant_id = $1`, l.tenant)
	d := l.dispatcher("a")
	d.unrecorded = []delivery{{ids: ids[:1]}}

	// Recording waits for this row, and meanwhile another channel's delivery cannot be recorded.
	tx, err := l.Pool().Begin(l.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(l.ctx) }()
	if _, err := tx.Exec(l.ctx, `SELECT 1 FROM notify_outbox WHERE id = $1 FOR UPDATE`, ids[0]); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- d.recordDelivered(l.ctx) }()
	eventually(t, "the recording waits", func() bool {
		return one[bool](l, `SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock' AND query LIKE '%notify_outbox%')`)
	})
	d.mu.Lock()
	d.unrecorded = append(d.unrecorded, delivery{ids: ids[1:]})
	d.mu.Unlock()
	if err := tx.Commit(l.ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if err := d.recordDelivered(l.ctx); err != nil {
		t.Fatal(err)
	}
	if got := l.outbox(); got != "sent 1 ,sent 1 " {
		t.Errorf("the messages are %q, want both recorded as sent", got)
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
