package notify

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/pratapdalai/vantage-nms/internal/model"
	"github.com/pratapdalai/vantage-nms/internal/notifysim"
)

// bothWays runs a test with the deletion of the lab's rule, and with that of its device.
func bothWays(t *testing.T, test func(t *testing.T, l *lab, remove func())) {
	for _, what := range []string{"rule", "device"} {
		t.Run(what, func(t *testing.T) {
			l := newLab(t)
			test(t, l, func() {
				t.Helper()
				last := l.enq.LastWord(l.ctx, l.tenant, "Closed because of a deletion.", "asha@example.net")
				var err error
				if what == "rule" {
					err = l.DeleteAlertRule(l.ctx, l.tenant, l.rule, last)
				} else {
					err = l.DeleteDevice(l.ctx, l.tenant, l.device, last)
				}
				if err != nil {
					t.Fatal(err)
				}
			})
		})
	}
}

func TestDeletingARuleOrADeviceEndsWhatWasAnnounced(t *testing.T) {
	bothWays(t, func(t *testing.T, l *lab, remove func()) {
		pager := l.addChannel("pager")
		l.exec(`UPDATE notify_channels SET kind = 'pagerduty', config = jsonb_build_object('pagerduty_url', config->>'url') WHERE id = $1`, pager)
		paged := l.addRoute("paged", pager)
		quietRoute := l.addRoute("no resolves", l.channel)
		l.exec(`UPDATE notify_routes SET on_resolve = false WHERE id = $1`, quietRoute)
		l.addRoute("new", l.channel) // has announced nothing
		ending := func(name, columns string) {
			l.exec(`UPDATE notify_routes SET on_fire = false, on_incident = false, `+columns+` WHERE id = $1`, l.addRoute(name, l.channel))
		}
		ending("ends", "min_severity = 'major'") // asks to hear of nothing else
		ending("grave", "min_severity = 'critical'")
		ending("elsewhere", `selector = '{"roles":["edge"]}'`)
		// Asks for incidents too, and was not told of any alert.
		l.exec(`UPDATE notify_routes SET on_fire = false WHERE id = $1`, l.addRoute("incidents", l.channel))

		// What was announced, and by whom, and what is left to say about it.
		want := map[int64]string{}
		add := func(fire, rows string, then func(id int64)) {
			id := l.alert(fire)
			if then != nil {
				then(id)
			}
			want[id] = rows
		}
		add("sent", "ends ops", nil)
		add("pending", "ends ops", nil)
		add("sent", "ends ops", func(id int64) { l.exec(`UPDATE alerts SET state = 'acknowledged' WHERE id = $1`, id) })
		// Withheld by now, but it has fired, and that is known.
		add("sent", "ends ops", func(id int64) {
			l.exec(`UPDATE alerts SET state = 'suppressed', suppress_reason = 'maintenance_window' WHERE id = $1`, id)
		})
		add("", "", func(id int64) {
			l.exec(`UPDATE alerts SET state = 'suppressed', suppress_reason = 'maintenance_window', fired_at = NULL WHERE id = $1`, id)
		})
		add("sent", "ends ops", func(id int64) { l.exec(`UPDATE notify_outbox SET kind = 'alert.withheld' WHERE alert_id = $1`, id) })
		add("sent", "ends ops paged", func(id int64) {
			l.exec(`INSERT INTO notify_outbox (tenant_id, channel_id, route_id, kind, alert_id, payload, state) SELECT tenant_id, $2, $3, kind, alert_id, payload, 'failed' FROM notify_outbox WHERE alert_id = $1`, id, pager, paged)
		})
		add("sent", "ops", l.resolve) // a moment ago, and the sweep has not come by yet
		add("sent", "ends", func(id int64) { l.exec(`UPDATE notify_outbox SET route_id = $2 WHERE alert_id = $1`, id, quietRoute) })
		add("", "ends", nil)
		add("", "", func(id int64) { l.exec(`UPDATE alerts SET state = 'pending' WHERE id = $1`, id) })
		add("failed", "ends", nil)
		add("dropped", "ends", nil)
		add("sent", "", func(id int64) {
			l.exec(`UPDATE alerts SET state = 'resolved', resolved_at = now() - interval '3 days' WHERE id = $1`, id)
		})

		remove()
		for id, rows := range want {
			got := one[string](l, `SELECT COALESCE(string_agg(r.name, ' ' ORDER BY r.name), '') FROM notify_outbox o JOIN notify_routes r ON r.id = o.route_id
				WHERE o.tenant_id = $1 AND o.kind = 'alert.resolve' AND o.dedup_key = $2`, l.tenant, fmt.Sprintf("vantage-alert-%d", id))
			if got != rows {
				t.Errorf("alert %d: its end is recorded for %q, want %q", id, got, rows)
			}
		}
		if n := one[int](l, `SELECT count(*) FROM alerts WHERE tenant_id = $1`, l.tenant); n != 0 {
			t.Errorf("%d alerts are left", n)
		}
		l.dispatch(l.dispatcher("a"))
		last, _ := l.rx.Last()
		var plain string
		for _, r := range l.rx.Received() {
			if r.Parsed["kind"] == "alert.resolve" {
				plain = string(r.Body)
			}
		}
		if !strings.Contains(plain, "Resolved: alert") || !strings.Contains(plain, "Closed because of a deletion.") {
			t.Errorf("the message does not say what happened: %s (last: %s)", plain, last.Body)
		}
	})
}

// The announcement is being retried when its alert is deleted. The end must not overtake it.
func TestTheEndOfADeletedAlertWaitsForItsAnnouncement(t *testing.T) {
	bothWays(t, func(t *testing.T, l *lab, remove func()) {
		d := l.dispatcher("a")
		l.rx.SetBehaviour(notifysim.Behaviour{Status: 503, FailTimes: 1})
		id := l.alert("")
		l.notify(model.NotifyAlertFire, id)
		l.dispatch(d) // fails, and is due again in half a minute
		remove()
		l.dispatch(d)
		l.dispatch(d)
		if got := l.got(); got != "alert.fire" {
			t.Fatalf("sent %q; the resolve has to wait for the announcement", got)
		}
		l.exec(`UPDATE notify_outbox SET next_attempt_at = now() WHERE tenant_id = $1`, l.tenant)
		l.dispatch(d)
		l.dispatch(d)
		if got := l.got(); got != "alert.fire alert.fire alert.resolve" {
			t.Errorf("sent %q", got)
		}
	})
}

func TestNothingIsSaidAboutAnAlertThatWasDeletedAMomentAgo(t *testing.T) {
	bothWays(t, func(t *testing.T, l *lab, remove func()) {
		id := l.alert("")
		s, err := l.AlertForNotify(l.ctx, l.tenant, id)
		if err != nil {
			t.Fatal(err)
		}
		remove()
		item := model.OutboxItem{TenantID: l.tenant, ChannelID: l.channel, RouteID: l.route, Kind: model.NotifyAlertFire, AlertID: &id, DeviceID: &s.Device.ID}
		if _, ok, err := l.Enqueue(l.ctx, item); ok || err != nil {
			t.Errorf("%v, %v", ok, err)
		}
	})
}

// An alert can be stored, and its message recorded, while its rule or device is being deleted.
// Whichever comes first, a pager that is told of it is told of its end.
func TestDeletingWaitsForAMessageThatIsBeingRecorded(t *testing.T) {
	bothWays(t, func(t *testing.T, l *lab, remove func()) {
		id := l.alert("")
		tx, err := l.Pool().Begin(l.ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(l.ctx) }()
		if _, err := tx.Exec(l.ctx, `INSERT INTO notify_outbox (tenant_id, channel_id, route_id, kind, dedup_key, alert_id, payload)
			VALUES ($1, $2, $3, 'alert.fire', $4, $5, '{"kind":"alert.fire"}')`, l.tenant, l.channel, l.route, fmt.Sprintf("vantage-alert-%d", id), id); err != nil {
			t.Fatal(err)
		}
		done := make(chan struct{})
		go func() { defer close(done); remove() }()
		eventually(t, "the deletion waits for the message", func() bool {
			return one[bool](l, `SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock' AND query LIKE 'SELECT id FROM alerts%')`)
		})
		if err := tx.Commit(l.ctx); err != nil {
			t.Fatal(err)
		}
		<-done
		l.dispatch(l.dispatcher("a"))
		if got := l.got(); got != "alert.fire alert.resolve" {
			t.Errorf("sent %q", got)
		}
	})
}

func TestTheIncidentOfADeletedDeviceIsOver(t *testing.T) {
	l := newLab(t)
	d := l.dispatcher("a")
	other := one[int64](l, `INSERT INTO devices (tenant_id, hostname, mgmt_ip) VALUES ($1, 'r2', '10.0.0.2') RETURNING id`, l.tenant)
	for _, dev := range []int64{l.device, other} {
		if _, _, err := l.OpenIncident(l.ctx, model.Incident{TenantID: l.tenant, Title: fmt.Sprintf("incident %d", dev), Severity: model.SevCritical, RootCauseDeviceID: &dev}); err != nil {
			t.Fatal(err)
		}
	}
	l.dispatch(d)
	if err := l.DeleteDevice(l.ctx, l.tenant, l.device, l.enq.LastWord(l.ctx, l.tenant, "", "")); err != nil {
		t.Fatal(err)
	}
	l.dispatch(d)
	if got := l.got(); got != "incident.open incident.open incident.resolve" {
		t.Errorf("sent %q", got)
	}
	if last, _ := l.rx.Last(); !strings.Contains(string(last.Body), fmt.Sprintf("Resolved: incident %d", l.device)) {
		t.Errorf("the resolve is about something else: %s", last.Body)
	}
}

// ---------------------------------------------------------------------------
// Withheld alerts
// ---------------------------------------------------------------------------

// withheld adds an alert that the engine withholds because r9 is down.
func (l *lab) withheld(device int64) int64 {
	l.t.Helper()
	l.n++
	root := one[int64](l, `INSERT INTO devices (tenant_id, hostname, mgmt_ip) VALUES ($1, 'r9', '10.0.9.1'::inet + $2::int) RETURNING id`, l.tenant, l.n)
	return one[int64](l, `INSERT INTO alerts (tenant_id, rule_id, device_id, fingerprint, severity, state, suppress_reason, summary, root_cause_device_id)
		VALUES ($1, $2, $3, $4, 'major', 'suppressed', 'dependency_down', $4, $5) RETURNING id`, l.tenant, l.rule, device, fmt.Sprintf("alert %d", l.n), root)
}

func (l *lab) wantWithheld(route int64) {
	l.t.Helper()
	l.exec(`UPDATE notify_routes SET include_suppressed = true WHERE id = $1`, route)
}

func (l *lab) all(alert int64) string {
	l.t.Helper()
	return one[string](l, `SELECT COALESCE(string_agg(kind || ' ' || state, ', ' ORDER BY id), '') FROM notify_outbox WHERE alert_id = $1`, alert)
}

func TestAWithheldAlertNamesItsCause(t *testing.T) {
	l := newLab(t)
	l.wantWithheld(l.route)
	l.withheld(l.device)
	l.dispatch(l.dispatcher("a"))
	last, _ := l.rx.Last()
	for _, want := range []string{"Withheld (r9 is down): MAJOR: alert 1", "because r9 is down, and this is most likely a consequence of that", `"suppress_reason":"dependency_down"`} {
		if !strings.Contains(string(last.Body), want) {
			t.Errorf("%q is not in %s", want, last.Body)
		}
	}
}

// Alerts that a route does not cover must not use up the limit of a sweep in which one that it
// does cover comes last. And a route may ask for devices by their labels.
func TestTheSweepForWithheldAlertsCountsOnlyWhatIsWanted(t *testing.T) {
	l := newLab(t)
	l.wantWithheld(l.route)
	l.exec(`UPDATE notify_routes SET selector = '{"labels":{"team":"core"}}' WHERE id = $1`, l.route)
	for range 5 {
		l.withheld(l.device)
	}
	ours := l.withheld(one[int64](l, `INSERT INTO devices (tenant_id, hostname, mgmt_ip, labels) VALUES ($1, 'r2', '10.0.0.2', '{"team":"core"}') RETURNING id`, l.tenant))
	got, err := l.UntoldWithheldAlerts(l.ctx, l.tenant, time.Hour, 1)
	if err != nil || len(got) != 1 || got[0].AlertID != ours || got[0].RouteID != l.route {
		t.Fatalf("%+v, %v", got, err)
	}
	if n := l.enq.ReconcileWithheld(l.ctx, l.tenant, got); n != 1 {
		t.Errorf("%d messages were recorded, want 1", n)
	}
	if got, err := l.UntoldWithheldAlerts(l.ctx, l.tenant, time.Hour, 1); err != nil || len(got) != 0 {
		t.Errorf("found again: %+v, %v", got, err)
	}
}

func TestThatAnAlertIsWithheldIsNotSaidAfterItHasFired(t *testing.T) {
	l := newLab(t)
	l.wantWithheld(l.route)
	d := l.dispatcher("a")
	fires := func(id int64) {
		t.Helper()
		l.exec(`UPDATE alerts SET state = 'firing', suppress_reason = '', fired_at = now() WHERE id = $1`, id)
	}

	// It fired between the sweep's looking and recording.
	early := l.withheld(l.device)
	found, err := l.UntoldWithheldAlerts(l.ctx, l.tenant, time.Hour, 10)
	if err != nil || len(found) != 1 {
		t.Fatal(found, err)
	}
	fires(early)
	item := model.OutboxItem{TenantID: l.tenant, ChannelID: l.channel, RouteID: l.route, Kind: model.NotifyAlertWithheld, AlertID: &early}
	if ok, err := l.EnqueueWhileOpen(l.ctx, item); ok || err != nil {
		t.Errorf("recorded that an alert is withheld that is firing: %v, %v", ok, err)
	}
	l.resolve(early)

	// It fired while the message was being retried. The real alert does not wait for it.
	id := l.withheld(l.device)
	l.rx.SetBehaviour(notifysim.Behaviour{Status: 503, FailTimes: 1})
	l.dispatch(d)
	fires(id)
	l.notify(model.NotifyAlertFire, id)
	l.dispatch(d)
	if got := l.got(); got != "alert.withheld alert.fire" {
		t.Fatalf("sent %q", got)
	}
	// Nor does its end.
	l.resolve(id)
	l.notify(model.NotifyAlertResolve, id)
	l.dispatch(d)
	l.exec(`UPDATE notify_outbox SET next_attempt_at = now() WHERE tenant_id = $1 AND state = 'pending'`, l.tenant)
	l.dispatch(d)
	if got := l.got(); got != "alert.withheld alert.fire alert.resolve" {
		t.Errorf("sent %q", got)
	}
	if got := l.all(id); got != "alert.withheld dropped, alert.fire sent, alert.resolve sent" {
		t.Errorf("recorded %q", got)
	}
}

// Its end waits for the message that an alert is withheld, as for any other announcement.
func TestTheEndOfAWithheldAlertComesAfterIt(t *testing.T) {
	bothWays(t, func(t *testing.T, l *lab, remove func()) {
		l.wantWithheld(l.route)
		d := l.dispatcher("a")
		l.rx.SetBehaviour(notifysim.Behaviour{Status: 503, FailTimes: 1})
		id := l.withheld(l.device)
		l.dispatch(d)
		if got := l.all(id); got != "alert.withheld pending" {
			t.Fatalf("recorded %q", got)
		}
		remove()
		l.dispatch(d)
		if got := l.got(); got != "alert.withheld" {
			t.Fatalf("sent %q", got)
		}
		l.exec(`UPDATE notify_outbox SET next_attempt_at = now() WHERE tenant_id = $1`, l.tenant)
		l.dispatch(d)
		l.dispatch(d)
		if got := l.got(); got != "alert.withheld alert.withheld alert.resolve" {
			t.Errorf("sent %q", got)
		}
	})
}

// Whether a route has been told of an alert does not depend on whether it was told that the
// alert is withheld or that it fires.
func TestAWithheldAlertHasBeenAnnounced(t *testing.T) {
	l := newLab(t)
	l.wantWithheld(l.route)
	l.addRoute("not asked", l.channel)
	d := l.dispatcher("a")
	id := l.withheld(l.device)
	l.dispatch(d)
	if err := l.AckAlert(l.ctx, l.tenant, id, "asha@example.net"); err != nil {
		t.Fatal(err)
	}
	l.notify(model.NotifyAlertAck, id)
	l.resolve(id)
	l.notify(model.NotifyAlertResolve, id)
	if got := l.rows(id); got != "alert.withheld@ops alert.ack@ops alert.resolve@ops" {
		t.Errorf("recorded %q", got)
	}
	for range 3 {
		l.dispatch(d)
	}
	if got := l.got(); got != "alert.withheld alert.ack alert.resolve" {
		t.Errorf("sent %q", got)
	}
}

// The end of an alert is kept as long as one of its announcements has arrived or still may, and
// dropped after that, also if the alert itself has been deleted.
func TestAFailedAnnouncementEndsWhatFollowsUnlessAnotherArrived(t *testing.T) {
	for _, deleted := range []bool{false, true} {
		for _, c := range []struct{ withheld, fire, want string }{
			{"pending", "", "dropped"},
			{"sent", "pending", "sent"},
			{"dropped", "pending", "dropped"},
			{"", "pending", "dropped"},
		} {
			l := newLab(t)
			id := l.alert("")
			for _, m := range []struct{ kind, key, state string }{{"alert.withheld", "-withheld", c.withheld}, {"alert.fire", "", c.fire}} {
				if m.state != "" {
					l.fire(id, m.state)
					l.exec(`UPDATE notify_outbox SET kind = $2, dedup_key = dedup_key || $3 WHERE alert_id = $1 AND kind = 'alert.fire'`, id, m.kind, m.key)
				}
			}
			if deleted {
				if err := l.DeleteAlertRule(l.ctx, l.tenant, l.rule, l.enq.LastWord(l.ctx, l.tenant, "", "")); err != nil {
					t.Fatal(err)
				}
			} else {
				l.resolve(id)
				l.notify(model.NotifyAlertResolve, id)
			}
			l.exec(`UPDATE notify_outbox SET next_attempt_at = now(), attempts = 4 WHERE tenant_id = $1 AND state = 'pending' AND kind <> 'alert.resolve'`, l.tenant)
			l.rx.SetBehaviour(notifysim.Behaviour{Status: 503, FailTimes: 1})
			d := l.dispatcher("a")
			l.dispatch(d)
			l.exec(`UPDATE notify_outbox SET next_attempt_at = now() WHERE tenant_id = $1 AND state = 'pending'`, l.tenant)
			l.dispatch(d)
			if got := one[string](l, `SELECT COALESCE(max(state), 'none') FROM notify_outbox WHERE tenant_id = $1 AND kind = 'alert.resolve'`, l.tenant); got != c.want {
				t.Errorf("deleted %v, withheld message %q, fire %q: the resolve is %s, want %s", deleted, c.withheld, c.fire, got, c.want)
			}
		}
	}
}
