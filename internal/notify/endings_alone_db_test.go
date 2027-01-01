package notify

import (
	"strings"
	"testing"
	"time"
)

// A route that asks only for the end of alerts closes tickets that something else opened. It
// hears of every end, however the alert ended.
func TestARouteThatAsksOnlyForEndingsHearsOfTheAlertsOfAnEditedRule(t *testing.T) {
	for _, enabled := range []bool{true, false} {
		l := newLab(t)
		l.exec(`UPDATE notify_routes SET on_resolve = false WHERE id = $1`, l.route)
		ending := func(name, columns string) {
			l.exec(`UPDATE notify_routes SET on_fire = false, on_incident = false, `+columns+` WHERE id = $1`, l.addRoute(name, l.channel))
		}
		ending("ends", "min_severity = 'major'")
		ending("grave", "min_severity = 'critical'")
		ending("elsewhere", `selector = '{"roles":["edge"]}'`)
		ending("changed since", `updated_at = now() + interval '1 minute'`)
		ending("off", "enabled = false")

		fired, withheld, never, old := l.alert(""), l.alert(""), l.alert(""), l.alert("")
		l.exec(`UPDATE alerts SET state = 'suppressed', suppress_reason = 'maintenance_window' WHERE id = ANY($1)`, []int64{withheld, never})
		l.exec(`UPDATE alerts SET fired_at = NULL WHERE id = $1`, never)
		l.exec(`UPDATE alerts SET state = 'resolved', resolved_at = now() - interval '3 days' WHERE id = $1`, old)
		rule, err := l.GetAlertRule(l.ctx, l.tenant, l.rule)
		if err != nil {
			t.Fatal(err)
		}
		rule.Enabled = enabled
		if _, err := l.SaveAlertRule(l.ctx, rule); err != nil {
			t.Fatal(err)
		}
		d := l.dispatcher("a")
		l.dispatch(d)
		l.dispatch(d)
		for id, want := range map[int64]string{fired: "alert.resolve@ends", withheld: "alert.resolve@ends", never: "", old: ""} {
			if got := l.rows(id); got != want {
				t.Errorf("enabled %v, alert %d: %q is recorded, want %q", enabled, id, got, want)
			}
		}
		why := "Its rule was changed"
		if !enabled {
			why = "Its rule was disabled"
		}
		if last, _ := l.rx.Last(); !strings.Contains(string(last.Body), why) {
			t.Errorf("the message does not say why it ended: %s", last.Body)
		}
	}
}

func TestTheSweepForEndingsAloneCountsOnlyWhatIsWanted(t *testing.T) {
	l := newLab(t)
	l.exec(`UPDATE notify_routes SET on_fire = false, on_incident = false, selector = '{"labels":{"team":"core"}}' WHERE id = $1`, l.route)
	for range 3 {
		l.resolve(l.alert(""))
	}
	l.device = one[int64](l, `INSERT INTO devices (tenant_id, hostname, mgmt_ip, labels) VALUES ($1, 'r2', '10.0.0.2', '{"team":"core"}') RETURNING id`, l.tenant)
	ours := l.alert("")
	l.resolve(ours)
	if n, err := l.enq.ReconcileEndingsAlone(l.ctx, l.tenant, time.Hour, 1); n != 1 || err != nil {
		t.Errorf("%d were recorded, %v", n, err)
	}
	if got := l.rows(ours); got != "alert.resolve@ops" {
		t.Errorf("%q is recorded", got)
	}
	if n, err := l.enq.ReconcileEndingsAlone(l.ctx, l.tenant, time.Hour, 1); n != 0 || err != nil {
		t.Errorf("found again: %d, %v", n, err)
	}
}

// Before it has lasted as long as its rule demands, there is nothing to withhold.
func TestAShortSpikeIsNotAWithheldAlert(t *testing.T) {
	l := newLab(t)
	l.wantWithheld(l.route)
	l.exec(`UPDATE alert_rules SET for_duration_sec = 300 WHERE id = $1`, l.rule)
	id := l.withheld(l.device)
	l.exec(`UPDATE alerts SET starts_at = now() - interval '4 minutes', last_seen_at = now() WHERE id = $1`, id)
	d := l.dispatcher("a")
	l.dispatch(d)
	if got := l.got(); got != "" {
		t.Errorf("sent %q after four of five minutes", got)
	}
	l.exec(`UPDATE alerts SET starts_at = last_seen_at - interval '5 minutes' WHERE id = $1`, id)
	l.dispatch(d)
	if got := l.got(); got != "alert.withheld" {
		t.Errorf("sent %q after five minutes", got)
	}
}
