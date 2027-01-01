package alerting

import (
	"context"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pratapdalai/vantage-nms/internal/config"
	"github.com/pratapdalai/vantage-nms/internal/dbfault"
	"github.com/pratapdalai/vantage-nms/internal/model"
	"github.com/pratapdalai/vantage-nms/internal/store"
)

// told records what the engine tells, as "fire r1" or "resolve r1 port1".
type told struct {
	noopNotifier
	said []string
}

func (n *told) NotifyAlert(_ context.Context, kind model.NotifyKind, _ model.Alert, dev model.Device, iface *model.Interface, _, _ string) {
	s := strings.TrimPrefix(string(kind), "alert.") + " " + dev.Hostname
	if iface != nil {
		s += " " + iface.Name
	}
	n.said = append(n.said, s)
}

func (n *told) NotifyIncident(_ context.Context, kind model.NotifyKind, _ model.Incident) {
	n.said = append(n.said, string(kind))
}

// next returns what was told since it was asked last.
func (n *told) next() string {
	s := strings.Join(n.said, ", ")
	n.said = nil
	return s
}

// listen has the engine tell a recorder.
func (l *engineLab) listen() *told {
	n := &told{}
	l.engine.SetNotifier(n)
	return n
}

// measure stores one measurement as if it had just arrived.
func (l *engineLab) measure(device int64, iface *int64, metric string, value float64) {
	l.t.Helper()
	l.exec(`INSERT INTO metrics (time, tenant_id, device_id, if_id, metric, value) VALUES (clock_timestamp(), $1, $2, $3, $4, $5)`,
		l.tenant, device, iface, metric, value)
}

// pass lets time go by, by moving everything there is into the past.
func (l *engineLab) pass(d time.Duration) {
	l.t.Helper()
	for id, since := range l.engine.held {
		l.engine.held[id] = since.Add(-d)
	}
	l.exec(`SELECT ensure_metrics_partition(day) FROM (SELECT DISTINCT (time - $2::interval)::date AS day FROM metrics WHERE tenant_id = $1) d`, l.tenant, d.String())
	l.exec(`SELECT ensure_events_partition(day) FROM (SELECT DISTINCT (time - $2::interval)::date AS day FROM events WHERE tenant_id = $1) d`, l.tenant, d.String())
	l.exec(`UPDATE metrics SET time = time - $2::interval WHERE tenant_id = $1`, l.tenant, d.String())
	l.exec(`UPDATE events SET time = time - $2::interval, received_at = received_at - $2::interval WHERE tenant_id = $1`, l.tenant, d.String())
	l.exec(`UPDATE alerts SET starts_at = starts_at - $2::interval, last_seen_at = last_seen_at - $2::interval, fired_at = fired_at - $2::interval, firing_since = firing_since - $2::interval,
		resolved_at = resolved_at - $2::interval, acked_at = acked_at - $2::interval WHERE tenant_id = $1`, l.tenant, d.String())
	l.exec(`UPDATE devices SET last_seen = last_seen - $2::interval, last_polled = last_polled - $2::interval, last_changed = last_changed - $2::interval
		WHERE tenant_id = $1`, l.tenant, d.String())
	l.exec(`UPDATE incidents SET starts_at = starts_at - $2::interval, resolved_at = resolved_at - $2::interval WHERE tenant_id = $1`, l.tenant, d.String())
}

func (l *engineLab) poll(status string, devices ...int64) {
	l.t.Helper()
	for _, d := range devices {
		if err := l.MarkPolled(l.ctx, d, model.DeviceStatus(status)); err != nil {
			l.t.Fatal(err)
		}
	}
}

// port adds an interface that is meant to be up.
func (l *engineLab) port(device int64, index int) int64 {
	l.t.Helper()
	return l.id(`INSERT INTO interfaces (tenant_id, device_id, ifindex, name, iftype, admin_status, oper_status)
		VALUES ($1, $2, $3::int, 'port' || $3::int, 6, 'up', 'up') RETURNING id`, l.tenant, device, index)
}

// portRule raises an alert at once for a port that is down.
func (l *engineLab) portRule() int64 {
	l.t.Helper()
	return l.id(`INSERT INTO alert_rules (tenant_id, name, target_kind, metric, comparison, threshold, severity, for_duration_sec, clear_duration_sec)
		VALUES ($1, 'port down', 'interface', 'if.oper_status', 'lt', 1, 'major', 0, 0) RETURNING id`, l.tenant)
}

// eventRule counts syslog messages that contain a word.
func (l *engineLab) eventRule(word, clearMode, target string) int64 {
	l.t.Helper()
	clearing := `{}`
	if clearMode == "match" {
		clearing = `{"kinds":["syslog"],"pattern":"OVER"}`
	}
	return l.id(`INSERT INTO alert_rules (tenant_id, name, kind, target_kind, metric, comparison, threshold, severity, for_duration_sec, clear_duration_sec,
			window_sec, clear_mode, event_match, clear_match)
		VALUES ($1, $2, 'event', $4, 'event.count', 'gte', 1, 'major', 0, 0, 3600, $3, jsonb_build_object('kinds', jsonb_build_array('syslog'), 'pattern', $2::text), $5) RETURNING id`,
		l.tenant, word, clearMode, target, clearing)
}

func (l *engineLab) event(device int64, message string) {
	l.t.Helper()
	if err := l.EnsureEventPartitions(l.ctx, 1); err != nil {
		l.t.Fatal(err)
	}
	l.t.Cleanup(func() { l.exec(`DELETE FROM events WHERE tenant_id = $1`, l.tenant) })
	l.exec(`INSERT INTO events (time, received_at, tenant_id, kind, source_ip, device_id, severity_num, severity, message)
		SELECT clock_timestamp(), clock_timestamp(), $1, 'syslog', mgmt_ip, id, 3, 'major', $3 FROM devices WHERE id = $2`, l.tenant, device, message)
}

func (l *engineLab) text(sql string, args ...any) (s string) {
	l.t.Helper()
	if err := l.Pool().QueryRow(l.ctx, sql, args...).Scan(&s); err != nil {
		l.t.Fatalf("%v\n%s", err, sql)
	}
	return s
}

// An alert whose target leaves the scope of its rule is looked at by nothing else. It ends, the
// pager hears of it, and the alert says why. One about which nothing is known stays.
func TestAnAlertEndsWhenItsTargetIsNoLongerWatched(t *testing.T) {
	device := func(set string) func(*engineLab) {
		return func(l *engineLab) { l.exec(`UPDATE devices SET `+set+` WHERE id = $1`, l.devices[0]) }
	}
	port := func(set string) func(*engineLab) {
		return func(l *engineLab) { l.exec(`UPDATE interfaces SET `+set+` WHERE device_id = $1`, l.devices[0]) }
	}
	// silent stops the measurements, with polls after them that found the device as it says. Each
	// is the result over SNMP and to ping, with the time after it.
	const none = -1
	type poll struct {
		snmp, ping float64
		then       time.Duration
	}
	silent := func(status string, polls ...poll) func(*engineLab) {
		return func(l *engineLab) {
			l.exec(`DELETE FROM metrics WHERE tenant_id = $1`, l.tenant)
			l.pass(time.Minute)
			for _, p := range polls {
				l.measure(l.devices[0], nil, model.MetricICMPReachable, p.ping)
				if p.snmp != none {
					l.measure(l.devices[0], nil, model.MetricSNMPReachable, p.snmp)
				}
				l.poll(status, l.devices[0])
				l.pass(p.then)
			}
		}
	}
	steady := []poll{{1, 1, 3 * time.Minute}, {1, 1, time.Second}}
	for _, c := range []struct {
		what string
		do   func(*engineLab)
		why  string // empty if the alert is to stay
	}{
		{"the port is shut", port(`admin_status = 'down'`), "shut down in the configuration"},
		{"the port is not monitored", port(`monitored = false`), "interface is not monitored"},
		{"a poll loses the admin status", port(`admin_status = 'unknown'`), ""},
		{"it is not known what type the port is", port(`iftype = 0`), ""},
		{"the port is a logical one", port(`iftype = 53`), "does not cover this interface"},
		{"the device is not monitored", device(`monitored = false`), "device is not monitored"},
		{"the device has another role", device(`role = 'firewall'`), "does not cover this device"},
		{"the line card is gone", silent("up", steady...), "does not report this value"},
		{"the device goes down", silent("down", steady...), ""},
		{"the SNMP agent stops answering", silent("degraded", poll{1, 1, 3 * time.Minute}, poll{0, 1, time.Second}), ""},
		{"the line card is gone from a device that does not answer to ping", silent("degraded", poll{1, 0, 3 * time.Minute}, poll{1, 0, time.Second}), "does not report this value"},
		{"the credential is removed", func(l *engineLab) {
			device(`credential_id = NULL`)(l)
			silent("degraded", poll{none, 1, 3 * time.Minute}, poll{none, 1, time.Second})(l)
		}, "no SNMP credential any more"},
		{"the line card is gone from a device that is polled every quarter of an hour", func(l *engineLab) {
			device(`poll_interval_sec = 900`)(l)
			silent("up", poll{1, 1, 15 * time.Minute}, poll{1, 1, time.Second})(l)
		}, "does not report this value"},
		{"nobody asked for an hour, and then once", silent("up", poll{1, 1, time.Hour}, poll{1, 1, time.Second}), ""},
		{"the SNMP agent has just begun to answer again", silent("up", poll{1, 1, 2 * time.Minute}, poll{0, 1, time.Minute}, poll{1, 1, time.Second}), ""},
		{"it goes silent in a maintenance window", func(l *engineLab) {
			l.exec(`INSERT INTO maintenance_windows (tenant_id, name, selector, starts_at, ends_at) VALUES ($1, 'work', '{}', now() - interval '1 minute', now() + interval '1 hour')`, l.tenant)
			silent("up", steady...)(l)
		}, ""},
		{"it is only not polled again yet", func(l *engineLab) { l.exec(`DELETE FROM metrics WHERE tenant_id = $1`, l.tenant) }, ""},
	} {
		t.Run(c.what, func(t *testing.T) {
			l := newEngineLab(t, 1)
			l.exec(`UPDATE devices SET role = 'switch', credential_id = $2 WHERE tenant_id = $1`, l.tenant,
				l.id(`INSERT INTO credentials (tenant_id, name, kind, secret_enc) VALUES ($1, 'c', 'snmp_v2c', '') RETURNING id`, l.tenant))
			l.exec(`UPDATE alert_rules SET selector = '{"roles":["switch"],"physical_only":true}' WHERE id = $1`, l.portRule())
			p := l.port(l.devices[0], 1)
			l.poll("up", l.devices[0])
			l.measure(l.devices[0], &p, model.MetricIfOperStatus, 0)
			n := l.listen()
			l.cycle()
			if got := n.next(); got != "fire r1 port1" {
				t.Fatalf("told %q", got)
			}
			c.do(l)
			l.cycle()
			l.cycle()
			want, tells := "firing open", ""
			if c.why != "" {
				want, tells = "resolved", "resolve r1 port1"
			}
			if got := l.alerts(); got != want {
				t.Errorf("the alert is %q, want %q", got, want)
			}
			if got := n.next(); got != tells {
				t.Errorf("told %q, want %q", got, tells)
			}
			if got := l.text(`SELECT ended_because FROM alerts WHERE tenant_id = $1`, l.tenant); !strings.Contains(got, c.why) || c.why == "" && got != "" {
				t.Errorf("the alert says that it ended because %q", got)
			}
		})
	}
}

func TestAnEventAlertEndsWhenItsDeviceLeavesTheRule(t *testing.T) {
	l := newEngineLab(t, 1)
	l.exec(`UPDATE devices SET role = 'switch' WHERE id = $1`, l.devices[0])
	for _, mode := range []string{"window", "match", "manual"} {
		l.exec(`UPDATE alert_rules SET selector = '{"roles":["switch"]}' WHERE id = $1`, l.eventRule("FAULT"+mode, mode, "device"))
		l.event(l.devices[0], "FAULT"+mode)
	}
	l.cycle()
	if got := l.alerts(); got != "firing open, firing open, firing open" {
		t.Fatalf("the alerts are %q", got)
	}
	l.exec(`UPDATE devices SET role = 'firewall' WHERE id = $1`, l.devices[0])
	l.cycle()
	got := l.text(`SELECT string_agg(r.clear_mode || ' ' || a.state, ', ' ORDER BY r.clear_mode) FROM alerts a JOIN alert_rules r ON r.id = a.rule_id WHERE a.tenant_id = $1`, l.tenant)
	// What a person has to close records something that has happened, whatever the device is now.
	if got != "manual firing, match resolved, window resolved" {
		t.Errorf("the alerts are %q", got)
	}
}

// A cycle costs a few queries for each rule, and nothing for each thing that is watched.
func TestAHealthyEstateDoesNotCostAQueryForEachTarget(t *testing.T) {
	asked := func(devices int) int {
		l := newEngineLab(t, devices)
		l.portRule()
		for _, metric := range []string{model.MetricICMPReachable, model.MetricSNMPReachable} {
			l.exec(`INSERT INTO alert_rules (tenant_id, name, target_kind, metric, comparison, threshold, severity) VALUES ($1, $2, 'device', $2, 'lt', 1, 'critical')`, l.tenant, metric)
			l.exec(`INSERT INTO metrics (time, tenant_id, device_id, metric, value) SELECT now(), $1, id, $2, 1 FROM devices WHERE tenant_id = $1`, l.tenant, metric)
		}
		l.exec(`INSERT INTO interfaces (tenant_id, device_id, ifindex, name, iftype, admin_status, oper_status)
			SELECT $1, d.id, n, 'port' || n, 6, 'up', 'up' FROM devices d, generate_series(1, 8) n WHERE d.tenant_id = $1`, l.tenant)
		l.exec(`INSERT INTO metrics (time, tenant_id, device_id, if_id, metric, value) SELECT now(), $1, device_id, id, $2, 1 FROM interfaces WHERE tenant_id = $1`,
			l.tenant, model.MetricIfOperStatus)
		p, dsn, err := dbfault.Open(os.Getenv("VANTAGE_TEST_DATABASE_URL"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(p.Close)
		st, err := store.Open(l.ctx, dsn, l.log)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(st.Close)
		l.engine = New(st, config.AlertingConfig{Interval: time.Minute, DataWindow: 5 * time.Minute, DependencySuppression: true,
			CollectorScope: defaultScopeConfig()}, l.log)
		before := p.Asked()
		if rep := l.cycle(); rep.TargetsEvaluated != devices*10 || rep.Opened != 0 {
			t.Fatalf("%d targets were looked at and %d alerts opened, want %d and none", rep.TargetsEvaluated, rep.Opened, devices*10)
		}
		return p.Asked() - before
	}
	few, many := asked(1), asked(40)
	t.Logf("%d statements", few)
	if many != few {
		t.Errorf("a cycle takes %d statements for 1 device and %d for 40", few, many)
	}
	if few > 25 {
		t.Errorf("a cycle with four rules takes %d statements", few)
	}
}

// "For five minutes" means that it was so for five minutes.
func TestAConditionHasToLastBeforeItFires(t *testing.T) {
	const bad, good = 99, 1
	setup := func(t *testing.T) (*engineLab, *told) {
		l := newEngineLab(t, 1)
		l.exec(`UPDATE alert_rules SET for_duration_sec = 300, clear_duration_sec = 300 WHERE id = $1`, l.rule)
		l.engine.cfg.DataWindow = 10 * time.Minute
		return l, l.listen()
	}
	step := func(l *engineLab, value float64, then time.Duration) {
		l.measure(l.devices[0], nil, "cpu.util", value)
		l.cycle()
		l.pass(then)
	}

	t.Run("two spikes", func(t *testing.T) {
		l, n := setup(t)
		step(l, bad, time.Minute)
		if got := l.alerts(); got != "pending open" {
			t.Fatalf("after the first the alert is %q", got)
		}
		step(l, good, 5*time.Minute)
		// Not a row for each spike either, in a table that is kept for ever.
		if got := l.alerts(); got != "" {
			t.Errorf("it is over, and there is still %q", got)
		}
		step(l, bad, 0)
		if got := l.alerts(); got != "pending open" || n.next() != "" {
			t.Errorf("after the second the alert is %q", got)
		}
	})
	t.Run("all the time", func(t *testing.T) {
		l, n := setup(t)
		for range 5 {
			step(l, bad, time.Minute)
		}
		if got := l.alerts(); got != "pending open" || n.next() != "" {
			t.Fatalf("after four minutes the alert is %q", got)
		}
		step(l, bad, time.Minute)
		if got := l.alerts(); got != "firing open" || n.next() != "fire r1" {
			t.Errorf("after five minutes the alert is %q", got)
		}
		// From here on it is somebody's concern, and one good value is not the end of it.
		step(l, good, 2*time.Minute)
		step(l, bad, 5*time.Minute)
		if got := l.alerts(); got != "firing open" || n.next() != "" {
			t.Errorf("after a gap of two minutes the alert is %q", got)
		}
		step(l, good, 0)
		if got := l.alerts(); got != "resolved" || n.next() != "resolve r1" {
			t.Errorf("at the end the alert is %q", got)
		}
	})
	t.Run("one value and then nothing", func(t *testing.T) {
		l, n := setup(t)
		step(l, bad, 6*time.Minute)
		l.cycle()
		if got := l.alerts(); got != "pending open" || n.next() != "" {
			t.Errorf("a single measurement made the alert %q", got)
		}
		l.pass(6 * time.Minute)
		l.cycle()
		if got := l.alerts(); got != "pending open" {
			t.Errorf("the device was not asked again, and there is %q", got)
		}
		l.poll("up", l.devices[0])
		l.cycle()
		if got := l.alerts(); got != "" {
			t.Errorf("it was asked and did not report the value, and there is %q", got)
		}
	})
	t.Run("one value and then no poll", func(t *testing.T) {
		l, n := setup(t)
		step(l, bad, 11*time.Minute)
		l.cycle()
		if got := l.alerts(); got != "" || n.next() != "" {
			t.Errorf("the device has not been asked for a long time, and there is %q", got)
		}
	})
	// The data window is shorter than the time between two polls.
	for _, c := range []struct {
		values []float64
		want   string
		told   string
	}{
		{[]float64{bad, bad}, "firing open", "fire r1"},
		{[]float64{bad, good, bad}, "pending open", ""},
		{[]float64{bad, bad, good, good}, "resolved", "fire r1, resolve r1"},
	} {
		t.Run(fmt.Sprintf("a poll every quarter of an hour that finds %v", c.values), func(t *testing.T) {
			l, n := setup(t)
			l.exec(`UPDATE devices SET poll_interval_sec = 900 WHERE id = $1`, l.devices[0])
			for i, v := range c.values {
				if i > 0 {
					for range 3 {
						l.pass(5 * time.Minute)
						l.cycle()
					}
				}
				l.poll("up", l.devices[0])
				l.measure(l.devices[0], nil, "cpu.util", v)
				l.cycle()
			}
			if got := l.alerts(); got != c.want {
				t.Errorf("the alert is %q, want %q", got, c.want)
			}
			if got := n.next(); got != c.told {
				t.Errorf("told %q, want %q", got, c.told)
			}
		})
	}
	t.Run("two spikes in a maintenance window", func(t *testing.T) {
		l, n := setup(t)
		w := l.id(`INSERT INTO maintenance_windows (tenant_id, name, selector, starts_at, ends_at) VALUES ($1, 'work', '{}', now() - interval '1 hour', now() + interval '1 hour') RETURNING id`, l.tenant)
		step(l, bad, time.Minute)
		if got := l.alerts(); got != "suppressed open" {
			t.Fatalf("in the window the alert is %q", got)
		}
		step(l, good, 5*time.Minute)
		l.exec(`DELETE FROM maintenance_windows WHERE id = $1`, w)
		step(l, bad, 0)
		if got := l.alerts(); got != "pending open" || n.next() != "" {
			t.Errorf("after the window the alert is %q", got)
		}
	})
}

func TestAnAcknowledgementLastsAsLongAsTheAlert(t *testing.T) {
	window := func(l *engineLab) (end func()) {
		w := l.id(`INSERT INTO maintenance_windows (tenant_id, name, selector, starts_at, ends_at) VALUES ($1, 'work', '{}', now() - interval '1 minute', now() + interval '1 hour') RETURNING id`, l.tenant)
		return func() { l.exec(`DELETE FROM maintenance_windows WHERE id = $1`, w) }
	}
	ack := func(l *engineLab) {
		if err := l.AckAlert(l.ctx, l.tenant, l.id(`SELECT id FROM alerts WHERE tenant_id = $1`, l.tenant), "asha"); err != nil {
			l.t.Fatal(err)
		}
	}
	for _, c := range []struct {
		what string
		do   func(l *engineLab)
		told string
	}{
		{"acknowledged, and withheld after that", func(l *engineLab) {
			l.cycle()
			ack(l)
			defer window(l)()
			l.cycle()
		}, "fire r1"},
		{"acknowledged while it is withheld", func(l *engineLab) {
			defer window(l)()
			l.cycle()
			ack(l)
			l.cycle()
		}, ""},
	} {
		t.Run(c.what, func(t *testing.T) {
			l := newEngineLab(t, 1)
			l.load(99)
			n := l.listen()
			c.do(l)
			if got := l.alerts(); got != "suppressed open" {
				t.Fatalf("while it is withheld the alert is %q", got)
			}
			if err := l.RefreshAlert(l.ctx, l.id(`SELECT id FROM alerts WHERE tenant_id = $1`, l.tenant), 99, model.AlertFiring, "", nil, nil); err == nil {
				t.Error("an evaluation that had not seen the acknowledgement would have the alert fire")
			}
			l.cycle()
			l.cycle()
			if got := l.alerts(); got != "acknowledged open" {
				t.Errorf("after that the alert is %q", got)
			}
			if got := n.next(); got != c.told {
				t.Errorf("told %q, want %q", got, c.told)
			}
		})
	}
}

// campus is a network in which core1 and core2 carry dist, which carries access. The tree knows
// only one way to dist, by core1.
type campus struct {
	*engineLab
	core1, core2, dist, access int64
	up1, up2, down, spare      int64 // the ports of dist
}

func newCampus(t *testing.T) *campus {
	t.Helper()
	l := &campus{engineLab: newEngineLab(t, 4)}
	l.core1, l.core2, l.dist, l.access = l.devices[0], l.devices[1], l.devices[2], l.devices[3]
	for i, name := range []string{"core1", "core2", "dist", "access"} {
		l.exec(`UPDATE devices SET hostname = $2 WHERE id = $1`, l.devices[i], name)
	}
	l.up1, l.up2, l.down, l.spare = l.port(l.dist, 1), l.port(l.dist, 2), l.port(l.dist, 3), l.port(l.dist, 4)
	l.link(l.core1, nil, l.dist, &l.up1)
	l.link(l.core2, nil, l.dist, &l.up2)
	l.link(l.dist, &l.down, l.access, nil)
	l.depend(l.core1, nil)
	l.depend(l.core2, nil)
	l.depend(l.dist, &l.core1)
	l.depend(l.access, &l.dist)
	l.poll("up", l.devices...)
	return l
}

// all lists the open alerts with their cause, by device.
func (l *engineLab) all() string {
	l.t.Helper()
	return l.text(`SELECT COALESCE(string_agg(d.hostname || ' ' || a.state || COALESCE(' ' || rc.hostname, ''), ', ' ORDER BY d.hostname), '')
		FROM alerts a JOIN devices d ON d.id = a.device_id LEFT JOIN devices rc ON rc.id = a.root_cause_device_id WHERE a.tenant_id = $1 AND a.resolved_at IS NULL`, l.tenant)
}

// core1 has been down for a minute, or for longer.
func TestADeviceThatAnswersHasItsOwnFaultsReported(t *testing.T) {
	longAgo := func(l *campus) {
		l.exec(`UPDATE devices SET last_changed = last_changed - interval '1 hour' WHERE id = $1`, l.core1)
	}
	for _, c := range []struct {
		what string
		do   func(l *campus)
		want string // state, cause and what is told
		says string
	}{
		{"it is busy", func(l *campus) { l.measure(l.dist, nil, "cpu.util", 99) }, "firing - fire dist", ""},
		{"it was busy before core1 failed, and was not polled since", func(l *campus) {
			l.exec(`UPDATE devices SET last_seen = now() - interval '2 minutes' WHERE id = $1`, l.dist)
			l.exec(`INSERT INTO metrics (time, tenant_id, device_id, metric, value) VALUES (now() - interval '2 minutes', $1, $2, 'cpu.util', 99)`, l.tenant, l.dist)
		}, "suppressed core1 ", "proves to be fine without it"},
		// It answered once more after core1 had failed. That can be chance.
		{"it goes down soon after core1", func(l *campus) {
			l.poll("down", l.dist)
			l.measure(l.dist, nil, "cpu.util", 99)
		}, "suppressed core1 ", "is unreachable because core1 is down"},
		{"it goes down an hour after core1", func(l *campus) {
			longAgo(l)
			l.poll("down", l.dist)
			l.measure(l.dist, nil, "cpu.util", 99)
		}, "firing - fire dist", ""},
		{"it loses packets soon after core1 failed", func(l *campus) {
			l.exec(`UPDATE alert_rules SET metric = $2, threshold = 10 WHERE id = $1`, l.rule, model.MetricICMPLossPct)
			l.measure(l.dist, nil, model.MetricICMPLossPct, 50)
		}, "suppressed core1 ", "leads through core1"},
		{"it loses packets an hour after core1 failed", func(l *campus) {
			longAgo(l)
			l.exec(`UPDATE alert_rules SET metric = $2, threshold = 10 WHERE id = $1`, l.rule, model.MetricICMPLossPct)
			l.measure(l.dist, nil, model.MetricICMPLossPct, 50)
		}, "firing - fire dist", ""},
		{"its port to core1 is down", func(l *campus) { l.measure(l.dist, &l.up1, model.MetricIfOperStatus, 0) }, "suppressed core1 ", "leads to core1"},
		{"its port to core2 is down", func(l *campus) { l.measure(l.dist, &l.up2, model.MetricIfOperStatus, 0) }, "firing - fire dist port2", ""},
		{"a port that leads nowhere is down", func(l *campus) { l.measure(l.dist, &l.spare, model.MetricIfOperStatus, 0) }, "firing - fire dist port4", ""},
		// To say so of any port would hide what is wrong with the others.
		{"it is not known which port leads to core1", func(l *campus) {
			l.exec(`UPDATE links SET a_if_id = NULL, b_if_id = NULL WHERE $1 IN (a_device_id, b_device_id)`, l.core1)
			l.measure(l.dist, &l.up1, model.MetricIfOperStatus, 0)
		}, "firing - fire dist port1", ""},
		{"the port to a device behind it is down, and so is that", func(l *campus) {
			l.poll("down", l.access)
			l.measure(l.dist, &l.down, model.MetricIfOperStatus, 0)
		}, "firing - fire dist port3", ""},
		{"core2 has lost core1", func(l *campus) {
			p := l.port(l.core2, 1)
			l.link(l.core1, nil, l.core2, &p)
			l.measure(l.core2, &p, model.MetricIfOperStatus, 0)
		}, "suppressed core1 ", "leads to core1"},
		{"it reports that a session with core1 is lost", func(l *campus) {
			l.eventRule("SESSION", "match", "device")
			l.event(l.dist, "SESSION with 10.0.0.2 lost")
		}, "suppressed core1 ", "about core1"},
		{"the session is with another address of core1", func(l *campus) {
			l.exec(`INSERT INTO interface_addresses (interface_id, device_id, tenant_id, addr) VALUES ($1, $2, $3, '192.0.2.1/30')`, l.port(l.core1, 9), l.core1, l.tenant)
			l.eventRule("SESSION", "match", "device")
			l.event(l.dist, "SESSION with 192.0.2.1 lost")
		}, "suppressed core1 ", "about core1"},
		{"the session is with somebody else", func(l *campus) {
			l.eventRule("SESSION", "match", "device")
			l.event(l.dist, "SESSION with 10.0.0.2 lost")
			l.event(l.dist, "SESSION with 10.0.0.22 lost")
		}, "firing - fire dist", ""},
	} {
		t.Run(c.what, func(t *testing.T) {
			l := newCampus(t)
			l.portRule()
			l.poll("down", l.core1)
			l.pass(time.Minute)
			l.poll("up", l.core2, l.dist, l.access)
			c.do(l)
			n := l.listen()
			l.cycle()
			got := l.text(`SELECT a.state || ' ' || COALESCE(rc.hostname, '-') FROM alerts a LEFT JOIN devices rc ON rc.id = a.root_cause_device_id WHERE a.tenant_id = $1`, l.tenant) + " " + n.next()
			if got != c.want {
				t.Errorf("%q, want %q", got, c.want)
			}
			if says := l.text(`SELECT COALESCE(enrichment->>'explanation', '') FROM alerts WHERE tenant_id = $1`, l.tenant); !strings.Contains(says, c.says) || c.says == "" && says != "" {
				t.Errorf("the alert says %q", says)
			}

			// And once core1 is back, what is still wrong is news. But what was measured, or
			// reported, before that does not show that it is.
			if strings.HasPrefix(c.want, "suppressed") {
				l.poll("up", l.core1)
				l.cycle()
				if got := l.alerts() + n.next(); got != "suppressed open" {
					t.Errorf("with core1 just back the alert is %q", got)
				}
				l.exec(`UPDATE devices SET last_changed = last_changed - interval '3 minutes' WHERE id = ANY($1)`, []int64{l.core1, l.dist})
				l.cycle()
				if got := l.alerts(); got != "firing open" || !strings.HasPrefix(n.next(), "fire ") {
					t.Errorf("when the time for news is over, the alert is %q", got)
				}
				if says := l.text(`SELECT COALESCE(enrichment->>'explanation', '') FROM alerts WHERE tenant_id = $1`, l.tenant); says != "" {
					t.Errorf("it still says %q", says)
				}
			}
		})
	}
}

func (l *engineLab) link(a int64, aPort *int64, b int64, bPort *int64) {
	l.t.Helper()
	l.exec(`INSERT INTO links (tenant_id, a_device_id, a_if_id, b_device_id, b_if_id, source) VALUES ($1, $2, $3, $4, $5, 'lldp')`, l.tenant, a, aPort, b, bPort)
}

func (l *engineLab) depend(device int64, parent *int64) {
	l.t.Helper()
	l.exec(`INSERT INTO device_dependencies (tenant_id, device_id, parent_device_id, depth, downstream_count) VALUES ($1, $2, $3, 0, 0)`, l.tenant, device, parent)
}

func TestTheTreeInMemoryKnowsWhatTheDatabaseKnows(t *testing.T) {
	l := newEngineLab(t, 30)
	for i, d := range l.devices {
		if i == 0 {
			l.depend(d, nil)
		} else {
			l.depend(d, &l.devices[(i-1)/2])
		}
		if i%4 == 1 || i%7 == 3 {
			l.poll("down", d)
		}
		// Some have answered since the ones above them failed, and some of those just once more.
		l.exec(`UPDATE devices SET poll_interval_sec = $2, last_seen = now() - $3::int * interval '1 minute', last_changed = now() - $4::int * interval '1 minute' WHERE id = $1`,
			d, []int{30, 60, 600}[i%3], i*7%40, i*11%50)
	}
	l.exec(`UPDATE devices SET last_changed = NULL WHERE id = $1`, l.devices[1])
	// A loop, which bad topology data can contain.
	l.exec(`UPDATE device_dependencies SET parent_device_id = $2 WHERE device_id = $1`, l.devices[0], l.devices[29])
	tree, err := l.DependencyTree(l.ctx, l.tenant)
	if err != nil {
		t.Fatal(err)
	}
	states, err := l.DeviceStates(l.ctx, l.tenant)
	if err != nil {
		t.Fatal(err)
	}
	explained, stepped, unexplained := 0, 0, 0
	for _, d := range l.devices {
		want, wantFound, err := l.FailedAncestor(l.ctx, d)
		if err != nil {
			t.Fatal(err)
		}
		got, found := tree.FailedAncestor(d, states)
		switch {
		case found:
			explained++
		case len(got.Failed) > 0:
			stepped++
		}
		if !found && states[d].Failed() {
			unexplained++
		}
		got.Since, got.Failed = time.Time{}, nil
		if found != wantFound || fmt.Sprint(got) != fmt.Sprint(want) {
			t.Errorf("device %d: %v %+v, want %v %+v", d, found, got, wantFound, want)
		}
	}
	if explained == 0 || stepped == 0 || unexplained == 0 {
		t.Errorf("%d are explained, %d not although something above them is down, and %d are down on their own: this does not test much", explained, stepped, unexplained)
	}
	ev, err := l.VisibilitySnapshot(l.ctx, l.tenant, time.Minute)
	if err != nil || ev.Unexplained != unexplained {
		t.Errorf("the check of the collector counts %d devices that nothing explains, want %d: %v", ev.Unexplained, unexplained, err)
	}
}

func TestAnAlertThatWasClosedByHandStaysClosed(t *testing.T) {
	for _, mode := range []string{"manual", "match"} {
		for _, target := range []string{"device", "interface"} {
			t.Run(mode+" "+target, func(t *testing.T) {
				l := newEngineLab(t, 2)
				word := "WRITTEN"
				if target == "interface" {
					word = `WRITTEN (\S+)`
				}
				l.eventRule(word, mode, target)
				n := l.listen()
				l.event(l.devices[0], "WRITTEN x")
				l.cycle()
				if got := n.next(); got != "fire r1" {
					t.Fatalf("told %q", got)
				}
				if err := l.CloseAlert(l.ctx, l.tenant, l.id(`SELECT id FROM alerts WHERE tenant_id = $1`, l.tenant), "asha"); err != nil {
					t.Fatal(err)
				}
				l.cycle()
				if got := l.alerts(); got != "resolved" {
					t.Fatalf("it was closed, and the alerts are %q", got)
				}
				// Another device, and the same one again.
				l.event(l.devices[1], "WRITTEN x")
				l.event(l.devices[0], "WRITTEN x")
				l.cycle()
				if got := n.next(); got != "fire r1, fire r2" && got != "fire r2, fire r1" {
					t.Errorf("after two new events, told %q", got)
				}
				if got := l.text(`SELECT string_agg(value::text, ' ') FROM alerts WHERE tenant_id = $1 AND resolved_at IS NULL`, l.tenant); got != "1 1" {
					t.Errorf("the new alerts count %q events, want one each", got)
				}
			})
		}
	}
	t.Run("not by hand", func(t *testing.T) {
		l := newEngineLab(t, 1)
		l.eventRule("WRITTEN", "manual", "device")
		l.event(l.devices[0], "WRITTEN")
		l.cycle()
		id := l.id(`SELECT id FROM alerts WHERE tenant_id = $1`, l.tenant)
		if err := l.AckAlert(l.ctx, l.tenant, id, "asha"); err != nil {
			t.Fatal(err)
		}
		if err := l.ResolveAlert(l.ctx, id); err != nil {
			t.Fatal(err)
		}
		l.cycle()
		if got := l.alerts(); got != "resolved, firing open" {
			t.Errorf("nobody has closed it, and the alerts are %q", got)
		}
	})
	t.Run("a rule that closes on its window", func(t *testing.T) {
		l := newEngineLab(t, 1)
		l.eventRule("FLAP", "window", "device")
		l.event(l.devices[0], "FLAP")
		l.cycle()
		if err := l.CloseAlert(l.ctx, l.tenant, l.id(`SELECT id FROM alerts WHERE tenant_id = $1`, l.tenant), "asha"); err != nil {
			t.Fatal(err)
		}
		l.cycle()
		if got := l.alerts(); got != "resolved, firing open" {
			t.Errorf("the condition still holds, and the alerts are %q", got)
		}
	})
}

// scopeLab is an estate that has gone dark, with an engine whose database can be made to fail.
func scopeLab(t *testing.T) (l *engineLab, n *told, p *dbfault.Proxy, start func()) {
	t.Helper()
	l = newEngineLab(t, 6)
	l.exec(`UPDATE alert_rules SET metric = $2, comparison = 'lt', threshold = 1 WHERE id = $1`, l.rule, model.MetricSNMPReachable)
	l.exec(`INSERT INTO metrics (time, tenant_id, device_id, metric, value) SELECT now(), $1, id, $2, 0 FROM devices WHERE tenant_id = $1`, l.tenant, model.MetricSNMPReachable)
	p, dsn, err := dbfault.Open(os.Getenv("VANTAGE_TEST_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	st, err := store.Open(l.ctx, dsn, l.log)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	n = &told{}
	start = func() {
		l.engine = New(st, config.AlertingConfig{Interval: time.Minute, DataWindow: 5 * time.Minute, DependencySuppression: true, CollectorScope: defaultScopeConfig()}, l.log)
		l.engine.SetNotifier(n)
	}
	start()
	l.cycle()
	if got := n.next(); got != "incident.open" {
		t.Fatalf("told %q", got)
	}
	return l, n, p, start
}

const darkness = "suppressed open, suppressed open, suppressed open, suppressed open, suppressed open, suppressed open"

// That it cannot be told whether the estate is visible does not mean that it is.
func TestAFailedQueryDoesNotEndTheCollectorIncident(t *testing.T) {
	l, n, p, start := scopeLab(t)
	stays := func(what string) {
		t.Helper()
		if got := l.alerts(); got != darkness {
			t.Errorf("%s: the alerts are %q", what, got)
		}
		if got := n.next(); got != "" {
			t.Errorf("%s: told %q", what, got)
		}
	}
	p.Fail("latest_snmp", 1)
	l.cycle()
	stays("one query fails")
	p.Fail("latest_snmp", -1)
	l.cycle()
	stays("it goes on failing")
	start()
	l.cycle()
	stays("another server takes over")
	l.engine.scopeDoubt.since = time.Now().Add(-benefitOfDoubt - time.Second)
	l.cycle()
	if got := n.next(); strings.Count(got, "fire") != 6 || strings.Contains(got, "incident") {
		t.Errorf("after some minutes the alerts have to go out, and the incident is not over: told %q", got)
	}
	p.Clear()
	l.exec(`UPDATE metrics SET value = 1 WHERE tenant_id = $1`, l.tenant)
	l.cycle()
	if got := n.next(); strings.Count(got, "resolve r") != 6 || strings.Count(got, "incident.resolve") != 1 {
		t.Errorf("at the end, told %q", got)
	}
}

func TestTheCollectorIncidentEndsWithTheCheck(t *testing.T) {
	open := func(l *engineLab) int64 {
		return l.id(`SELECT count(*) FROM incidents WHERE tenant_id = $1 AND resolved_at IS NULL`, l.tenant)
	}
	t.Run("switched off", func(t *testing.T) {
		l, n, _, _ := scopeLab(t)
		l.engine.cfg.CollectorScope.Enabled = false
		l.exec(`UPDATE alert_rules SET enabled = false WHERE tenant_id = $1`, l.tenant)
		l.cycle()
		if got := n.next(); got != "incident.resolve" || open(l) != 0 {
			t.Errorf("told %q, and %d incidents are open", got, open(l))
		}
	})
	t.Run("no rule left", func(t *testing.T) {
		l, n, _, _ := scopeLab(t)
		l.exec(`UPDATE alert_rules SET enabled = false WHERE tenant_id = $1`, l.tenant)
		l.cycle()
		if got := n.next(); got != "" || open(l) != 1 {
			t.Errorf("the devices are still not seen: told %q, and %d incidents are open", got, open(l))
		}
		l.exec(`UPDATE metrics SET value = 1 WHERE tenant_id = $1`, l.tenant)
		l.cycle()
		if got := n.next(); got != "incident.resolve" || open(l) != 0 {
			t.Errorf("they are seen again: told %q, and %d incidents are open", got, open(l))
		}
	})
}

func TestTheUpstreamThatCannotBeReadIsNotTakenForHealthy(t *testing.T) {
	l := newEngineLab(t, 3)
	l.exec(`UPDATE alert_rules SET metric = $2, comparison = 'lt', threshold = 1 WHERE id = $1`, l.rule, model.MetricICMPReachable)
	l.depend(l.devices[0], nil)
	l.depend(l.devices[1], &l.devices[0])
	l.depend(l.devices[2], &l.devices[0])
	l.poll("down", l.devices...)
	p, dsn, err := dbfault.Open(os.Getenv("VANTAGE_TEST_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	st, err := store.Open(l.ctx, dsn, l.log)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	l.engine = New(st, config.AlertingConfig{Interval: time.Minute, DataWindow: 5 * time.Minute, DependencySuppression: true}, l.log)
	n := l.listen()
	p.Fail("FROM device_dependencies", -1)
	l.cycle()
	if got := n.next(); got != "" {
		t.Errorf("told %q", got)
	}
	p.Clear()
	l.cycle()
	if got := n.next(); got != "fire r1" {
		t.Errorf("told %q, want the one that is the cause", got)
	}
}

// The engine knows the status of a device from the start of its cycle.
func TestTheEngineDoesNotOverwriteWhatThePollerFoundOut(t *testing.T) {
	l := newEngineLab(t, 3)
	l.exec(`UPDATE alert_rules SET metric = $2, comparison = 'lt', threshold = 1 WHERE id = $1`, l.rule, model.MetricICMPReachable)
	l.depend(l.devices[0], nil)
	l.depend(l.devices[1], &l.devices[0])
	l.depend(l.devices[2], &l.devices[0])
	l.poll("up", l.devices...)
	l.pass(time.Hour)
	l.poll("down", l.devices...)
	l.exec(`UPDATE devices SET last_polled = last_polled - interval '20 seconds', last_changed = last_changed - interval '20 seconds' WHERE tenant_id = $1`, l.tenant)
	at := func(column string) string {
		return l.text(`SELECT string_agg(`+column+`::text, ' ' ORDER BY id) FROM devices WHERE tenant_id = $1`, l.tenant)
	}
	polled, changed := at("last_polled"), at("last_changed")
	for _, d := range l.devices {
		l.measure(d, nil, model.MetricICMPReachable, 0)
	}
	l.engine.SetNotifier(&meanwhile{once: func() { // r1 fires first, and r3 comes back then
		l.exec(`UPDATE devices SET status = 'up' WHERE id = $1`, l.devices[2])
	}})
	l.cycle()
	if got := at("status"); got != "down unreachable up" {
		t.Errorf("the devices are %q", got)
	}
	if at("last_polled") != polled || at("last_changed") != changed {
		t.Error("an evaluation counts as a poll, or as a change of the device")
	}
	l.poll("down", l.devices[1])
	if at("last_changed") != changed {
		t.Error("a device that goes on being out of reach has changed")
	}
	l.poll("up", l.devices[1])
	if at("last_changed") == changed {
		t.Error("a device that answers again has not changed")
	}
}

// refuse has the database refuse what is stored about the alerts of a device, the way it does
// to end a deadlock, for as often as given.
func (l *engineLab) refuse(device int64, times int) {
	l.t.Helper()
	name := fmt.Sprintf("refuse_%d", device)
	l.exec(`CREATE SEQUENCE ` + name)
	l.exec(fmt.Sprintf(`CREATE FUNCTION %s() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
		IF NEW.device_id = %d THEN
			IF nextval('%s') <= %d THEN RAISE EXCEPTION 'deadlock detected' USING ERRCODE = '40P01'; END IF;
		END IF;
		RETURN NEW; END $$`, name, device, name, times))
	l.exec(fmt.Sprintf(`CREATE TRIGGER %s BEFORE INSERT OR UPDATE ON alerts FOR EACH ROW EXECUTE FUNCTION %s()`, name, name))
	l.t.Cleanup(func() {
		l.exec(`DROP TRIGGER ` + name + ` ON alerts`)
		l.exec(`DROP FUNCTION ` + name + `()`)
		l.exec(`DROP SEQUENCE ` + name)
	})
}

func TestADeadlockCostsOneTargetOneCycle(t *testing.T) {
	l := newEngineLab(t, 3)
	l.load(99)
	l.refuse(l.devices[0], 1)
	n := l.listen()
	l.cycle()
	if got := n.next(); got != "fire r2, fire r3" {
		t.Errorf("told %q, want the two others", got)
	}
	l.cycle()
	if got := n.next(); got != "fire r1" {
		t.Errorf("in the next cycle, told %q", got)
	}
}

func TestSavingARuleGetsOverADeadlock(t *testing.T) {
	l := newEngineLab(t, 3)
	l.load(99)
	l.cycle()
	l.refuse(l.devices[1], 2)
	r, err := l.GetAlertRule(l.ctx, l.tenant, l.rule)
	if err != nil {
		t.Fatal(err)
	}
	r.Threshold = 95
	if r, err = l.SaveAlertRule(l.ctx, r); err != nil || r.Threshold != 95 {
		t.Fatalf("the change is lost: %v", err)
	}
	if got := l.alerts(); got != "resolved, resolved, resolved" {
		t.Errorf("the alerts are %q", got)
	}
	if got := l.text(`SELECT DISTINCT ended_because FROM alerts WHERE tenant_id = $1`, l.tenant); !strings.HasPrefix(got, "Its rule was changed") {
		t.Errorf("they ended because %q", got)
	}
}

func TestDoubtEnds(t *testing.T) {
	var d doubt
	at := time.Now()
	var got []bool
	for _, after := range []time.Duration{0, time.Minute, 4 * time.Minute, 2 * time.Minute, time.Hour} {
		at = at.Add(after)
		got = append(got, d.lasts(at))
	}
	// The last is a new failure and not the old one.
	if want := []bool{false, false, false, true, false}; !slices.Equal(got, want) {
		t.Errorf("%v, want %v", got, want)
	}
}

// The sweep for alerts that nobody was told about goes by when an alert last began to fire.
func TestItIsNotedWhenAnAlertBeginsToFire(t *testing.T) {
	l := newEngineLab(t, 1)
	news := func() string {
		return l.text(`SELECT state || CASE WHEN firing_since IS NULL THEN ' never' WHEN firing_since > now() - interval '2 hours' THEN ' lately' ELSE ' long ago' END
			FROM alerts WHERE tenant_id = $1`, l.tenant)
	}
	step := func(what, want string) {
		t.Helper()
		l.load(99)
		l.cycle()
		if got := news(); got != want {
			t.Errorf("%s: %q, want %q", what, got, want)
		}
	}
	step("it is new", "firing lately")
	l.pass(3 * time.Hour)
	step("it goes on", "firing long ago")
	w := l.id(`INSERT INTO maintenance_windows (tenant_id, name, selector, starts_at, ends_at) VALUES ($1, 'work', '{}', now() - interval '1 minute', now() + interval '1 hour') RETURNING id`, l.tenant)
	step("it is withheld", "suppressed long ago")
	l.exec(`DELETE FROM maintenance_windows WHERE id = $1`, w)
	step("the work is over", "firing lately")
}
