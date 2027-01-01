package alerting

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/pratapdalai/vantage-nms/internal/config"
	"github.com/pratapdalai/vantage-nms/internal/model"
	"github.com/pratapdalai/vantage-nms/internal/notify"
	"github.com/pratapdalai/vantage-nms/internal/notifysim"
	"github.com/pratapdalai/vantage-nms/internal/store"
)

// engineLab is a tenant with one rule that fires at once, and devices r1, r2 and so on.
type engineLab struct {
	*store.Store
	t       *testing.T
	ctx     context.Context
	log     *slog.Logger
	tenant  int64
	rule    int64
	devices []int64
	engine  *Engine
}

func newEngineLab(t *testing.T, devices int) *engineLab {
	t.Helper()
	dsn := os.Getenv("VANTAGE_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("VANTAGE_TEST_DATABASE_URL is not set")
	}
	l := &engineLab{t: t, ctx: context.Background(), log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	st, err := store.Open(l.ctx, dsn, l.log)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	l.Store = st
	if err := st.Migrate(l.ctx); err != nil {
		t.Fatal(err)
	}
	if err := st.EnsureMetricPartitions(l.ctx, 1); err != nil {
		t.Fatal(err)
	}
	l.tenant = l.id(`INSERT INTO tenants (name, slug) VALUES ('engine lab', $1) RETURNING id`, fmt.Sprintf("engine-%d", time.Now().UnixNano()))
	t.Cleanup(func() {
		l.exec(`DELETE FROM metrics WHERE tenant_id = $1`, l.tenant)
		l.exec(`DELETE FROM tenants WHERE id = $1`, l.tenant)
	})
	l.rule = l.id(`INSERT INTO alert_rules (tenant_id, name, target_kind, metric, comparison, threshold, severity, for_duration_sec, clear_duration_sec)
		VALUES ($1, 'load', 'device', 'cpu.util', 'gt', 90, 'major', 0, 0) RETURNING id`, l.tenant)
	for i := range devices {
		l.devices = append(l.devices, l.id(`INSERT INTO devices (tenant_id, hostname, mgmt_ip, status) VALUES ($1, 'r' || $2::int, '10.0.0.1'::inet + $2::int, 'up') RETURNING id`, l.tenant, i+1))
	}
	l.engine = New(st, config.AlertingConfig{Interval: time.Minute, DataWindow: 5 * time.Minute, DependencySuppression: true}, l.log)
	return l
}

func (l *engineLab) exec(sql string, args ...any) {
	l.t.Helper()
	if _, err := l.Pool().Exec(l.ctx, sql, args...); err != nil {
		l.t.Fatalf("%v\n%s", err, sql)
	}
}

func (l *engineLab) id(sql string, args ...any) (id int64) {
	l.t.Helper()
	if err := l.Pool().QueryRow(l.ctx, sql, args...).Scan(&id); err != nil {
		l.t.Fatalf("%v\n%s", err, sql)
	}
	return id
}

// load is what every device reports from now on.
func (l *engineLab) load(value float64) {
	l.t.Helper()
	l.exec(`DELETE FROM metrics WHERE tenant_id = $1`, l.tenant)
	l.exec(`INSERT INTO metrics (time, tenant_id, device_id, metric, value) SELECT now(), $1, id, 'cpu.util', $2 FROM devices WHERE tenant_id = $1`, l.tenant, value)
}

func (l *engineLab) cycle() Report {
	l.t.Helper()
	rep, err := l.engine.EvaluateOnce(l.ctx, l.tenant)
	if err != nil {
		l.t.Fatal(err)
	}
	return rep
}

// alerts lists the states of all alerts there have been.
func (l *engineLab) alerts() string {
	l.t.Helper()
	var s string
	if err := l.Pool().QueryRow(l.ctx, `SELECT COALESCE(string_agg(state || CASE WHEN resolved_at IS NULL THEN ' open' ELSE '' END, ', ' ORDER BY id), '')
		FROM alerts WHERE tenant_id = $1`, l.tenant).Scan(&s); err != nil {
		l.t.Fatal(err)
	}
	return s
}

// meanwhile is a notifier that does something as soon as the engine tells of an alert, which is
// in the middle of a cycle.
type meanwhile struct {
	noopNotifier
	once func()
}

func (m *meanwhile) NotifyAlert(context.Context, model.NotifyKind, model.Alert, model.Device, *model.Interface, string, string) {
	if m.once != nil {
		do := m.once
		m.once = nil
		do()
	}
}

func TestARuleThatIsChangedDuringAnEvaluationLeavesNoAlertOpen(t *testing.T) {
	last := store.LastWord{Message: func(store.AlertSubject) model.OutboxItem { return model.OutboxItem{} }}
	for _, c := range []struct {
		what   string
		change func(l *engineLab, r model.AlertRule) error
		during string // after the cycle in which it happened
		after  string // and after the next
	}{
		{"disabled", func(l *engineLab, r model.AlertRule) error {
			r.Enabled = false
			_, err := l.SaveAlertRule(l.ctx, r)
			return err
		}, "resolved", "resolved"},
		{"told to look at other devices", func(l *engineLab, r model.AlertRule) error {
			r.Selector.Roles = []model.DeviceRole{"firewall"}
			_, err := l.SaveAlertRule(l.ctx, r)
			return err
		}, "resolved", "resolved"},
		{"saved as it was", func(l *engineLab, r model.AlertRule) error {
			_, err := l.SaveAlertRule(l.ctx, r)
			return err
		}, "resolved", "resolved, firing open, firing open, firing open"},
		{"deleted", func(l *engineLab, r model.AlertRule) error {
			return l.DeleteAlertRule(l.ctx, l.tenant, r.ID, last)
		}, "", ""},
	} {
		t.Run(c.what, func(t *testing.T) {
			l := newEngineLab(t, 3)
			l.load(99)
			r, err := l.GetAlertRule(l.ctx, l.tenant, l.rule)
			if err != nil {
				t.Fatal(err)
			}
			n := &meanwhile{once: func() {
				if err := c.change(l, r); err != nil {
					t.Error(err)
				}
			}}
			l.engine.SetNotifier(n)
			l.cycle()
			if n.once != nil {
				t.Fatal("no alert fired, so nothing was changed in between")
			}
			if got := l.alerts(); got != c.during {
				t.Errorf("after the cycle the alerts are %q, want %q", got, c.during)
			}
			l.cycle()
			if got := l.alerts(); got != c.after {
				t.Errorf("after the next cycle the alerts are %q, want %q", got, c.after)
			}
		})
	}
}

func TestADeviceThatIsDeletedDuringAnEvaluationDoesNotStopIt(t *testing.T) {
	l := newEngineLab(t, 3)
	l.load(99)
	l.engine.SetNotifier(&meanwhile{once: func() {
		// One that the engine has not come to yet.
		l.exec(`DELETE FROM devices WHERE id = (SELECT id FROM devices d WHERE tenant_id = $1
			AND NOT EXISTS (SELECT 1 FROM alerts WHERE device_id = d.id) ORDER BY id LIMIT 1)`, l.tenant)
	}})
	l.cycle()
	if got := l.alerts(); got != "firing open, firing open" {
		t.Errorf("the alerts of the two other devices are %q", got)
	}
}

// What somebody decided between the moment the engine read an alert and the moment it writes
// stays as it is.
func TestTheEngineDoesNotOverwriteWhatHappenedToAnAlertMeanwhile(t *testing.T) {
	l := newEngineLab(t, 3)
	l.load(99)
	l.cycle()
	ids := make([]int64, 3)
	for i, d := range l.devices {
		ids[i] = l.id(`SELECT id FROM alerts WHERE device_id = $1`, d)
	}
	if err := l.CloseAlert(l.ctx, l.tenant, ids[0], "asha"); err != nil {
		t.Fatal(err)
	}
	if err := l.AckAlert(l.ctx, l.tenant, ids[1], "asha"); err != nil {
		t.Fatal(err)
	}
	for i, want := range []error{store.ErrNotFound, store.ErrNotFound, nil} {
		if err := l.RefreshAlert(l.ctx, ids[i], 99, model.AlertFiring, "", nil, nil); !errors.Is(err, want) {
			t.Errorf("alert %d: %v, want %v", i, err, want)
		}
	}
	if err := l.ResolveAlert(l.ctx, ids[0]); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("an alert was closed a second time: %v", err)
	}
	if got := l.alerts(); got != "resolved, acknowledged open, firing open" {
		t.Errorf("the alerts are %q", got)
	}
	// The engine knows of the acknowledgement by the next cycle, and can still withhold the alert.
	if err := l.RefreshAlert(l.ctx, ids[1], 99, model.AlertAcknowledged, "", nil, nil); err != nil {
		t.Error(err)
	}
	if err := l.RefreshAlert(l.ctx, ids[1], 99, model.AlertSuppressed, model.SuppressMaintenance, nil, nil); err != nil {
		t.Error(err)
	}
}

func TestAlertsLeftOverFromADisabledRuleAreClosed(t *testing.T) {
	l := newEngineLab(t, 2)
	l.load(99)
	l.cycle()
	l.exec(`UPDATE alert_rules SET enabled = false WHERE id = $1`, l.rule)
	if rep := l.cycle(); rep.Resolved != 2 {
		t.Errorf("%d alerts were closed, want 2", rep.Resolved)
	}
	if got := l.alerts(); got != "resolved, resolved" {
		t.Errorf("the alerts are %q", got)
	}
}

// A route can ask to hear what the engine withholds. It then hears of each such alert once, with
// the reason, and of the same alert once more as a real one if it fires after all.
func TestARouteThatAsksForWithheldAlertsGetsThemAndNobodyElseDoes(t *testing.T) {
	l := newEngineLab(t, 2)
	rx, err := notifysim.NewReceiver()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rx.Close() })
	route := func(name, kind string, withheld bool) {
		channel := l.id(`INSERT INTO notify_channels (tenant_id, name, kind, config) VALUES ($1, $2, $3, jsonb_build_object('url', $4::text, 'pagerduty_url', $4::text)) RETURNING id`,
			l.tenant, name, kind, rx.URL()+"/"+name)
		l.id(`INSERT INTO notify_routes (tenant_id, channel_id, name, include_suppressed, group_window_sec, max_per_message) VALUES ($1, $2, $3, $4, 0, 1) RETURNING id`,
			l.tenant, channel, name, withheld)
	}
	route("curious", "webhook", true)
	route("pager", "pagerduty", true)
	route("ordinary", "webhook", false)

	cfg := notify.DefaultConfig()
	cfg.AllowPrivateTargets, cfg.AllowHosts = true, []string{"127.0.0.1"}
	enq := notify.NewEnqueuer(l.Store, cfg, l.log)
	l.engine.SetNotifier(enq)
	d := notify.NewDispatcher(l.Store, nil, enq, l.tenant, cfg, l.log)
	said := 0
	// next is a cycle and two rounds of the dispatcher, and what was sent to whom about r1.
	next := func() string {
		t.Helper()
		l.cycle()
		for range 2 {
			if _, err := d.DispatchOnce(l.ctx); err != nil {
				t.Fatal(err)
			}
		}
		alert := l.id(`SELECT max(id) FROM alerts WHERE device_id = $1`, l.devices[0])
		key := fmt.Sprintf("vantage-alert-%d", alert)
		all := rx.Received()
		var out []string
		for _, r := range all[said:] {
			if !strings.Contains(string(r.Body), key) && !strings.Contains(string(r.Body), fmt.Sprintf(`"alert_id":%d`, alert)) {
				continue
			}
			if action, ok := r.Parsed["event_action"]; ok {
				out = append(out, fmt.Sprintf("pager %v %s", action, strings.Replace(fmt.Sprint(r.Parsed["dedup_key"]), key, "A", 1)))
			} else {
				out = append(out, fmt.Sprintf("%s %v", strings.Trim(r.Path, "/"), r.Parsed["kind"]))
			}
		}
		said = len(all)
		sort.SliceStable(out, func(i, j int) bool { return strings.Fields(out[i])[0] < strings.Fields(out[j])[0] })
		return strings.Join(out, ", ")
	}
	expect := func(what, want string) {
		t.Helper()
		if got := next(); got != want {
			t.Errorf("%s: sent %q, want %q", what, got, want)
		}
	}
	window := func() int64 {
		return l.id(`INSERT INTO maintenance_windows (tenant_id, name, selector, starts_at, ends_at) VALUES ($1, 'work', '{}', now() - interval '1 minute', now() + interval '1 hour') RETURNING id`, l.tenant)
	}

	w := window()
	l.load(99)
	expect("withheld", "curious alert.withheld, pager trigger A-withheld")
	for _, r := range rx.Received() {
		if body := string(r.Body); !strings.Contains(body, "Withheld (maintenance): MAJOR: r") || !strings.Contains(body, "the device is in a maintenance window") {
			t.Errorf("the message does not say that the alert is withheld, or why: %s", body)
		}
	}
	expect("still withheld", "")
	l.exec(`DELETE FROM maintenance_windows WHERE id = $1`, w)
	expect("fires after all", "curious alert.fire, ordinary alert.fire, pager trigger A, pager resolve A-withheld")
	if last, _ := rx.Last(); strings.Contains(string(last.Body), "Withheld") {
		t.Errorf("the real alert looks like the first message: %s", last.Body)
	}
	w = window()
	expect("withheld again, after everybody has heard of it", "")
	l.load(1)
	expect("over", "curious alert.resolve, ordinary alert.resolve, pager resolve A, pager resolve A-withheld")
	expect("nothing new", "")

	// One that is withheld from beginning to end.
	l.load(99)
	expect("the next one", "curious alert.withheld, pager trigger A-withheld")
	l.load(1)
	expect("over without having fired", "curious alert.resolve, pager resolve A, pager resolve A-withheld")
	expect("nothing new", "")
}
