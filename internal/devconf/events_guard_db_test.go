package devconf

import (
	"context"
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/pratapdalai/vantage-nms/internal/model"
	"github.com/pratapdalai/vantage-nms/internal/store"
)

// What was stored while an older build was running, or was quoted somewhere the events
// themselves do not lead to.
func TestNoCopyOfAnEventIsForgotten(t *testing.T) {
	l := newMaskLab(t)
	ctx := context.Background()
	mm, err := NewMessageMasker(l.reg)
	if err != nil {
		t.Fatal(err)
	}
	const secret = "Falcon62trap"
	now := time.Now()
	event := func(at time.Time, app, msg string) model.Event {
		return model.Event{TenantID: l.tenant, Time: at, ReceivedAt: at, Kind: model.EventSyslog, DeviceID: nil,
			SourceIP: netip.MustParseAddr("10.9.9.9"), Hostname: "sw9", Severity: "info", AppName: app, Message: msg}
	}
	write := func(st *store.Store, evs ...model.Event) {
		t.Helper()
		if _, err := st.WriteEvents(ctx, evs); err != nil {
			t.Fatal(err)
		}
	}
	inDB := func() string {
		return l.text(`SELECT COALESCE(string_agg(app_name || '|' || proc_id || '|' || message, E'\n' ORDER BY id), '') FROM events WHERE tenant_id = $1`, l.tenant)
	}
	if err := l.st.EnsureEventPartitions(ctx, 1); err != nil {
		t.Fatal(err)
	}
	l.exec(`SELECT ensure_events_partition($1::date)`, now.AddDate(0, 0, -10))
	old := otherNode(t)
	l.st.SetEventMask(mm.Mask)
	m := l.masks(l.vlt)

	// Everything has been looked at once, and then this build was away for ten days.
	l.exec(`UPDATE event_masking SET rev = 0, through_id = 0`)
	m.Pass(ctx)
	l.exec(`UPDATE event_masking SET looked_at = now() - interval '10 days'`)
	write(old,
		event(now.AddDate(0, 0, -10), "", "User:ops  logged command:snmp-server community "+secret+" RO"),
		event(now, "New password", secret),
		event(now, "snmp-server host 10.0.0.9 "+secret, "ok"),
		event(now, "Backup to ftp", "//bob:"+secret+"@10.0.0.4/x failed"),
		event(now, "%SYS-5-CONFIG_I", "Configured from console by admin on vty0 (10.0.0.5)"))

	// Until they have been, nobody can find out what they hold by guessing.
	list := func(search string) (int, string) {
		t.Helper()
		got, total, err := l.st.ListEvents(ctx, l.tenant, model.EventFilter{Since: now.AddDate(0, 0, -15), Limit: 50, Search: search})
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(got)
		l.hold("the event stream", string(raw), secret)
		return total, string(raw)
	}
	if n, _ := list(""); n != 5 {
		t.Errorf("%d events are listed", n)
	}
	for _, guess := range []string{secret, "Falcon6"} {
		if n, _ := list(guess); n != 0 {
			t.Errorf("searching for %q found %d", guess, n)
		}
	}
	rule := model.AlertRule{TenantID: l.tenant, Kind: model.RuleEvent, TargetKind: model.TargetInterface,
		Event: &model.EventSpec{Match: model.EventMatch{Pattern: `community (\S+)`}, Window: time.Minute}}
	preview := func() string {
		t.Helper()
		imp, err := l.st.PreviewEventRule(ctx, l.tenant, rule, 15*24*time.Hour, 10)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(imp)
		l.hold("the preview of a rule", string(raw), secret)
		return string(raw)
	}
	if got := preview(); !strings.Contains(got, `"matched_events":0`) {
		t.Errorf("a rule can be used to guess: %s", got)
	}

	// The alert quotes the message after a dash, and the rule that raised it has been
	// deleted, and the alert with it. What was sent about it is still on the page.
	quoting := "MAJOR: sw9: syslog — snmp-server host 10.0.0.9 " + secret
	route := l.id(`INSERT INTO notify_routes (tenant_id, channel_id, name) VALUES ($1, $2, 'all') RETURNING id`, l.tenant, l.chanID)
	raised := l.id(`INSERT INTO alert_rules (tenant_id, name, target_kind, metric, comparison, threshold, kind, event_match, window_sec, clear_mode)
		VALUES ($1, 'r' || clock_timestamp()::text, 'device', 'event.count', '>=', 1, 'event', '{"pattern":"x"}', 60, 'window') RETURNING id`, l.tenant)
	alert := l.id(`INSERT INTO alerts (rule_id, device_id, tenant_id, fingerprint, severity, state, summary, enrichment, starts_at, last_seen_at)
		VALUES ($3, $4, $1, $2, 'major', 'firing', 'x', '{}', now(), now()) RETURNING id`,
		l.tenant, "f"+now.String(), raised, l.device(9, "cisco_iosxe", "hostname sw9\n"))
	l.exec(`INSERT INTO notify_outbox (tenant_id, channel_id, kind, alert_id, route_id, payload) VALUES ($1, $2, 'alert.fire', $3, $4, jsonb_build_object('title', $5::text))`,
		l.tenant, l.chanID, alert, route, quoting)
	last := store.LastWord{Message: func(s store.AlertSubject) model.OutboxItem {
		return model.OutboxItem{Kind: model.NotifyAlertResolve, Severity: s.Alert.Severity, Payload: model.Notification{Title: s.Alert.Summary}}
	}}
	if err := l.st.DeleteAlertRule(ctx, l.tenant, raised, last); err != nil {
		t.Fatal(err)
	}
	outbox := func() string {
		t.Helper()
		items, err := l.st.ListOutbox(ctx, l.tenant, "", 10)
		if err != nil || len(items) == 0 {
			t.Fatal(len(items), err)
		}
		raw, _ := json.Marshal(items)
		return string(raw)
	}
	l.hold("the outbox page", outbox(), secret)

	m.cleaned = time.Now().Add(-cleanEvery - time.Second)
	m.Pass(ctx)
	after := inDB()
	l.hold("the events table", after, secret)
	for _, still := range []string{"New password|", "snmp-server host 10.0.0.9 [secret:", "Backup to ftp||//bob:[secret:", "%SYS-5-CONFIG_I||Configured from console by admin on vty0 (10.0.0.5)"} {
		if !strings.Contains(after, still) {
			t.Errorf("the rest of it: %q is not in\n%s", still, after)
		}
	}
	l.hold("a notification whose alert is gone", l.text(`SELECT payload::text FROM notify_outbox WHERE tenant_id = $1`, l.tenant), secret)

	if n, _ := list("logged command"); n != 1 {
		t.Errorf("once masked, searching finds %d", n)
	}
	if got := preview(); !strings.Contains(got, `"matched_events":1`) {
		t.Errorf("once masked: %s", got)
	}
	// And what this build writes can be searched at once.
	write(l.st, event(now, "%SYS-5-RESTART", "System restarted"))
	if n, _ := list("restarted"); n != 1 {
		t.Errorf("a new event: %d", n)
	}
}

// Rules go on being evaluated over text that has not been masked yet, or an estate being
// upgraded would miss an alert. What such a rule captures is not shown.
func TestWhatARuleCapturesIsNotShownIfItIsMasked(t *testing.T) {
	l := newMaskLab(t)
	ctx := context.Background()
	mm, err := NewMessageMasker(l.reg)
	if err != nil {
		t.Fatal(err)
	}
	if err := l.st.EnsureEventPartitions(ctx, 1); err != nil {
		t.Fatal(err)
	}
	dev := l.device(9, "cisco_iosxe", "hostname sw9\n")
	now := time.Now()
	for _, msg := range []string{"User:ops  logged command:snmp-server community Falcon62trap RO", "Interface Gi1/0/3, changed state to down"} {
		if _, err := otherNode(t).WriteEvents(ctx, []model.Event{{TenantID: l.tenant, DeviceID: &dev, Time: now, ReceivedAt: now, Kind: model.EventSyslog,
			SourceIP: netip.MustParseAddr("10.9.9.9"), Hostname: "sw9", Severity: "info", Message: msg}}); err != nil {
			t.Fatal(err)
		}
	}
	l.st.SetEventMask(mm.Mask)
	for pattern, want := range map[string]string{`community (\S+)`: "[redacted]", `Interface (\S+),`: "Gi1/0/3"} {
		got, err := l.st.EvaluateEventRule(ctx, l.tenant, model.AlertRule{TenantID: l.tenant, Kind: model.RuleEvent, TargetKind: model.TargetInterface,
			Event: &model.EventSpec{Match: model.EventMatch{Pattern: pattern}, Window: time.Minute}},
			store.EventRuleWindow{LookbackStart: now.Add(-time.Hour), WindowStart: now.Add(-time.Hour)})
		if err != nil || len(got) != 1 || got[0].Key != want {
			t.Errorf("%s: %+v %v", pattern, got, err)
		}
	}
}
