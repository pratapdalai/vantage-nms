package devconf

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/pratapdalai/vantage-nms/internal/drivers"
	"github.com/pratapdalai/vantage-nms/internal/model"
	"github.com/pratapdalai/vantage-nms/internal/store"
)

// oldJob stores a change as the previous build did: the values given for the placeholders
// in the column everybody reads. body is what the template says.
func (l *maskLab) oldJob(body, vars string) (tpl, job int64) {
	l.t.Helper()
	tpl = l.id(`INSERT INTO config_templates (tenant_id, name, platform, body_enc, body_key_id, body, created_by)
		VALUES ($1, 't' || clock_timestamp()::text, 'cisco_iosxe', $2, 'k', 'x', 'someone') RETURNING id`, l.tenant, l.seal(body))
	job = l.id(`INSERT INTO config_push_jobs (tenant_id, name, kind, state, template_id, variables, requested_by)
		VALUES ($1, 'j', 'snippet', 'planning', $2, $3::jsonb, 'someone') RETURNING id`, l.tenant, tpl, vars)
	return tpl, job
}

// A node started with the wrong key can seal and cannot open. It must not get as far as
// replacing the only copy of what somebody typed.
func TestANodeWithTheWrongKeyDestroysNothing(t *testing.T) {
	l := newMaskLab(t)
	ctx := context.Background()
	_, job := l.oldJob("snmp-server community {{x}} RO", `{"x":"Falcon62trap"}`)

	// Twice: before the tenant has a masking key, which this node would then make, and
	// after, which is what stops it at the door.
	wrong := l.masks(labVault(t, "b"))
	if err := wrong.Job(ctx, l.tenant, job); !errors.Is(err, store.ErrNoConfigBody) {
		t.Errorf("before: %v", err)
	}
	l.exec(`DELETE FROM config_redaction_keys WHERE tenant_id = $1`, l.tenant)
	if _, err := l.st.RedactionKey(ctx, l.tenant, l.vlt); err != nil {
		t.Fatal(err)
	}
	wrong = l.masks(labVault(t, "b"))
	wrong.Pass(ctx)
	if vars, err := l.st.PushJobVariables(ctx, l.tenant, job, l.vlt); err != nil || vars["x"] != "Falcon62trap" {
		t.Fatalf("the value that was typed: %v %v", vars, err)
	}
	if j, _ := l.st.GetPushJob(ctx, l.tenant, job); !j.Withheld {
		t.Error("marked as done by a node that could not do it")
	}

	l.masks(l.vlt).Pass(ctx)
	vars, err := l.st.PushJobVariables(ctx, l.tenant, job, l.vlt)
	if err != nil || vars["x"] != "Falcon62trap" {
		t.Errorf("after the right one: %v %v", vars, err)
	}
	// A collector from before this column reads variables, and must not be handed a mask
	// to send to a device.
	if got := l.text(`SELECT variables::text FROM config_push_jobs WHERE id = $1`, job); got != "{}" {
		t.Errorf("an older collector would plan from %s", got)
	}
}

// Once its template has been edited there is nothing in the job the wrong key fails to
// open: only the tenant's own key says this is not the node to be sealing anything.
func TestAJobWhoseTemplateHasMovedOnIsNotSealedUnderTheWrongKey(t *testing.T) {
	l := newMaskLab(t)
	ctx := context.Background()
	if _, err := l.st.RedactionKey(ctx, l.tenant, l.vlt); err != nil {
		t.Fatal(err)
	}
	tpl, job := l.oldJob("snmp-server community {{x}} RO", `{"x":"Falcon62trap"}`)
	l.exec(`UPDATE config_templates SET updated_at = now() + interval '1 minute' WHERE id = $1`, tpl)

	if err := l.masks(labVault(t, "b")).Job(ctx, l.tenant, job); err == nil {
		t.Error("a node with the wrong key did it")
	}
	if err := l.masks(l.vlt).Job(ctx, l.tenant, job); err != nil {
		t.Fatal(err)
	}
	if vars, err := l.st.PushJobVariables(ctx, l.tenant, job, l.vlt); err != nil || vars["x"] != "Falcon62trap" {
		t.Errorf("the value that was typed: %v %v", vars, err)
	}
	if j, err := l.st.GetPushJob(ctx, l.tenant, job); err != nil || !strings.HasPrefix(j.Variables["x"], maskPrefix) {
		t.Errorf("with nothing to say what it was for it is shown: %v %v", j.Variables, err)
	}
}

func TestAMaskedValueIsNeverShownAgain(t *testing.T) {
	l := newMaskLab(t)
	ctx := context.Background()
	m := l.masks(l.vlt)
	show := func(job int64) string {
		t.Helper()
		if err := m.Job(ctx, l.tenant, job); err != nil {
			t.Fatal(err)
		}
		j, err := l.st.GetPushJob(ctx, l.tenant, job)
		if err != nil || j.Withheld {
			t.Fatalf("%+v %v", j, err)
		}
		return j.Variables["x"]
	}
	again := func(job int64) { l.exec(`UPDATE config_push_jobs SET redact_rev = 0 WHERE id = $1`, job) }

	tpl, job := l.oldJob("snmp-server community {{x}} RO", `{"x":"Falcon62trap"}`)
	if got := show(job); !strings.HasPrefix(got, maskPrefix) {
		t.Fatalf("shown: %s", got)
	}
	// Somebody edits the template, and the value now looks like a host name.
	l.exec(`UPDATE config_templates SET body_enc = $2, updated_at = now() WHERE id = $1`, tpl, l.seal("hostname {{x}}"))
	again(job)
	if got := show(job); !strings.HasPrefix(got, maskPrefix) {
		t.Errorf("an edited template unmasked it: %s", got)
	}
	// And with the time of the edit made to look older than the job.
	l.exec(`UPDATE config_templates SET updated_at = '2020-01-01' WHERE id = $1`, tpl)
	again(job)
	if got := show(job); !strings.HasPrefix(got, maskPrefix) {
		t.Errorf("what was masked before is shown: %s", got)
	}

	// A job that was never masked, whose template has changed since: nothing says what the
	// value was for.
	tpl, job = l.oldJob("hostname {{x}}", `{"x":"Falcon62trap"}`)
	l.exec(`UPDATE config_templates SET updated_at = now() + interval '1 minute' WHERE id = $1`, tpl)
	if got := show(job); !strings.HasPrefix(got, maskPrefix) {
		t.Errorf("judged by a template it was not made from: %s", got)
	}
	// Whose template has not.
	_, job = l.oldJob("hostname {{x}}", `{"x":"core-9"}`)
	if got := show(job); got != "core-9" {
		t.Errorf("a host name was hidden: %s", got)
	}
}

func otherNode(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(context.Background(), os.Getenv("VANTAGE_TEST_DATABASE_URL"), quietLog())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	return st
}

// An operator adds a pattern, restarts one collector of two, and asks for everything to be
// masked again. The other one is quicker.
func TestOnlyACollectorWithThePatternMayMaskAgain(t *testing.T) {
	l := newMaskLab(t)
	ctx := context.Background()
	const line = "vault-blob Osprey-Marble-31"
	dev := l.device(1, "cisco_iosxe", "hostname x\n")
	l.exec(`DELETE FROM config_versions WHERE device_id = $1`, dev)
	id := l.old(dev, 1, "hostname x\ninterface Vlan1\n"+line+"\n")

	stale := l.masks(l.vlt)
	if err := l.st.SetMaskingRules(ctx, MaskingRules(l.reg)); err != nil {
		t.Fatal(err)
	}
	stale.Pass(ctx)
	if text, err := l.st.ConfigText(ctx, l.tenant, id); err != nil || !strings.Contains(text, line) {
		t.Fatalf("the pattern is not needed, so this shows nothing: %q %v", text, err)
	}

	// The file has changed on disk under a collector that is still running.
	reg := withPattern(t)
	stale.SetReload(func() (*drivers.Registry, error) { return reg, nil })
	if _, err := stale.Queue(ctx, l.tenant, nil); !errors.Is(err, ErrPatternsOutdated) {
		t.Errorf("asked of a collector that has not loaded it: %v", err)
	}
	if b, _ := l.st.MaskingBacklog(ctx, l.tenant); b.Total() != 0 {
		t.Errorf("and withheld everything all the same: %+v", b)
	}

	st2 := otherNode(t)
	if err := st2.SetMaskingRules(ctx, MaskingRules(reg)); err != nil {
		t.Fatal(err)
	}
	fresh := NewRemasker(st2, l.vlt, reg, quietLog())
	if b, err := fresh.Queue(ctx, l.tenant, nil); err != nil || b.Versions != 1 {
		t.Fatalf("%+v %v", b, err)
	}
	stale.Pass(ctx)
	if text, err := stale.ConfigText(ctx, l.tenant, id); !errors.Is(err, store.ErrNotMasked) {
		t.Errorf("masked without the pattern and marked done: %q %v", text, err)
	}
	// What it captures meanwhile is left for the other one too.
	v2, _, err := l.st.InsertConfigVersion(ctx, store.NewConfigVersion{TenantID: l.tenant, DeviceID: dev, Kind: model.ConfigRunning,
		ContentHash: "h", BodyEnc: l.seal("hostname y\ninterface Vlan1\n" + line + "\n"), KeyID: "k", Redacted: line})
	if err != nil {
		t.Fatal(err)
	}
	if text, err := l.st.ConfigText(ctx, l.tenant, v2); !errors.Is(err, store.ErrNotMasked) {
		t.Errorf("its own capture was marked done: %q %v", text, err)
	}

	fresh.Pass(ctx)
	for _, v := range []int64{id, v2} {
		text, err := l.st.ConfigText(ctx, l.tenant, v)
		if err != nil || strings.Contains(text, "Osprey") || !strings.Contains(text, "vault-blob [secret:") {
			t.Errorf("by the one that has it: %q %v", text, err)
		}
	}
	// Restarted, whatever it now loads, the first one works again.
	st3 := otherNode(t)
	if err := st3.SetMaskingRules(ctx, MaskingRules(l.reg)); err != nil {
		t.Fatal(err)
	}
	if out, err := st3.MaskingOutdated(ctx, l.tenant); err != nil || out {
		t.Errorf("a request outlived the restart: %v %v", out, err)
	}
}

func withPattern(t *testing.T) *drivers.Registry {
	t.Helper()
	dir := t.TempDir()
	src, err := os.ReadFile("../drivers/defs/cisco_iosxe.yaml")
	if err != nil {
		t.Fatal(err)
	}
	body := strings.Replace(string(src), "\nconfig:\n", "\nconfig:\n  redact:\n    - pattern: 'vault-blob (\\S+)'\n", 1)
	if err := os.WriteFile(dir+"/cisco_iosxe.yaml", []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	reg, err := drivers.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(reg.Get("cisco_iosxe").Config.Redact) == 0 {
		t.Fatal("the pattern was not loaded")
	}
	return reg
}

// A driver file taken away must not unmask what it had masked.
func TestHistoryOfAPlatformNobodyKnowsAnyMore(t *testing.T) {
	l := newMaskLab(t)
	ctx := context.Background()
	dev := l.device(1, "acme_os", "hostname x\n")
	l.exec(`DELETE FROM config_versions WHERE device_id = $1`, dev)
	id := l.old(dev, 1, "hostname x\nvault-blob Osprey-Marble-31\nend\n")
	m := NewRemasker(l.st, l.vlt, withPattern(t), quietLog())
	m.Pass(ctx)
	text, err := l.st.ConfigText(ctx, l.tenant, id)
	if err != nil {
		t.Fatal(err)
	}
	l.hold("under every driver's patterns", text, "Osprey")
}

func TestStoredEventsAreMaskedWhereTheyAre(t *testing.T) {
	l := newMaskLab(t)
	ctx := context.Background()
	mm, err := NewMessageMasker(l.reg)
	if err != nil {
		t.Fatal(err)
	}
	const logged = "User:ops  logged command:snmp-server community Falcon62trap RO"
	event := func(msg string, vb map[string]any) model.Event {
		return model.Event{TenantID: l.tenant, Time: time.Now(), ReceivedAt: time.Now(), Kind: model.EventSyslog,
			SourceIP: netip.MustParseAddr("10.9.9.9"), Hostname: "sw9", Severity: "info", Message: msg, Varbinds: vb}
	}
	write := func(st *store.Store, evs ...model.Event) {
		t.Helper()
		if n, err := st.WriteEvents(ctx, evs); err != nil || int(n) != len(evs) {
			t.Fatal(n, err)
		}
	}
	inDB := func() string {
		return l.text(`SELECT COALESCE(string_agg(message || ' ' || varbinds::text, E'\n' ORDER BY id), '') FROM events WHERE tenant_id = $1`, l.tenant)
	}
	relayed := map[string]any{"1.3.6.1.6.3.18.1.4.0": "Falcon62trap", "if_index": 7}

	if err := l.st.EnsureEventPartitions(ctx, 1); err != nil {
		t.Fatal(err)
	}
	// The previous build: no mask.
	old := otherNode(t)
	write(old, event(logged, nil), event("Interface Vlan1, changed state to down", nil))
	l.exec(`UPDATE events SET varbinds = '{"1.3.6.1.6.3.18.1.4.0":"Falcon62trap","if_index":7,"octets":18446744073709551615}' WHERE tenant_id = $1 AND message LIKE 'Interface%'`, l.tenant)
	rule := l.id(`INSERT INTO alert_rules (tenant_id, name, target_kind, metric, comparison, threshold, kind, event_match, window_sec, clear_mode)
		VALUES ($1, 'r' || clock_timestamp()::text, 'device', 'event.count', '>=', 1, 'event', '{"pattern":"x"}', 60, 'window') RETURNING id`, l.tenant)
	alert := l.id(`INSERT INTO alerts (rule_id, device_id, tenant_id, fingerprint, severity, state, summary, enrichment, starts_at, last_seen_at)
		VALUES ($4, $5, $1, $2, 'major', 'firing', 'sw9: ' || $3::text, jsonb_build_object('sample', $3::text, 'matched', 1), now(), now()) RETURNING id`,
		l.tenant, "f"+time.Now().String(), logged, rule, l.device(9, "cisco_iosxe", "hostname sw9\n"))
	route := l.id(`INSERT INTO notify_routes (tenant_id, channel_id, name) VALUES ($1, $2, 'all') RETURNING id`, l.tenant, l.chanID)
	l.exec(`INSERT INTO notify_outbox (tenant_id, channel_id, kind, alert_id, route_id, payload) VALUES ($1, $2, 'alert.fire', $3, $5, jsonb_build_object('title', $4::text, 'n', 1))`,
		l.tenant, l.chanID, alert, "MAJOR: "+logged, route)
	if !strings.Contains(inDB(), "Falcon62trap") {
		t.Fatal("nothing to clean, so this shows nothing")
	}

	l.st.SetEventMask(mm.Mask)
	// Read before the clean-up has reached it.
	got, _, err := l.st.ListEvents(ctx, l.tenant, model.EventFilter{Since: time.Now().Add(-time.Hour), Limit: 10})
	if err != nil || len(got) != 2 {
		t.Fatal(len(got), err)
	}
	raw, _ := json.Marshal(got)
	l.hold("the event stream", string(raw), "Falcon62trap")

	l.exec(`UPDATE event_masking SET rev = 0, through_id = 0`)
	// Events a tenant left behind when it was deleted are not in the way.
	gone := event(logged, nil)
	gone.TenantID = l.id(`SELECT max(id) + 1000 FROM tenants`)
	write(old, gone)
	m := l.masks(l.vlt)
	m.Pass(ctx)
	after := inDB()
	l.hold("the events table", after, "Falcon62trap")
	for _, still := range []string{"User:ops  logged command:snmp-server community [secret:community:", " RO", "Interface Vlan1, changed state to down", `"if_index": 7`, `"octets": 18446744073709551615`} {
		if !strings.Contains(after, still) {
			t.Errorf("the rest of it: %q is not in %s", still, after)
		}
	}
	left := l.text(`SELECT summary || enrichment::text FROM alerts WHERE id = $1`, alert) +
		l.text(`SELECT payload::text FROM notify_outbox WHERE alert_id = $1`, alert)
	l.hold("the alert and what was sent about it", left, "Falcon62trap")
	if !strings.Contains(left, `"matched": 1`) || !strings.Contains(left, `"n": 1`) {
		t.Errorf("numbers in them: %s", left)
	}
	audit := l.text(`SELECT string_agg(detail::text, ' ') FROM audit_log WHERE tenant_id = $1 AND action = 'config.remask'`, l.tenant)
	for _, wantIn := range []string{`"events": 2`, `"alerts": 2`, `"sw9"`} {
		if !strings.Contains(audit, wantIn) {
			t.Errorf("the audit log does not say %s: %s", wantIn, audit)
		}
	}

	// This build, from now on, on the way in. The listener's own map is left as it was.
	write(l.st, event(logged, relayed))
	l.hold("a new event", inDB(), "Falcon62trap")
	if relayed["1.3.6.1.6.3.18.1.4.0"] != "Falcon62trap" {
		t.Error("the caller's map was changed")
	}

	// An operator adds a pattern, and asks. The events are gone over with it at the next
	// pass, by a collector that has it and by no other.
	const line = "User:ops  logged command:vault-blob Osprey-Marble-31"
	write(l.st, event(line, nil))
	reg := withPattern(t)
	mm2, err := NewMessageMasker(reg)
	if err != nil {
		t.Fatal(err)
	}
	st2 := otherNode(t)
	if err := l.st.SetMaskingRules(ctx, MaskingRules(l.reg)); err != nil {
		t.Fatal(err)
	}
	if err := st2.SetMaskingRules(ctx, MaskingRules(reg)); err != nil {
		t.Fatal(err)
	}
	st2.SetEventMask(mm2.Mask)
	fresh := NewRemasker(st2, l.vlt, reg, quietLog())
	fresh.cleaned = time.Now()
	fresh.Pass(ctx)
	if !strings.Contains(inDB(), "Osprey") {
		t.Fatal("gone without being asked for, so this shows nothing")
	}
	if _, err := fresh.Queue(ctx, l.tenant, nil); err != nil {
		t.Fatal(err)
	}
	m.Pass(ctx)
	if due, err := l.st.EventMaskingDue(ctx); err != nil || !due {
		t.Errorf("a collector without the pattern recorded the events as done: %v", err)
	}
	fresh.Pass(ctx)
	l.hold("events after a pattern was added", inDB(), "Osprey")
	l.exec(`DELETE FROM config_masking_requests`)

	// An older collector still running, seen at the next look and not before it is due.
	write(old, event(logged, nil))
	m.Pass(ctx)
	if !strings.Contains(inDB(), "Falcon62trap") {
		t.Error("looked again straight away, on every pass")
	}
	m.cleaned = time.Now().Add(-cleanEvery - time.Second)
	m.Pass(ctx)
	l.hold("what an older collector wrote", inDB(), "Falcon62trap")
}
