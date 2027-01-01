package devconf

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pratapdalai/vantage-nms/internal/model"
	"github.com/pratapdalai/vantage-nms/internal/store"
	"github.com/pratapdalai/vantage-nms/internal/vault"
)

// What an upgrade finds: text masked by the old rules, beside its sealed original.
type maskLab struct {
	*sweepLab
	vlt *vault.Vault
}

func labVault(t *testing.T, digit string) *vault.Vault {
	t.Helper()
	kek, err := vault.NewLocalKEK(strings.Repeat(digit, 64))
	if err != nil {
		t.Fatal(err)
	}
	return vault.New(kek)
}

func newMaskLab(t *testing.T) *maskLab {
	l := &maskLab{newSweepLab(t), labVault(t, "a")}
	// One that is outstanding anywhere stops a collector without its patterns from going
	// over the events, which are not kept by tenant.
	l.exec(`DELETE FROM config_masking_requests`)
	return l
}

func quietLog() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func (l *maskLab) masks(v *vault.Vault) *Remasker {
	return NewRemasker(l.st, v, l.reg, slog.New(slog.NewTextHandler(io.Discard, nil)))
}

func (l *maskLab) seal(s string) []byte {
	l.t.Helper()
	b, _, err := l.vlt.Seal(vault.Secret{Token: s})
	if err != nil {
		l.t.Fatal(err)
	}
	return b
}

// old stores a version as the previous build did: the readable copy says what the
// configuration says.
func (l *maskLab) old(dev int64, n int, config string) int64 {
	l.t.Helper()
	return l.id(`INSERT INTO config_versions (tenant_id, device_id, kind, version_no, content_hash, body_enc, redacted, lines_added)
		VALUES ($1, $2, 'running', $3, md5($4), $5, $4, 9) RETURNING id`, l.tenant, dev, n, config, l.seal(config))
}

const leaky = "hostname x\ntacacs server t1\n key Osprey-Marble-31\nenable secret level 5 0 Quartz-Lantern-9\nline vty 0 4\n transport input ssh\n"

func (l *maskLab) hold(what, where string, secrets ...string) {
	l.t.Helper()
	for _, s := range secrets {
		if strings.Contains(where, s) {
			l.t.Errorf("%s: %q can be read:\n%s", what, s, where)
		}
	}
}

func TestHistoryIsWithheldAndThenMaskedAgain(t *testing.T) {
	l := newMaskLab(t)
	ctx := context.Background()
	dev := l.device(1, "cisco_iosxe", "hostname x\n")
	l.exec(`DELETE FROM config_versions WHERE device_id = $1`, dev)
	v1, v2 := l.old(dev, 1, leaky), l.old(dev, 2, strings.Replace(leaky, "Osprey-Marble-31", "Osprey-Marble-32", 1))

	if text, err := l.st.ConfigText(ctx, l.tenant, v1); !errors.Is(err, store.ErrNotMasked) || text != "" {
		t.Errorf("before anything has run, a version reads as %q, %v", text, err)
	}
	if n, err := l.st.UnsearchableConfigs(ctx, l.tenant, ""); err != nil || n != 1 {
		t.Errorf("not searched: %d %v", n, err)
	}
	if ms, err := l.st.SearchConfigs(ctx, l.tenant, "Lantern", "", 10); err != nil || len(ms) != 0 {
		t.Errorf("a search finds what is withheld: %v %v", ms, err)
	}

	// Opened by somebody before its turn has come.
	m := l.masks(l.vlt)
	text, err := m.ConfigText(ctx, l.tenant, v1)
	if err != nil {
		t.Fatal(err)
	}
	l.hold("on demand", text, "Osprey", "Quartz")

	changed := 0
	m.OnChange(func() { changed++ })
	m.Pass(ctx)
	text, hash, err := l.st.ConfigTextAndHash(ctx, l.tenant, v2)
	if err != nil {
		t.Fatal(err)
	}
	l.hold("newest", text, "Osprey", "Quartz")
	if !strings.Contains(text, "enable secret level 5 0 [secret:password:") || !strings.Contains(text, " transport input ssh") {
		t.Errorf("the rest of it: %s", text)
	}
	if changed != 1 {
		t.Errorf("whoever judges the newest configuration was told %d times", changed)
	}
	if n, _ := l.st.UnsearchableConfigs(ctx, l.tenant, ""); n != 0 {
		t.Errorf("%d still not searched", n)
	}
	// Two versions that differ in one key differ in one line, and the counts say so.
	if got := l.text(`SELECT lines_added || '/' || lines_removed || '/' || secret_count FROM config_versions WHERE id = $1`, v2); got != "1/1/2" {
		t.Errorf("added/removed/secrets: %s", got)
	}

	audit := l.text(`SELECT string_agg(detail::text, ' ') FROM audit_log WHERE tenant_id = $1 AND action = 'config.remask'`, l.tenant)
	for _, wantIn := range []string{`"versions": 2`, `"credentials_exposed": 2`, `"sw001"`} {
		if !strings.Contains(audit, wantIn) {
			t.Errorf("the audit log does not say %s: %s", wantIn, audit)
		}
	}
	l.hold("the audit log", audit, "Osprey", "Quartz")

	// Another collector, later: nothing to do and nothing written.
	n := l.id(`SELECT count(*) FROM audit_log WHERE tenant_id = $1`, l.tenant)
	l.masks(l.vlt).Pass(ctx)
	if _, again, _ := l.st.ConfigTextAndHash(ctx, l.tenant, v2); again != hash {
		t.Error("a second pass changed the hash")
	}
	if n2 := l.id(`SELECT count(*) FROM audit_log WHERE tenant_id = $1`, l.tenant); n2 != n {
		t.Errorf("a pass with nothing to do wrote %d audit rows", n2-n)
	}
}

func TestSeveralCollectorsMaskTheSameHistoryAtOnce(t *testing.T) {
	l := newMaskLab(t)
	ctx := context.Background()
	for i := range 6 {
		dev := l.device(i, "cisco_iosxe", "hostname x\n")
		l.exec(`DELETE FROM config_versions WHERE device_id = $1`, dev)
		for n := 1; n <= 4; n++ {
			l.old(dev, n, strings.Replace(leaky, "31", fmt.Sprint(30+n), 1))
		}
	}
	var wg sync.WaitGroup
	// Two on their rounds, where only one at a time does the work, and two asked for the
	// newest configurations at the same moment, where both do.
	nodes := []*Remasker{l.masks(l.vlt), l.masks(l.vlt), l.masks(l.vlt), l.masks(l.vlt)}
	for i, m := range nodes {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if i < 2 {
				m.Pass(ctx)
			} else if err := m.Latest(ctx, l.tenant, 0); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	for _, m := range nodes {
		m.Pass(ctx)
	}
	if b, err := l.st.MaskingBacklog(ctx, l.tenant); err != nil || b.Total() != 0 {
		t.Errorf("left over: %+v %v", b, err)
	}
	if n := l.id(`SELECT COALESCE(sum((detail->>'versions')::int), 0) FROM audit_log WHERE tenant_id = $1 AND action = 'config.remask'`, l.tenant); n != 24 {
		t.Errorf("24 versions were counted as %d", n)
	}
	if n := l.id(`SELECT count(DISTINCT content_hash) FROM config_versions WHERE tenant_id = $1`, l.tenant); n != 4 {
		t.Errorf("four different configurations have %d hashes", n)
	}
}

func TestWhatCannotBeOpenedStaysWithheldAndIsNotCalledClean(t *testing.T) {
	l := newMaskLab(t)
	ctx := context.Background()
	p := l.policy("p")
	dev := l.device(1, "cisco_iosxe", "hostname x\n")
	l.exec(`DELETE FROM config_versions WHERE device_id = $1`, dev)
	id := l.old(dev, 1, badConfig)
	// The tenant's masking key was made long before, under the first one.
	if _, err := l.st.RedactionKey(ctx, l.tenant, l.vlt); err != nil {
		t.Fatal(err)
	}

	// The key-encryption key was replaced and this node has the new one.
	m := l.masks(labVault(t, "b"))
	m.Pass(ctx)
	if text, err := m.ConfigText(ctx, l.tenant, id); !errors.Is(err, store.ErrNotMasked) || text != "" {
		t.Errorf("%q %v", text, err)
	}
	s := l.service(100)
	s.SetRemasker(m)
	l.sweep(s)
	want(t, "a device whose configuration cannot be read", l.tally(p), "error=1")
	if n := l.id(`SELECT count(*) FROM audit_log WHERE tenant_id = $1 AND action = 'config.remask'`, l.tenant); n != 0 {
		t.Error("a pass that did nothing says it masked something")
	}

	// The right key comes back.
	ok := l.masks(l.vlt)
	ok.OnChange(s.ConfigChanged)
	s.SetRemasker(ok)
	l.sweep(s)
	want(t, "once it can be", l.tally(p), "fail=1")
}

// The hash is of the masked text, so re-masking moves it, and a hash that has moved is how
// this product knows a device was reconfigured.
func TestBetterMaskingIsNotAChangeToTheDevice(t *testing.T) {
	l := newMaskLab(t)
	ctx := context.Background()
	p := l.policy("p")
	dev := l.device(1, "cisco_iosxe", "hostname x\n")
	l.exec(`DELETE FROM config_versions WHERE device_id = $1`, dev)
	config := leaky + "ip http server\n"
	id := l.old(dev, 1, config)
	oldHash := l.text(`SELECT content_hash FROM config_versions WHERE id = $1`, id)

	// A change planned by the old build and waiting for approval.
	job := l.id(`INSERT INTO config_push_jobs (tenant_id, name, kind, state, body_enc, body_key_id, body, requested_by)
		VALUES ($1, 'j', 'snippet', 'planned', $2, 'k', 'vlan 9', 'someone') RETURNING id`, l.tenant, l.seal("vlan 9"))
	lines, _ := json.Marshal([]model.PushPlanLine{{Op: model.PlanAdd, Text: "vlan 9"}})
	task := l.id(`INSERT INTO config_push_tasks (job_id, tenant_id, device_id, hostname, platform, seq, state, plan_enc, plan_key_id, plan, plan_base_hash)
		VALUES ($1, $2, $3, 'sw001', 'cisco_iosxe', 1, 'planned', $4, 'k', jsonb_build_object('base_hash', $5::text), $5) RETURNING id`,
		job, l.tenant, dev, l.seal(string(lines)), oldHash)

	// The next capture after the upgrade, of a device nobody has touched.
	svc := New(l.st, l.vlt, l.reg, 1, DefaultConfig(), slog.New(slog.NewTextHandler(io.Discard, nil)))
	d := l.reg.Get("cisco_iosxe")
	key, err := l.st.RedactionKey(ctx, l.tenant, l.vlt)
	if err != nil {
		t.Fatal(err)
	}
	prep, err := Prepare(config, d, NewRedactor(key, d.Config.Redact))
	if err != nil {
		t.Fatal(err)
	}
	got, stored, err := svc.storeIfChanged(ctx, store.ConfigTarget{TenantID: l.tenant, DeviceID: dev, Hostname: "sw001"}, d, model.ConfigRunning, prep, time.Now())
	if err != nil || stored || got != id {
		t.Errorf("an unchanged device was recorded as changed: %v version %d, %v", stored, got, err)
	}

	hash := l.text(`SELECT content_hash FROM config_versions WHERE id = $1`, id)
	if hash == oldHash {
		t.Fatal("the hash did not move, so this shows nothing")
	}
	if h, err := l.st.PushTaskBaseHash(ctx, task); err != nil || h != hash {
		t.Errorf("the approved change would now be refused as planned against something else: %s, want %s, %v", h, hash, err)
	}

	// Judged, announced once, then masked again: the violation is the same one.
	s := l.service(100)
	s.SetRemasker(svc.masks)
	l.sweep(s)
	n := l.messages(p)
	if _, err := svc.masks.Queue(ctx, l.tenant, nil); err != nil {
		t.Fatal(err)
	}
	l.sweep(s)
	want(t, "after it", l.tally(p), "fail=1")
	if n != 1 || l.messages(p) != n {
		t.Errorf("announced %d times and then %d", n, l.messages(p))
	}
}

func TestStoredChangesAreMaskedAgain(t *testing.T) {
	l := newMaskLab(t)
	ctx := context.Background()
	dev := l.device(1, "cisco_iosxe", "hostname x\n")
	body := "snmp-server host 10.0.0.9 version 2c {{trap}}\nvlan {{id}}"
	tpl := l.id(`INSERT INTO config_templates (tenant_id, name, platform, body_enc, body_key_id, body, created_by)
		VALUES ($1, 't', 'cisco_iosxe', $2, 'k', $3, 'someone') RETURNING id`, l.tenant, l.seal("enable secret level 5 0 Quartz-Lantern-9"),
		"enable secret level 5 0 Quartz-Lantern-9")
	job := l.id(`INSERT INTO config_push_jobs (tenant_id, name, kind, state, body_enc, body_key_id, body, variables, requested_by, error)
		VALUES ($1, 'j', 'snippet', 'planned', $2, 'k', $3, '{"trap":"Falcon62trap","id":"120"}', 'someone',
		        'sw001: snmp-server community Heron-Basalt-12 RO') RETURNING id`, l.tenant, l.seal(body), body)
	sent := []model.PushPlanLine{{Op: model.PlanAdd, Text: "snmp-server host 10.0.0.9 version 2c Falcon62trap"}}
	lines, _ := json.Marshal(sent)
	plan, _ := json.Marshal(model.PushPlan{Lines: sent})
	task := l.id(`INSERT INTO config_push_tasks (job_id, tenant_id, device_id, hostname, platform, seq, state, plan_enc, plan_key_id, plan, transcript, error)
		VALUES ($1, $2, $3, 'sw001', 'cisco_iosxe', 1, 'planned', $4, 'k', $5, $6, $6) RETURNING id`,
		job, l.tenant, dev, l.seal(string(lines)), string(plan), "> "+sent[0].Text)

	read := func() string {
		a, err1 := l.st.GetPushTemplate(ctx, l.tenant, tpl)
		b, err2 := l.st.GetPushJob(ctx, l.tenant, job)
		c, err3 := l.st.GetPushTask(ctx, l.tenant, task)
		if err := errors.Join(err1, err2, err3); err != nil {
			t.Fatal(err)
		}
		return fmt.Sprintf("%+v\n%+v\n%+v", a, b, c)
	}
	secrets := []string{"Falcon62trap", "Quartz", "Heron"}
	l.hold("before", read(), secrets...)

	m := l.masks(l.vlt)
	m.Pass(ctx)
	after := read()
	l.hold("after", after, secrets...)
	if b, _ := l.st.MaskingBacklog(ctx, l.tenant); b.Total() != 0 {
		t.Fatalf("still waiting: %+v", b)
	}
	j, _ := l.st.GetPushJob(ctx, l.tenant, job)
	if j.Withheld || j.Variables["id"] != "120" || !strings.HasPrefix(j.Variables["trap"], maskPrefix) {
		t.Errorf("the job's values: %+v", j.Variables)
	}
	// What is sent is still what was typed.
	vars, err := l.st.PushJobVariables(ctx, l.tenant, job, l.vlt)
	if err != nil || vars["trap"] != "Falcon62trap" {
		t.Errorf("the values to send: %v %v", vars, err)
	}
	l.hold("the database", l.text(`SELECT variables::text || variables_shown::text || body || error FROM config_push_jobs WHERE id = $1`, job), secrets...)

	// An older node finishes the task. It masks by its own rules and does not say so.
	l.exec(`UPDATE config_push_tasks SET state = 'failed', transcript = $2 WHERE id = $1`, task, "> "+sent[0].Text)
	l.exec(`UPDATE config_push_jobs SET error = 'Falcon62trap' WHERE id = $1`, job)
	l.exec(`UPDATE config_templates SET body = 'Quartz' WHERE id = $1`, tpl)
	l.hold("written by an older node", read(), secrets...)
	m.Pass(ctx)
	if c, _ := l.st.GetPushTask(ctx, l.tenant, task); c.Withheld || c.State != "failed" || !strings.HasPrefix(c.Transcript, "> snmp-server host") {
		t.Errorf("after it: %+v", c)
	}
	l.hold("and masked", l.text(`SELECT transcript FROM config_push_tasks WHERE id = $1`, task), secrets...)

	// This build's own writes declare themselves, and are not masked over and over.
	if err := l.st.FinishPushTask(ctx, store.PushTaskResult{TaskID: task, State: "failed", Transcript: "> exit", Reason: "r"}); err != nil {
		t.Fatal(err)
	}
	if err := l.st.FinishPushJob(ctx, l.tenant, job, model.PushJobFailed, "every device failed"); err != nil {
		t.Fatal(err)
	}
	if b, _ := l.st.MaskingBacklog(ctx, l.tenant); b.Tasks != 0 || b.Jobs != 0 {
		t.Errorf("this build's own writes are taken for an older one's: %+v", b)
	}
}

func TestARowThatFailedIsLeftForAWhileAndThenTriedAgain(t *testing.T) {
	l := newMaskLab(t)
	m := l.masks(l.vlt)
	m.fail("version", l.tenant, 7, "x", errors.New("no"))
	m.fail("version", l.tenant, 8, "x", context.Canceled)
	if !m.isStuck("version", 7) || m.isStuck("version", 8) || m.isStuck("job", 7) {
		t.Errorf("set aside: %v", m.stuck)
	}
	left := func() time.Duration { return time.Until(m.stuck["version"][7]).Round(time.Minute) }
	if left() != stuckBriefly {
		t.Errorf("a database that blinked costs it %s", left())
	}
	m.fail("version", l.tenant, 7, "x", errors.New("no"))
	if left() != stuckFor {
		t.Errorf("tried again in %s for ever", left())
	}
	m.stuck["version"][7] = time.Now().Add(-time.Second)
	if m.isStuck("version", 7) {
		t.Errorf("still set aside after an hour: %v", m.stuck)
	}
	m.fail("job", l.tenant, 9, "x", fmt.Errorf("%w: sealed elsewhere", store.ErrNoConfigBody))
	if time.Until(m.stuck["job"][9]) < stuckFor/2 {
		t.Error("a key this node does not have will not turn up in a minute")
	}
}
