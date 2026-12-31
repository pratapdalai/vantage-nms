package devconf

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/pratapdalai/vantage-nms/internal/model"
	"github.com/pratapdalai/vantage-nms/internal/store"
)

// A device is found to be something else than it was. Its history was masked with a
// pattern the new driver does not have.
func TestHistoryIsMaskedAsWhatTheDeviceWasThen(t *testing.T) {
	l := newMaskLab(t)
	ctx := context.Background()
	const text = "hostname x\ninterface Vlan1\nvault-blob Osprey-Marble-31\nend\n"
	m := NewRemasker(l.st, l.vlt, withPattern(t), quietLog())

	dev := l.device(1, "cisco_iosxe", "hostname x\n")
	l.exec(`DELETE FROM config_versions WHERE device_id = $1`, dev)
	before := l.old(dev, 1, text)
	after, _, err := l.st.InsertConfigVersion(ctx, store.NewConfigVersion{TenantID: l.tenant, DeviceID: dev, Kind: model.ConfigRunning,
		Platform: "cisco_iosxe", ContentHash: "h", BodyEnc: l.seal(text + "!\n"), KeyID: "k", Redacted: "x"})
	if err != nil {
		t.Fatal(err)
	}
	m.Pass(ctx)
	l.exec(`UPDATE devices SET platform = 'cisco_ios' WHERE id = $1`, dev)
	if _, err := m.Queue(ctx, l.tenant, nil); err != nil {
		t.Fatal(err)
	}
	m.Pass(ctx)
	for what, id := range map[string]int64{"from before the platform was kept": before, "from after": after} {
		got, err := l.st.ConfigText(ctx, l.tenant, id)
		if err != nil || !strings.Contains(got, "vault-blob [secret:") {
			t.Errorf("%s: %q %v", what, got, err)
		}
	}
}

// Somebody asks for everything to be masked again while a collector that does not have
// the new pattern is in the middle of a row.
func TestARowInTheMiddleOfBeingMaskedIsNotMissed(t *testing.T) {
	l := newMaskLab(t)
	ctx := context.Background()
	if err := l.st.SetMaskingRules(ctx, MaskingRules(l.reg)); err != nil {
		t.Fatal(err)
	}
	reg := withPattern(t)
	st2 := otherNode(t)
	if err := st2.SetMaskingRules(ctx, MaskingRules(reg)); err != nil {
		t.Fatal(err)
	}
	fresh := NewRemasker(st2, l.vlt, reg, quietLog())
	tpl := l.id(`INSERT INTO config_templates (tenant_id, name, platform, body_enc, body_key_id, body, created_by)
		VALUES ($1, 't', 'cisco_iosxe', $2, 'k', 'x', 'someone') RETURNING id`, l.tenant, l.seal("vault-blob Osprey-Marble-31"))

	queued := make(chan error, 1)
	if _, err := l.st.RemaskTemplate(ctx, l.tenant, tpl, l.vlt, func(src store.TemplateSource) (string, int, bool, error) {
		go func() {
			_, err := fresh.Queue(ctx, l.tenant, nil)
			queued <- err
		}()
		for l.text(`SELECT count(*)::text FROM config_masking_requests WHERE tenant_id = $1`, l.tenant) == "0" {
			time.Sleep(5 * time.Millisecond)
		}
		time.Sleep(100 * time.Millisecond)
		return src.Raw, 0, false, nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := <-queued; err != nil {
		t.Fatal(err)
	}
	if got, err := l.st.GetPushTemplate(ctx, l.tenant, tpl); err != nil || !got.Withheld {
		t.Errorf("what was masked without the pattern is shown: %+v %v", got, err)
	}
	fresh.Pass(ctx)
	if got, err := l.st.GetPushTemplate(ctx, l.tenant, tpl); err != nil || got.Withheld || !strings.Contains(got.Body, "vault-blob [secret:") {
		t.Errorf("and never looked at again: %+v %v", got, err)
	}
}

// The same, with the row already written and not yet committed: to everybody else it still
// looks as though it is waiting.
func TestARowAboutToBeCommittedIsNotMissed(t *testing.T) {
	l := newMaskLab(t)
	ctx := context.Background()
	tpl := l.id(`INSERT INTO config_templates (tenant_id, name, platform, body_enc, body_key_id, body, created_by)
		VALUES ($1, 't', 'cisco_iosxe', $2, 'k', 'x', 'someone') RETURNING id`, l.tenant, l.seal("vault-blob Osprey-Marble-31"))
	conn, err := pgx.Connect(ctx, os.Getenv("VANTAGE_TEST_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	tx, err := conn.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `UPDATE config_templates SET redact_rev = $2, redact_seq = redact_seq + 1 WHERE id = $1`, tpl, model.RedactRev); err != nil {
		t.Fatal(err)
	}
	queued := make(chan error, 1)
	go func() {
		_, err := l.st.QueueRemask(ctx, l.tenant, nil)
		queued <- err
	}()
	time.Sleep(300 * time.Millisecond)
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-queued; err != nil {
		t.Fatal(err)
	}
	if got, err := l.st.GetPushTemplate(ctx, l.tenant, tpl); err != nil || !got.Withheld {
		t.Errorf("shown, and nobody will look at it again: %+v %v", got, err)
	}
}

// Nothing keeps an older collector from storing an alert that quotes a credential, and
// the table is only gone over once an hour.
func TestAnAlertIsMaskedOnItsWayOut(t *testing.T) {
	l := newMaskLab(t)
	ctx := context.Background()
	mm, err := NewMessageMasker(l.reg)
	if err != nil {
		t.Fatal(err)
	}
	rule := l.id(`INSERT INTO alert_rules (tenant_id, name, target_kind, metric, comparison, threshold, kind, event_match, window_sec, clear_mode)
		VALUES ($1, 'r' || clock_timestamp()::text, 'device', 'event.count', '>=', 1, 'event', '{"pattern":"x"}', 60, 'window') RETURNING id`, l.tenant)
	id := l.id(`INSERT INTO alerts (rule_id, device_id, tenant_id, fingerprint, severity, state, summary, enrichment, starts_at, last_seen_at)
		VALUES ($3, $4, $1, $2, 'major', 'firing', 'sw9: syslog — ' || $5::text, jsonb_build_object('sample', $5::text, 'matched', 1), now(), now()) RETURNING id`,
		l.tenant, "f", rule, l.device(9, "cisco_iosxe", "hostname sw9\n"), "snmp-server host 10.0.0.9 Falcon62trap")
	l.st.SetEventMask(mm.Mask)

	list, _, err := l.st.ListAlerts(ctx, l.tenant, store.AlertFilter{})
	if err != nil || len(list) != 1 {
		t.Fatal(len(list), err)
	}
	open, err := l.st.GetOpenAlertByFingerprint(ctx, l.tenant, "f")
	if err != nil {
		t.Fatal(err)
	}
	about, err := l.st.AlertForNotify(ctx, l.tenant, id)
	if err != nil {
		t.Fatal(err)
	}
	for what, v := range map[string]any{"the alerts page": list, "the engine": open, "a notification": about} {
		raw, _ := json.Marshal(v)
		l.hold(what, string(raw), "Falcon62trap")
		if !strings.Contains(string(raw), "sw9: syslog") || !strings.Contains(string(raw), `"matched":1`) {
			t.Errorf("%s has lost the rest: %s", what, raw)
		}
	}
}

// Which devices had shown a credential is known only while their text is being replaced.
func TestStoppingHalfWayDoesNotLoseWhoseCredentialsWereShown(t *testing.T) {
	l := newMaskLab(t)
	for n := 1; n <= 2; n++ {
		dev := l.device(n, "cisco_iosxe", "hostname x\n")
		l.exec(`DELETE FROM config_versions WHERE device_id = $1`, dev)
		l.old(dev, 1, leaky)
		if n == 2 {
			l.old(dev, 2, "hostname x\nline vty 0 4\n transport input ssh\n")
		}
	}
	names := func() string {
		return l.text(`SELECT COALESCE(string_agg(detail::text, ' '), '') FROM audit_log WHERE tenant_id = $1 AND action = 'config.remask'`, l.tenant)
	}
	hosts := []string{
		l.text(`SELECT min(hostname) FROM devices WHERE tenant_id = $1 AND hostname LIKE '%1'`, l.tenant),
		l.text(`SELECT min(hostname) FROM devices WHERE tenant_id = $1 AND hostname LIKE '%2'`, l.tenant),
	}

	// Asked to stop once the newest ones are done: it says what it did before it goes.
	ctx, cancel := context.WithCancel(context.Background())
	m := l.masks(l.vlt)
	m.OnChange(cancel)
	m.Pass(ctx)
	if got := names(); !strings.Contains(got, hosts[0]) || strings.Contains(got, `"devices": ["`+hosts[1]) {
		t.Errorf("stopped: %s", got)
	}
	// Killed: it says nothing, and the next one says it.
	v, err := l.st.StaleHistory(context.Background(), nil, 10)
	if err != nil || len(v) != 1 {
		t.Fatal(len(v), err)
	}
	key, err := l.st.RedactionKey(context.Background(), l.tenant, l.vlt)
	if err != nil {
		t.Fatal(err)
	}
	if err := l.masks(l.vlt).version(context.Background(), v[0], key, &rendered{}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(names(), `"`+hosts[1]) {
		t.Fatal("reported already, so this shows nothing")
	}
	l.masks(l.vlt).Pass(context.Background())
	if got := names(); !strings.Contains(got, `"`+hosts[1]) || !strings.Contains(got, `"credentials_exposed": 2`) {
		t.Errorf("killed: %s", got)
	}
	if n := l.text(`SELECT count(*)::text FROM config_exposures WHERE tenant_id = $1`, l.tenant); n != "0" {
		t.Errorf("%s of them would be reported again", n)
	}
}

// This build will one day be the older one, running beside a release whose rules it does
// not know.
func TestANewerNodesWorkIsNotSignedOffByThisOne(t *testing.T) {
	l := newMaskLab(t)
	ctx := context.Background()
	_, job := l.oldJob("hostname {{x}}", `{"x":"a"}`)
	dev := l.device(3, "cisco_iosxe", "hostname x\n")
	task := l.id(`INSERT INTO config_push_tasks (job_id, tenant_id, device_id, hostname, platform, seq, state)
		VALUES ($1, $2, $3, 'sw', 'cisco_iosxe', 1, 'applying') RETURNING id`, job, l.tenant, dev)
	const newer = model.RedactRev + 1
	ahead := func() {
		l.exec(`UPDATE config_push_tasks SET state = 'applying', redact_rev = $2, redact_seq = redact_seq + 1 WHERE id = $1`, task, newer)
		l.exec(`UPDATE config_push_jobs SET redact_rev = $2, redact_seq = redact_seq + 1 WHERE id = $1`, job, newer)
	}
	rev := func(table string, id int64) string {
		return l.text(`SELECT (redact_rev <= $2)::text FROM `+table+` WHERE id = $1`, id, model.RedactRev)
	}
	for what, write := range map[string]func() error{
		"planned": func() error {
			return l.st.SavePushTaskPlan(ctx, task, model.PushTaskPlanned, "", "native", store.StoredPlan{}, store.StoredPlan{}, "newform X")
		},
		"finished": func() error {
			return l.st.FinishPushTask(ctx, store.PushTaskResult{TaskID: task, State: "failed", Transcript: "newform X"})
		},
	} {
		ahead()
		if err := write(); err != nil {
			t.Fatal(what, err)
		}
		if rev("config_push_tasks", task) != "true" {
			t.Errorf("a task %s by this build is taken for masked under the newer rules", what)
		}
	}
	for what, write := range map[string]func() error{
		"moved on": func() error {
			return l.st.SetPushJobState(ctx, l.tenant, job, model.PushJobState("paused"), "newform X")
		},
		"finished": func() error { return l.st.FinishPushJob(ctx, l.tenant, job, model.PushJobFailed, "newform X") },
	} {
		ahead()
		if err := write(); err != nil {
			t.Fatal(what, err)
		}
		if rev("config_push_jobs", job) != "true" {
			t.Errorf("a job %s by this build is taken for masked under the newer rules", what)
		}
	}
	// Without a message there is nothing of this build's in it.
	ahead()
	if err := l.st.SetPushJobState(ctx, l.tenant, job, model.PushJobState("paused"), ""); err != nil {
		t.Fatal(err)
	}
	if rev("config_push_jobs", job) != "false" {
		t.Error("masked again for nothing")
	}
}

// A node with the wrong key-encryption key must not be the one that makes the masking
// key: nobody else could open it.
func TestTheMaskingKeyIsMadeByANodeThatCanOpenThings(t *testing.T) {
	l := newMaskLab(t)
	ctx := context.Background()
	l.exec(`DELETE FROM config_redaction_keys WHERE tenant_id = $1`, l.tenant)
	_, job := l.oldJob("hostname {{x}}", `{"x":"a"}`)
	l.masks(labVault(t, "b")).Pass(ctx)
	if n := l.text(`SELECT count(*)::text FROM config_redaction_keys WHERE tenant_id = $1`, l.tenant); n != "0" {
		t.Error("made by a node that can open nothing")
	}
	l.masks(l.vlt).Pass(ctx)
	if j, err := l.st.GetPushJob(ctx, l.tenant, job); err != nil || j.Withheld {
		t.Errorf("the right node was locked out: %+v %v", j, err)
	}
}
