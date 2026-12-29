package devconf

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/pratapdalai/vantage-nms/internal/drivers"
	"github.com/pratapdalai/vantage-nms/internal/model"
	"github.com/pratapdalai/vantage-nms/internal/store"
)

// What a sweep does while the world changes underneath it.
//
// These need a database, because what they test is what two transactions do to each
// other, and they cannot be written against the running server, because the moment that
// matters is half-way through a sweep. Set VANTAGE_TEST_DATABASE_URL to a database that
// may be written to; they are skipped without it. Each makes a tenant of its own and
// removes it.
type sweepLab struct {
	t      *testing.T
	st     *store.Store
	pool   *pgxpool.Pool
	reg    *drivers.Registry
	tenant int64
	chanID int64
}

var migrateOnce sync.Once

func newSweepLab(t *testing.T) *sweepLab {
	t.Helper()
	dsn := os.Getenv("VANTAGE_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("VANTAGE_TEST_DATABASE_URL is not set")
	}
	ctx := context.Background()
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	st, err := store.Open(ctx, dsn, quiet)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	migrateOnce.Do(func() { err = st.Migrate(ctx) })
	if err != nil {
		t.Fatal(err)
	}
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	reg, err := drivers.Load("")
	if err != nil {
		t.Fatal(err)
	}
	l := &sweepLab{t: t, st: st, pool: pool, reg: reg}
	l.tenant = l.id(`INSERT INTO tenants (name, slug) VALUES ('sweep lab', $1) RETURNING id`,
		fmt.Sprintf("sweep-lab-%d", time.Now().UnixNano()))
	t.Cleanup(func() { l.exec(`DELETE FROM tenants WHERE id = $1`, l.tenant) })
	ch, err := st.SaveChannel(ctx, model.Channel{TenantID: l.tenant, Name: "lab", Kind: "webhook", Enabled: true}, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	l.chanID = ch.ID
	return l
}

func (l *sweepLab) id(sql string, args ...any) int64 {
	l.t.Helper()
	var id int64
	if err := l.pool.QueryRow(context.Background(), sql, args...).Scan(&id); err != nil {
		l.t.Fatalf("%v\n%s", err, sql)
	}
	return id
}

func (l *sweepLab) text(sql string, args ...any) string {
	l.t.Helper()
	var s string
	if err := l.pool.QueryRow(context.Background(), sql, args...).Scan(&s); err != nil {
		l.t.Fatalf("%v\n%s", err, sql)
	}
	return s
}

func (l *sweepLab) exec(sql string, args ...any) {
	l.t.Helper()
	if _, err := l.pool.Exec(context.Background(), sql, args...); err != nil {
		l.t.Fatalf("%v\n%s", err, sql)
	}
}

const badConfig = "hostname x\nip http server\n"

// device adds a device holding one stored configuration.
func (l *sweepLab) device(n int, platform, config string) int64 {
	l.t.Helper()
	id := l.id(`INSERT INTO devices (tenant_id, hostname, mgmt_ip, platform) VALUES ($1, $2, $3::inet, $4) RETURNING id`,
		l.tenant, fmt.Sprintf("sw%03d", n), fmt.Sprintf("10.9.%d.%d", n/250, n%250+1), platform)
	l.version(id, 1, config)
	return id
}

func (l *sweepLab) version(dev int64, n int, config string) int64 {
	l.t.Helper()
	return l.id(`INSERT INTO config_versions (tenant_id, device_id, kind, version_no, content_hash, body_enc, redacted, redact_rev)
		VALUES ($1, $2, 'running', $3, md5($4), 'x', $4, $5) RETURNING id`, l.tenant, dev, n, config, model.RedactRev)
}

func (l *sweepLab) policy(name string, platforms ...string) model.CompliancePolicy {
	l.t.Helper()
	p, err := l.st.SaveCompliancePolicy(context.Background(), model.CompliancePolicy{
		TenantID: l.tenant, Name: name, Severity: model.ComplianceHigh, Kind: model.ConfigRunning,
		Enabled: true, ChannelID: &l.chanID,
		Rules: []model.ComplianceRule{{Name: "no http", Kind: model.RuleForbidden,
			Pattern: "^ip http server", Platforms: platforms}},
	}, "lab", nil)
	if err != nil {
		l.t.Fatal(err)
	}
	return p
}

// lenient changes a policy's rule to one every device satisfies.
func (l *sweepLab) lenient(p model.CompliancePolicy) model.CompliancePolicy {
	l.t.Helper()
	p, err := l.st.CompliancePolicyNow(context.Background(), l.tenant, p.ID)
	if err != nil {
		l.t.Fatal(err)
	}
	p.Rules[0].Pattern = "^never"
	if p, err = l.st.SaveCompliancePolicy(context.Background(), p, "lab", nil); err != nil {
		l.t.Fatal(err)
	}
	return p
}

func (l *sweepLab) service(batch int) *ComplianceService {
	s := NewComplianceService(l.st, nil, l.reg, ComplianceConfig{BatchSize: batch},
		slog.New(slog.NewTextHandler(io.Discard, nil)))
	s.SetAnnouncer(&labAnnouncer{st: l.st})
	return s
}

func (l *sweepLab) sweep(s *ComplianceService) model.ComplianceRun {
	l.t.Helper()
	run, err := s.Sweep(context.Background(), l.tenant, model.ComplianceScheduled, false)
	if err != nil || run.Error != "" {
		l.t.Fatalf("sweep: %v %q", err, run.Error)
	}
	return run
}

// tally is a policy's verdicts as "fail=2 pass=1".
func (l *sweepLab) tally(p model.CompliancePolicy) string {
	return l.text(`SELECT COALESCE(string_agg(verdict || '=' || n, ' ' ORDER BY verdict), 'none')
		FROM (SELECT verdict, count(*) n FROM compliance_results WHERE policy_id = $1 GROUP BY 1) x`, p.ID)
}

func (l *sweepLab) messages(p model.CompliancePolicy) int64 {
	return l.id(`SELECT count(*) FROM notify_outbox WHERE compliance_policy_id = $1`, p.ID)
}

// labAnnouncer claims for real and lets a test act in the middle of a sweep: before runs
// once, after the named policy's verdicts are written and before the next policy starts.
type labAnnouncer struct {
	st     *store.Store
	after  int64
	before func()
	seen   int
}

func (a *labAnnouncer) AnnounceCompliance(ctx context.Context, p model.CompliancePolicy, _ model.CompliancePosture) (int, error) {
	a.seen++
	if a.before != nil && p.ID == a.after {
		f := a.before
		a.before = nil
		f()
	}
	return a.st.AnnounceComplianceViolations(ctx, p.TenantID, p.ID, *p.ChannelID, func(vs []store.ComplianceViolation) model.OutboxItem {
		return model.OutboxItem{ChannelID: *p.ChannelID, Kind: model.NotifyComplianceViolation,
			Payload: model.Notification{Title: "x"}, NextAttemptAt: time.Now().Add(time.Hour)}
	})
}

func want(t *testing.T, what, got, expected string) {
	t.Helper()
	if got != expected {
		t.Errorf("%s: %s, want %s", what, got, expected)
	}
}

func TestADeviceIdentifiedAsAnotherPlatformIsJudgedAgain(t *testing.T) {
	l := newSweepLab(t)
	p, s := l.policy("cisco", "cisco_ios"), l.service(100)
	dev := l.device(1, "generic", badConfig)
	l.sweep(s)
	want(t, "before it was identified", l.tally(p), "not_applicable=1")

	l.exec(`UPDATE devices SET platform = 'cisco_ios' WHERE id = $1`, dev)
	l.sweep(s)
	want(t, "identified as the platform the rule is for", l.tally(p), "fail=1")

	l.exec(`UPDATE devices SET platform = 'juniper_junos' WHERE id = $1`, dev)
	l.sweep(s)
	want(t, "corrected to one it is not for", l.tally(p), "not_applicable=1")
}

func TestAQuietSweepWritesNoResults(t *testing.T) {
	l := newSweepLab(t)
	p, s := l.policy("p"), l.service(100)
	var dev int64
	for i := range 20 {
		dev = l.device(i, "cisco_ios", badConfig)
	}
	l.sweep(s)
	const rows = `SELECT string_agg(ctid::text || xmin::text, ',' ORDER BY device_id) FROM compliance_results WHERE policy_id = $1`
	before := l.text(rows, p.ID)
	first, err := l.st.GetComplianceResult(context.Background(), l.tenant, p.ID, dev)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(20 * time.Millisecond)
	if run := l.sweep(s); run.Evaluated != 0 || run.Changed != 0 || run.Posture.Fail != 20 {
		t.Errorf("a sweep of an unchanged estate reports %+v", run)
	}
	if l.text(rows, p.ID) != before {
		t.Error("a sweep that changed nothing rewrote the results")
	}
	// And yet each verdict has been confirmed, and says when.
	again, err := l.st.GetComplianceResult(context.Background(), l.tenant, p.ID, dev)
	if err != nil {
		t.Fatal(err)
	}
	if !again.EvaluatedAt.After(first.EvaluatedAt) || !again.VerdictSince.Equal(first.VerdictSince) {
		t.Errorf("evaluated %s then %s, in this state since %s then %s", first.EvaluatedAt, again.EvaluatedAt,
			first.VerdictSince, again.VerdictSince)
	}
}

func TestAWaiverGrantedDuringASweepIsHonoured(t *testing.T) {
	l := newSweepLab(t)
	p, s := l.policy("p"), l.service(1)
	var devs []int64
	for i := range 3 {
		devs = append(devs, l.device(i, "cisco_ios", badConfig))
	}
	l.sweep(s)
	sent := l.messages(p)
	ctx := context.Background()

	// The sweep is stopped on its first device by holding that device's row, and the
	// waiver is for the last.
	tx, err := l.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck
	if _, err := tx.Exec(ctx, `SELECT 1 FROM compliance_results WHERE policy_id = $1 AND device_id = $2 FOR UPDATE`, p.ID, devs[0]); err != nil {
		t.Fatal(err)
	}
	if err := l.st.RequestComplianceEvaluation(ctx, l.tenant, p.ID); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := s.Sweep(ctx, l.tenant, model.ComplianceManual, true)
		done <- err
	}()
	for i := 0; ; i++ {
		if l.text(`SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE wait_event_type = 'Lock'
			AND query LIKE '%INSERT INTO compliance_results%' AND datname = current_database())::text`) == "true" {
			break
		}
		if i > 200 {
			t.Fatal("the sweep never reached the held row, so this tests nothing")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if _, err := l.st.CreateComplianceWaiver(ctx, model.ComplianceWaiver{
		TenantID: l.tenant, PolicyID: p.ID, DeviceID: devs[2], Reason: "accepted by the board",
		CreatedBy: "lab", ExpiresAt: time.Now().Add(time.Hour),
	}, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := l.st.ReconcileComplianceWaivers(ctx, l.tenant, p.ID, &devs[2]); err != nil {
		t.Fatal(err)
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	want(t, "after the sweep it overlapped", l.tally(p), "fail=2 waived=1")
	if n := l.messages(p) - sent; n != 0 {
		t.Errorf("%d messages about a violation that had just been accepted", n)
	}
}

func TestAPolicyEditedDuringASweepIsJudgedAsItIsNow(t *testing.T) {
	l := newSweepLab(t)
	first, second, third := l.policy("a first"), l.policy("b corrected"), l.policy("c disabled")
	l.device(1, "cisco_ios", badConfig)
	s := l.service(100)
	s.SetAnnouncer(&labAnnouncer{st: l.st, after: first.ID, before: func() {
		second = l.lenient(second)
		third.Enabled = false
		if _, err := l.st.SaveCompliancePolicy(context.Background(), third, "lab", nil); err != nil {
			t.Error(err)
		}
	}})
	l.sweep(s)
	want(t, "the policy not touched", l.tally(first), "fail=1")
	want(t, "the one corrected", l.tally(second), "pass=1")
	want(t, "the one switched off", l.tally(third), "none")
	if n := l.messages(second) + l.messages(third); n != 0 {
		t.Errorf("%d messages about rules that no longer exist", n)
	}
}

// The writes themselves, for the collector that was already past the point of re-reading.
func TestAVerdictOnAnOldRevisionIsNeitherStoredNorAnnounced(t *testing.T) {
	l := newSweepLab(t)
	ctx := context.Background()
	p, s := l.policy("p"), l.service(100)
	dev := l.device(1, "cisco_ios", badConfig)
	l.sweep(s)
	now := l.lenient(p)
	l.sweep(s)
	want(t, "corrected", l.tally(p), "pass=1")

	late := []model.ComplianceResult{{PolicyID: p.ID, DeviceID: dev, Verdict: model.ComplianceFail,
		Checked: 1, Failed: 1, PolicyRevision: p.Revision, EvaluatedAt: time.Now()}}
	written, err := l.st.UpsertComplianceResults(ctx, l.tenant, ComplianceEngineRev, late)
	if err != nil || len(written) != 0 {
		t.Errorf("a verdict on revision %d of a policy at %d was stored: %v %v", p.Revision, now.Revision, written, err)
	}
	want(t, "after the late verdict", l.tally(p), "pass=1")
	if same, err := l.st.MarkComplianceSwept(ctx, p, time.Now()); same || err != nil {
		t.Errorf("a sweep of the old revision marked the new one as done: %v %v", same, err)
	}

	// A violation left unannounced by the old revision stays that way.
	l.exec(`UPDATE compliance_results SET verdict = 'fail', announced_since = NULL, policy_revision = $2 WHERE policy_id = $1`, p.ID, p.Revision)
	sent := l.messages(p)
	if n, err := (&labAnnouncer{st: l.st}).AnnounceCompliance(ctx, p, model.CompliancePosture{}); n != 0 || err != nil || l.messages(p) != sent {
		t.Errorf("announced %d violations of a rule that has been corrected: %v", n, err)
	}
	// The same row under the current revision is announced, or the check above proves
	// nothing.
	l.exec(`UPDATE compliance_results SET policy_revision = $2 WHERE policy_id = $1`, p.ID, now.Revision)
	if n, err := (&labAnnouncer{st: l.st}).AnnounceCompliance(ctx, p, model.CompliancePosture{}); n != 1 || err != nil {
		t.Errorf("a current violation was not announced: %d %v", n, err)
	}
}

func (l *sweepLab) posture(p model.CompliancePolicy) model.CompliancePosture {
	l.t.Helper()
	got, err := l.st.GetCompliancePolicy(context.Background(), l.tenant, p.ID)
	if err != nil {
		l.t.Fatal(err)
	}
	// The list and the page read it by different queries.
	all, err := l.st.CompliancePostures(context.Background(), l.tenant)
	if err != nil {
		l.t.Fatal(err)
	}
	if got.Posture == nil {
		return all[p.ID]
	}
	if one, many := fmt.Sprintf("%+v", *got.Posture), fmt.Sprintf("%+v", all[p.ID]); one != many {
		l.t.Errorf("the page and the list disagree:\n%s\n%s", one, many)
	}
	return *got.Posture
}

// What a sweep has written when it is stopped looks exactly like a small estate that has
// been gone over completely, unless something says how much was left.
func TestAnEvaluationThatWasCutShortIsNotCertified(t *testing.T) {
	l := newSweepLab(t)
	p := l.policy("p")
	for i := range 6 {
		l.device(i, "cisco_ios", "hostname x\n")
	}
	// The third device cannot be stored, so the second batch of two fails.
	l.exec(`CREATE OR REPLACE FUNCTION lab_refuse() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN
		  IF (SELECT hostname FROM devices WHERE id = NEW.device_id) = TG_ARGV[0]
		     AND NEW.tenant_id = TG_ARGV[1]::bigint THEN RAISE EXCEPTION 'cut short'; END IF;
		  RETURN NEW;
		END $$`)
	stop := func() { l.exec(`DROP TRIGGER IF EXISTS lab_refuse ON compliance_results`) }
	t.Cleanup(stop)
	refuse := func(hostname string) {
		l.exec(fmt.Sprintf(`CREATE TRIGGER lab_refuse BEFORE INSERT OR UPDATE ON compliance_results
			FOR EACH ROW EXECUTE FUNCTION lab_refuse('%s', '%d')`, hostname, l.tenant))
	}
	refuse("sw002")

	s := l.service(2)
	if run, err := s.Sweep(context.Background(), l.tenant, model.ComplianceScheduled, false); err == nil && run.Error == "" {
		t.Fatal("the sweep was not cut short, so this test shows nothing")
	}
	ps := l.posture(p)
	if ps.Pass != 2 || ps.Pending != 4 || ps.InScope() != 6 || ps.Certified() || ps.Verdict() != model.ComplianceUnknown {
		t.Errorf("after two of six: %+v certified=%v verdict=%s", ps, ps.Certified(), ps.Verdict())
	}

	stop()
	l.sweep(s)
	if ps = l.posture(p); ps.Pass != 6 || ps.Pending != 0 || ps.Superseded || !ps.Certified() {
		t.Errorf("once finished: %+v", ps)
	}

	// Six more, and a sweep stopped before it reaches the first of them. The rows are the
	// ones that were certified a moment ago.
	for i := range 6 {
		l.device(10+i, "cisco_ios", "hostname x\n")
	}
	refuse("sw010")
	_, _ = s.Sweep(context.Background(), l.tenant, model.ComplianceScheduled, false)
	if ps = l.posture(p); ps.Pass != 6 || ps.Pending != 6 || ps.Certified() {
		t.Errorf("six judged and six added: %+v certified=%v", ps, ps.Certified())
	}
	stop()
	l.sweep(s)

	// The rules change. Until every device has been judged by them, the figures are
	// answers to a question nobody is asking any more.
	now := l.lenient(p)
	if ps = l.posture(p); !ps.Superseded || ps.Certified() {
		t.Errorf("after an edit: %+v", ps)
	}
	l.sweep(s)
	if ps = l.posture(p); ps.Superseded || !ps.Certified() {
		t.Errorf("after the edit was evaluated: %+v", ps)
	}

	// Off and on again: its verdicts went with it, and no figure returns before they do.
	for _, on := range []bool{false, true} {
		now, _ = l.st.CompliancePolicyNow(context.Background(), l.tenant, p.ID)
		now.Enabled = on
		if _, err := l.st.SaveCompliancePolicy(context.Background(), now, "lab", nil); err != nil {
			t.Fatal(err)
		}
	}
	if ps = l.posture(p); ps.Certified() {
		t.Errorf("switched off and on: %+v", ps)
	}
}

// Dropping what a policy no longer covers, by a sweep that began before something changed.
func TestAnOldSweepDropsOnlyWhatIsNoLongerCovered(t *testing.T) {
	l := newSweepLab(t)
	ctx := context.Background()
	p, s := l.policy("p"), l.service(100)
	a, b := l.device(1, "cisco_ios", badConfig), l.device(2, "arista_eos", badConfig)
	l.sweep(s)

	// Widened since: device b was outside the old scope and is what the new one is for.
	old := p
	l.lenient(p)
	l.sweep(s)
	if n, err := l.st.PruneComplianceResults(ctx, old, []int64{b}); n != 0 || err != nil {
		t.Errorf("a sweep of an old revision dropped %d verdicts: %v", n, err)
	}
	want(t, "both devices", l.tally(p), "pass=2")

	// Narrowed, and swept: the device outside is dropped and the other is not.
	now, _ := l.st.CompliancePolicyNow(ctx, l.tenant, p.ID)
	now.Selector.Platforms = []string{"cisco_ios"}
	if _, err := l.st.SaveCompliancePolicy(ctx, now, "lab", nil); err != nil {
		t.Fatal(err)
	}
	l.sweep(s)
	if got := l.id(`SELECT device_id FROM compliance_results WHERE policy_id = $1`, p.ID); got != a || l.tally(p) != "pass=1" {
		t.Errorf("after narrowing: %s, device %d", l.tally(p), got)
	}
}

// Two collectors, the slower of which read the estate before a violation was fixed. What it
// knows is out of date and must not undo what the other has found.
func TestASlowSweepDoesNotPutBackWhatIsFixed(t *testing.T) {
	l := newSweepLab(t)
	first, second := l.policy("a"), l.policy("b")
	fixed, moved := l.device(1, "cisco_ios", badConfig), l.device(2, "cisco_ios", badConfig)
	slow, quick := l.service(100), l.service(100)
	l.sweep(quick)
	want(t, "to begin with", l.tally(second), "fail=2")

	var sent int64
	slow.SetAnnouncer(&labAnnouncer{st: l.st, after: first.ID, before: func() {
		l.version(fixed, 2, "hostname x\n")
		l.exec(`UPDATE devices SET platform = 'arista_eos' WHERE id = $1`, moved)
		l.device(3, "cisco_ios", badConfig)
		l.sweep(quick)
		want(t, "found by the quick one", l.tally(second), "fail=2 pass=1")
		sent = l.messages(second)
	}})
	l.sweep(slow)
	want(t, "after the slow one", l.tally(second), "fail=2 pass=1")
	if n := l.messages(second); n != sent {
		t.Errorf("%d messages about violations already announced or already fixed", n-sent)
	}
	if got := l.text(`SELECT platform FROM compliance_results WHERE policy_id = $1 AND device_id = $2`, second.ID, moved); got != "arista_eos" {
		t.Errorf("judged again as %s, which it is not", got)
	}
}

// The other half of that: a device the faster collector has taken out of the policy leaves no
// verdict behind, and nothing in the results to say that anybody has looked.
func TestASlowSweepDoesNotPutBackWhatHasLeftThePolicy(t *testing.T) {
	l := newSweepLab(t)
	ctx := context.Background()
	first, second := l.policy("a"), l.policy("b")
	second.Selector.Platforms = []string{"cisco_ios"}
	second, err := l.st.SaveCompliancePolicy(ctx, second, "lab", nil)
	if err != nil {
		t.Fatal(err)
	}
	l.device(1, "cisco_ios", badConfig)
	moved := l.device(2, "cisco_ios", badConfig)
	slow, quick := l.service(100), l.service(100)
	l.sweep(quick)
	want(t, "to begin with", l.tally(second), "fail=2")

	sent := l.messages(second)
	slow.SetAnnouncer(&labAnnouncer{st: l.st, after: first.ID, before: func() {
		l.exec(`UPDATE devices SET platform = 'arista_eos' WHERE id = $1`, moved)
		l.sweep(quick)
		want(t, "found by the quick one", l.tally(second), "fail=1")
	}})
	l.sweep(slow)
	want(t, "after the slow one", l.tally(second), "fail=1")
	if n := l.messages(second); n != sent {
		t.Errorf("%d messages about a device that is no longer covered", n-sent)
	}
}

// Asked for while a sweep is on its way there. The answer is owed from after the question.
func TestARequestMadeDuringASweepIsAnsweredFromWhatIsTrueThen(t *testing.T) {
	l := newSweepLab(t)
	ctx := context.Background()
	first, second := l.policy("a"), l.policy("b")
	fixed, moved := l.device(1, "cisco_ios", badConfig), l.device(2, "cisco_ios", badConfig)
	s := l.service(100)
	l.sweep(s)
	sent := l.messages(second)

	s.SetAnnouncer(&labAnnouncer{st: l.st, after: first.ID, before: func() {
		l.version(fixed, 2, "hostname x\n")
		if err := l.st.RequestComplianceEvaluation(ctx, l.tenant, second.ID); err != nil {
			t.Fatal(err)
		}
	}})
	l.sweep(s)
	want(t, "mended, then asked about", l.tally(second), "fail=1 pass=1")

	s.SetAnnouncer(&labAnnouncer{st: l.st, after: first.ID, before: func() {
		l.exec(`UPDATE devices SET platform = 'arista_eos' WHERE id = $1`, moved)
		p, _ := l.st.CompliancePolicyNow(ctx, l.tenant, second.ID)
		p.Selector.Platforms = []string{"cisco_ios"}
		if _, err := l.st.SaveCompliancePolicy(ctx, p, "lab", nil); err != nil {
			t.Fatal(err)
		}
	}})
	l.sweep(s)
	want(t, "moved out, then narrowed", l.tally(second), "pass=1")
	if n := l.messages(second); n != sent {
		t.Errorf("%d messages about devices that were not in violation", n-sent)
	}
}

// Part of an estate must not be taken for all of it.
func TestAFailedReadOfTheEstateLeavesWhatWasRead(t *testing.T) {
	l := newSweepLab(t)
	for i := range 3 {
		l.device(i, "cisco_ios", badConfig)
	}
	sw := &sweep{svc: l.service(100), tenantID: l.tenant}
	if err := sw.loadDevices(context.Background()); err != nil || len(sw.devices) != 3 {
		t.Fatalf("read %d devices: %v", len(sw.devices), err)
	}
	stopped, stop := context.WithCancel(context.Background())
	stop()
	if err := sw.loadDevices(stopped); err == nil || len(sw.devices) != 3 {
		t.Errorf("after a read that failed (%v), %d devices", err, len(sw.devices))
	}
}

// Whoever asked is told, and not that it ran.
func TestAnEvaluationThatRunsOutOfTimeInItsLastPolicyIsNotASuccess(t *testing.T) {
	l := newSweepLab(t)
	p, s := l.policy("p"), l.service(100)
	l.device(1, "cisco_ios", badConfig)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	calls := 0
	s.now = func() time.Time {
		if calls++; calls == 2 { // the first is the sweep's own start, the second the policy's
			cancel()
		}
		return time.Now()
	}
	run, err := s.Sweep(ctx, l.tenant, model.ComplianceManual, true)
	if !errors.Is(err, context.Canceled) || run.Policies != 0 || run.Error != "stopped before it had finished" {
		t.Errorf("policies=%d error=%q, %v", run.Policies, run.Error, err)
	}
	want(t, "nothing was judged", l.tally(p), "none")
	if s := l.text(`SELECT (evaluate_requested_at IS NOT NULL)::text FROM compliance_policies WHERE id = $1`, p.ID); s != "true" {
		t.Error("the evaluation is no longer owed")
	}
}

// Its devices are in no row of results, which is where a posture used to be counted from.
func TestAPolicyWithNoVerdictYetStillCountsItsDevices(t *testing.T) {
	l := newSweepLab(t)
	p := l.policy("p")
	for i := range 3 {
		l.device(i, "cisco_ios", badConfig)
	}
	if ps := l.posture(p); ps.InScope() != 0 {
		t.Errorf("before anything has looked: %+v", ps)
	}
	if err := l.st.SetComplianceAwaiting(context.Background(), p, 3); err != nil {
		t.Fatal(err)
	}
	if ps := l.posture(p); ps.Pending != 3 || ps.InScope() != 3 || ps.Certified() || ps.Verdict() != model.ComplianceUnknown {
		t.Errorf("three devices and no verdict: %+v", ps)
	}
}

// A pass is a statement about the device, made from the last text it gave.
func TestAPassLapsesWhenTheDeviceCanNoLongerBeRead(t *testing.T) {
	l := newSweepLab(t)
	p, s := l.policy("p"), l.service(100)
	good, bad := l.device(1, "cisco_ios", "hostname x\n"), l.device(2, "cisco_ios", badConfig)
	read := func(ago time.Duration, every time.Duration) {
		l.exec(`UPDATE config_versions SET captured_at = now() - interval '300 days' WHERE device_id = ANY($1)`, []int64{good, bad})
		for _, d := range []int64{good, bad} {
			l.exec(`INSERT INTO config_state (device_id, tenant_id, last_ok_at, interval_sec) VALUES ($1, $2, $3, $4)
				ON CONFLICT (device_id) DO UPDATE SET last_ok_at = EXCLUDED.last_ok_at, interval_sec = EXCLUDED.interval_sec`,
				d, l.tenant, time.Now().Add(-ago), int(every/time.Second))
		}
	}
	const day = 24 * time.Hour
	for _, c := range []struct {
		name       string
		ago, every time.Duration
		want       string
	}{
		{"read yesterday, unchanged for months", day, day, "fail=1 pass=1"},
		{"not read for eight days", 8 * day, day, "fail=1 unknown=1"},
		{"still not", 9 * day, day, "fail=1 unknown=1"},
		{"read again, with nothing changed", 0, day, "fail=1 pass=1"},
		{"captured once a fortnight on purpose", 20 * day, 14 * day, "fail=1 pass=1"},
		{"and missed twice", 29 * day, 14 * day, "fail=1 unknown=1"},
	} {
		read(c.ago, c.every)
		l.sweep(s)
		want(t, c.name, l.tally(p), c.want)
	}
	if run := l.sweep(s); run.Evaluated != 0 {
		t.Errorf("a lapsed pass is judged again on every sweep: %d", run.Evaluated)
	}
	r, err := l.st.GetComplianceResult(context.Background(), l.tenant, p.ID, good)
	if err != nil || !strings.Contains(r.Error, "last read from the device on") {
		t.Errorf("it does not say why: %q %v", r.Error, err)
	}
}

// A capture succeeds without a startup configuration, and that says nothing about the one
// stored months ago.
func TestAStartupConfigurationIsReadOnlyWhenItIsRead(t *testing.T) {
	l := newSweepLab(t)
	ctx := context.Background()
	dev := l.device(1, "cisco_ios", "hostname x\n")
	l.exec(`INSERT INTO config_versions (tenant_id, device_id, kind, version_no, content_hash, body_enc, redacted, captured_at, redact_rev)
		VALUES ($1, $2, 'startup', 1, 'h', 'x', 'hostname x', now() - interval '90 days', $3)`, l.tenant, dev, model.RedactRev)
	l.exec(`UPDATE config_versions SET captured_at = now() - interval '90 days' WHERE device_id = $1`, dev)

	saved := false
	for _, c := range []struct {
		name             string
		outcome          model.BackupOutcome
		unsaved          *bool
		running, startup bool // read just now
	}{
		{"running alone was read", model.BackupUnchanged, nil, true, false},
		{"both were", model.BackupUnchanged, &saved, true, true},
	} {
		if _, err := l.st.FinishBackup(ctx, model.BackupRun{TenantID: l.tenant, DeviceID: dev,
			Outcome: c.outcome, Trigger: "schedule", Unsaved: c.unsaved}, time.Now()); err != nil {
			t.Fatal(err)
		}
		for kind, fresh := range map[model.ConfigKind]bool{model.ConfigRunning: c.running, model.ConfigStartup: c.startup} {
			m, err := l.st.LatestConfigs(ctx, l.tenant, kind)
			if err != nil {
				t.Fatal(err)
			}
			if got := time.Since(m[dev].ReadAt) < time.Hour; got != fresh {
				t.Errorf("%s: %s read just now = %v (%s)", c.name, kind, got, m[dev].ReadAt)
			}
		}
	}
}

func TestADeviceDeletedDuringASweepCostsNobodyElseTheirVerdict(t *testing.T) {
	l := newSweepLab(t)
	first, second := l.policy("a"), l.policy("b")
	var devs []int64
	for i := range 10 {
		devs = append(devs, l.device(i, "cisco_ios", badConfig))
	}
	s := l.service(4)
	s.SetAnnouncer(&labAnnouncer{st: l.st, after: first.ID, before: func() {
		l.exec(`DELETE FROM devices WHERE id = $1`, devs[1])
	}})
	if run := l.sweep(s); run.Policies != 2 {
		t.Errorf("evaluated %d policies, want 2", run.Policies)
	}
	want(t, "the policy reached after the deletion", l.tally(second), "fail=9")
	if s := l.text(`SELECT (swept_at IS NOT NULL)::text FROM compliance_policies WHERE id = $1`, second.ID); s != "true" {
		t.Error("the sweep gave the policy up part-way")
	}
}

func TestTwoCollectorsDoNotGetInEachOthersWay(t *testing.T) {
	l := newSweepLab(t)
	p, q := l.policy("p"), l.policy("q")
	for i := range 200 {
		l.device(i, "cisco_ios", badConfig)
	}
	one, two := l.service(100), l.service(100)
	ctx := context.Background()
	for round := range 15 {
		for _, id := range []int64{p.ID, q.ID} {
			if err := l.st.RequestComplianceEvaluation(ctx, l.tenant, id); err != nil {
				t.Fatal(err)
			}
		}
		// Unannounced again, so that the claim has rows to lock.
		l.exec(`UPDATE compliance_results SET announced_since = NULL WHERE tenant_id = $1`, l.tenant)
		sent := l.messages(p) + l.messages(q)
		var wg sync.WaitGroup
		for i, s := range []*ComplianceService{one, two} {
			wg.Add(1)
			go func() {
				defer wg.Done()
				time.Sleep(time.Duration(i*round) * time.Millisecond)
				run, err := s.Sweep(ctx, l.tenant, model.ComplianceManual, i == 0)
				if err != nil || run.Error != "" {
					t.Errorf("round %d: %v %q", round, err, run.Error)
				}
			}()
		}
		wg.Wait()
		want(t, "p", l.tally(p), "fail=200")
		want(t, "q", l.tally(q), "fail=200")
		if n := l.messages(p) + l.messages(q) - sent; n != 2 {
			t.Errorf("round %d: %d messages about two policies", round, n)
		}
		if t.Failed() {
			return
		}
	}
	if s := l.text(`SELECT count(*)::text FROM compliance_policies WHERE tenant_id = $1 AND evaluate_requested_at IS NOT NULL`, l.tenant); s != "0" {
		t.Errorf("%s policies are still waiting to be evaluated", s)
	}
}

func TestAChangeThatIsRolledBackKeepsItsEvidence(t *testing.T) {
	l := newSweepLab(t)
	p, s := l.policy("p"), l.service(100)
	dev := l.device(1, "cisco_ios", badConfig)
	l.sweep(s)
	l.version(dev, 2, "hostname x\n")
	newest := l.version(dev, 3, badConfig)
	if run := l.sweep(s); run.Evaluated != 0 {
		t.Errorf("%d configurations were read again though the text is the same", run.Evaluated)
	}
	l.exec(`DELETE FROM config_versions WHERE device_id = $1 AND version_no < 3`, dev) // retention
	if got := l.id(`SELECT COALESCE(config_version_id, 0) FROM compliance_results WHERE policy_id = $1`, p.ID); got != newest {
		t.Errorf("the verdict cites version %d, want %d: its evidence has been pruned", got, newest)
	}
}

// A decision and the record of it are one act.
func TestNothingIsDecidedThatCannotBeRecorded(t *testing.T) {
	l := newSweepLab(t)
	ctx := context.Background()
	p, s := l.policy("p"), l.service(100)
	dev := l.device(1, "cisco_ios", badConfig)
	l.sweep(s)

	// A NUL cannot be stored in jsonb, so this entry is refused by the database.
	refused := &store.AuditEntry{TenantID: l.tenant, Actor: "lab", Action: "x", Detail: map[string]any{"x": "\x00"}}
	waiver := model.ComplianceWaiver{TenantID: l.tenant, PolicyID: p.ID, DeviceID: dev,
		Reason: "accepted by the board", CreatedBy: "lab", ExpiresAt: time.Now().Add(time.Hour)}
	asWaiver := func(model.ComplianceWaiver) *store.AuditEntry { return refused }
	asPolicy := func(model.CompliancePolicy) *store.AuditEntry { return refused }

	if _, err := l.st.CreateComplianceWaiver(ctx, waiver, asWaiver); !errors.Is(err, store.ErrNotAudited) {
		t.Errorf("granting: %v", err)
	}
	edited := p
	edited.Name = "edited"
	if _, err := l.st.SaveCompliancePolicy(ctx, edited, "lab", asPolicy); !errors.Is(err, store.ErrNotAudited) {
		t.Errorf("saving: %v", err)
	}
	if err := l.st.DeleteCompliancePolicy(ctx, l.tenant, p.ID, refused); !errors.Is(err, store.ErrNotAudited) {
		t.Errorf("deleting: %v", err)
	}
	want(t, "waivers and policy after three refusals",
		l.text(`SELECT (SELECT count(*) FROM compliance_waivers WHERE policy_id = $1) || ' ' || name FROM compliance_policies WHERE id = $1`, p.ID), "0 p")

	granted, err := l.st.CreateComplianceWaiver(ctx, waiver, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.st.RevokeComplianceWaiver(ctx, l.tenant, granted.ID, "lab", asWaiver); !errors.Is(err, store.ErrNotAudited) {
		t.Errorf("revoking: %v", err)
	}
	if w, _ := l.st.GetComplianceWaiver(ctx, l.tenant, granted.ID); w.State != model.WaiverActive {
		t.Errorf("the waiver is %s though its withdrawal was refused", w.State)
	}
}

func TestASaveMadeAgainstAnOldCopyIsRefused(t *testing.T) {
	l := newSweepLab(t)
	ctx := context.Background()
	mine, theirs := l.policy("p"), model.CompliancePolicy{}
	theirs = l.lenient(mine)
	mine.Description = "edited from the page as it was"
	if _, err := l.st.SaveCompliancePolicy(ctx, mine, "lab", nil); !errors.Is(err, store.ErrConflict) {
		t.Errorf("a save against a superseded copy: %v", err)
	}
	now, err := l.st.CompliancePolicyNow(ctx, l.tenant, mine.ID)
	if err != nil || !strings.Contains(now.Rules[0].Pattern, "never") || now.Description != "" {
		t.Errorf("the other edit was overwritten: %+v %v", now, err)
	}
	theirs.Description = "edited from the page as it is"
	if _, err := l.st.SaveCompliancePolicy(ctx, theirs, "lab", nil); err != nil {
		t.Errorf("a save against the current copy: %v", err)
	}
	mine.ID = 1 << 40
	if _, err := l.st.SaveCompliancePolicy(ctx, mine, "lab", nil); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("a save of a policy that does not exist: %v", err)
	}
}
