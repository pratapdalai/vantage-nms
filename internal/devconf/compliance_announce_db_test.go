package devconf

import (
	"context"
	"io"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/pratapdalai/vantage-nms/internal/model"
	"github.com/pratapdalai/vantage-nms/internal/notify"
	"github.com/pratapdalai/vantage-nms/internal/store"
)

// What becomes of an announcement, with the notification subsystem's own code on the
// other end of it. See sweepLab for what these need.

func (l *sweepLab) announced(s *ComplianceService) (*notify.Enqueuer, *notify.Dispatcher) {
	l.t.Helper()
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	// Without a time after which a claim is stale, this would take the claims of other tests
	// that use the database at the same moment.
	cfg := notify.Config{Enabled: true, StaleClaimAfter: time.Hour}
	enq := notify.NewEnqueuer(l.st, cfg, quiet)
	s.SetAnnouncer(enq)
	return enq, notify.NewDispatcher(l.st, nil, enq, l.tenant, cfg, quiet)
}

func (l *sweepLab) outbox(p model.CompliancePolicy) string {
	return l.text(`SELECT COALESCE(string_agg(state || '=' || n, ' ' ORDER BY state), 'none')
		FROM (SELECT state, count(*) n FROM notify_outbox WHERE compliance_policy_id = $1 GROUP BY 1) x`, p.ID)
}

func (l *sweepLab) request(s *ComplianceService, p model.CompliancePolicy) model.ComplianceRun {
	l.t.Helper()
	ctx := context.Background()
	if err := l.st.RequestComplianceEvaluation(ctx, l.tenant, p.ID); err != nil {
		l.t.Fatal(err)
	}
	run, err := s.Sweep(ctx, l.tenant, model.ComplianceManual, true)
	if err != nil {
		l.t.Fatal(err)
	}
	return run
}

func TestAViolationIsClaimedByOneOfManyAnnouncers(t *testing.T) {
	l := newSweepLab(t)
	p, s := l.policy("p"), l.service(100)
	for i := range 50 {
		l.device(i, "cisco_ios", badConfig)
	}
	s.SetAnnouncer(nil)
	l.sweep(s)

	// The claim itself, with no sweep lock in front of it.
	for round := range 10 {
		l.exec(`UPDATE compliance_results SET announced_since = NULL WHERE policy_id = $1`, p.ID)
		before := l.messages(p)
		start := make(chan struct{})
		var wg sync.WaitGroup
		var mu sync.Mutex
		total := 0
		for range 4 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				n, err := (&labAnnouncer{st: l.st}).AnnounceCompliance(context.Background(), p, model.CompliancePosture{})
				if err != nil {
					t.Error(err)
				}
				mu.Lock()
				total += n
				mu.Unlock()
			}()
		}
		close(start)
		wg.Wait()
		if sent := l.messages(p) - before; sent != 1 || total != 50 {
			t.Fatalf("round %d: %d messages covering %d devices, want 1 covering 50", round, sent, total)
		}
	}
}

func TestAnAnnouncementDroppedUndeliveredIsOwedAgain(t *testing.T) {
	ctx := context.Background()

	t.Run("its channel was switched off and on", func(t *testing.T) {
		l := newSweepLab(t)
		p, s := l.policy("p"), l.service(100)
		_, d := l.announced(s)
		l.device(1, "cisco_ios", badConfig)
		l.sweep(s)
		want(t, "queued", l.outbox(p), "pending=1")

		l.exec(`UPDATE notify_channels SET enabled = false WHERE id = $1`, l.chanID)
		if _, err := d.DispatchOnce(ctx); err != nil {
			t.Fatal(err)
		}
		want(t, "with the channel off", l.outbox(p), "dropped=1")
		l.sweep(s)
		want(t, "a sweep while it is off queues nothing", l.outbox(p), "dropped=1")

		l.exec(`UPDATE notify_channels SET enabled = true WHERE id = $1`, l.chanID)
		l.sweep(s)
		want(t, "with the channel back", l.outbox(p), "dropped=1 pending=1")
		l.sweep(s)
		want(t, "and only once", l.outbox(p), "dropped=1 pending=1")
	})

	t.Run("its channel was deleted", func(t *testing.T) {
		l := newSweepLab(t)
		p, s := l.policy("p"), l.service(100)
		l.announced(s)
		l.device(1, "cisco_ios", badConfig)
		l.sweep(s)
		if err := l.st.DeleteChannel(ctx, l.tenant, l.chanID); err != nil {
			t.Fatal(err)
		}
		want(t, "the message went with the channel", l.outbox(p), "none")
		ch, err := l.st.SaveChannel(ctx, model.Channel{TenantID: l.tenant, Name: "other", Kind: "webhook", Enabled: true}, "", nil)
		if err != nil {
			t.Fatal(err)
		}
		l.exec(`UPDATE compliance_policies SET channel_id = $2 WHERE id = $1`, p.ID, ch.ID)
		l.sweep(s)
		want(t, "on the channel that replaced it", l.outbox(p), "pending=1")
	})

	t.Run("one already delivered is not repeated", func(t *testing.T) {
		l := newSweepLab(t)
		p, s := l.policy("p"), l.service(100)
		_, d := l.announced(s)
		l.device(1, "cisco_ios", badConfig)
		l.sweep(s)
		l.exec(`UPDATE notify_outbox SET state = 'sent' WHERE compliance_policy_id = $1`, p.ID)
		l.device(2, "cisco_ios", badConfig)
		l.sweep(s)
		l.exec(`UPDATE notify_channels SET enabled = false WHERE id = $1`, l.chanID)
		if _, err := d.DispatchOnce(ctx); err != nil {
			t.Fatal(err)
		}
		l.exec(`UPDATE notify_channels SET enabled = true WHERE id = $1`, l.chanID)
		l.sweep(s)
		want(t, "messages", l.outbox(p), "dropped=1 pending=1 sent=1")
		want(t, "devices in the new one", l.text(`SELECT payload->>'compliance_count' FROM notify_outbox
			WHERE compliance_policy_id = $1 AND state = 'pending'`, p.ID), "1")
	})
}

// A check that could not run found nothing out. What it says when it next runs is not news
// unless it differs from what it said before.
func TestAViolationIsNotNewBecauseACheckFailedInBetween(t *testing.T) {
	l := newSweepLab(t)
	p, s := l.policy("p"), l.service(100)
	l.announced(s)
	bad, mended := l.device(1, "cisco_ios", badConfig), l.device(2, "cisco_ios", badConfig)
	l.sweep(s)
	since := func(dev int64) string {
		return l.text(`SELECT verdict_since::text FROM compliance_results WHERE policy_id = $1 AND device_id = $2`, p.ID, dev)
	}
	began, first := since(bad), since(mended)

	budget := s.passBudget
	s.passBudget = -time.Second
	for range 2 { // an error after an error does not forget what came before
		l.request(s, p)
		want(t, "with no time to run", l.tally(p), "error=2")
	}
	if since(bad) == began {
		t.Error("the page would say the check has been failing since the violation began")
	}
	s.passBudget = budget
	l.version(mended, 2, "hostname x\n")
	l.sweep(s)
	want(t, "once it could run", l.tally(p), "fail=1 pass=1")
	want(t, "failing since", since(bad), began)
	if since(mended) == first {
		t.Error("a device that was mended is compliant since it was first in violation")
	}
	want(t, "messages", l.outbox(p), "pending=1")

	l.version(mended, 3, badConfig)
	l.sweep(s)
	want(t, "messages after a violation that is new", l.outbox(p), "pending=2")
}

// The channel is the one the policy names when the message is queued, and not when a long
// evaluation of it began.
func TestAnAnnouncementGoesWhereThePolicyPointsNow(t *testing.T) {
	l := newSweepLab(t)
	ctx := context.Background()
	p, s := l.policy("p"), l.service(100)
	enq, _ := l.announced(s)
	other, err := l.st.SaveChannel(ctx, model.Channel{TenantID: l.tenant, Name: "other", Kind: "webhook", Enabled: true}, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	l.device(1, "cisco_ios", badConfig)
	s.SetAnnouncer(nil)
	l.sweep(s)

	for _, to := range []*int64{nil, &other.ID} {
		l.exec(`UPDATE compliance_policies SET channel_id = $2 WHERE id = $1`, p.ID, to)
		if n, err := enq.AnnounceCompliance(ctx, p, model.CompliancePosture{Fail: 1}); n != 0 || err != nil {
			t.Errorf("claimed %d for the channel it had before: %v", n, err)
		}
	}
	s.SetAnnouncer(enq)
	l.sweep(s)
	if got := l.id(`SELECT channel_id FROM notify_outbox WHERE compliance_policy_id = $1`, p.ID); got != other.ID {
		t.Errorf("announced to channel %d, want %d", got, other.ID)
	}
}

func TestAViolationNeverReachesAPager(t *testing.T) {
	l := newSweepLab(t)
	p, s := l.policy("p"), l.service(100)
	_, d := l.announced(s)
	l.device(1, "cisco_ios", badConfig)
	l.sweep(s)
	want(t, "queued for a webhook", l.outbox(p), "pending=1")

	// The refusal when a policy is saved cannot see this coming.
	l.exec(`UPDATE notify_channels SET kind = 'pagerduty' WHERE id = $1`, l.chanID)
	rep, err := d.DispatchOnce(context.Background())
	if err != nil || rep.Dropped != 1 || rep.Delivered+rep.Failed+rep.Blocked != 0 {
		t.Errorf("dispatched %+v %v, want the message dropped and nothing attempted", rep, err)
	}
	want(t, "after the channel became a pager", l.outbox(p), "dropped=1")
	l.sweep2(s)
	want(t, "and the next sweep does not queue another", l.outbox(p), "dropped=1")
}

// sweep2 is a sweep that is allowed to complain.
func (l *sweepLab) sweep2(s *ComplianceService) {
	if _, err := s.Sweep(context.Background(), l.tenant, model.ComplianceScheduled, false); err != nil {
		l.t.Fatal(err)
	}
}

func TestOnlyWhatChangesTheAnswerIsJudgedAgain(t *testing.T) {
	l := newSweepLab(t)
	ctx := context.Background()
	p, s := l.policy("p"), l.service(100)
	l.device(1, "cisco_ios", badConfig)
	l.sweep(s)

	pending := func() string {
		ok, why, err := l.st.ComplianceRequestsPending(ctx, l.tenant)
		if err != nil {
			t.Fatal(err)
		}
		if !ok {
			return "nothing"
		}
		return string(why)
	}
	// The save that created it asked for an evaluation, and that sweep served it.
	want(t, "owed after a sweep", pending(), "nothing")

	now, err := l.st.CompliancePolicyNow(ctx, l.tenant, p.ID)
	if err != nil {
		t.Fatal(err)
	}
	now.Description, now.Severity = "reworded", model.ComplianceLow
	if now, err = l.st.SaveCompliancePolicy(ctx, now, "lab", nil); err != nil {
		t.Fatal(err)
	}
	want(t, "owed after rewording it", pending(), "nothing")

	l.lenient(p)
	want(t, "owed after changing a rule", pending(), "policy")
	if err := l.st.RequestComplianceEvaluation(ctx, l.tenant, p.ID); err != nil {
		t.Fatal(err)
	}
	want(t, "owed after somebody asks as well", pending(), "manual")
	l.sweep(s)

	// A check that broke is tried again; its cause may have been the product's.
	l.exec(`UPDATE compliance_results SET verdict = 'error', error = 'x' WHERE policy_id = $1`, p.ID)
	if run := l.sweep(s); run.Evaluated != 1 {
		t.Errorf("an errored verdict was carried forward: evaluated %d", run.Evaluated)
	}
	// And so is a verdict reached by an engine that judged differently.
	l.exec(`UPDATE compliance_results SET engine_rev = engine_rev - 1 WHERE policy_id = $1`, p.ID)
	if run := l.sweep(s); run.Evaluated != 1 {
		t.Errorf("a verdict from another engine revision was carried forward: evaluated %d", run.Evaluated)
	}
	if run := l.sweep(s); run.Evaluated != 0 {
		t.Errorf("nothing had changed and %d were judged again", run.Evaluated)
	}
}

func TestOldRunsArePrunedAndRecentOnesKept(t *testing.T) {
	l := newSweepLab(t)
	l.policy("p")
	s := l.service(100)
	l.sweep(s)
	l.sweep(s)
	l.exec(`UPDATE compliance_runs SET started_at = now() - interval '400 days' WHERE id =
		(SELECT min(id) FROM compliance_runs WHERE tenant_id = $1)`, l.tenant)
	if _, err := l.st.PruneComplianceRuns(context.Background(), 300*24*time.Hour); err != nil {
		t.Fatal(err)
	}
	if n := l.id(`SELECT count(*) FROM compliance_runs WHERE tenant_id = $1`, l.tenant); n != 1 {
		t.Errorf("%d runs remain, want the recent one", n)
	}
}

func TestADisabledPolicyCountsForNothing(t *testing.T) {
	l := newSweepLab(t)
	p, s := l.policy("p"), l.service(100)
	l.device(1, "cisco_ios", badConfig)
	l.sweep(s)
	l.exec(`UPDATE compliance_policies SET enabled = false WHERE id = $1`, p.ID)
	c, err := l.st.ComplianceDeviceCounts(context.Background(), l.tenant)
	if err != nil || c != (store.ComplianceDeviceCounts{}) {
		t.Errorf("counts = %+v %v, want none while no policy is on", c, err)
	}
}

func TestARegisterOfWaiversIsReadToItsEnd(t *testing.T) {
	l := newSweepLab(t)
	ctx := context.Background()
	p := l.policy("p")
	l.exec(`WITH d AS (INSERT INTO devices (tenant_id, hostname, mgmt_ip, platform)
			SELECT $1, 'same-name', ('10.8.' || n / 250 || '.' || n % 250 + 1)::inet, 'cisco_ios' FROM generate_series(0, 1199) n RETURNING id)
		INSERT INTO compliance_waivers (tenant_id, policy_id, device_id, reason, created_by, expires_at)
		SELECT $1, $2, id, 'accepted by the board', 'lab', now() + interval '9 days' FROM d`, l.tenant, p.ID)

	seen := map[int64]bool{}
	for off := 0; off < 1200; off += 400 {
		ws, total, err := l.st.ListComplianceWaivers(ctx, l.tenant, store.ComplianceWaiverFilter{PolicyID: p.ID, Limit: 400, Offset: off})
		if err != nil || total != 1200 || len(ws) != 400 {
			t.Fatalf("page at %d: %d of %d, %v", off, len(ws), total, err)
		}
		for _, w := range ws {
			seen[w.ID] = true
		}
	}
	if len(seen) != 1200 {
		t.Errorf("%d different waivers over three pages, want 1200", len(seen))
	}

	// The same of results, on an estate where every device has one name.
	l.sweep(l.service(500))
	devs := map[int64]bool{}
	for off := 0; off < 1200; off += 100 {
		rs, _, err := l.st.ListComplianceResults(ctx, l.tenant, p.ID, store.ComplianceResultFilter{Limit: 100, Offset: off})
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range rs {
			devs[r.DeviceID] = true
		}
	}
	if len(devs) != 1200 {
		t.Errorf("%d different devices over twelve pages, want 1200", len(devs))
	}
}
