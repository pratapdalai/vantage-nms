package devconf

import (
	"cmp"
	"context"
	"fmt"
	"net"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pratapdalai/vantage-nms/internal/dbfault"
	"github.com/pratapdalai/vantage-nms/internal/model"
	"github.com/pratapdalai/vantage-nms/internal/notify"
	"github.com/pratapdalai/vantage-nms/internal/sshsim"
	"github.com/pratapdalai/vantage-nms/internal/store"
	"github.com/pratapdalai/vantage-nms/internal/vault"
)

// Changes that are really sent, to simulated devices, by servers that lose their database, their
// job or each other at the worst moment. A device is not to be written to twice, nor after the
// change was cancelled or taken over, and what is recorded has to be true.
type pushLab struct {
	*maskLab
	opts SSHOptions
	devs []*sshsim.Device
	ids  []int64
	told *pushTold
	// sends is what a change sends, and only are the devices it is for, by their place from 0.
	// Without them it is one harmless line to all of them.
	sends string
	only  []int
}

// pushTold records what was announced.
type pushTold struct {
	real PushAnnouncer
	mu   sync.Mutex
	what []string
}

func (a *pushTold) AnnouncePush(ctx context.Context, ch int64, j model.PushJob, tasks []model.PushTask) error {
	if err := a.real.AnnouncePush(ctx, ch, j, tasks); err != nil {
		return err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.what = append(a.what, string(j.State))
	return nil
}

func (a *pushTold) list() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return strings.Join(a.what, " ")
}

const sentLine = "snmp-server location sent-by-a-test"

// newPushLab starts devices that behave as they are told, all on one port, as real ones are.
func newPushLab(t *testing.T, behave ...sshsim.Behaviour) *pushLab {
	return newPushLabOf(t, "cisco_iosxe", behave...)
}

func newPushLabOf(t *testing.T, platform string, behave ...sshsim.Behaviour) *pushLab {
	l := &pushLab{maskLab: newMaskLab(t), told: &pushTold{}}
	l.told.real = notify.NewEnqueuer(l.st, notify.Config{}, quietLog())
	sealed, keyID, err := l.vlt.Seal(vault.Secret{Password: "a-long-enough-password", EnablePassword: "an-enable-password"})
	if err != nil {
		t.Fatal(err)
	}
	cred := l.id(`INSERT INTO credentials (tenant_id, name, kind, username, secret_enc, key_id)
		VALUES ($1, 'push', 'ssh', 'svc-vantage', $2, $3) RETURNING id`, l.tenant, sealed, keyID)
	port := 0
	for i, b := range behave {
		b.RequireEnable = platform == "cisco_iosxe"
		dev := iosSim(fmt.Sprintf("push%d", i+1), b)
		dev.Platform = platform
		host := fmt.Sprintf("127.0.0.%d", i+1)
		srv, err := sshsim.Listen(fmt.Sprintf("%s:%d", host, port), dev, nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(srv.Close)
		port = srv.Addr().(*net.TCPAddr).Port
		l.devs = append(l.devs, dev)
		l.ids = append(l.ids, l.id(`INSERT INTO devices (tenant_id, hostname, mgmt_ip, platform, credential_id)
			VALUES ($1, $2, $3::inet, $4, $5) RETURNING id`, l.tenant, dev.Hostname, host, platform, cred))
	}
	l.opts = testOpts(port)
	return l
}

// server is one of the servers, with connections of its own that can be made to fail.
func (l *pushLab) server(name string) (*PushService, *dbfault.Proxy) {
	l.t.Helper()
	p, dsn, err := dbfault.Open(os.Getenv("VANTAGE_TEST_DATABASE_URL"))
	if err != nil {
		l.t.Fatal(err)
	}
	l.t.Cleanup(p.Close)
	st, err := store.Open(context.Background(), dsn, quietLog())
	if err != nil {
		l.t.Fatal(err)
	}
	l.t.Cleanup(st.Close)
	s := NewPush(st, l.vlt, l.reg, New(st, l.vlt, l.reg, l.tenant, Config{SSH: l.opts}, quietLog()),
		PushConfig{Enabled: true, Timeout: 4 * time.Minute, AnnounceChannel: "lab"}, l.opts, quietLog())
	s.SetNode(name)
	s.SetAnnouncer(l.told)
	s.patience, s.again = 30*time.Second, 20*time.Millisecond
	return s, p
}

func (l *pushLab) read(id int64) model.PushJob {
	l.t.Helper()
	j, err := l.st.GetPushJob(context.Background(), l.tenant, id)
	if err != nil {
		l.t.Fatal(err)
	}
	return j
}

// planned makes a change to all devices, and has a server plan it.
func (l *pushLab) planned(s *PushService, change func(*model.PushOptions)) model.PushJob {
	l.t.Helper()
	ctx := context.Background()
	o := model.DefaultPushOptions()
	o.Confirm, o.Save = false, false
	if change != nil {
		change(&o)
	}
	id, err := l.st.CreatePushJob(ctx, store.NewPushJob{TenantID: l.tenant, Name: "a change", Kind: model.PushSnippet,
		BodyEnc: l.seal(cmp.Or(l.sends, sentLine)), BodyKeyID: "k", Options: o, RequestedBy: "asha", ClaimedBy: s.Who()})
	if err != nil {
		l.t.Fatal(err)
	}
	var tasks []store.NewPushTask
	for i, dev := range l.ids {
		if l.only != nil && !slices.Contains(l.only, i) {
			continue
		}
		tasks = append(tasks, store.NewPushTask{JobID: id, TenantID: l.tenant, DeviceID: dev, Hostname: l.devs[i].Hostname, Platform: l.devs[i].Platform, Seq: i + 1})
	}
	if err := l.st.CreatePushTasks(ctx, tasks); err != nil {
		l.t.Fatal(err)
	}
	s.Plan(ctx, l.read(id))
	return l.read(id)
}

// approved is planned, and then let go by an administrator on that server.
func (l *pushLab) approved(s *PushService, change func(*model.PushOptions)) model.PushJob {
	l.t.Helper()
	j := l.planned(s, change)
	if j.State != model.PushJobPlanned {
		l.t.Fatalf("not planned but %s: %s; %s", j.State, j.Error, l.tasks(j))
	}
	return l.approve(s, j)
}

func (l *pushLab) approve(s *PushService, j model.PushJob) model.PushJob {
	l.t.Helper()
	if err := l.st.ApprovePushJob(context.Background(), l.tenant, j.ID, "root", s.Who()); err != nil {
		l.t.Fatal(err)
	}
	return l.read(j.ID)
}

func (l *pushLab) tasks(j model.PushJob) string {
	l.t.Helper()
	return l.text(`SELECT string_agg(state, ' ' ORDER BY seq) FROM config_push_tasks WHERE job_id = $1`, j.ID)
}

// is checks what is recorded of a change, how many devices it says it changed, and how often
// each was written to.
func (l *pushLab) is(when string, j model.PushJob, state model.PushJobState, tasks string, changed int, writes ...int) {
	l.t.Helper()
	got := l.read(j.ID)
	if got.State != state || l.tasks(j) != tasks || got.DevicesChanged != changed {
		l.t.Errorf("%s: %s with %d changed: %s (%s)\nwant %s with %d changed: %s", when, got.State, got.DevicesChanged, l.tasks(j), got.Error, state, changed, tasks)
	}
	if free := l.text(`SELECT (claimed_by IS NULL)::text FROM config_push_jobs WHERE id = $1`, j.ID); free != "true" && got.State.Terminal() {
		l.t.Errorf("%s: ended, and still claimed", when)
	}
	for i, want := range writes {
		if n := l.devs[i].Applied(); n != want {
			l.t.Errorf("%s: %s took %d lines, want %d", when, l.devs[i].Hostname, n, want)
		}
	}
}

// handOver gives the job to another server, as Recover and that server's loop would.
func (l *pushLab) handOver(j model.PushJob, to string) {
	l.t.Helper()
	l.exec(`UPDATE config_push_jobs SET claimed_by = $2, claimed_at = now() WHERE id = $1`, j.ID, to)
}

var (
	well    = sshsim.Behaviour{}
	refuses = sshsim.Behaviour{RefuseConfig: "snmp-server location"}
)

func carryOn(o *model.PushOptions) { o.StopOnError = false }

// recording is a piece of the first statement with which the result of a device is recorded.
const recording = "WHERE id = (SELECT job_id FROM config_push_tasks"

func TestADatabaseErrorIsNoReasonToEndAChange(t *testing.T) {
	l := newPushLab(t, well, well)
	a, db := l.server("a/1")
	j := l.approved(a, nil)
	first := l.text(`SELECT min(id)::text FROM config_push_tasks WHERE job_id = $1`, j.ID)
	l.exec(`UPDATE config_push_tasks SET state = 'applied' WHERE id = $1::bigint`, first)
	for _, read := range []string{"state = 'planned' ORDER BY seq", "THEN 'unchecked'", "FOR NO KEY UPDATE"} {
		db.Clear()
		db.Fail(read, 2) // once, and then again
		l.exec(`UPDATE config_push_jobs SET state = 'applying', claimed_by = 'a/1', finished_at = NULL WHERE id = $1`, j.ID)
		l.exec(`UPDATE config_push_tasks SET state = 'planned' WHERE job_id = $1 AND id <> $2::bigint`, j.ID, first)
		a.Apply(context.Background(), j)
		if got := l.read(j.ID); got.State == model.PushJobFailed || got.DevicesChanged == 0 {
			t.Errorf("%s: %s, %d changed", read, got.State, got.DevicesChanged)
		}
	}

	// Away for longer than anybody waits: the job stays as it is, and can be taken up again.
	db.Clear()
	db.Fail("state = 'planned' ORDER BY seq", -1)
	a.patience = 100 * time.Millisecond
	l.exec(`UPDATE config_push_jobs SET state = 'applying', claimed_by = 'a/1', finished_at = NULL WHERE id = $1`, j.ID)
	l.exec(`UPDATE config_push_tasks SET state = 'planned' WHERE job_id = $1 AND id <> $2::bigint`, j.ID, first)
	a.Apply(context.Background(), j)
	if got := l.read(j.ID); got.State != model.PushJobApplying || l.tasks(j) != "applied planned" {
		t.Errorf("%s: %s", got.State, l.tasks(j))
	}
}

func TestARestoreWhoseSourceCannotBeRead(t *testing.T) {
	l := newPushLab(t, well)
	a, db := l.server("a/1")
	source := l.old(l.ids[0], 1, "hostname x\n")
	make := func() model.PushJob {
		id := l.id(`INSERT INTO config_push_jobs (tenant_id, name, kind, source_version_id, state, claimed_by, claimed_at, redact_rev, options)
			VALUES ($1, 'restore', 'restore', $2, 'applying', 'a/1', now(), $3, '{"stop_on_error":false}') RETURNING id`, l.tenant, source, model.RedactRev)
		l.exec(`INSERT INTO config_push_tasks (job_id, tenant_id, device_id, hostname, platform, seq, state)
			VALUES ($1, $2, $3, 'x', 'cisco_iosxe', 1, 'applied'), ($1, $2, $3, 'y', 'cisco_iosxe', 2, 'planned')`, id, l.tenant, l.ids[0])
		return l.read(id)
	}
	a.patience = 100 * time.Millisecond
	db.Fail("SELECT body_enc FROM config_versions", -1)
	j := make()
	a.Apply(context.Background(), j)
	if got := l.read(j.ID); got.State != model.PushJobApplying || got.Error != "" {
		t.Errorf("the database was away, and the job is %s: %s", got.State, got.Error)
	}
	db.Clear()

	// The key is another one, which no waiting changes. What was done before is counted.
	a.patience = time.Hour
	l.exec(`UPDATE config_versions SET body_enc = '\x00' WHERE id = $1`, source)
	j = make()
	a.Apply(context.Background(), j)
	l.is("another key", j, model.PushJobPartial, "applied skipped", 1)
	if got := l.read(j.ID); !strings.Contains(got.Error, "cannot be decrypted") {
		t.Errorf("it says %q", got.Error)
	}
}

func TestStopAtTheFirstFailureIsNotForgotten(t *testing.T) {
	t.Run("the server died before it could skip the rest", func(t *testing.T) {
		l := newPushLab(t, well, well)
		a, _ := l.server("a/1")
		b, _ := l.server("b/1")
		j := l.approved(a, nil)
		for _, st := range []string{"failed", "stale", "drifted", "unverified", "reverted"} {
			l.exec(`UPDATE config_push_tasks SET state = CASE seq WHEN 1 THEN $2 ELSE 'planned' END WHERE job_id = $1`, j.ID, st)
			l.exec(`UPDATE config_push_jobs SET state = 'applying', finished_at = NULL WHERE id = $1`, j.ID)
			l.handOver(j, "b/1")
			b.Apply(context.Background(), j)
			if l.tasks(j) != st+" skipped" || l.devs[1].Applied() != 0 || !l.read(j.ID).State.Terminal() {
				t.Errorf("after a device that is %s: %s, %s; %d lines sent", st, l.read(j.ID).State, l.tasks(j), l.devs[1].Applied())
			}
		}
	})
	t.Run("the next device could not be begun on", func(t *testing.T) {
		l := newPushLab(t, refuses, well, well)
		a, _ := l.server("a/1")
		a.patience = 300 * time.Millisecond
		j := l.approved(a, func(o *model.PushOptions) { o.Concurrency = 2 })
		second := l.id(`SELECT id FROM config_push_tasks WHERE job_id = $1 AND seq = 2`, j.ID)
		// The database does not let the second one begin, and takes everything else.
		l.exec(fmt.Sprintf(`CREATE OR REPLACE FUNCTION push_test_%d() RETURNS trigger LANGUAGE plpgsql AS $$
			BEGIN RAISE EXCEPTION 'away' USING ERRCODE = '57P03'; END $$`, l.tenant))
		l.exec(fmt.Sprintf(`CREATE TRIGGER push_test_%d BEFORE UPDATE ON config_push_tasks FOR EACH ROW
			WHEN (NEW.id = %d AND NEW.state = 'applying') EXECUTE FUNCTION push_test_%d()`, l.tenant, second, l.tenant))
		drop := func() { l.exec(fmt.Sprintf(`DROP FUNCTION IF EXISTS push_test_%d() CASCADE`, l.tenant)) }
		defer drop()
		a.Apply(context.Background(), j)
		drop()
		if got := l.read(j.ID); got.State == model.PushJobApplying {
			l.handOver(j, "a/1")
			a.Apply(context.Background(), j)
		}
		l.is("after all", j, model.PushJobFailed, "failed skipped skipped", 0, 0, 0, 0)
	})
	t.Run("the devices cannot be skipped at first", func(t *testing.T) {
		l := newPushLab(t, refuses, well)
		a, db := l.server("a/1")
		j := l.approved(a, nil)
		db.Fail("SET state = $2, finished_at = now(), reason = $3, redact_seq", 1)
		a.Apply(context.Background(), j)
		l.is("after a second try", j, model.PushJobFailed, "failed skipped", 0, 0, 0)
	})
}

func TestACancellationIsNotOverwritten(t *testing.T) {
	cancel := func(l *pushLab, j model.PushJob) {
		if _, err := l.st.CancelPushJob(context.Background(), l.tenant, j.ID); err != nil {
			l.t.Error(err)
		}
	}
	t.Run("by the pause after the first devices", func(t *testing.T) {
		l := newPushLab(t, well, well)
		a, db := l.server("a/1")
		j := l.approved(a, func(o *model.PushOptions) { o.Canary = 1 })
		// The question whether the canary is done is the last one before the pause. It is asked
		// once before the first device, and once after it.
		db.Before("canary_passed", func() { db.Before("canary_passed", func() { cancel(l, j) }) })
		a.Apply(context.Background(), j)
		l.is("cancelled as it was about to pause", j, model.PushJobPartial, "applied cancelled", 1, 1, 0)
	})
	t.Run("by sending to a device that was still being read", func(t *testing.T) {
		l := newPushLab(t, well, well)
		a, db := l.server("a/1")
		j := l.approved(a, nil)
		db.Before("SELECT plan_enc FROM config_push_tasks", func() { cancel(l, j) })
		a.Apply(context.Background(), j)
		l.is("cancelled before anything was sent", j, model.PushJobCancelled, "cancelled cancelled", 0, 0, 0)
	})
}

func TestThePauseAfterTheFirstDevices(t *testing.T) {
	l := newPushLab(t, well, well, well)
	a, db := l.server("a/1")
	j := l.approved(a, func(o *model.PushOptions) { o.Canary, o.Concurrency = 1, 3 })
	db.LoseAnswer("SET state = 'paused'", nil)
	a.Apply(context.Background(), j)
	l.is("paused, and the answer was lost", j, model.PushJobPaused, "applied planned planned", 1, 1, 0, 0)
	if got := l.told.list(); got != "paused" {
		t.Errorf("announced: %q", got)
	}
	a.Apply(context.Background(), l.approve(a, j))
	l.is("let go on", j, model.PushJobApplied, "applied applied applied", 3, 1, 1, 1)
	if got := l.told.list(); got != "paused applied" {
		t.Errorf("announced: %q", got)
	}
	if n := l.text(`SELECT count(*)::text FROM notify_outbox WHERE push_job_id = $1`, j.ID); n != "2" {
		t.Errorf("%s messages are sent, want one for the pause and one for the end", n)
	}
}

// The result of a device is lost, and what comes after it depends on that device.
func TestACanaryWhoseResultWasLostCounts(t *testing.T) {
	l := newPushLab(t, well, well)
	a, db := l.server("a/1")
	j := l.approved(a, func(o *model.PushOptions) { o.Canary = 1 })
	a.patience = 100 * time.Millisecond
	db.Fail("post_version_id = COALESCE", -1)
	a.Apply(context.Background(), j)
	// Left marked as being changed, no other change could have it until this one goes on.
	l.is("the result was lost", j, model.PushJobPaused, "unverified planned", 1, 1, 0)
}

func TestADeletedJobIsNotADeadDatabase(t *testing.T) {
	l := newPushLab(t, well, well)
	a, _ := l.server("a/1")
	a.patience = time.Hour
	j := l.approved(a, nil)
	l.exec(`DELETE FROM config_push_jobs WHERE id = $1`, j.ID)
	done := make(chan struct{})
	go func() {
		defer close(done)
		if a.still(context.Background(), j) || a.canary(context.Background(), j, 1) != 0 {
			t.Error("a job that is gone goes on")
		}
		a.Apply(context.Background(), j)
		a.Plan(context.Background(), j)
	}()
	select {
	case <-done:
	case <-time.After(time.Minute):
		t.Fatal("still asking for a job that is gone")
	}

	// It cannot be deleted from under the server that is at work on it.
	j = l.approved(a, nil)
	if _, err := l.st.CancelPushJob(context.Background(), l.tenant, j.ID); err != nil {
		t.Fatal(err)
	}
	if gone, err := l.st.DeletePushJob(context.Background(), l.tenant, j.ID); err != nil || gone {
		t.Errorf("deleted while a device may be being changed: %v %v", gone, err)
	}
	l.exec(`UPDATE config_push_jobs SET requested_at = now() - interval '1 year' WHERE id = $1`, j.ID)
	if _, err := l.st.PrunePushJobs(context.Background(), 90*24*time.Hour); err != nil {
		t.Fatal(err)
	}
	a.Apply(context.Background(), j)
	l.is("cancelled and settled", j, model.PushJobCancelled, "cancelled cancelled", 0)
	if gone, err := l.st.DeletePushJob(context.Background(), l.tenant, j.ID); err != nil || !gone {
		t.Errorf("and not afterwards: %v %v", gone, err)
	}
}

// Two goroutines of one server have the same name in the database.
func TestOneServerDoesNotApplyAJobTwiceAtOnce(t *testing.T) {
	l := newPushLab(t, well, well, well)
	a, _ := l.server("a/1")
	j := l.approved(a, carryOn)
	var wg sync.WaitGroup
	for range 3 {
		wg.Go(func() { a.Apply(context.Background(), j) })
	}
	wg.Wait()
	l.is("three at once", j, model.PushJobApplied, "applied applied applied", 3, 1, 1, 1)
}

// One server is cut off while it changes a device, for long enough to be taken for gone. Another
// goes on and ends the job, and then the first is back with the result of its device.
func TestTheServerThatWasTakenForGoneComesBack(t *testing.T) {
	for _, stopOnError := range []bool{false, true} {
		t.Run(fmt.Sprintf("stop on error %v", stopOnError), func(t *testing.T) {
			l := newPushLab(t, well, well, well)
			a, db := l.server("a/1")
			b, _ := l.server("b/1")
			j := l.approved(a, func(o *model.PushOptions) { o.StopOnError = stopOnError })
			db.Before(recording, func() {
				l.handOver(j, "b/1")
				b.Apply(context.Background(), j)
				if stopOnError {
					l.is("ended by the other", j, model.PushJobPartial, "unverified skipped skipped", 1, 1, 0, 0)
				} else {
					l.is("ended by the other", j, model.PushJobPartial, "unverified applied applied", 3, 1, 1, 1)
				}
			})
			a.Apply(context.Background(), j)
			if stopOnError {
				l.is("back again", j, model.PushJobPartial, "applied skipped skipped", 1, 1, 0, 0)
			} else {
				l.is("back again", j, model.PushJobApplied, "applied applied applied", 3, 1, 1, 1)
			}
		})
	}
	t.Run("before it has sent anything", func(t *testing.T) {
		l := newPushLab(t, well, well)
		a, db := l.server("a/1")
		b, _ := l.server("b/1")
		j := l.approved(a, carryOn)
		db.Before("SELECT plan_enc FROM config_push_tasks", func() {
			l.handOver(j, "b/1")
			b.Apply(context.Background(), j)
		})
		a.Apply(context.Background(), j)
		l.is("nothing was sent to the first", j, model.PushJobPartial, "failed applied", 1, 0, 1)
	})
}

// Every write of a change is carried out and its answer lost, one after the other.
func TestAnAnswerThatIsLost(t *testing.T) {
	for _, sql := range []string{
		"SET state = 'unverified', finished_at", // looking for what was left behind
		"SET started_at = CASE",                 // beginning on a device
		"SET confirm_armed_at = CASE",           // the last question before sending to it
		"post_version_id = COALESCE",            // its result
		"finished_at = COALESCE",                // the end
	} {
		t.Run(sql, func(t *testing.T) {
			l := newPushLab(t, well)
			a, db := l.server("a/1")
			j := l.approved(a, nil)
			var lost atomic.Bool
			db.LoseAnswer(sql, func() { lost.Store(true) })
			a.Apply(context.Background(), j)
			l.is("", j, model.PushJobApplied, "applied", 1, 1)
			if got := l.told.list(); got != "applied" || !lost.Load() {
				t.Errorf("announced: %q; the answer was lost: %v", got, lost.Load())
			}
		})
	}
	t.Run("and no other is had", func(t *testing.T) {
		l := newPushLab(t, well, well)
		a, db := l.server("a/1")
		a.patience = 200 * time.Millisecond
		j := l.approved(a, nil)
		db.LoseAnswer("SET started_at = CASE", func() { db.Fail("SET started_at = CASE", -1) })
		a.Apply(context.Background(), j)
		if got := l.tasks(j); got != "planned planned" || l.devs[0].Applied() != 0 {
			t.Errorf("a device that nothing was done to is marked: %s", got)
		}
	})
}

func TestAPlanThatCannotBeRecorded(t *testing.T) {
	l := newPushLab(t, well, well)
	a, db := l.server("a/1")
	a.patience = 200 * time.Millisecond
	db.Fail("plan_base_hash = $8", -1)
	j := l.planned(a, nil)
	if j.State != model.PushJobPlanning {
		t.Fatalf("a device is left out without a word: %s, %s", j.State, l.tasks(j))
	}
	db.Clear()
	db.Fail("WHERE tenant_id = $1 AND job_id = $2 ORDER BY seq", -1)
	a.Plan(context.Background(), j)
	db.Clear()
	db.Fail("SELECT body_enc, template_id", -1)
	a.Plan(context.Background(), j)
	if s := l.read(j.ID).State; s != model.PushJobPlanning {
		t.Fatalf("the database was away, and the job is %s", s)
	}
	db.Clear()
	// Also where configuration push is off, the job is given back for another server to plan.
	l.exec(`UPDATE config_push_jobs SET claimed_at = now() - interval '2 minutes' WHERE id = $1`, j.ID)
	a.cfg.Enabled = false
	a.cycle(context.Background())
	if got := l.text(`SELECT state || COALESCE(claimed_by, '') FROM config_push_jobs WHERE id = $1`, j.ID); got != "planning" {
		t.Errorf("a server that takes up no changes keeps one it could not plan: %s", got)
	}
	a.cfg.Enabled = true
	l.handOver(j, "a/1")
	a.Plan(context.Background(), j)
	if s := l.read(j.ID).State; s != model.PushJobPlanned || l.tasks(j) != "planned planned" {
		t.Errorf("not planned when it is taken up again: %s, %s", s, l.tasks(j))
	}
}

func TestADeviceThatCannotBeReadDoesNotKeepTheOthersFromBeingChanged(t *testing.T) {
	l := newPushLab(t, sshsim.Behaviour{RefuseRunning: true}, well)
	a, _ := l.server("a/1")
	j := l.planned(a, nil)
	if j.State != model.PushJobPlanned || j.Risk == model.RiskRefused || l.tasks(j) != "blocked planned" {
		t.Errorf("%s, risk %s: %s", j.State, j.Risk, l.tasks(j))
	}
}

func TestALongTranscriptIsCutBetweenCharacters(t *testing.T) {
	l := newPushLab(t, well)
	a, _ := l.server("a/1")
	j := l.approved(a, nil)
	task := l.id(`UPDATE config_push_tasks SET state = 'applying' WHERE job_id = $1 RETURNING id`, j.ID)
	for off := range 3 {
		long := strings.Repeat("x", off) + strings.Repeat("\u20ac", model.MaxTranscriptBytes)
		if err := l.st.FinishPushTask(context.Background(), store.PushTaskResult{TaskID: task, State: model.PushTaskApplied,
			Transcript: long, Error: long, Reason: "caf\xe9 \x00"}); err != nil {
			t.Error(err)
		}
	}
}

func TestOutcome(t *testing.T) {
	for _, c := range []struct {
		counts string
		want   model.PushJobState
	}{
		{"applied", "applied"}, {"no_change", "applied"}, {"applied blocked", "applied"}, {"blocked", "failed"},
		{"failed", "failed"}, {"failed applied", "partial"}, {"unverified", "partial"}, {"reverted skipped", "partial"},
		{"cancelled", "cancelled"}, {"cancelled no_change", "cancelled"}, {"cancelled applied", "partial"},
		{"skipped applied", "partial"}, {"skipped no_change", "failed"}, {"failed skipped", "failed"},
		{"unchecked", "applied"}, {"unchecked no_change blocked", "applied"}, {"unchecked skipped", "partial"},
		{"unchecked failed", "partial"}, {"unchecked unverified", "partial"}, {"unchecked cancelled", "partial"},
	} {
		counts := map[model.PushTaskState]int{}
		for _, s := range strings.Fields(c.counts) {
			counts[model.PushTaskState(s)]++
		}
		if got := outcome(counts); got != c.want {
			t.Errorf("%s: %s, want %s", c.counts, got, c.want)
		}
	}
}
