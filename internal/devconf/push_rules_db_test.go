package devconf

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pratapdalai/vantage-nms/internal/model"
	"github.com/pratapdalai/vantage-nms/internal/sshsim"
	"github.com/pratapdalai/vantage-nms/internal/store"
)

// What has to hold for every device of a change, in whatever order things happen: nothing is sent
// after the approval has lapsed, two changes are never made to one device at once, a revert timer
// that has run out is not taken for one that runs, and a good change is not undone or called
// failed because the database was away for a moment.

// says checks what is recorded for each device of a change. An empty text is not looked at.
func (l *pushLab) says(j model.PushJob, want ...string) {
	l.t.Helper()
	for i, w := range want {
		if got := l.reason(j, i+1); !strings.Contains(got, w) {
			l.t.Errorf("device %d says %q, want %q", i+1, got, w)
		}
	}
}

func timed(b sshsim.Behaviour) sshsim.Behaviour { b.RevertAfter = time.Hour; return b }

// allOn is a change as it is when nobody has changed the options.
func allOn(o *model.PushOptions) { *o = model.DefaultPushOptions() }

// suspend has the computer of a server stand still for some hours, once, as soon as something has
// come true of a device. The device goes on meanwhile, and its revert timer runs out.
func suspend(s *PushService, dev *sshsim.Device, when func(*sshsim.Device) bool) *atomic.Bool {
	var slept atomic.Bool
	var mu sync.Mutex
	s.now = func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		if !slept.Load() && when(dev) {
			if dev.Armed() {
				dev.Expire()
			}
			slept.Store(true)
		}
		if slept.Load() {
			return wallClock().Add(3 * time.Hour)
		}
		return wallClock()
	}
	return &slept
}

// An approval is not brought back to life by what a server finds out when it wakes up.
func TestAnApprovalThatHasLapsedStaysSo(t *testing.T) {
	const reading, starting = "SELECT plan_enc FROM config_push_tasks", "SELECT job_id FROM config_push_tasks WHERE id = $1"
	cut := sshsim.Behaviour{HangUp: "snmp-server location"}
	for _, c := range []struct {
		name    string
		first   sshsim.Behaviour
		options func(*model.PushOptions)
		asleep  string // just before this is asked for the first device
		older   bool   // what was approved before it was written down when somebody worked on it
		state   model.PushJobState
		tasks   string
		writes  []int
	}{
		{"while the first device is read", well, carryOn, reading, false, model.PushJobFailed, "skipped skipped skipped", []int{0, 0, 0}},
		{"before the first is begun on", well, carryOn, starting, false, model.PushJobFailed, "skipped skipped skipped", []int{0, 0, 0}},
		{"after the first was sent", well, nil, recording, false, model.PushJobPartial, "applied skipped skipped", []int{1, 0, 0}},
		{"after the first was sent, by an older server", well, nil, recording, true, model.PushJobPartial, "applied skipped skipped", []int{1, 0, 0}},
		{"and the session with the first is dead", cut, carryOn, recording, false, model.PushJobPartial, "unverified skipped skipped", []int{1, 0, 0}},
	} {
		t.Run(c.name, func(t *testing.T) {
			l := newPushLab(t, c.first, well, well)
			a, db := l.server("a/1")
			j := l.approved(a, c.options)
			db.Before(c.asleep, func() {
				l.age(j, "2 weeks")
				if c.older {
					l.exec(`UPDATE config_push_jobs SET worked_on = NULL WHERE id = $1`, j.ID)
				}
			})
			a.Apply(context.Background(), j)
			l.is("two weeks later", j, c.state, c.tasks, c.writes[0], c.writes...)
			if got := l.read(j.ID).Error; got != model.NoteLapsed {
				t.Errorf("it says %q", got)
			}
			l.says(j, "", model.NoteLeftOut, model.NoteLeftOut)

			// Nor by whoever finds it afterwards.
			l.exec(`UPDATE config_push_jobs SET state = 'applying', finished_at = NULL WHERE id = $1`, j.ID)
			l.exec(`UPDATE config_push_tasks SET state = 'planned' WHERE job_id = $1 AND state = 'skipped'`, j.ID)
			if jobs, err := l.st.ClaimPushJobs(context.Background(), 9, "b/1", time.Hour); err != nil || len(jobs) != 0 {
				t.Errorf("another server takes it up: %v, %v", jobs, err)
			}
		})
	}
}

func TestADatabaseThatIsAwayForAMoment(t *testing.T) {
	ctx := context.Background()
	asked := map[string]string{
		"the device":         "COALESCE(s.interval_sec, 86400)",
		"the credential":     "username, secret_enc, key_id",
		"the masking key":    "SELECT key_enc FROM config_redaction_keys",
		"the host key":       "SELECT fingerprint FROM device_host_keys",
		"the last version":   "SELECT content_hash, version_no",
		"what it is made of": "COALESCE(s.name, '')",
	}
	t.Run("whatever it is asked for", func(t *testing.T) {
		l := newPushLab(t, timed(well), timed(well))
		a, db := l.server("a/1")
		fail := func(times int) {
			for _, sql := range asked {
				db.Fail(sql, times)
			}
		}
		fail(2)
		j := l.planned(a, allOn)
		if j.State != model.PushJobPlanned || l.tasks(j) != "planned planned" {
			t.Fatalf("a device is left out of the change: %s, %s", l.tasks(j), l.reason(j, 1))
		}
		db.Clear()
		fail(3)
		a.Apply(ctx, l.approve(a, j))
		l.is("applied", j, model.PushJobApplied, "applied applied", 2, 1, 1)
		for i, dev := range l.devs {
			if dev.Armed() {
				t.Errorf("device %d is about to undo it", i+1)
			}
		}
	})

	t.Run("while a device waits to be told to keep the change", func(t *testing.T) {
		l := newPushLab(t, timed(well), timed(well))
		a, db := l.server("a/1")
		j := l.approved(a, allOn)
		// It goes away when the first line is there, and comes back when the change is kept.
		var away atomic.Bool
		a.now = func() time.Time {
			if dev := l.devs[0]; away.Load() {
				if !dev.Armed() {
					away.Store(false)
					db.Down(false)
				}
			} else if dev.Armed() && dev.Applied() > 0 {
				away.Store(true)
				db.Down(true)
			}
			return wallClock()
		}
		a.Apply(ctx, j)
		l.is("applied", j, model.PushJobApplied, "applied applied", 2, 1, 1)
		if n := l.text(`SELECT count(post_version_id)::text FROM config_push_tasks WHERE job_id = $1 AND confirmed_at IS NOT NULL`, j.ID); n != "2" {
			t.Errorf("what was read back is stored for %s devices, want 2", n)
		}
	})

	t.Run("for longer than anybody waits", func(t *testing.T) {
		l := newPushLab(t, timed(well), timed(well))
		a, db := l.server("a/1")
		a.patience = 100 * time.Millisecond
		sql := asked["the device"]
		db.Fail(sql, -1)
		j := l.planned(a, allOn)
		if j.State != model.PushJobPlanning || l.tasks(j) != "pending pending" {
			t.Fatalf("planned without having seen the devices: %s, %s", j.State, l.tasks(j))
		}
		db.Clear()
		l.handOver(j, "a/1")
		a.Plan(ctx, j)
		j = l.approve(a, l.read(j.ID))
		db.Fail(sql, -1)
		a.Apply(ctx, j)
		l.is("nothing could be sent", j, model.PushJobApplying, "planned planned", 0, 0, 0)
		db.Clear()
		a.Apply(ctx, j)
		l.is("it is back", j, model.PushJobApplied, "applied applied", 2, 1, 1)
	})

	t.Run("so that the device cannot even be given back", func(t *testing.T) {
		l := newPushLab(t, timed(well), timed(well))
		a, db := l.server("a/1")
		a.patience = 100 * time.Millisecond
		j := l.approved(a, allOn)
		db.Before(asked["the device"], func() { db.Down(true) })
		a.Apply(ctx, j)
		db.Down(false)
		l.is("nothing could be sent", j, model.PushJobApplying, "applying planned", 0, 0, 0)
		a.Apply(ctx, j)
		l.is("it is back", j, model.PushJobApplied, "applied applied", 2, 1, 1)
	})

	t.Run("and what was read back cannot be stored", func(t *testing.T) {
		l := newPushLab(t, timed(well))
		a, db := l.server("a/1")
		a.patience = 100 * time.Millisecond
		j := l.approved(a, allOn)
		var once sync.Once
		a.now = func() time.Time {
			if l.devs[0].Applied() > 0 {
				once.Do(func() { db.Fail(asked["the last version"], -1) })
			}
			return wallClock()
		}
		a.Apply(ctx, j)
		l.is("a good change", j, model.PushJobApplied, "applied", 1, 1)
		if got := l.text(`SELECT (post_version_id IS NULL AND confirmed_at IS NOT NULL)::text FROM config_push_tasks WHERE job_id = $1`, j.ID); got != "true" || l.devs[0].Armed() {
			t.Error("the device was not told to keep it, or the test did not keep it from being stored")
		}
	})
}

// Two changes that were planned from the same configuration. Whichever is first is made, and the
// other finds that the device is no longer what its plan was made from.
func TestTwoChangesToTheSameDevices(t *testing.T) {
	ctx := context.Background()
	busy := "o ON o.device_id = t.device_id AND o.id <> t.id"

	t.Run("approved in the same moment on two servers", func(t *testing.T) {
		l := newPushLab(t, timed(well), timed(well))
		a, adb := l.server("a/1")
		b, bdb := l.server("b/1")
		each := func(o *model.PushOptions) { allOn(o); o.StopOnError = false }
		first := l.approved(a, each)
		l.sends = "snmp-server contact sent-by-the-other"
		second := l.approved(b, each)
		// The first has read a device and is about to send, and waits there until the other one
		// has asked for it, and once more.
		again := make(chan struct{})
		bdb.Before(busy, func() { bdb.Before(busy, func() { close(again) }) })
		done := make(chan struct{})
		adb.Before("SELECT plan_enc FROM config_push_tasks", func() {
			go func() { defer close(done); b.Apply(ctx, second) }()
			select {
			case <-again:
			case <-time.After(20 * time.Second):
				t.Error("the other change does not wait for a device that is being changed")
			}
		})
		a.Apply(ctx, first)
		<-done
		for i, dev := range l.devs {
			got := l.text(`SELECT string_agg(state, ' ' ORDER BY state) FROM config_push_tasks WHERE device_id = $1`, l.ids[i])
			if dev.Applied() != 1 || got != "applied stale" || dev.Armed() {
				t.Errorf("device %d took %d changes, and they say %s", i+1, dev.Applied(), got)
			}
		}
	})

	t.Run("one is waiting", func(t *testing.T) {
		l := newPushLab(t, timed(sshsim.Behaviour{IgnoreConfig: "snmp-server contact"}), well)
		l.sends = "snmp-server contact not-taken"
		l.only = []int{0}
		a, _ := l.server("a/1")
		b, db := l.server("b/1")
		first := l.approved(a, allOn)
		l.sends, l.only = "", nil
		waits, cancelled := l.approved(b, nil), l.approved(b, nil)

		// The first change did not come out as intended, and the device is about to undo it.
		// What is typed into it now would be undone as well.
		a.Apply(ctx, first)
		if l.tasks(first) != "reverted" || !l.devs[0].Armed() {
			t.Fatalf("%s: %s", l.tasks(first), l.reason(first, 1))
		}
		if o, err := l.st.PushOverlaps(ctx, l.tenant, waits.ID); err != nil || len(o) != 2 || o[0].JobID != first.ID || o[0].Devices != 1 || o[1].JobID != cancelled.ID || o[1].Devices != 2 {
			t.Errorf("the page of the change names %+v, %v", o, err)
		}
		b.cfg.Timeout = 200 * time.Millisecond
		b.Apply(ctx, waits)
		l.is("while a revert timer runs", waits, model.PushJobApplying, "planned planned", 0, 0, 0)

		b.cfg.Timeout = 4 * time.Minute
		db.Before(busy, func() {
			db.Before(busy, func() {
				go func() { // it has to wait until the question is answered
					if _, err := l.st.CancelPushJob(ctx, l.tenant, cancelled.ID); err != nil {
						t.Error(err)
					}
				}()
			})
		})
		b.Apply(ctx, cancelled)
		l.is("cancelled as it waited", cancelled, model.PushJobCancelled, "cancelled cancelled", 0, 0, 0)

		l.devs[0].Expire()
		l.exec(`UPDATE config_push_tasks SET confirm_until = now() - interval '61 seconds' WHERE job_id = $1`, first.ID)
		b.Apply(ctx, waits)
		l.is("when it has run out", waits, model.PushJobApplied, "applied applied", 2, 1, 1)
	})

	t.Run("one was left behind by a server that is gone", func(t *testing.T) {
		l := newPushLab(t, well, well)
		a, _ := l.server("a/1")
		b, _ := l.server("b/1")
		gone, next := l.approved(a, nil), l.approved(b, nil)
		l.exec(`UPDATE config_push_tasks SET state = 'applying', started_at = now() WHERE job_id = $1 AND seq = 1`, gone.ID)
		b.cfg.Timeout = 50 * time.Millisecond
		b.Apply(ctx, next)
		l.is("nobody knows what became of the device", next, model.PushJobApplying, "planned planned", 0, 0, 0)
		b.cfg.Timeout = 4 * time.Minute
		l.handOver(gone, "b/1")
		b.Apply(ctx, gone)
		l.is("it is settled", gone, model.PushJobPartial, "unverified skipped", 1, 0, 0)
		b.Apply(ctx, next)
		l.is("and the next one goes on", next, model.PushJobApplied, "applied applied", 2, 1, 1)
	})
}

// The device counts from when it is told to, and undoes the change whether or not this server is
// done by then.
func TestARevertTimerThatRunsOutMeanwhile(t *testing.T) {
	took := func(n int) func(*sshsim.Device) bool {
		return func(d *sshsim.Device) bool { return d.Applied() >= n }
	}
	armed := func(d *sshsim.Device) bool { return d.Armed() }
	unread := func(o *model.PushOptions) { allOn(o); o.Verify = false }
	untimed := func(o *model.PushOptions) { allOn(o); o.Confirm = false }
	const three = twoLines + "\nsnmp-server chassis-id sent-by-a-test"
	const junos = "set interfaces ge-0/0/9 description sent-by-a-test"
	for _, c := range []struct {
		name     string
		platform string
		sends    string
		options  func(*model.PushOptions)
		asleep   func(*sshsim.Device) bool
		tasks    string
		lines    int
		says     string
	}{
		{"between two lines", "cisco_iosxe", three, allOn, took(1), "reverted skipped", 1, "holds the configuration from before the change again"},
		{"after the last line", "cisco_iosxe", twoLines, allOn, took(2), "reverted skipped", 2, "holds the configuration from before the change again"},
		{"and nothing is read back", "cisco_iosxe", twoLines, unread, took(2), "reverted skipped", 2, "holds the configuration from before the change again"},
		{"where a confirmation is always taken", "juniper_junos", junos, allOn, armed, "reverted skipped", 1, "holds the configuration from before the change again"},
		{"where it is always taken and nothing is read back", "juniper_junos", junos, unread, armed, "reverted skipped", 1, "holds the configuration from before the change again"},
		{"where there is none, and it takes too long", "cisco_iosxe", three, untimed, took(1), "unverified skipped", 1, "part of a change nobody approved"},
	} {
		t.Run(c.name, func(t *testing.T) {
			l := newPushLabOf(t, c.platform, timed(well), timed(well))
			l.sends = c.sends
			a, _ := l.server("a/1")
			j := l.approved(a, c.options)
			before := l.devs[0].RunningConfig()
			slept := suspend(a, l.devs[0], c.asleep)
			a.Apply(context.Background(), j)
			l.is("", j, model.PushJobPartial, c.tasks, 1, c.lines, 0)
			l.says(j, c.says, skipAfterFailure)
			if !slept.Load() {
				t.Error("the timer did not run out")
			}
			if got := l.text(`SELECT count(confirmed_at)::text FROM config_push_tasks WHERE job_id = $1`, j.ID); got != "0" {
				t.Error("a change that the device has undone is recorded as confirmed")
			}
			if back := l.devs[0].RunningConfig() == before; back != strings.HasPrefix(c.tasks, "reverted") {
				t.Errorf("the device holds its old configuration: %v", back)
			}
		})
	}

	// The device was a little faster: it had put its configuration back when the last line came.
	t.Run("and the rest of the change is there", func(t *testing.T) {
		l := newPushLab(t, timed(well), timed(well))
		l.sends = twoLines
		a, _ := l.server("a/1")
		j := l.approved(a, allOn)
		dev := l.devs[0]
		var early sync.Once
		suspend(a, dev, func(d *sshsim.Device) bool {
			if d.Applied() == 1 {
				early.Do(d.Expire)
			}
			return d.Applied() == 2
		})
		a.Apply(context.Background(), j)
		l.is("", j, model.PushJobPartial, "unverified skipped", 1, 2, 0)
		l.says(j, "It may be holding part of the change, which nothing undoes any more", skipAfterFailure)
		if !strings.Contains(dev.RunningConfig(), "contact") || strings.Contains(dev.RunningConfig(), "location sent-by") {
			t.Fatal("the test is not about a device that holds half of a change")
		}
	})
}

// A timer is noted before it runs, so that it is known of when the server is lost right after it.
func TestATimerIsKnownOfWhileItRuns(t *testing.T) {
	ctx := context.Background()
	l := newPushLab(t, timed(well), timed(well))
	a, _ := l.server("a/1")
	b, _ := l.server("b/1")
	j := l.approved(a, allOn)
	seen := []int{}
	listed := func() int {
		list, err := l.st.ArmedPushTasks(ctx, l.tenant)
		if err != nil {
			t.Error(err)
		}
		sum, err := l.st.PushOverview(ctx, l.tenant)
		if err != nil || sum.Armed != len(list) {
			t.Errorf("%d are listed and %d counted, %v", len(list), sum.Armed, err)
		}
		return len(list)
	}
	a.now = func() time.Time {
		for _, dev := range l.devs {
			if dev.Armed() && dev.Applied() == 0 {
				seen = append(seen, listed())
			}
		}
		return wallClock()
	}
	a.Apply(ctx, j)
	l.is("", j, model.PushJobApplied, "applied applied", 2, 1, 1)
	if len(seen) < 2 {
		t.Error("nobody looked while a timer ran")
	}
	for _, n := range seen {
		if n != 1 {
			t.Errorf("while one timer runs, %d are listed", n)
		}
	}
	if n := listed(); n != 0 {
		t.Errorf("%d are listed when both have been confirmed", n)
	}

	// Lost in the middle of it.
	l.exec(`UPDATE config_push_jobs SET state = 'applying', finished_at = NULL, worked_on = now() WHERE id = $1`, j.ID)
	l.exec(`UPDATE config_push_tasks SET state = CASE seq WHEN 1 THEN 'applying' ELSE 'planned' END, confirmed_at = NULL,
		confirm_until = CASE seq WHEN 1 THEN now() + interval '3 minutes' END WHERE job_id = $1`, j.ID)
	l.handOver(j, "b/1")
	b.Apply(ctx, j)
	if l.tasks(j) != "unverified skipped" || listed() != 1 {
		t.Errorf("after another server has ended the change (%s), %d are listed", l.tasks(j), listed())
	}
	l.exec(`UPDATE config_push_tasks SET confirm_until = now() - interval '2 minutes' WHERE job_id = $1`, j.ID)
	if n := listed(); n != 0 {
		t.Errorf("%d are listed when the timer has run out", n)
	}
}

// Waiting for others is not neglect.
func TestAChangeThatWaitsForAPlace(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		waited string
		state  model.PushJobState
		tasks  string
		writes []int
	}{
		{"20 minutes", model.PushJobApplying, "applied planned planned", []int{0, 0, 0}},
		{"40 minutes", model.PushJobApplied, "applied applied applied", []int{0, 1, 1}},
		{"61 minutes", model.PushJobPartial, "applied skipped skipped", []int{0, 0, 0}},
	} {
		t.Run(c.waited, func(t *testing.T) {
			l := newPushLab(t, well, well, well)
			a, _ := l.server("a/1")
			j := l.approved(a, nil)
			l.exec(`UPDATE config_push_tasks SET state = 'applied', started_at = now(), finished_at = now() WHERE job_id = $1 AND seq = 1`, j.ID)
			l.exec(`UPDATE config_push_jobs SET devices_changed = 1 WHERE id = $1`, j.ID)
			l.ago(j, c.waited)
			a.cfg.Jobs, a.taken = 1, 1 // a long change to others
			a.cycle(ctx)
			until(t, "done with it", func() bool {
				a.mu.Lock()
				defer a.mu.Unlock()
				free := l.text(`SELECT (claimed_by IS NULL)::text FROM config_push_jobs WHERE id = $1`, j.ID)
				return len(a.busy) == 0 && free == "true"
			})
			changed := 1
			for _, n := range c.writes {
				changed += n
			}
			l.is("", j, c.state, c.tasks, changed, c.writes...)
			if got := l.read(j.ID).Error; got != "" && got != model.NoteLapsed || strings.Contains(got, "push.enabled") {
				t.Errorf("it says %q, and there is a server that applies changes", got)
			}
		})
	}

	t.Run("what has begun comes first", func(t *testing.T) {
		l := newPushLab(t, well)
		a, _ := l.server("a/1")
		var jobs []model.PushJob
		for range 3 {
			jobs = append(jobs, l.planned(a, nil))
		}
		l.exec(`UPDATE config_push_jobs SET state = 'planning', requested_at = now() - interval '1 hour' WHERE id = $1`, jobs[0].ID)
		l.approve(a, jobs[2])
		l.approve(a, jobs[1])
		l.exec(`UPDATE config_push_jobs SET claimed_by = NULL, claimed_at = NULL WHERE tenant_id = $1`, l.tenant)
		for i, want := range []int{2, 1, 0} {
			got, err := l.st.ClaimPushJobs(ctx, 1, "a/1", time.Hour)
			if err != nil || len(got) != 1 || got[0].ID != jobs[want].ID {
				t.Errorf("the one taken up as number %d is not the right one: %+v, %v", i+1, got, err)
			}
		}
	})
}

func TestACommandThatIsNeverSentLeavesOutOneDevice(t *testing.T) {
	l := newPushLab(t, well, well, well)
	a, _ := l.server("a/1")
	site := func(dev int, name string) {
		l.exec(`UPDATE devices SET site_id = (SELECT id FROM sites WHERE tenant_id = $1 AND name = $2) WHERE id = $3`, l.tenant, name, l.ids[dev])
	}
	l.exec(`INSERT INTO sites (tenant_id, name, code) VALUES ($1, 'reload', 'a'), ($1, $2, 'b')`, l.tenant, sentLine)
	l.sends = "{{site}}"
	site(0, "reload")
	site(1, sentLine)
	site(2, sentLine)
	j := l.planned(a, nil)
	if j.State != model.PushJobPlanned || j.Risk != model.RiskSafe && j.Risk != model.RiskSensitive || l.tasks(j) != "blocked planned planned" {
		t.Fatalf("%s, risk %s: %s", j.State, j.Risk, l.tasks(j))
	}
	if j.DevicesTotal != 3 || j.DevicesBlocked != 1 {
		t.Errorf("whoever has to decide sees %d devices and %d blocked", j.DevicesTotal, j.DevicesBlocked)
	}
	a.Apply(context.Background(), l.approve(a, j))
	l.is("the others", j, model.PushJobApplied, "blocked applied applied", 2, 0, 1, 1)
	l.says(j, "commands this product will not send")

	// The first two match by now, and a third is the only one left.
	site(0, sentLine)
	l.exec(`UPDATE devices SET site_id = NULL WHERE id = $1`, l.ids[1])
	j = l.planned(a, nil)
	if j.DevicesNoChange != 1 || j.DevicesBlocked != 1 || l.tasks(j) != "planned blocked no_change" {
		t.Errorf("%d already match and %d are blocked: %s", j.DevicesNoChange, j.DevicesBlocked, l.tasks(j))
	}

	for dev := range l.ids {
		site(dev, "reload")
	}
	j = l.planned(a, nil)
	if j.State != model.PushJobFailed || j.Risk != model.RiskRefused || l.tasks(j) != "blocked blocked blocked" {
		t.Errorf("nothing of it is ever sent, and it is %s with risk %s: %s", j.State, j.Risk, l.tasks(j))
	}
}

// Whoever looks at a change that runs for hours decides whether to cancel it by these numbers.
func TestTheDevicesAreCountedAsTheyAreChanged(t *testing.T) {
	l := newPushLab(t, well, refuses, well)
	a, db := l.server("a/1")
	j := l.approved(a, carryOn)
	db.Before(recording, func() {
		db.Before(recording, func() {
			if got := l.read(j.ID); got.DevicesChanged != 1 || got.DevicesFailed != 0 {
				t.Errorf("after the first device: %d changed, %d failed", got.DevicesChanged, got.DevicesFailed)
			}
			db.Before(recording, func() {
				if got := l.read(j.ID); got.DevicesChanged != 1 || got.DevicesFailed != 1 {
					t.Errorf("after the second device: %d changed, %d failed", got.DevicesChanged, got.DevicesFailed)
				}
			})
		})
	})
	a.Apply(context.Background(), j)
	l.is("", j, model.PushJobPartial, "applied failed applied", 2, 1, 0, 1)
}

// A change that was approved, and whose stored configuration is deleted before it is begun on.
func TestARestoreWhoseSourceIsGone(t *testing.T) {
	ctx := context.Background()
	l := newPushLab(t, well, well)
	a, _ := l.server("a/1")
	other := l.device(9, "cisco_iosxe", badConfig)
	source := l.old(other, 2, "hostname x\n")
	id, err := l.st.CreatePushJob(ctx, store.NewPushJob{TenantID: l.tenant, Name: "back", Kind: model.PushRestore,
		SourceVersionID: &source, SourceLabel: "sw009 v2", Options: model.DefaultPushOptions(), RequestedBy: "asha", ClaimedBy: "a/1"})
	if err != nil {
		t.Fatal(err)
	}
	for i, dev := range l.ids {
		l.exec(`INSERT INTO config_push_tasks (job_id, tenant_id, device_id, hostname, platform, seq, state) VALUES ($1, $2, $3, 'x', 'cisco_iosxe', $4, 'planned')`, id, l.tenant, dev, i+1)
	}
	l.exec(`UPDATE config_push_jobs SET state = 'planned', claimed_by = NULL WHERE id = $1`, id)
	l.exec(`DELETE FROM devices WHERE id = $1`, other)
	j := l.approve(a, l.read(id))
	a.Apply(ctx, j)
	l.is("", j, model.PushJobFailed, "skipped skipped", 0, 0, 0)
	got := l.read(id)
	if got.SourceVersionID != nil || got.SourceLabel != "sw009 v2" || !strings.Contains(got.Error, "no longer stored") {
		t.Errorf("it says %q about %q", got.Error, got.SourceLabel)
	}
}

func TestAPlanThatIsLongForItsTimerSaysSo(t *testing.T) {
	d, junos := planDriver(t, "cisco_iosxe"), planDriver(t, "juniper_junos")
	cur, err := Prepare("version 17.9\nhostname sw1\nip routing\ninterface Vlan1\n no ip address\n shutdown\nline vty 0 4\n transport input ssh\nend", d, nil)
	if err != nil {
		t.Fatal(err)
	}
	routes := func(form string, n int) string {
		var b strings.Builder
		for i := range n {
			fmt.Fprintf(&b, form+"\n", i/250, i%250)
		}
		return b.String()
	}
	const static, set = "ip route 10.%d.%d.0 255.255.255.0 192.0.2.1", "set routing-options static route 10.%d.%d.0/24 next-hop 192.0.2.1"
	for _, c := range []struct {
		body    string
		junos   bool
		minutes int
		confirm bool
		want    bool
	}{
		{routes(static, 700), false, 2, true, true},
		{routes(static, 700), false, 5, true, false},
		{routes(static, 700), false, 2, false, false},
		{routes(set, 700), true, 2, true, false}, // it starts its timer when all of them are there
	} {
		o := model.DefaultPushOptions()
		o.Confirm, o.ConfirmMinutes = c.confirm, c.minutes
		drv := d
		if c.junos {
			drv = junos
		}
		p, err := PlanSnippet(c.body, drv, DeviceContext{Platform: drv.Key}, cur, nil, o)
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Contains(strings.Join(p.Display.Notes, "\n"), model.NoteTimerShort); got != c.want {
			t.Errorf("%s, %d minutes, timer %v: said %v, want %v", drv.Key, c.minutes, c.confirm, got, c.want)
		}
	}
}
