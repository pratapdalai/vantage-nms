package devconf

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/pratapdalai/vantage-nms/internal/model"
	"github.com/pratapdalai/vantage-nms/internal/sshsim"
)

const twoLines = sentLine + "\nsnmp-server contact sent-by-a-test"

// until waits for something that another goroutine does.
func until(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(2 * time.Minute); !ok(); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("still not: %s", what)
		}
	}
}

func one(yes bool) int {
	if yes {
		return 1
	}
	return 0
}

func (l *pushLab) reason(j model.PushJob, seq int) string {
	l.t.Helper()
	return l.text(`SELECT reason || ' ' || COALESCE(verification->>'reason', '') FROM config_push_tasks WHERE job_id = $1 AND seq = $2`, j.ID, seq)
}

// A device that took part of a change was changed. Whoever asked to look at the network after
// the first device meant that one above all.
func TestADeviceThatTookPartOfAChangeIsACanary(t *testing.T) {
	for _, c := range []struct {
		name  string
		first sshsim.Behaviour
		lines int // what the first device takes
	}{
		{"it refuses the second line", sshsim.Behaviour{RefuseConfig: "snmp-server contact"}, 1},
		{"it is cut off by the last line", sshsim.Behaviour{HangUp: "snmp-server contact"}, 2},
		{"it is cut off by the first line", sshsim.Behaviour{HangUp: "snmp-server location"}, 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			l := newPushLab(t, c.first, well)
			l.sends = twoLines
			a, _ := l.server("a/1")
			j := l.approved(a, func(o *model.PushOptions) { o.Canary, o.StopOnError = 1, false })
			a.Apply(context.Background(), j)
			l.is("after the first device", j, model.PushJobPaused, "unverified planned", 1, c.lines, 0)
			if why := l.reason(j, 1); !strings.Contains(why, "part of a change nobody approved") {
				t.Errorf("the device says %q", why)
			}
		})
	}
	t.Run("nothing was taken", func(t *testing.T) {
		l := newPushLab(t, refuses, well)
		l.sends = twoLines
		a, _ := l.server("a/1")
		j := l.approved(a, func(o *model.PushOptions) { o.Canary, o.StopOnError = 1, false })
		a.Apply(context.Background(), j)
		l.is("a device that is as it was uses up no place", j, model.PushJobPartial, "failed applied", 1, 0, 2)
	})
}

// Nobody is asked to look at a configuration that nobody wanted read back.
func TestAChangeThatIsNotToBeReadBack(t *testing.T) {
	all := func(o *model.PushOptions) { *o = model.DefaultPushOptions(); o.Verify = false }
	plain := func(o *model.PushOptions) { o.Verify = false }
	timer := func(b sshsim.Behaviour) sshsim.Behaviour { b.RevertAfter = time.Hour; return b }
	about := func(l *pushLab, j model.PushJob) string {
		return l.text(`SELECT string_agg((confirm_armed_at IS NOT NULL)::text || ' ' || (confirmed_at IS NOT NULL) || ' ' || (transcript LIKE '%[OK]%'), ', ' ORDER BY seq)
			FROM config_push_tasks WHERE job_id = $1 AND started_at IS NOT NULL`, j.ID)
	}
	for _, c := range []struct {
		name    string
		first   sshsim.Behaviour
		options func(*model.PushOptions)
		state   model.PushJobState
		tasks   string
		changed int
		about   string // of each device: armed, confirmed, saved
		says    string
		armed   bool // the first device is about to undo it
	}{
		{"the options are what they are at first", timer(well), all, model.PushJobApplied, "unverified unverified", 2,
			"true true true, true true true", model.NoteNotChecked, false},
		{"with nothing to confirm and nothing to save", well, plain, model.PushJobApplied, "unverified unverified", 2,
			"false false false, false false false", model.NoteNotChecked, false},
		{"it is cut off, and undoes it", timer(sshsim.Behaviour{DropAfterConfig: true}), all, model.PushJobPartial, "reverted skipped", 1,
			"true false false", "puts its own configuration back", true},
		{"it is cut off, and does not", sshsim.Behaviour{DropAfterConfig: true}, plain, model.PushJobPartial, "unverified skipped", 1,
			"false false false", "could not then be reached", false},
		{"it does not say that it keeps it", timer(sshsim.Behaviour{HangUp: "configure confirm"}), all, model.PushJobPartial, "unverified skipped", 1,
			"true false false", model.NoteConfirmLost, false},
		{"it cannot save it", timer(sshsim.Behaviour{NoSave: true}), all, model.PushJobApplied, "unverified unverified", 2,
			"true true false, true true true", "could not be saved", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			l := newPushLab(t, c.first, timer(well))
			a, _ := l.server("a/1")
			j := l.approved(a, c.options)
			if notes := l.text(`SELECT plan->>'notes' FROM config_push_tasks WHERE job_id = $1 AND seq = 1`, j.ID); strings.Contains(notes, model.NoteConfirmArmed) ||
				strings.Contains(notes, model.NoteConfirmUnread) != j.Options.Confirm {
				t.Errorf("the plan says %s", notes)
			}
			// What is said beside the commands themselves, for each of the devices.
			if lines := l.text(`SELECT string_agg(plan->>'lines', '') FROM config_push_tasks WHERE job_id = $1`, j.ID); strings.Contains(lines, "verif") ||
				strings.Count(lines, "nothing is read back") != len(l.devs)*one(j.Options.Confirm) ||
				strings.Count(lines, "without the change having been checked") != len(l.devs)*one(j.Options.Save) {
				t.Errorf("the lines of the plan say %s", lines)
			}
			a.Apply(context.Background(), j)
			second := c.changed - 1
			l.is("", j, c.state, c.tasks, c.changed, 1, second)
			if got := about(l, j); got != c.about {
				t.Errorf("armed, confirmed, saved: %s, want %s", got, c.about)
			}
			if why := l.reason(j, 1); !strings.Contains(why, c.says) {
				t.Errorf("the first device says %q, want %q", why, c.says)
			}
			if l.devs[0].Armed() != c.armed {
				t.Errorf("the first device undoes it: %v", !c.armed)
			}
		})
	}
	t.Run("another server goes on after it", func(t *testing.T) {
		l := newPushLab(t, well, well)
		a, _ := l.server("a/1")
		b, _ := l.server("b/1")
		j := l.approved(a, func(o *model.PushOptions) { plain(o); o.Canary = 1 })
		a.Apply(context.Background(), j)
		l.is("the first devices count all the same", j, model.PushJobPaused, "unverified planned", 1, 1, 0)
		b.Apply(context.Background(), l.approve(b, j))
		l.is("on the other server", j, model.PushJobApplied, "unverified unverified", 2, 1, 1)
	})
}

// The same two ends of a change that was read back.
func TestTheLastWordOfAChangeThatVerified(t *testing.T) {
	for _, c := range []struct {
		name  string
		b     sshsim.Behaviour
		state model.PushJobState
		task  string
		done  string
		says  string
	}{
		{"it does not say that it keeps it", sshsim.Behaviour{RevertAfter: time.Hour, HangUp: "configure confirm"},
			model.PushJobPartial, "unverified", "false", model.NoteConfirmLost},
		{"it keeps it and cannot save it", sshsim.Behaviour{RevertAfter: time.Hour, NoSave: true},
			model.PushJobApplied, "applied", "true", "could not be saved"},
	} {
		t.Run(c.name, func(t *testing.T) {
			l := newPushLab(t, c.b)
			a, _ := l.server("a/1")
			j := l.approved(a, func(o *model.PushOptions) { *o = model.DefaultPushOptions() })
			a.Apply(context.Background(), j)
			l.is("", j, c.state, c.task, 1, 1)
			if got := l.text(`SELECT (confirmed_at IS NOT NULL)::text FROM config_push_tasks WHERE job_id = $1`, j.ID); got != c.done {
				t.Errorf("confirmed: %s, want %s", got, c.done)
			}
			if why := l.reason(j, 1); !strings.Contains(why, c.says) {
				t.Errorf("it says %q", why)
			}
		})
	}
}

// age has a job approved and last worked on that long ago, by all that is recorded.
func (l *pushLab) age(j model.PushJob, when string) {
	l.t.Helper()
	l.exec(`UPDATE config_push_jobs SET requested_at = now() - $2::interval, approved_at = now() - $2::interval,
		worked_on = now() - $2::interval WHERE id = $1`, j.ID, when)
	l.exec(`UPDATE config_push_tasks SET started_at = CASE WHEN started_at IS NOT NULL THEN now() - $2::interval END,
		finished_at = CASE WHEN finished_at IS NOT NULL THEN now() - $2::interval END WHERE job_id = $1`, j.ID, when)
}

// ago is the same for a job that nobody is working on now.
func (l *pushLab) ago(j model.PushJob, when string) {
	l.t.Helper()
	l.age(j, when)
	l.exec(`UPDATE config_push_jobs SET claimed_by = NULL, claimed_at = NULL WHERE id = $1`, j.ID)
}

// quiet waits until a server has done what its loop took up.
func (l *pushLab) quiet(s *PushService) {
	l.t.Helper()
	until(l.t, "done with what the loop took up", func() bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.taken == 0 && len(s.busy) == 0
	})
}

func TestAChangeThatNoServerGoesOnWithIsEnded(t *testing.T) {
	ctx := context.Background()
	push := func(l *pushLab, seen string) {
		l.exec(`DELETE FROM cluster_nodes WHERE id = 'push-lab/1'`)
		if seen != "" {
			l.exec(`INSERT INTO cluster_nodes (id, name, roles, dead_after, last_seen_at, stopped_at)
				VALUES ('push-lab/1', 'push-lab', '{push}', '30 seconds', now() - $1::interval, now() - $1::interval)`, seen)
			l.t.Cleanup(func() { l.exec(`DELETE FROM cluster_nodes WHERE id = 'push-lab/1'`) })
		}
	}

	t.Run("where no server applies changes", func(t *testing.T) {
		l := newPushLab(t, well, well)
		a, _ := l.server("a/1")
		a.cfg.Enabled = false
		j := l.approved(a, carryOn)
		l.exec(`UPDATE config_push_tasks SET state = 'applying', started_at = now() WHERE job_id = $1 AND seq = 1`, j.ID)
		held := func(why string) {
			t.Helper()
			a.cycle(ctx)
			if got := l.read(j.ID); got.State != model.PushJobApplying || !got.Waiting {
				t.Fatalf("ended although %s: %s, waiting %v", why, got.State, got.Waiting)
			}
		}
		push(l, "")
		l.ago(j, "20 minutes")
		held("the database has only just answered, and the others may be about to say that they are there")
		a.answered = time.Now().Add(-time.Hour)
		push(l, "14 minutes")
		held("a server that applies changes was stopped minutes ago")
		push(l, "16 minutes")
		l.ago(j, "14 minutes")
		held("it was worked on minutes ago")
		l.ago(j, "20 minutes")

		a.cycle(ctx)
		until(t, "ended", func() bool { return l.read(j.ID).State.Terminal() })
		l.quiet(a)
		l.is("nobody is left", j, model.PushJobPartial, "unverified skipped", 1, 0, 0)
		if got := l.read(j.ID); got.Error != model.NoteLapsed+" "+model.NoteNobodyPushes || got.Waiting || got.FinishedAt == nil {
			t.Errorf("it says %q, waiting %v", got.Error, got.Waiting)
		}
		if why := l.reason(j, 1); !strings.Contains(why, model.NoteServerLost) {
			t.Errorf("the device that was being changed says %q", why)
		}
		if got := l.told.list(); got != "partial" {
			t.Errorf("announced: %q", got)
		}
	})

	t.Run("by the server that comes back long after", func(t *testing.T) {
		l := newPushLab(t, well, well)
		a, _ := l.server("a/1")
		j := l.approved(a, carryOn)
		l.ago(j, "2 hours")
		a.cycle(ctx)
		until(t, "ended", func() bool { return l.read(j.ID).State.Terminal() })
		l.quiet(a)
		l.is("approved two hours ago", j, model.PushJobFailed, "skipped skipped", 0, 0, 0)

		// Not one that somebody was at work on until a moment ago. That was a server from before
		// it was written down on the job.
		j = l.approved(a, carryOn)
		l.ago(j, "2 hours")
		l.exec(`UPDATE config_push_jobs SET worked_on = NULL WHERE id = $1`, j.ID)
		l.exec(`UPDATE config_push_tasks SET state = 'applied', finished_at = now() - interval '20 minutes' WHERE job_id = $1 AND seq = 1`, j.ID)
		a.cycle(ctx)
		until(t, "ended", func() bool { return l.read(j.ID).State.Terminal() })
		l.quiet(a)
		l.is("begun two hours ago", j, model.PushJobApplied, "applied applied", 2, 0, 1)
	})

	t.Run("by a server that stood still with it", func(t *testing.T) {
		l := newPushLab(t, well, well)
		a, db := l.server("a/1")
		a.patience = time.Hour // that is an answer, and not a reason to ask again
		j := l.approved(a, carryOn)
		db.Before("SELECT plan_enc FROM config_push_tasks", func() { l.age(j, "2 weeks") })
		a.Apply(ctx, j)
		l.is("two weeks later", j, model.PushJobFailed, "skipped skipped", 0, 0, 0)
		if got := l.read(j.ID).Error; got != model.NoteLapsed {
			t.Errorf("it says %q", got)
		}
		for seq := 1; seq <= 2; seq++ {
			if why := l.reason(j, seq); !strings.Contains(why, model.NoteLeftOut) {
				t.Errorf("device %d says %q", seq, why)
			}
		}
	})

	t.Run("one that was cancelled", func(t *testing.T) {
		l := newPushLab(t, well, well)
		a, _ := l.server("a/1")
		a.cfg.Enabled = false
		j := l.approved(a, nil)
		l.exec(`UPDATE config_push_tasks SET state = 'applying', started_at = now() WHERE job_id = $1 AND seq = 1`, j.ID)
		if _, err := l.st.CancelPushJob(ctx, l.tenant, j.ID); err != nil {
			t.Fatal(err)
		}
		l.exec(`UPDATE config_push_jobs SET claimed_by = NULL, claimed_at = NULL WHERE id = $1`, j.ID)
		a.cycle(ctx)
		until(t, "ended", func() bool { return l.read(j.ID).FinishedAt != nil })
		l.quiet(a)
		l.is("cancelled where no server applies changes", j, model.PushJobPartial, "unverified cancelled", 1, 0, 0)
	})
}

func TestAnUrgentChangeDoesNotWaitForALongOne(t *testing.T) {
	ctx := context.Background()
	l := newPushLab(t, well, well, well)
	a, _ := l.server("a/1")
	a.cfg.Jobs, a.patience = 2, time.Hour
	change := func(dev int) model.PushJob {
		l.only = []int{dev}
		j := l.approved(a, nil)
		l.exec(`UPDATE config_push_jobs SET claimed_by = NULL, claimed_at = NULL WHERE id = $1`, j.ID)
		return l.read(j.ID)
	}

	// Its device cannot be begun on until this lets go, however long that takes.
	long := change(0)
	hold, err := l.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = hold.Rollback(ctx) })
	if _, err := hold.Exec(ctx, `SELECT 1 FROM config_push_tasks WHERE job_id = $1 FOR UPDATE`, long.ID); err != nil {
		t.Fatal(err)
	}
	looked := make(chan struct{})
	go func() { defer close(looked); a.cycle(ctx) }()
	select {
	case <-looked:
	case <-time.After(2 * time.Minute):
		t.Fatal("the loop waits for the end of the long change")
	}
	if l.read(long.ID).Waiting {
		t.Fatal("nobody has taken up the long change")
	}

	urgent := change(1)
	if !urgent.Waiting {
		t.Error("nothing says that it waits for a server")
	}
	a.cycle(ctx)
	until(t, "the urgent change is done", func() bool { return l.read(urgent.ID).State == model.PushJobApplied })
	if got := l.read(long.ID); got.State != model.PushJobApplying || got.Waiting {
		t.Errorf("the long one is %s, waiting %v", got.State, got.Waiting)
	}

	// A third one waits where there is no place left.
	until(t, "a place is free again", func() bool { a.mu.Lock(); defer a.mu.Unlock(); return a.taken == 1 })
	a.cfg.Jobs = 1
	third := change(2)
	a.cycle(ctx)
	if got := l.read(third.ID); !got.Waiting || l.devs[2].Applied() != 0 {
		t.Errorf("more jobs at once than allowed: %s", got.State)
	}
	if err := hold.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	l.quiet(a)
	a.cycle(ctx)
	until(t, "the third change is done", func() bool { return l.read(third.ID).State == model.PushJobApplied })
	l.quiet(a)
	l.only = nil
	l.is("the long one", long, model.PushJobApplied, "applied", 1, 1, 1, 1)
}
