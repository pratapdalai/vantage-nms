package store

import (
	"context"
	"testing"
	"time"

	"github.com/pratapdalai/vantage-nms/internal/model"
)

// A device whose revert timer ran out long ago has its old configuration back. Listed as one
// that is about to change, it would stand at the top of the page for ever, and hide the next. One
// whose timer runs is listed whoever is or is not at work on it.
func TestOnlyTimersThatRunAreListed(t *testing.T) {
	l := newFlowLab(t)
	ctx := context.Background()
	device := l.device("d", "192.0.2.7")
	job := l.id(`INSERT INTO config_push_jobs (tenant_id, name, kind, body_enc, options, state, claimed_by, approved_by, approved_at)
		VALUES ($1, 'j', 'snippet', 'x', '{"confirm_minutes": 5}', 'applying', 'a/1', 'root', now()) RETURNING id`, l.tenant)
	task := l.id(`INSERT INTO config_push_tasks (tenant_id, job_id, device_id, seq, hostname, state) VALUES ($1, $2, $3, 1, 'd', 'planned') RETURNING id`,
		l.tenant, job, device)
	is := func(when string, want int) {
		t.Helper()
		list, err := l.ArmedPushTasks(ctx, l.tenant)
		if err != nil {
			t.Fatal(err)
		}
		sum, err := l.PushOverview(ctx, l.tenant)
		if err != nil {
			t.Fatal(err)
		}
		one, err := l.GetPushTask(ctx, l.tenant, task)
		if err != nil {
			t.Fatal(err)
		}
		if len(list) != want || sum.Armed != want || one.TimerRunning != (want == 1) {
			t.Errorf("%s: %d listed, %d counted, and the device says %v; want %d", when, len(list), sum.Armed, one.TimerRunning, want)
		}
	}
	do := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	// ago has the timer started that long ago.
	ago := func(age string) {
		l.exec(`UPDATE config_push_tasks SET confirm_armed_at = confirm_armed_at - $2::interval, confirm_until = confirm_until - $2::interval WHERE id = $1`, task, age)
	}
	do(l.StartPushTask(ctx, task, "a/1", time.Hour))
	do(l.MaySendToPushTask(ctx, task, "a/1", time.Hour, 0))
	is("the device is being read", 0)
	do(l.MaySendToPushTask(ctx, task, "a/1", time.Hour, 5*time.Minute))
	is("its timer is about to be started", 1)

	l.exec(`UPDATE config_push_jobs SET claimed_by = 'b/1' WHERE id = $1`, job)
	if n, err := l.AbandonedPushTasks(ctx, job, "b/1", "why"); err != nil || n != 1 {
		t.Fatal(n, err)
	}
	is("another server has taken over", 1)
	ago("3 minutes")
	is("after three of five minutes", 1)
	ago("4 minutes")
	is("two minutes after its end", 0)

	// What the server that was taken for gone finds out.
	ago("-7 minutes")
	do(l.FinishPushTask(ctx, PushTaskResult{TaskID: task, State: model.PushTaskReverted, Armed: true}))
	is("it was not told to keep the change", 1)
	now := time.Now()
	do(l.FinishPushTask(ctx, PushTaskResult{TaskID: task, State: model.PushTaskReverted, Armed: true, ConfirmedAt: &now}))
	is("it was", 0)
	do(l.FinishPushTask(ctx, PushTaskResult{TaskID: task, State: model.PushTaskReverted}))
	is("it did not start the timer", 0)

	// From before it was written down how long a timer runs, and then only when it was over.
	l.exec(`UPDATE config_push_tasks SET confirm_armed_at = now() WHERE id = $1`, task)
	is("an older server recorded it", 0)
}
