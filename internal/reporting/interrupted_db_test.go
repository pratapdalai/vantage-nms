package reporting

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pratapdalai/vantage-nms/internal/dbfault"
	"github.com/pratapdalai/vantage-nms/internal/model"
	"github.com/pratapdalai/vantage-nms/internal/store"
)

// A report that is cut short has to say so, truly and soon, and a scheduled one must not be
// missing for a month because the database was away for a few seconds.

type reportLab struct {
	*Service
	t      *testing.T
	st     *store.Store // a connection that is never cut
	db     *dbfault.Proxy
	tenant int64
	def    model.ReportDef
	told   atomic.Int32
}

func (l *reportLab) AnnounceReport(context.Context, int64, model.ReportRun) error {
	l.told.Add(1)
	return nil
}

func newReportLab(t *testing.T, timeout time.Duration) *reportLab {
	t.Helper()
	dsn := os.Getenv("VANTAGE_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("VANTAGE_TEST_DATABASE_URL is not set")
	}
	ctx := context.Background()
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	open := func(dsn string) *store.Store {
		st, err := store.Open(ctx, dsn, quiet)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(st.Close)
		return st
	}
	l := &reportLab{t: t, st: open(dsn)}
	if err := l.st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if err := l.st.Pool().QueryRow(ctx, `INSERT INTO tenants (name, slug) VALUES ('reports', $1) RETURNING id`,
		fmt.Sprintf("reports-%d", time.Now().UnixNano())).Scan(&l.tenant); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = l.st.Pool().Exec(ctx, `DELETE FROM tenants WHERE id = $1`, l.tenant) })
	ch, err := l.st.SaveChannel(ctx, model.Channel{TenantID: l.tenant, Name: "lab", Kind: "webhook", Enabled: true}, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.st.Pool().Exec(ctx, `INSERT INTO devices (tenant_id, hostname, mgmt_ip) VALUES ($1, 'r1', '10.0.0.1')`, l.tenant); err != nil {
		t.Fatal(err)
	}
	due := time.Now().Add(-time.Minute)
	if l.def, err = l.st.SaveReportDef(ctx, model.ReportDef{TenantID: l.tenant, Name: "monthly", Kind: model.ReportInventory, Enabled: true,
		Period: model.PeriodLastMonth, Schedule: model.ScheduleMonthly, NextRunAt: &due, ChannelID: &ch.ID}); err != nil {
		t.Fatal(err)
	}
	p, through, err := dbfault.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	l.db = p
	l.Service = New(open(through), Config{Enabled: true, Timeout: timeout}, quiet)
	l.SetNode("a/1")
	l.SetAnnouncer(l)
	l.again = 20 * time.Millisecond
	return l
}

// last is the newest run, once it is no longer running.
func (l *reportLab) last() (run model.ReportRun) {
	l.t.Helper()
	for deadline := time.Now().Add(time.Minute); ; time.Sleep(20 * time.Millisecond) {
		runs, _, err := l.st.ListReportRuns(context.Background(), l.tenant, store.ReportRunFilter{})
		if err != nil {
			l.t.Fatal(err)
		}
		if len(runs) > 0 && runs[0].State != model.RunRunning {
			return runs[0]
		}
		if time.Now().After(deadline) {
			l.t.Fatal("the run is still said to be running")
		}
	}
}

func (l *reportLab) due() bool {
	l.t.Helper()
	d, err := l.st.GetReportDef(context.Background(), l.tenant, l.def.ID)
	if err != nil {
		l.t.Fatal(err)
	}
	return d.NextRunAt != nil && !d.NextRunAt.After(time.Now())
}

func (l *reportLab) scheduled(ctx context.Context) error {
	l.t.Helper()
	def, run, found, err := l.st.StartDueReport(context.Background(), time.Now().UTC(), "a/1")
	if err != nil || !found || run == nil || def.ID != l.def.ID {
		l.t.Fatal(def.Name, run, found, err)
	}
	return l.execute(ctx, RunRequest{TenantID: l.tenant, Def: def, Trigger: run.Trigger}, *run)
}

func TestAReportIsRunOnceMoreAfterTheLeaseWasLost(t *testing.T) {
	l := newReportLab(t, time.Hour)
	for i, again := range []bool{true, false} {
		lease, lose := context.WithCancel(context.Background())
		l.db.Before("FROM devices", func() { lose(); l.db.Down(true) })
		if err := l.scheduled(lease); err == nil {
			t.Fatal("it is said to have worked")
		}
		time.Sleep(100 * time.Millisecond) // it goes on trying
		l.db.Down(false)
		run := l.last()
		if run.State != model.RunFailed || !strings.Contains(run.Error, "interrupted") || strings.Contains(run.Error, "context") {
			t.Errorf("%s: %s", run.State, run.Error)
		}
		if l.due() != again {
			t.Errorf("interrupted %d times, and due again is %v", i+1, l.due())
		}
		if _, err := l.st.Pool().Exec(context.Background(), `UPDATE report_defs SET next_run_at = now() - interval '1 minute' WHERE id = $1`, l.def.ID); err != nil {
			t.Fatal(err)
		}
	}
	if err := l.scheduled(context.Background()); err != nil {
		t.Fatal(err)
	}
	if run := l.last(); run.State != model.RunComplete || run.RowCount != 1 || l.told.Load() != 1 {
		t.Errorf("%s, %d rows, announced %d times: %s", run.State, run.RowCount, l.told.Load(), run.Error)
	}
}

func TestAReportThatTakesTooLongSaysSo(t *testing.T) {
	l := newReportLab(t, 300*time.Millisecond)
	slow := func() { time.Sleep(400 * time.Millisecond) }
	l.db.Before("FROM devices", slow)
	if err := l.scheduled(context.Background()); err == nil {
		t.Fatal("it is said to have worked")
	}
	run := l.last()
	if run.State != model.RunFailed || !strings.Contains(run.Error, "reporting.timeout") {
		t.Errorf("%s: %s", run.State, run.Error)
	}
	if l.due() {
		t.Error("a report that takes too long is started again at once")
	}
	// One that somebody asked for.
	l.db.Before("FROM devices", slow)
	if _, err := l.Start(context.Background(), RunRequest{TenantID: l.tenant, Def: l.def}); err != nil {
		t.Fatal(err)
	}
	if run := l.last(); run.Trigger != "manual" || !strings.Contains(run.Error, "reporting.timeout") {
		t.Errorf("%s %s: %s", run.Trigger, run.State, run.Error)
	}
}

func TestWhatBecameOfAReportIsRecordedInTheEnd(t *testing.T) {
	for _, c := range []struct {
		name  string
		fault func(l *reportLab)
		state model.ReportRunState
		again bool
	}{
		{"the database is away when it is complete", func(l *reportLab) { l.db.Fail("SET state = $3, finished_at", 3) }, model.RunComplete, false},
		{"only the answer is lost", func(l *reportLab) { l.db.LoseAnswer("SET state = $3, finished_at", nil) }, model.RunComplete, false},
		{"the database is away while it is computed", func(l *reportLab) { l.db.Fail("FROM devices", 1) }, model.RunFailed, true},
		{"and the answer to that is lost", func(l *reportLab) {
			l.db.Fail("FROM devices", 1)
			l.db.LoseAnswer("abandoned = TRUE, error", nil)
		}, model.RunFailed, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			l := newReportLab(t, time.Hour)
			c.fault(l)
			_ = l.scheduled(context.Background())
			run := l.last()
			told := int32(0)
			if c.state == model.RunComplete {
				told = 1
			}
			if run.State != c.state || l.due() != c.again || l.told.Load() != told {
				t.Errorf("%s, due again %v, announced %d times: %s", run.State, l.due(), l.told.Load(), run.Error)
			}
		})
	}
}
