package reporting

import (
	"context"
	"time"

	"github.com/pratapdalai/vantage-nms/internal/model"
)

// The scheduler, which exists because of how reporting usually fails.
//
// Reporting subsystems are rarely wrong. They are unread. A report that has to be
// remembered, opened and run by hand is run during the evaluation and then never again,
// and six months later nobody can say what last quarter's availability was -- not
// because the product could not tell them, but because nobody asked it at the time and
// the samples have since been pruned. A report that runs itself on the first of the
// month and announces itself in the channel the team already watches is read, because
// it arrives where they already are.
//
// Two properties matter more than the cadence:
//
// IT MUST NOT RUN TWICE. Two collectors waking at the same minute must not both produce
// November's availability report, because then there are two pieces of evidence with
// the same name and window and whoever is asked which figure was quoted cannot say. The
// claim and the advance of the next run time happen in one transaction in the store;
// this loop only decides when to ask.
//
// IT MUST NOT CATCH UP. A collector that was off for a fortnight comes back to a
// monthly report that was due ten days ago. It runs it once, for the window that is now
// current, and does not attempt to produce the nine it missed: a backfilled report of a
// window nobody was watching at the time is not evidence of anything, and a burst of
// them arriving in a chat channel is how the announcement gets muted.

// Run drives the schedule until the context ends.
func (s *Service) Run(ctx context.Context) {
	if !s.cfg.Enabled {
		s.log.Info("report scheduler disabled", "subsystem", "reporting")
		return
	}
	s.log.Info("report scheduler started",
		"subsystem", "reporting", "tick", s.cfg.Tick.String(), "timeout", s.cfg.Timeout.String())

	// Seed any definition that has a schedule but no next run time. This is the case
	// immediately after a report is saved with a schedule for the first time, and after
	// an upgrade that introduced one.
	if err := s.seed(ctx); err != nil {
		s.log.Warn("could not seed report schedules", "subsystem", "reporting", "error", err)
	}

	t := time.NewTicker(s.cfg.Tick)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if n := s.RunDue(ctx); n > 0 {
				s.log.Info("scheduled reports ran", "subsystem", "reporting", "count", n)
			}
		}
	}
}

// RunDue runs every report whose time has come, and returns how many it ran.
//
// Sequential on purpose. A report is a heavy query against the same database the
// collectors are writing to, and three of them at once on the first of the month --
// when every monthly report in the estate is due at the same hour -- would compete with
// the polling it is reporting on. Reports are not urgent to the minute; polling is.
func (s *Service) RunDue(ctx context.Context) int {
	ran := 0
	for ctx.Err() == nil {
		// Taken one at a time: a report that has been taken is no longer due for anybody else.
		def, run, found, err := s.st.StartDueReport(ctx, time.Now().UTC(), s.node)
		if err != nil {
			s.log.Warn("could not claim due reports", "subsystem", "reporting", "error", err)
			return ran
		}
		if !found {
			return ran
		}
		// A definition whose previous run is still going is skipped rather than
		// queued. Its next run time has already been advanced by the claim, so it will
		// be tried again at the next occurrence -- which is the right answer for a
		// report that takes longer than its own cadence, because the alternative is a
		// queue of identical reports that can never drain.
		if run == nil {
			s.log.Warn("skipping a scheduled report whose previous run has not finished",
				"subsystem", "reporting", "report", def.Name)
			continue
		}
		if err := s.execute(ctx, RunRequest{
			TenantID: def.TenantID, Def: def, Trigger: run.Trigger, Actor: run.CreatedBy,
		}, *run); err != nil {
			s.log.Warn("a scheduled report failed",
				"subsystem", "reporting", "report", def.Name, "error", err)
			// Not returned: one report failing must not stop the rest of the schedule,
			// and the failure is already recorded against the run where it will be
			// looked for.
		}
		ran++
	}
	return ran
}

// seed gives a next run time to any scheduled definition that has none.
func (s *Service) seed(ctx context.Context) error {
	tenants, err := s.st.TenantIDs(ctx)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	for _, tenantID := range tenants {
		defs, err := s.st.ListReportDefs(ctx, tenantID)
		if err != nil {
			return err
		}
		for _, d := range defs {
			if d.Schedule == model.ScheduleOff || !d.Enabled || d.NextRunAt != nil {
				continue
			}
			next, ok := d.Schedule.Next(now, d.ScheduleHour)
			if !ok {
				continue
			}
			d.NextRunAt = &next
			if _, err := s.st.SaveReportDef(ctx, d); err != nil {
				return err
			}
			s.log.Info("scheduled a report",
				"subsystem", "reporting", "report", d.Name, "next_run", next.Format(time.RFC3339))
		}
	}
	return nil
}
