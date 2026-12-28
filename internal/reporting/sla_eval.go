package reporting

import (
	"context"
	"fmt"
	"sort"
	"time"

	"github.com/pratapdalai/vantage-nms/internal/model"
	"github.com/pratapdalai/vantage-nms/internal/store"
)

// The evaluator: the loop that keeps an objective's figures current while there is still
// something to be done about them.
//
// The cadence argument is the whole design. A report runs monthly because its output is
// evidence and evidence does not go stale. An objective is the opposite: its output is a
// budget, and a budget that is recomputed monthly tells you on the 1st of December that
// you blew November. So this runs every few minutes, and the figures on the page are
// never more than one tick behind the samples.
//
// What stops that from being expensive is that an evaluation is the same query set the
// availability report already runs, over a scope that is usually a fraction of the
// estate, and nothing about it is urgent to the second. It is also deliberately
// sequential and deliberately not parallel with itself: these are heavy reads against
// the same database the collectors are writing samples into, and polling is the thing
// that must not be starved. An objective evaluated ninety seconds late is harmless; a
// poll cycle missed because the SLA page wanted to be fresh is a hole in the very
// measurement the objective is made of.

// SLAAnnouncer delivers a breach or a warning. Separate from Announcer because the
// payload is a period rather than a run, and because an implementation may legitimately
// want to treat the two differently -- a report is routine and a breach is not.
type SLAAnnouncer interface {
	AnnounceSLA(ctx context.Context, channelID int64, kind model.NotifyKind,
		obj model.SLAObjective, period model.SLAPeriod) error
}

// SetSLAAnnouncer wires delivery in. Optional: with no announcer an objective is still
// evaluated and still shown, it just waits to be looked at.
func (s *Service) SetSLAAnnouncer(a SLAAnnouncer) { s.sla = a }

// SLADeviceRowCap bounds the per-device rows kept for one period.
//
// 200 because the question these rows answer -- "which devices spent the budget" -- is
// answered by the worst few, and an objective over four thousand devices does not need
// four thousand rows per period to answer it. The period row carries the full device
// count, so the truncation is visible rather than implied.
const SLADeviceRowCap = 200

// EvaluateSLA recomputes one objective's current period and writes it.
//
// The period is resolved from the clock rather than passed in, because "which month are
// we in" is not a decision a caller should be able to get wrong. An explicit evaluation
// of a past period is a different operation and is deliberately not offered: a closed
// period is frozen, and an open one is always the current one.
func (s *Service) EvaluateSLA(ctx context.Context, obj model.SLAObjective,
	now time.Time) (model.SLAPeriod, error) {

	now = now.UTC()
	start, end := obj.Window.Period(now)

	// The window measured is the period so far, not the whole period. Measuring to the
	// period's end would count the rest of the month as unmeasured time and report a
	// coverage of 40% on the 12th, which would make every objective read "not
	// certified" for most of its life. The budget is still computed against the whole
	// period -- that is what a budget is -- and Elapsed carries the difference.
	measureEnd := end
	if now.Before(end) {
		measureEnd = now
	}
	window := Interval{Start: start, End: measureEnd}

	devices, sites, err := s.scope(ctx, obj.TenantID, obj.Selector)
	if err != nil {
		return model.SLAPeriod{}, fmt.Errorf("resolving scope: %w", err)
	}

	in := SLAInput{Objective: obj, Start: start, End: end, Now: now, MeasureEnd: measureEnd}
	if len(devices) > 0 && window.Duration() > 0 {
		m, err := s.measure(ctx, obj.TenantID, devices, window)
		if err != nil {
			return model.SLAPeriod{}, err
		}
		opts := obj.Options()
		for _, d := range devices {
			in.Devices = append(in.Devices, SLADevice{
				Device:   d,
				SiteName: sites[siteOf(d)],
				Avail:    ComputeAvailability(m.inputFor(d, window, opts)),
			})
		}
	} else {
		// Scope still counts even with nothing measurable in it, so that an objective
		// over an empty selector reports "nothing in scope" rather than looking healthy.
		for _, d := range devices {
			in.Devices = append(in.Devices, SLADevice{Device: d, SiteName: sites[siteOf(d)]})
		}
	}

	period := ComputeSLA(in)
	period.TenantID = obj.TenantID
	period.ObjectiveID = obj.ID
	// A period whose end has passed is written closed, and this is the only path that
	// closes one. Doing it here rather than in a separate sweep means the figures a
	// period is frozen with are the figures produced by a real evaluation of its full
	// window, not whatever the last tick before midnight happened to see.
	if !now.Before(end) {
		period.State = model.SLAClosed
	}

	res, err := s.st.UpsertSLAPeriod(ctx, period, SLADeviceRows(in, SLADeviceRowCap))
	if err != nil {
		return model.SLAPeriod{}, err
	}
	// Announced whether or not the figures were written. A closed period's figures do
	// not change, but whether anybody has been told about it is a separate question --
	// and for a rolling window, whose period is complete and therefore closed the first
	// time it is ever evaluated, it is the only question. See UpsertSLAPeriod.
	s.announceSLA(ctx, obj, res)
	return res.Period, nil
}

// announceSLA sends at most one message, for the line this evaluation crossed.
//
// Both flags can be set on the same evaluation -- a period that goes from healthy to
// breached in one tick is at risk and breached at once -- and in that case only the
// breach is sent. Telling somebody their budget is about to run out in the same minute as
// telling them it has is how a channel earns a mute.
func (s *Service) announceSLA(ctx context.Context, obj model.SLAObjective, res store.SLAWriteResult) {
	if s.sla == nil || obj.ChannelID == nil {
		return
	}
	var kind model.NotifyKind
	switch {
	case res.NewlyBreached:
		kind = model.NotifySLABreach
	case res.NewlyAtRisk:
		kind = model.NotifySLARisk
	default:
		return
	}
	if err := s.sla.AnnounceSLA(ctx, *obj.ChannelID, kind, obj, res.Period); err != nil {
		// A breach that could not be announced is still a breach, and the figures are
		// still right. The failure belongs in the log and in the notification
		// subsystem's own delivery record -- not in the period, where it would read as
		// though the measurement had failed.
		s.log.Warn("could not announce a service level event",
			"subsystem", "sla", "objective", obj.Name, "kind", string(kind), "error", err)
	}
}

// ---------------------------------------------------------------------------
// The loop
// ---------------------------------------------------------------------------

// RunSLA evaluates every enabled objective until the context ends.
func (s *Service) RunSLA(ctx context.Context) {
	if !s.cfg.Enabled {
		s.log.Info("service level evaluator disabled", "subsystem", "sla")
		return
	}
	tick := s.cfg.SLATick
	if tick <= 0 {
		tick = 5 * time.Minute
	}
	s.log.Info("service level evaluator started", "subsystem", "sla", "tick", tick.String())

	// Evaluate once at startup rather than waiting out the first tick. A collector that
	// has just been restarted is the collector most likely to be being watched, and a
	// page that says "never evaluated" for five minutes after a restart is a page that
	// gets refreshed and then disbelieved.
	if n := s.EvaluateDue(ctx); n > 0 {
		s.log.Info("service levels evaluated", "subsystem", "sla", "objectives", n)
	}

	t := time.NewTicker(tick)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.EvaluateDue(ctx)
		}
	}
}

// EvaluateDue evaluates every enabled objective in every tenant, and returns how many it
// got through.
//
// Sequential, for the reason in this file's header. One objective failing does not stop
// the rest: a selector that no longer resolves, or a tenant whose samples have been
// pruned, must not take the whole estate's figures down with it.
func (s *Service) EvaluateDue(ctx context.Context) int {
	tenants, err := s.st.TenantIDs(ctx)
	if err != nil {
		s.log.Warn("could not list tenants for evaluation", "subsystem", "sla", "error", err)
		return 0
	}

	now := time.Now().UTC()
	done := 0
	for _, tenantID := range tenants {
		objectives, err := s.st.EnabledSLAObjectives(ctx, tenantID)
		if err != nil {
			s.log.Warn("could not list objectives", "subsystem", "sla",
				"tenant", tenantID, "error", err)
			continue
		}
		for _, obj := range objectives {
			if ctx.Err() != nil {
				return done
			}
			if _, err := s.EvaluateSLA(ctx, obj, now); err != nil {
				s.log.Warn("could not evaluate an objective", "subsystem", "sla",
					"objective", obj.Name, "error", err)
				continue
			}
			done++

			// Having evaluated the current period, catch the previous one if it is
			// still open. This is what closes a month: the tick after midnight on the
			// 1st evaluates December as the current period and November as a period
			// whose end has passed, which writes November's final figures and freezes
			// them.
			//
			// Only the immediately previous period, and only while it is open. A
			// collector that was off for a fortnight does not backfill the periods it
			// missed -- a figure computed from samples that were already being pruned
			// while nobody was watching is not evidence, and presenting it beside real
			// months would make the history page quietly unreliable.
			s.closePrevious(ctx, obj, now)
		}
	}
	return done
}

// closePrevious finalises the period before the current one, if it is still open.
func (s *Service) closePrevious(ctx context.Context, obj model.SLAObjective, now time.Time) {
	if obj.Window.Rolling() {
		// A rolling window has no previous period to close: every evaluation describes
		// the trailing thirty days and the one before it was a different thirty days
		// with no boundary between them. Closing one would freeze an arbitrary slice of
		// a continuum and present it as a period, which it never was.
		return
	}
	start, end := obj.Window.PreviousPeriod(now)
	if !end.Before(now) {
		return
	}
	current, err := s.st.CurrentSLAPeriod(ctx, obj.TenantID, obj.ID)
	if err == nil && current.PeriodStart.Equal(start) && current.State == model.SLAClosed {
		return
	}

	// Evaluate the previous period explicitly, over its own full window.
	devices, sites, err := s.scope(ctx, obj.TenantID, obj.Selector)
	if err != nil {
		return
	}
	window := Interval{Start: start, End: end}
	in := SLAInput{Objective: obj, Start: start, End: end, Now: now}
	if len(devices) > 0 {
		m, err := s.measure(ctx, obj.TenantID, devices, window)
		if err != nil {
			s.log.Warn("could not close the previous period", "subsystem", "sla",
				"objective", obj.Name, "error", err)
			return
		}
		opts := obj.Options()
		for _, d := range devices {
			in.Devices = append(in.Devices, SLADevice{
				Device:   d,
				SiteName: sites[siteOf(d)],
				Avail:    ComputeAvailability(m.inputFor(d, window, opts)),
			})
		}
	}

	period := ComputeSLA(in)
	period.TenantID = obj.TenantID
	period.ObjectiveID = obj.ID
	period.State = model.SLAClosed

	res, err := s.st.UpsertSLAPeriod(ctx, period, SLADeviceRows(in, SLADeviceRowCap))
	if err != nil {
		s.log.Warn("could not write the previous period", "subsystem", "sla",
			"objective", obj.Name, "error", err)
		return
	}
	if res.Wrote && res.NewlyBreached {
		// A period that is only discovered to have breached as it closes is still worth
		// announcing: it is the final word on a month, and it is the figure that will be
		// quoted. A period already announced while open does not announce again, which
		// is what breached_at carries forward for.
		s.announceSLA(ctx, obj, res)
	}
}

// ---------------------------------------------------------------------------
// History
// ---------------------------------------------------------------------------

// SLAHistory is an objective with its periods, which is what a detail page is.
type SLAHistory struct {
	Objective model.SLAObjective      `json:"objective"`
	Periods   []model.SLAPeriod       `json:"periods"`
	Current   *model.SLAPeriod        `json:"current,omitempty"`
	Devices   []model.SLADevicePeriod `json:"devices,omitempty"`

	// MetPeriods and ClosedPeriods are the compliance record in two numbers, so the page
	// can write "11 of the last 12 closed periods met this objective" without counting
	// in the browser. Open periods are excluded on purpose: a month still running has
	// not met anything yet, and counting it would let the record improve by refreshing.
	MetPeriods    int `json:"met_periods"`
	ClosedPeriods int `json:"closed_periods"`
}

// SLAHistoryFor assembles an objective's detail: its periods, and the device breakdown of
// whichever period is current.
func (s *Service) SLAHistoryFor(ctx context.Context, tenantID, objectiveID int64,
	limit int) (SLAHistory, error) {

	var h SLAHistory
	obj, err := s.st.GetSLAObjective(ctx, tenantID, objectiveID)
	if err != nil {
		return h, err
	}
	h.Objective = obj

	periods, err := s.st.ListSLAPeriods(ctx, tenantID, objectiveID, limit)
	if err != nil {
		return h, err
	}
	h.Periods = periods

	for i := range periods {
		if periods[i].State == model.SLAClosed {
			h.ClosedPeriods++
			if periods[i].Compliance == model.SLAMeeting {
				h.MetPeriods++
			}
		}
	}
	if len(periods) > 0 {
		h.Current = &periods[0]
		devices, err := s.st.ListSLADevicePeriods(ctx, tenantID, periods[0].ID)
		if err != nil {
			return h, err
		}
		h.Devices = devices
	}

	// Oldest-first for the chart, newest-first is what the table wants. The chart is the
	// one that cannot be reversed in the browser without the reader noticing a flicker,
	// so the slice is ordered for it and the table reverses.
	sort.SliceStable(h.Periods, func(i, j int) bool {
		return h.Periods[i].PeriodStart.Before(h.Periods[j].PeriodStart)
	})
	return h, nil
}
