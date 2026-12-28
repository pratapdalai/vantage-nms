package model

import (
	"fmt"
	"math"
	"strings"
	"time"
)

// Service level objectives, and the difference between them and an availability report.
//
// The availability report answers "what was it last month". That is evidence, and it is
// what gets attached to a contract review. It is also, operationally, useless: by the
// time it is written the month is over and whatever was going to be missed has been
// missed. Every incumbent ships that report and calls it SLA reporting.
//
// An objective answers a different question -- "are we going to miss, and how much room
// is left" -- and it has to be answered while the period is still running or it is not
// worth answering. That is why this is not a report with a target bolted on, even though
// the arithmetic underneath is deliberately the same arithmetic: the figures come from
// ComputeAvailability, so an objective and an availability report over the same scope
// and window cannot disagree. A product whose SLA page and availability report quote
// different numbers for the same month has no credible answer to which one is true.
//
// The unit of management here is the ERROR BUDGET, not the percentage. "99.9% this
// month" is a number nobody can act on; "you have 4h12m of unplanned downtime left, and
// at the current rate it runs out on the 19th" is a number that changes what somebody
// does today. The percentage is reported because contracts are written in it; the budget
// is reported because work is planned against it.
//
// Three things this deliberately refuses to do:
//
//   - It does not invent resolution. Availability is measured in whole poll cycles,
//     because a poll cycle is the only evidence there is. A device polled every five
//     minutes cannot be said to have been down for ninety seconds, and a budget quoted
//     to the second off five-minute samples is false precision wearing a decimal point.
//     The poll interval is part of the objective's reporting for that reason.
//
//   - It does not certify a period it did not watch. If the monitoring itself was down
//     for a fifth of the month, the attainment figure describes four-fifths of a month
//     and calling it "met" is a claim the evidence does not support. Below the coverage
//     floor an objective reports Uncertified: the figure is still stated, and so is the
//     reason it is not a verdict.
//
//   - It does not quietly move the goalposts. Every exclusion -- maintenance, upstream
//     failures, the coverage floor -- is stored on the objective, audited when changed,
//     and printed next to the figure it produced. Widening an exclusion is the quietest
//     way in any monitoring product to make an estate look better than it is.

// ---------------------------------------------------------------------------
// Windows
// ---------------------------------------------------------------------------

// SLAWindow is the period an objective is measured over.
type SLAWindow string

const (
	// SLAMonthly is the calendar month, which is how almost every contract is written.
	SLAMonthly SLAWindow = "calendar_month"
	// SLAQuarterly is the calendar quarter, for the agreements that are.
	SLAQuarterly SLAWindow = "calendar_quarter"
	// SLARolling30d is the trailing thirty days, which no contract uses and every
	// operations team wants: a calendar month resets the budget on the first, so a bad
	// 28th looks fine on the 2nd. The rolling figure is the one that notices.
	SLARolling30d SLAWindow = "rolling_30d"
)

// SLAWindows is the catalogue, in the order a page should offer them.
var SLAWindows = []SLAWindow{SLAMonthly, SLAQuarterly, SLARolling30d}

// Valid reports whether this is a window the product knows how to resolve.
func (w SLAWindow) Valid() bool {
	for _, c := range SLAWindows {
		if c == w {
			return true
		}
	}
	return false
}

// Label is the window as a person reads it.
func (w SLAWindow) Label() string {
	switch w {
	case SLAMonthly:
		return "Calendar month"
	case SLAQuarterly:
		return "Calendar quarter"
	case SLARolling30d:
		return "Rolling 30 days"
	}
	return string(w)
}

// Rolling reports whether the window moves with the clock rather than resetting.
func (w SLAWindow) Rolling() bool { return w == SLARolling30d }

// Period resolves the window containing an instant, in UTC.
//
// UTC rather than a configured business timezone, and this is a real limitation stated
// plainly rather than hidden: a contract that says "calendar month" means the customer's
// calendar month, and for a customer in Auckland that is thirteen hours away from this
// one. Until the product carries a tenant timezone, every figure it produces is labelled
// with its UTC boundaries so that the reader can see exactly which hours were counted,
// which is the honest version of not supporting something.
//
// The end is exclusive. A monthly period is [1 Nov 00:00, 1 Dec 00:00), so consecutive
// periods tile exactly and no second is counted twice or missed.
func (w SLAWindow) Period(at time.Time) (start, end time.Time) {
	at = at.UTC()
	switch w {
	case SLAQuarterly:
		q := (int(at.Month()) - 1) / 3
		start = time.Date(at.Year(), time.Month(q*3+1), 1, 0, 0, 0, 0, time.UTC)
		end = start.AddDate(0, 3, 0)
	case SLARolling30d:
		// Ends at the most recent UTC midnight, not at this instant. Two reasons, both
		// about comparability: consecutive evaluations then describe the same shaped
		// window rather than one that grows by however long the evaluator was late, and
		// "the last 30 days" means thirty complete days, which is what the reader
		// assumes. The cost is that today's outage does not appear until tomorrow --
		// which is why a rolling objective is not the one that pages, and the alerting
		// engine still does that job in seconds.
		end = time.Date(at.Year(), at.Month(), at.Day(), 0, 0, 0, 0, time.UTC)
		start = end.AddDate(0, 0, -30)
	default:
		start = time.Date(at.Year(), at.Month(), 1, 0, 0, 0, 0, time.UTC)
		end = start.AddDate(0, 1, 0)
	}
	return start, end
}

// PreviousPeriod resolves the window before the one containing an instant.
func (w SLAWindow) PreviousPeriod(at time.Time) (start, end time.Time) {
	s, _ := w.Period(at)
	switch w {
	case SLAQuarterly:
		return w.Period(s.AddDate(0, -3, 0))
	case SLARolling30d:
		return w.Period(s)
	default:
		return w.Period(s.AddDate(0, -1, 0))
	}
}

// PeriodLabel names a period the way a reader needs it: unambiguously, and without
// having to subtract two timestamps.
func (w SLAWindow) PeriodLabel(start, end time.Time) string {
	start = start.UTC()
	end = end.UTC()
	switch w {
	case SLAQuarterly:
		return fmt.Sprintf("Q%d %d", (int(start.Month())-1)/3+1, start.Year())
	case SLARolling30d:
		return fmt.Sprintf("30 days to %s", end.Add(-time.Second).Format("2 Jan 2006"))
	default:
		return start.Format("January 2006")
	}
}

// ---------------------------------------------------------------------------
// Aggregation
// ---------------------------------------------------------------------------

// SLAAggregate is how many devices become one figure.
//
// Both of these are things real agreements say, and they are not interchangeable: an
// estate of a hundred devices where one was down all month is 99% under PerDevice and
// 99.99% under Fleet. Picking one silently would make the product wrong for half its
// users, so the objective states which it is and the page prints it next to the figure.
type SLAAggregate string

const (
	// SLAFleet weights by device-time: total time devices were up, over total time
	// they were countable. This is what "the network was 99.9% available" means, and
	// it is the default because it is what most agreements are about.
	//
	// Its weakness is stated in the reporting: one device down for a month inside a
	// large estate barely moves it. That is why the worst device is reported beside
	// the headline on every objective, whichever aggregate is in force.
	SLAFleet SLAAggregate = "fleet"
	// SLAPerDevice is met only if every device in scope met it, and its attainment is
	// the worst device's. This is what a per-site or per-circuit commitment means, and
	// it is the right choice when the scope is small and each member matters
	// individually.
	SLAPerDevice SLAAggregate = "per_device"
)

// SLAAggregates is the catalogue, default first.
var SLAAggregates = []SLAAggregate{SLAFleet, SLAPerDevice}

// Valid reports whether this is an aggregation the product knows how to compute.
func (a SLAAggregate) Valid() bool {
	return a == SLAFleet || a == SLAPerDevice
}

// Label is the aggregation as a person reads it.
func (a SLAAggregate) Label() string {
	if a == SLAPerDevice {
		return "Every device"
	}
	return "Whole estate"
}

// ---------------------------------------------------------------------------
// Compliance
// ---------------------------------------------------------------------------

// SLACompliance is the verdict on a period.
type SLACompliance string

const (
	// SLAMeeting is on target, with budget left.
	SLAMeeting SLACompliance = "meeting"
	// SLAAtRisk is on target now but will not be if nothing changes. See BurnRate: this
	// is the only state in the set that is a prediction, and it is the only one worth
	// having -- the other four can all be read off a finished period, and by then it is
	// too late to do anything about them.
	SLAAtRisk SLACompliance = "at_risk"
	// SLABreached means the budget is gone. For a closed period this is final; for an
	// open one it is already final, because a budget cannot be un-spent.
	SLABreached SLACompliance = "breached"
	// SLAUncertified means too little of the period was measured to turn the figure
	// into a verdict. The figure is still reported, and so is the coverage.
	SLAUncertified SLACompliance = "uncertified"
	// SLANoData means nothing in scope was measured at all, or nothing was in scope.
	SLANoData SLACompliance = "no_data"
)

// Label is the verdict as a person reads it.
func (c SLACompliance) Label() string {
	switch c {
	case SLAMeeting:
		return "Meeting"
	case SLAAtRisk:
		return "At risk"
	case SLABreached:
		return "Breached"
	case SLAUncertified:
		return "Not certified"
	case SLANoData:
		return "No data"
	}
	return string(c)
}

// Bad reports whether the verdict is one somebody has to do something about. Used to
// order the overview, because a page that lists objectives alphabetically buries the
// one that is on fire.
func (c SLACompliance) Bad() bool {
	return c == SLABreached || c == SLAAtRisk
}

// Rank orders verdicts worst-first for display. Breached before at-risk because it has
// already happened; uncertified above meeting because an objective nobody measured is a
// problem with the monitoring, and that is worth more attention than a healthy figure.
func (c SLACompliance) Rank() int {
	switch c {
	case SLABreached:
		return 0
	case SLAAtRisk:
		return 1
	case SLANoData:
		return 2
	case SLAUncertified:
		return 3
	case SLAMeeting:
		return 4
	}
	return 5
}

// ---------------------------------------------------------------------------
// The objective
// ---------------------------------------------------------------------------

// Bounds on an objective's target. Below 50% the arithmetic still works but the thing
// being described is not a service level, and above this ceiling the budget is smaller
// than the poll interval that measures it -- see TargetPlausible.
const (
	SLAMinTarget = 50.0
	SLAMaxTarget = 99.9999
	// SLAMinCoverage is the floor below which a coverage floor is itself meaningless.
	SLAMinCoverage = 0.0
	// SLADefaultCoverage is the default share of a period that must have been measured
	// before the product will turn a figure into a verdict. 95% of a month is still
	// thirty-six hours unwatched, which is generous; a stricter default would make the
	// feature's first impression on a new estate be a page full of "not certified".
	SLADefaultCoverage = 95.0
)

// SLAObjective is a commitment the product tracks continuously.
type SLAObjective struct {
	ID       int64  `json:"id"`
	TenantID int64  `json:"tenant_id"`
	Name     string `json:"name"`
	// Description is what the objective is for, in the words of whoever owns it --
	// typically a contract reference. Reports get read by people who were not in the
	// room when the number was chosen.
	Description string `json:"description,omitempty"`
	Enabled     bool   `json:"enabled"`

	Selector  Selector     `json:"selector"`
	Window    SLAWindow    `json:"window"`
	Aggregate SLAAggregate `json:"aggregate"`
	TargetPct float64      `json:"target_pct"`

	// ExcludeMaintenance and AttributeDependencies have the same meanings as the
	// availability report's options of the same names, and are deliberately the same
	// fields passed to the same computation.
	ExcludeMaintenance    bool `json:"exclude_maintenance"`
	AttributeDependencies bool `json:"attribute_dependencies"`

	// MinCoveragePct is the share of the period that must have been measured before
	// attainment becomes a verdict rather than a figure.
	MinCoveragePct float64 `json:"min_coverage_pct"`

	// ChannelID is where a breach, or a budget on course to be exhausted, is announced.
	// Optional: an objective with no channel is still evaluated and still shown, it
	// just waits to be looked at.
	ChannelID   *int64 `json:"channel_id,omitempty"`
	ChannelName string `json:"channel_name,omitempty"`

	// Current is the open period, joined for display so the catalogue can show the
	// figure that matters without a request per row.
	Current *SLAPeriod `json:"current,omitempty"`

	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
	CreatedBy string    `json:"created_by,omitempty"`
}

// Options renders the objective's exclusions as report options, so that an objective and
// an availability report over the same scope compute identically. This is the single
// point where the two subsystems are kept in step; everything else follows from it.
func (o SLAObjective) Options() ReportOptions {
	return ReportOptions{
		SLATarget:             o.TargetPct,
		ExcludeMaintenance:    o.ExcludeMaintenance,
		AttributeDependencies: o.AttributeDependencies,
	}
}

// BudgetFor is the unplanned downtime the target permits over a span.
//
// This is the whole arithmetic of an error budget: a 99.9% target over a 30-day month
// permits 0.1% of it, which is 43 minutes and 12 seconds. Stated as a duration because
// that is the form in which it gets spent.
func (o SLAObjective) BudgetFor(countable time.Duration) time.Duration {
	if countable <= 0 || o.TargetPct <= 0 || o.TargetPct >= 100 {
		return 0
	}
	// Rounded to the nearest second, and that is not cosmetic. 100-99.9 is not 0.1 in
	// binary floating point, so the direct multiplication yields 43m11.999999999s for
	// November -- which renders as "43m11s" and is a second short of what the contract
	// says. Truncation is also the wrong direction to be approximate in on a figure
	// somebody is held to.
	//
	// A second is well below the resolution of the measurement anyway: availability is
	// counted in whole poll cycles, so a budget quoted finer than a second is false
	// precision whichever way it is rounded.
	secs := math.Round(float64(countable) / float64(time.Second) * (100 - o.TargetPct) / 100)
	return time.Duration(secs) * time.Second
}

// TargetPlausible reports whether the target can be measured at the poll interval given,
// and says why not when it cannot.
//
// A 99.999% target over a month allows 26 seconds of downtime. Measured by a poll every
// 60 seconds, the smallest observable outage is 60 seconds -- so the objective can only
// ever read as "perfect" or "breached", with nothing in between, and the breach happens
// on the first missed poll. That is not a service level, it is a coin toss with a
// percentage sign, and a product that accepts the number without saying so is letting
// somebody promise a customer something it cannot even see.
//
// This refuses nothing. It returns the sentence the UI puts under the field, because the
// right answer to "five nines at a 60-second poll" is to tell the person what they just
// asked for, not to overrule them.
func (o SLAObjective) TargetPlausible(pollIntervalSec int) (ok bool, why string) {
	if pollIntervalSec <= 0 {
		pollIntervalSec = 60
	}
	start, end := o.Window.Period(time.Now().UTC())
	budget := o.BudgetFor(end.Sub(start))
	interval := time.Duration(pollIntervalSec) * time.Second
	if budget <= 0 {
		return true, ""
	}
	cycles := float64(budget) / float64(interval)
	switch {
	case cycles < 1:
		return false, fmt.Sprintf(
			"a %.4g%% target over a %s allows %s of downtime, which is less than one %ds poll cycle: "+
				"the first missed poll breaches it and nothing smaller can be seen at all",
			o.TargetPct, strings.ToLower(o.Window.Label()), ShortDuration(budget), pollIntervalSec)
	case cycles < 5:
		return false, fmt.Sprintf(
			"a %.4g%% target over a %s allows %s, which is only %.0f poll cycles at %ds: "+
				"the figure will jump in large steps and a single slow response can move it",
			o.TargetPct, strings.ToLower(o.Window.Label()), ShortDuration(budget), cycles, pollIntervalSec)
	}
	return true, ""
}

// Validate checks an objective before it is stored.
func (o *SLAObjective) Validate() error {
	o.Name = strings.TrimSpace(o.Name)
	o.Description = strings.TrimSpace(o.Description)
	if o.Name == "" {
		return fmt.Errorf("an objective needs a name")
	}
	if len(o.Name) > 120 {
		return fmt.Errorf("that name is too long")
	}
	if len(o.Description) > 2000 {
		return fmt.Errorf("that description is too long")
	}
	if o.Window == "" {
		o.Window = SLAMonthly
	}
	if !o.Window.Valid() {
		return fmt.Errorf("%q is not a window this product can measure", o.Window)
	}
	if o.Aggregate == "" {
		o.Aggregate = SLAFleet
	}
	if !o.Aggregate.Valid() {
		return fmt.Errorf("%q is not an aggregation this product can compute", o.Aggregate)
	}
	if o.TargetPct < SLAMinTarget || o.TargetPct > SLAMaxTarget {
		return fmt.Errorf("a target must be between %g%% and %g%%", SLAMinTarget, SLAMaxTarget)
	}
	if o.MinCoveragePct == 0 {
		o.MinCoveragePct = SLADefaultCoverage
	}
	if o.MinCoveragePct < SLAMinCoverage || o.MinCoveragePct > 100 {
		return fmt.Errorf("a coverage floor must be between %g%% and 100%%", SLAMinCoverage)
	}
	return nil
}

// DefaultObjective is a new objective as the product proposes it, and the defaults are
// opinionated for the same reasons the report's are: 99.9% because that is what the
// contracts say, maintenance excluded and upstream failures attributed because both are
// true statements about who failed, and a coverage floor because a figure from an
// estate nobody was watching is not a figure.
func DefaultObjective() SLAObjective {
	return SLAObjective{
		Enabled:               true,
		Window:                SLAMonthly,
		Aggregate:             SLAFleet,
		TargetPct:             99.9,
		ExcludeMaintenance:    true,
		AttributeDependencies: true,
		MinCoveragePct:        SLADefaultCoverage,
	}
}

// ---------------------------------------------------------------------------
// The period
// ---------------------------------------------------------------------------

// SLAPeriodState is whether a period can still change.
type SLAPeriodState string

const (
	// SLAOpen is a period still running. Its figures are to-date and will move.
	SLAOpen SLAPeriodState = "open"
	// SLAClosed is a period that has ended and been evaluated for the last time. Its
	// figures are evidence and are never recomputed -- see the migration header for
	// why that matters more than keeping them fresh.
	//
	// A rolling window's periods are written closed from the outset, which looks odd
	// and is correct: a rolling thirty days ends at the most recent midnight, so by the
	// time it is evaluated every one of its days has happened and been measured and its
	// figures cannot move. Each day produces one such row, and a chart of them is a
	// rolling attainment trend. The consequence is that a rolling objective never reads
	// "at risk" -- that verdict means "will breach before the period ends", and a window
	// that slides has no end to breach before.
	SLAClosed SLAPeriodState = "closed"
)

// SLAPeriod is one objective over one period: the figures, the budget, and the verdict.
type SLAPeriod struct {
	ID          int64 `json:"id"`
	TenantID    int64 `json:"tenant_id"`
	ObjectiveID int64 `json:"objective_id"`

	// The objective as it stood when this was computed, snapshotted rather than
	// joined. A period that says "met 99.9%" when the target has since been lowered to
	// 99% is not evidence of anything, and the whole value of a closed period is that
	// it is still true a year later.
	Name      string       `json:"name"`
	Window    SLAWindow    `json:"window"`
	Aggregate SLAAggregate `json:"aggregate"`
	TargetPct float64      `json:"target_pct"`

	PeriodStart time.Time      `json:"period_start"`
	PeriodEnd   time.Time      `json:"period_end"`
	State       SLAPeriodState `json:"state"`

	// AttainedPct is the availability achieved, under this objective's aggregation. Nil
	// when there was nothing to measure, which is not the same as zero and must never
	// be rendered as it.
	AttainedPct *float64 `json:"attained_pct"`
	// CoveragePct is how much of the period was actually measured.
	CoveragePct float64       `json:"coverage_pct"`
	Compliance  SLACompliance `json:"compliance"`

	// The budget, in seconds, all three derived from the same countable time so that
	// consumed + remaining is always the total.
	BudgetSec    int64 `json:"budget_sec"`
	ConsumedSec  int64 `json:"consumed_sec"`
	RemainingSec int64 `json:"remaining_sec"`

	// BurnRate is consumption against elapsed time, normalised so that 1.0 is exactly
	// on course to exhaust the budget at the period's end. Nil for a closed period,
	// where it would only restate the attainment, and for a period too young to
	// extrapolate from.
	BurnRate *float64 `json:"burn_rate,omitempty"`
	// ExhaustsAt is when the budget runs out at the current rate. Nil unless the rate
	// says it will, inside this period.
	ExhaustsAt *time.Time `json:"exhausts_at,omitempty"`

	// The downtime, split the same four ways the availability report splits it.
	DownSec        int64 `json:"down_sec"`
	DependencySec  int64 `json:"dependency_sec"`
	MaintenanceSec int64 `json:"maintenance_sec"`
	UnknownSec     int64 `json:"unknown_sec"`

	Devices         int `json:"devices"`
	DevicesMeasured int `json:"devices_measured"`
	DevicesMissing  int `json:"devices_missing"`
	Outages         int `json:"outages"`

	// WorstDevice and WorstPct name the device that did worst, whatever the
	// aggregation. Under Fleet this is the thing the headline hides; under PerDevice it
	// is the headline. Either way it is the first thing anybody asks.
	WorstDevice string   `json:"worst_device,omitempty"`
	WorstPct    *float64 `json:"worst_pct,omitempty"`

	// BreachedAt and RiskNotifiedAt exist so that an announcement happens once. A
	// breach that re-announces on every evaluation tick is a breach nobody reads.
	BreachedAt     *time.Time `json:"breached_at,omitempty"`
	RiskNotifiedAt *time.Time `json:"risk_notified_at,omitempty"`

	EvaluatedAt time.Time `json:"evaluated_at"`
	Note        string    `json:"note,omitempty"`
}

// Label names the period.
func (p SLAPeriod) Label() string { return p.Window.PeriodLabel(p.PeriodStart, p.PeriodEnd) }

// Budget durations, for renderers that would otherwise each divide by a thousand.
func (p SLAPeriod) Budget() time.Duration    { return time.Duration(p.BudgetSec) * time.Second }
func (p SLAPeriod) Consumed() time.Duration  { return time.Duration(p.ConsumedSec) * time.Second }
func (p SLAPeriod) Remaining() time.Duration { return time.Duration(p.RemainingSec) * time.Second }

// ConsumedPct is how much of the budget has been spent, which is the figure a bar on a
// page is drawn from. It can exceed 100: a breach by three times over is a different
// conversation from a breach by a minute, and clamping it would hide which one happened.
func (p SLAPeriod) ConsumedPct() float64 {
	if p.BudgetSec <= 0 {
		return 0
	}
	return float64(p.ConsumedSec) / float64(p.BudgetSec) * 100
}

// Elapsed is how much of the period has passed at an instant, as a fraction.
func (p SLAPeriod) Elapsed(now time.Time) float64 {
	total := p.PeriodEnd.Sub(p.PeriodStart)
	if total <= 0 {
		return 1
	}
	done := now.UTC().Sub(p.PeriodStart)
	switch {
	case done <= 0:
		return 0
	case done >= total:
		return 1
	}
	return float64(done) / float64(total)
}

// ---------------------------------------------------------------------------
// Device contributions
// ---------------------------------------------------------------------------

// SLADevicePeriod is one device's contribution to one period: which devices made the
// number what it is.
//
// A headline figure with no route from it to the devices that produced it is a figure
// that gets disputed and cannot be defended. The hostname is a snapshot rather than a
// join, and the device id is nullable, for the reason given in the migration: a device
// deleted from monitoring after a bad month must not take the evidence of that month
// with it, because that would make deleting a device a way to improve last quarter.
type SLADevicePeriod struct {
	ID       int64  `json:"id"`
	TenantID int64  `json:"tenant_id"`
	PeriodID int64  `json:"period_id"`
	DeviceID *int64 `json:"device_id,omitempty"`

	Hostname string `json:"hostname"`
	SiteName string `json:"site_name,omitempty"`
	Role     string `json:"role,omitempty"`

	// UpPct and Met are nil for a device that produced no measurements. A device nobody
	// polled did not fail its target and did not meet it, and rendering either as a
	// verdict is the specific dishonesty this subsystem exists to avoid.
	UpPct       *float64 `json:"up_pct"`
	CoveragePct float64  `json:"coverage_pct"`
	Met         *bool    `json:"met"`

	DownSec        int64 `json:"down_sec"`
	DependencySec  int64 `json:"dependency_sec"`
	MaintenanceSec int64 `json:"maintenance_sec"`
	UnknownSec     int64 `json:"unknown_sec"`

	Outages    int   `json:"outages"`
	LongestSec int64 `json:"longest_sec"`
	MTTRSec    int64 `json:"mttr_sec"`

	// RootCauses names the devices the correlation engine blamed instead of this one,
	// as they were named at the time.
	RootCauses string `json:"root_causes,omitempty"`
}

// ---------------------------------------------------------------------------
// Burn
// ---------------------------------------------------------------------------

// SLAMinElapsedForBurn is how much of a period must have passed before a burn rate is
// published. Extrapolating a month from its first hour is arithmetic, not prediction:
// one outage in the first two hours of a 30-day month reads as a burn rate of 360 and an
// exhaustion date in the afternoon, which would make the feature cry wolf on the 1st of
// every month and be ignored by the 3rd.
const SLAMinElapsedForBurn = 0.05

// BurnRate is budget consumed against period elapsed, normalised so 1.0 is exactly on
// course to exhaust at the end.
//
// Below 1 the budget outlasts the period. Above 1 it does not, and the multiple is how
// much too fast: 2.0 exhausts at the halfway point. This is the only figure in the
// subsystem that predicts, and it is deliberately the crudest possible prediction -- a
// straight line from what has been spent -- because every more sophisticated model would
// need a theory of when outages happen, and nobody has one that survives a backhoe.
func BurnRate(consumed, budget time.Duration, elapsed float64) (float64, bool) {
	if budget <= 0 || elapsed < SLAMinElapsedForBurn {
		return 0, false
	}
	if consumed <= 0 {
		return 0, true
	}
	rate := (float64(consumed) / float64(budget)) / elapsed
	if math.IsInf(rate, 0) || math.IsNaN(rate) {
		return 0, false
	}
	return rate, true
}

// ExhaustsAt projects when the budget runs out at the current rate, if it does so inside
// the period. Returns false when the budget outlasts the period, which is the answer
// most of the time and the one that must not be rendered as a date.
func ExhaustsAt(start, end time.Time, consumed, budget time.Duration, now time.Time) (time.Time, bool) {
	if budget <= 0 || consumed <= 0 {
		return time.Time{}, false
	}
	if consumed >= budget {
		// Already gone. The moment it happened is not recoverable from these figures --
		// it is in the outage intervals, not in their total -- so this reports the
		// period's own boundary rather than guessing, and the caller uses BreachedAt
		// for the time a breach was actually noticed.
		return time.Time{}, false
	}
	elapsed := now.UTC().Sub(start)
	if elapsed <= 0 {
		return time.Time{}, false
	}
	perSecond := float64(consumed) / elapsed.Seconds()
	if perSecond <= 0 {
		return time.Time{}, false
	}
	left := float64(budget-consumed) / perSecond
	at := now.UTC().Add(time.Duration(left) * time.Second)
	if at.After(end) {
		return time.Time{}, false
	}
	return at, true
}

// ---------------------------------------------------------------------------
// Rendering helpers
// ---------------------------------------------------------------------------

// ShortDuration renders a duration the way an error budget is talked about: the two
// largest units that matter and no more. 43m12s, 4h12m, 2d 6h.
//
// Seconds are dropped above an hour on purpose. A budget of "4h12m33s" invites the
// reader to believe the 33, which came from poll cycles and means nothing at that
// resolution.
func ShortDuration(d time.Duration) string {
	if d < 0 {
		return "-" + ShortDuration(-d)
	}
	switch {
	case d == 0:
		return "0s"
	case d < time.Minute:
		return fmt.Sprintf("%ds", int(d.Seconds()))
	case d < time.Hour:
		m := int(d.Minutes())
		s := int(d.Seconds()) % 60
		if s == 0 {
			return fmt.Sprintf("%dm", m)
		}
		return fmt.Sprintf("%dm%ds", m, s)
	case d < 24*time.Hour:
		h := int(d.Hours())
		m := int(d.Minutes()) % 60
		if m == 0 {
			return fmt.Sprintf("%dh", h)
		}
		return fmt.Sprintf("%dh%dm", h, m)
	default:
		days := int(d.Hours()) / 24
		h := int(d.Hours()) % 24
		if h == 0 {
			return fmt.Sprintf("%dd", days)
		}
		return fmt.Sprintf("%dd %dh", days, h)
	}
}

// NinesLabel describes a target the way engineers say it out loud, which is how it gets
// discussed in the room even though contracts are written in percentages.
func NinesLabel(target float64) string {
	switch {
	case target >= 99.9999:
		return "six nines"
	case target >= 99.999:
		return "five nines"
	case target >= 99.99:
		return "four nines"
	case target >= 99.9:
		return "three nines"
	case target >= 99:
		return "two nines"
	}
	return ""
}
