package reporting

import (
	"testing"
	"time"

	"github.com/pratapdalai/vantage-nms/internal/model"
)

// The claims this product makes about service level objectives, as tests.
//
// Every one of these is a figure that could be produced a more flattering way, and in
// most cases the more flattering way is what an incumbent does. They are grouped here so
// that anybody changing the arithmetic has to decide, explicitly, to stop making one of
// them.

// A 30-day November, which is the window every budget figure below is quoted against.
func november() (time.Time, time.Time) {
	start := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	return start, start.AddDate(0, 1, 0)
}

func objective() model.SLAObjective {
	o := model.DefaultObjective()
	o.ID = 1
	o.TenantID = 1
	o.Name = "core network"
	return o
}

// measured builds a device polled for every minute of the window, with the downtime
// given. Going through ComputeAvailability rather than filling an Availability literal
// means these tests exercise the same path the product does, including the exclusion
// arithmetic and the countable/up figures the aggregation divides.
func measured(id int64, host string, window Interval, down ...Interval) SLADevice {
	return polled(id, host, window, int64(window.Duration()/time.Minute), down...)
}

// polled builds a device that produced a given number of one-minute cycles over the
// window -- which is how a gap in the MONITORING is modelled, as opposed to a gap in the
// network. The distinction matters: a device whose window is short because the report
// asked for a short window was watched throughout, while a device with few cycles over a
// long window is one the product was not looking at.
func polled(id int64, host string, window Interval, cycles int64, down ...Interval) SLADevice {
	return SLADevice{
		Device: model.Device{ID: id, Hostname: host, PollIntervalSec: 60, Monitored: true},
		Avail: ComputeAvailability(AvailabilityInput{
			Device:          model.Device{ID: id, Hostname: host, PollIntervalSec: 60},
			Window:          window,
			PollIntervalSec: 60,
			SeenBuckets:     cycles,
			Outages:         down,
			Options:         model.ReportOptions{SLATarget: 99.9},
		}),
	}
}

// unmeasured builds a device that produced no samples at all.
func unmeasured(id int64, host string, window Interval) SLADevice {
	return SLADevice{
		Device: model.Device{ID: id, Hostname: host, PollIntervalSec: 60, Monitored: true},
		Avail: ComputeAvailability(AvailabilityInput{
			Device:          model.Device{ID: id, Hostname: host, PollIntervalSec: 60},
			Window:          window,
			PollIntervalSec: 60,
			SeenBuckets:     0,
			Options:         model.ReportOptions{SLATarget: 99.9},
		}),
	}
}

func slaSpan(start time.Time, fromMin, toMin int) Interval {
	return Interval{
		Start: start.Add(time.Duration(fromMin) * time.Minute),
		End:   start.Add(time.Duration(toMin) * time.Minute),
	}
}

// ---------------------------------------------------------------------------
// The budget
// ---------------------------------------------------------------------------

func TestThreeNinesOverAMonthIsFortyThreeMinutes(t *testing.T) {
	// The arithmetic everybody quotes and nobody checks. If this number is wrong then
	// every other figure in the subsystem is wrong in the same direction.
	start, end := november()
	o := objective()
	got := o.BudgetFor(end.Sub(start))
	want := 43*time.Minute + 12*time.Second
	if got != want {
		t.Errorf("budget = %s, want %s", got, want)
	}
	if s := model.ShortDuration(got); s != "43m12s" {
		t.Errorf("rendered as %q, want 43m12s", s)
	}
}

func TestConsumedAndRemainingAlwaysSumToTheBudget(t *testing.T) {
	// Stored as three columns rather than derived, so the invariant has to hold in the
	// write path rather than in a renderer. The breached case is the one that catches a
	// naive implementation: remaining clamps at zero while consumed keeps going, so the
	// sum only holds if the clamp is accounted for.
	start, end := november()
	window := Interval{Start: start, End: end}
	for _, down := range []int{0, 10, 43, 44, 500} {
		in := SLAInput{
			Objective: objective(), Start: start, End: end, Now: end,
			Devices: []SLADevice{measured(1, "a", window, slaSpan(start, 100, 100+down))},
		}
		p := ComputeSLA(in)
		if p.ConsumedSec < p.BudgetSec {
			if p.ConsumedSec+p.RemainingSec != p.BudgetSec {
				t.Errorf("down %dm: consumed %d + remaining %d != budget %d",
					down, p.ConsumedSec, p.RemainingSec, p.BudgetSec)
			}
		} else if p.RemainingSec != 0 {
			t.Errorf("down %dm: budget is spent but %d seconds reported remaining",
				down, p.RemainingSec)
		}
	}
}

func TestABudgetSpentIsABreachEvenWhenThePercentageRoundsWell(t *testing.T) {
	// 44 minutes against a 43m12s budget is 99.898%, which rounds to 99.9 at one decimal
	// place -- so a product comparing rounded percentages reports this month as met. The
	// budget comparison is in seconds and does not round, which is why it is the check
	// that decides.
	start, end := november()
	window := Interval{Start: start, End: end}
	p := ComputeSLA(SLAInput{
		Objective: objective(), Start: start, End: end, Now: end,
		Devices: []SLADevice{measured(1, "a", window, slaSpan(start, 100, 144))},
	})
	if p.Compliance != model.SLABreached {
		t.Fatalf("compliance = %s, want breached (attained %v against 99.9)",
			p.Compliance, p.AttainedPct)
	}
	if p.RemainingSec != 0 {
		t.Errorf("remaining = %d, want 0", p.RemainingSec)
	}
}

// ---------------------------------------------------------------------------
// Aggregation
// ---------------------------------------------------------------------------

func TestFleetAndPerDeviceDisagreeAndBothAreReportedHonestly(t *testing.T) {
	// The case that makes the aggregation worth storing per objective: one device down
	// all month inside a ten-device estate. Fleet weighting calls that 90% of one
	// device, which is 99% of the estate; a per-device commitment calls it a failure.
	// Neither is wrong, and a product that silently picked one would be wrong for half
	// its users.
	start, end := november()
	window := Interval{Start: start, End: end}

	devices := []SLADevice{measured(1, "bad", window, Interval{Start: start, End: end})}
	for i := int64(2); i <= 10; i++ {
		devices = append(devices, measured(i, "good", window))
	}

	fleet := ComputeSLA(SLAInput{
		Objective: objective(), Start: start, End: end, Now: end, Devices: devices,
	})
	if fleet.AttainedPct == nil || *fleet.AttainedPct < 89 || *fleet.AttainedPct > 91 {
		t.Errorf("fleet attainment = %v, want about 90%%", fleet.AttainedPct)
	}

	o := objective()
	o.Aggregate = model.SLAPerDevice
	perDevice := ComputeSLA(SLAInput{
		Objective: o, Start: start, End: end, Now: end, Devices: devices,
	})
	if perDevice.AttainedPct == nil || *perDevice.AttainedPct > 1 {
		t.Errorf("per-device attainment = %v, want the worst device's 0%%", perDevice.AttainedPct)
	}
	if perDevice.Compliance != model.SLABreached {
		t.Errorf("per-device compliance = %s, want breached", perDevice.Compliance)
	}

	// Whichever aggregation is in force, the worst device is named. Under fleet
	// weighting that is the whole point: the headline hides it.
	if fleet.WorstDevice != "bad" {
		t.Errorf("fleet worst device = %q, want bad", fleet.WorstDevice)
	}
}

func TestAPerDeviceBudgetIsOneDevicesWorthNotTheEstates(t *testing.T) {
	// If a per-device objective were given the fleet's countable time, its budget would
	// be ten times too large and nine devices could fail inside it. The budget has to
	// match the thing being promised.
	start, end := november()
	window := Interval{Start: start, End: end}
	devices := []SLADevice{}
	for i := int64(1); i <= 10; i++ {
		devices = append(devices, measured(i, "d", window))
	}

	o := objective()
	o.Aggregate = model.SLAPerDevice
	p := ComputeSLA(SLAInput{Objective: o, Start: start, End: end, Now: end, Devices: devices})

	want := int64((43*time.Minute + 12*time.Second).Seconds())
	if p.BudgetSec < want-60 || p.BudgetSec > want+60 {
		t.Errorf("per-device budget = %ds, want about %ds (one device's worth)",
			p.BudgetSec, want)
	}
}

// ---------------------------------------------------------------------------
// Honesty about what was not measured
// ---------------------------------------------------------------------------

func TestAnEstateNobodyWatchedIsNotCertified(t *testing.T) {
	// The failure this is here to prevent: the collector is down for most of the month,
	// the few samples that exist are all healthy, and the product reports a perfect
	// month for an estate it was not looking at. The figure is still computed and still
	// shown -- what is withheld is the verdict.
	start, end := november()
	window := Interval{Start: start, End: end}
	// Two days of poll cycles across a thirty-day month: the window is the month, and
	// 28 days of it produced nothing at all.
	p := ComputeSLA(SLAInput{
		Objective: objective(), Start: start, End: end, Now: end,
		Devices: []SLADevice{polled(1, "a", window, 2*24*60)},
	})
	if p.Compliance != model.SLAUncertified {
		t.Fatalf("compliance = %s, want uncertified", p.Compliance)
	}
	if p.AttainedPct == nil {
		t.Error("the figure should still be reported, not withheld")
	}
	if p.Note == "" {
		t.Error("an uncertified period must say why")
	}
}

func TestAnEstateNobodyWatchedIsNotDeclaredInBreachEither(t *testing.T) {
	// The coverage check comes before the breach check deliberately. Declaring a
	// contractual failure off evidence the product does not have is the more expensive
	// of the two mistakes, and it is the one that gets argued about in a review.
	start, end := november()
	window := Interval{Start: start, End: end}
	day := Interval{Start: start, End: start.Add(24 * time.Hour)}
	p := ComputeSLA(SLAInput{
		Objective: objective(), Start: start, End: end, Now: end,
		// One day of cycles in a thirty-day month, and down for all of it.
		Devices: []SLADevice{polled(1, "a", window, 24*60, day)},
	})
	if p.Compliance != model.SLAUncertified {
		t.Errorf("compliance = %s, want uncertified rather than breached", p.Compliance)
	}
}

func TestNoDevicesMeansNoDataNotAPerfectScore(t *testing.T) {
	start, end := november()
	p := ComputeSLA(SLAInput{Objective: objective(), Start: start, End: end, Now: end})
	if p.Compliance != model.SLANoData {
		t.Errorf("compliance = %s, want no_data", p.Compliance)
	}
	if p.AttainedPct != nil {
		t.Errorf("attainment = %v, want nil: an empty scope has no availability", *p.AttainedPct)
	}
	if p.Note == "" {
		t.Error("an objective that matched nothing must say so")
	}
}

func TestDevicesWithNoSamplesAreCountedAndNamedRatherThanDropped(t *testing.T) {
	// Dropping them would raise the figure, which is the direction a product must never
	// be approximate in. They are excluded from the percentage -- there is nothing to
	// include -- but the count is reported and a note says so.
	start, end := november()
	window := Interval{Start: start, End: end}
	p := ComputeSLA(SLAInput{
		Objective: objective(), Start: start, End: end, Now: end,
		Devices: []SLADevice{
			measured(1, "a", window),
			measured(2, "b", window),
			unmeasured(3, "c", window),
		},
	})
	if p.Devices != 3 || p.DevicesMeasured != 2 || p.DevicesMissing != 1 {
		t.Errorf("devices=%d measured=%d missing=%d, want 3/2/1",
			p.Devices, p.DevicesMeasured, p.DevicesMissing)
	}
	if p.Note == "" {
		t.Error("a healthy period with an unmeasured device must still say so")
	}
}

func TestAPerDeviceObjectiveCannotBeCertifiedWithAnUnmeasuredDevice(t *testing.T) {
	// "Every device met it" is not a statement that can be made about a device nobody
	// polled. Under fleet weighting the same estate is certifiable, because the claim
	// there is about the time that was measured.
	start, end := november()
	window := Interval{Start: start, End: end}
	devices := []SLADevice{measured(1, "a", window), unmeasured(2, "b", window)}

	o := objective()
	o.Aggregate = model.SLAPerDevice
	o.MinCoveragePct = 40 // so that coverage is not what fails it
	p := ComputeSLA(SLAInput{Objective: o, Start: start, End: end, Now: end, Devices: devices})
	if p.Compliance != model.SLAUncertified {
		t.Errorf("per-device compliance = %s, want uncertified", p.Compliance)
	}
}

// ---------------------------------------------------------------------------
// Burn
// ---------------------------------------------------------------------------

func TestABurnRateOfOneIsExactlyOnCourse(t *testing.T) {
	// The normalisation that makes the number readable: 1.0 means the budget runs out
	// precisely as the period ends, whatever the period or the target. Without it the
	// figure is a ratio nobody can calibrate against.
	budget := 43*time.Minute + 12*time.Second
	rate, ok := model.BurnRate(budget/2, budget, 0.5)
	if !ok {
		t.Fatal("no rate returned halfway through a period")
	}
	if rate < 0.99 || rate > 1.01 {
		t.Errorf("burn rate = %v, want 1.0", rate)
	}
}

func TestNoBurnRateIsPublishedFromTheFirstHourOfAMonth(t *testing.T) {
	// One outage in the first two hours of a 30-day month extrapolates to a burn rate in
	// the hundreds and an exhaustion date the same afternoon. Publishing that would have
	// the product cry wolf on the 1st of every month and be ignored by the 3rd.
	budget := 43 * time.Minute
	if _, ok := model.BurnRate(10*time.Minute, budget, 0.002); ok {
		t.Error("a rate was published from 0.2% of a period")
	}
	if _, ok := model.BurnRate(10*time.Minute, budget, model.SLAMinElapsedForBurn); !ok {
		t.Error("no rate published at the threshold, which should be inclusive")
	}
}

func TestAtRiskRequiresTimeLeftToAct(t *testing.T) {
	// At-risk is the only verdict that is a prediction, and the only one worth having:
	// the other four can be read off a finished period. A period that has ended cannot
	// be at risk -- whatever happened, happened.
	start, end := november()
	window := Interval{Start: start, End: end}
	halfway := start.Add(15 * 24 * time.Hour)

	// 30 minutes gone of a 43m12s budget, halfway through: on course to overspend.
	open := ComputeSLA(SLAInput{
		Objective: objective(), Start: start, End: end, Now: halfway, MeasureEnd: halfway,
		Devices: []SLADevice{measured(1, "a", Interval{Start: start, End: halfway}, slaSpan(start, 60, 90))},
	})
	if open.Compliance != model.SLAAtRisk {
		t.Errorf("compliance = %s, want at_risk (burn %v)", open.Compliance, open.BurnRate)
	}
	if open.ExhaustsAt == nil {
		t.Error("an at-risk period should say when the budget runs out")
	} else if open.ExhaustsAt.After(end) {
		t.Error("the projected exhaustion is after the period ends, which is not at risk")
	}

	closed := ComputeSLA(SLAInput{
		Objective: objective(), Start: start, End: end, Now: end,
		Devices: []SLADevice{measured(1, "a", window, slaSpan(start, 60, 90))},
	})
	if closed.Compliance != model.SLAMeeting {
		t.Errorf("a finished period that met its target reads %s, want meeting", closed.Compliance)
	}
}

func TestNoExhaustionDateWhenTheBudgetOutlastsThePeriod(t *testing.T) {
	// Which is the answer most of the time, and the one that must never be rendered as a
	// date: a page that always shows an exhaustion date is a page where the date means
	// nothing.
	start, end := november()
	halfway := start.Add(15 * 24 * time.Hour)
	if _, ok := model.ExhaustsAt(start, end, 1*time.Minute, 43*time.Minute, halfway); ok {
		t.Error("an exhaustion date was projected for a budget spending at 1/20th of pace")
	}
}

func TestAnOpenPeriodIsNotJudgedOnAPartPeriodPercentage(t *testing.T) {
	// The bug this is here to prevent, found by TestAtRiskRequiresTimeLeftToAct before
	// the attainment check was confined to complete periods.
	//
	// Thirty minutes of downtime in the first fortnight of November is 99.861% OF THAT
	// FORTNIGHT, which is under a 99.9% target -- so comparing it with the target
	// declares a breach on the 15th. But only 30 of the month's 43 minutes have been
	// spent, and the month is not lost. Mid-period, the budget is the only meaningful
	// test, because the budget is stated over the whole period and spending is
	// cumulative.
	start, end := november()
	halfway := start.Add(15 * 24 * time.Hour)
	p := ComputeSLA(SLAInput{
		Objective: objective(), Start: start, End: end, Now: halfway, MeasureEnd: halfway,
		Devices: []SLADevice{
			measured(1, "a", Interval{Start: start, End: halfway}, slaSpan(start, 60, 90)),
		},
	})
	if p.Compliance == model.SLABreached {
		t.Errorf("an open period with %ds of a %ds budget spent was declared breached",
			p.ConsumedSec, p.BudgetSec)
	}
	if p.ConsumedSec >= p.BudgetSec {
		t.Errorf("consumed %ds of a %ds budget: the fixture no longer tests what it claims",
			p.ConsumedSec, p.BudgetSec)
	}
}

func TestCoverageIsMeasuredAgainstThePeriodSoFar(t *testing.T) {
	// Also a bug that was here: dividing by the whole period understates a gap in the
	// monitoring. One day unwatched out of the fifteen that have happened is 93.3%
	// coverage; against a thirty-day denominator the same gap reads as 96.7%, which is
	// flattering in exactly the direction this subsystem exists to refuse.
	start, end := november()
	halfway := start.Add(15 * 24 * time.Hour)
	p := ComputeSLA(SLAInput{
		Objective: objective(), Start: start, End: end, Now: halfway, MeasureEnd: halfway,
		Devices: []SLADevice{
			// Fourteen days of cycles in the fifteen days that have elapsed.
			polled(1, "a", Interval{Start: start, End: halfway}, 14*24*60),
		},
	})
	if p.CoveragePct < 92 || p.CoveragePct > 94 {
		t.Errorf("coverage = %v%%, want about 93.3%% (14 of 15 elapsed days)", p.CoveragePct)
	}
}

func TestAFullyWatchedOpenPeriodIsNotPenalisedForTheFutureItHasNotReached(t *testing.T) {
	// The other half of the same decision. If coverage divided by the whole period, an
	// objective watched perfectly for the first two days of a month would read 6.7% and
	// be reported as not certified -- so every objective would spend most of its life
	// in that state, and a safeguard that fires constantly is a safeguard somebody
	// turns off.
	start, end := november()
	twoDaysIn := start.Add(48 * time.Hour)
	p := ComputeSLA(SLAInput{
		Objective: objective(), Start: start, End: end, Now: twoDaysIn, MeasureEnd: twoDaysIn,
		Devices: []SLADevice{
			measured(1, "a", Interval{Start: start, End: twoDaysIn}),
		},
	})
	if p.CoveragePct < 99 {
		t.Errorf("coverage = %v%%, want 100%%: every elapsed minute was measured", p.CoveragePct)
	}
	if p.Compliance != model.SLAMeeting {
		t.Errorf("compliance = %s, want meeting", p.Compliance)
	}
}

func TestTheBudgetDoesNotGrowThroughThePeriod(t *testing.T) {
	// A budget pro-rated to elapsed time would make the burn rate meaningless: consumed
	// against budget would already be normalised by elapsed time, and normalising it a
	// second time would always produce 1.0. The whole allowance is handed over on the
	// 1st.
	start, end := november()
	var budgets []int64
	for _, days := range []int{2, 15, 30} {
		at := start.Add(time.Duration(days) * 24 * time.Hour)
		if at.After(end) {
			at = end
		}
		p := ComputeSLA(SLAInput{
			Objective: objective(), Start: start, End: end, Now: at, MeasureEnd: at,
			Devices: []SLADevice{measured(1, "a", Interval{Start: start, End: at})},
		})
		budgets = append(budgets, p.BudgetSec)
	}
	for i := 1; i < len(budgets); i++ {
		if budgets[i] != budgets[0] {
			t.Errorf("budget changed through the period: %v", budgets)
			break
		}
	}
}

func TestDeclaringMaintenanceDoesNotCostUnplannedAllowance(t *testing.T) {
	// The perverse incentive the budget basis avoids. If exclusions shrank the budget,
	// taking a four-hour maintenance window would quietly reduce the unplanned downtime
	// allowed for the rest of the month -- so the product would charge an operator for
	// doing the planning it asks them to do.
	start, end := november()
	window := Interval{Start: start, End: end}
	plain := ComputeSLA(SLAInput{
		Objective: objective(), Start: start, End: end, Now: end,
		Devices: []SLADevice{measured(1, "a", window)},
	})

	maint := Interval{Start: start.Add(24 * time.Hour), End: start.Add(28 * time.Hour)}
	withWork := SLADevice{
		Device: model.Device{ID: 1, Hostname: "a", PollIntervalSec: 60, Monitored: true},
		Avail: ComputeAvailability(AvailabilityInput{
			Device:          model.Device{ID: 1, Hostname: "a", PollIntervalSec: 60},
			Window:          window,
			PollIntervalSec: 60,
			SeenBuckets:     int64(window.Duration() / time.Minute),
			Outages:         []Interval{maint},
			Maintenance:     []Interval{maint},
			Options:         model.ReportOptions{SLATarget: 99.9, ExcludeMaintenance: true},
		}),
	}
	planned := ComputeSLA(SLAInput{
		Objective: objective(), Start: start, End: end, Now: end,
		Devices: []SLADevice{withWork},
	})

	if planned.BudgetSec != plain.BudgetSec {
		t.Errorf("budget fell from %ds to %ds after four hours of declared work",
			plain.BudgetSec, planned.BudgetSec)
	}
	if planned.ConsumedSec != 0 {
		t.Errorf("declared maintenance spent %ds of the unplanned budget", planned.ConsumedSec)
	}
	if planned.MaintenanceSec == 0 {
		t.Error("the planned time should still be reported, not silently dropped")
	}
	if planned.Compliance != model.SLAMeeting {
		t.Errorf("compliance = %s, want meeting", planned.Compliance)
	}
}

// ---------------------------------------------------------------------------
// Windows
// ---------------------------------------------------------------------------

func TestConsecutivePeriodsTileExactly(t *testing.T) {
	// The end is exclusive so that no second is counted twice and none is missed. Two
	// months whose figures cannot be added up are two months nobody can report on
	// together.
	at := time.Date(2026, 11, 14, 9, 30, 0, 0, time.UTC)
	for _, wd := range []model.SLAWindow{model.SLAMonthly, model.SLAQuarterly} {
		start, end := wd.Period(at)
		prevStart, prevEnd := wd.PreviousPeriod(at)
		if !prevEnd.Equal(start) {
			t.Errorf("%s: previous ends %s but current starts %s", wd, prevEnd, start)
		}
		if !prevStart.Before(prevEnd) || !start.Before(end) {
			t.Errorf("%s: a period must have positive length", wd)
		}
	}
}

func TestARollingWindowEndsAtMidnightNotAtTheMomentItIsAsked(t *testing.T) {
	// So that consecutive evaluations describe the same shaped window rather than one
	// that grows by however late the evaluator was, and so "the last 30 days" means
	// thirty complete days.
	at := time.Date(2026, 11, 14, 9, 30, 0, 0, time.UTC)
	start, end := model.SLARolling30d.Period(at)
	if end.Hour() != 0 || end.Minute() != 0 || end.Second() != 0 {
		t.Errorf("rolling window ends at %s, want a midnight", end)
	}
	if d := end.Sub(start); d != 30*24*time.Hour {
		t.Errorf("rolling window is %s, want 720h", d)
	}
}

func TestQuarterlyPeriodsAreNamedTheWayPeopleSayThem(t *testing.T) {
	at := time.Date(2026, 11, 14, 0, 0, 0, 0, time.UTC)
	start, end := model.SLAQuarterly.Period(at)
	if got := model.SLAQuarterly.PeriodLabel(start, end); got != "Q4 2026" {
		t.Errorf("label = %q, want Q4 2026", got)
	}
	if start.Month() != time.October {
		t.Errorf("Q4 starts in %s, want October", start.Month())
	}
}

// ---------------------------------------------------------------------------
// Refusing to promise what cannot be measured
// ---------------------------------------------------------------------------

func TestFiveNinesAtAMinutePollIsReportedAsUnmeasurable(t *testing.T) {
	// 99.999% over a month allows 26 seconds. Polled every 60 seconds the smallest
	// observable outage is 60 seconds, so the objective can only ever read perfect or
	// breached and the breach lands on the first missed poll. That is not a service
	// level; it is a coin toss with a percentage sign, and a product that takes the
	// number without saying so lets somebody promise a customer something it cannot see.
	o := objective()
	o.TargetPct = 99.999
	ok, why := o.TargetPlausible(60)
	if ok {
		t.Fatal("five nines at a 60s poll was accepted without comment")
	}
	if why == "" {
		t.Error("the refusal must explain itself; it is shown under the field")
	}

	// And the same target is fine where the measurement can see it.
	o.TargetPct = 99.9
	if ok, why := o.TargetPlausible(60); !ok {
		t.Errorf("three nines at 60s was questioned: %s", why)
	}
}

func TestAnImplausibleTargetIsNotRefusedOnlyExplained(t *testing.T) {
	// The right answer to "five nines at a 60-second poll" is to tell the person what
	// they have asked for, not to overrule them. They may be about to shorten the poll
	// interval, and a product that will not let them type the number first is a product
	// they cannot configure in the order they think.
	o := objective()
	o.TargetPct = 99.999
	if err := o.Validate(); err != nil {
		t.Errorf("validate refused an implausible but legal target: %v", err)
	}
}

// ---------------------------------------------------------------------------
// Device rows
// ---------------------------------------------------------------------------

func TestDeviceRowsLeadWithWhatNobodyMeasured(t *testing.T) {
	// A page whose first rows are the devices nobody was watching is a page that gets
	// acted on. Unmeasured ahead of worst, worst ahead of best.
	start, end := november()
	window := Interval{Start: start, End: end}
	in := SLAInput{
		Objective: objective(), Start: start, End: end, Now: end,
		Devices: []SLADevice{
			measured(1, "healthy", window),
			measured(2, "poorly", window, slaSpan(start, 0, 600)),
			unmeasured(3, "silent", window),
		},
	}
	rows := SLADeviceRows(in, 0)
	if len(rows) != 3 {
		t.Fatalf("got %d rows, want 3", len(rows))
	}
	if rows[0].Hostname != "silent" || rows[0].UpPct != nil {
		t.Errorf("first row is %q, want the unmeasured device", rows[0].Hostname)
	}
	if rows[1].Hostname != "poorly" || rows[2].Hostname != "healthy" {
		t.Errorf("order is %q then %q, want poorly then healthy",
			rows[1].Hostname, rows[2].Hostname)
	}
	if rows[1].Met == nil || *rows[1].Met {
		t.Error("a device 10 hours down should not be marked as having met three nines")
	}
	if rows[0].Met != nil {
		t.Error("an unmeasured device neither met nor missed the target")
	}
}

func TestDeviceRowsAreCappedWorstFirst(t *testing.T) {
	// An objective over four thousand devices does not need four thousand rows per
	// period to answer the only question anybody asks of them, and the cap keeps the
	// worst -- which is the half that answers it.
	start, end := november()
	window := Interval{Start: start, End: end}
	in := SLAInput{Objective: objective(), Start: start, End: end, Now: end}
	for i := int64(1); i <= 20; i++ {
		in.Devices = append(in.Devices, measured(i, "d", window, slaSpan(start, 0, int(i))))
	}
	rows := SLADeviceRows(in, 5)
	if len(rows) != 5 {
		t.Fatalf("got %d rows, want 5", len(rows))
	}
	for i := 1; i < len(rows); i++ {
		if *rows[i-1].UpPct > *rows[i].UpPct {
			t.Errorf("row %d (%v) is better than row %d (%v): not worst-first",
				i-1, *rows[i-1].UpPct, i, *rows[i].UpPct)
		}
	}
}

// ---------------------------------------------------------------------------
// Rendering
// ---------------------------------------------------------------------------

func TestADurationIsRenderedTheWayABudgetIsTalkedAbout(t *testing.T) {
	// Seconds are dropped above an hour on purpose: a budget of "4h12m33s" invites the
	// reader to believe the 33, which came from poll cycles and means nothing at that
	// resolution.
	cases := []struct {
		in   time.Duration
		want string
	}{
		{0, "0s"},
		{45 * time.Second, "45s"},
		{43*time.Minute + 12*time.Second, "43m12s"},
		{90 * time.Minute, "1h30m"},
		{2 * time.Hour, "2h"},
		{4*time.Hour + 12*time.Minute + 33*time.Second, "4h12m"},
		{50 * time.Hour, "2d 2h"},
		{48 * time.Hour, "2d"},
	}
	for _, c := range cases {
		if got := model.ShortDuration(c.in); got != c.want {
			t.Errorf("ShortDuration(%s) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestConsumedPctIsAllowedToExceedOneHundred(t *testing.T) {
	// A breach by three times over is a different conversation from a breach by a
	// minute, and clamping the bar at 100% would hide which one happened.
	p := model.SLAPeriod{BudgetSec: 100, ConsumedSec: 300}
	if got := p.ConsumedPct(); got != 300 {
		t.Errorf("consumed = %v%%, want 300", got)
	}
}
