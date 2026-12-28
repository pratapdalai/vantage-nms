package reporting

import (
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/pratapdalai/vantage-nms/internal/model"
)

// Turning many devices' availability into one objective's verdict.
//
// This lives in the reporting package, beside ComputeAvailability rather than in a
// package of its own, and that is the single most important structural decision in the
// SLA subsystem. An objective and an availability report over the same scope, window and
// exclusions must produce the same number, because the first thing anybody does when the
// SLA page says 99.87% is open the availability report to see which devices caused it --
// and if the two figures differ by even a hundredth, neither is trusted again. Sharing
// the package makes them share the computation; separating them would make agreement a
// thing somebody has to maintain.
//
// What is added here is only the aggregation and the budget arithmetic: how a hundred
// per-device figures become one, and what that one figure means in minutes.

// SLADevice is one device's contribution to an objective.
type SLADevice struct {
	Device   model.Device
	SiteName string
	Avail    Availability
}

// Met reports whether this device cleared the target. Nil when there was nothing to
// measure, which is not "failed" and must not be counted as either.
func (d SLADevice) Met(target float64) *bool {
	if d.Avail.NoData {
		return nil
	}
	met := d.Avail.UpPct >= target
	return &met
}

// SLAInput is everything needed to evaluate one objective over one period.
type SLAInput struct {
	Objective model.SLAObjective
	Start     time.Time
	End       time.Time
	// Now is when the evaluation is happening, which decides how much of the period has
	// elapsed and therefore whether a burn rate can honestly be published. Passed in
	// rather than read from the clock so that the arithmetic is testable.
	Now time.Time
	// MeasureEnd is the end of the window the per-device figures were actually computed
	// over, which for an open period is "now" rather than the period's end.
	//
	// It has to be stated rather than inferred, because Availability.Unmeasured is
	// relative to whatever window ComputeAvailability was given, and the coverage figure
	// divides by it. Taking the period's full length as the denominator instead would
	// mean that halfway through a month with one day unwatched, coverage read 96.7% --
	// 29 days of 30 -- when the honest figure is 14 of the 15 days that have happened,
	// which is 93.3%. Understating a gap in the monitoring is the one direction this
	// subsystem must never round in.
	//
	// Zero means the period is complete and End is the measurement end.
	MeasureEnd time.Time
	Devices    []SLADevice
}

// measuredWindow is the span the per-device figures cover.
func (in SLAInput) measuredWindow() time.Duration {
	end := in.MeasureEnd
	if end.IsZero() || end.After(in.End) {
		end = in.End
	}
	d := end.Sub(in.Start)
	if d < 0 {
		return 0
	}
	return d
}

// complete reports whether the whole period has been measured, which is what makes an
// attainment-against-target comparison meaningful. See verdict.
func (in SLAInput) complete() bool {
	return in.measuredWindow() >= in.End.Sub(in.Start)
}

// ComputeSLA turns one objective's measurements into one period's figures and verdict.
//
// The order of the decisions matters and is not arbitrary:
//
//  1. Nothing in scope, or nothing measured at all, is NoData. Not 0%, not 100%.
//  2. Too little of the period measured is Uncertified: the figure is computed and
//     reported, but no verdict is passed on it.
//  3. Budget spent is Breached, and that is checked before the attainment comparison
//     because they are the same statement and the budget is the one in minutes.
//  4. On target but burning too fast is AtRisk -- the only prediction in the set, and
//     the only verdict that leaves time to act.
//  5. Otherwise Meeting.
func ComputeSLA(in SLAInput) model.SLAPeriod {
	obj := in.Objective
	p := model.SLAPeriod{
		ObjectiveID: obj.ID,
		TenantID:    obj.TenantID,
		Name:        obj.Name,
		Window:      obj.Window,
		Aggregate:   obj.Aggregate,
		TargetPct:   obj.TargetPct,
		PeriodStart: in.Start,
		PeriodEnd:   in.End,
		State:       model.SLAOpen,
		Compliance:  model.SLANoData,
		EvaluatedAt: in.Now,
		Devices:     len(in.Devices),
	}

	window := in.measuredWindow()
	if window <= 0 || len(in.Devices) == 0 {
		if len(in.Devices) == 0 {
			p.Note = "nothing in scope: the objective's selector matched no devices"
		}
		return p
	}

	// The four-way split of downtime, summed across the estate, and the coverage. These
	// are reported whatever the verdict turns out to be, because the denominator has to
	// travel with the number.
	var (
		totalCountable time.Duration
		totalUp        time.Duration
		measuredWindow time.Duration
		worstPct       = 101.0
		worstName      string
		perDeviceMet   = true
		anyMeasured    bool
	)
	for _, d := range in.Devices {
		a := d.Avail
		p.DownSec += int64(a.OwnDown.Seconds())
		p.DependencySec += int64(a.Dependency.Seconds())
		p.MaintenanceSec += int64(a.Maintenance.Seconds())
		p.UnknownSec += int64(a.Unmeasured.Seconds())
		p.Outages += a.Outages

		if a.NoData {
			p.DevicesMissing++
			// A device with no measurements cannot be said to have met anything, so a
			// per-device objective cannot be certified while one exists. It is not
			// counted as a failure either -- that is what Uncertified is for.
			perDeviceMet = false
			continue
		}
		anyMeasured = true
		p.DevicesMeasured++
		totalCountable += a.Countable
		totalUp += a.UpFor
		measuredWindow += window - a.Unmeasured

		if a.UpPct < worstPct {
			worstPct = a.UpPct
			worstName = d.Device.Hostname
		}
		if a.UpPct < obj.TargetPct {
			perDeviceMet = false
		}
	}

	// Coverage is the share of all device-time that was actually measured: an estate of
	// ten devices over a 30-day month is 300 device-days of possible observation, and
	// coverage says how much of that the product actually looked at. Averaging the
	// per-device coverage percentages would weight a device that was deleted mid-month
	// the same as one watched throughout, and this figure exists precisely to notice
	// that kind of gap.
	//
	// The denominator is the period SO FAR, not the whole period: the rest of an open
	// month has not gone unmeasured, it has not happened. Dividing by the full length
	// would have every objective read "not certified" for most of its life, which is how
	// a safeguard gets switched off.
	possible := window * time.Duration(len(in.Devices))
	if possible > 0 {
		p.CoveragePct = round(pct(measuredWindow, possible), 2)
	}

	if worstName != "" {
		w := round(worstPct, 4)
		p.WorstDevice = worstName
		p.WorstPct = &w
	}

	if !anyMeasured {
		p.Note = "no device in scope produced a single poll in this period"
		return p
	}

	// The headline, under whichever aggregation the objective declares.
	var attained float64
	switch obj.Aggregate {
	case model.SLAPerDevice:
		// The worst device IS the figure. Any other choice would let a page report
		// "met" for an objective that says every device must meet it.
		attained = worstPct
	default:
		attained = pct(totalUp, totalCountable)
	}
	attained = round(attained, 4)
	p.AttainedPct = &attained

	// The budget, in minutes, which is the form it gets spent and planned in.
	//
	// Two decisions are compressed into these four lines.
	//
	// THE BASIS IS THE WHOLE PERIOD, not the part of it that has elapsed. A budget that
	// grew through the month would make the burn rate meaningless -- consumed against
	// budget would then already be normalised by elapsed time, and normalising it again
	// would always yield 1.0. The point of a budget is that you are handed all of it on
	// the 1st and can see it going.
	//
	// EXCLUSIONS DO NOT SHRINK IT. Declared maintenance and upstream attribution move
	// downtime out of the numerator; they do not reduce the allowance. "You have 43
	// minutes of unplanned downtime this month, and planned work does not eat into it"
	// is both the simpler sentence and the one without a perverse incentive: the
	// alternative makes a four-hour maintenance window quietly reduce the budget, so
	// taking planned work costs you unplanned allowance.
	//
	// The consequence is that the budget test and the attainment test can disagree at
	// the margin on a period with a lot of maintenance in it -- the budget will be
	// fractionally the more generous of the two. Both are applied and the stricter
	// governs, which is why a breach is sometimes recorded with no "exceeded by" figure.
	basis := in.End.Sub(in.Start)
	if obj.Aggregate != model.SLAPerDevice {
		// Fleet weighting: ten devices have ten times as many chances to be down, so
		// they get ten devices' worth of allowance. Measured devices rather than devices
		// in scope, because an unmeasured device contributes no downtime either and
		// counting it would hand out budget for an estate nobody watched.
		basis *= time.Duration(p.DevicesMeasured)
	}
	budget := obj.BudgetFor(basis)
	consumed := time.Duration(p.DownSec) * time.Second
	if obj.Aggregate == model.SLAPerDevice {
		// What a per-device objective has spent is what its WORST device has spent,
		// matching the figure above. Summing the estate's downtime against one device's
		// budget would report a breach the moment any two devices had a bad afternoon
		// between them, which is not what "every device must meet 99.9%" says.
		consumed = worstConsumed(in.Devices)
	}
	p.BudgetSec = int64(budget.Seconds())
	p.ConsumedSec = int64(consumed.Seconds())
	remaining := budget - consumed
	if remaining < 0 {
		remaining = 0
	}
	p.RemainingSec = int64(remaining.Seconds())

	// The burn rate, if the period is old enough for a straight line through it to mean
	// anything. See model.SLAMinElapsedForBurn.
	elapsed := p.Elapsed(in.Now)
	if rate, ok := model.BurnRate(consumed, budget, elapsed); ok {
		r := round(rate, 2)
		p.BurnRate = &r
	}
	if at, ok := model.ExhaustsAt(in.Start, in.End, consumed, budget, in.Now); ok {
		p.ExhaustsAt = &at
	}

	p.Compliance = verdict(p, obj, perDeviceMet, in.complete(), elapsed)
	p.Note = note(p, obj)
	return p
}

// worstConsumed is the largest own-downtime of any measured device, which is what a
// per-device objective has actually spent.
func worstConsumed(devices []SLADevice) time.Duration {
	var worst time.Duration
	for _, d := range devices {
		if d.Avail.NoData {
			continue
		}
		if d.Avail.OwnDown > worst {
			worst = d.Avail.OwnDown
		}
	}
	return worst
}

// verdict decides the compliance state. Extracted so the order of the tests is readable
// in one screen, because that order is the policy.
func verdict(p model.SLAPeriod, obj model.SLAObjective, perDeviceMet, complete bool, elapsed float64) model.SLACompliance {
	// Coverage first. A verdict on a period the product barely watched is a claim the
	// evidence does not support, whichever way the figure happens to fall -- and that
	// includes a breach. Declaring a breach off 20% coverage would have the product
	// report a contractual failure it cannot prove, which is the more expensive of the
	// two mistakes.
	if p.CoveragePct < obj.MinCoveragePct {
		return model.SLAUncertified
	}
	// A per-device objective with an unmeasured device in scope cannot be certified
	// either: "every device met it" is not a statement that can be made about a device
	// nobody polled.
	if obj.Aggregate == model.SLAPerDevice && p.DevicesMissing > 0 {
		return model.SLAUncertified
	}

	// Budget gone. Checked before the percentage comparison because the two are the same
	// statement and this one is in minutes, which is the form a breach gets discussed
	// in. A budget of zero -- which a target of exactly 100% would produce -- makes any
	// downtime at all a breach, which is correct.
	if p.ConsumedSec > 0 && p.ConsumedSec >= p.BudgetSec {
		return model.SLABreached
	}
	// The attainment comparison, and ONLY for a period that has been measured end to
	// end. Applying it to an open period compares a full-period target against a
	// part-period figure, which declares breaches that have not happened: thirty minutes
	// of downtime in the first half of November is 99.86% OF THAT FORTNIGHT and reads as
	// a miss, while only 30 of the month's 43 minutes have actually been spent. The
	// budget test above is the one that is meaningful mid-period, because the budget is
	// stated over the whole period and consumption is cumulative.
	if complete {
		if p.AttainedPct != nil && *p.AttainedPct < obj.TargetPct {
			return model.SLABreached
		}
		if obj.Aggregate == model.SLAPerDevice && !perDeviceMet {
			return model.SLABreached
		}
	}

	// On target, but on course not to be. Only for an open period: predicting the past
	// is not a service the product offers, and a closed period that met its target met
	// it.
	if p.State == model.SLAOpen && elapsed < 1 && p.BurnRate != nil && *p.BurnRate > 1 {
		return model.SLAAtRisk
	}
	return model.SLAMeeting
}

// note is the sentence under the figure: why it is what it is, in the cases where the
// number alone would mislead. Empty when the figure speaks for itself, because a note on
// every row is a note nobody reads.
func note(p model.SLAPeriod, obj model.SLAObjective) string {
	switch p.Compliance {
	case model.SLAUncertified:
		if obj.Aggregate == model.SLAPerDevice && p.DevicesMissing > 0 &&
			p.CoveragePct >= obj.MinCoveragePct {
			return plural(p.DevicesMissing, "device produced no measurements", "devices produced no measurements") +
				", and this objective requires every device in scope to have met the target"
		}
		return "only " + trimPct(p.CoveragePct) + "% of this period was measured, below the " +
			trimPct(obj.MinCoveragePct) + "% this objective requires: the figure is reported but not certified"
	case model.SLABreached:
		if p.BudgetSec == 0 {
			return "this target leaves no error budget at all, so any downtime breaches it"
		}
		over := time.Duration(p.ConsumedSec-p.BudgetSec) * time.Second
		if over > 0 {
			return "the budget was exceeded by " + model.ShortDuration(over)
		}
		return ""
	case model.SLAAtRisk:
		if p.ExhaustsAt != nil {
			return "at the current rate the budget runs out on " +
				p.ExhaustsAt.UTC().Format("2 Jan") + ", before the period ends"
		}
		return "the budget is being spent faster than the period is passing"
	}
	if p.DevicesMissing > 0 {
		// Worth saying even on a healthy objective: the figure is about the devices that
		// were measured, and silently excluding the others is how an estate reports a
		// good month for the half of it anybody was watching.
		return plural(p.DevicesMissing, "device in scope produced no measurements and is not in this figure",
			"devices in scope produced no measurements and are not in this figure")
	}
	return ""
}

// ---------------------------------------------------------------------------
// Device rows
// ---------------------------------------------------------------------------

// SLADeviceRows renders the per-device contributions, worst first, capped.
//
// Worst-first with unmeasured devices ahead of everything, for the same reason the
// availability report sorts that way: a page whose first rows are the devices nobody was
// watching is a page that gets acted on.
func SLADeviceRows(in SLAInput, cap int) []model.SLADevicePeriod {
	rows := make([]model.SLADevicePeriod, 0, len(in.Devices))
	for _, d := range in.Devices {
		a := d.Avail
		row := model.SLADevicePeriod{
			Hostname:       d.Device.Hostname,
			SiteName:       d.SiteName,
			Role:           string(d.Device.Role),
			CoveragePct:    round(a.MeasuredPct, 2),
			DownSec:        int64(a.OwnDown.Seconds()),
			DependencySec:  int64(a.Dependency.Seconds()),
			MaintenanceSec: int64(a.Maintenance.Seconds()),
			UnknownSec:     int64(a.Unmeasured.Seconds()),
			Outages:        a.Outages,
			LongestSec:     int64(a.Longest.Seconds()),
			MTTRSec:        int64(a.MTTR.Seconds()),
			RootCauses:     strings.Join(a.RootCauses, ", "),
		}
		if d.Device.ID != 0 {
			id := d.Device.ID
			row.DeviceID = &id
		}
		if !a.NoData {
			up := round(a.UpPct, 4)
			row.UpPct = &up
			row.Met = d.Met(in.Objective.TargetPct)
		}
		rows = append(rows, row)
	}

	sort.SliceStable(rows, func(i, j int) bool {
		a, b := rows[i], rows[j]
		if (a.UpPct == nil) != (b.UpPct == nil) {
			return a.UpPct == nil
		}
		if a.UpPct != nil && *a.UpPct != *b.UpPct {
			return *a.UpPct < *b.UpPct
		}
		return a.Hostname < b.Hostname
	})

	if cap > 0 && len(rows) > cap {
		rows = rows[:cap]
	}
	return rows
}

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return strconv.Itoa(n) + " " + many
}

// trimPct renders a percentage without trailing zeroes, so a note reads "95%" rather
// than "95.00%".
func trimPct(v float64) string {
	s := strings.TrimRight(strings.TrimRight(strconv.FormatFloat(v, 'f', 2, 64), "0"), ".")
	if s == "" || s == "-" {
		return "0"
	}
	return s
}
