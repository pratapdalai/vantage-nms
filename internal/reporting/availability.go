package reporting

import (
	"sort"
	"strings"
	"time"

	"github.com/pratapdalai/vantage-nms/internal/model"
)

// Availability, computed so that the denominator survives contact with a reader.
//
// The industry convention is to print one percentage. This product prints the
// percentage and the four facts it was derived from, because every one of those facts
// is a place where the single number can be made to say something untrue:
//
//   - TIME NOBODY MEASURED. A collector that was down for six hours did not make the
//     devices available for six hours, and it did not make them unavailable either.
//     Counting it as up -- the usual shortcut, because it is the absence of evidence of
//     failure -- means an estate whose monitoring breaks reports perfect availability,
//     which is precisely backwards. It is reported as its own figure and kept out of
//     the denominator, so the number beside it is "available during the time we were
//     actually looking".
//
//   - DECLARED MAINTENANCE. Every SLA this product will be held to excludes planned
//     work, so it is excluded -- but only where it coincided with downtime. Time a
//     device spent up during a maintenance window still counts as up, which makes the
//     figure slightly lower than the alternative and is the conservative direction to
//     be approximate in.
//
//   - SOMEBODY ELSE'S OUTAGE. An access switch behind a failed core did not fail. The
//     alerting engine already recorded that judgement at the time, with the name of the
//     device actually at fault, so the report reads its reasoning rather than trying to
//     re-derive it from a topology that has since changed. Without this, one core
//     failure makes forty access switches look unreliable and leaves the core -- whose
//     own alert fired -- looking no worse than they do.
//
//   - WHAT A PERCENTAGE HIDES. 99.9% over a month is either one 43-minute outage or
//     forty-three one-minute ones, and those are different networks with different
//     problems. The count, the longest and the mean are reported alongside.
//
// What this does not do is invent resolution it does not have. Availability is measured
// in whole poll cycles, because a poll cycle is the only evidence there is: a device
// polled every five minutes cannot be said to have been down for 90 seconds. The poll
// interval is therefore part of the report, and the inventory report prints it.

// AvailabilityInput is one device's measurements over the window.
type AvailabilityInput struct {
	Device model.Device
	// Window is the report's period, already resolved.
	Window Interval
	// PollIntervalSec is the cycle length the buckets were counted in. It comes from
	// the measurement rather than from the device record, so that a device whose
	// interval was edited mid-window is still described by what was actually done.
	PollIntervalSec int
	// SeenBuckets is how many poll cycles produced any sample at all. How many of
	// those answered is not carried here on purpose: the outage intervals below are
	// the single authority for every duration in the report, and a second count of the
	// same thing is a second thing to keep in step.
	SeenBuckets int64
	// Outages are the contiguous stretches in which it answered nothing.
	Outages []Interval
	// Maintenance is the declared planned work covering this device, already clipped
	// to the window.
	Maintenance []Interval
	// Dependency is the time its own alerts were withheld because an upstream device
	// had failed, with the names of those devices.
	Dependency []Interval
	RootCauses []string

	Options model.ReportOptions
}

// Availability is one row of an availability report, before it becomes a stored row.
type Availability struct {
	UpPct       float64
	MeasuredPct float64

	OwnDown     time.Duration
	Dependency  time.Duration
	Maintenance time.Duration
	Unmeasured  time.Duration

	Outages int
	Longest time.Duration
	MTTR    time.Duration

	SLAMet     *bool
	RootCauses []string

	// Countable and UpFor are the denominator and numerator the percentage came from.
	//
	// They are carried rather than re-derived because an objective aggregated across a
	// fleet needs sum(UpFor)/sum(Countable), and deriving that from UpPct and the
	// durations beside it means a second implementation of the exclusion rules living
	// in whatever calls this. Two implementations of one denominator is how a product
	// ends up with an SLA page and an availability report that disagree about the same
	// month, which is the one failure this subsystem cannot afford.
	//
	// Both are zero on a NoData row, where there was no denominator to speak of.
	Countable time.Duration
	UpFor     time.Duration

	// NoData marks a device the report could say nothing about. It is kept as a row
	// rather than dropped: a monitored device with no measurements is the most
	// important thing an availability report can tell anybody, and a product that
	// quietly omits it reports 100% for an estate it never looked at.
	NoData bool
}

// ComputeAvailability turns one device's measurements into one row's figures.
func ComputeAvailability(in AvailabilityInput) Availability {
	var a Availability

	window := in.Window.Duration()
	if window <= 0 {
		a.NoData = true
		return a
	}

	interval := time.Duration(in.PollIntervalSec) * time.Second
	if interval <= 0 {
		// No measurement to take the cycle length from, so fall back to what the device
		// record says it should be.
		sec := in.Device.PollIntervalSec
		if sec <= 0 {
			sec = 60
		}
		interval = time.Duration(sec) * time.Second
	}

	measured := time.Duration(in.SeenBuckets) * interval
	if measured > window {
		// More cycles than the window holds. This happens when a device's poll interval
		// was shortened during the period: the buckets were counted at the new, shorter
		// interval for part of it. Clamping is the honest ceiling -- claiming 103% of a
		// month was measured is worse than rounding down to all of it.
		measured = window
	}
	a.Unmeasured = window - measured
	a.MeasuredPct = pct(measured, window)

	if in.SeenBuckets == 0 {
		a.NoData = true
		a.RootCauses = uniqueNames(in.RootCauses)
		return a
	}

	// Observed downtime, then peeled apart. Maintenance takes precedence over a
	// dependency: if an operator declared the work, it is planned work even if an
	// upstream device was also down -- they were probably rebooting the upstream.
	outages := Normalise(clipAll(in.Outages, in.Window))
	maint := Normalise(clipAll(in.Maintenance, in.Window))
	dep := Normalise(clipAll(in.Dependency, in.Window))

	inMaintenance := Intersect(outages, maint)
	remaining := Subtract(outages, maint)
	inDependency := Intersect(remaining, dep)
	own := Subtract(remaining, dep)

	a.Maintenance = Total(inMaintenance)
	a.Dependency = Total(inDependency)
	a.OwnDown = Total(own)

	a.Outages = len(own)
	a.Longest = Longest(own)
	if a.Outages > 0 {
		a.MTTR = a.OwnDown / time.Duration(a.Outages)
	}
	if len(inDependency) > 0 {
		a.RootCauses = uniqueNames(in.RootCauses)
	}

	// The denominator: time that was measured, less whatever the options say does not
	// count against this device.
	denominator := measured
	if in.Options.ExcludeMaintenance {
		denominator -= a.Maintenance
	}
	if in.Options.AttributeDependencies {
		denominator -= a.Dependency
	}
	if denominator <= 0 {
		// Everything measured was excluded -- a device that spent the whole window in
		// declared maintenance, which is a real case at the end of a migration. There
		// is no availability figure to give and saying 0% or 100% would both be wrong.
		a.NoData = true
		return a
	}

	upFor := denominator - a.OwnDown
	if !in.Options.ExcludeMaintenance {
		upFor -= a.Maintenance
	}
	if !in.Options.AttributeDependencies {
		upFor -= a.Dependency
	}
	if upFor < 0 {
		upFor = 0
	}
	a.Countable = denominator
	a.UpFor = upFor
	a.UpPct = pct(upFor, denominator)

	if in.Options.SLATarget > 0 {
		met := a.UpPct >= in.Options.SLATarget
		a.SLAMet = &met
	}
	return a
}

// Row renders the figures into a stored report row.
//
// The sort key is the availability, so ascending order is worst-first, with devices
// that could not be measured ahead of everything: a report whose first page is the
// devices nobody was watching is a report that gets acted on.
func (a Availability) Row(dev model.Device, siteName string) model.ReportRow {
	metrics := map[string]any{
		model.ColUpPct:          round(a.UpPct, 4),
		model.ColMeasuredPct:    round(a.MeasuredPct, 2),
		model.ColDownSec:        int64(a.OwnDown.Seconds()),
		model.ColDependencySec:  int64(a.Dependency.Seconds()),
		model.ColMaintenanceSec: int64(a.Maintenance.Seconds()),
		model.ColUnknownSec:     int64(a.Unmeasured.Seconds()),
		model.ColOutages:        a.Outages,
		model.ColLongestSec:     int64(a.Longest.Seconds()),
		model.ColMTTRSec:        int64(a.MTTR.Seconds()),
	}
	if len(a.RootCauses) > 0 {
		metrics[model.ColRootCauses] = strings.Join(a.RootCauses, ", ")
	}
	if a.SLAMet != nil {
		metrics[model.ColSLAMet] = *a.SLAMet
	}
	if a.NoData {
		// Null rather than zero, because zero per cent available and "we have no idea"
		// are opposite findings that a reader must never confuse -- and null is the one
		// value a spreadsheet, a chart and a JSON consumer all read as absence. The
		// measured column beside it says how much of the window was looked at, which is
		// the whole explanation.
		metrics[model.ColUpPct] = nil
		delete(metrics, model.ColSLAMet)
	}

	sortKey := a.UpPct
	if a.NoData {
		sortKey = -1
	}
	id := dev.ID
	return model.ReportRow{
		DeviceID: &id,
		Subject:  dev.Hostname,
		Detail:   dev.MgmtIP.String(),
		SiteName: siteName,
		Role:     string(dev.Role),
		SortKey:  sortKey,
		Metrics:  metrics,
	}
}

// AvailabilitySummary is the headline, computed from the rows so that the figure at the
// top of the page and the figures in it cannot disagree.
func AvailabilitySummary(rows []Availability, opts model.ReportOptions) map[string]any {
	var (
		measuredRows int
		sumUp        float64
		worst        = 101.0
		missed       int
		noData       int
		totalDown    time.Duration
		totalDep     time.Duration
		totalMaint   time.Duration
		totalUnknown time.Duration
		outages      int
	)
	for _, r := range rows {
		totalDown += r.OwnDown
		totalDep += r.Dependency
		totalMaint += r.Maintenance
		totalUnknown += r.Unmeasured
		outages += r.Outages
		if r.NoData {
			noData++
			continue
		}
		measuredRows++
		sumUp += r.UpPct
		if r.UpPct < worst {
			worst = r.UpPct
		}
		if r.SLAMet != nil && !*r.SLAMet {
			missed++
		}
	}

	out := map[string]any{
		"devices":          len(rows),
		"devices_measured": measuredRows,
		"devices_no_data":  noData,
		"outages":          outages,
		"down_sec":         int64(totalDown.Seconds()),
		"dependency_sec":   int64(totalDep.Seconds()),
		"maintenance_sec":  int64(totalMaint.Seconds()),
		"unknown_sec":      int64(totalUnknown.Seconds()),
	}
	if measuredRows > 0 {
		// The mean across devices, not across time: every device counts once, which is
		// what an SLA asks about. A time-weighted figure would let one well-polled
		// device dominate a hundred others.
		out["mean_up_pct"] = round(sumUp/float64(measuredRows), 4)
		out["worst_up_pct"] = round(worst, 4)
	}
	if opts.SLATarget > 0 {
		out["sla_target"] = opts.SLATarget
		out["sla_missed"] = missed
	}
	out["exclude_maintenance"] = opts.ExcludeMaintenance
	out["attribute_dependencies"] = opts.AttributeDependencies
	return out
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

func clipAll(in []Interval, window Interval) []Interval {
	out := make([]Interval, 0, len(in))
	for _, iv := range in {
		if clipped, ok := iv.Clip(window.Start, window.End); ok {
			out = append(out, clipped)
		}
	}
	return out
}

func pct(part, whole time.Duration) float64 {
	if whole <= 0 {
		return 0
	}
	return 100 * part.Seconds() / whole.Seconds()
}

func round(v float64, places int) float64 {
	p := 1.0
	for i := 0; i < places; i++ {
		p *= 10
	}
	return float64(int64(v*p+0.5*sign(v))) / p
}

func sign(v float64) float64 {
	if v < 0 {
		return -1
	}
	return 1
}

func uniqueNames(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	sort.Strings(out)
	// Bounded, because a device behind a flapping estate can accumulate a long list
	// and a report column is not a place for forty hostnames.
	if len(out) > 5 {
		out = append(out[:5:5], "…")
	}
	return out
}
