package reporting

import (
	"strings"
	"testing"
	"time"

	"github.com/pratapdalai/vantage-nms/internal/model"
)

// The claims this product makes about availability, as tests.
//
// Each of these is a number that could be produced a more flattering way, and the more
// flattering way is what the market does. They are grouped here so that anybody
// changing the computation has to decide, explicitly, to stop making one of them.

const minute = time.Minute

// day is a window of one day at one-minute polling: 1440 cycles.
func dayWindow() Interval {
	start := time.Date(2026, 11, 10, 0, 0, 0, 0, time.UTC)
	return Interval{Start: start, End: start.Add(24 * time.Hour)}
}

// atDay returns a time this many minutes into the test window.
func atDay(min int) time.Time { return dayWindow().Start.Add(time.Duration(min) * minute) }

func dayIv(fromMin, toMin int) Interval {
	return Interval{Start: atDay(fromMin), End: atDay(toMin)}
}

func testDevice() model.Device {
	return model.Device{ID: 1, Hostname: "core-sw-1", PollIntervalSec: 60, Monitored: true}
}

func fullOptions() model.ReportOptions {
	return model.ReportOptions{
		SLATarget: 99.9, ExcludeMaintenance: true, AttributeDependencies: true,
	}
}

func TestTimeNobodyMeasuredIsNotCountedAsUp(t *testing.T) {
	// The claim this subsystem exists to make. A collector that was down for six hours
	// did not make the devices available for six hours. Counting the gap as up -- which
	// is the usual shortcut, because the absence of evidence of failure reads as
	// health -- means an estate whose monitoring breaks reports perfect availability.
	in := AvailabilityInput{
		Device:          testDevice(),
		Window:          dayWindow(),
		PollIntervalSec: 60,
		SeenBuckets:     1080, // 18 hours of a 24-hour day
		Options:         fullOptions(),
	}
	a := ComputeAvailability(in)

	if a.UpPct != 100 {
		t.Errorf("available = %.4f%%, want 100%% of the time that was measured", a.UpPct)
	}
	if got := a.Unmeasured; got != 6*time.Hour {
		t.Errorf("not measured = %v, want 6h", got)
	}
	if a.MeasuredPct < 74.9 || a.MeasuredPct > 75.1 {
		t.Errorf("measured = %.2f%%, want 75%%", a.MeasuredPct)
	}
	// The case above cannot tell an honest denominator from a dishonest one -- with no
	// downtime at all, both produce 100%. This one can: eighteen hours measured with
	// one hour down is 94.44% of what was looked at, and 95.83% if the six unmeasured
	// hours are quietly counted as up. The second number is the one the market prints.
	in.Outages = []Interval{dayIv(0, 60)}
	withOutage := ComputeAvailability(in)
	want := 100 * 17.0 / 18.0
	if withOutage.UpPct < want-0.01 || withOutage.UpPct > want+0.01 {
		t.Errorf("available = %.4f%%, want %.4f%% -- 17 of the 18 hours actually measured. "+
			"95.83%% would mean the unmeasured six hours were counted as up",
			withOutage.UpPct, want)
	}

	// Both numbers have to be on the row. A reader who sees 100% without the 75%
	// beside it has been told something untrue by omission.
	row := a.Row(testDevice(), "London")
	if _, ok := row.Metrics[model.ColUnknownSec]; !ok {
		t.Error("the row does not carry the unmeasured time")
	}
	if _, ok := row.Metrics[model.ColMeasuredPct]; !ok {
		t.Error("the row does not carry the measured percentage")
	}
}

func TestADeviceWithNoSamplesIsNotZeroAndNotOneHundred(t *testing.T) {
	// A device nobody measured is the most important row an availability report can
	// contain. Reporting it as 0% accuses it of an outage it may not have had;
	// reporting it as 100% is the lie that lets an unmonitored estate look perfect.
	a := ComputeAvailability(AvailabilityInput{
		Device: testDevice(), Window: dayWindow(), PollIntervalSec: 60,
		SeenBuckets: 0, Options: fullOptions(),
	})
	if !a.NoData {
		t.Fatal("a device with no samples was not marked as having no data")
	}

	row := a.Row(testDevice(), "")
	v, present := row.Metrics[model.ColUpPct]
	if !present {
		t.Fatal("the availability column is missing entirely; a reader cannot tell this row from a filtered one")
	}
	if v != nil {
		t.Errorf("availability = %v for a device with no data, want null", v)
	}
	if _, ok := row.Metrics[model.ColSLAMet]; ok {
		t.Error("a device with no data was judged against the target")
	}
	if row.SortKey >= 0 {
		t.Errorf("sort key = %v; a device with no data must sort ahead of measured ones", row.SortKey)
	}
}

func TestDowntimeIsSplitFromTheOutageItWasPartOf(t *testing.T) {
	// One four-hour outage: two hours of declared maintenance, one hour attributable to
	// an upstream failure, one hour of its own.
	in := AvailabilityInput{
		Device:          testDevice(),
		Window:          dayWindow(),
		PollIntervalSec: 60,
		SeenBuckets:     1440,
		Outages:         []Interval{dayIv(0, 240)},
		Maintenance:     []Interval{dayIv(0, 120)},
		Dependency:      []Interval{dayIv(120, 180)},
		RootCauses:      []string{"core-rtr-1"},
		Options:         fullOptions(),
	}
	a := ComputeAvailability(in)

	if a.Maintenance != 2*time.Hour {
		t.Errorf("maintenance = %v, want 2h", a.Maintenance)
	}
	if a.Dependency != time.Hour {
		t.Errorf("attributed upstream = %v, want 1h", a.Dependency)
	}
	if a.OwnDown != time.Hour {
		t.Errorf("own downtime = %v, want 1h", a.OwnDown)
	}
	// 24h measured, less 2h maintenance and 1h upstream = 21h of denominator, of which
	// 20h up.
	want := 100 * 20.0 / 21.0
	if a.UpPct < want-0.001 || a.UpPct > want+0.001 {
		t.Errorf("available = %.4f%%, want %.4f%%", a.UpPct, want)
	}
	if len(a.RootCauses) != 1 || a.RootCauses[0] != "core-rtr-1" {
		t.Errorf("root causes = %v, want the upstream device named", a.RootCauses)
	}
}

func TestMaintenanceOutranksAnUpstreamFailure(t *testing.T) {
	// Both cover the same hour. It is counted once, as maintenance: if an operator
	// declared the work then it is planned work, and the most likely reason an upstream
	// device was also down during it is that they were rebooting the upstream.
	a := ComputeAvailability(AvailabilityInput{
		Device: testDevice(), Window: dayWindow(), PollIntervalSec: 60,
		SeenBuckets: 1440,
		Outages:     []Interval{dayIv(0, 60)},
		Maintenance: []Interval{dayIv(0, 60)},
		Dependency:  []Interval{dayIv(0, 60)},
		Options:     fullOptions(),
	})
	if a.Maintenance != time.Hour {
		t.Errorf("maintenance = %v, want 1h", a.Maintenance)
	}
	if a.Dependency != 0 {
		t.Errorf("attributed upstream = %v, want 0 -- the hour was already counted", a.Dependency)
	}
	if a.OwnDown != 0 {
		t.Errorf("own downtime = %v, want 0", a.OwnDown)
	}
	if a.UpPct > 100 {
		t.Errorf("available = %.4f%%, which is more than all of the time", a.UpPct)
	}
}

func TestAttributionCanBeTurnedOffAndThenItCountsAgainstTheDevice(t *testing.T) {
	// The options are a statement about what the figure means, so both answers have to
	// be reachable -- a customer contract that says "all unavailability counts" is a
	// real contract, and the product should be able to produce that number too.
	in := AvailabilityInput{
		Device: testDevice(), Window: dayWindow(), PollIntervalSec: 60,
		SeenBuckets: 1440,
		Outages:     []Interval{dayIv(0, 120)},
		Maintenance: []Interval{dayIv(0, 60)},
		Dependency:  []Interval{dayIv(60, 120)},
	}
	in.Options = model.ReportOptions{} // nothing excluded, nothing attributed
	strict := ComputeAvailability(in)

	in.Options = fullOptions()
	generous := ComputeAvailability(in)

	if !(strict.UpPct < generous.UpPct) {
		t.Errorf("strict %.4f%% is not lower than attributed %.4f%%", strict.UpPct, generous.UpPct)
	}
	// 22 of 24 hours.
	want := 100 * 22.0 / 24.0
	if strict.UpPct < want-0.001 || strict.UpPct > want+0.001 {
		t.Errorf("strict availability = %.4f%%, want %.4f%%", strict.UpPct, want)
	}
	if generous.UpPct != 100 {
		t.Errorf("with both options on, availability = %.4f%%, want 100%%", generous.UpPct)
	}
}

func TestOverlappingMaintenanceCannotPushAvailabilityPastOneHundred(t *testing.T) {
	// Two windows covering the same two hours. If the overlap were subtracted twice the
	// denominator would shrink below the time actually up, and the result would be a
	// percentage above a hundred -- the single most trust-destroying number a
	// monitoring product can print.
	a := ComputeAvailability(AvailabilityInput{
		Device: testDevice(), Window: dayWindow(), PollIntervalSec: 60,
		SeenBuckets: 1440,
		Outages:     []Interval{dayIv(0, 120)},
		Maintenance: []Interval{dayIv(0, 120), dayIv(30, 150), dayIv(0, 60)},
		Options:     fullOptions(),
	})
	if a.UpPct > 100 {
		t.Errorf("available = %.4f%%", a.UpPct)
	}
	if a.Maintenance != 2*time.Hour {
		t.Errorf("maintenance = %v, want 2h counted once", a.Maintenance)
	}
}

func TestAPercentageIsNotAllowedToHideTheShapeOfTheOutages(t *testing.T) {
	// 99.9% over a day is either one 86-second outage or eighty-six one-second ones,
	// and those are different networks with different problems. The count, the longest
	// and the mean are all on the row.
	a := ComputeAvailability(AvailabilityInput{
		Device: testDevice(), Window: dayWindow(), PollIntervalSec: 60,
		SeenBuckets: 1440,
		Outages:     []Interval{dayIv(0, 10), dayIv(100, 130), dayIv(300, 305)},
		Options:     fullOptions(),
	})
	if a.Outages != 3 {
		t.Errorf("outages = %d, want 3", a.Outages)
	}
	if a.Longest != 30*minute {
		t.Errorf("longest = %v, want 30m", a.Longest)
	}
	if a.MTTR != 15*minute {
		t.Errorf("mean outage = %v, want 15m (45m over three)", a.MTTR)
	}
}

func TestAdjacentFailedPollsAreOneOutageNotTwo(t *testing.T) {
	// The bucket query returns contiguous runs, but a restart mid-outage can split one
	// into two abutting stretches. Reported as two, the count is wrong and the longest
	// outage is halved.
	a := ComputeAvailability(AvailabilityInput{
		Device: testDevice(), Window: dayWindow(), PollIntervalSec: 60,
		SeenBuckets: 1440,
		Outages:     []Interval{dayIv(0, 60), dayIv(60, 120)},
		Options:     fullOptions(),
	})
	if a.Outages != 1 {
		t.Errorf("outages = %d, want 1", a.Outages)
	}
	if a.Longest != 2*time.Hour {
		t.Errorf("longest = %v, want 2h", a.Longest)
	}
}

func TestADeviceInMaintenanceAllPeriodHasNoFigureRatherThanAPerfectOne(t *testing.T) {
	// A device that spent the whole window in declared maintenance -- the end of a
	// migration -- has no availability to report. Both easy answers are wrong: 100%
	// claims it was up, 0% claims it was down.
	a := ComputeAvailability(AvailabilityInput{
		Device: testDevice(), Window: dayWindow(), PollIntervalSec: 60,
		SeenBuckets: 1440,
		Outages:     []Interval{dayIv(0, 1440)},
		Maintenance: []Interval{dayIv(0, 1440)},
		Options:     fullOptions(),
	})
	if !a.NoData {
		t.Errorf("a device in maintenance for the whole window reported %.4f%%", a.UpPct)
	}
}

func TestTheSLAVerdictUsesTheReportsOwnFigure(t *testing.T) {
	// The verdict has to come from the same number that is printed. A report that says
	// 99.95% and "missed" in the same row is a report nobody can use.
	in := AvailabilityInput{
		Device: testDevice(), Window: dayWindow(), PollIntervalSec: 60,
		SeenBuckets: 1440,
		Outages:     []Interval{dayIv(0, 5)},
		Options:     model.ReportOptions{SLATarget: 99.9},
	}
	a := ComputeAvailability(in)
	// Five minutes of 1440 is 99.653%, which misses 99.9.
	if a.SLAMet == nil {
		t.Fatal("no verdict was recorded against a target that was set")
	}
	if *a.SLAMet {
		t.Errorf("availability %.4f%% was judged to have met 99.9%%", a.UpPct)
	}

	in.Outages = []Interval{dayIv(0, 1)}
	a = ComputeAvailability(in)
	if a.SLAMet == nil || !*a.SLAMet {
		t.Errorf("availability %.4f%% was judged to have missed 99.9%%", a.UpPct)
	}
}

func TestNoTargetMeansNoVerdict(t *testing.T) {
	// With no target the report states the figure and claims nothing. Inventing a
	// default target would have the product grading an estate against a number nobody
	// agreed to.
	a := ComputeAvailability(AvailabilityInput{
		Device: testDevice(), Window: dayWindow(), PollIntervalSec: 60,
		SeenBuckets: 1440, Options: model.ReportOptions{},
	})
	if a.SLAMet != nil {
		t.Error("a verdict was reached with no target set")
	}
	if _, ok := a.Row(testDevice(), "").Metrics[model.ColSLAMet]; ok {
		t.Error("the row carries a target verdict with no target set")
	}
}

func TestAShorterPollIntervalCannotClaimMoreThanAllOfTheWindow(t *testing.T) {
	// A device whose interval was shortened mid-period has more cycles than the window
	// holds at the new interval. Claiming 103% of a month was measured is worse than
	// rounding down to all of it.
	a := ComputeAvailability(AvailabilityInput{
		Device: testDevice(), Window: dayWindow(), PollIntervalSec: 60,
		SeenBuckets: 2000, Options: fullOptions(),
	})
	if a.MeasuredPct > 100 {
		t.Errorf("measured = %.2f%% of the window", a.MeasuredPct)
	}
	if a.Unmeasured < 0 {
		t.Errorf("unmeasured = %v, which is less than no time at all", a.Unmeasured)
	}
}

func TestTheHeadlineIsComputedFromTheRows(t *testing.T) {
	// The figure at the top of the page and the figures in the table cannot be allowed
	// to disagree, so the summary is derived from the same values the rows carry.
	rows := []Availability{
		{UpPct: 100, MeasuredPct: 100},
		{UpPct: 99, MeasuredPct: 100, OwnDown: 14 * time.Minute, Outages: 1},
		{NoData: true, Unmeasured: 24 * time.Hour},
	}
	met, missed := true, false
	rows[0].SLAMet = &met
	rows[1].SLAMet = &missed

	s := AvailabilitySummary(rows, fullOptions())
	if s["devices"] != 3 {
		t.Errorf("devices = %v, want 3", s["devices"])
	}
	if s["devices_measured"] != 2 {
		t.Errorf("measured devices = %v, want 2", s["devices_measured"])
	}
	if s["devices_no_data"] != 1 {
		t.Errorf("no-data devices = %v, want 1", s["devices_no_data"])
	}
	if s["sla_missed"] != 1 {
		t.Errorf("missed = %v, want 1", s["sla_missed"])
	}
	if s["worst_up_pct"] != 99.0 {
		t.Errorf("worst = %v, want 99", s["worst_up_pct"])
	}
	// The mean is across devices rather than across time: an SLA asks about each
	// device once, and a time-weighted figure would let one well-polled device
	// dominate a hundred others.
	if s["mean_up_pct"] != 99.5 {
		t.Errorf("mean = %v, want 99.5 -- the mean of the two measured devices", s["mean_up_pct"])
	}
	// A device nobody measured must not be averaged in as either a success or a
	// failure, but its unmeasured time still has to be reported.
	if s["unknown_sec"] != int64((24 * time.Hour).Seconds()) {
		t.Errorf("unknown = %v", s["unknown_sec"])
	}
}

func TestRootCausesAreDeduplicatedAndBounded(t *testing.T) {
	// A device behind a flapping estate accumulates the same upstream name once per
	// suppressed alert. A report column is not a place for forty hostnames, and the
	// same hostname forty times is not information.
	a := ComputeAvailability(AvailabilityInput{
		Device: testDevice(), Window: dayWindow(), PollIntervalSec: 60,
		SeenBuckets: 1440,
		Outages:     []Interval{dayIv(0, 60)},
		Dependency:  []Interval{dayIv(0, 60)},
		RootCauses: []string{
			"core-1", "core-1", "core-1", "core-2", "core-3",
			"core-4", "core-5", "core-6", "core-7",
		},
		Options: fullOptions(),
	})
	if len(a.RootCauses) > 6 {
		t.Errorf("root causes = %v, which is too many for a cell", a.RootCauses)
	}
	seen := map[string]int{}
	for _, c := range a.RootCauses {
		seen[c]++
	}
	for name, n := range seen {
		if n > 1 {
			t.Errorf("%s appears %d times", name, n)
		}
	}
	joined := a.Row(testDevice(), "").Metrics[model.ColRootCauses]
	if s, ok := joined.(string); !ok || !strings.Contains(s, "core-1") {
		t.Errorf("the row's attribution cell is %v, want the names in it", joined)
	}
}

func TestEveryMetricWrittenIsADeclaredColumn(t *testing.T) {
	// The structural invariant behind the whole subsystem: one list names the columns,
	// and the computation, the page and the CSV read it. A key written here and absent
	// from the list is a figure that exists on screen and not in the file somebody
	// sends to a customer -- or the reverse, a column that reads blank for ever and
	// that nobody notices because blank looks like zero.
	kinds := map[model.ReportKind]map[string]any{
		model.ReportAvailability: ComputeAvailability(AvailabilityInput{
			Device: testDevice(), Window: dayWindow(), PollIntervalSec: 60,
			SeenBuckets: 1440,
			Outages:     []Interval{dayIv(0, 60)},
			Maintenance: []Interval{dayIv(0, 10)},
			Dependency:  []Interval{dayIv(10, 20)},
			RootCauses:  []string{"core-1"},
			Options:     fullOptions(),
		}).Row(testDevice(), "London").Metrics,
	}

	inv, _ := InventoryRow(InventoryInput{
		Device: testDevice(), Interfaces: 48, LastSample: atDay(10), Window: dayWindow(),
	}, "London")
	kinds[model.ReportInventory] = inv.Metrics

	for kind, metrics := range kinds {
		declared := map[string]bool{}
		for _, c := range model.ReportColumns(kind) {
			declared[c.Key] = true
		}
		for key := range metrics {
			if !declared[key] {
				t.Errorf("%s writes %q, which no column declares", kind, key)
			}
		}
	}
}
