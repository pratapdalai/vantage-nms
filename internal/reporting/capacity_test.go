package reporting

import (
	"testing"
	"time"

	"github.com/pratapdalai/vantage-nms/internal/model"
	"github.com/pratapdalai/vantage-nms/internal/store"
)

// The capacity report's job is to be willing not to answer.
//
// Each of these cases is one where the arithmetic would happily produce a date. A
// product that prints it is more useful-looking and less useful: somebody budgets
// against a date computed from noise, the link does not fill up, and the next
// projection is ignored -- including the one that was right.

func capOpts() model.ReportOptions {
	return model.ReportOptions{ThresholdPct: 80, MinSamples: 200, MinFit: 0.5}
}

func stat(p95, slope, fit float64, samples, days int64) store.CapacityStat {
	return store.CapacityStat{
		IfID: 1, DeviceID: 1, P95: p95, Peak: p95 + 5, Mean: p95 - 10,
		Samples: samples, SlopePerDay: slope, Fit: fit, Days: days, HasTrend: true,
	}
}

func TestAProjectionIsOfferedWhenTheTrendSupportsOne(t *testing.T) {
	// 40% now, rising a tenth of a point a day, a fit that explains most of the
	// variation: 400 days to 80%, which is beyond a year and marked as such.
	c := ComputeCapacity(stat(40, 0.1, 0.9, 40000, 30), 1e9, capOpts())
	if c.DaysToThreshold != 400 {
		t.Errorf("days = %v, want 400", c.DaysToThreshold)
	}
	if c.Note != model.ProjectionBeyond {
		t.Errorf("note = %q, want %q for a date more than a year out", c.Note, model.ProjectionBeyond)
	}

	// Rising faster: 60 days, inside the horizon anybody plans on.
	c = ComputeCapacity(stat(50, 0.5, 0.9, 40000, 30), 1e9, capOpts())
	if c.DaysToThreshold != 60 {
		t.Errorf("days = %v, want 60", c.DaysToThreshold)
	}
	if c.Note != model.ProjectionDate {
		t.Errorf("note = %q, want %q", c.Note, model.ProjectionDate)
	}
}

func TestNoProjectionWithoutAFit(t *testing.T) {
	// Rising, but the line does not describe the data. This is the test that stops the
	// product inventing dates.
	c := ComputeCapacity(stat(40, 0.5, 0.2, 40000, 30), 1e9, capOpts())
	if c.Note != model.ProjectionNoFit {
		t.Errorf("note = %q, want %q", c.Note, model.ProjectionNoFit)
	}
	if c.DaysToThreshold != 0 {
		t.Errorf("a date was produced anyway: %v days", c.DaysToThreshold)
	}
	// The slope is still reported. A reader has to be able to see that a direction was
	// measured and that the report declined to extrapolate from it -- otherwise the
	// refusal looks like missing data.
	row := c.Row(model.Device{ID: 1, Hostname: "sw"}, nil, "")
	if _, ok := row.Metrics[model.ColTrendPerDay]; !ok {
		t.Error("the trend is not on the row, so the refusal cannot be understood")
	}
	if _, ok := row.Metrics[model.ColDaysToThresh]; ok {
		t.Error("the row carries a days-to-threshold figure that was refused")
	}
}

func TestNoProjectionFromTooLittleData(t *testing.T) {
	cases := []struct {
		name string
		st   store.CapacityStat
	}{
		{"too few samples", stat(40, 0.5, 0.9, 10, 30)},
		{"too few days", stat(40, 0.5, 0.9, 40000, 2)},
		{"no trend at all", store.CapacityStat{P95: 40, Samples: 40000, HasTrend: false}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := ComputeCapacity(c.st, 1e9, capOpts())
			if got.Note != model.ProjectionTooFew {
				t.Errorf("note = %q, want %q", got.Note, model.ProjectionTooFew)
			}
		})
	}
}

func TestFlatAndFallingAreSaidPlainly(t *testing.T) {
	// "Flat" and "no clear trend" are different findings. A link that is genuinely
	// steady is information; a link whose trend could not be measured is an absence of
	// information. Collapsing them would hide which one a reader is looking at.
	flat := ComputeCapacity(stat(40, 0.001, 0.9, 40000, 30), 1e9, capOpts())
	if flat.Note != model.ProjectionFlat {
		t.Errorf("note = %q, want %q", flat.Note, model.ProjectionFlat)
	}
	falling := ComputeCapacity(stat(40, -0.4, 0.9, 40000, 30), 1e9, capOpts())
	if falling.Note != model.ProjectionFalling {
		t.Errorf("note = %q, want %q", falling.Note, model.ProjectionFalling)
	}
}

func TestSomethingAlreadyOverTheThresholdIsNotGivenADate(t *testing.T) {
	// A date is absurd here, and the row belongs at the top of the report rather than
	// in a projection column.
	c := ComputeCapacity(stat(85, 0.5, 0.9, 40000, 30), 1e9, capOpts())
	if c.Note != model.ProjectionOverCap {
		t.Errorf("note = %q, want %q", c.Note, model.ProjectionOverCap)
	}
	if c.DaysToThreshold != 0 {
		t.Errorf("days = %v for something already past the threshold", c.DaysToThreshold)
	}
}

func TestNoSamplesIsItsOwnAnswer(t *testing.T) {
	c := ComputeCapacity(store.CapacityStat{IfID: 1}, 1e9, capOpts())
	if c.Note != model.ProjectionNoSample {
		t.Errorf("note = %q, want %q", c.Note, model.ProjectionNoSample)
	}
}

func TestTheFullestLinksSortFirst(t *testing.T) {
	// A capacity report is read from the top and abandoned after twenty rows, so the
	// twenty that matter have to be those twenty. The store does one ascending ORDER
	// BY, so the key is negated here.
	busy := ComputeCapacity(stat(90, 0, 0, 40000, 30), 1e9, capOpts()).
		Row(model.Device{ID: 1, Hostname: "a"}, nil, "")
	quiet := ComputeCapacity(stat(5, 0, 0, 40000, 30), 1e9, capOpts()).
		Row(model.Device{ID: 2, Hostname: "b"}, nil, "")
	if !(busy.SortKey < quiet.SortKey) {
		t.Errorf("a 90%% link sorts at %v and a 5%% link at %v; the busy one must come first",
			busy.SortKey, quiet.SortKey)
	}
}

func TestAnInterfaceRowNamesTheInterface(t *testing.T) {
	// A capacity report sorted by utilisation interleaves ports from every device. A
	// column of hostnames with the port hidden in a second field is unreadable.
	iface := model.Interface{ID: 7, Name: "GigabitEthernet1/0/3", Alias: "uplink to core",
		SpeedBps: 1e9}
	row := ComputeCapacity(stat(60, 0, 0, 40000, 30), iface.SpeedBps, capOpts()).
		Row(model.Device{ID: 1, Hostname: "access-sw-4"}, &iface, "London")

	if row.Subject != "access-sw-4 GigabitEthernet1/0/3" {
		t.Errorf("subject = %q, want the device and the port", row.Subject)
	}
	if row.Detail != "uplink to core" {
		t.Errorf("detail = %q, want the interface description", row.Detail)
	}
	if row.IfID == nil || *row.IfID != 7 {
		t.Error("the row does not link back to the interface")
	}
	if got, _ := model.ReportRow(row).Num(model.ColSpeedBps); got != 1e9 {
		t.Errorf("speed = %v, want the interface speed the percentages are against", got)
	}
}

func TestTheSummaryCountsWhatSomebodyHasToActOn(t *testing.T) {
	// Averaging utilisation across an estate is a number with no meaning: the mean of
	// ten thousand access ports is always low and says nothing about the four uplinks
	// about to saturate.
	rows := []Capacity{
		{P95: 95, Note: model.ProjectionOverCap},
		{P95: 60, Note: model.ProjectionDate, DaysToThreshold: 45},
		{P95: 50, Note: model.ProjectionDate, DaysToThreshold: 200},
		{P95: 30, Note: model.ProjectionNoFit},
		{P95: 20, Note: model.ProjectionTooFew},
	}
	s := CapacitySummary(rows, capOpts())
	if s["over_threshold"] != 1 {
		t.Errorf("over threshold = %v, want 1", s["over_threshold"])
	}
	if s["within_90_days"] != 1 {
		t.Errorf("within 90 days = %v, want 1", s["within_90_days"])
	}
	if s["soonest_days"] != 45.0 {
		t.Errorf("soonest = %v, want 45", s["soonest_days"])
	}
	// Published deliberately: how often the product declined to project is what says
	// whether the projections it did offer are worth anything.
	if s["declined_to_project"] != 2 {
		t.Errorf("declined = %v, want 2", s["declined_to_project"])
	}
	if s["worst_p95_pct"] != 95.0 {
		t.Errorf("worst = %v, want 95", s["worst_p95_pct"])
	}
}

func TestEveryCapacityMetricWrittenIsADeclaredColumn(t *testing.T) {
	row := ComputeCapacity(stat(40, 0.5, 0.9, 40000, 30), 1e9, capOpts()).
		Row(model.Device{ID: 1, Hostname: "sw"},
			&model.Interface{ID: 2, Name: "Gi1/0/1", SpeedBps: 1e9}, "London")

	declared := map[string]bool{}
	for _, c := range model.ReportColumns(model.ReportCapacity) {
		declared[c.Key] = true
	}
	for key := range row.Metrics {
		if !declared[key] {
			t.Errorf("the capacity report writes %q, which no column declares", key)
		}
	}
}

// ---------------------------------------------------------------------------
// Periods
// ---------------------------------------------------------------------------

func TestRelativeWindowsEndAtMidnightSoTheyTile(t *testing.T) {
	// Two consecutive daily runs must not overlap by however long the scheduler was
	// late, and "the last 30 days" must mean thirty complete days -- which is what the
	// reader assumes and what makes two months' figures sum to something.
	now := time.Date(2026, 11, 14, 6, 23, 51, 0, time.UTC)
	start, end := model.PeriodLast30d.Resolve(now)

	if end.Hour() != 0 || end.Minute() != 0 || end.Second() != 0 {
		t.Errorf("the window ends at %v, not at a midnight", end)
	}
	if d := end.Sub(start); d != 30*24*time.Hour {
		t.Errorf("the window is %v, want exactly 30 days", d)
	}
	if !end.Before(now) {
		t.Error("the window includes part of today, which has not finished")
	}
}

func TestCalendarPeriodsCoverTheWholePreviousPeriodAndNothingElse(t *testing.T) {
	now := time.Date(2026, 12, 3, 9, 0, 0, 0, time.UTC)

	start, end := model.PeriodLastMonth.Resolve(now)
	if start.Month() != time.November || start.Day() != 1 {
		t.Errorf("last month starts at %v, want 1 November", start)
	}
	if end.Month() != time.December || end.Day() != 1 {
		t.Errorf("last month ends at %v, want 1 December", end)
	}

	start, end = model.PeriodLastQuarter.Resolve(now)
	if start.Month() != time.July || start.Day() != 1 {
		t.Errorf("last quarter starts at %v, want 1 July", start)
	}
	if end.Month() != time.October || end.Day() != 1 {
		t.Errorf("last quarter ends at %v, want 1 October", end)
	}
}

func TestAdjacentMonthlyWindowsDoNotOverlapOrLeaveAGap(t *testing.T) {
	// Half-open on purpose. If both months claimed the midnight between them, a sample
	// there would be in two reports; if neither did, it would be in none. Both are
	// visible to a careful reader as two monthly figures that do not add up.
	inDecember := time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC)
	inJanuary := time.Date(2027, 1, 3, 0, 0, 0, 0, time.UTC)

	_, novemberEnd := model.PeriodLastMonth.Resolve(inDecember)
	decemberStart, _ := model.PeriodLastMonth.Resolve(inJanuary)
	if !novemberEnd.Equal(decemberStart) {
		t.Errorf("November ends at %v and December starts at %v", novemberEnd, decemberStart)
	}
}

func TestTheNextScheduledRunIsAlwaysInTheFuture(t *testing.T) {
	// A next-run time in the past is claimed immediately and then again, which is a
	// loop that produces one piece of evidence per tick.
	now := time.Date(2026, 12, 28, 6, 0, 0, 0, time.UTC) // exactly the scheduled hour
	for _, s := range []model.ReportSchedule{
		model.ScheduleDaily, model.ScheduleWeekly, model.ScheduleMonthly,
	} {
		next, ok := s.Next(now, 6)
		if !ok {
			t.Errorf("%s produced no next run", s)
			continue
		}
		if !next.After(now) {
			t.Errorf("%s next runs at %v, which is not after %v", s, next, now)
		}
		if next.Hour() != 6 {
			t.Errorf("%s next runs at %v, not at the hour it was given", s, next)
		}
	}

	if next, _ := model.ScheduleWeekly.Next(now, 6); next.Weekday() != time.Monday {
		t.Errorf("a weekly report lands on a %v, want Monday", next.Weekday())
	}
	if next, _ := model.ScheduleMonthly.Next(now, 6); next.Day() != 1 {
		t.Errorf("a monthly report lands on day %d, want the 1st", next.Day())
	}
	if _, ok := model.ScheduleOff.Next(now, 6); ok {
		t.Error("a report with no schedule was given a next run time")
	}
}

func TestAnExportFilenameSaysWhatItIsAndWhenItCovers(t *testing.T) {
	// A file called report.csv on somebody's desktop in March is a file nobody can
	// place -- and a filename built from a report name typed by a user must not be able
	// to escape into a path.
	run := model.ReportRun{
		Name:        "Monthly SLA / Europe (core)",
		Kind:        model.ReportAvailability,
		PeriodStart: time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC),
		PeriodEnd:   time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC),
	}
	got := model.ReportFilename(run, "csv")
	for _, bad := range []string{"/", "\\", "..", " ", "(", ")"} {
		if contains(got, bad) {
			t.Errorf("filename %q contains %q", got, bad)
		}
	}
	if !contains(got, "20261101") || !contains(got, "20261130") {
		t.Errorf("filename %q does not carry the period it covers", got)
	}
}

func contains(s, sub string) bool {
	return len(sub) > 0 && len(s) >= len(sub) && indexOf(s, sub) >= 0
}

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}
