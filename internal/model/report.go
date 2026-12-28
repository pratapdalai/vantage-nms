package model

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// Reporting types.
//
// The column list in this file is the single place that names what a report contains.
// The computation fills these keys, the API serves them, the UI renders them in this
// order and the CSV export writes them in this order -- so a figure cannot be present
// on screen and absent from the export, and a column cannot be labelled one thing in
// the product and another in the file somebody sends to a customer. Reporting is the
// subsystem where that kind of drift is least survivable: the whole point of it is that
// the number can be defended later by whoever is asked about it.

// ---------------------------------------------------------------------------
// Kinds, periods, schedules
// ---------------------------------------------------------------------------

// ReportKind is what a report measures.
type ReportKind string

const (
	// ReportAvailability answers "was it up, and if not, whose fault was it".
	ReportAvailability ReportKind = "availability"
	// ReportCapacity answers "what is filling up, and when does it run out".
	ReportCapacity ReportKind = "capacity"
	// ReportInventory answers "what is actually out there and what is monitoring it".
	ReportInventory ReportKind = "inventory"
)

// ReportKinds is the catalogue, in the order a page should offer them.
var ReportKinds = []ReportKind{ReportAvailability, ReportCapacity, ReportInventory}

// Valid reports whether this is a kind the product knows how to compute.
func (k ReportKind) Valid() bool {
	for _, c := range ReportKinds {
		if c == k {
			return true
		}
	}
	return false
}

// Label is the kind as a person reads it.
func (k ReportKind) Label() string {
	switch k {
	case ReportAvailability:
		return "Availability"
	case ReportCapacity:
		return "Capacity"
	case ReportInventory:
		return "Inventory"
	}
	return string(k)
}

// SubjectNoun is what one row of this kind of report is about. The CSV header and the
// empty state both need it, and getting it from one place stops a capacity report
// headed "Device" when its rows are interfaces.
func (k ReportKind) SubjectNoun() string {
	if k == ReportCapacity {
		return "Interface"
	}
	return "Device"
}

// ReportPeriod is the window a saved report measures, as an intention.
//
// Relative windows end at the most recent UTC midnight rather than at the moment the
// report runs. Two reasons, both about the figures being comparable: consecutive daily
// runs then tile exactly rather than overlapping by however long the scheduler was
// late, and "the last 30 days" means thirty complete days rather than twenty-nine and a
// fraction -- which is what the person reading it assumes, and what makes two months'
// figures sum to something meaningful.
type ReportPeriod string

const (
	PeriodLast7d      ReportPeriod = "last_7d"
	PeriodLast30d     ReportPeriod = "last_30d"
	PeriodLast90d     ReportPeriod = "last_90d"
	PeriodLastMonth   ReportPeriod = "last_month"
	PeriodLastQuarter ReportPeriod = "last_quarter"
)

// ReportPeriods is the catalogue, shortest first.
var ReportPeriods = []ReportPeriod{
	PeriodLast7d, PeriodLast30d, PeriodLast90d, PeriodLastMonth, PeriodLastQuarter,
}

// Valid reports whether this is a window the product knows how to resolve.
func (p ReportPeriod) Valid() bool {
	for _, c := range ReportPeriods {
		if c == p {
			return true
		}
	}
	return false
}

// Label is the period as a person reads it.
func (p ReportPeriod) Label() string {
	switch p {
	case PeriodLast7d:
		return "Last 7 days"
	case PeriodLast30d:
		return "Last 30 days"
	case PeriodLast90d:
		return "Last 90 days"
	case PeriodLastMonth:
		return "Last calendar month"
	case PeriodLastQuarter:
		return "Last calendar quarter"
	}
	return string(p)
}

// Resolve turns the intention into a half-open window [start, end).
//
// Half-open on purpose: a sample at exactly the boundary belongs to one period and not
// to both, or two adjacent monthly reports disagree with their own sum -- which is the
// first thing a careful reader checks and the last thing they forgive.
func (p ReportPeriod) Resolve(now time.Time) (time.Time, time.Time) {
	now = now.UTC()
	midnight := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
	switch p {
	case PeriodLast7d:
		return midnight.AddDate(0, 0, -7), midnight
	case PeriodLast90d:
		return midnight.AddDate(0, 0, -90), midnight
	case PeriodLastMonth:
		first := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)
		return first.AddDate(0, -1, 0), first
	case PeriodLastQuarter:
		// Quarters start in January, April, July and October. (month-1)/3 gives the
		// quarter index from a 1-based month without a lookup table.
		q := (int(now.Month()) - 1) / 3
		firstOfQuarter := time.Date(now.Year(), time.Month(q*3+1), 1, 0, 0, 0, 0, time.UTC)
		return firstOfQuarter.AddDate(0, -3, 0), firstOfQuarter
	default: // PeriodLast30d
		return midnight.AddDate(0, 0, -30), midnight
	}
}

// ReportSchedule is how often a report runs itself.
type ReportSchedule string

const (
	ScheduleOff     ReportSchedule = "off"
	ScheduleDaily   ReportSchedule = "daily"
	ScheduleWeekly  ReportSchedule = "weekly"
	ScheduleMonthly ReportSchedule = "monthly"
)

// ReportSchedules is the catalogue.
var ReportSchedules = []ReportSchedule{
	ScheduleOff, ScheduleDaily, ScheduleWeekly, ScheduleMonthly,
}

// Valid reports whether this is a cadence the scheduler understands.
func (s ReportSchedule) Valid() bool {
	for _, c := range ReportSchedules {
		if c == s {
			return true
		}
	}
	return false
}

// Next is when a report on this cadence should next run, given the hour it is set for.
//
// Weekly means Monday and monthly means the first of the month, which are not
// configurable and do not need to be: a weekly report that lands on a Wednesday is
// read on a Wednesday, and nobody has ever asked for the 17th. Having one answer means
// two collectors computing the next time agree on it without coordinating.
func (s ReportSchedule) Next(after time.Time, hour int) (time.Time, bool) {
	if s == ScheduleOff {
		return time.Time{}, false
	}
	if hour < 0 || hour > 23 {
		hour = 6
	}
	after = after.UTC()
	day := time.Date(after.Year(), after.Month(), after.Day(), hour, 0, 0, 0, time.UTC)

	switch s {
	case ScheduleDaily:
		if !day.After(after) {
			day = day.AddDate(0, 0, 1)
		}
		return day, true
	case ScheduleWeekly:
		// Monday of this week at the chosen hour, then forward a week until it is in
		// the future.
		offset := (int(day.Weekday()) + 6) % 7 // Monday = 0
		t := day.AddDate(0, 0, -offset)
		for !t.After(after) {
			t = t.AddDate(0, 0, 7)
		}
		return t, true
	case ScheduleMonthly:
		t := time.Date(after.Year(), after.Month(), 1, hour, 0, 0, 0, time.UTC)
		for !t.After(after) {
			t = t.AddDate(0, 1, 0)
		}
		return t, true
	}
	return time.Time{}, false
}

// ---------------------------------------------------------------------------
// Options
// ---------------------------------------------------------------------------

// ReportOptions is every per-kind knob, in one struct.
//
// One struct rather than a union per kind, for the same reason ChannelConfig is one
// struct: it is stored as JSONB and read by a UI that has to render whichever kind it
// is handed, and a union would mean the page needs to know the shape before it can
// read the shape.
type ReportOptions struct {
	// SLATarget is the availability percentage a row is compared against, so the
	// report can say "met" or "missed" rather than leaving the reader to do it. 0
	// means no target, and then the report states the figure and claims nothing.
	SLATarget float64 `json:"sla_target,omitempty"`

	// ExcludeMaintenance removes declared maintenance from the denominator, which is
	// what every SLA contract this product will ever be held to does. It is reported
	// separately whichever way this is set: an availability figure that silently
	// excluded eleven hours is not one anybody should quote.
	ExcludeMaintenance bool `json:"exclude_maintenance,omitempty"`

	// AttributeDependencies moves time when a device was unreachable because its
	// upstream was down out of that device's own downtime. This is the one thing in
	// this report that no incumbent can do, because it needs the dependency graph at
	// report time: an access switch behind a failed core did not fail, and charging it
	// with four hours makes every access switch in the estate look unreliable while
	// the core that actually broke looks fine.
	AttributeDependencies bool `json:"attribute_dependencies,omitempty"`

	// Metric selects what a capacity report measures.
	Metric string `json:"metric,omitempty"`

	// ThresholdPct is the level a projection aims at -- the point at which somebody
	// has to do something about a link, which is well below full.
	ThresholdPct float64 `json:"threshold_pct,omitempty"`

	// MinSamples and MinFit are the projection's refusal conditions. See
	// ProjectionNote: below either of these the report says it cannot tell rather than
	// printing a date.
	MinSamples int     `json:"min_samples,omitempty"`
	MinFit     float64 `json:"min_fit,omitempty"`

	// TopN bounds the rows kept. 0 means all of them. A capacity report over ten
	// thousand interfaces is not read; the twenty that are filling up are.
	TopN int `json:"top_n,omitempty"`

	// PhysicalOnly keeps a capacity report to real ports. A VLAN interface's
	// utilisation against its nominal speed is arithmetic about nothing.
	PhysicalOnly bool `json:"physical_only,omitempty"`
}

// DefaultReportOptions are the defaults for a kind, and they are opinionated.
//
// 99.9% because that is what the contracts say. Maintenance excluded and dependencies
// attributed because both are true statements about who failed, and a product whose
// defaults produce a figure its own correlation engine disagrees with is arguing with
// itself. 80% as the capacity threshold because that is where ordering hardware starts,
// not where the link breaks. A fit floor of 0.5 because below that the trend is noise
// and a date computed from it is a fabrication with a decimal point.
func DefaultReportOptions(kind ReportKind) ReportOptions {
	switch kind {
	case ReportCapacity:
		return ReportOptions{
			Metric:       MetricIfUtilOutPct,
			ThresholdPct: 80,
			MinSamples:   200,
			MinFit:       0.5,
			TopN:         50,
			PhysicalOnly: true,
		}
	case ReportInventory:
		return ReportOptions{}
	default:
		return ReportOptions{
			SLATarget:             99.9,
			ExcludeMaintenance:    true,
			AttributeDependencies: true,
		}
	}
}

// CapacityMetrics are the metrics a capacity report can be built on. Each is a
// percentage of something with a known ceiling, which is what makes "when does it run
// out" a question with an answer; a report on a counter would be arithmetic with no
// limit to aim at.
var CapacityMetrics = []string{
	MetricIfUtilOutPct, MetricIfUtilInPct, MetricCPUPct, MetricMemPct,
}

// IsInterfaceMetric reports whether a capacity metric is measured per interface rather
// than per device, which decides what one row of the report is about.
func IsInterfaceMetric(metric string) bool {
	return metric == MetricIfUtilInPct || metric == MetricIfUtilOutPct
}

// ---------------------------------------------------------------------------
// Definitions, runs, rows
// ---------------------------------------------------------------------------

// ReportDef is a saved report.
type ReportDef struct {
	ID       int64      `json:"id"`
	TenantID int64      `json:"tenant_id"`
	Name     string     `json:"name"`
	Kind     ReportKind `json:"kind"`
	Enabled  bool       `json:"enabled"`

	Selector Selector      `json:"selector"`
	Period   ReportPeriod  `json:"period"`
	Options  ReportOptions `json:"options"`

	Schedule     ReportSchedule `json:"schedule"`
	ScheduleHour int            `json:"schedule_hour"`
	NextRunAt    *time.Time     `json:"next_run_at,omitempty"`
	ChannelID    *int64         `json:"channel_id,omitempty"`

	// ChannelName is joined for display, so the page can say where a report goes
	// without a second request per row.
	ChannelName string `json:"channel_name,omitempty"`

	// LastRun is the most recent run of this definition, if any. Present so the
	// catalogue can show "ran 3 hours ago, 412 rows" rather than a list of names that
	// says nothing about whether any of them work.
	LastRun *ReportRun `json:"last_run,omitempty"`

	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
	CreatedBy string    `json:"created_by,omitempty"`
}

// ReportRunState is where a run has got to.
type ReportRunState string

const (
	RunRunning  ReportRunState = "running"
	RunComplete ReportRunState = "complete"
	RunFailed   ReportRunState = "failed"
)

// ReportRun is one execution, kept as evidence. See the migration header.
type ReportRun struct {
	ID       int64  `json:"id"`
	TenantID int64  `json:"tenant_id"`
	DefID    *int64 `json:"def_id,omitempty"`

	Name     string        `json:"name"`
	Kind     ReportKind    `json:"kind"`
	Selector Selector      `json:"selector"`
	Options  ReportOptions `json:"options"`

	PeriodStart time.Time `json:"period_start"`
	PeriodEnd   time.Time `json:"period_end"`

	State   ReportRunState `json:"state"`
	Trigger string         `json:"trigger"`

	StartedAt  time.Time  `json:"started_at"`
	FinishedAt *time.Time `json:"finished_at,omitempty"`
	DurationMs *int       `json:"duration_ms,omitempty"`
	Error      string     `json:"error,omitempty"`

	Summary  map[string]any `json:"summary"`
	RowCount int            `json:"row_count"`

	CreatedBy string `json:"created_by,omitempty"`
}

// PeriodLabel describes the window in a form that can go on a page or in a filename,
// without the reader having to subtract two timestamps.
func (r ReportRun) PeriodLabel() string {
	start := r.PeriodStart.UTC()
	end := r.PeriodEnd.UTC()
	days := int(end.Sub(start).Hours() / 24)
	return fmt.Sprintf("%s to %s (%d days)",
		start.Format("2006-01-02"), end.Add(-time.Second).Format("2006-01-02"), days)
}

// ReportRow is one subject in one run.
type ReportRow struct {
	ID       int64  `json:"id"`
	RunID    int64  `json:"run_id"`
	DeviceID *int64 `json:"device_id,omitempty"`
	IfID     *int64 `json:"if_id,omitempty"`

	// Subject and the fields beside it are snapshots taken when the run executed, not
	// joins. A report that reads "device 4812" after the switch was replaced is not
	// evidence of anything.
	Subject  string `json:"subject"`
	Detail   string `json:"detail,omitempty"`
	SiteName string `json:"site_name,omitempty"`
	Role     string `json:"role,omitempty"`

	SortKey float64        `json:"sort_key"`
	Metrics map[string]any `json:"metrics"`
}

// Num reads a numeric metric out of a row, which arrives from JSONB as a float64 and
// from a freshly computed row as whatever the computation put there.
func (r ReportRow) Num(key string) (float64, bool) {
	v, ok := r.Metrics[key]
	if !ok {
		return 0, false
	}
	// Every numeric shape the two paths produce. A row read back from JSONB is always a
	// float64; a row that has just been computed carries whatever Go type the
	// computation used, and an interface speed is a uint64. Missing one of these does
	// not fail loudly -- it reads as a zero, which in a report is a figure rather than
	// an absence.
	switch n := v.(type) {
	case float64:
		return n, true
	case float32:
		return float64(n), true
	case int:
		return float64(n), true
	case int32:
		return float64(n), true
	case int64:
		return float64(n), true
	case uint:
		return float64(n), true
	case uint32:
		return float64(n), true
	case uint64:
		return float64(n), true
	case json.Number:
		f, err := n.Float64()
		return f, err == nil
	}
	return 0, false
}

// Str reads a string metric out of a row.
func (r ReportRow) Str(key string) string {
	if v, ok := r.Metrics[key]; ok {
		if s, ok := v.(string); ok {
			return s
		}
	}
	return ""
}

// ---------------------------------------------------------------------------
// Columns
// ---------------------------------------------------------------------------

// ReportColumnFormat tells a renderer how to present a value without it having to
// recognise column names.
type ReportColumnFormat string

const (
	FormatPercent  ReportColumnFormat = "percent"
	FormatDuration ReportColumnFormat = "duration"
	FormatNumber   ReportColumnFormat = "number"
	FormatText     ReportColumnFormat = "text"
	FormatTime     ReportColumnFormat = "time"
	FormatBits     ReportColumnFormat = "bits"
	FormatBool     ReportColumnFormat = "bool"
)

// ReportColumn is one field of a report row.
type ReportColumn struct {
	Key    string             `json:"key"`
	Label  string             `json:"label"`
	Format ReportColumnFormat `json:"format"`
	// Help is why the column exists, shown on the page. Several of these columns are
	// unusual enough that a reader is entitled to ask what they mean -- and a column
	// nobody understands is a column nobody trusts.
	Help string `json:"help,omitempty"`
	// Primary marks the handful of columns a narrow screen keeps.
	Primary bool `json:"primary,omitempty"`
}

// Availability column keys. Exported because the computation, the API and the harness
// all name them, and a typo in any one of those is otherwise a column that silently
// reads zero.
const (
	ColUpPct          = "up_pct"
	ColMeasuredPct    = "measured_pct"
	ColDownSec        = "down_sec"
	ColDependencySec  = "dependency_sec"
	ColMaintenanceSec = "maintenance_sec"
	ColUnknownSec     = "unknown_sec"
	ColOutages        = "outages"
	ColLongestSec     = "longest_sec"
	ColMTTRSec        = "mttr_sec"
	ColSLAMet         = "sla_met"
	ColRootCauses     = "root_causes"
)

// Capacity column keys.
const (
	ColP95            = "p95_pct"
	ColPeak           = "peak_pct"
	ColMean           = "mean_pct"
	ColSamples        = "samples"
	ColTrendPerDay    = "trend_per_day"
	ColFit            = "fit"
	ColDaysToThresh   = "days_to_threshold"
	ColProjectionNote = "projection"
	ColSpeedBps       = "speed_bps"
)

// Inventory column keys.
const (
	ColStatus       = "status"
	ColPlatform     = "platform"
	ColModel        = "model"
	ColSerial       = "serial_number"
	ColOSVersion    = "os_version"
	ColMgmtIP       = "mgmt_ip"
	ColInterfaces   = "interfaces"
	ColPollInterval = "poll_interval_sec"
	ColLastSeen     = "last_sample"
	ColFirstSeen    = "first_seen"
	ColMonitored    = "monitored"
	ColSilent       = "silent"
)

// ReportColumns is the ordered field list for a kind. One list, read by the page, the
// CSV writer and the computation.
func ReportColumns(kind ReportKind) []ReportColumn {
	switch kind {
	case ReportAvailability:
		return []ReportColumn{
			{Key: ColUpPct, Label: "Available", Format: FormatPercent, Primary: true,
				Help: "Time up as a share of the time this report counts. Maintenance and " +
					"time attributed elsewhere are outside the denominator when those " +
					"options are on; time nobody measured is always outside it."},
			{Key: ColMeasuredPct, Label: "Measured", Format: FormatPercent, Primary: true,
				Help: "How much of the window was actually sampled. This is the figure that " +
					"says whether the one beside it means anything: 100% available over 4% " +
					"of a month is not an availability figure, it is a gap."},
			{Key: ColSLAMet, Label: "Target met", Format: FormatBool, Primary: true,
				Help: "Whether it reached the target this report was run against. Blank " +
					"when no target is set, and blank when there was nothing to measure " +
					"-- which is not the same as failing."},
			{Key: ColDownSec, Label: "Down", Format: FormatDuration, Primary: true,
				Help: "Time the device itself was unreachable, after maintenance and " +
					"upstream failures are taken out."},
			{Key: ColDependencySec, Label: "Upstream", Format: FormatDuration,
				Help: "Time it could not be seen because something it depends on had failed. " +
					"This is not its outage: the device that broke is named in the last column."},
			{Key: ColMaintenanceSec, Label: "Maintenance", Format: FormatDuration,
				Help: "Declared planned work overlapping its downtime."},
			{Key: ColUnknownSec, Label: "Not measured", Format: FormatDuration, Primary: true,
				Help: "Window minus what was sampled -- the collector was not running, the " +
					"device was not yet monitored, or retention has dropped the samples. " +
					"Never counted as up, which is the industry's usual shortcut."},
			{Key: ColOutages, Label: "Outages", Format: FormatNumber,
				Help: "Separate periods of downtime, not polls that failed."},
			{Key: ColLongestSec, Label: "Longest", Format: FormatDuration,
				Help: "The worst single outage. Often the only number anybody remembers."},
			{Key: ColMTTRSec, Label: "Mean outage", Format: FormatDuration,
				Help: "Mean time to recovery across those outages."},
			{Key: ColRootCauses, Label: "Attributed to", Format: FormatText,
				Help: "The devices whose failure accounts for the upstream column."},
		}
	case ReportCapacity:
		return []ReportColumn{
			{Key: ColP95, Label: "95th percentile", Format: FormatPercent, Primary: true,
				Help: "The industry's billing convention: the level exceeded 5% of the time, " +
					"which ignores the brief spikes a peak figure is dominated by."},
			{Key: ColPeak, Label: "Peak", Format: FormatPercent, Primary: true,
				Help: "The highest single sample."},
			{Key: ColMean, Label: "Mean", Format: FormatPercent,
				Help: "The average. Shown next to the 95th so the gap between them -- how " +
					"bursty the traffic is -- is visible."},
			{Key: ColTrendPerDay, Label: "Trend", Format: FormatNumber, Primary: true,
				Help: "Percentage points per day, from a least-squares fit over daily means."},
			{Key: ColFit, Label: "Fit", Format: FormatNumber,
				Help: "How much of the variation the trend explains, 0 to 1. Below the " +
					"configured floor no projection is offered, because a date computed " +
					"from noise is a fabrication with a decimal point."},
			{Key: ColDaysToThresh, Label: "Days to threshold", Format: FormatNumber, Primary: true,
				Help: "When the trend reaches the threshold. Blank means the report declined " +
					"to project; the reason is in the next column."},
			{Key: ColProjectionNote, Label: "Projection", Format: FormatText, Primary: true,
				Help: "Why there is or is not a date."},
			{Key: ColSamples, Label: "Samples", Format: FormatNumber,
				Help: "How many measurements the figures rest on."},
			{Key: ColSpeedBps, Label: "Speed", Format: FormatBits,
				Help: "The interface speed the percentages are against. A percentage of an " +
					"unknown speed would be arithmetic about nothing."},
		}
	default:
		return []ReportColumn{
			{Key: ColStatus, Label: "Status", Format: FormatText, Primary: true},
			{Key: ColLastSeen, Label: "Last sample", Format: FormatTime, Primary: true,
				Help: "The newest measurement in the window. A device that is monitored " +
					"and has none is this report's most useful finding: every other " +
					"report would describe it as healthy, because the absence of bad " +
					"news reads as good news."},
			{Key: ColPlatform, Label: "Platform", Format: FormatText, Primary: true},
			{Key: ColModel, Label: "Model", Format: FormatText, Primary: true},
			{Key: ColSerial, Label: "Serial number", Format: FormatText, Primary: true,
				Help: "What an asset audit is actually asking for. Blank means the device " +
					"did not report one, which is itself worth knowing before somebody " +
					"is asked to account for every chassis."},
			{Key: ColOSVersion, Label: "Software", Format: FormatText,
				Help: "For answering \"which of these still runs the version in the " +
					"advisory\" without logging in to any of them."},
			{Key: ColMgmtIP, Label: "Management address", Format: FormatText},
			{Key: ColInterfaces, Label: "Interfaces", Format: FormatNumber},
			{Key: ColPollInterval, Label: "Poll interval", Format: FormatDuration,
				Help: "How often it is measured, which bounds how precise any " +
					"availability figure about it can be."},
			{Key: ColFirstSeen, Label: "Known since", Format: FormatTime,
				Help: "When discovery first recorded it. A device first seen inside the " +
					"reporting window cannot have a full period of measurement behind it."},
			{Key: ColMonitored, Label: "Monitored", Format: FormatText},
			{Key: ColSilent, Label: "Silent", Format: FormatBool,
				Help: "Monitored, and produced nothing at all during the period. The " +
					"computation decides this rather than leaving a reader to infer it " +
					"from two other columns."},
		}
	}
}

// ProjectionNote is the fixed vocabulary for why a capacity projection does or does not
// exist. A fixed set rather than free text so the UI can style it and a reader can learn
// what each one means.
const (
	ProjectionDate     = "projected"
	ProjectionFalling  = "falling"
	ProjectionFlat     = "flat"
	ProjectionNoFit    = "no clear trend"
	ProjectionTooFew   = "not enough data"
	ProjectionOverCap  = "already over threshold"
	ProjectionNoSpeed  = "speed unknown"
	ProjectionBeyond   = "beyond a year"
	ProjectionNoSample = "no samples"
)

// ---------------------------------------------------------------------------
// Delivery
// ---------------------------------------------------------------------------

// ReportDeliverable reports whether a finished report can be announced on this kind of
// channel.
//
// A paging channel is refused, and this is the product declining to do something a
// customer will ask for. A paging integration exists to wake somebody for a fault; a
// report that says everything is fine is not a fault, and the first time one arrives at
// 06:00 the integration gets muted -- after which the real page is missed too. The
// honest answer is to refuse the configuration and say why, rather than to deliver it
// and let the muting happen.
func ReportDeliverable(kind ChannelKind) bool {
	return !kind.Paging()
}

// ReportFilename is the name an export is downloaded as. It carries the subject, the
// kind and the window, because a file called report.csv on somebody's desktop in March
// is a file nobody can place.
func ReportFilename(run ReportRun, ext string) string {
	name := strings.ToLower(strings.TrimSpace(run.Name))
	var b strings.Builder
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
		case r == ' ', r == '-', r == '_':
			b.WriteByte('-')
		}
	}
	slug := strings.Trim(b.String(), "-")
	if slug == "" {
		slug = string(run.Kind)
	}
	return fmt.Sprintf("vantage-%s-%s-to-%s.%s", slug,
		run.PeriodStart.UTC().Format("20060102"),
		run.PeriodEnd.UTC().Add(-time.Second).Format("20060102"), ext)
}
