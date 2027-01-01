package model

import "time"

// ---------------------------------------------------------------------------
// Alert rules
// ---------------------------------------------------------------------------

// Severity is ordered; higher is worse. Severity is defined once, centrally, because
// inconsistent severity definitions are a documented root cause of alert fatigue
// (research/01-COMPETITIVE-LANDSCAPE.md §H.1).
type Severity string

const (
	SevInfo     Severity = "info"
	SevWarning  Severity = "warning"
	SevMinor    Severity = "minor"
	SevMajor    Severity = "major"
	SevCritical Severity = "critical"
)

// Rank returns a sortable weight for a Severity.
func (s Severity) Rank() int {
	switch s {
	case SevCritical:
		return 5
	case SevMajor:
		return 4
	case SevMinor:
		return 3
	case SevWarning:
		return 2
	case SevInfo:
		return 1
	}
	return 0
}

// Comparison is the operator applied between the observed value and Threshold.
type Comparison string

const (
	CmpGT  Comparison = "gt"
	CmpGTE Comparison = "gte"
	CmpLT  Comparison = "lt"
	CmpLTE Comparison = "lte"
	CmpEQ  Comparison = "eq"
	CmpNEQ Comparison = "neq"
)

// Eval applies the comparison.
func (c Comparison) Eval(observed, threshold float64) bool {
	switch c {
	case CmpGT:
		return observed > threshold
	case CmpGTE:
		return observed >= threshold
	case CmpLT:
		return observed < threshold
	case CmpLTE:
		return observed <= threshold
	case CmpEQ:
		return observed == threshold
	case CmpNEQ:
		return observed != threshold
	}
	return false
}

// TargetKind says what the rule is evaluated against.
type TargetKind string

const (
	TargetDevice    TargetKind = "device"
	TargetInterface TargetKind = "interface"
)

// AlertRule is a threshold or state condition evaluated against collected metrics.
//
// ForDuration implements "sustained for N" so a single bad sample cannot page anyone —
// one of the cheapest and most effective noise reducers.
type AlertRule struct {
	ID       int64 `json:"id"`
	TenantID int64 `json:"tenant_id"`

	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	Enabled     bool   `json:"enabled"`

	// Kind says which series the rule is evaluated over: collected metrics, or
	// received events. The columns below mean the same thing in both cases -- an
	// event rule's "value" is how many matching events arrived in its window, its
	// threshold is the occurrence target, and its comparison is >= -- which is why
	// there is one rule table and one alert state machine rather than two of each.
	Kind RuleKind `json:"kind"`

	TargetKind TargetKind `json:"target_kind"`
	Metric     string     `json:"metric"`
	Comparison Comparison `json:"comparison"`
	Threshold  float64    `json:"threshold"`

	// Event carries the matching and clearing half of an event rule. Nil for a
	// metric rule.
	Event *EventSpec `json:"event,omitempty"`

	// ForDuration requires the condition to hold this long before firing.
	ForDuration time.Duration `json:"for_duration"`
	// ClearDuration requires recovery to hold this long before resolving (hysteresis).
	ClearDuration time.Duration `json:"clear_duration"`

	Severity Severity `json:"severity"`

	// Selector restricts which devices/interfaces the rule applies to. Empty = all.
	Selector Selector `json:"selector"`

	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// Selector filters inventory for rule scoping.
type Selector struct {
	SiteIDs   []int64           `json:"site_ids,omitempty"`
	DeviceIDs []int64           `json:"device_ids,omitempty"`
	Platforms []string          `json:"platforms,omitempty"`
	Roles     []DeviceRole      `json:"roles,omitempty"`
	Labels    map[string]string `json:"labels,omitempty"`
	// PhysicalOnly restricts interface rules to real ports.
	PhysicalOnly bool `json:"physical_only,omitempty"`
}

// ---------------------------------------------------------------------------
// Alerts
// ---------------------------------------------------------------------------

// AlertState is the lifecycle position of an alert.
type AlertState string

const (
	AlertPending      AlertState = "pending" // condition true, ForDuration not yet met
	AlertFiring       AlertState = "firing"  // active and notifiable
	AlertSuppressed   AlertState = "suppressed"
	AlertAcknowledged AlertState = "acknowledged"
	AlertResolved     AlertState = "resolved"
)

// SuppressReason records WHY an alert was withheld. This is deliberately explicit and
// surfaced in the UI: operators will not trust suppression they cannot audit.
type SuppressReason string

const (
	SuppressNone        SuppressReason = ""
	SuppressDependency  SuppressReason = "dependency_down"
	SuppressMaintenance SuppressReason = "maintenance_window"
	SuppressFlapping    SuppressReason = "flapping"
	SuppressParentAlert SuppressReason = "correlated_into_parent"
	// SuppressCollectorScope withholds an alert because much of the estate went unseen
	// at once, across parts that do not depend on one another, which no single device
	// failure explains. The name says "suspected" in spirit: it is a hypothesis about
	// where to look first, not a diagnosis, and the alert it withholds stays on record
	// and queryable so the hypothesis can be wrong without anything being lost.
	SuppressCollectorScope SuppressReason = "collector_scope_suspected"
)

// ReachabilityMetrics are the metrics that mean "we cannot see this device" rather
// than reporting something measured about it.
//
// Only alerts on these can be withheld as collector-scope. The distinction matters: a
// CPU or interface-error alert is derived from a sample that arrived, which is proof
// the collector could see the device, so a theory about lost visibility cannot explain
// it and must not silence it. Latency is deliberately absent for the same reason -- a
// round-trip time is a measurement, not an absence of one.
var ReachabilityMetrics = map[string]bool{
	MetricICMPReachable: true,
	MetricICMPLossPct:   true,
	MetricSNMPReachable: true,
}

// EnrichmentBehind is the key in the enrichment of an alert under which it says how many devices
// are reached through the one it is about. The engine writes it and the messages quote it.
const EnrichmentBehind = "devices_behind_this_one"

// Alert is one instance of a rule condition on one target.
type Alert struct {
	ID       int64  `json:"id"`
	TenantID int64  `json:"tenant_id"`
	RuleID   int64  `json:"rule_id"`
	RuleName string `json:"rule_name,omitempty"`

	DeviceID int64  `json:"device_id"`
	IfID     *int64 `json:"if_id,omitempty"`

	// Fingerprint uniquely identifies the (rule, target) pair and is what makes
	// deduplication possible: repeated breaches update one row, they do not add rows.
	Fingerprint string `json:"fingerprint"`

	Severity Severity   `json:"severity"`
	State    AlertState `json:"state"`

	Metric    string  `json:"metric"`
	Value     float64 `json:"value"`
	Threshold float64 `json:"threshold"`
	Summary   string  `json:"summary"`

	SuppressReason SuppressReason `json:"suppress_reason,omitempty"`
	// SuppressedBy points at the alert that is the real cause, when correlated.
	SuppressedBy *int64 `json:"suppressed_by,omitempty"`
	// RootCauseDeviceID is the device blamed after dependency analysis.
	RootCauseDeviceID *int64 `json:"root_cause_device_id,omitempty"`

	// Count is how many times the condition re-breached while this alert was open.
	Count int `json:"count"`

	StartsAt   time.Time  `json:"starts_at"`
	LastSeenAt time.Time  `json:"last_seen_at"`
	FiredAt    *time.Time `json:"fired_at,omitempty"`
	ResolvedAt *time.Time `json:"resolved_at,omitempty"`
	// EndedBecause says why an alert ended although its condition was not seen to end: the
	// port was shut, the device is not watched any more, somebody closed it.
	EndedBecause string `json:"ended_because,omitempty"`

	AckedBy *string    `json:"acked_by,omitempty"`
	AckedAt *time.Time `json:"acked_at,omitempty"`

	// Actioned records whether a human did anything about this alert. It feeds the
	// alert-quality feedback loop (strategy Gap 3) that proposes retiring rules whose
	// alerts are never actioned — the capability no incumbent ships.
	Actioned *bool `json:"actioned,omitempty"`

	// Enrichment attached at fire time so the responder does not have to go hunting:
	// topology context, recent config changes, affected downstream count.
	Enrichment map[string]any `json:"enrichment,omitempty"`
}

// Incident groups correlated alerts into the single thing a human should look at.
type Incident struct {
	ID       int64 `json:"id"`
	TenantID int64 `json:"tenant_id"`

	Title    string     `json:"title"`
	Severity Severity   `json:"severity"`
	State    AlertState `json:"state"`

	RootCauseDeviceID *int64 `json:"root_cause_device_id,omitempty"`
	RootCauseAlertID  *int64 `json:"root_cause_alert_id,omitempty"`

	// RootCauseHostname is joined in on read, not stored. A view that can only print
	// "device 14" has made the operator do the lookup the product exists to do.
	RootCauseHostname string `json:"root_cause_hostname,omitempty"`

	// AlertCount is how many raw alerts collapsed into this incident. The ratio of
	// alerts to incidents is the headline noise-reduction number we sell on.
	AlertCount      int `json:"alert_count"`
	SuppressedCount int `json:"suppressed_count"`

	StartsAt   time.Time  `json:"starts_at"`
	ResolvedAt *time.Time `json:"resolved_at,omitempty"`

	// Enrichment is the evidence the incident was raised on, in the operator's terms.
	// Correlation is a claim; this is what the claim rests on, kept on the incident
	// itself so it survives the alerts it collapsed.
	Enrichment map[string]any `json:"enrichment,omitempty"`
}

// MaintenanceWindow suppresses alerting for a scope over a time range.
type MaintenanceWindow struct {
	ID        int64     `json:"id"`
	TenantID  int64     `json:"tenant_id"`
	Name      string    `json:"name"`
	Selector  Selector  `json:"selector"`
	StartsAt  time.Time `json:"starts_at"`
	EndsAt    time.Time `json:"ends_at"`
	CreatedBy string    `json:"created_by,omitempty"`
}

// Active reports whether the window covers t.
func (m MaintenanceWindow) Active(t time.Time) bool {
	return !t.Before(m.StartsAt) && t.Before(m.EndsAt)
}
