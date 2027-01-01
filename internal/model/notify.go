package model

import "time"

// ---------------------------------------------------------------------------
// Channels
// ---------------------------------------------------------------------------

// ChannelKind is the delivery mechanism a channel uses.
type ChannelKind string

const (
	// ChannelWebhook posts JSON to a URL. The universal one: anything that can accept
	// an HTTP request can be reached with it, including the Microsoft Teams
	// replacement for the connectors Microsoft retired in 2026.
	ChannelWebhook ChannelKind = "webhook"
	// ChannelSlack posts to a Slack incoming webhook using Block Kit.
	ChannelSlack ChannelKind = "slack"
	// ChannelEmail sends mail over SMTP.
	ChannelEmail ChannelKind = "email"
	// ChannelPagerDuty raises and resolves alerts through the Events API v2.
	ChannelPagerDuty ChannelKind = "pagerduty"
)

// ChannelKinds is the closed set, in the order the UI offers them.
var ChannelKinds = []ChannelKind{
	ChannelWebhook, ChannelSlack, ChannelEmail, ChannelPagerDuty,
}

// Valid reports whether k is a kind this build can deliver to.
func (k ChannelKind) Valid() bool {
	for _, want := range ChannelKinds {
		if k == want {
			return true
		}
	}
	return false
}

// Paging reports whether the kind reaches a person who is asleep.
//
// It changes two defaults rather than any mechanism. A paging channel wants no grouping
// window, because a digest that arrives ninety seconds late is ninety seconds of an
// outage nobody was working on; a chat channel wants one, because the alternative is
// four hundred messages in a room somebody then mutes. And a paging channel wants
// acknowledgements delivered, because the far end can stop escalating when it has one.
func (k ChannelKind) Paging() bool { return k == ChannelPagerDuty }

// Channel is one destination a notification can be delivered to.
//
// Secret is never populated on a read. The API serves Endpoint and SecretFP -- a
// display rendering and a keyed fingerprint -- and nothing else, because the target of
// a Slack or PagerDuty channel is not a location that needs a password, it is the
// password: whoever holds it can post as the monitoring system until it is rotated.
type Channel struct {
	ID       int64       `json:"id"`
	TenantID int64       `json:"tenant_id"`
	Name     string      `json:"name"`
	Kind     ChannelKind `json:"kind"`
	Enabled  bool        `json:"enabled"`

	// Config is the half of the configuration that is not secret, so that an operator
	// chasing a misdirected message can see where it went without performing the most
	// sensitive read in the product.
	Config ChannelConfig `json:"config"`

	// Endpoint is the display rendering: a host, a port, a truncated path. Safe to log.
	Endpoint string `json:"endpoint"`
	// SecretFP is six hex characters of a per-tenant keyed MAC over the secret. It
	// exists so a rotation is visible; a constant mask renders a rotation and a no-op
	// identically, and then nobody can confirm the rotation took.
	SecretFP string `json:"secret_fp"`
	// HasSecret says whether a secret is stored at all, which is how the page
	// distinguishes "configured" from "half configured" without opening the envelope.
	HasSecret bool `json:"has_secret"`

	LastAttemptAt  *time.Time `json:"last_attempt_at,omitempty"`
	LastSuccessAt  *time.Time `json:"last_success_at,omitempty"`
	LastError      string     `json:"last_error,omitempty"`
	ConsecFailures int        `json:"consec_failures"`

	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
	CreatedBy string    `json:"created_by,omitempty"`
}

// ChannelConfig carries the non-secret settings for every kind. One struct rather than
// a per-kind union because it is stored as JSONB and read by a UI that has to render
// whichever kind it is handed; the fields a kind does not use stay zero.
type ChannelConfig struct {
	// --- webhook -----------------------------------------------------------
	// URL is the webhook target. It is here, in the clear, and NOT in the sealed half,
	// for the generic webhook only: a webhook pointed at an internal automation
	// endpoint is a location the operator needs to read back, and it is usually
	// authenticated by a token that is sealed separately. For Slack and PagerDuty the
	// URL or key carries the authority on its own and lives in the envelope instead.
	URL string `json:"url,omitempty"`
	// Method is POST unless something downstream insists otherwise.
	Method string `json:"method,omitempty"`
	// Headers are added verbatim. Hop-by-hop and authorisation headers are rejected at
	// save time: an Authorization header typed here would be stored in the clear,
	// returned by the API and written to the audit trail, which is the one shape of
	// credential leak a notification subsystem can introduce on its own.
	Headers map[string]string `json:"headers,omitempty"`
	// AuthHeader names the header the sealed token is sent in, default Authorization.
	AuthHeader string `json:"auth_header,omitempty"`

	// --- slack -------------------------------------------------------------
	// SlackChannel overrides the room the incoming webhook was bound to. Honoured only
	// by legacy webhooks; newer ones ignore it, which is worth knowing before an
	// operator concludes the product dropped the setting.
	SlackChannel string `json:"slack_channel,omitempty"`
	Username     string `json:"username,omitempty"`
	IconEmoji    string `json:"icon_emoji,omitempty"`

	// --- email ---------------------------------------------------------------
	SMTPHost string   `json:"smtp_host,omitempty"`
	SMTPPort int      `json:"smtp_port,omitempty"`
	SMTPUser string   `json:"smtp_user,omitempty"`
	From     string   `json:"from,omitempty"`
	To       []string `json:"to,omitempty"`
	// TLSMode is starttls, implicit or none. There is no "opportunistic": a mode that
	// silently continues in the clear when STARTTLS is refused is how a password ends
	// up on the wire, and the operator who chose it believed they had chosen TLS.
	TLSMode string `json:"tls_mode,omitempty"`

	// --- pagerduty -----------------------------------------------------------
	// PagerDutyURL overrides the enqueue endpoint. Present because routing keys are
	// region-bound -- a key issued in one region is rejected in another -- and the
	// product should not have to ship a new build to reach a region it has not
	// enumerated.
	PagerDutyURL string `json:"pagerduty_url,omitempty"`
}

// ---------------------------------------------------------------------------
// Routes
// ---------------------------------------------------------------------------

// NotifyRoute decides which alerts reach one channel.
//
// The name carries the prefix because model.Route is already a forwarding-table entry,
// and to the network engineers this product is for, an unqualified "route" means that
// and nothing else. Two kinds of route in one package, one of them silently meaning
// "notification rule", is the sort of thing that reads fine until somebody greps.
type NotifyRoute struct {
	ID        int64  `json:"id"`
	TenantID  int64  `json:"tenant_id"`
	ChannelID int64  `json:"channel_id"`
	Name      string `json:"name"`
	Enabled   bool   `json:"enabled"`

	// ChannelName and ChannelKind are joined in on read, not stored. A route list that
	// can only print "channel 4" has made the operator do the lookup.
	ChannelName string      `json:"channel_name,omitempty"`
	ChannelKind ChannelKind `json:"channel_kind,omitempty"`

	MinSeverity Severity `json:"min_severity"`
	Selector    Selector `json:"selector"`

	OnFire     bool `json:"on_fire"`
	OnResolve  bool `json:"on_resolve"`
	OnAck      bool `json:"on_ack"`
	OnIncident bool `json:"on_incident"`

	IncludeSuppressed bool `json:"include_suppressed"`

	GroupWindow   time.Duration `json:"group_window"`
	MaxPerMessage int           `json:"max_per_message"`

	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
	CreatedBy string    `json:"created_by,omitempty"`
}

// WantsKind reports whether this route asked for an event of this kind.
func (r NotifyRoute) WantsKind(kind NotifyKind) bool {
	switch kind {
	case NotifyAlertFire:
		return r.OnFire
	case NotifyAlertWithheld:
		return r.OnFire && r.IncludeSuppressed
	case NotifyAlertResolve:
		return r.OnResolve
	case NotifyAlertAck:
		return r.OnAck
	case NotifyIncidentOpen, NotifyIncidentResolve:
		return r.OnIncident
	case NotifyTest, NotifyReportReady, NotifyPushFinished, NotifySLABreach, NotifySLARisk,
		NotifyComplianceViolation, NotifyNodeLost, NotifyNodeBack:
		// Addressed, not matched. A test is sent to a channel by a person who just
		// asked for it, and refusing it because the route filters on severity would
		// teach the operator that the button is broken; a report is sent to the
		// channel its definition names. Neither consults a route at all, and this
		// branch exists so that a future caller which does consult one is not silently
		// refused.
		return true
	}
	return false
}

// ---------------------------------------------------------------------------
// The outbox
// ---------------------------------------------------------------------------

// NotifyKind is what happened that someone may want to hear about.
type NotifyKind string

const (
	NotifyAlertFire NotifyKind = "alert.fire"
	// NotifyAlertWithheld says that the engine has held an alert back, and why. Only a route
	// that asks for such alerts gets it. It is a kind of its own and not an alert.fire with a
	// remark: the same alert may fire after all, and that has to arrive as news and not be taken
	// for a repetition, by a reader, by a program behind a webhook, or by a paging vendor.
	NotifyAlertWithheld   NotifyKind = "alert.withheld"
	NotifyAlertResolve    NotifyKind = "alert.resolve"
	NotifyAlertAck        NotifyKind = "alert.ack"
	NotifyIncidentOpen    NotifyKind = "incident.open"
	NotifyIncidentResolve NotifyKind = "incident.resolve"
	// NotifyReportReady announces a finished report. It is not a fault: it carries no
	// severity worth escalating, it is never grouped with alerts, and a paging channel
	// refuses it at save time -- the first report to arrive at 06:00 on a pager is the
	// last thing anybody reads from that integration before muting it.
	NotifyReportReady NotifyKind = "report.ready"
	// NotifyPushFinished announces a finished configuration change. Like a report it is
	// addressed rather than routed, and like a report it is kept off paging channels --
	// but for the opposite reason. A report on a pager is noise; a CHANGE on a pager is
	// an incident that has not happened yet, and the product should not be the thing
	// that cries wolf before the alerting does. The change is announced where people
	// read, and the alerts it causes page on their own.
	NotifyPushFinished NotifyKind = "push.finished"
	// NotifySLABreach says an error budget has been spent. It is addressed like a
	// report rather than routed like a fault, and it is deliberately NOT allowed to
	// page, which deserves an argument because the instinct runs the other way.
	//
	// A breach is a fact about a period that has already happened. By the time the
	// budget is gone the outages that spent it have each already paged on their own,
	// through the alerting engine, in seconds -- and paging a second time for the
	// accounting consequence of pages already sent is how a product teaches an on-call
	// engineer that its pages are not worth reading. The breach goes where the team
	// does its planning, because what it requires is a decision about the next period,
	// not somebody waking up.
	NotifySLABreach NotifyKind = "sla.breach"
	// NotifySLARisk says a budget is on course to be spent before the period ends. It
	// is the only forward-looking thing this product sends, and the one message here
	// that can still change an outcome: there is time left to act, which is the whole
	// reason for tracking a budget rather than reporting a month in arrears.
	NotifySLARisk NotifyKind = "sla.at_risk"
	// NotifyComplianceViolation says devices have started violating a policy. Addressed
	// to the channel the policy names and kept off paging channels, and of the four
	// refusals this is the easiest to argue: nothing is down. A device is configured in
	// a way somebody decided it should not be, it was probably configured that way an
	// hour ago by a person who is still at their desk, and it will be exactly as
	// misconfigured in the morning. What it needs is a change request, and a page is
	// not how one of those is raised.
	//
	// One message per policy per sweep, however many devices -- see
	// store.AnnounceComplianceViolations for how that is made true with more than one
	// collector.
	NotifyComplianceViolation NotifyKind = "compliance.violation"
	// NotifyNodeLost says that one of the servers this product runs on has gone, and
	// NotifyNodeBack that it has returned. Addressed to the channel in the configuration file,
	// and kept off paging channels: by the time it is sent another server has taken the
	// work over, and what is missing is the spare.
	NotifyNodeLost NotifyKind = "node.lost"
	NotifyNodeBack NotifyKind = "node.back"
	NotifyTest     NotifyKind = "test"
)

// Addressed reports whether this kind goes to a channel somebody named rather than to
// whichever routes match it. Tests and reports are both addressed: a route exists to
// decide which of many faults reach a destination, and neither of these is one of many
// faults.
func (k NotifyKind) Addressed() bool {
	return k == NotifyTest || k == NotifyReportReady || k == NotifyPushFinished ||
		k == NotifySLABreach || k == NotifySLARisk || k == NotifyComplianceViolation ||
		k == NotifyNodeLost || k == NotifyNodeBack
}

// Pages reports whether a kind may be delivered to a channel that wakes somebody. The
// addressed kinds may not: a finished report, a change that went in, a breached objective
// and a compliance violation are all things to read in the morning. Each is refused where
// its channel is chosen, and that is not enough, because a channel can be turned into a
// paging one afterwards with messages already waiting on it. A test is the exception, and
// is asked for by the person it reaches.
func (k NotifyKind) Pages() bool { return !k.Addressed() || k == NotifyTest }

// Resolving reports whether the kind closes something rather than opening it. The
// distinction drives the PagerDuty event_action and the subject line's verb.
func (k NotifyKind) Resolving() bool {
	return k == NotifyAlertResolve || k == NotifyIncidentResolve
}

// OutboxState is where a pending notification has got to.
type OutboxState string

const (
	OutboxPending OutboxState = "pending"
	OutboxSent    OutboxState = "sent"
	// OutboxFailed is terminal: the attempt budget is spent, or the far end refused in
	// a way that retrying cannot fix.
	OutboxFailed OutboxState = "failed"
	// OutboxDropped is terminal and is NOT a failure. The message was no longer wanted when
	// it came due: the channel had been disabled, or an alert was over before word came that
	// somebody looks after it. The row says which. Kept apart from failed because an operator reading "12 failed"
	// will go looking for a broken endpoint, and finding that somebody turned a channel
	// off is a different morning.
	OutboxDropped OutboxState = "dropped"
)

// Notification is one thing a human may want to be told, frozen at the moment it was
// decided. Everything a message renders comes from here and nothing is re-queried at
// send time -- see the outbox table's header for why.
type Notification struct {
	Kind     NotifyKind `json:"kind"`
	Severity Severity   `json:"severity"`

	// Title is one line. Body is the detail. Both are already in the operator's terms:
	// rendering happens once, at enqueue, so that the same words reach every channel
	// and a digest can quote them.
	Title string `json:"title"`
	Body  string `json:"body"`

	DeviceID       int64  `json:"device_id,omitempty"`
	DeviceHostname string `json:"device_hostname,omitempty"`
	DeviceIP       string `json:"device_ip,omitempty"`
	SiteName       string `json:"site_name,omitempty"`
	IfName         string `json:"if_name,omitempty"`

	AlertID    int64   `json:"alert_id,omitempty"`
	IncidentID int64   `json:"incident_id,omitempty"`
	RuleName   string  `json:"rule_name,omitempty"`
	Metric     string  `json:"metric,omitempty"`
	Value      float64 `json:"value,omitempty"`
	Threshold  float64 `json:"threshold,omitempty"`

	// AlertCount and SuppressedCount are set on an incident, and are the number the
	// product is actually selling: how many raw alerts this one message replaced.
	AlertCount      int `json:"alert_count,omitempty"`
	SuppressedCount int `json:"suppressed_count,omitempty"`

	RootCauseHostname string `json:"root_cause_hostname,omitempty"`

	// SuppressReason is why the alert is withheld, on a message that says so. WasWithheld is
	// set on what follows for the same alert: the route has been told that it was withheld.
	SuppressReason SuppressReason `json:"suppress_reason,omitempty"`
	WasWithheld    bool           `json:"was_withheld,omitempty"`

	// Actor is who did it, on an acknowledgement.
	Actor string `json:"actor,omitempty"`

	// ReportRunID and the fields beside it are set on a finished report. The headline
	// is carried as already-rendered text in Title and Body like everything else here,
	// so a channel does not need to know what a percentile is; these are for a
	// consumer of the webhook payload that wants to fetch the run itself.
	ReportRunID int64  `json:"report_run_id,omitempty"`
	ReportKind  string `json:"report_kind,omitempty"`
	ReportRows  int    `json:"report_rows,omitempty"`

	// PushJobID and the fields beside it are set on a finished configuration change.
	// DevicesChanged is the number that matters in a channel: everything else in this
	// product reports on what the network did, and this reports on what we did to it.
	PushJobID      int64  `json:"push_job_id,omitempty"`
	PushKind       string `json:"push_kind,omitempty"`
	PushRisk       string `json:"push_risk,omitempty"`
	DevicesChanged int    `json:"devices_changed,omitempty"`
	DevicesFailed  int    `json:"devices_failed,omitempty"`

	// SLAPeriodID and the fields beside it are set on a breach or a warning. The
	// attainment is carried as a pointer for the same reason the period stores it that
	// way: an objective nobody could measure has no attainment, and a webhook consumer
	// that reads a zero there would publish an outage that never happened.
	SLAPeriodID    int64    `json:"sla_period_id,omitempty"`
	SLAObjective   string   `json:"sla_objective,omitempty"`
	SLATarget      float64  `json:"sla_target,omitempty"`
	SLAAttained    *float64 `json:"sla_attained,omitempty"`
	SLABudgetSec   int64    `json:"sla_budget_sec,omitempty"`
	SLAConsumedSec int64    `json:"sla_consumed_sec,omitempty"`
	SLAPeriodLabel string   `json:"sla_period_label,omitempty"`

	// CompliancePolicyID and the fields beside it are set on a compliance violation.
	// ComplianceDevices names the devices this message is about, capped;
	// ComplianceCount is how many there were, uncapped, so a consumer that reads ten
	// names does not conclude there were ten. Hostnames only -- a notification never
	// carries a line of configuration, which is the same rule the results table keeps.
	CompliancePolicyID int64    `json:"compliance_policy_id,omitempty"`
	CompliancePolicy   string   `json:"compliance_policy,omitempty"`
	ComplianceStandard string   `json:"compliance_standard,omitempty"`
	ComplianceDevices  []string `json:"compliance_devices,omitempty"`
	ComplianceCount    int      `json:"compliance_count,omitempty"`

	// ServerName is the server that was lost or is back.
	ServerName string `json:"server_name,omitempty"`

	// URL is a deep link back into this product, so the message is a starting point
	// rather than a dead end.
	URL string `json:"url,omitempty"`

	At time.Time `json:"at"`
}

// OutboxItem is one durable obligation to deliver.
type OutboxItem struct {
	ID        int64 `json:"id"`
	TenantID  int64 `json:"tenant_id"`
	ChannelID int64 `json:"channel_id"`
	// RouteID is zero for a test and for a finished report, both of which are
	// addressed to a channel rather than routed to one. Everything else was chosen by a
	// route, and the schema refuses such a row if it cannot say which.
	RouteID int64 `json:"route_id,omitempty"`

	Kind     NotifyKind `json:"kind"`
	DedupKey string     `json:"dedup_key,omitempty"`

	AlertID     *int64 `json:"alert_id,omitempty"`
	IncidentID  *int64 `json:"incident_id,omitempty"`
	ReportRunID *int64 `json:"report_run_id,omitempty"`
	PushJobID   *int64 `json:"push_job_id,omitempty"`
	SLAPeriodID *int64 `json:"sla_period_id,omitempty"`
	// CompliancePolicyID is the subject of a compliance violation.
	CompliancePolicyID *int64 `json:"compliance_policy_id,omitempty"`
	// NodeID is the server that was lost or is back, and on which occasion.
	NodeID   *string  `json:"node_id,omitempty"`
	DeviceID *int64   `json:"device_id,omitempty"`
	Severity Severity `json:"severity"`

	Payload Notification `json:"payload"`

	State         OutboxState `json:"state"`
	Attempts      int         `json:"attempts"`
	NextAttemptAt time.Time   `json:"next_attempt_at"`
	LastError     string      `json:"last_error,omitempty"`

	CreatedAt time.Time `json:"created_at"`
	// SentAt is when somebody first had the message, or may have had it. It can be set while
	// the message is still tried again, and also on one that failed in the end.
	SentAt *time.Time `json:"sent_at,omitempty"`
	// RetryTo are the mail recipients it is still owed to, where all the others have it.
	RetryTo []string `json:"retry_to,omitempty"`

	// ChannelName is joined in on read for the same reason Route.ChannelName is.
	ChannelName string      `json:"channel_name,omitempty"`
	ChannelKind ChannelKind `json:"channel_kind,omitempty"`
	RouteName   string      `json:"route_name,omitempty"`
}

// ---------------------------------------------------------------------------
// Deliveries
// ---------------------------------------------------------------------------

// DeliveryOutcome is what one attempt achieved.
type DeliveryOutcome string

const (
	DeliverySent     DeliveryOutcome = "sent"
	DeliveryRetrying DeliveryOutcome = "retrying"
	DeliveryFailed   DeliveryOutcome = "failed"
	DeliveryDropped  DeliveryOutcome = "dropped"
	// DeliveryBlocked is the product refusing to make the request, not the far end
	// refusing to answer it: the address resolved somewhere a monitoring server must
	// not be made to reach. It is its own outcome because it is the only one that
	// indicts the configuration rather than the network, and an operator who sees
	// "blocked" needs to be sent to the channel's URL, not to their firewall.
	DeliveryBlocked DeliveryOutcome = "blocked"
)

// Delivery is one attempt, kept whether or not it changed anything.
type Delivery struct {
	ID        int64  `json:"id"`
	TenantID  int64  `json:"tenant_id"`
	OutboxID  *int64 `json:"outbox_id,omitempty"`
	ChannelID int64  `json:"channel_id"`

	Attempt int `json:"attempt"`
	Batched int `json:"batched"`

	StartedAt  time.Time `json:"started_at"`
	DurationMS int       `json:"duration_ms"`

	Outcome    DeliveryOutcome `json:"outcome"`
	StatusCode int             `json:"status_code,omitempty"`
	Error      string          `json:"error,omitempty"`
	Response   string          `json:"response,omitempty"`

	ChannelName string      `json:"channel_name,omitempty"`
	ChannelKind ChannelKind `json:"channel_kind,omitempty"`
}

// ---------------------------------------------------------------------------
// Severity mapping
// ---------------------------------------------------------------------------

// PagerDutySeverity maps this product's five severities onto the four the Events API
// v2 accepts: critical, error, warning and info.
//
// The mapping is lossy in one place and deliberately so. Both minor and warning become
// "warning", because PagerDuty has no fifth level and inventing one makes the event
// rejected rather than approximated. The original severity is carried in
// custom_details.severity on every event, so nothing is lost -- it is just not what
// PagerDuty sorts on.
func PagerDutySeverity(s Severity) string {
	switch s {
	case SevCritical:
		return "critical"
	case SevMajor:
		return "error"
	case SevMinor, SevWarning:
		return "warning"
	}
	return "info"
}

// SeverityColour is the accent one severity gets in a rendered message, as a hex
// string. Used by Slack's attachment bar and the HTML mail body.
//
// These are message accents and not the product's own palette: the message is read in
// somebody else's client, against a background this product does not control and in a
// theme it cannot see. They sit beside a severity WORD in every renderer for that
// reason -- a colour bar that is the only thing distinguishing critical from warning
// fails for the reader who cannot see the difference, and fails again in the mail
// client that strips the styling.
func SeverityColour(s Severity) string {
	switch s {
	case SevCritical:
		return "#b4232a"
	case SevMajor:
		return "#c2560f"
	case SevMinor:
		return "#b07d12"
	case SevWarning:
		return "#8a6d1b"
	}
	return "#4a6a86"
}
