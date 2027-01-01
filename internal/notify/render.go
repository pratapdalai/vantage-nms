package notify

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/pratapdalai/vantage-nms/internal/model"
	"github.com/pratapdalai/vantage-nms/internal/store"
)

// Rendering happens once, at enqueue, and the result is stored. Every channel then
// formats the same words for its own medium rather than each deriving its own from the
// alert. Two reasons, and the second is the one that bites.
//
// The obvious one is consistency: an operator who reads the Slack message and then the
// email should not have to work out whether they are looking at the same event.
//
// The one that bites is that an alert is a moving object. It is acknowledged, it
// resolves, its count climbs; a message rendered at send time from an alert id would
// describe the alert as it is when the webhook finally answers, which may be an hour
// after the thing it is reporting. The worst form of this is a digest built from a
// query -- "3 devices unreachable" assembled at send time can report a moment that
// never existed, because by then one recovered and two more failed. A notification is a
// statement about a time, so it carries that time's facts and is never refreshed.

// A deliberate omission: none of these lines contains the value of anything this
// product keeps secret. A notification travels to a chat room, an inbox and a paging
// vendor, none of which are inside the trust boundary the credential store assumes, and
// a message is the easiest place in a product for a secret to escape by accident.

// renderAlert turns an alert into the message that will be delivered for it.
func renderAlert(kind model.NotifyKind, a model.Alert, dev model.Device, iface *model.Interface,
	siteName, ruleName, baseURL, actor string) model.Notification {

	n := model.Notification{
		Kind:           kind,
		Severity:       a.Severity,
		DeviceID:       dev.ID,
		DeviceHostname: dev.Hostname,
		SiteName:       siteName,
		AlertID:        a.ID,
		RuleName:       ruleName,
		Metric:         a.Metric,
		Value:          a.Value,
		Threshold:      a.Threshold,
		Actor:          actor,
		At:             a.LastSeenAt,
	}
	if dev.MgmtIP.IsValid() {
		n.DeviceIP = dev.MgmtIP.String()
	}
	if iface != nil {
		n.IfName = iface.Name
	}
	if a.RootCauseDeviceID != nil {
		if rc, ok := a.Enrichment["root_cause_hostname"].(string); ok {
			n.RootCauseHostname = rc
		}
	}

	where := dev.Hostname
	if where == "" {
		where = n.DeviceIP
	}
	if n.IfName != "" {
		where += " " + n.IfName
	}

	switch kind {
	case model.NotifyAlertFire:
		n.Title = fmt.Sprintf("%s: %s", strings.ToUpper(string(a.Severity)), a.Summary)
		n.At = firstTime(a.FiredAt, a.StartsAt)
	case model.NotifyAlertWithheld:
		// Before anything else, and with the reason. Read as an alert like any other, it would
		// have somebody get up for what they were meant to be spared.
		n.SuppressReason = a.SuppressReason
		short, _ := withheldBecause(a.SuppressReason, n.RootCauseHostname)
		n.Title = fmt.Sprintf("Withheld (%s): %s: %s", short, strings.ToUpper(string(a.Severity)), a.Summary)
		n.At = a.StartsAt
	case model.NotifyAlertResolve:
		// "Resolved" first, because the reader is scanning a list and the one thing
		// they need from this message is that it is not a new fault.
		n.Title = fmt.Sprintf("Resolved: %s", a.Summary)
		n.At = firstTime(a.ResolvedAt, a.LastSeenAt)
	case model.NotifyAlertAck:
		who := actor
		if who == "" {
			who = "someone"
		}
		n.Title = fmt.Sprintf("Acknowledged by %s: %s", who, a.Summary)
		n.At = firstTime(a.AckedAt, a.LastSeenAt)
	}

	var b strings.Builder
	if kind == model.NotifyAlertResolve && a.EndedBecause != "" {
		// Nobody has seen the condition end, and "resolved" alone would say that somebody had.
		b.WriteString(a.EndedBecause + "\n")
	}
	if kind == model.NotifyAlertWithheld {
		_, why := withheldBecause(a.SuppressReason, n.RootCauseHostname)
		fmt.Fprintf(&b, "Vantage does not alert on this, because %s. This channel is told because its route also asks for withheld alerts. If the alert fires after all, that is a message of its own.\n", why)
	}
	fmt.Fprintf(&b, "Device: %s", where)
	if n.DeviceIP != "" && n.DeviceIP != dev.Hostname {
		fmt.Fprintf(&b, " (%s)", n.DeviceIP)
	}
	b.WriteString("\n")
	if siteName != "" {
		fmt.Fprintf(&b, "Site: %s\n", siteName)
	}
	if ruleName != "" {
		fmt.Fprintf(&b, "Rule: %s\n", ruleName)
	}
	if a.Metric != "" {
		fmt.Fprintf(&b, "Measured: %s = %s (threshold %s %s)\n",
			a.Metric, trimFloat(a.Value),
			comparisonWord(a.Threshold, a.Value), trimFloat(a.Threshold))
	}
	if a.Count > 1 && kind != model.NotifyAlertResolve {
		fmt.Fprintf(&b, "Re-breached %d times since it opened\n", a.Count)
	}
	if n.RootCauseHostname != "" && n.RootCauseHostname != dev.Hostname {
		// The single most useful line in the message when it is present: it is the
		// difference between paging someone to the victim and paging them to the cause.
		fmt.Fprintf(&b, "Probable cause: %s\n", n.RootCauseHostname)
	}
	if down, ok := enrichInt(a.Enrichment, model.EnrichmentBehind); ok && down > 0 {
		fmt.Fprintf(&b, "Devices reached through this one: %d\n", down)
	}
	if changed, ok := a.Enrichment["recent_config_change"].(string); ok && changed != "" {
		// Worth its own line: a fault that began shortly after a configuration change
		// usually has its cause in that change, and the responder would otherwise go
		// looking for it last.
		fmt.Fprintf(&b, "Recent configuration change: %s\n", changed)
	}
	n.Body = strings.TrimRight(b.String(), "\n")

	if baseURL != "" {
		n.URL = fmt.Sprintf("%s/alerts?alert=%d", strings.TrimRight(baseURL, "/"), a.ID)
	}
	return n
}

// withheldBecause says in a few words, and in a clause, why an alert is withheld.
func withheldBecause(reason model.SuppressReason, rootCause string) (short, clause string) {
	switch reason {
	case model.SuppressDependency:
		if rootCause != "" {
			// Which need not be above this one: it can be a neighbour that it has lost.
			return rootCause + " is down", rootCause + " is down, and this is most likely a consequence of that"
		}
		return "another device is down", "a device it depends on is down"
	case model.SuppressMaintenance:
		return "maintenance", "the device is in a maintenance window"
	case model.SuppressCollectorScope:
		return "most devices unseen", "most of the estate stopped answering at once, which is more often the collector or its path than that many faults"
	case model.SuppressFlapping:
		return "flapping", "it keeps opening and closing"
	case model.SuppressParentAlert:
		return "part of another alert", "it is part of another alert"
	}
	return string(reason), fmt.Sprintf("of the reason %q", reason)
}

// renderIncident turns an incident into a message.
//
// An incident is the thing the product exists to deliver: one message naming the
// device that broke, in place of the four hundred naming the devices that merely
// noticed. The alert count is in the title rather than the body because it is the
// number that tells the reader how much they are not being sent.
func renderIncident(kind model.NotifyKind, inc model.Incident, baseURL string) model.Notification {
	n := model.Notification{
		Kind:              kind,
		Severity:          inc.Severity,
		IncidentID:        inc.ID,
		AlertCount:        inc.AlertCount,
		SuppressedCount:   inc.SuppressedCount,
		RootCauseHostname: inc.RootCauseHostname,
		At:                inc.StartsAt,
	}
	if inc.RootCauseDeviceID != nil {
		n.DeviceID = *inc.RootCauseDeviceID
		n.DeviceHostname = inc.RootCauseHostname
	}

	switch kind {
	case model.NotifyIncidentOpen:
		n.Title = fmt.Sprintf("%s: %s", strings.ToUpper(string(inc.Severity)), inc.Title)
	case model.NotifyIncidentResolve:
		n.Title = "Resolved: " + inc.Title
		if inc.ResolvedAt != nil {
			n.At = *inc.ResolvedAt
		}
	}

	var b strings.Builder
	if inc.RootCauseHostname != "" {
		fmt.Fprintf(&b, "Probable cause: %s\n", inc.RootCauseHostname)
	}
	fmt.Fprintf(&b, "Alerts collapsed into this incident: %d\n", inc.AlertCount)
	if inc.SuppressedCount > 0 {
		// Said in the message rather than only in the UI, because this is the number
		// that justifies the quiet: the reader can see what they were spared and go
		// and check it if they do not believe the correlation.
		fmt.Fprintf(&b, "Alerts withheld as consequences of it: %d\n", inc.SuppressedCount)
	}
	if ev, ok := inc.Enrichment["evidence"].(string); ok && ev != "" {
		fmt.Fprintf(&b, "Evidence: %s\n", ev)
	}
	n.Body = strings.TrimRight(b.String(), "\n")

	if baseURL != "" {
		n.URL = fmt.Sprintf("%s/incidents/%d", strings.TrimRight(baseURL, "/"), inc.ID)
	}
	return n
}

// renderTest is the message the "send a test" button delivers.
//
// It says what it is in the first line, deliberately. A test notification that looks
// like a real one teaches a room to distrust the channel, and somebody will always
// send one during an incident.
func renderTest(chName string, baseURL, actor string, now timeNow) model.Notification {
	n := model.Notification{
		Kind:     model.NotifyTest,
		Severity: model.SevInfo,
		Title:    fmt.Sprintf("Test notification from Vantage (%s)", chName),
		Actor:    actor,
		At:       now(),
	}
	var b strings.Builder
	b.WriteString("This is a test. No fault has been detected.\n")
	if actor != "" {
		fmt.Fprintf(&b, "Requested by %s.\n", actor)
	}
	b.WriteString("If you are reading it, this channel can reach you.")
	n.Body = b.String()
	if baseURL != "" {
		n.URL = strings.TrimRight(baseURL, "/") + "/notifications"
	}
	return n
}

// comparisonWord renders the threshold relation the way an operator reads it, rather
// than echoing the rule's operator code.
func comparisonWord(threshold, value float64) string {
	if value < threshold {
		return "below"
	}
	return "above"
}

// trimFloat prints a number the way a person would write it: no trailing zeros, and no
// exponent for the magnitudes a metric actually takes.
func trimFloat(f float64) string {
	s := strconv.FormatFloat(f, 'f', 2, 64)
	s = strings.TrimRight(s, "0")
	s = strings.TrimRight(s, ".")
	if s == "" || s == "-" {
		return "0"
	}
	return s
}

func enrichInt(m map[string]any, key string) (int, bool) {
	switch v := m[key].(type) {
	case int:
		return v, true
	case int64:
		return int(v), true
	case float64:
		// Anything that has been through JSON arrives as a float64, which is every
		// enrichment read back from the database.
		return int(v), true
	}
	return 0, false
}

// renderSLA is the message a breach or a warning announces itself with.
//
// The budget is the headline, not the percentage, and that ordering is the one editorial
// decision in this function. "Availability fell to 99.82%" invites a reader to compare it
// with 99.9% and conclude that it is nearly fine; "3h11m of the 43m budget spent" is the
// same fact in a form that cannot be read as nearly fine. The percentage follows, because
// that is the number in the contract.
//
// A warning says what is left and when it runs out. A breach says by how much it was
// exceeded. Neither is sent more than once per period -- see the unique index in 0017 --
// and neither goes to a paging channel.
func renderSLA(kind model.NotifyKind, obj model.SLAObjective, p model.SLAPeriod,
	baseURL string, now timeNow) model.Notification {

	n := model.Notification{
		Kind: kind,
		// Warning on a breach, not critical. This is deliberate and is the same
		// judgement the kind's own comment makes: the outages that spent the budget have
		// each already alerted at their own severity, and an accounting consequence of
		// alerts already raised does not outrank them. A breach that arrived as
		// critical would be the loudest message in the product for something nobody can
		// act on in the next five minutes.
		Severity:       model.SevWarning,
		SLAPeriodID:    p.ID,
		SLAObjective:   obj.Name,
		SLATarget:      p.TargetPct,
		SLAAttained:    p.AttainedPct,
		SLABudgetSec:   p.BudgetSec,
		SLAConsumedSec: p.ConsumedSec,
		SLAPeriodLabel: p.Label(),
		At:             now(),
	}
	if kind == model.NotifySLARisk {
		n.Severity = model.SevInfo
	}

	var b strings.Builder
	if kind == model.NotifySLABreach {
		n.Title = fmt.Sprintf("SLA breached: %s (%s)", obj.Name, p.Label())
		fmt.Fprintf(&b, "Error budget: %s of %s spent.\n",
			model.ShortDuration(p.Consumed()), model.ShortDuration(p.Budget()))
		if over := p.ConsumedSec - p.BudgetSec; over > 0 {
			fmt.Fprintf(&b, "Exceeded by %s.\n",
				model.ShortDuration(time.Duration(over)*time.Second))
		}
	} else {
		n.Title = fmt.Sprintf("SLA at risk: %s (%s)", obj.Name, p.Label())
		fmt.Fprintf(&b, "Error budget: %s of %s spent, %s left.\n",
			model.ShortDuration(p.Consumed()), model.ShortDuration(p.Budget()),
			model.ShortDuration(p.Remaining()))
		if p.BurnRate != nil {
			fmt.Fprintf(&b, "Burning at %sx the sustainable rate.\n", trimFloat(*p.BurnRate))
		}
		if p.ExhaustsAt != nil {
			fmt.Fprintf(&b, "On course to run out on %s, before the period ends.\n",
				p.ExhaustsAt.UTC().Format("2 Jan 15:04 MST"))
		}
	}

	if p.AttainedPct != nil {
		fmt.Fprintf(&b, "Availability: %s%% against a target of %s%%.\n",
			trimFloat(*p.AttainedPct), trimFloat(p.TargetPct))
	}
	// The denominator travels with the number, here as everywhere. A message that says
	// "99.82%" without saying how much of the period was watched is the message that
	// gets quoted back during the contract review.
	fmt.Fprintf(&b, "Measured: %s%% of the period, across %d device(s).\n",
		trimFloat(p.CoveragePct), p.Devices)
	if p.DevicesMissing > 0 {
		fmt.Fprintf(&b, "Not measured at all: %d device(s).\n", p.DevicesMissing)
	}
	if p.WorstDevice != "" && p.WorstPct != nil {
		fmt.Fprintf(&b, "Worst device: %s at %s%%.\n", p.WorstDevice, trimFloat(*p.WorstPct))
	}
	if p.MaintenanceSec > 0 || p.DependencySec > 0 {
		// Named explicitly, because these are the two exclusions that made the figure
		// better than the raw downtime, and a reader who cannot see them cannot defend
		// the number.
		fmt.Fprintf(&b, "Excluded: %s planned, %s attributed upstream.\n",
			model.ShortDuration(time.Duration(p.MaintenanceSec)*time.Second),
			model.ShortDuration(time.Duration(p.DependencySec)*time.Second))
	}

	if baseURL != "" {
		n.URL = fmt.Sprintf("%s/sla/%d", strings.TrimRight(baseURL, "/"), obj.ID)
		fmt.Fprintf(&b, "\n%s", n.URL)
	}
	n.Body = strings.TrimRight(b.String(), "\n")
	return n
}

// renderCompliance is the message a policy's new violations are announced with.
//
// Three decisions, each of which is a thing this message declines to do.
//
// It names devices and never quotes configuration. The finding that explains the
// violation is one click away, behind the same permission as the configuration it cites;
// a chat room has no such permission, and a line of configuration pasted into one is
// there for good.
//
// It carries the policy's whole position and not only what is new. "3 devices in
// violation" reads very differently beside "of 4 assessed" than beside "of 900", and
// differently again beside "600 not assessed" -- a reader given only the 3 will supply
// the reassuring denominator themselves.
//
// It is never critical, whatever the policy's severity. Critical in this product means
// something is down, and nothing is: the scale tops out one step below for a message
// whose remedy is a change request.
func renderCompliance(p model.CompliancePolicy, hostnames []string,
	posture model.CompliancePosture, baseURL string, now timeNow) model.Notification {

	total := len(hostnames)
	named := hostnames
	if len(named) > maxNamedDevices {
		named = named[:maxNamedDevices]
	}
	n := model.Notification{
		Kind:               model.NotifyComplianceViolation,
		Severity:           complianceNotifySeverity(p.Severity),
		Title:              fmt.Sprintf("Compliance: %s in violation of %s", deviceCount(total), p.Name),
		CompliancePolicyID: p.ID,
		CompliancePolicy:   p.Name,
		ComplianceStandard: p.Standard,
		ComplianceDevices:  append([]string(nil), named...),
		ComplianceCount:    total,
		At:                 now(),
	}

	var b strings.Builder
	if p.Standard != "" {
		fmt.Fprintf(&b, "Standard: %s\n", p.Standard)
	}
	fmt.Fprintf(&b, "Policy severity: %s\n", p.Severity.Label())
	// "Newly reported" and not "newly in violation": a policy that was given a channel
	// after its violations began reports them once, here, and they are not new.
	fmt.Fprintf(&b, "Newly reported: %s", strings.Join(named, ", "))
	if more := total - len(named); more > 0 {
		fmt.Fprintf(&b, " and %d more", more)
	}
	b.WriteString("\n")

	fmt.Fprintf(&b, "Policy now: %d in violation, %d compliant, %d waived, of %s assessed.\n",
		posture.Fail, posture.Pass, posture.Waived, deviceCount(posture.Assessed()))
	if gap := posture.Unknown + posture.Errored; gap > 0 {
		// Said separately and in so many words, because it is the half of the estate
		// the figures above say nothing about.
		fmt.Fprintf(&b, "Not assessed: %s.\n", deviceCount(gap))
	}

	if baseURL != "" {
		n.URL = fmt.Sprintf("%s/compliance/%d", strings.TrimRight(baseURL, "/"), p.ID)
		fmt.Fprintf(&b, "\n%s", n.URL)
	}
	n.Body = strings.TrimRight(b.String(), "\n")
	return n
}

// complianceNotifySeverity maps a policy's severity onto the notification scale, one
// step down: see renderCompliance for why the top of that scale is not used.
func complianceNotifySeverity(s model.ComplianceSeverity) model.Severity {
	switch s {
	case model.ComplianceCritical:
		return model.SevMajor
	case model.ComplianceHigh:
		return model.SevMinor
	case model.ComplianceMedium:
		return model.SevWarning
	}
	return model.SevInfo
}

func deviceCount(n int) string {
	if n == 1 {
		return "1 device"
	}
	return fmt.Sprintf("%d devices", n)
}

// renderReport is the message a finished report announces itself with.
//
// The headline figures are rendered here, once, in the operator's terms -- so that a
// channel does not have to know what a 95th percentile is, and so that the same
// sentence reaches a chat room, a mailbox and a webhook consumer. What it must not do
// is reduce the report to one number: "availability 99.94%" invites the reader to stop
// there, and the whole argument of this subsystem is that the figure means nothing
// without its coverage beside it. So the message carries the denominator too, and then
// a link, because the point of announcing a report is that somebody opens it.
func renderReport(run model.ReportRun, baseURL string, now timeNow) model.Notification {
	n := model.Notification{
		Kind:        model.NotifyReportReady,
		Severity:    model.SevInfo,
		Title:       fmt.Sprintf("%s report ready: %s", run.Kind.Label(), run.Name),
		ReportRunID: run.ID,
		ReportKind:  string(run.Kind),
		ReportRows:  run.RowCount,
		At:          now(),
	}

	var b strings.Builder
	fmt.Fprintf(&b, "Period: %s\n", run.PeriodLabel())
	fmt.Fprintf(&b, "Subjects: %d\n", run.RowCount)

	switch run.Kind {
	case model.ReportAvailability:
		if v, ok := summaryFloat(run.Summary, "mean_up_pct"); ok {
			fmt.Fprintf(&b, "Mean availability: %s%%\n", trimFloat(v))
		}
		if v, ok := summaryFloat(run.Summary, "worst_up_pct"); ok {
			fmt.Fprintf(&b, "Worst device: %s%%\n", trimFloat(v))
		}
		if v, ok := summaryFloat(run.Summary, "devices_no_data"); ok && v > 0 {
			// Named before the failures, because a device nobody measured is a worse
			// finding than a device that was measured and was down.
			fmt.Fprintf(&b, "Not measured at all: %d device(s)\n", int(v))
		}
		if v, ok := summaryFloat(run.Summary, "sla_missed"); ok {
			target, _ := summaryFloat(run.Summary, "sla_target")
			fmt.Fprintf(&b, "Below %s%%: %d device(s)\n", trimFloat(target), int(v))
		}
		if v, ok := summaryFloat(run.Summary, "outages"); ok {
			fmt.Fprintf(&b, "Outages: %d\n", int(v))
		}
	case model.ReportCapacity:
		if v, ok := summaryFloat(run.Summary, "over_threshold"); ok {
			threshold, _ := summaryFloat(run.Summary, "threshold_pct")
			fmt.Fprintf(&b, "Already over %s%%: %d\n", trimFloat(threshold), int(v))
		}
		if v, ok := summaryFloat(run.Summary, "within_90_days"); ok {
			fmt.Fprintf(&b, "Projected to reach it within 90 days: %d\n", int(v))
		}
		if v, ok := summaryFloat(run.Summary, "soonest_days"); ok {
			fmt.Fprintf(&b, "Soonest: %s days\n", trimFloat(v))
		}
		if v, ok := summaryFloat(run.Summary, "declined_to_project"); ok && v > 0 {
			fmt.Fprintf(&b, "No projection offered for %d (not enough of a trend)\n", int(v))
		}
	case model.ReportInventory:
		if v, ok := summaryFloat(run.Summary, "devices"); ok {
			fmt.Fprintf(&b, "Devices: %d\n", int(v))
		}
		if v, ok := summaryFloat(run.Summary, "silent"); ok && v > 0 {
			fmt.Fprintf(&b, "Monitored but silent: %d\n", int(v))
		}
		if v, ok := summaryFloat(run.Summary, "no_serial"); ok && v > 0 {
			fmt.Fprintf(&b, "No serial number recorded: %d\n", int(v))
		}
	}
	n.Body = strings.TrimRight(b.String(), "\n")

	if baseURL != "" {
		n.URL = fmt.Sprintf("%s/reports/runs/%d", strings.TrimRight(baseURL, "/"), run.ID)
	}
	return n
}

// summaryFloat reads a number out of a run's summary.
//
// The summary is JSONB, so everything numeric arrives as a float64 when it has been
// through the database and as whatever the computation produced when it has not. Both
// paths reach this renderer -- a scheduled run announces the row it just wrote, a
// re-announcement reads it back -- so both are handled rather than one being assumed.
func summaryFloat(summary map[string]any, key string) (float64, bool) {
	v, ok := summary[key]
	if !ok {
		return 0, false
	}
	switch n := v.(type) {
	case float64:
		return n, true
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	}
	return 0, false
}

// renderPush turns a finished configuration change into a message.
//
// The one notification in this product that reports on what WE did rather than on what
// the network did, and it is written for the reader who is about to be paged by it:
// somebody who will see alerts from these devices in the next few minutes and needs to
// know in one line whether they were caused by this.
//
// So the devices that went wrong are named, and the ones that worked are counted. Forty
// hostnames is a message nobody reads; "38 changed, 2 failed: core-sw-3, core-sw-7" is
// one somebody acts on.
func renderPush(job model.PushJob, tasks []model.PushTask, baseURL string, now timeNow) model.Notification {
	n := model.Notification{
		Kind: model.NotifyPushFinished,
		// Info even on a partial result. The severity scale in this product means "how
		// broken is the network", and a failed push has not broken anything by itself;
		// what it may have broken will arrive as its own alerts, with their own
		// severity, through the suppression engine that exists to group them.
		Severity:       model.SevInfo,
		Title:          fmt.Sprintf("Configuration %s %s: %s", job.Kind.Noun(), pushVerb(job.State), job.Name),
		PushJobID:      job.ID,
		PushKind:       string(job.Kind),
		PushRisk:       string(job.Risk),
		DevicesChanged: job.DevicesChanged,
		DevicesFailed:  job.DevicesFailed,
		Actor:          job.ApprovedBy,
		At:             now(),
	}
	if n.Actor == "" {
		n.Actor = job.RequestedBy
	}

	var b strings.Builder
	fmt.Fprintf(&b, "%s\n", job.Outcome())
	if job.ApprovedBy != "" && job.ApprovedBy != job.RequestedBy {
		fmt.Fprintf(&b, "Asked for by %s, applied by %s\n", job.RequestedBy, job.ApprovedBy)
	} else if job.RequestedBy != "" {
		fmt.Fprintf(&b, "By %s\n", job.RequestedBy)
	}
	if job.Kind == model.PushRestore && job.SourceLabel != "" {
		fmt.Fprintf(&b, "Restored from: %s\n", job.SourceLabel)
	}
	if job.TemplateName != "" {
		fmt.Fprintf(&b, "Template: %s\n", job.TemplateName)
	}
	if job.DevicesNoChange > 0 {
		fmt.Fprintf(&b, "Already correct: %d\n", job.DevicesNoChange)
	}
	if job.DevicesBlocked > 0 {
		fmt.Fprintf(&b, "Blocked before anything was sent: %d\n", job.DevicesBlocked)
	}
	if job.DevicesSkipped > 0 {
		fmt.Fprintf(&b, "Not attempted: %d\n", job.DevicesSkipped)
	}

	// The devices somebody has to do something about, worst first. The caller has
	// already sorted them; this only decides how many to name.
	named := 0
	for _, t := range tasks {
		if !t.NeedsAttention() {
			continue
		}
		if named == 0 {
			b.WriteString("\nNeeds attention:\n")
		}
		if named >= maxNamedDevices {
			fmt.Fprintf(&b, "  … and %d more\n", countNeedingAttention(tasks)-named)
			break
		}
		fmt.Fprintf(&b, "  %s — %s\n", t.Hostname, t.Describe())
		named++
	}

	// The sentence that stops a 3am misdiagnosis. A device that was written to and is in a
	// state nobody knows is the single most urgent line this product can print, and it is
	// said in those words rather than left to be inferred from a state name. One that was
	// not read back because nobody wanted that is not urgent at all.
	unverified, unchecked := 0, 0
	for _, t := range tasks {
		switch {
		case t.Unchecked():
			unchecked++
		case t.State == model.PushTaskUnverified:
			unverified++
		}
	}
	if unverified > 0 {
		fmt.Fprintf(&b, "\n%d device(s) were sent the change, or part of it, and nobody can say "+
			"what state they are in. Look at each of them.\n", unverified)
	}
	if unchecked > 0 {
		fmt.Fprintf(&b, "\n%d device(s) accepted the change and were not read back, as asked, "+
			"so nothing shows that it took effect.\n", unchecked)
	}
	if reverted := countState(tasks, model.PushTaskReverted); reverted > 0 {
		fmt.Fprintf(&b, "\n%d device(s) are putting their own configuration back, "+
			"because the change was not confirmed.\n", reverted)
	}

	n.Body = strings.TrimRight(b.String(), "\n")
	if baseURL != "" {
		n.URL = fmt.Sprintf("%s/changes/%d", strings.TrimRight(baseURL, "/"), job.ID)
	}
	return n
}

// maxNamedDevices is how many hostnames a message carries before it starts counting.
const maxNamedDevices = 10

func pushVerb(s model.PushJobState) string {
	switch s {
	case model.PushJobApplied:
		return "applied"
	case model.PushJobPartial:
		return "partly applied"
	case model.PushJobFailed:
		return "failed"
	case model.PushJobCancelled:
		return "cancelled"
	case model.PushJobPaused:
		return "paused for review"
	default:
		return string(s)
	}
}

func countState(tasks []model.PushTask, want model.PushTaskState) int {
	n := 0
	for _, t := range tasks {
		if t.State == want {
			n++
		}
	}
	return n
}

func countNeedingAttention(tasks []model.PushTask) int {
	n := 0
	for _, t := range tasks {
		if t.NeedsAttention() {
			n++
		}
	}
	return n
}

// renderNode tells of a server that was lost, or that is back.
func renderNode(node store.NodeNotice, baseURL string, now timeNow) model.Notification {
	n := model.Notification{ServerName: node.Name, At: now()}
	if node.Back {
		n.Kind, n.Severity = model.NotifyNodeBack, model.SevInfo
		n.Title = fmt.Sprintf("The monitoring server %s is back", node.Name)
		n.Body = "It does its share of the work again."
	} else {
		n.Kind, n.Severity = model.NotifyNodeLost, model.SevMajor
		n.Title = fmt.Sprintf("The monitoring server %s has been lost", node.Name)
		n.Body = fmt.Sprintf("It was last heard from at %s.", node.LastSeen.UTC().Format("2006-01-02 15:04:05 UTC"))
		left := node.Left()
		if s := left.String(); s != "" {
			n.Body += " " + s
		}
		if len(left.Undone) == 0 {
			n.Body += " Until it is back there is one server fewer to take over if another is lost."
		}
	}
	if baseURL != "" {
		n.URL = strings.TrimRight(baseURL, "/") + "/servers"
	}
	return n
}
