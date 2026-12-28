package notify

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/pratapdalai/vantage-nms/internal/model"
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
		fmt.Fprintf(&b, "Probable cause: %s, upstream of this device\n", n.RootCauseHostname)
	}
	if down, ok := enrichInt(a.Enrichment, "downstream_devices"); ok && down > 0 {
		fmt.Fprintf(&b, "Downstream of this device: %d other devices\n", down)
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
