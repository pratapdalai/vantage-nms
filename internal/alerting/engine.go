// Package alerting evaluates rules against collected metrics and decides what a human
// should actually be told.
//
// The deciding is the point. Threshold evaluation is commodity; every product in the
// market does it. What none of them do well is answer "is this worth waking someone
// for?", which is why 60–80% of NOC alerts are noise and engineers learn to ignore
// them (research/01-COMPETITIVE-LANDSCAPE.md §H.1). Four mechanisms here address it,
// and all four are on by default rather than being configuration exercises:
//
//  1. Deduplication — one open alert per (rule, target), enforced by a unique index.
//     A condition breaching for six hours is one alert with a count, not 360 rows.
//  2. Sustain and hysteresis — ForDuration before firing, ClearDuration before
//     resolving, so a single bad sample pages nobody and a flapping metric does not
//     produce an open/close storm.
//  3. Dependency suppression — if something upstream is down, this device is a
//     victim, not a cause. One core switch failing yields one alert, not four hundred.
//  4. Flap damping — a target that has opened and closed repeatedly inside the flap
//     window is suppressed and reported as unstable instead of alerting each time.
//
// Every suppression records its reason and the alert that caused it, because
// operators will not trust suppression they cannot audit.
package alerting

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/pratapdalai/vantage-nms/internal/config"
	"github.com/pratapdalai/vantage-nms/internal/model"
	"github.com/pratapdalai/vantage-nms/internal/store"
)

// Report summarises one evaluation cycle.
type Report struct {
	RulesEvaluated   int           `json:"rules_evaluated"`
	TargetsEvaluated int           `json:"targets_evaluated"`
	Opened           int           `json:"opened"`
	Fired            int           `json:"fired"`
	Refreshed        int           `json:"refreshed"`
	Suppressed       int           `json:"suppressed"`
	Resolved         int           `json:"resolved"`
	Duration         time.Duration `json:"duration"`

	// CollectorScopeSuppressed counts alerts withheld this cycle because the estate
	// appears to have stopped being visible rather than stopped working, and
	// CollectorScopeIncidentID names the one incident raised in their place. Both are
	// reported so the trade this makes is on the record rather than implied.
	CollectorScopeSuppressed int   `json:"collector_scope_suppressed"`
	CollectorScopeIncidentID int64 `json:"collector_scope_incident_id,omitempty"`
}

// Engine evaluates alert rules.
type Engine struct {
	st  *store.Store
	cfg config.AlertingConfig
	log *slog.Logger

	lastReport Report
}

// New builds an alerting engine.
func New(st *store.Store, cfg config.AlertingConfig, log *slog.Logger) *Engine {
	return &Engine{st: st, cfg: cfg, log: log}
}

// LastReport returns the most recent cycle summary.
func (e *Engine) LastReport() Report { return e.lastReport }

// Run evaluates rules on a timer until the context is cancelled.
func (e *Engine) Run(ctx context.Context) {
	ticker := time.NewTicker(e.cfg.Interval)
	defer ticker.Stop()

	e.log.Info("alerting started",
		"interval", e.cfg.Interval,
		"dependency_suppression", e.cfg.DependencySuppression)

	for {
		select {
		case <-ctx.Done():
			e.log.Info("alerting stopped")
			return
		case <-ticker.C:
			tenantID, err := e.st.DefaultTenantID(ctx)
			if err != nil {
				e.log.Error("cannot resolve tenant", "error", err)
				continue
			}
			rep, err := e.EvaluateOnce(ctx, tenantID)
			if err != nil {
				e.log.Error("alert evaluation failed", "error", err)
				continue
			}
			e.lastReport = rep
			if rep.Fired > 0 || rep.Resolved > 0 || rep.Suppressed > 0 {
				e.log.Info("alert cycle",
					"fired", rep.Fired, "suppressed", rep.Suppressed,
					"resolved", rep.Resolved, "took", rep.Duration.Round(time.Millisecond))
			}
		}
	}
}

// evalContext is the state loaded once per cycle and shared by every rule, so a
// hundred rules do not each re-read the inventory.
type evalContext struct {
	tenantID    int64
	devices     map[int64]model.Device
	interfaces  map[int64]model.Interface
	maintenance []model.MaintenanceWindow
	now         time.Time

	// collectorScope is this cycle's judgement about whether the estate stopped being
	// visible rather than stopped working. Computed once per cycle, because it is a
	// property of the whole estate and every per-device decision has to agree with it.
	collectorScope collectorScopeAssessment
}

// collectorScopeAssessment is the per-cycle verdict on estate-wide loss of visibility.
type collectorScopeAssessment struct {
	store.VisibilityEvidence
	// Active means the thresholds were met and reachability alerts should be withheld
	// in favour of one incident.
	Active bool
	// Reason is a sentence stating the evidence, written for the operator who has to
	// decide whether to believe it.
	Reason string
}

// CollectorScopeTitle is the title of the single incident this correlation raises. It
// is also its identity in the incidents table, which is why it must not vary with the
// numbers it reports.
const CollectorScopeTitle = "Collector has lost sight of most of the estate"

// assessCollectorScope decides whether this cycle's failures look like a lost vantage
// point rather than a broken network.
//
// The question it answers is one dependency suppression cannot: suppression finds which
// device explains a failure, but if nothing explains any of them, it has nothing to
// say and every victim becomes its own alert. That is the gap -- most visibly when
// devices still answer ping while their SNMP agents go silent together, because then no
// device is "down" at all, so suppression never engages and the estate produces one
// alert per device.
//
// What makes a common cause the simpler explanation is independence: a device fault can
// only darken what sits beneath it, so several unseen devices with nothing failed above
// any of them cannot share a cause inside the monitored topology. What they do share is
// the collector and the path it looks along.
//
// It is deliberately quiet. A single core failure leaves exactly one unexplained device
// and is already handled better by suppression, which names it; a whole site going dark
// behind its own root is likewise one explanation, not a mystery. Only when several
// unrelated parts fail together, across most of the estate, does this speak -- and then
// it raises an incident rather than silence, so the operator is never left with nothing.
// collectorScopeTriggered is the whole threshold decision, kept separate from the
// query so it can be tested without a database. Every clause exists to keep a real
// network failure from being explained away as a collector problem:
//
//   - MinUnexplained: a device fault can only affect what depends on it, so a genuine
//     outage leaves its victims explained. Several devices failing with nothing above
//     them is the signature we are after.
//   - MinDevices and MinPercent: one site going dark behind its own root, or a small
//     estate where two devices is "most of it", must not reach this verdict.
//
// All of them must hold. A false positive here withholds real alerts, so the bar is
// deliberately higher than the evidence strictly needs.
func collectorScopeTriggered(ev store.VisibilityEvidence, cfg config.CollectorScopeConfig) bool {
	if ev.Monitored == 0 || ev.Unseen == 0 {
		return false
	}
	if ev.Unexplained < cfg.MinUnexplained || ev.Unseen < cfg.MinDevices {
		return false
	}
	// Integer form of unseen/monitored >= MinPercent%, avoiding float rounding at the
	// boundary: exactly 60% of a 5-device estate must count as 60%.
	return ev.Unseen*100 >= ev.Monitored*cfg.MinPercent
}

func (e *Engine) assessCollectorScope(ctx context.Context, tenantID int64) collectorScopeAssessment {
	var a collectorScopeAssessment
	cfg := e.cfg.CollectorScope
	if !cfg.Enabled {
		return a
	}

	window := cfg.SNMPWindow
	if window <= 0 {
		window = 10 * time.Minute
	}
	ev, err := e.st.VisibilitySnapshot(ctx, tenantID, window)
	if err != nil {
		// Without the evidence, say nothing. Failing closed here means the operator
		// gets the per-device alerts they would have had anyway, which is noisy but
		// never wrong; failing open would mean suppressing on a guess.
		e.log.Warn("visibility snapshot failed", "error", err)
		return a
	}
	a.VisibilityEvidence = ev

	if !collectorScopeTriggered(ev, cfg) {
		return a
	}

	a.Active = true
	a.Reason = fmt.Sprintf(
		"%d of %d monitored devices stopped answering, and %d of them have nothing "+
			"failed upstream to explain it. A device fault can only affect what "+
			"depends on it, so independent failures on this scale are more likely to "+
			"be this collector, its network path or its credentials than %d separate "+
			"outages. Check the collector first; every device alert is still recorded "+
			"under this incident if it turns out to be real.",
		ev.Unseen, ev.Monitored, ev.Unexplained, ev.Unexplained)
	return a
}

// EvaluateOnce runs a full evaluation cycle.
func (e *Engine) EvaluateOnce(ctx context.Context, tenantID int64) (Report, error) {
	start := time.Now()
	rep := Report{}

	rules, err := e.st.ListAlertRules(ctx, tenantID, true)
	if err != nil {
		return rep, fmt.Errorf("list rules: %w", err)
	}
	if len(rules) == 0 {
		return rep, nil
	}

	// Every device, not a page of them. A device missing from this map is never
	// evaluated against any rule, so a page limit here is not a smaller answer -- it is
	// a silent hole in monitoring, for exactly the estates big enough to need it.
	ec := &evalContext{
		tenantID:   tenantID,
		devices:    map[int64]model.Device{},
		interfaces: map[int64]model.Interface{},
		now:        start,
	}
	if err := e.st.EachDevice(ctx, tenantID, func(d model.Device) error {
		ec.devices[d.ID] = d
		return nil
	}); err != nil {
		return rep, fmt.Errorf("list devices: %w", err)
	}

	// Interfaces are loaded only when a rule actually targets them, and then in one
	// walk rather than two queries per device. This ran per device, so an estate large
	// enough to matter spent most of each alert cycle on round-trips; the cycle runs
	// every few seconds, so that cost was paid continuously.
	needInterfaces := false
	for _, r := range rules {
		if r.TargetKind == model.TargetInterface {
			needInterfaces = true
			break
		}
	}
	if needInterfaces {
		if err := e.st.EachInterface(ctx, tenantID, func(i model.Interface) error {
			// Only interfaces of devices in this evaluation; an interface whose device
			// is absent has nothing to be evaluated against.
			if _, ok := ec.devices[i.DeviceID]; ok {
				ec.interfaces[i.ID] = i
			}
			return nil
		}); err != nil {
			return rep, fmt.Errorf("list interfaces: %w", err)
		}
	}

	ec.maintenance, err = e.st.ListActiveMaintenance(ctx, tenantID)
	if err != nil {
		return rep, fmt.Errorf("list maintenance windows: %w", err)
	}

	// Before any rule runs, so every device in this cycle is judged against the same
	// picture of the estate. Deciding per device would let the verdict change halfway
	// through a cycle and leave half the alerts attributed one way and half the other.
	ec.collectorScope = e.assessCollectorScope(ctx, tenantID)

	for _, rule := range rules {
		rep.RulesEvaluated++
		if err := e.evaluateRule(ctx, ec, rule, &rep); err != nil {
			e.log.Warn("rule evaluation failed",
				"rule", rule.Name, "error", err)
		}
	}

	e.reconcileCollectorScope(ctx, ec, &rep)

	rep.Duration = time.Since(start)
	return rep, nil
}

// reconcileCollectorScope keeps exactly one incident in step with the assessment.
//
// This is the half of the feature that matters most. Withholding the per-device alerts
// without raising anything would turn an estate-wide failure into silence, which is
// strictly worse than the noise it replaces -- so the incident is opened in the same
// cycle the alerts are withheld, and the alerts themselves stay on record with their
// reason, queryable under the Suppressed view.
func (e *Engine) reconcileCollectorScope(ctx context.Context, ec *evalContext, rep *Report) {
	if !e.cfg.CollectorScope.Enabled {
		return
	}

	if !ec.collectorScope.Active {
		closed, err := e.st.ResolveIncidentByTitle(ctx, ec.tenantID, CollectorScopeTitle)
		if err != nil {
			e.log.Warn("collector-scope incident resolve failed", "error", err)
			return
		}
		if closed {
			e.log.Info("collector visibility restored", "subsystem", "alerting")
		}
		return
	}

	ev := ec.collectorScope.VisibilityEvidence
	inc, err := e.st.OpenIncident(ctx, model.Incident{
		TenantID: ec.tenantID,
		Title:    CollectorScopeTitle,
		Severity: model.SevCritical,
		// No root cause device, deliberately: the whole claim is that no device
		// explains this. Naming one would be the mistake this exists to avoid.
		AlertCount:      rep.CollectorScopeSuppressed,
		SuppressedCount: rep.CollectorScopeSuppressed,
		// The evidence travels with the incident rather than only with the alerts it
		// withheld, so the view can state the case months later, when those alerts
		// have aged out of retention.
		Enrichment: map[string]any{
			"kind":                   "collector_scope",
			"monitored_devices":      ev.Monitored,
			"unseen_devices":         ev.Unseen,
			"without_upstream_cause": ev.Unexplained,
			"finding":                ec.collectorScope.Reason,
			"what_to_check": []string{
				"The collector's own path to the management network.",
				"Credentials: a rotated community string or SNMPv3 user affects every device at once.",
				"Management ACLs, and any firewall rule between the collector and the estate.",
				"If all three are healthy, treat this as a real outage of that scale.",
			},
		},
	})
	if err != nil {
		e.log.Warn("collector-scope incident open failed", "error", err)
		return
	}
	rep.CollectorScopeIncidentID = inc.ID

	// File the withheld alerts under the incident. Without this the incident asserts
	// that it replaced a set of alerts without being able to show which, and an
	// operator cannot audit a claim whose subject is implied.
	if _, err := e.st.AttachSuppressedToIncident(
		ctx, ec.tenantID, inc.ID, model.SuppressCollectorScope); err != nil {
		e.log.Warn("attaching withheld alerts to incident failed",
			"incident", inc.ID, "error", err)
	}

	e.log.Warn("collector-scope failure suspected",
		"subsystem", "alerting", "incident", inc.ID,
		"unseen", ev.Unseen, "monitored", ev.Monitored, "unexplained", ev.Unexplained)
}

// evaluateRule evaluates one rule across all of its targets.
func (e *Engine) evaluateRule(ctx context.Context, ec *evalContext, rule model.AlertRule, rep *Report) error {
	switch rule.TargetKind {
	case model.TargetDevice:
		samples, err := e.st.LatestDeviceMetricAll(ctx, ec.tenantID, rule.Metric, e.cfg.DataWindow)
		if err != nil {
			return err
		}
		seen := make(map[int64]bool, len(samples))
		for _, s := range samples {
			dev, ok := ec.devices[s.DeviceID]
			if !ok || !matchesDevice(rule.Selector, dev) {
				continue
			}
			seen[s.DeviceID] = true
			rep.TargetsEvaluated++
			if err := e.applyCondition(ctx, ec, rule, dev, nil, s.Value, rep); err != nil {
				return err
			}
		}

		// A device that reports nothing at all is itself a signal, but only for
		// reachability rules: absent CPU data means the OID is unsupported, whereas
		// absent reachability data means collection has stopped entirely.
		if rule.Metric == model.MetricICMPReachable {
			for id, dev := range ec.devices {
				if seen[id] || !dev.Monitored || !matchesDevice(rule.Selector, dev) {
					continue
				}
				if dev.Status == model.StatusDown || dev.Status == model.StatusUnreachable {
					rep.TargetsEvaluated++
					if err := e.applyCondition(ctx, ec, rule, dev, nil, 0, rep); err != nil {
						return err
					}
				}
			}
		}

	case model.TargetInterface:
		samples, err := e.st.LatestInterfaceMetric(ctx, ec.tenantID, rule.Metric, e.cfg.DataWindow)
		if err != nil {
			return err
		}
		for _, s := range samples {
			if s.IfID == nil {
				continue
			}
			iface, ok := ec.interfaces[*s.IfID]
			if !ok {
				continue
			}
			dev, ok := ec.devices[iface.DeviceID]
			if !ok || !matchesDevice(rule.Selector, dev) {
				continue
			}
			if !matchesInterface(rule.Selector, iface) {
				continue
			}
			rep.TargetsEvaluated++
			if err := e.applyCondition(ctx, ec, rule, dev, &iface, s.Value, rep); err != nil {
				return err
			}
		}
	}
	return nil
}

// applyCondition advances the alert state machine for one target.
func (e *Engine) applyCondition(ctx context.Context, ec *evalContext, rule model.AlertRule, dev model.Device, iface *model.Interface, value float64, rep *Report) error {
	breaching := rule.Comparison.Eval(value, rule.Threshold)
	fp := Fingerprint(rule.ID, dev.ID, iface)

	existing, err := e.st.GetOpenAlertByFingerprint(ctx, ec.tenantID, fp)
	hasExisting := err == nil
	if err != nil && err != store.ErrNotFound {
		return err
	}

	if !breaching {
		if !hasExisting {
			return nil
		}
		// Hysteresis: require recovery to hold before declaring it over, so a metric
		// hovering at the threshold does not open and close every cycle.
		if ec.now.Sub(existing.LastSeenAt) < rule.ClearDuration {
			return nil
		}
		if err := e.st.ResolveAlert(ctx, existing.ID); err != nil {
			return err
		}
		rep.Resolved++
		return nil
	}

	// The condition is breaching. Decide whether anyone should hear about it.
	reason, suppressedBy, rootCause := e.suppressionFor(ctx, ec, rule, dev, iface)

	state := model.AlertFiring
	if reason != model.SuppressNone {
		state = model.AlertSuppressed
	} else if rule.ForDuration > 0 {
		// Only newly opened alerts start pending; an existing one is promoted below.
		state = model.AlertPending
	}

	if hasExisting {
		next := state
		switch {
		case reason != model.SuppressNone:
			next = model.AlertSuppressed
		case existing.State == model.AlertAcknowledged:
			// Keep an acknowledged alert acknowledged; re-firing it would undo the
			// operator's decision and re-notify.
			next = model.AlertAcknowledged
		case ec.now.Sub(existing.StartsAt) >= rule.ForDuration:
			next = model.AlertFiring
		default:
			next = model.AlertPending
		}

		if err := e.st.RefreshAlert(ctx, existing.ID, value, next, reason, suppressedBy, rootCause); err != nil {
			return err
		}
		rep.Refreshed++
		if next == model.AlertFiring && existing.State != model.AlertFiring {
			rep.Fired++
		}
		if next == model.AlertSuppressed {
			rep.Suppressed++
			if reason == model.SuppressCollectorScope {
				rep.CollectorScopeSuppressed++
			}
		}
		e.reflectDeviceStatus(ctx, rule, dev, reason)
		return nil
	}

	alert := model.Alert{
		TenantID:          ec.tenantID,
		RuleID:            rule.ID,
		DeviceID:          dev.ID,
		Fingerprint:       fp,
		Severity:          rule.Severity,
		State:             state,
		Metric:            rule.Metric,
		Value:             value,
		Threshold:         rule.Threshold,
		Summary:           summarise(rule, dev, iface, value),
		SuppressReason:    reason,
		SuppressedBy:      suppressedBy,
		RootCauseDeviceID: rootCause,
		StartsAt:          ec.now,
		LastSeenAt:        ec.now,
	}
	if iface != nil {
		id := iface.ID
		alert.IfID = &id
	}
	if state == model.AlertFiring {
		t := ec.now
		alert.FiredAt = &t
	}
	alert.Enrichment = e.enrich(ctx, ec, dev, iface, reason, rootCause)

	if _, err := e.st.InsertAlert(ctx, alert); err != nil {
		// A concurrent evaluator may have inserted the same fingerprint; the unique
		// index makes that safe to ignore rather than something to retry.
		if isUniqueViolation(err) {
			return nil
		}
		return err
	}

	rep.Opened++
	if state == model.AlertFiring {
		rep.Fired++
	}
	if state == model.AlertSuppressed {
		rep.Suppressed++
		if reason == model.SuppressCollectorScope {
			rep.CollectorScopeSuppressed++
		}
	}
	e.reflectDeviceStatus(ctx, rule, dev, reason)
	return nil
}

// suppressionFor decides whether an alert should be withheld, and why.
func (e *Engine) suppressionFor(ctx context.Context, ec *evalContext, rule model.AlertRule, dev model.Device, iface *model.Interface) (model.SuppressReason, *int64, *int64) {
	// Maintenance first: an operator who declared a window has already said they do
	// not want to hear about it, whatever the cause.
	for _, w := range ec.maintenance {
		if matchesDevice(w.Selector, dev) {
			return model.SuppressMaintenance, nil, nil
		}
	}
	if dev.Status == model.StatusMaintenance {
		return model.SuppressMaintenance, nil, nil
	}

	if !e.cfg.DependencySuppression {
		return model.SuppressNone, nil, nil
	}

	up, found, err := e.st.FailedAncestor(ctx, dev.ID)
	if err != nil {
		e.log.Warn("dependency lookup failed", "device", dev.Hostname, "error", err)
		return model.SuppressNone, nil, nil
	}
	if !found {
		// Nothing upstream explains this device. Normally that makes it a cause and
		// the alert goes out -- unless this cycle found the whole estate in the same
		// position, in which case a common cause is the better explanation.
		//
		// Only reachability alerts qualify. A threshold alert on CPU or interface
		// errors came from a sample that arrived, which is itself proof the collector
		// could see the device, so no theory about lost visibility can explain it.
		if ec.collectorScope.Active && model.ReachabilityMetrics[rule.Metric] {
			return model.SuppressCollectorScope, nil, nil
		}
		return model.SuppressNone, nil, nil
	}

	// Dependency suppression wins wherever it applies, even during a suspected
	// collector-scope failure. It is the stronger answer: it names a device, and if it
	// is right the operator has somewhere to go. The collector-scope verdict only
	// covers what nothing else can account for.

	// Something upstream is down, so this device is unreachable rather than broken.
	//
	// The alert is attributed to the TOP of the failed chain, not to the device
	// immediately above: during a core outage every access switch's nearest failed
	// ancestor is its own distribution switch, which is itself a casualty, and sending
	// the responder there wastes the first move of an incident.
	rootCause := up.RootID

	// suppressedBy links to the immediate parent's alert instead, so the chain can be
	// walked one hop at a time when someone wants the detail.
	var suppressedBy *int64
	if parentAlerts, _, err := e.st.ListAlerts(ctx, ec.tenantID, store.AlertFilter{
		DeviceID: &up.NearestID, State: "open", Limit: 1,
	}); err == nil && len(parentAlerts) > 0 {
		id := parentAlerts[0].ID
		suppressedBy = &id
	}

	e.log.Debug("alert suppressed by dependency",
		"device", dev.Hostname, "rule", rule.Name,
		"upstream", up.NearestHostname, "root_cause", up.RootHostname)

	return model.SuppressDependency, suppressedBy, &rootCause
}

// reflectDeviceStatus marks a device unreachable rather than down when its failure is
// explained by something upstream. The distinction is what stops the dashboard from
// claiming four hundred devices failed when one did.
func (e *Engine) reflectDeviceStatus(ctx context.Context, rule model.AlertRule, dev model.Device, reason model.SuppressReason) {
	if rule.Metric != model.MetricICMPReachable {
		return
	}
	if reason == model.SuppressDependency && dev.Status == model.StatusDown {
		if err := e.st.MarkPolled(ctx, dev.ID, model.StatusUnreachable); err != nil {
			e.log.Debug("cannot mark device unreachable", "device", dev.Hostname, "error", err)
		}
	}
}

// enrich attaches the context a responder would otherwise have to go and find.
func (e *Engine) enrich(ctx context.Context, ec *evalContext, dev model.Device, iface *model.Interface, reason model.SuppressReason, rootCause *int64) map[string]any {
	enr := map[string]any{
		"device_hostname": dev.Hostname,
		"device_ip":       dev.MgmtIP.String(),
		"platform":        dev.Platform,
		"vendor":          dev.Vendor,
		"role":            string(dev.Role),
	}
	if dev.Model != "" {
		enr["model"] = dev.Model
	}
	if iface != nil {
		enr["interface"] = iface.Name
		if iface.Alias != "" {
			enr["interface_alias"] = iface.Alias
		}
		if iface.SpeedBps > 0 {
			enr["interface_speed_bps"] = iface.SpeedBps
		}
	}

	if dep, err := e.st.GetDependency(ctx, dev.ID); err == nil {
		enr["topology_depth"] = dep.Depth
		enr["devices_behind_this_one"] = dep.DownstreamCount
		if dep.ParentDeviceID != nil {
			if parent, ok := ec.devices[*dep.ParentDeviceID]; ok {
				enr["upstream_device"] = parent.Hostname
			}
		}
		// The blast radius is the single most useful number for triage: it is the
		// difference between "an access switch" and "the thing 200 users sit behind".
		if dep.DownstreamCount > 0 {
			enr["blast_radius"] = fmt.Sprintf(
				"%d device(s) are reachable only through this one", dep.DownstreamCount)
		}
	}

	if reason != model.SuppressNone {
		enr["suppressed_because"] = string(reason)
	}
	if reason == model.SuppressCollectorScope {
		// State the hypothesis and its alternative in the same breath. Whoever reads
		// this has to decide whether to trust it, and the honest answer is that the
		// device may genuinely be down -- so say which evidence pointed the other way,
		// and say that this alert was kept rather than discarded.
		ev := ec.collectorScope.VisibilityEvidence
		enr["collector_scope_evidence"] = map[string]any{
			"monitored_devices":      ev.Monitored,
			"unseen_devices":         ev.Unseen,
			"without_upstream_cause": ev.Unexplained,
		}
		enr["explanation"] = fmt.Sprintf(
			"%s stopped answering, and so did %d of %d monitored devices at the same "+
				"time, %d of them with nothing failed upstream to explain it. That "+
				"pattern is more often the collector, its path or its credentials than "+
				"that many simultaneous faults, so this alert is held under \"%s\" "+
				"rather than sent on its own. It has not been discarded: if the "+
				"collector proves healthy, treat this as a real outage.",
			dev.Hostname, ev.Unseen, ev.Monitored, ev.Unexplained, CollectorScopeTitle)
	}
	if rootCause != nil {
		if rc, ok := ec.devices[*rootCause]; ok {
			enr["root_cause_device"] = rc.Hostname

			// Name the immediate upstream device too when it differs from the root
			// cause. Saying only "fix the core" to someone staring at an access switch
			// three hops away leaves them to reconstruct the chain themselves.
			upstream, _ := enr["upstream_device"].(string)
			switch {
			case upstream == "" || upstream == rc.Hostname:
				enr["explanation"] = fmt.Sprintf(
					"%s is unreachable because %s upstream of it is down; "+
						"fixing %s should restore both.",
					dev.Hostname, rc.Hostname, rc.Hostname)
			default:
				enr["explanation"] = fmt.Sprintf(
					"%s is unreachable because the path to it runs through %s, "+
						"which is also down. The fault originates at %s — fix that and "+
						"this clears with it.",
					dev.Hostname, upstream, rc.Hostname)
			}
		}
	}
	return enr
}

// Fingerprint identifies a (rule, target) pair so repeat breaches update one row.
func Fingerprint(ruleID, deviceID int64, iface *model.Interface) string {
	if iface != nil {
		return fmt.Sprintf("r%d:d%d:i%d", ruleID, deviceID, iface.ID)
	}
	return fmt.Sprintf("r%d:d%d", ruleID, deviceID)
}

// summarise writes the one-line description an operator reads first.
func summarise(rule model.AlertRule, dev model.Device, iface *model.Interface, value float64) string {
	target := dev.Hostname
	if iface != nil {
		target = fmt.Sprintf("%s %s", dev.Hostname, iface.Name)
		if iface.Alias != "" {
			target += fmt.Sprintf(" (%s)", iface.Alias)
		}
	}
	return fmt.Sprintf("%s: %s is %s (%s %s %s)",
		target, rule.Metric, formatValue(rule.Metric, value),
		rule.Metric, comparisonWord(rule.Comparison),
		formatValue(rule.Metric, rule.Threshold))
}

func comparisonWord(c model.Comparison) string {
	switch c {
	case model.CmpGT:
		return "above"
	case model.CmpGTE:
		return "at or above"
	case model.CmpLT:
		return "below"
	case model.CmpLTE:
		return "at or below"
	case model.CmpEQ:
		return "equal to"
	case model.CmpNEQ:
		return "not equal to"
	}
	return string(c)
}

func formatValue(metric string, v float64) string {
	switch {
	case strings.HasSuffix(metric, "_pct"):
		return fmt.Sprintf("%.1f%%", v)
	case strings.HasSuffix(metric, "_ms"):
		return fmt.Sprintf("%.1f ms", v)
	case strings.HasSuffix(metric, "_bps"):
		return formatBps(v)
	case metric == model.MetricICMPReachable || metric == model.MetricIfOperStatus:
		if v >= 1 {
			return "up"
		}
		return "down"
	case metric == model.MetricSysUptime:
		return (time.Duration(v) * time.Second).Round(time.Minute).String()
	default:
		return fmt.Sprintf("%.0f", v)
	}
}

func formatBps(v float64) string {
	switch {
	case v >= 1e9:
		return fmt.Sprintf("%.2f Gbps", v/1e9)
	case v >= 1e6:
		return fmt.Sprintf("%.2f Mbps", v/1e6)
	case v >= 1e3:
		return fmt.Sprintf("%.2f Kbps", v/1e3)
	default:
		return fmt.Sprintf("%.0f bps", v)
	}
}

func isUniqueViolation(err error) bool {
	return err != nil && strings.Contains(err.Error(), "23505")
}
