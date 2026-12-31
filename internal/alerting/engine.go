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
	"strconv"
	"strings"
	"sync"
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

	// notifier is told about transitions. Never called for a suppressed or pending
	// alert; see notifier.go for why the dependency points this way.
	notifier Notifier

	mu         sync.Mutex
	lastReport Report
}

// New builds an alerting engine.
func New(st *store.Store, cfg config.AlertingConfig, log *slog.Logger) *Engine {
	return &Engine{st: st, cfg: cfg, log: log}
}

// LastReport returns the most recent cycle summary.
func (e *Engine) LastReport() Report {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.lastReport
}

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
			e.mu.Lock()
			e.lastReport = rep
			e.mu.Unlock()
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

	// byIfIndex and byIfName resolve an event's grouping key onto an interface row.
	// Built once, lazily, from the interfaces already loaded for the cycle: an event
	// rule that groups per port does this lookup for every group it finds, and doing
	// it as a query would put one round trip per port on an estate-wide link storm --
	// exactly when the cycle has least time to spare.
	byIfIndex map[ifKey]int64
	byIfName  map[ifNameKey]int64
}

// ifKey and ifNameKey are the two ways an event names an interface: the ifIndex a trap
// carried, and the name a log line printed.
type ifKey struct {
	deviceID int64
	ifIndex  int
}

type ifNameKey struct {
	deviceID int64
	name     string
}

// indexInterfaces builds the lookups on first use.
func (ec *evalContext) indexInterfaces() {
	if ec.byIfIndex != nil {
		return
	}
	ec.byIfIndex = make(map[ifKey]int64, len(ec.interfaces))
	ec.byIfName = make(map[ifNameKey]int64, len(ec.interfaces))
	for id, iface := range ec.interfaces {
		ec.byIfIndex[ifKey{iface.DeviceID, iface.IfIndex}] = id
		ec.byIfName[ifNameKey{iface.DeviceID, strings.ToLower(iface.Name)}] = id
	}
}

// interfaceForKey resolves an event group's key onto an interface of that device.
//
// The key is whatever the event carried: an ifIndex from a trap, or the first capture
// group of the rule's pattern from a log line. Both are matched exactly -- an index
// against the collected ifIndex, a name against the collected name, case-insensitively
// because equipment is inconsistent about it and nothing else.
//
// Returning nil is a normal outcome, not a failure. A trap can name an interface this
// product has never collected -- a port added since the last discovery, or one on a
// line card the driver does not walk -- and the honest response is an alert against
// the device that says which index it was about, rather than either dropping the event
// or attaching it to whichever interface looks closest.
func (ec *evalContext) interfaceForKey(deviceID int64, key string) *model.Interface {
	if key == "" {
		return nil
	}
	ec.indexInterfaces()

	if idx, err := strconv.Atoi(key); err == nil {
		if id, ok := ec.byIfIndex[ifKey{deviceID, idx}]; ok {
			iface := ec.interfaces[id]
			return &iface
		}
		// A numeric key that matches no ifIndex is not then tried as a name: an
		// interface literally called "7" would otherwise capture every trap about
		// index 7 on a device that has no such port.
		return nil
	}
	if id, ok := ec.byIfName[ifNameKey{deviceID, strings.ToLower(key)}]; ok {
		iface := ec.interfaces[id]
		return &iface
	}
	return nil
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
		// Read before closing: once resolved there is no open incident by this title
		// to look up, and the recovery message has to name what recovered.
		was, found, lookupErr := e.st.OpenIncidentByTitle(ctx, ec.tenantID, CollectorScopeTitle)
		closed, err := e.st.ResolveIncidentByTitle(ctx, ec.tenantID, CollectorScopeTitle)
		if err != nil {
			e.log.Warn("collector-scope incident resolve failed", "error", err)
			return
		}
		if closed {
			e.log.Info("collector visibility restored", "subsystem", "alerting")
			if found && lookupErr == nil {
				was.State = model.AlertResolved
				at := ec.now
				was.ResolvedAt = &at
				e.notify().NotifyIncident(ctx, model.NotifyIncidentResolve, was)
			}
		}
		return
	}

	ev := ec.collectorScope.VisibilityEvidence
	inc, opened, err := e.st.OpenIncident(ctx, model.Incident{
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
	if opened {
		// Only on the transition. The evidence on this incident is refreshed every
		// cycle it persists, which is right for the screen and would be one message a
		// minute for the night if it were treated as news.
		e.notify().NotifyIncident(ctx, model.NotifyIncidentOpen, inc)
	}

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
	if rule.Kind == model.RuleEvent {
		return e.evaluateEventRule(ctx, ec, rule, rep)
	}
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
			obs := metricObservation(rule, dev, nil, s.Value)
			if err := e.applyCondition(ctx, ec, rule, dev, nil, obs, rep); err != nil {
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
					obs := metricObservation(rule, dev, nil, 0)
					if err := e.applyCondition(ctx, ec, rule, dev, nil, obs, rep); err != nil {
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
			obs := metricObservation(rule, dev, &iface, s.Value)
			if err := e.applyCondition(ctx, ec, rule, dev, &iface, obs, rep); err != nil {
				return err
			}
		}
	}
	return nil
}

// observation is one evaluated condition on one target: the number, the verdict, and
// the identity of the alert it belongs to.
//
// It exists so that there is exactly one alert state machine. A metric rule's verdict
// comes from comparing the latest sample against a threshold; an event rule's comes
// from counting matching events in a window and, depending on the clearing mode,
// holding that verdict past the window. Those are different questions, and everything
// after them -- deduplication, hold-down, hysteresis, suppression, enrichment, how a
// device's status is reflected -- is identical, and should be identically implemented
// or it will drift.
type observation struct {
	// value is what gets stored on the alert, and what the summary quotes.
	value float64
	// breaching is the verdict. The state machine does not recompute it.
	breaching bool
	// fingerprint identifies the (rule, target) pair.
	fingerprint string
	// summary is the line an operator reads first.
	summary string
	// extra is merged into the alert's enrichment at open time.
	extra map[string]any
}

// metricObservation evaluates a threshold rule against one sample.
func metricObservation(rule model.AlertRule, dev model.Device, iface *model.Interface, value float64) observation {
	return observation{
		value:       value,
		breaching:   rule.Comparison.Eval(value, rule.Threshold),
		fingerprint: Fingerprint(rule.ID, dev.ID, iface),
		summary:     summarise(rule, dev, iface, value),
	}
}

// evaluateEventRule counts matching events and advances the same state machine.
//
// Three things here are not shared with the metric path, and each is a consequence of
// what an event is:
//
//   - The verdict can outlive the evidence. A metric rule's condition is false as soon
//     as a sample says so. An event rule in "match" or "manual" clearing mode holds
//     its alert open after the window has emptied, because nothing in an empty window
//     says the fault is over -- only a clearing event or a person does.
//
//   - The target can be a port this product has never collected. A trap names an
//     ifIndex, and the alert is raised against the device with the index recorded on
//     it when nothing in inventory matches, rather than being dropped or attached to
//     the wrong port.
//
//   - A rule that cannot be evaluated is reported, not skipped quietly. A pattern
//     PostgreSQL rejects would otherwise turn into a rule that looks enabled, looks
//     healthy, and has never once fired.
func (e *Engine) evaluateEventRule(ctx context.Context, ec *evalContext, rule model.AlertRule, rep *Report) error {
	if rule.Event == nil {
		return fmt.Errorf("rule %q is an event rule with nothing to match", rule.Name)
	}
	if rule.Event.Match.Empty() {
		// Refused rather than evaluated. An empty match selects every event received,
		// so this rule would raise an alert for every device that has ever sent
		// anything -- and it is cheaper to say so than to let the engine prove it.
		return fmt.Errorf("rule %q has an empty match and was not evaluated", rule.Name)
	}

	// How far back to look for a clearing event: from the oldest alert this rule
	// still has open, since one that arrived before that cannot be about it.
	var oldestOpen *time.Time
	if rule.Event.Clear == model.ClearMatch {
		t, err := e.st.OldestOpenAlertFor(ctx, ec.tenantID, rule.ID)
		if err != nil {
			return fmt.Errorf("oldest open alert: %w", err)
		}
		oldestOpen = t
	}

	win := store.EventWindowFor(rule, ec.now, oldestOpen)
	groups, err := e.st.EvaluateEventRule(ctx, ec.tenantID, rule, win)
	if err != nil {
		return err
	}

	// The alerts this rule already holds open, for every clearing mode.
	//
	// A group only exists where at least one matching event is still inside the
	// window, so an alert whose window has emptied entirely has no group to drive the
	// state machine from. It was tempting to load these only for the modes that
	// outlive their window -- and wrong: without them a rule that closes on its window
	// never closes at all, because the moment the last event ages out, the alert stops
	// being visited. The harness caught exactly that.
	open, err := e.st.OpenAlertsForRule(ctx, ec.tenantID, rule.ID)
	if err != nil {
		return fmt.Errorf("open alerts: %w", err)
	}

	occurrences := rule.Occurrences()
	seen := make(map[string]bool, len(groups))

	for _, g := range groups {
		dev, ok := ec.devices[g.DeviceID]
		if !ok || !matchesDevice(rule.Selector, dev) {
			continue
		}

		var iface *model.Interface
		if rule.GroupsByInterface() {
			iface = ec.interfaceForKey(g.DeviceID, g.Key)
			// A scope that names interfaces can only be applied to one that was
			// resolved. An unresolved key is let through: refusing it would silently
			// drop every event about a port the collector has not walked yet, which
			// is the opposite of what an interface-scoped rule is for.
			//
			// The pushed variant of the test is used deliberately -- see the model
			// method for what it does differently and why the ordinary one was wrong
			// here.
			if iface != nil && !matchesPushedInterface(rule.Selector, *iface) {
				continue
			}
		}

		fp := EventFingerprint(rule.ID, g.DeviceID, g.Key)
		seen[fp] = true
		rep.TargetsEvaluated++

		breaching := g.Count >= occurrences
		switch rule.Event.Clear {
		case model.ClearMatch:
			switch {
			case g.Cleared():
				// A clearing event arrived after the last matching one. This is the
				// only path in the whole engine that resolves an alert on evidence
				// that the fault ended, rather than on the absence of evidence that
				// it continues.
				breaching = false
			case openHas(open, fp):
				breaching = true
			}
		case model.ClearManual:
			if openHas(open, fp) {
				breaching = true
			}
		}

		obs := observation{
			value:       float64(g.Count),
			breaching:   breaching,
			fingerprint: fp,
			summary:     eventSummary(rule, dev, iface, g),
			extra:       eventEnrichment(rule, g, iface),
		}
		if err := e.applyCondition(ctx, ec, rule, dev, iface, obs, rep); err != nil {
			return err
		}
	}

	// Alerts with no group at all this cycle: every matching event has aged out of the
	// window, so there is nothing left to count.
	//
	// What that means depends entirely on the clearing mode, and getting it wrong is
	// invisible in both directions. Resolving a paired or manual alert here would make
	// the product close a linkDown because the network went quiet, which is the exact
	// mistake those modes exist to avoid; not resolving a window-mode alert leaves it
	// open for ever, and within a week the alert list is useless.
	if rule.Event.Clear == model.ClearWindow {
		for fp, a := range open {
			if seen[fp] {
				continue
			}
			var iface *model.Interface
			if a.IfID != nil {
				if i, ok := ec.interfaces[*a.IfID]; ok {
					iface = &i
				}
			}
			if err := e.resolve(ctx, ec, rule, ec.devices[a.DeviceID], iface, a, rep); err != nil {
				return err
			}
		}
	}
	return nil
}

// resolve closes an alert because its condition is over, and tells those who were told of it.
func (e *Engine) resolve(ctx context.Context, ec *evalContext, rule model.AlertRule, dev model.Device,
	iface *model.Interface, a model.Alert, rep *Report) error {

	if err := e.st.ResolveAlert(ctx, a.ID); err != nil {
		return err
	}
	rep.Resolved++
	// Told only if the fire was. An alert that was suppressed throughout its life
	// was never announced, so announcing its recovery would be the first anyone
	// heard of it -- a "resolved" message about a fault the reader was never told
	// about, which reads as the product having hidden something. One that was announced
	// and is withheld by now is left to store.UntoldEndings, which knows who was told.
	if dev.ID != 0 && (a.State == model.AlertFiring || a.State == model.AlertAcknowledged) {
		a.State = model.AlertResolved
		at := ec.now
		a.ResolvedAt = &at
		e.notify().NotifyAlert(ctx, model.NotifyAlertResolve, a, dev, iface, rule.Name, "")
	}
	return nil
}

// openHas reports whether a rule already holds an alert under this fingerprint.
func openHas(open map[string]model.Alert, fp string) bool {
	_, ok := open[fp]
	return ok
}

// eventSummary writes the line an operator reads first about an event alert.
//
// It quotes the event rather than only counting it. "6 matching events" tells somebody
// to go and look; "6 × linkDown on Gi0/3, most recently: <the message>" is usually
// enough to act on without looking at anything.
func eventSummary(rule model.AlertRule, dev model.Device, iface *model.Interface, g store.EventRuleGroup) string {
	target := dev.Hostname
	switch {
	case iface != nil:
		target = dev.Hostname + " " + iface.Name
		if iface.Alias != "" {
			target += " (" + iface.Alias + ")"
		}
	case rule.GroupsByInterface() && g.Key != "":
		// The port could not be resolved, so the key is reported as the key it is
		// rather than dressed up as an interface name.
		target = dev.Hostname + " ifIndex " + g.Key
	}

	var b strings.Builder
	b.WriteString(target)
	b.WriteString(": ")
	if g.Count == 1 {
		b.WriteString(rule.Event.Match.Describe())
	} else {
		fmt.Fprintf(&b, "%d × %s in %s", g.Count, rule.Event.Match.Describe(),
			model.CompactDuration(rule.Event.Window))
	}
	if g.SampleText != "" {
		b.WriteString(" — ")
		b.WriteString(trimForSummary(g.SampleText))
	}
	return b.String()
}

// maxSummaryQuote bounds how much of an event the summary quotes. A syslog message can
// run to kilobytes, and a summary is read in a list.
const maxSummaryQuote = 160

func trimForSummary(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) <= maxSummaryQuote {
		return s
	}
	return s[:maxSummaryQuote] + "…"
}

// eventEnrichment records what the alert was raised on, in terms a responder can act
// on without having to reconstruct the query themselves.
func eventEnrichment(rule model.AlertRule, g store.EventRuleGroup, iface *model.Interface) map[string]any {
	enr := map[string]any{
		"kind":              "event_rule",
		"matched":           g.Count,
		"occurrence_target": rule.Occurrences(),
		"window":            model.CompactDuration(rule.Event.Window),
		"matches":           rule.Event.Match.Describe(),
		// Said plainly, because the three clearing modes mean three different things
		// about what a resolution is evidence of, and a responder reading this alert
		// in a week has no other way to know which one applied.
		"closes":           string(rule.Event.Clear),
		"closes_explained": rule.Event.Clear.Describe(),
	}
	if !g.First.IsZero() {
		enr["first_event"] = g.First.UTC().Format(time.RFC3339)
	}
	if !g.Last.IsZero() {
		enr["last_event"] = g.Last.UTC().Format(time.RFC3339)
	}
	if g.SampleText != "" {
		enr["sample"] = g.SampleText
	}
	if g.SampleID != 0 {
		enr["sample_event_id"] = g.SampleID
	}
	if g.Key != "" {
		enr["group_key"] = g.Key
		if rule.GroupsByInterface() && iface == nil {
			// The honest version of "we do not know which port this is". Without it
			// the alert would name a device and silently lose the only identifying
			// detail the device sent.
			enr["interface_unresolved"] = true
			enr["interface_note"] = "No interface with that index or name is in " +
				"inventory for this device. Run discovery if the port is new."
		}
	}
	return enr
}

// applyCondition advances the alert state machine for one target.
func (e *Engine) applyCondition(ctx context.Context, ec *evalContext, rule model.AlertRule, dev model.Device, iface *model.Interface, obs observation, rep *Report) error {
	breaching := obs.breaching
	value := obs.value
	fp := obs.fingerprint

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
		return e.resolve(ctx, ec, rule, dev, iface, existing, rep)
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
			// The transition into firing, which is the only moment this is news. An
			// alert that stays firing across a hundred cycles is reported once.
			fired := existing
			fired.State = model.AlertFiring
			fired.Value = value
			fired.SuppressReason = model.SuppressNone
			fired.RootCauseDeviceID = rootCause
			if fired.FiredAt == nil {
				at := ec.now
				fired.FiredAt = &at
			}
			e.notify().NotifyAlert(ctx, model.NotifyAlertFire, fired,
				dev, iface, rule.Name, "")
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
		Summary:           obs.summary,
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
	for k, v := range obs.extra {
		alert.Enrichment[k] = v
	}

	stored, err := e.st.InsertAlert(ctx, alert)
	if err != nil {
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
		// The stored alert, not the one built above: it is the row that carries the
		// id, and the id is what a notification is addressed by. PagerDuty groups on a
		// dedup key derived from it, so a message built before the insert would open an
		// incident that the eventual resolve could not close.
		e.notify().NotifyAlert(ctx, model.NotifyAlertFire, stored,
			dev, iface, rule.Name, "")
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

// inMaintenanceNow re-asks the database whether this device is inside a window,
// matching with the same Go selector the snapshot path uses rather than a second
// implementation in SQL.
//
// A read that fails answers "no". The alternative -- treating a database error as
// grounds for silence -- would have a product that cannot reach its own database stop
// reporting faults, which is the one direction this decision must never fail in.
func (e *Engine) inMaintenanceNow(ctx context.Context, ec *evalContext, dev model.Device) bool {
	windows, err := e.st.ListActiveMaintenance(ctx, ec.tenantID)
	if err != nil {
		e.log.Warn("could not re-check maintenance windows; judging on this cycle's snapshot",
			"device", dev.Hostname, "error", err)
		return false
	}
	for _, w := range windows {
		if matchesDevice(w.Selector, dev) {
			return true
		}
	}
	return false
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
	// And then again, against the database rather than this cycle's snapshot.
	//
	// The snapshot above is up to one cycle out of date, and for maintenance that is
	// exactly the wrong thing to be. The sequence an engineer actually performs is:
	// open a window, then start work. The first condition the work causes arises
	// seconds later -- inside a cycle whose picture of the estate was taken before the
	// window existed. The alert fires, somebody is paged, and the next cycle quietly
	// reclassifies it as suppressed. The window was active the whole time; the engine
	// just had not looked again. That is the precise failure a maintenance window
	// exists to prevent, and "declare it a cycle in advance" is not a requirement a
	// product may impose silently.
	//
	// Only maintenance is re-read. Dependency attribution and the collector-scope
	// judgement are deliberately frozen for the cycle, because they are statements
	// about the estate as a whole and letting them change halfway through would
	// attribute half the alerts one way and half the other. A window is a per-device
	// fact declared by a person: there is nothing for it to be consistent with, and a
	// window that became active mid-cycle should apply to everything raised after it.
	//
	// The cost is one indexed query per breaching, unsuppressed device per cycle --
	// the same cost model as FailedAncestor below, which is already paid on this path.
	if e.inMaintenanceNow(ctx, ec, dev) {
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

// EventFingerprint identifies an event rule's alert.
//
// The grouping key is part of the identity rather than the interface id, because a key
// can be about a port that is not in inventory. Keying on the resolved interface would
// merge every unresolved port on a device into one alert, so a switch reporting four
// unknown indexes would produce one alert that counted all four and named none.
func EventFingerprint(ruleID, deviceID int64, key string) string {
	if key == "" {
		return fmt.Sprintf("r%d:d%d", ruleID, deviceID)
	}
	return fmt.Sprintf("r%d:d%d:k%s", ruleID, deviceID, key)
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
