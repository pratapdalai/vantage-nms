package alerting

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/pratapdalai/vantage-nms/internal/model"
	"github.com/pratapdalai/vantage-nms/internal/store"
)

// ---------------------------------------------------------------------------
// One rule in one cycle
// ---------------------------------------------------------------------------

// ruleRun is the evaluation of one rule in one cycle.
type ruleRun struct {
	rule model.AlertRule
	// open are the alerts the rule had open at the start, by fingerprint. Looking a target up
	// here is what makes a healthy one free. They can be out of date by the time they are
	// used, which does no harm: the store changes nothing about an alert that has been closed or
	// acknowledged since, and the unique index refuses a second one.
	open map[string]model.Alert
	seen map[string]bool

	refused int
	why     error
}

// judge advances the state machine for one target, and asks the database nothing about one that
// is healthy and has no alert.
func (e *Engine) judge(ctx context.Context, ec *evalContext, run *ruleRun, dev model.Device,
	iface *model.Interface, obs observation, rep *Report) error {

	rep.TargetsEvaluated++
	run.seen[obs.fingerprint] = true
	existing, open := run.open[obs.fingerprint]
	switch {
	case !obs.breaching && !open:
		return nil
	case !obs.breaching:
		return run.tolerate(e.recovered(ctx, ec, run.rule, dev, iface, existing, rep))
	case open:
		return run.tolerate(e.breachesStill(ctx, ec, run.rule, dev, iface, existing, obs, rep))
	}
	return run.tolerate(e.breaches(ctx, ec, run.rule, dev, iface, obs, rep))
}

// tolerate passes on only what ends the evaluation of a rule: that the rule was changed, that
// the lease or the database is lost, or that the server stops. If the database refused one
// statement, a deadlock for example, the next cycle makes up for that target. The others are
// not to wait for it, least of all in an outage.
func (r *ruleRun) tolerate(err error) error {
	var refused *pgconn.PgError
	if !errors.As(err, &refused) {
		return err
	}
	if r.refused++; r.why == nil {
		r.why = err
	}
	return nil
}

// unproven reports whether an alert has not lasted as long as its rule demands. Nobody was to
// hear of it so far.
func unproven(rule model.AlertRule, a model.Alert) bool {
	return a.FiredAt == nil && a.AckedAt == nil && (a.State == model.AlertPending ||
		a.State == model.AlertSuppressed && a.LastSeenAt.Sub(a.StartsAt) < rule.ForDuration)
}

// recovered is for an alert whose condition is not met.
func (e *Engine) recovered(ctx context.Context, ec *evalContext, rule model.AlertRule, dev model.Device,
	iface *model.Interface, a model.Alert, rep *Report) error {

	// The condition has to hold for the whole of ForDuration, and it did not. ClearDuration is
	// for alerts that somebody heard of. Applied here, it would bridge the gap between two
	// spikes, and the second one would page.
	if unproven(rule, a) {
		return e.forget(ctx, ec, rule, dev, iface, a, rep)
	}
	// Hysteresis: require recovery to hold before declaring it over, so a metric
	// hovering at the threshold does not open and close every cycle.
	if ec.now.Sub(a.LastSeenAt) < rule.ClearDuration {
		return nil
	}
	return e.resolve(ctx, ec, rule, dev, iface, a, "", rep)
}

// forget ends an alert that nobody was to hear of.
func (e *Engine) forget(ctx context.Context, ec *evalContext, rule model.AlertRule, dev model.Device,
	iface *model.Interface, a model.Alert, rep *Report) error {

	err := e.st.ForgetAlert(ctx, a.ID)
	if errors.Is(err, store.ErrNotFound) {
		// Somebody did, or it is gone already.
		return e.resolve(ctx, ec, rule, dev, iface, a, "", rep)
	}
	return err
}

// settle decides about the open alerts that no target led to. Nothing else ever would, and they
// would stay open, and a pager ringing, until somebody changed the rule.
func (e *Engine) settle(ctx context.Context, ec *evalContext, run *ruleRun, rep *Report) error {
	rule := run.rule
	for fp, a := range run.open {
		dev, known := ec.devices[a.DeviceID]
		if run.seen[fp] || !known {
			continue
		}
		var iface *model.Interface
		if a.IfID != nil {
			if i, ok := ec.interfaces[*a.IfID]; ok {
				iface = &i
			}
		}
		because, end := leftScope(rule, dev, iface), true
		// One that only a person closes stays, whatever becomes of its target. It records
		// something that has happened, and that it did is still true.
		if rule.Kind == model.RuleEvent && (rule.Event.Clear == model.ClearManual || rule.Event.Clear == model.ClearMatch && because == "") {
			if because == "" {
				if err := run.tolerate(e.reconsider(ctx, ec, rule, dev, iface, a, rep)); err != nil {
					return err
				}
			}
			continue
		}
		// If it is an event rule, the last matching event has aged out of the window, and to a rule
		// that closes on its window that is the end.
		if because == "" && rule.Kind != model.RuleEvent {
			if unproven(rule, a) {
				// Between two polls that says nothing. But if the device was asked and did not
				// report the value, or was not asked when it was due, nothing shows that the
				// condition lasted.
				if polledSince(dev, a) || ec.now.Sub(a.LastSeenAt) >= e.sampleAge(dev) {
					if err := run.tolerate(e.forget(ctx, ec, rule, dev, iface, a, rep)); err != nil {
						return err
					}
				}
				continue
			}
			var err error
			if end, err = e.fellSilent(ctx, ec, dev, a); err != nil {
				return err
			}
			because = "The device answers, but does not report this value any more."
			if dev.CredentialID == nil && !strings.HasPrefix(rule.Metric, "icmp.") {
				because = "The device has no SNMP credential any more."
			}
		}
		if !end {
			continue
		}
		if err := run.tolerate(e.resolve(ctx, ec, rule, dev, iface, a, because, rep)); err != nil {
			return err
		}
	}
	return nil
}

// polledSince reports whether a device was asked after an alert was last confirmed.
func polledSince(dev model.Device, a model.Alert) bool {
	return dev.LastPolled != nil && dev.LastPolled.After(a.LastSeenAt)
}

// sampleAge is how old the newest value of a device can be and still count. The store goes by the
// same when it reads them.
func (e *Engine) sampleAge(dev model.Device) time.Duration {
	return max(e.cfg.DataWindow, 2*time.Duration(dev.PollIntervalSec)*time.Second)
}

// announced reports whether an alert that only a person closes is about something that happened
// during announced work, and that nobody has heard of. A restart is what the work was announced
// for, and when it ends there is nothing left to fix.
func announced(rule model.AlertRule, a model.Alert) bool {
	return rule.Kind == model.RuleEvent && rule.Event.Clear == model.ClearManual &&
		a.State == model.AlertSuppressed && a.SuppressReason == model.SuppressMaintenance && a.FiredAt == nil && a.AckedAt == nil
}

// reconsider is for an alert that outlives its events, if they are so long ago that they are not
// read any more. If it is withheld, what it says about the reason has to do.
func (e *Engine) reconsider(ctx context.Context, ec *evalContext, rule model.AlertRule, dev model.Device,
	iface *model.Interface, a model.Alert, rep *Report) error {

	if a.State != model.AlertSuppressed || announced(rule, a) {
		return nil
	}
	now, err := e.look(ctx, ec)
	if err != nil || now.inMaintenance(dev) {
		return err
	}
	if a.SuppressReason == model.SuppressDependency && a.RootCauseDeviceID != nil &&
		ec.devices[*a.RootCauseDeviceID].Monitored && now.states[*a.RootCauseDeviceID].Failed() {
		return nil
	}
	obs := observation{value: a.Value, breaching: true, fingerprint: a.Fingerprint, at: ec.now, heard: a.StartsAt}
	if waits, err := e.lingers(ctx, ec, now, rule, dev, iface, a, obs); err != nil || waits {
		return err
	}
	return e.advance(ctx, ec, rule, dev, iface, a, obs, verdict{}, rep)
}

// leftScope says why a rule does not cover a target any more, and nothing if it does.
//
// That the state or the type of a port is not known is no decision anybody made: a poll that lost
// one column of a table reports the same.
func leftScope(rule model.AlertRule, dev model.Device, iface *model.Interface) string {
	switch {
	// An event is heard from a device whether it is polled or not.
	case rule.Kind != model.RuleEvent && !dev.Monitored:
		return "The device is not monitored any more."
	case !matchesDevice(rule.Selector, dev):
		return "The rule does not cover this device any more."
	case iface == nil || matchesPushedInterface(rule.Selector, *iface):
		return ""
	case !iface.Monitored:
		return "The interface is not monitored any more."
	case iface.AdminStatus == model.IfDown:
		return "The interface has been shut down in the configuration of the device."
	}
	return "The rule does not cover this interface any more."
}

// fellSilent reports whether the measurements behind an alert have stopped although the device is
// fine: the line card was removed, or the credential. While the device itself does not answer
// that says nothing, and the alert stays. Nor does it if nobody has asked for some time, as when
// the server was stopped. The first poll after that does not bring everything back: a rate takes
// two. So the device has to have reported other things for half of the data window.
//
// One that is degraded answers too: over SNMP where ping is filtered, or to ping only, which is all
// there is for a device without a credential. AnsweringSince knows which of them counts.
func (e *Engine) fellSilent(ctx context.Context, ec *evalContext, dev model.Device, a model.Alert) (bool, error) {
	if dev.Status != model.StatusUp && dev.Status != model.StatusDegraded || !polledSince(dev, a) ||
		ec.collectorScope.Active || ec.collectorScope.Unknown {
		return false, nil
	}
	if ec.answering == nil {
		var err error
		if ec.answering, err = e.st.AnsweringSince(ctx, ec.tenantID, e.cfg.DataWindow); err != nil {
			return false, fmt.Errorf("since when the devices answer: %w", err)
		}
	}
	if since, ok := ec.answering[dev.ID]; !ok || ec.now.Sub(since) < e.cfg.DataWindow/2 {
		return false, nil
	}
	now, err := e.look(ctx, ec)
	return err == nil && !now.inMaintenance(dev), err
}

// ---------------------------------------------------------------------------
// Whether anybody should hear of it
// ---------------------------------------------------------------------------

// circumstances are the things outside a rule that decide whether its alert is withheld.
type circumstances struct {
	at          time.Time
	maintenance []model.MaintenanceWindow
	// tree and states are nil where dependencies are not looked at.
	tree   *store.DependencyTree
	states map[int64]store.DeviceState
}

const (
	// lookAgain is how old the circumstances may become while a rule is evaluated.
	lookAgain = 2 * time.Second
	// benefitOfDoubt is for how long something is assumed that the database does not say.
	benefitOfDoubt = 5 * time.Minute
)

// doubt measures for how long something could not be found out.
type doubt struct{ since, last time.Time }

// lasts notes one more failure, and reports whether it has been going on for too long to go on
// assuming anything.
func (d *doubt) lasts(now time.Time) bool {
	if d.since.IsZero() || now.Sub(d.last) > benefitOfDoubt {
		d.since = now
	}
	d.last = now
	return now.Sub(d.since) > benefitOfDoubt
}

// twice asks the database again if it does not answer. Mostly that was one connection.
func twice[T any](ctx context.Context, ask func(context.Context) (T, error)) (T, error) {
	v, err := ask(ctx)
	if err != nil && ctx.Err() == nil {
		v, err = ask(ctx)
	}
	return v, err
}

// look returns the circumstances as they are now.
//
// They are read after the measurements and the events of a rule, never before. An engineer opens
// a maintenance window and then starts to work, and a device goes down and then the ones behind
// it do. Whoever has seen the consequence and looks for the cause afterwards finds it; the
// other way round, somebody is paged for work that was announced, or once for each victim.
//
// Read once for all targets of a rule, and again while a long evaluation goes on. That costs a
// few queries where something is wrong, and none where nothing is.
func (e *Engine) look(ctx context.Context, ec *evalContext) (*circumstances, error) {
	if ec.around != nil && time.Since(ec.around.at) < lookAgain {
		return ec.around, nil
	}
	c := &circumstances{at: time.Now(), maintenance: ec.maintenance}
	// If this fails, the windows as they were at the start of the cycle have to do. A product
	// that cannot reach its own database must not stop reporting faults over it.
	if windows, err := e.st.ListActiveMaintenance(ctx, ec.tenantID); err != nil {
		e.log.Warn("could not re-check maintenance windows; judging on this cycle's snapshot", "error", err)
	} else {
		c.maintenance, ec.maintenance = windows, windows
	}

	if e.cfg.DependencySuppression {
		var err error
		if c.tree, err = e.tree(ctx, ec); err == nil {
			c.states, err = twice(ctx, func(ctx context.Context) (map[int64]store.DeviceState, error) {
				return e.st.DeviceStates(ctx, ec.tenantID)
			})
		}
		switch {
		case err == nil:
			e.dependencies = doubt{}
		case ctx.Err() != nil:
			return nil, err
		case e.dependencies.lasts(c.at):
			c.states = nil
			e.log.Error("it cannot be told which device depends on which; alerts go out without regard to that", "error", err)
		default:
			// The rule waits for the next cycle. That nothing upstream is down is not known,
			// and to assume it would page for every device behind one that is.
			return nil, fmt.Errorf("%w what is upstream of a device: %v", errCannotTell, err)
		}
	}
	ec.around = c
	return c, nil
}

// errCannotTell says that an alert could not be judged. It hides the database's own error, so that
// tolerate does not take it for something that is about one target.
var errCannotTell = errors.New("cannot find out")

// tree returns the dependency tree, which is read once in a cycle and only if it is needed.
func (e *Engine) tree(ctx context.Context, ec *evalContext) (*store.DependencyTree, error) {
	if ec.tree == nil {
		t, err := twice(ctx, func(ctx context.Context) (*store.DependencyTree, error) {
			return e.st.DependencyTree(ctx, ec.tenantID)
		})
		if err != nil {
			return nil, err
		}
		ec.tree = t
	}
	return ec.tree, nil
}

func (c *circumstances) inMaintenance(dev model.Device) bool {
	return dev.Status == model.StatusMaintenance || slices.ContainsFunc(c.maintenance, func(w model.MaintenanceWindow) bool {
		return matchesDevice(w.Selector, dev)
	})
}

// verdict is whether an alert is withheld, and why.
type verdict struct {
	reason model.SuppressReason
	// suppressedBy is the alert of the nearest failed device, so that the chain can be walked
	// one hop at a time when someone wants the detail.
	suppressedBy *int64
	// rootCause is the TOP of the failed chain, not the device immediately above. During a
	// core outage every access switch's nearest failed ancestor is its own distribution
	// switch, which is itself a casualty, and sending the responder there wastes the first
	// move of an incident.
	rootCause *int64
	// explanation is for the operator who has to decide whether to believe it.
	explanation string
}

// suppressionFor decides whether an alert should be withheld, and why.
func (e *Engine) suppressionFor(ctx context.Context, ec *evalContext, rule model.AlertRule, dev model.Device,
	iface *model.Interface, obs observation) (verdict, error) {

	now, err := e.look(ctx, ec)
	if err != nil {
		return verdict{}, err
	}
	// Maintenance first: an operator who declared a window has already said they do
	// not want to hear about it, whatever the cause.
	if now.inMaintenance(dev) {
		return verdict{reason: model.SuppressMaintenance}, nil
	}

	// Dependency suppression wins wherever it applies, even during a suspected
	// collector-scope failure. It is the stronger answer: it names a device, and if it
	// is right the operator has somewhere to go. The collector-scope verdict only
	// covers what nothing else can account for.
	reachability := model.ReachabilityMetrics[rule.Metric]
	if !e.cfg.DependencySuppression {
		return verdict{}, nil
	}
	up, upstream := store.FailedUpstream{}, false
	if now.states != nil {
		up, upstream = now.tree.FailedAncestor(dev.ID, now.states)
		if upstream && (reachability || !now.answers(dev.ID, up.Since, obs.heard)) {
			return now.blame(dev, up, ""), nil
		}
		v, err := e.lostNeighbour(ctx, ec, now, rule, dev, iface, obs, up)
		if err != nil || v.reason != model.SuppressNone {
			return v, err
		}
	}

	// Nothing upstream explains this device. Normally that makes it a cause and the alert goes
	// out -- unless this cycle found the whole estate in the same position, in which case a
	// common cause is the better explanation.
	//
	// Only reachability alerts qualify. A threshold alert on CPU or interface errors came from a
	// sample that arrived, which is itself proof the collector could see the device, so no
	// theory about lost visibility can explain it.
	if !upstream && ec.collectorScope.Active && reachability {
		return verdict{reason: model.SuppressCollectorScope, explanation: ec.collectorScope.about(dev)}, nil
	}
	return verdict{}, nil
}

// lingers reports whether an alert is still to be withheld although the reason for that is over.
//
// When a core switch comes back, the poller finds that out for one device after the other. Until
// it is the turn of an access switch, the latest that is known of it is from the outage, and it
// would page for each of four hundred switches that are fine. So the alert waits for a measurement
// that was made after the end, but not for ever: a device that is not polled any more, or a
// session of which no news comes, is news when the time for that is up.
//
// Announced work can have covered an outage, and then the alert does not say that there was one. So
// what has come back is looked for there too.
func (e *Engine) lingers(ctx context.Context, ec *evalContext, now *circumstances, rule model.AlertRule,
	dev model.Device, iface *model.Interface, a model.Alert, obs observation) (bool, error) {

	if a.State != model.AlertSuppressed {
		return false, nil
	}
	var over time.Time
	work := a.SuppressReason == model.SuppressMaintenance
	if (work || a.SuppressReason == model.SuppressDependency) && now.states != nil {
		back := func(id int64) {
			if st := now.states[id]; !st.Failed() && st.LastChanged != nil && st.LastChanged.After(over) {
				over = *st.LastChanged
			}
		}
		// Not only the one that is blamed. If something on the way has answered before the
		// core was asked again, the core is still down on paper, and no reason any more.
		if a.RootCauseDeviceID != nil {
			back(*a.RootCauseDeviceID)
		}
		for _, id := range now.tree.Above(dev.ID) {
			back(id)
		}
		others := now.tree.Linked(dev.ID)
		if rule.TargetKind == model.TargetInterface && iface != nil {
			others = now.tree.Neighbours(&iface.ID)
		} else if rule.Kind != model.RuleEvent {
			others = nil
		}
		for _, id := range others {
			if !now.tree.Behind(id, dev.ID) { // That is never the reason, see lostNeighbour.
				back(id)
			}
		}
	}
	if (work && model.ReachabilityMetrics[rule.Metric] || a.SuppressReason == model.SuppressCollectorScope) && !ec.collectorScope.GaveUp {
		if ec.scopeEnded == nil {
			// The table knows it, also if another server evaluated until now.
			at, err := e.st.IncidentEndedAt(ctx, ec.tenantID, CollectorScopeTitle)
			if err != nil {
				return false, fmt.Errorf("since when the estate is visible again: %w", err)
			}
			ec.scopeEnded = &at
		}
		if ec.scopeEnded.After(over) {
			over = *ec.scopeEnded
		}
	}
	leeway := store.DeviceState{PollInterval: dev.PollIntervalSec}.Leeway()
	if over.IsZero() || obs.heard.After(over) || !ec.now.Before(over.Add(leeway)) {
		return false, nil
	}
	// A neighbour that comes and goes moves the end on each time, and the time for waiting does not
	// begin anew with it.
	since, held := e.held[a.ID]
	if !held {
		since = ec.now
		e.held[a.ID] = since
	}
	ec.held[a.ID] = true
	return ec.now.Before(since.Add(leeway)), nil
}

// answers reports whether a device was heard of after the devices above it had failed. Then there
// is another way to it, and what it reports is its own. heard is when the measurement or the
// event was made that is being judged.
//
// That its status is up is not enough. It is up until the next poll, and what it reported last,
// a moment before it went dark with everything else, would page for it.
func (c *circumstances) answers(deviceID int64, failed, heard time.Time) bool {
	st, ok := c.states[deviceID]
	if !ok || st.Failed() {
		return false
	}
	if st.Answering() && st.LastSeen.After(heard) {
		heard = st.LastSeen
	}
	return heard.After(failed)
}

// blame withholds an alert because of a failed device above. what says what the alert has to do
// with it, if it is not simply that the device cannot be reached.
func (c *circumstances) blame(dev model.Device, up store.FailedUpstream, what string) verdict {
	v := verdict{reason: model.SuppressDependency, suppressedBy: c.states[up.NearestID].OpenAlert, rootCause: &up.RootID}
	switch {
	case what != "":
		v.explanation = what
	case !c.states[dev.ID].Failed():
		// Not known to be out of reach, and so not said to be.
		v.explanation = fmt.Sprintf("The way to %s leads through %s, which is down. That is the most likely reason, "+
			"so this alert is held back until %s is up again or %s proves to be fine without it.",
			dev.Hostname, up.RootHostname, up.RootHostname, dev.Hostname)
	case up.NearestID == up.RootID:
		v.explanation = fmt.Sprintf("%s is unreachable because %s is down; fixing %s should restore both.",
			dev.Hostname, up.RootHostname, up.RootHostname)
	default:
		// Name the nearest failed device too. Saying only "fix the core" to someone staring at an
		// access switch three hops away leaves them to reconstruct the chain themselves.
		v.explanation = fmt.Sprintf("%s is unreachable because the path to it runs through %s, which is also down. "+
			"The fault originates at %s — fix that and this clears with it.", dev.Hostname, up.NearestHostname, up.RootHostname)
	}
	return v
}

// lostNeighbour withholds what a device that is fine reports about a neighbour that is not. When a
// core switch dies, everything around it reports a port that went down and a session that was
// lost, and all of that is the one fault.
//
// Not about a neighbour that is reached through this device. There, the port may well be the
// cause, and the neighbour the one who suffers.
func (e *Engine) lostNeighbour(ctx context.Context, ec *evalContext, now *circumstances, rule model.AlertRule,
	dev model.Device, iface *model.Interface, obs observation, up store.FailedUpstream) (verdict, error) {

	// Of one that is not monitored any more it is not known whether it is down. It stays as the
	// last poll found it, for ever.
	lost := func(id int64) bool {
		return ec.devices[id].Monitored && now.states[id].Failed() && !now.tree.Behind(id, dev.ID)
	}
	why := func(id int64, what string) verdict {
		n := store.FailedUpstream{NearestID: id, NearestHostname: now.states[id].Hostname}
		n.RootID, n.RootHostname = n.NearestID, n.NearestHostname
		and := "which is down"
		if above, ok := now.tree.FailedAncestor(id, now.states); ok {
			n.RootID, n.RootHostname = above.RootID, above.RootHostname
			and = fmt.Sprintf("which cannot be reached because %s is down", above.RootHostname)
		}
		return now.blame(dev, n, fmt.Sprintf("%s %s, %s. This is a consequence of that, and should clear when %s is up again.",
			what, n.NearestHostname, and, n.RootHostname))
	}

	if rule.TargetKind == model.TargetInterface {
		var port *int64
		if iface != nil {
			port = &iface.ID
		}
		// All of them: a port that has lost one of several neighbours has not lost them because
		// that one is down.
		if others := now.tree.Neighbours(port); len(others) > 0 && !slices.ContainsFunc(others, func(id int64) bool { return !lost(id) }) {
			return why(others[0], fmt.Sprintf("This interface of %s leads to", dev.Hostname)), nil
		}
	}

	if rule.Kind != model.RuleEvent {
		return verdict{}, nil
	}
	var ids []int64
	var addrs []netip.Addr
	for _, id := range slices.Concat(up.Failed, now.tree.Linked(dev.ID)) {
		if d, ok := ec.devices[id]; ok && lost(id) && !slices.Contains(ids, id) {
			ids, addrs = append(ids, id), append(addrs, d.MgmtIP)
		}
	}
	if len(ids) == 0 {
		return verdict{}, nil
	}
	about, err := e.st.EventsAbout(ctx, ec.tenantID, rule, dev.ID, obs.key, obs.since, obs.closed, ids, addrs)
	if err != nil || about == 0 {
		return verdict{}, err
	}
	return why(about, fmt.Sprintf("What %s reports is about", dev.Hostname)), nil
}

// reflectDeviceStatus marks a device unreachable rather than down when its failure is
// explained by something upstream. The distinction is what stops the dashboard from
// claiming four hundred devices failed when one did.
func (e *Engine) reflectDeviceStatus(ctx context.Context, ec *evalContext, rule model.AlertRule, dev model.Device, v verdict) {
	if rule.Metric != model.MetricICMPReachable || v.reason != model.SuppressDependency ||
		ec.around.states[dev.ID].Status != model.StatusDown {
		return
	}
	if err := e.st.MarkUnreachable(ctx, dev.ID); err != nil {
		e.log.Debug("cannot mark device unreachable", "device", dev.Hostname, "error", err)
	}
}
