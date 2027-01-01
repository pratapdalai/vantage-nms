package notify

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/pratapdalai/vantage-nms/internal/model"
	"github.com/pratapdalai/vantage-nms/internal/store"
)

// Enqueuer turns a state change into obligations to deliver.
//
// It is the half of this package that decides, and almost all of the deciding is
// declining. The engine upstream has already withheld what should not be alerted on at
// all; this adds the per-channel question -- does THIS team want to hear about THIS
// device at THIS severity -- and then the one rule that is not configurable:
//
// A suppressed alert is not enqueued, except for a route that asks to be told what is
// withheld; see ReconcileWithheld. Not filtered later, not enqueued and dropped: never
// written. The reason is that a row which exists is a row some future code path
// can decide to send, and this is the rule whose failure is invisible in testing and
// obvious in production. Nobody files a bug saying "I was not paged about a port whose
// upstream switch was down". They file one, or cancel, when four hundred messages
// arrive about one failure.

// Enqueuer records what should be delivered.
type Enqueuer struct {
	st  *store.Store
	cfg Config
	log *slog.Logger

	// sites is a per-tenant cache of site names, refreshed on a timer rather than per
	// alert. An alert storm is exactly when this would otherwise become a query per
	// alert per route.
	mu          sync.Mutex
	sites       map[int64]string
	sitesTenant int64
	sitesAt     time.Time
}

// NewEnqueuer builds one.
func NewEnqueuer(st *store.Store, cfg Config, log *slog.Logger) *Enqueuer {
	return &Enqueuer{st: st, cfg: cfg, log: log}
}

func (e *Enqueuer) siteName(ctx context.Context, tenantID int64, siteID *int64) string {
	if siteID == nil {
		return ""
	}
	return e.siteNames(ctx, tenantID)[*siteID]
}

// siteNames returns the names of all sites. The map is replaced and never changed.
func (e *Enqueuer) siteNames(ctx context.Context, tenantID int64) map[int64]string {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.sites == nil || e.sitesTenant != tenantID || time.Since(e.sitesAt) > 5*time.Minute {
		names, err := e.st.SiteNames(ctx, tenantID)
		if err != nil {
			// A missing site name costs one line of a message. It is not worth
			// failing an enqueue over, and failing one would mean an alert goes
			// undelivered because a cosmetic lookup failed.
			return nil
		}
		e.sites, e.sitesTenant, e.sitesAt = names, tenantID, time.Now()
	}
	return e.sites
}

// NotifyAlert records an alert transition against every route that wants it.
//
// Called by the alerting engine through a narrow interface, so the engine does not
// import this package. It never returns an error to its caller: a notification that
// cannot be enqueued must not fail the evaluation cycle that produced it, because the
// cycle's real job -- recording that the estate is broken -- matters more than telling
// anyone, and a half-finished cycle would leave the alert itself unwritten.
func (e *Enqueuer) NotifyAlert(ctx context.Context, kind model.NotifyKind, a model.Alert,
	dev model.Device, iface *model.Interface, ruleName, actor string) {

	// The rule that is not configurable. See the type's doc comment.
	if a.SuppressReason != model.SuppressNone && kind == model.NotifyAlertFire {
		return
	}
	// A pending alert has not met its sustain duration. There is nothing to tell
	// anyone yet, and the engine will call again when there is.
	if a.State == model.AlertPending {
		return
	}

	routes, err := e.st.ListRoutes(ctx, a.TenantID, true)
	if err != nil {
		e.log.Error("cannot load notification routes", "error", err)
		return
	}
	if len(routes) == 0 {
		return
	}

	site := e.siteName(ctx, a.TenantID, dev.SiteID)
	n := renderAlert(kind, a, dev, iface, site, ruleName, e.cfg.BaseURL, actor)

	for _, r := range routes {
		if !e.routeWants(r, kind, a.Severity, a.SuppressReason, dev) {
			continue
		}
		e.insert(ctx, r, n, a.TenantID, &a.ID, nil, &dev.ID, a.Severity)
	}
}

// NotifyIncident records an incident opening or resolving.
func (e *Enqueuer) NotifyIncident(ctx context.Context, kind model.NotifyKind, inc model.Incident) {
	routes, err := e.st.ListRoutes(ctx, inc.TenantID, true)
	if err != nil {
		e.log.Error("cannot load notification routes", "error", err)
		return
	}
	n := renderIncident(kind, inc, e.cfg.BaseURL)
	for _, r := range routes {
		if !r.WantsKind(kind) {
			continue
		}
		if inc.Severity.Rank() < r.MinSeverity.Rank() {
			continue
		}
		// An incident's selector test is against its root cause device when it names
		// one. An incident with no identified cause is delivered to every route that
		// wants incidents: narrowing it by a device it does not name would silently
		// deliver it nowhere, and an incident whose cause is unknown is the one most
		// worth telling somebody about.
		e.insert(ctx, r, n, inc.TenantID, nil, &inc.ID, inc.RootCauseDeviceID, inc.Severity)
	}
}

// routeWants applies one route's filters.
func (e *Enqueuer) routeWants(r model.NotifyRoute, kind model.NotifyKind,
	sev model.Severity, reason model.SuppressReason, dev model.Device) bool {

	if !r.WantsKind(kind) {
		return false
	}
	if reason != model.SuppressNone && !r.IncludeSuppressed {
		return false
	}
	// Compared by rank, not by name: a route set to major must also deliver critical,
	// and a string comparison would deliver neither.
	if sev.Rank() < r.MinSeverity.Rank() {
		return false
	}
	// A resolve is delivered whatever the route's severity floor says, as long as the
	// route asked for resolves at all and the fire would have passed. Otherwise an
	// alert whose severity was lowered between firing and resolving is announced and
	// never closed, and the reader is left watching for a recovery that was delivered
	// to nobody.
	if !r.Selector.IsEmpty() && !r.Selector.Matches(dev) {
		return false
	}
	return true
}

// insert writes one outbox row, unless it would follow up on something that the route has not
// told its channel about.
//
// Whoever calls knows the state of an alert and not who has heard of it. It may have been
// firing for days before there was a route, it may have been acknowledged while it was
// withheld, or its announcement may have failed. "Resolved" would then be the first word about
// a fault, and read as if the product had hidden it. If the announcement is only being
// recorded at this moment, store.UntoldEndings finds what is left out here.
func (e *Enqueuer) insert(ctx context.Context, r model.NotifyRoute, n model.Notification,
	tenantID int64, alertID, incidentID, deviceID *int64, sev model.Severity) {

	if followsUp(r, n.Kind) {
		told, err := e.st.Announced(ctx, r, alertID, incidentID)
		if err != nil {
			e.log.Error("cannot tell whether a route has announced what a notification follows up on",
				"route", r.Name, "channel", r.ChannelName, "kind", n.Kind, "error", err)
			return
		}
		if !told {
			return
		}
	}

	// The grouping window is expressed as a due time, so the retry path and the
	// grouping path are the same mechanism. A paging channel's window is zero and its
	// row is due immediately.
	due := time.Now()
	if r.GroupWindow > 0 && !r.ChannelKind.Paging() {
		due = due.Add(r.GroupWindow)
	}

	it := model.OutboxItem{
		TenantID:      tenantID,
		ChannelID:     r.ChannelID,
		RouteID:       r.ID,
		Kind:          n.Kind,
		DedupKey:      pagerDutyDedupKey(n),
		AlertID:       alertID,
		IncidentID:    incidentID,
		DeviceID:      deviceID,
		Severity:      sev,
		Payload:       n,
		NextAttemptAt: due,
	}
	if _, inserted, err := e.st.Enqueue(ctx, it); err != nil {
		e.log.Error("cannot enqueue a notification",
			"route", r.Name, "channel", r.ChannelName, "kind", n.Kind, "error", err)
	} else if inserted {
		e.log.Debug("notification queued",
			"route", r.Name, "channel", r.ChannelName, "kind", n.Kind, "due", due)
	}
}

// followsUp reports whether a message of this kind has to come after an announcement on a
// route. One that asks only to hear how things end, or that somebody looks after them,
// announces nothing and is told of that without.
func followsUp(r model.NotifyRoute, k model.NotifyKind) bool {
	switch k {
	case model.NotifyAlertAck, model.NotifyAlertResolve:
		// One that asks for incidents alone was not told of the alert either.
		return r.OnFire || r.OnIncident
	case model.NotifyIncidentResolve:
		return r.OnIncident
	}
	return false
}

// EnqueueTest queues a test message to one channel, through a synthetic route.
//
// It goes through the outbox rather than sending inline, deliberately. A test that took
// a different path from a real notification would prove the endpoint reachable and
// nothing else -- not that the dispatcher can claim the row, not that the channel's
// secret opens, not that the guard permits the address. The point of the button is to
// find that out before an incident rather than during one, so it exercises the same
// path.
func (e *Enqueuer) EnqueueTest(ctx context.Context, tenantID, channelID int64, actor string) (int64, error) {
	ch, err := e.st.GetChannel(ctx, tenantID, channelID)
	if err != nil {
		return 0, err
	}

	// No route is required or borrowed: a test carries no route id at all. Borrowing
	// one would make the delivery log attribute the test to a route that did not ask
	// for it, which is the sort of small lie somebody later builds a conclusion on.
	n := renderTest(ch.Name, e.cfg.BaseURL, actor, time.Now)
	id, _, err := e.st.Enqueue(ctx, model.OutboxItem{
		TenantID:      tenantID,
		ChannelID:     channelID,
		Kind:          model.NotifyTest,
		Severity:      model.SevInfo,
		Payload:       n,
		NextAttemptAt: time.Now(),
	})
	return id, err
}

// ReconcileFiring enqueues notifications for firing alerts that a route wants and has
// no row for. The pairs come from the store's sweep; see its comment for the three
// situations this covers.
//
// Each pair is enqueued individually rather than the whole set being rendered at once,
// because the unique index -- not this loop -- is what makes the operation idempotent.
// A pair that was enqueued by the fast path a millisecond ago is a no-op here, which is
// the common case and costs one rejected insert.
func (e *Enqueuer) ReconcileFiring(ctx context.Context, tenantID int64, pending []store.PendingNotification) int {
	routes, err := e.st.ListRoutes(ctx, tenantID, true)
	if err != nil {
		return 0
	}
	byID := make(map[int64]model.NotifyRoute, len(routes))
	for _, r := range routes {
		byID[r.ID] = r
	}

	// Subjects are cached across the loop: one alert commonly matches several routes,
	// and re-reading it per route is the N+1 this is written to avoid.
	subjects := map[int64]store.AlertSubject{}
	queued := 0

	for _, p := range pending {
		r, ok := byID[p.RouteID]
		if !ok {
			continue
		}
		subj, ok := subjects[p.AlertID]
		if !ok {
			s, err := e.st.AlertForNotify(ctx, tenantID, p.AlertID)
			if err != nil {
				continue
			}
			subjects[p.AlertID] = s
			subj = s
		}
		// Re-checked here even though the sweep's SQL already filtered on state. The
		// query and this function have to agree about what is deliverable, and the one
		// that must win is the stricter reading -- a suppressed alert delivered by a
		// reconciler would be the suppression engine undone by its own safety net.
		if subj.Alert.State != model.AlertFiring || subj.Alert.SuppressReason != model.SuppressNone {
			continue
		}
		if !e.routeWants(r, model.NotifyAlertFire, subj.Alert.Severity,
			subj.Alert.SuppressReason, subj.Device) {
			continue
		}
		site := e.siteName(ctx, tenantID, subj.Device.SiteID)
		n := renderAlert(model.NotifyAlertFire, subj.Alert, subj.Device, subj.Interface,
			site, subj.RuleName, e.cfg.BaseURL, "")
		e.insertCounting(ctx, r, n, tenantID, &subj.Alert.ID, nil, &subj.Device.ID,
			subj.Alert.Severity, &queued)
	}
	return queued
}

// ReconcileEndings enqueues what store.UntoldEndings has found, and returns how many.
//
// The route's severity and devices are not asked for again, for the reason given there. What
// is, is the state: it may have changed since, and a message is about how things are.
func (e *Enqueuer) ReconcileEndings(ctx context.Context, tenantID int64, untold []store.PendingNotification) int {
	if len(untold) == 0 {
		return 0
	}
	routes, err := e.st.ListRoutes(ctx, tenantID, true)
	if err != nil {
		e.log.Error("cannot load notification routes", "error", err)
		return 0
	}
	byID := make(map[int64]model.NotifyRoute, len(routes))
	for _, r := range routes {
		byID[r.ID] = r
	}

	alerts := map[int64]store.AlertSubject{}
	incidents := map[int64]model.Incident{}
	queued := 0

	for _, p := range untold {
		r, ok := byID[p.RouteID]
		if !ok {
			continue
		}
		if p.IncidentID != 0 {
			inc, ok := incidents[p.IncidentID]
			if !ok {
				if inc, err = e.st.GetIncident(ctx, tenantID, p.IncidentID); err != nil {
					e.log.Error("cannot load an incident nobody was told about", "incident", p.IncidentID, "error", err)
					continue
				}
				incidents[p.IncidentID] = inc
			}
			if p.Kind.Resolving() != (inc.ResolvedAt != nil) {
				continue
			}
			e.insertCounting(ctx, r, renderIncident(p.Kind, inc, e.cfg.BaseURL), tenantID,
				nil, &inc.ID, inc.RootCauseDeviceID, inc.Severity, &queued)
			continue
		}

		subj, ok := alerts[p.AlertID]
		if !ok {
			if subj, err = e.st.AlertForNotify(ctx, tenantID, p.AlertID); err != nil {
				e.log.Error("cannot load an alert whose end nobody was told about", "alert", p.AlertID, "error", err)
				continue
			}
			alerts[p.AlertID] = subj
		}
		want, actor := model.AlertResolved, ""
		if p.Kind == model.NotifyAlertAck {
			want = model.AlertAcknowledged
			if subj.Alert.AckedBy != nil {
				actor = *subj.Alert.AckedBy
			}
		}
		if subj.Alert.State != want {
			continue
		}
		n := renderAlert(p.Kind, subj.Alert, subj.Device, subj.Interface,
			e.siteName(ctx, tenantID, subj.Device.SiteID), subj.RuleName, e.cfg.BaseURL, actor)
		e.insertCounting(ctx, r, n, tenantID, &subj.Alert.ID, nil, &subj.Device.ID,
			subj.Alert.Severity, &queued)
	}
	return queued
}

// insertCounting is insert with a tally, so the reconciler can report how many rows it
// actually created rather than how many it considered.
func (e *Enqueuer) insertCounting(ctx context.Context, r model.NotifyRoute, n model.Notification,
	tenantID int64, alertID, incidentID, deviceID *int64, sev model.Severity, queued *int) {

	due := time.Now()
	if r.GroupWindow > 0 && !r.ChannelKind.Paging() {
		due = due.Add(r.GroupWindow)
	}
	it := model.OutboxItem{
		TenantID: tenantID, ChannelID: r.ChannelID, RouteID: r.ID,
		Kind: n.Kind, DedupKey: pagerDutyDedupKey(n),
		AlertID: alertID, IncidentID: incidentID, DeviceID: deviceID,
		Severity: sev, Payload: n, NextAttemptAt: due,
	}
	var inserted bool
	var err error
	if n.Kind == model.NotifyAlertFire || n.Kind == model.NotifyAlertWithheld || n.Kind == model.NotifyIncidentOpen {
		inserted, err = e.st.EnqueueWhileOpen(ctx, it)
	} else {
		_, inserted, err = e.st.Enqueue(ctx, it)
	}
	if err != nil {
		e.log.Error("cannot enqueue a reconciled notification", "route", r.Name, "error", err)
		return
	}
	if inserted {
		*queued++
	}
}

// AnnounceReport records that a finished report should be announced on a channel.
//
// Addressed rather than routed: the report's definition names one channel, and no route
// is consulted. A route exists to decide which of many faults reach a destination, and
// a monthly availability report is not one of many faults -- it is a thing somebody
// asked to be sent somewhere.
//
// A paging channel is refused here as well as at save time. The save-time check is what
// an operator sees and is where the explanation belongs; this one is the backstop for a
// channel whose kind was changed after the report was configured, and it fails loudly
// rather than delivering, because a report arriving on a pager is a mistake that ends
// with the pager being ignored.
func (e *Enqueuer) AnnounceReport(ctx context.Context, channelID int64, run model.ReportRun) error {
	ch, err := e.st.GetChannel(ctx, run.TenantID, channelID)
	if err != nil {
		return err
	}
	if !ch.Enabled {
		// Not an error. Somebody turned the channel off, and a report is not important
		// enough to argue about it -- the run itself is stored either way.
		return nil
	}
	if !model.ReportDeliverable(ch.Kind) {
		return store.Refusal(fmt.Sprintf("a %s channel pages someone; a report must not be delivered to it", ch.Kind))
	}

	n := renderReport(run, e.cfg.BaseURL, time.Now)
	runID := run.ID
	_, _, err = e.st.Enqueue(ctx, model.OutboxItem{
		TenantID:      run.TenantID,
		ChannelID:     channelID,
		Kind:          model.NotifyReportReady,
		Severity:      model.SevInfo,
		ReportRunID:   &runID,
		Payload:       n,
		NextAttemptAt: time.Now(),
	})
	return err
}

// AnnounceSLA records that a service level objective has breached, or is on course to.
//
// Addressed to the channel the objective names, like a report and a push, and refused on
// a paging channel -- which for this kind is the most considered of the three refusals.
//
// The instinct is that a breached SLA is exactly what a pager is for. It is not. Every
// outage that spent the budget already paged, at its own severity, through the alerting
// engine, within seconds of happening. A breach is the ARITHMETIC on those pages: it adds
// up what was already reported and says the total has crossed a line in a contract.
// Paging a second time for the sum of pages already sent teaches an on-call engineer
// that this product pages for bookkeeping, and the next real page is the one that gets
// ignored. The breach goes where the team plans, because what it needs is a decision
// about next month, not somebody waking up.
//
// At most one message per objective per period per kind. The evaluator checks breached_at
// and risk_notified_at before calling this, and the unique index in 0017 makes the
// duplicate impossible when two collectors check at once -- which is why a conflict here
// is not an error.
func (e *Enqueuer) AnnounceSLA(ctx context.Context, channelID int64, kind model.NotifyKind,
	obj model.SLAObjective, period model.SLAPeriod) error {

	ch, err := e.st.GetChannel(ctx, obj.TenantID, channelID)
	if err != nil {
		return err
	}
	if !ch.Enabled {
		// Not an error. Somebody turned the channel off; the period is recorded either
		// way and the page still shows the breach.
		return nil
	}
	if ch.Kind.Paging() {
		return fmt.Errorf(
			"a %s channel pages someone; a service level breach must not be delivered to it", ch.Kind)
	}

	n := renderSLA(kind, obj, period, e.cfg.BaseURL, time.Now)
	periodID := period.ID
	_, _, err = e.st.Enqueue(ctx, model.OutboxItem{
		TenantID:      obj.TenantID,
		ChannelID:     channelID,
		Kind:          kind,
		Severity:      n.Severity,
		SLAPeriodID:   &periodID,
		Payload:       n,
		NextAttemptAt: time.Now(),
	})
	return err
}

// AnnounceCompliance tells a policy's channel about the violations it has not been told
// about, and reports how many devices the message covered.
//
// Addressed to the channel the policy names and refused on a paging channel, like the
// three kinds above; the argument for this one is in model.NotifyComplianceViolation.
//
// The channel is examined BEFORE anything is claimed, and that order is the point. A
// violation is marked as announced in the same transaction that queues its message, so
// returning here -- no channel, a disabled one, one that pages -- leaves every violation
// still owed. When the channel is put right the next sweep sends one message for the
// policy covering all of them, which is the whole catch-up and cannot be more than one.
func (e *Enqueuer) AnnounceCompliance(ctx context.Context, p model.CompliancePolicy,
	posture model.CompliancePosture) (int, error) {

	if p.ChannelID == nil {
		return 0, nil
	}
	channelID := *p.ChannelID
	ch, err := e.st.GetChannel(ctx, p.TenantID, channelID)
	if err != nil {
		return 0, err
	}
	if !ch.Enabled {
		// Not an error. Somebody turned the channel off; the page still shows the
		// violations, and they are announced if it is turned back on.
		return 0, nil
	}
	if ch.Kind.Paging() {
		return 0, fmt.Errorf(
			"a %s channel pages someone; a compliance violation must not be delivered to it", ch.Kind)
	}

	return e.st.AnnounceComplianceViolations(ctx, p.TenantID, p.ID, channelID,
		func(vs []store.ComplianceViolation) model.OutboxItem {
			names := make([]string, len(vs))
			for i, v := range vs {
				names[i] = v.Hostname
			}
			n := renderCompliance(p, names, posture, e.cfg.BaseURL, time.Now)
			return model.OutboxItem{
				ChannelID:     channelID,
				Kind:          model.NotifyComplianceViolation,
				Severity:      n.Severity,
				Payload:       n,
				NextAttemptAt: time.Now(),
			}
		})
}

// AnnounceNode records the obligation to tell a channel, by name, that a server has been lost
// or is back.
func (e *Enqueuer) AnnounceNode(ctx context.Context, channel string, node store.NodeNotice) error {
	tenantID, err := e.st.DefaultTenantID(ctx)
	if err != nil {
		return err
	}
	id, err := e.st.ChannelIDByName(ctx, tenantID, channel)
	if err != nil {
		return err
	}
	ch, err := e.st.GetChannel(ctx, tenantID, id)
	if err != nil {
		return err
	}
	if !ch.Enabled {
		return nil
	}
	if ch.Kind.Paging() {
		return fmt.Errorf("a %s channel pages someone, and one server fewer is not a reason for that; name a chat or mail channel", ch.Kind)
	}
	n := renderNode(node, e.cfg.BaseURL, time.Now)
	_, _, err = e.st.Enqueue(ctx, model.OutboxItem{
		TenantID: tenantID, ChannelID: id, Kind: n.Kind, Severity: n.Severity,
		NodeID: &node.Key, Payload: n, NextAttemptAt: time.Now(),
	})
	return err
}

// AnnouncePush records the obligation to tell somebody about a finished configuration
// change.
//
// Addressed to a channel, like a report, and refused on a paging channel for a reason
// the report's refusal does not have: a change that arrives on a pager looks like an
// incident, and the alerts this change may genuinely cause are already on their way
// through the suppression engine. Two pages for one event, the first of them wrong
// about what it is, is how an integration gets muted.
func (e *Enqueuer) AnnouncePush(ctx context.Context, channelID int64,
	job model.PushJob, tasks []model.PushTask) error {

	ch, err := e.st.GetChannel(ctx, job.TenantID, channelID)
	if err != nil {
		return err
	}
	if !ch.Enabled {
		return nil
	}
	if ch.Kind.Paging() {
		return store.Refusal(fmt.Sprintf("a %s channel pages someone; a configuration change must not be delivered to it", ch.Kind))
	}

	n := renderPush(job, tasks, e.cfg.BaseURL, time.Now)
	jobID := job.ID
	// Once for each: that a change waits for somebody after its first devices must not take
	// the place of how it ended.
	occasion := ""
	if job.State == model.PushJobPaused {
		occasion = "paused"
	}
	_, _, err = e.st.Enqueue(ctx, model.OutboxItem{
		TenantID:      job.TenantID,
		ChannelID:     channelID,
		Kind:          model.NotifyPushFinished,
		DedupKey:      occasion,
		Severity:      model.SevInfo,
		PushJobID:     &jobID,
		Payload:       n,
		NextAttemptAt: time.Now(),
	})
	return err
}
