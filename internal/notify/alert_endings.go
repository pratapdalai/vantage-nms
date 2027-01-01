package notify

import (
	"context"
	"time"

	"github.com/pratapdalai/vantage-nms/internal/model"
	"github.com/pratapdalai/vantage-nms/internal/store"
)

// LastWord is for store.DeleteAlertRule and store.DeleteDevice: it tells the routes that
// announced an alert that it is over, because of what is being deleted, and those that ask only
// for the end. why is a sentence that says so, since the fault itself may well go on.
func (e *Enqueuer) LastWord(ctx context.Context, tenantID int64, why, actor string) store.LastWord {
	sites := e.siteNames(ctx, tenantID)
	return store.LastWord{
		Window: e.cfg.ReconcileWindow,
		Wants: func(r model.NotifyRoute, subj store.AlertSubject) bool {
			// One that has fired is no secret, although it is withheld by now.
			reason := subj.Alert.SuppressReason
			if subj.Alert.FiredAt != nil {
				reason = model.SuppressNone
			}
			return e.routeWants(r, model.NotifyAlertResolve, subj.Alert.Severity, reason, subj.Device)
		},
		Message: func(subj store.AlertSubject) model.OutboxItem {
			site := ""
			if subj.Device.SiteID != nil {
				site = sites[*subj.Device.SiteID]
			}
			// Without an address: there is nothing left to open.
			n := renderAlert(model.NotifyAlertResolve, subj.Alert, subj.Device, subj.Interface, site, subj.RuleName, "", actor)
			n.Body = why + "\n" + n.Body
			return model.OutboxItem{Kind: n.Kind, DedupKey: pagerDutyDedupKey(n), Severity: n.Severity, Payload: n}
		},
	}
}

// ReconcileWithheld enqueues what store.UntoldWithheldAlerts has found, and returns how many.
func (e *Enqueuer) ReconcileWithheld(ctx context.Context, tenantID int64, untold []store.PendingNotification) int {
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

	subjects := map[int64]store.AlertSubject{}
	queued := 0
	for _, p := range untold {
		subj, ok := subjects[p.AlertID]
		if !ok {
			if subj, err = e.st.AlertForNotify(ctx, tenantID, p.AlertID); err != nil {
				e.log.Error("cannot load a withheld alert", "alert", p.AlertID, "error", err)
				continue
			}
			subjects[p.AlertID] = subj
		}
		// Asked again, because both may have changed since. What decides in the end is
		// EnqueueWhileOpen, which holds the alert while it looks.
		r, ok := byID[p.RouteID]
		if !ok || subj.Alert.State != model.AlertSuppressed ||
			!e.routeWants(r, p.Kind, subj.Alert.Severity, subj.Alert.SuppressReason, subj.Device) {
			continue
		}
		n := renderAlert(p.Kind, subj.Alert, subj.Device, subj.Interface,
			e.siteName(ctx, tenantID, subj.Device.SiteID), subj.RuleName, e.cfg.BaseURL, "")
		e.insertCounting(ctx, r, n, tenantID, &subj.Alert.ID, nil, &subj.Device.ID, subj.Alert.Severity, &queued)
	}
	return queued
}

// ReconcileEndingsAlone enqueues the end of alerts for the routes that ask for nothing else, where
// it was not recorded when the alert ended: a rule was edited or disabled, or a server stopped
// between two writes. It returns how many.
func (e *Enqueuer) ReconcileEndingsAlone(ctx context.Context, tenantID int64, maxAge time.Duration, limit int) (int, error) {
	untold, err := e.st.UntoldEndingsAlone(ctx, tenantID, maxAge, limit)
	if err != nil {
		return 0, err
	}
	return e.ReconcileEndings(ctx, tenantID, untold), nil
}
