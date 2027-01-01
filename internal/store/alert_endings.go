package store

import (
	"context"
	"slices"
	"time"

	"github.com/pratapdalai/vantage-nms/internal/model"
)

// UntoldEndingsAlone is UntoldEndings for the routes that announce nothing, and ask only for the
// end of alerts: one that closes the tickets another system has opened. They leave no evidence
// that they have announced an alert, so what they ask for has to be looked at instead: the
// severity and the device.
//
// Only alerts that have fired. The others were nobody's concern. And only what ended after the
// route was last changed, because that may have been the change that has it ask for this.
//
// Without such a route it costs no more than the list of routes. With one, every alert of the last
// maxAge is read once, for the reasons given at untoldAlerts.
func (s *Store) UntoldEndingsAlone(ctx context.Context, tenantID int64, maxAge time.Duration, limit int) ([]PendingNotification, error) {
	routes, err := s.ListRoutes(ctx, tenantID, true)
	if err != nil {
		return nil, err
	}
	routes = slices.DeleteFunc(routes, func(r model.NotifyRoute) bool { return !r.OnResolve || r.OnFire || r.OnIncident })
	if len(routes) == 0 {
		return nil, nil
	}
	return s.untold(ctx, routes, model.NotifyAlertResolve, limit, untoldEndingsAlone, tenantID, maxAge.String())
}

const untoldEndingsAlone = `
	SELECT a.id, a.severity, d.id, d.site_id, d.platform, d.role, d.labels, a.resolved_at,
	       ARRAY(SELECT o.route_id FROM notify_outbox o WHERE o.alert_id = a.id AND o.kind = 'alert.resolve')
	  FROM alerts a
	  JOIN devices d ON d.id = a.device_id
	 WHERE a.tenant_id = $1 AND a.fired_at IS NOT NULL AND a.resolved_at > now() - $2::interval
	 ORDER BY a.resolved_at, a.id`
