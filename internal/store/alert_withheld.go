package store

import (
	"context"
	"time"

	"github.com/pratapdalai/vantage-nms/internal/model"
)

// UntoldWithheldAlerts finds the alerts that the engine is withholding and that a route asked
// to hear of all the same, where the route has not been told of them: neither that they are
// withheld nor, before that, that they were firing.
//
// This is how such a route is told, and not only a net under it. The engine withholds hundreds
// of alerts in the one cycle in which something upstream fails, and to look up for each whether
// anybody wants it would cost it time just then. Here it is one query for all of them, and one
// that ends at once where no route asks.
//
// One that has not lasted as long as its rule demands is not withheld from anybody yet. It
// would not have fired either, and may be over before it does.
//
// The rest is as for UnnotifiedFiringAlerts.
func (s *Store) UntoldWithheldAlerts(ctx context.Context, tenantID int64, maxAge time.Duration, limit int) ([]PendingNotification, error) {
	return s.untoldAlerts(ctx, tenantID, model.NotifyAlertWithheld, model.AlertSuppressed, alertAnnounced, maxAge, limit)
}
