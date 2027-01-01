package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/pratapdalai/vantage-nms/internal/model"
)

// LastWord is what the routes that announced an alert are told when it is deleted together with
// its rule or its device.
type LastWord struct {
	// Message builds the message for one alert. It runs inside the transaction that deletes
	// the alert, and so must not touch the database.
	Message func(AlertSubject) model.OutboxItem
	// Wants reports whether a route asks for the end of an alert that it has not announced. It
	// is asked about routes that announce nothing, neither alerts nor incidents, and only want
	// to hear how things end.
	Wants func(model.NotifyRoute, AlertSubject) bool
	// Window is how long ago an alert can have ended for its end still to be news, as for
	// UntoldEndings.
	Window time.Duration
}

// deleteWithAlerts deletes a rule or a device, whose alerts go with it, and first records that
// they are over for every route that announced one of them, or asks only for the end.
//
// Nothing could make up for that later. Without the alert there is nothing to find it by, and
// an incident at a paging vendor that nobody resolves goes on waking people until somebody
// closes it there by hand. So the messages and the deletion are one transaction.
//
// An announcement that is still waiting counts as well. It is going to be sent, and its end
// waits for it: see KeepClaims. So does one that failed at a paging vendor, which may have
// accepted what it did not answer, and does not mind a resolve that it has no use for.
func (s *Store) deleteWithAlerts(ctx context.Context, table, column string, tenantID, id int64, last LastWord) error {
	enabled, err := s.ListRoutes(ctx, tenantID, true)
	if err != nil {
		return err
	}
	routes := make(map[int64]model.NotifyRoute, len(enabled))
	for _, r := range enabled {
		routes[r.ID] = r
	}
	del := func(tx pgx.Tx) error {
		// Nothing can be stored about it from here on. An alert that is being stored now is
		// waited for, and is then among those below.
		var found int64
		err := tx.QueryRow(ctx, `SELECT id FROM `+table+` WHERE tenant_id = $1 AND id = $2 FOR UPDATE`, tenantID, id).Scan(&found)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		// Nor about its alerts. A message that is being recorded holds on to its alert.
		// For a device that includes those of others which are blamed on it, and lose that. All in
		// the order of their ids, as SaveAlertRule takes them.
		which := column + ` = $1`
		if table == "devices" {
			which = `(device_id = $1 OR root_cause_device_id = $1)`
		}
		if _, err := tx.Exec(ctx, `SELECT id FROM alerts WHERE `+which+` AND resolved_at IS NULL ORDER BY id FOR UPDATE`, id); err != nil {
			return err
		}
		if err := s.recordLastWords(ctx, tx, column, id, routes, last); err != nil {
			return fmt.Errorf("record the end of its alerts: %w", err)
		}
		if table == "devices" {
			if _, err := tx.Exec(ctx, `
				UPDATE incidents SET state = 'resolved', resolved_at = clock_timestamp()
				 WHERE root_cause_device_id = $1 AND resolved_at IS NULL`, id); err != nil {
				return err
			}
		}
		_, err = tx.Exec(ctx, `DELETE FROM `+table+` WHERE id = $1`, id)
		return err
	}
	// The sweeps and the evaluation hold an alert and then ask for its device, where this holds
	// the device and asks for its alerts.
	return s.InTxRetry(ctx, del)
}

func (s *Store) recordLastWords(ctx context.Context, tx pgx.Tx, column string, id int64,
	routes map[int64]model.NotifyRoute, last LastWord) error {

	type owed struct {
		AlertID, RouteID, ChannelID int64
		Kind                        model.ChannelKind
		WindowSec                   int
		Announced                   bool
	}
	rows, err := tx.Query(ctx, `
		SELECT a.id, r.id, r.channel_id, c.kind, r.group_window_sec, f.told
		  FROM alerts a
		  JOIN notify_routes r ON r.tenant_id = a.tenant_id AND r.enabled AND r.on_resolve
		  JOIN notify_channels c ON c.id = r.channel_id AND c.enabled
		 CROSS JOIN LATERAL (
		       SELECT count(*) > 0 AS told, bool_or(o.state = 'pending') AS waits, max(o.sent_at) AS at
		         FROM notify_outbox o
		        WHERE o.route_id = r.id AND o.alert_id = a.id AND o.channel_id = r.channel_id
		          AND o.kind IN (`+alertAnnounced+`)
		          AND (o.state = 'pending' OR `+arrived+`)) f
		 WHERE a.`+column+` = $1
		   AND CASE WHEN f.told THEN a.resolved_at IS NULL OR f.waits
		                             OR GREATEST(a.resolved_at, f.at) > now() - $2::interval
		            ELSE NOT r.on_fire AND NOT r.on_incident AND a.resolved_at IS NULL AND a.state <> 'pending' END
		   AND NOT EXISTS (SELECT 1 FROM notify_outbox o
		                    WHERE o.route_id = r.id AND o.alert_id = a.id AND o.kind = 'alert.resolve')
		 ORDER BY a.id, r.id`, id, last.Window.String())
	if err != nil {
		return err
	}
	due, err := pgx.CollectRows(rows, pgx.RowToStructByPos[owed])
	if err != nil || len(due) == 0 {
		return err
	}

	ids := make([]int64, len(due))
	for i, d := range due {
		ids[i] = d.AlertID
	}
	rows, err = tx.Query(ctx, alertSubject+` WHERE a.id = ANY($1)`, ids)
	if err != nil {
		return err
	}
	subjects, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (AlertSubject, error) { return s.scanAlertSubject(row) })
	if err != nil {
		return err
	}
	now := time.Now()
	messages := make(map[int64]model.OutboxItem, len(subjects))
	asWas := make(map[int64]AlertSubject, len(subjects))
	for _, subj := range subjects {
		asWas[subj.Alert.ID] = subj
		if subj.Alert.ResolvedAt == nil {
			subj.Alert.State, subj.Alert.ResolvedAt = model.AlertResolved, &now
		}
		it := last.Message(subj)
		it.TenantID, it.AlertID, it.DeviceID = subj.Alert.TenantID, &subj.Alert.ID, &subj.Device.ID
		messages[subj.Alert.ID] = it
	}

	b := &pgx.Batch{}
	for _, d := range due {
		if !d.Announced {
			if r, ok := routes[d.RouteID]; !ok || !last.Wants(r, asWas[d.AlertID]) {
				continue
			}
		}
		it := messages[d.AlertID]
		it.RouteID, it.ChannelID, it.NextAttemptAt = d.RouteID, d.ChannelID, now
		if !d.Kind.Paging() {
			it.NextAttemptAt = now.Add(time.Duration(d.WindowSec) * time.Second)
		}
		args, err := enqueueArgs(it)
		if err != nil {
			return err
		}
		b.Queue(enqueue, args...)
	}
	return tx.SendBatch(ctx, b).Close()
}
