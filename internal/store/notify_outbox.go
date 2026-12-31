package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/pratapdalai/vantage-nms/internal/model"
)

// ---------------------------------------------------------------------------
// Enqueue
// ---------------------------------------------------------------------------

// Enqueue records one obligation to deliver.
//
// It returns false, with no error, when the obligation already existed. That is the
// normal case and not a problem: an alert can move into firing more than once -- it is
// suppressed when a dependency fails and fires again when the dependency recovers --
// and the unique index makes the second transition a no-op rather than a second page
// about the same alert. The same index is what lets the reconciling sweep run every
// cycle without having to work out what it already enqueued.
func (s *Store) Enqueue(ctx context.Context, it model.OutboxItem) (int64, bool, error) {
	return enqueueOn(ctx, s.pool, it)
}

// rowQuerier is the one method Enqueue needs, which a pool and a transaction both have.
type rowQuerier interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// enqueueOn is Enqueue against a pool or inside a transaction. The second exists for the
// obligations that are only safe to record together with the fact that produced them --
// see AnnounceComplianceViolations.
func enqueueOn(ctx context.Context, q rowQuerier, it model.OutboxItem) (int64, bool, error) {
	payload, err := json.Marshal(it.Payload)
	if err != nil {
		return 0, false, err
	}
	var id int64
	err = q.QueryRow(ctx, `
		INSERT INTO notify_outbox
		    (tenant_id, channel_id, route_id, kind, dedup_key, alert_id, incident_id,
		     report_run_id, push_job_id, sla_period_id, compliance_policy_id, device_id,
		     severity, payload, next_attempt_at, node_id)
		VALUES ($1,$2,NULLIF($3, 0::bigint),$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)
		ON CONFLICT DO NOTHING
		RETURNING id`,
		it.TenantID, it.ChannelID, it.RouteID, string(it.Kind), it.DedupKey,
		it.AlertID, it.IncidentID, it.ReportRunID, it.PushJobID, it.SLAPeriodID,
		it.CompliancePolicyID, it.DeviceID, string(it.Severity), payload,
		it.NextAttemptAt, it.NodeID).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	return id, true, nil
}

// ---------------------------------------------------------------------------
// The reconciling sweep
// ---------------------------------------------------------------------------

// EnqueueWhileOpen is Enqueue for the message that announces an alert or an incident, and
// records nothing if that has ended in the meantime.
//
// The sweep reads an alert and records its message a moment later. If the alert is resolved in
// between, its resolve is recorded first, and the announcement that follows it would never be
// taken back. Holding the row makes whoever resolves it wait for this to be recorded.
func (s *Store) EnqueueWhileOpen(ctx context.Context, it model.OutboxItem) (bool, error) {
	inserted := false
	err := s.InTx(ctx, func(tx pgx.Tx) error {
		sql, id := `SELECT id FROM alerts WHERE id = $1 AND resolved_at IS NULL FOR SHARE`, it.AlertID
		if it.IncidentID != nil {
			sql, id = `SELECT id FROM incidents WHERE id = $1 AND resolved_at IS NULL FOR SHARE`, it.IncidentID
		}
		var open int64
		err := tx.QueryRow(ctx, sql, id).Scan(&open)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		_, inserted, err = enqueueOn(ctx, tx, it)
		return err
	})
	return inserted && err == nil, err
}

// PendingNotification is something that a route wants to hear and has no outbox row for: about
// an alert, or about an incident.
type PendingNotification struct {
	RouteID    int64
	Kind       model.NotifyKind
	AlertID    int64
	IncidentID int64
}

// UnnotifiedFiringAlerts finds firing alerts with no outbox row on a route that wants
// them, within a bounded age.
//
// This is the guarantee behind the fast path. Enqueueing on the transition is what makes
// a notification prompt; this is what makes it certain. It covers three cases, and the
// second is the common one:
//
//   - The collector died between writing the alert and writing the outbox row. Rare,
//     and the consequence is a page nobody was sent, which is the one failure a
//     monitoring product cannot have.
//   - A route was created, enabled or widened after the alert fired. Routine. Without
//     this, turning on a new channel during an incident delivers nothing about the
//     incident in progress, which is exactly when somebody turns one on.
//   - The whole collector was down while a fault began.
//
// It is bounded by age rather than unbounded, because the alternative is that enabling a
// channel floods it with every alert the estate has ever raised. The age also means the
// query reads an index range rather than the alerts table.
//
// Suppressed and pending alerts are excluded here in SQL as well as at the enqueue
// site. Belt and braces on the one rule in this subsystem whose failure is invisible:
// nobody notices extra suppression, and everybody notices four hundred messages.
func (s *Store) UnnotifiedFiringAlerts(ctx context.Context, tenantID int64, maxAge time.Duration, limit int) ([]PendingNotification, error) {
	if limit <= 0 {
		limit = 200
	}
	rows, err := s.pool.Query(ctx, `
		SELECT r.id, 'alert.fire', a.id, 0::bigint
		  FROM alerts a
		  JOIN notify_routes r ON r.tenant_id = a.tenant_id AND r.enabled AND r.on_fire
		  JOIN notify_channels c ON c.id = r.channel_id AND c.enabled
		 WHERE a.tenant_id = $1
		   AND a.state = 'firing'
		   AND a.resolved_at IS NULL
		   AND a.starts_at > now() - $2::interval
		   AND `+severityRank("a.severity")+` >= `+severityRank("r.min_severity")+`
		   AND NOT EXISTS (
		         SELECT 1 FROM notify_outbox o
		          WHERE o.route_id = r.id AND o.alert_id = a.id AND o.kind = 'alert.fire')
		 ORDER BY `+severityRank("a.severity")+` DESC, a.starts_at
		 LIMIT $3`, tenantID, maxAge.String(), limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[PendingNotification])
}

// severityRank is model.Severity.Rank in SQL. What the limit cuts off has to be what matters
// least, and in the order of the alphabet that would be critical.
func severityRank(column string) string {
	return `array_position(ARRAY['info','warning','minor','major','critical'], ` + column + `)`
}

// UntoldEndings finds what has ended, or been acknowledged, without the routes that announced
// it being told, and incidents that nobody was told of at all.
//
// The state of an alert is stored first and the message about it is recorded after that. A
// server that stops between the two, or loses the database there, leaves a pager ringing for
// something that is over; or, with an incident, alerts that were withheld because of a message
// that never went out. The same sweep finds what is closed in passing, where nobody is on hand
// to record a message: the alerts of a rule that has been edited, and those that had been
// announced and were withheld by the time they ended.
//
// What it looks for is the evidence that a route has announced something: an alert.fire or
// incident.open that was sent, by the same route to the channel it still has. This is what
// keeps it from saying "resolved" about a fault nobody was told of. An announcement that is
// still waiting is not evidence yet, and is found once it has been sent. The severity and the
// devices a route asks for do not matter any more. They decided what it announces, and may have
// been changed since; what it did announce is to be taken back.
//
// The time limit counts from the later of the end and its announcement. So an installation that
// is updated, or a route that is new, does not hear about the past. It also has each part read
// a small piece of an index, in tables that keep growing.
func (s *Store) UntoldEndings(ctx context.Context, tenantID int64, maxAge time.Duration, limit int) ([]PendingNotification, error) {
	if limit <= 0 {
		limit = 200
	}
	rows, err := s.pool.Query(ctx, untoldEndings, tenantID, maxAge.String(), limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[PendingNotification])
}

var untoldEndings = `
	WITH ended AS (
	    SELECT a.id FROM alerts a
	     WHERE a.tenant_id = $1 AND a.resolved_at > now() - $2::interval
	    UNION
	    SELECT f.alert_id FROM notify_outbox f
	     WHERE f.tenant_id = $1 AND f.state = 'sent' AND f.kind = 'alert.fire'
	       AND f.sent_at > now() - $2::interval
	       AND (SELECT a.resolved_at FROM alerts a WHERE a.id = f.alert_id) IS NOT NULL
	), over AS (
	    SELECT i.id FROM incidents i
	     WHERE i.tenant_id = $1 AND i.resolved_at > now() - $2::interval
	    UNION
	    SELECT f.incident_id FROM notify_outbox f
	     WHERE f.tenant_id = $1 AND f.state = 'sent' AND f.kind = 'incident.open'
	       AND f.sent_at > now() - $2::interval
	       AND (SELECT i.resolved_at FROM incidents i WHERE i.id = f.incident_id) IS NOT NULL
	), route AS (
	    SELECT r.* FROM notify_routes r
	      JOIN notify_channels c ON c.id = r.channel_id AND c.enabled
	     WHERE r.tenant_id = $1 AND r.enabled
	)
	SELECT r.id, 'incident.open', 0::bigint, i.id
	  FROM incidents i JOIN route r ON r.on_incident
	 WHERE i.tenant_id = $1 AND i.resolved_at IS NULL AND i.starts_at > now() - $2::interval
	   AND ` + severityRank("i.severity") + ` >= ` + severityRank("r.min_severity") + `
	   AND NOT EXISTS (SELECT 1 FROM notify_outbox o
	                    WHERE o.route_id = r.id AND o.kind = 'incident.open' AND o.incident_id = i.id)
	UNION ALL
	SELECT r.id, 'incident.resolve', 0::bigint, i.id
	  FROM over i JOIN route r ON r.on_incident
	 CROSS JOIN LATERAL (` + told("incident.open", "incident.resolve", "incident_id = i.id") + `) told
	 WHERE told.at IS NOT NULL AND NOT told.done
	UNION ALL
	SELECT r.id, 'alert.resolve', a.id, 0::bigint
	  FROM ended a JOIN route r ON r.on_resolve
	 CROSS JOIN LATERAL (` + told("alert.fire", "alert.resolve", "alert_id = a.id") + `) told
	 WHERE told.at IS NOT NULL AND NOT told.done
	UNION ALL
	-- Not those from before the route was changed: that may have been the change that has it
	-- ask for acknowledgements, and unlike a resolve, an old one is of no use to anybody.
	SELECT r.id, 'alert.ack', a.id, 0::bigint
	  FROM alerts a JOIN route r ON r.on_ack AND a.acked_at > r.updated_at
	 CROSS JOIN LATERAL (` + told("alert.fire", "alert.ack", "alert_id = a.id") + `) told
	 WHERE a.tenant_id = $1 AND a.resolved_at IS NULL AND a.state = 'acknowledged'
	   AND GREATEST(a.acked_at, told.at) > now() - $2::interval
	   AND told.at IS NOT NULL AND NOT told.done
	 LIMIT $3`

// told looks up when a route sent the first message about something to the channel it still
// has, and whether the second has been recorded. An aggregate, because PostgreSQL looks that up
// for one subject at a time, and may turn a join into a read of the whole outbox. The
// subqueries on alerts and incidents above are there and not joined for the same reason.
func told(first, second, subject string) string {
	return `SELECT max(o.sent_at) FILTER (WHERE o.kind = '` + first + `' AND o.state = 'sent' AND o.channel_id = r.channel_id) AS at,
	               COALESCE(bool_or(o.kind = '` + second + `'), false) AS done
	          FROM notify_outbox o
	         WHERE o.route_id = r.id AND o.kind IN ('` + first + `', '` + second + `') AND o.` + subject
}

// ---------------------------------------------------------------------------
// Claiming
// ---------------------------------------------------------------------------

const outboxColumns = `
	o.id, o.tenant_id, o.channel_id, COALESCE(o.route_id, 0), o.kind, o.dedup_key,
	o.alert_id, o.incident_id, o.report_run_id, o.push_job_id, o.device_id, o.severity, o.payload,
	o.state, o.attempts, o.next_attempt_at, o.last_error, o.created_at, o.sent_at,
	c.name, c.kind, COALESCE(r.name, '')`

func (s *Store) scanOutbox(row pgx.Row) (model.OutboxItem, error) {
	var it model.OutboxItem
	var payload []byte
	if err := row.Scan(&it.ID, &it.TenantID, &it.ChannelID, &it.RouteID, &it.Kind,
		&it.DedupKey, &it.AlertID, &it.IncidentID, &it.ReportRunID, &it.PushJobID,
		&it.DeviceID, &it.Severity,
		&payload, &it.State, &it.Attempts, &it.NextAttemptAt, &it.LastError,
		&it.CreatedAt, &it.SentAt,
		&it.ChannelName, &it.ChannelKind, &it.RouteName); err != nil {
		return it, err
	}
	if strings.HasPrefix(string(it.Kind), "alert.") && s.eventMask != nil {
		// Again on the way out, like the events they quote.
		var v any
		if decodeJSON(payload, &v) == nil {
			if v, changed := s.maskJSON(v); changed {
				payload, _ = json.Marshal(v)
			}
		}
	}
	if len(payload) > 0 {
		if err := json.Unmarshal(payload, &it.Payload); err != nil {
			return it, fmt.Errorf("outbox row %d has an unreadable payload: %w", it.ID, err)
		}
	}
	return it, nil
}

// ClaimDue takes every due message for ONE channel and marks it claimed.
//
// Claiming per channel rather than across the whole backlog is what makes grouping
// possible: a digest is one message to one endpoint, so the batch has to be the set of
// things owed to that endpoint. Claiming across channels would hand the dispatcher a
// mixed bag it would have to re-group, and the natural way to write that is one request
// per row -- the flood the grouping exists to prevent.
//
// FOR UPDATE SKIP LOCKED, the same pattern as discovery jobs and configuration backups,
// so several collectors against one database never deliver the same message twice.
func (s *Store) ClaimDue(ctx context.Context, tenantID, channelID int64, limit int, worker string) ([]model.OutboxItem, error) {
	if limit <= 0 {
		limit = 20
	}
	rows, err := s.pool.Query(ctx, `
		WITH due AS (
		    SELECT id FROM notify_outbox
		     WHERE tenant_id = $1 AND channel_id = $2
		       AND state = 'pending'
		       AND claimed_at IS NULL
		       AND next_attempt_at <= now()
		     ORDER BY next_attempt_at, id
		     LIMIT $3
		     FOR UPDATE SKIP LOCKED
		), claimed AS (
		    UPDATE notify_outbox o
		       SET claimed_at = now(), claimed_by = $4
		      FROM due WHERE o.id = due.id
		    RETURNING o.id
		)
		SELECT `+outboxColumns+`
		  FROM notify_outbox o
		  JOIN claimed ON claimed.id = o.id
		  JOIN notify_channels c ON c.id = o.channel_id
		  LEFT JOIN notify_routes r ON r.id = o.route_id
		 ORDER BY o.next_attempt_at, o.id`, tenantID, channelID, limit, worker)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.OutboxItem{}
	for rows.Next() {
		it, err := s.scanOutbox(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, it)
	}
	return out, rows.Err()
}

// ChannelsWithWork returns the channels that have something due, so the dispatcher asks
// once rather than polling every channel every tick.
func (s *Store) ChannelsWithWork(ctx context.Context, tenantID int64) ([]int64, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT DISTINCT o.channel_id
		  FROM notify_outbox o
		  JOIN notify_channels c ON c.id = o.channel_id
		 WHERE o.tenant_id = $1 AND o.state = 'pending' AND o.claimed_at IS NULL
		   AND o.next_attempt_at <= now() AND c.enabled`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// MarkSent closes out a batch that was delivered.
func (s *Store) MarkSent(ctx context.Context, ids []int64) error {
	if len(ids) == 0 {
		return nil
	}
	_, err := s.pool.Exec(ctx, `
		UPDATE notify_outbox
		   SET state = 'sent', sent_at = now(), claimed_at = NULL, claimed_by = '',
		       attempts = attempts + 1, last_error = ''
		 WHERE id = ANY($1)`, ids)
	return err
}

// KeepClaims renews this worker's claims just before they are delivered, and returns those that
// it still has. A claim is made for many messages at once, and by the time of the last one
// another server may have taken this one for gone.
//
// A message that follows up on another one that is still owed, and not part of the same
// delivery, goes back to wait for it. The first may have failed a moment ago and be due again
// in a minute, or be on its way from another server. A resolve that got there before it would
// close nothing, and the page that comes after it would never be closed.
func (s *Store) KeepClaims(ctx context.Context, ids []int64, worker string) (map[int64]bool, error) {
	rows, err := s.pool.Query(ctx, `
		WITH mine AS (
		    SELECT m.id, (
		        SELECT f.next_attempt_at FROM notify_outbox f
		         WHERE f.route_id = m.route_id AND f.kind = 'alert.fire' AND f.alert_id = m.alert_id
		           AND m.kind IN ('alert.ack', 'alert.resolve')
		           AND f.state = 'pending' AND (f.id <> ALL($1) OR f.claimed_by <> $2)
		        UNION ALL
		        SELECT f.next_attempt_at FROM notify_outbox f
		         WHERE f.route_id = m.route_id AND f.kind = 'incident.open' AND f.incident_id = m.incident_id
		           AND m.kind = 'incident.resolve'
		           AND f.state = 'pending' AND (f.id <> ALL($1) OR f.claimed_by <> $2)
		        LIMIT 1) AS after
		      FROM notify_outbox m WHERE m.id = ANY($1)
		)
		UPDATE notify_outbox o
		   SET claimed_at = CASE WHEN mine.after IS NULL THEN now() END,
		       claimed_by = CASE WHEN mine.after IS NULL THEN o.claimed_by ELSE '' END,
		       next_attempt_at = GREATEST(o.next_attempt_at, mine.after)
		  FROM mine
		 WHERE o.id = mine.id AND o.state = 'pending' AND o.claimed_by = $2
		RETURNING o.id, mine.after IS NULL`, ids, worker)
	if err != nil {
		return nil, err
	}
	out := make(map[int64]bool, len(ids))
	var id int64
	var kept bool
	if _, err := pgx.ForEachRow(rows, []any{&id, &kept}, func() error {
		if kept {
			out[id] = true
		}
		return nil
	}); err != nil {
		return nil, err
	}
	return out, nil
}

// ReleaseClaims puts back what this worker had claimed and has not tried to deliver.
func (s *Store) ReleaseClaims(ctx context.Context, worker string, ids []int64) error {
	if len(ids) == 0 {
		return nil
	}
	_, err := s.pool.Exec(ctx, `
		UPDATE notify_outbox SET claimed_at = NULL, claimed_by = ''
		 WHERE id = ANY($1) AND state = 'pending' AND claimed_by = $2`, ids, worker)
	return err
}

// MarkRetry puts a batch back with a later due time, as far as it is still this worker's.
func (s *Store) MarkRetry(ctx context.Context, worker string, ids []int64, next time.Time, errText string) error {
	if len(ids) == 0 {
		return nil
	}
	_, err := s.pool.Exec(ctx, `
		UPDATE notify_outbox
		   SET state = 'pending', claimed_at = NULL, claimed_by = '',
		       attempts = attempts + 1, next_attempt_at = $2, last_error = left($3, 1000)
		 WHERE id = ANY($1) AND state = 'pending' AND claimed_by = $4`, ids, next, errText, worker)
	return err
}

// MarkTerminal ends a batch's life as failed or dropped, as far as it is still this worker's.
func (s *Store) MarkTerminal(ctx context.Context, worker string, ids []int64, state model.OutboxState, errText string) error {
	if len(ids) == 0 {
		return nil
	}
	_, err := s.pool.Exec(ctx, `
		WITH ended AS (
		    UPDATE notify_outbox
		       SET state = $2, claimed_at = NULL, claimed_by = '',
		           attempts = attempts + 1, last_error = left($3, 1000)
		     WHERE id = ANY($1) AND state = 'pending' AND claimed_by = $4
		    RETURNING id, compliance_policy_id, state
		), dropped AS (SELECT * FROM ended WHERE state = 'dropped'), `+unannounce+`
		SELECT 1`, ids, string(state), errText, worker)
	return err
}

// unannounce is the rest of a WITH whose "dropped" holds outbox rows that will now never
// be delivered. The compliance violations those rows carried are owed an announcement
// again: they were marked as announced when the message was queued, which is what stops
// two collectors announcing them twice, and nobody was told.
//
// Dropped messages only. One that FAILED was sent somewhere that refused it, and the
// delivery log and the channel both say so; owing it again would put a fresh copy into
// the same broken endpoint after every sweep, for as long as it stayed broken.
const unannounce = `owed AS (
	    UPDATE compliance_results r
	       SET announced_since = NULL, announced_in = NULL
	      FROM dropped
	     WHERE r.policy_id = dropped.compliance_policy_id AND r.announced_in = dropped.id
	    RETURNING r.device_id
	)`

// ReleaseStaleClaims returns messages claimed by a worker that never finished.
//
// Without this, a collector killed mid-delivery leaves its batch claimed for ever and
// those notifications are never sent and never reported as failed -- the silent
// outcome. The age has to exceed the longest a delivery can legitimately take, which is
// the HTTP timeout plus the SMTP timeout, or a slow endpoint would have its work stolen
// and delivered twice.
//
// Only this worker's own claims, and those of nobody that is known. What another server has
// claimed is Recover's to decide, which knows whether that server is still there.
func (s *Store) ReleaseStaleClaims(ctx context.Context, olderThan time.Duration, worker string) (int64, error) {
	tag, err := s.pool.Exec(ctx, `
		UPDATE notify_outbox
		   SET claimed_at = NULL, claimed_by = ''
		 WHERE state = 'pending' AND claimed_at IS NOT NULL
		   AND claimed_at < now() - $1::interval
		   AND (claimed_by = $2 OR node_gone(claimed_by, '0') IS NULL)`, olderThan.String(), worker)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

// DropForDisabledChannels ends obligations to channels that have since been turned off.
//
// Dropped, not failed. An operator who disabled a channel on purpose should not then
// read that twelve messages to it failed and go looking for a broken endpoint.
func (s *Store) DropForDisabledChannels(ctx context.Context, tenantID int64) (int64, error) {
	var n int64
	err := s.pool.QueryRow(ctx, `
		WITH dropped AS (
		    UPDATE notify_outbox o
		       SET state = 'dropped', claimed_at = NULL, claimed_by = '',
		           last_error = 'the channel was disabled before this message was delivered'
		      FROM notify_channels c
		     WHERE c.id = o.channel_id AND o.tenant_id = $1
		       AND o.state = 'pending' AND NOT c.enabled
		    RETURNING o.id, o.compliance_policy_id
		), `+unannounce+`
		SELECT count(*) FROM dropped`, tenantID).Scan(&n)
	return n, err
}

// ---------------------------------------------------------------------------
// Deliveries
// ---------------------------------------------------------------------------

// RecordDelivery writes one attempt to the log.
func (s *Store) RecordDelivery(ctx context.Context, d model.Delivery) error {
	_, err := s.pool.Exec(ctx, `
		INSERT INTO notify_deliveries
		    (tenant_id, outbox_id, channel_id, attempt, batched, started_at,
		     duration_ms, outcome, status_code, error, response)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,left($10,2000),left($11,2000))`,
		d.TenantID, d.OutboxID, d.ChannelID, d.Attempt, d.Batched, d.StartedAt,
		d.DurationMS, string(d.Outcome), d.StatusCode, d.Error, d.Response)
	return err
}

// DeliveryFilter narrows the delivery log.
type DeliveryFilter struct {
	ChannelID int64
	Outcome   string
	Limit     int
	Offset    int
}

// ListDeliveries returns the attempt log, most recent first.
func (s *Store) ListDeliveries(ctx context.Context, tenantID int64, f DeliveryFilter) ([]model.Delivery, int, error) {
	if f.Limit <= 0 || f.Limit > 500 {
		f.Limit = 100
	}
	where := `d.tenant_id = $1`
	args := []any{tenantID}
	if f.ChannelID > 0 {
		args = append(args, f.ChannelID)
		where += fmt.Sprintf(` AND d.channel_id = $%d`, len(args))
	}
	if f.Outcome != "" {
		args = append(args, f.Outcome)
		where += fmt.Sprintf(` AND d.outcome = $%d`, len(args))
	}

	var total int
	if err := s.pool.QueryRow(ctx,
		`SELECT count(*) FROM notify_deliveries d WHERE `+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}

	args = append(args, f.Limit, f.Offset)
	rows, err := s.pool.Query(ctx, fmt.Sprintf(`
		SELECT d.id, d.tenant_id, d.outbox_id, d.channel_id, d.attempt, d.batched,
		       d.started_at, d.duration_ms, d.outcome, d.status_code, d.error, d.response,
		       c.name, c.kind
		  FROM notify_deliveries d
		  JOIN notify_channels c ON c.id = d.channel_id
		 WHERE %s
		 ORDER BY d.started_at DESC, d.id DESC
		 LIMIT $%d OFFSET $%d`, where, len(args)-1, len(args)), args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []model.Delivery{}
	for rows.Next() {
		var d model.Delivery
		if err := rows.Scan(&d.ID, &d.TenantID, &d.OutboxID, &d.ChannelID, &d.Attempt,
			&d.Batched, &d.StartedAt, &d.DurationMS, &d.Outcome, &d.StatusCode,
			&d.Error, &d.Response, &d.ChannelName, &d.ChannelKind); err != nil {
			return nil, 0, err
		}
		out = append(out, d)
	}
	return out, total, rows.Err()
}

// ListOutbox returns recent obligations, whatever became of them.
func (s *Store) ListOutbox(ctx context.Context, tenantID int64, state string, limit int) ([]model.OutboxItem, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	q := `SELECT ` + outboxColumns + `
	        FROM notify_outbox o
	        JOIN notify_channels c ON c.id = o.channel_id
	        LEFT JOIN notify_routes r ON r.id = o.route_id
	       WHERE o.tenant_id = $1`
	args := []any{tenantID}
	if state != "" {
		args = append(args, state)
		q += fmt.Sprintf(` AND o.state = $%d`, len(args))
	}
	args = append(args, limit)
	q += fmt.Sprintf(` ORDER BY o.created_at DESC, o.id DESC LIMIT $%d`, len(args))

	rows, err := s.pool.Query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.OutboxItem{}
	for rows.Next() {
		it, err := s.scanOutbox(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, it)
	}
	return out, rows.Err()
}

// NotifySummary is the estate's notification position in one row.
type NotifySummary struct {
	Channels        int `json:"channels"`
	ChannelsEnabled int `json:"channels_enabled"`
	ChannelsFailing int `json:"channels_failing"`
	// ChannelsUntested is the number that have never had a successful delivery. The
	// number that matters most on a new deployment: a channel that has never worked
	// and a channel that is working look identical until something breaks.
	ChannelsUntested int `json:"channels_untested"`
	Routes           int `json:"routes"`
	RoutesEnabled    int `json:"routes_enabled"`

	Pending int `json:"pending"`
	// Retrying is pending with at least one attempt behind it: the backlog that is
	// actively failing rather than the backlog that is merely waiting for its window.
	Retrying   int `json:"retrying"`
	Failed24h  int `json:"failed_24h"`
	Sent24h    int `json:"sent_24h"`
	Blocked24h int `json:"blocked_24h"`
	// Batched24h and Delivered24h together give the collapse ratio -- how many
	// notifications left in how many messages, which is the number that says whether
	// the grouping is doing anything.
	Batched24h      int        `json:"batched_24h"`
	Delivered24h    int        `json:"delivered_24h"`
	OldestPendingAt *time.Time `json:"oldest_pending_at,omitempty"`
}

// NotifySummaryFor builds the summary.
func (s *Store) NotifySummaryFor(ctx context.Context, tenantID int64) (NotifySummary, error) {
	var n NotifySummary
	err := s.pool.QueryRow(ctx, `
		SELECT
		  (SELECT count(*) FROM notify_channels WHERE tenant_id = $1),
		  (SELECT count(*) FROM notify_channels WHERE tenant_id = $1 AND enabled),
		  (SELECT count(*) FROM notify_channels WHERE tenant_id = $1 AND consec_failures > 0),
		  (SELECT count(*) FROM notify_channels WHERE tenant_id = $1 AND last_success_at IS NULL),
		  (SELECT count(*) FROM notify_routes WHERE tenant_id = $1),
		  (SELECT count(*) FROM notify_routes WHERE tenant_id = $1 AND enabled),
		  (SELECT count(*) FROM notify_outbox WHERE tenant_id = $1 AND state = 'pending'),
		  (SELECT count(*) FROM notify_outbox WHERE tenant_id = $1 AND state = 'pending' AND attempts > 0),
		  (SELECT count(*) FROM notify_outbox WHERE tenant_id = $1 AND state = 'failed'
		      AND created_at > now() - interval '24 hours'),
		  (SELECT count(*) FROM notify_deliveries WHERE tenant_id = $1 AND outcome = 'sent'
		      AND started_at > now() - interval '24 hours'),
		  (SELECT count(*) FROM notify_deliveries WHERE tenant_id = $1 AND outcome = 'blocked'
		      AND started_at > now() - interval '24 hours'),
		  (SELECT COALESCE(sum(batched), 0) FROM notify_deliveries WHERE tenant_id = $1
		      AND outcome = 'sent' AND started_at > now() - interval '24 hours'),
		  (SELECT count(*) FROM notify_deliveries WHERE tenant_id = $1 AND outcome = 'sent'
		      AND started_at > now() - interval '24 hours'),
		  (SELECT min(created_at) FROM notify_outbox WHERE tenant_id = $1 AND state = 'pending')`,
		tenantID).Scan(&n.Channels, &n.ChannelsEnabled, &n.ChannelsFailing, &n.ChannelsUntested,
		&n.Routes, &n.RoutesEnabled, &n.Pending, &n.Retrying, &n.Failed24h,
		&n.Sent24h, &n.Blocked24h, &n.Batched24h, &n.Delivered24h, &n.OldestPendingAt)
	return n, err
}

// PruneNotifications removes delivered and terminal history past its retention.
//
// Pending rows are never pruned, whatever their age. A message that is still owed is
// still owed, and deleting it because it is old would silently discharge the obligation
// -- which is the one thing this table exists to prevent.
func (s *Store) PruneNotifications(ctx context.Context, age time.Duration) (int64, error) {
	tag, err := s.pool.Exec(ctx, `
		DELETE FROM notify_outbox
		 WHERE state <> 'pending' AND created_at < now() - $1::interval`, age.String())
	if err != nil {
		return 0, err
	}
	n := tag.RowsAffected()
	tag2, err := s.pool.Exec(ctx, `
		DELETE FROM notify_deliveries WHERE started_at < now() - $1::interval`, age.String())
	if err != nil {
		return n, err
	}
	return n + tag2.RowsAffected(), nil
}

// AlertSubject is everything a notification needs to say about one alert, in one read.
type AlertSubject struct {
	Alert     model.Alert
	Device    model.Device
	Interface *model.Interface
	RuleName  string
}

// AlertForNotify loads an alert with the device, interface and rule name a message
// quotes.
//
// One query rather than four, because the reconciling sweep runs every cycle and may
// have two hundred alerts to render: four round trips each is eight hundred, which is
// the N+1 shape that put a ceiling on the topology build before it was fixed.
func (s *Store) AlertForNotify(ctx context.Context, tenantID, alertID int64) (AlertSubject, error) {
	var out AlertSubject
	var enrichment []byte
	var ifName, ifAlias *string
	var ifID *int64
	var siteID *int64
	var mgmtIP string

	err := s.pool.QueryRow(ctx, `
		SELECT a.id, a.tenant_id, a.rule_id, a.device_id, a.if_id, a.fingerprint,
		       a.severity, a.state, a.metric, a.value, a.threshold, a.summary,
		       a.suppress_reason, a.suppressed_by, a.root_cause_device_id, a.count,
		       a.starts_at, a.last_seen_at, a.fired_at, a.resolved_at,
		       a.acked_by, a.acked_at, a.enrichment,
		       d.id, d.tenant_id, d.site_id, d.hostname, host(d.mgmt_ip),
		       d.platform, d.vendor, d.role, d.status,
		       i.name, i.alias,
		       COALESCE(r.name, '')
		  FROM alerts a
		  JOIN devices d ON d.id = a.device_id
		  LEFT JOIN interfaces i ON i.id = a.if_id
		  LEFT JOIN alert_rules r ON r.id = a.rule_id
		 WHERE a.tenant_id = $1 AND a.id = $2`, tenantID, alertID).Scan(
		&out.Alert.ID, &out.Alert.TenantID, &out.Alert.RuleID, &out.Alert.DeviceID,
		&ifID, &out.Alert.Fingerprint, &out.Alert.Severity, &out.Alert.State,
		&out.Alert.Metric, &out.Alert.Value, &out.Alert.Threshold, &out.Alert.Summary,
		&out.Alert.SuppressReason, &out.Alert.SuppressedBy, &out.Alert.RootCauseDeviceID,
		&out.Alert.Count, &out.Alert.StartsAt, &out.Alert.LastSeenAt,
		&out.Alert.FiredAt, &out.Alert.ResolvedAt, &out.Alert.AckedBy, &out.Alert.AckedAt,
		&enrichment,
		&out.Device.ID, &out.Device.TenantID, &siteID, &out.Device.Hostname, &mgmtIP,
		&out.Device.Platform, &out.Device.Vendor, &out.Device.Role, &out.Device.Status,
		&ifName, &ifAlias,
		&out.RuleName)
	if errors.Is(err, pgx.ErrNoRows) {
		return out, ErrNotFound
	}
	if err != nil {
		return out, err
	}

	out.Alert.IfID = ifID
	out.Device.SiteID = siteID
	if addr, perr := netip.ParseAddr(mgmtIP); perr == nil {
		out.Device.MgmtIP = addr
	}
	if len(enrichment) > 0 {
		_ = json.Unmarshal(enrichment, &out.Alert.Enrichment)
	}
	s.maskAlert(&out.Alert)
	if ifName != nil {
		iface := model.Interface{Name: *ifName}
		if ifID != nil {
			iface.ID = *ifID
		}
		if ifAlias != nil {
			iface.Alias = *ifAlias
		}
		out.Interface = &iface
	}
	return out, nil
}

// RecentTestFor reports whether a test was queued to this channel recently.
//
// It backs a rate limit on the test button. The button posts into a room this product
// does not own, and a held-down key would be a flood that the room's owner cannot
// distinguish from an incident -- which is both rude and the fastest way to have the
// integration removed.
func (s *Store) RecentTestFor(ctx context.Context, tenantID, channelID int64, within time.Duration) (bool, error) {
	var exists bool
	err := s.pool.QueryRow(ctx, `
		SELECT EXISTS (
		  SELECT 1 FROM notify_outbox
		   WHERE tenant_id = $1 AND channel_id = $2 AND kind = 'test'
		     AND created_at > now() - $3::interval)`,
		tenantID, channelID, within.String()).Scan(&exists)
	return exists, err
}
