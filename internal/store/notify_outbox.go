package store

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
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
//
// It is the same if the alert has been deleted a moment ago, with its rule or its device: what
// was to be said about it has been recorded by whoever deleted it.
func (s *Store) Enqueue(ctx context.Context, it model.OutboxItem) (int64, bool, error) {
	id, inserted, err := enqueueOn(ctx, s.pool, it)
	if it.AlertID != nil && refersToNothing(err) {
		return 0, false, nil
	}
	return id, inserted, err
}

// rowQuerier is the one method Enqueue needs, which a pool and a transaction both have.
type rowQuerier interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// enqueueOn is Enqueue against a pool or inside a transaction. The second exists for the
// obligations that are only safe to record together with the fact that produced them --
// see AnnounceComplianceViolations.
func enqueueOn(ctx context.Context, q rowQuerier, it model.OutboxItem) (int64, bool, error) {
	args, err := enqueueArgs(it)
	if err != nil {
		return 0, false, err
	}
	var id int64
	err = q.QueryRow(ctx, enqueue, args...).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	return id, true, nil
}

// enqueue notes in the message whether the same route has a message that the alert is
// withheld. That one has opened something of its own at a paging vendor, and what follows has
// to take it back. Looked up here, where every message about an alert passes.
const enqueue = `
		INSERT INTO notify_outbox
		    (tenant_id, channel_id, route_id, kind, dedup_key, alert_id, incident_id,
		     report_run_id, push_job_id, sla_period_id, compliance_policy_id, device_id,
		     severity, payload, next_attempt_at, node_id)
		VALUES ($1,$2,NULLIF($3, 0::bigint),$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,
		        CASE WHEN $4::text IN ('alert.fire', 'alert.ack', 'alert.resolve') AND EXISTS (
		                  SELECT 1 FROM notify_outbox w
		                   WHERE w.route_id = $3 AND w.kind = 'alert.withheld' AND w.alert_id = $6)
		             THEN $14::jsonb || '{"was_withheld": true}' ELSE $14::jsonb END,
		        $15,$16)
		ON CONFLICT DO NOTHING
		RETURNING id`

func enqueueArgs(it model.OutboxItem) ([]any, error) {
	payload, err := json.Marshal(it.Payload)
	return []any{it.TenantID, it.ChannelID, it.RouteID, string(it.Kind), it.DedupKey,
		it.AlertID, it.IncidentID, it.ReportRunID, it.PushJobID, it.SLAPeriodID,
		it.CompliancePolicyID, it.DeviceID, string(it.Severity), payload,
		it.NextAttemptAt, it.NodeID}, err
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
//
// That an alert is withheld is said only while it is, for the same reason: whoever lets it fire
// waits, and that message then comes after this one.
func (s *Store) EnqueueWhileOpen(ctx context.Context, it model.OutboxItem) (bool, error) {
	inserted := false
	err := s.InTx(ctx, func(tx pgx.Tx) error {
		sql, id := `SELECT id FROM alerts WHERE id = $1 AND resolved_at IS NULL FOR SHARE`, it.AlertID
		if it.Kind == model.NotifyAlertWithheld {
			sql = `SELECT id FROM alerts WHERE id = $1 AND resolved_at IS NULL AND state = 'suppressed' FOR SHARE`
		}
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

// followUps are the kinds of message that say more about something already announced. Any
// other message about an alert or an incident is what announces it.
const followUps = `'alert.ack', 'alert.resolve', 'incident.resolve'`

// Announced reports whether a route has told the channel it still has about an alert or an
// incident, or is about to. Its end, or that somebody looks after it, is news to nobody else.
func (s *Store) Announced(ctx context.Context, r model.NotifyRoute, alertID, incidentID *int64) (bool, error) {
	var told bool
	err := s.pool.QueryRow(ctx, `
		SELECT EXISTS (
		    SELECT 1 FROM notify_outbox o JOIN notify_channels c ON c.id = o.channel_id
		     WHERE o.route_id = $1 AND o.channel_id = $2 AND o.kind NOT IN (`+followUps+`)
		       AND (o.alert_id = $3 OR o.incident_id = $4)
		       AND (o.state = 'pending' OR `+arrived+`))`,
		r.ID, r.ChannelID, alertID, incidentID).Scan(&told)
	return told, err
}

// arrived is whether somebody has the message o for the channel c, or may have it.
//
// sent_at is set as soon as anybody has it, although others of the same channel may still have
// to get it, and also where the far end took the message and did not say what it made of it.
//
// To a pager an announcement that failed counts in any case. Something between here and there
// may have refused what had already been passed on, and then somebody is being called until the
// incident is closed. Closing one that was never opened does no harm.
const arrived = `(o.sent_at IS NOT NULL OR o.state = 'sent' OR o.state = 'failed' AND c.kind = '` + string(model.ChannelPagerDuty) + `')`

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
// channel floods it with every alert the estate has ever raised. The age counts from when an
// alert last began to fire. It may have been withheld for hours before, in a maintenance window,
// and is news all the same.
//
// Suppressed and pending alerts are excluded here in SQL as well as at the enqueue
// site. Belt and braces on the one rule in this subsystem whose failure is invisible:
// nobody notices extra suppression, and everybody notices four hundred messages.
func (s *Store) UnnotifiedFiringAlerts(ctx context.Context, tenantID int64, maxAge time.Duration, limit int) ([]PendingNotification, error) {
	return s.untoldAlerts(ctx, tenantID, model.NotifyAlertFire, model.AlertFiring, `'alert.fire'`, maxAge, limit)
}

// untoldAlerts finds the open alerts in a state that a route wants to hear of in a message of
// this kind, and for which it has none of the kinds in told.
//
// Every alert is read once, together with the routes that have a message about it, and is
// compared with the routes here. Where routes are for one site each, most pairs of a route and
// an alert are not wanted and never get a message. Looked up one by one, they would be looked
// up again in every cycle, before anything is sent: 120,000 of them with 40 routes and 3,000
// alerts. Nor do they count towards the limit, or they would take up all of it each time, and
// what comes after them would never be found.
func (s *Store) untoldAlerts(ctx context.Context, tenantID int64, kind model.NotifyKind, state model.AlertState,
	told string, maxAge time.Duration, limit int) ([]PendingNotification, error) {

	routes, err := s.ListRoutes(ctx, tenantID, true)
	if err != nil {
		return nil, err
	}
	routes = slices.DeleteFunc(routes, func(r model.NotifyRoute) bool { return !r.WantsKind(kind) })
	if len(routes) == 0 {
		return nil, nil
	}
	return s.untold(ctx, routes, kind, limit, untoldAlertsSQL(told), tenantID, maxAge.String(), string(state))
}

// untold compares the alerts that a query returns with the routes, for untoldAlerts and
// UntoldEndingsAlone.
func (s *Store) untold(ctx context.Context, routes []model.NotifyRoute, kind model.NotifyKind, limit int,
	query string, args ...any) ([]PendingNotification, error) {

	slices.SortFunc(routes, func(a, b model.NotifyRoute) int { return cmp.Compare(a.ID, b.ID) })
	rows, err := s.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PendingNotification
	for rows.Next() {
		var alertID int64
		var severity model.Severity
		var dev model.Device
		var labels []byte
		var ended *time.Time
		var have []int64
		if err := rows.Scan(&alertID, &severity, &dev.ID, &dev.SiteID, &dev.Platform, &dev.Role, &labels, &ended, &have); err != nil {
			return nil, err
		}
		if len(labels) > 0 {
			_ = json.Unmarshal(labels, &dev.Labels)
		}
		for _, r := range routes {
			if severity.Rank() < r.MinSeverity.Rank() || slices.Contains(have, r.ID) || !r.Selector.Matches(dev) {
				continue
			}
			if ended != nil && !ended.After(r.UpdatedAt) {
				continue
			}
			if out = append(out, PendingNotification{RouteID: r.ID, Kind: kind, AlertID: alertID}); len(out) >= limit {
				return out, nil
			}
		}
	}
	return out, rows.Err()
}

func untoldAlertsSQL(told string) string {
	return `
	SELECT a.id, a.severity, d.id, d.site_id, d.platform, d.role, d.labels, a.resolved_at,
	       ARRAY(SELECT o.route_id FROM notify_outbox o WHERE o.alert_id = a.id AND o.kind IN (` + told + `))
	  FROM alerts a
	  JOIN devices d ON d.id = a.device_id
	  JOIN alert_rules ar ON ar.id = a.rule_id
	 WHERE a.tenant_id = $1 AND a.state = $3 AND a.resolved_at IS NULL
	   AND GREATEST(a.starts_at, a.fired_at, a.firing_since) > now() - $2::interval
	   AND (a.state = 'firing' OR a.fired_at IS NOT NULL OR a.last_seen_at - a.starts_at >= make_interval(secs => ar.for_duration_sec))
	 ORDER BY ` + severityRank("a.severity") + ` DESC, a.starts_at, a.id`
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
// What it looks for is the evidence that a route has announced something: an alert.fire,
// alert.withheld or incident.open that has arrived or may have, see arrived, by the same route
// to the channel it still has. This is what keeps it from saying "resolved" about a fault
// nobody was told of. One that nobody has yet is no evidence, and is found once it has been
// sent. The severity and the devices a route asks for do not matter any more. They decided what
// it announces, and may have been changed since; what it did announce is to be taken back.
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
	     WHERE f.tenant_id = $1 AND f.kind IN (` + alertAnnounced + `)
	       AND f.sent_at > now() - $2::interval
	       AND (SELECT a.resolved_at FROM alerts a WHERE a.id = f.alert_id) IS NOT NULL
	), over AS (
	    SELECT i.id FROM incidents i
	     WHERE i.tenant_id = $1 AND i.resolved_at > now() - $2::interval
	    UNION
	    SELECT f.incident_id FROM notify_outbox f
	     WHERE f.tenant_id = $1 AND f.kind = 'incident.open'
	       AND f.sent_at > now() - $2::interval
	       AND (SELECT i.resolved_at FROM incidents i WHERE i.id = f.incident_id) IS NOT NULL
	), route AS (
	    SELECT r.*, c.kind AS channel_kind FROM notify_routes r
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
	SELECT told.route_id, 'incident.resolve', 0::bigint, i.id
	  FROM over i
	 CROSS JOIN LATERAL (` + told("'incident.open'", "incident.resolve", "incident_id = i.id", "r.on_incident") + `) told
	 WHERE told.at IS NOT NULL AND NOT told.done
	UNION ALL
	SELECT told.route_id, 'alert.resolve', a.id, 0::bigint
	  FROM ended a
	 CROSS JOIN LATERAL (` + told(alertAnnounced, "alert.resolve", "alert_id = a.id", "r.on_resolve") + `) told
	 WHERE told.at IS NOT NULL AND NOT told.done
	UNION ALL
	-- Not those from before the route was changed: that may have been the change that has it
	-- ask for acknowledgements, and unlike a resolve, an old one is of no use to anybody.
	SELECT told.route_id, 'alert.ack', a.id, 0::bigint
	  FROM alerts a
	 CROSS JOIN LATERAL (` + told(alertAnnounced, "alert.ack", "alert_id = a.id", "r.on_ack AND a.acked_at > r.updated_at") + `) told
	 WHERE a.tenant_id = $1 AND a.resolved_at IS NULL AND a.state = 'acknowledged'
	   AND GREATEST(a.acked_at, told.at) > now() - $2::interval
	   AND told.at IS NOT NULL AND NOT told.done
	 LIMIT $3`

// alertAnnounced are the kinds of message that tell a route of an alert it has not heard of.
const alertAnnounced = `'alert.fire', 'alert.withheld'`

// told looks up, for one subject, the routes that want its second message and have a message
// about it: when the first one arrived at the channel that the route still has, and whether the
// second has been recorded. An aggregate, because PostgreSQL looks that up for one subject at a
// time, and may turn a join into a read of the whole outbox. The subqueries on alerts and
// incidents above are there and not joined for the same reason. It begins with the messages and
// not with the routes, of which most have none.
func told(first, second, subject, wants string) string {
	return `SELECT r.id AS route_id,
	               max(COALESCE(o.sent_at, o.next_attempt_at))
	                   FILTER (WHERE o.kind IN (` + first + `) AND o.channel_id = r.channel_id AND ` + strings.ReplaceAll(arrived, "c.kind", "r.channel_kind") + `) AS at,
	               bool_or(o.kind = '` + second + `') AS done
	          FROM notify_outbox o JOIN route r ON r.id = o.route_id AND ` + wants + `
	         WHERE o.` + subject + ` AND o.kind IN (` + first + `, '` + second + `')
	         GROUP BY r.id`
}

// ---------------------------------------------------------------------------
// Claiming
// ---------------------------------------------------------------------------

const outboxColumns = `
	o.id, o.tenant_id, o.channel_id, COALESCE(o.route_id, 0), o.kind, o.dedup_key,
	o.alert_id, o.incident_id, o.report_run_id, o.push_job_id, o.device_id, o.severity, o.payload,
	o.state, o.attempts, o.next_attempt_at, o.last_error, o.created_at, o.sent_at, o.retry_to,
	c.name, c.kind, COALESCE(r.name, '')`

func (s *Store) scanOutbox(row pgx.Row) (model.OutboxItem, error) {
	var it model.OutboxItem
	var payload []byte
	if err := row.Scan(&it.ID, &it.TenantID, &it.ChannelID, &it.RouteID, &it.Kind,
		&it.DedupKey, &it.AlertID, &it.IncidentID, &it.ReportRunID, &it.PushJobID,
		&it.DeviceID, &it.Severity,
		&payload, &it.State, &it.Attempts, &it.NextAttemptAt, &it.LastError,
		&it.CreatedAt, &it.SentAt, &it.RetryTo,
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

// DueChannel is a channel that has something due.
type DueChannel struct {
	ID   int64
	Kind model.ChannelKind
}

// ChannelsWithWork returns the channels that have something due, so the dispatcher asks
// once rather than polling every channel every tick.
func (s *Store) ChannelsWithWork(ctx context.Context, tenantID int64) ([]DueChannel, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT DISTINCT o.channel_id, c.kind
		  FROM notify_outbox o
		  JOIN notify_channels c ON c.id = o.channel_id
		 WHERE o.tenant_id = $1 AND o.state = 'pending' AND o.claimed_at IS NULL
		   AND o.next_attempt_at <= now() AND c.enabled`, tenantID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[DueChannel])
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

// MarkPutOff records that a batch was delivered, and that these recipients did not have it: a
// mail server takes a message for some and asks to be tried again later for others. It stays
// owed to those alone, or everybody else would get it a second time.
func (s *Store) MarkPutOff(ctx context.Context, ids []int64, recipients []string, next time.Time, errText string) error {
	_, err := s.pool.Exec(ctx, `
		UPDATE notify_outbox
		   SET sent_at = COALESCE(sent_at, now()), retry_to = $2, claimed_at = NULL, claimed_by = '',
		       attempts = attempts + 1, next_attempt_at = $3, last_error = left($4, 1000)
		 WHERE id = ANY($1) AND state = 'pending'`, ids, recipients, next, errText)
	return err
}

// MarkMaybeSent records that the far end may have a batch although it did not confirm it. The
// batch is still tried again, but if it fails in the end, what follows up on it is still sent.
func (s *Store) MarkMaybeSent(ctx context.Context, ids []int64) error {
	_, err := s.pool.Exec(ctx, `UPDATE notify_outbox SET sent_at = now() WHERE id = ANY($1) AND sent_at IS NULL`, ids)
	return err
}

// KeepClaims renews this worker's claims just before they are delivered, and returns those that
// it still has. A claim is made for many messages at once, and by the time of the last one
// another server may have taken this one for gone, or somebody may have switched the channel
// off.
//
// A message that follows up on another one that is still owed, and not part of the same
// delivery, goes back to wait for it. The first may have failed a moment ago and be due again
// in a minute, or be on its way from another server. A resolve that got there before it would
// close nothing, and the page that comes after it would never be closed. Where the alert has
// been deleted, with its rule or its device, the two are still held together by their key.
//
// Where the first has arrived and is owed only to recipients who were put off, the others do
// not wait for them, and there may be somebody whose mailbox is full for days. What is returned
// for a message are the recipients who must not have it yet for that reason.
//
// A message that an alert is withheld is dropped here if the alert has been announced to the
// same route as firing. It would come after that, and say what is no longer so. So is one that
// somebody looks after an alert, once the route has been sent that it is over. The end does not
// wait for an acknowledgement, which may be failing for a reason of its own.
func (s *Store) KeepClaims(ctx context.Context, ids []int64, worker string) (map[int64][]string, error) {
	rows, err := s.pool.Query(ctx, `
		WITH found AS (
		    SELECT m.id, first.after, first.not_yet, c.enabled AS wanted,
		           CASE WHEN m.kind = 'alert.withheld' AND fired.already
		                THEN 'the alert fired before the message that it was withheld was delivered'
		                WHEN m.kind = 'alert.ack' AND EXISTS (
		                     SELECT 1 FROM notify_outbox r
		                      WHERE r.route_id = m.route_id AND r.alert_id = m.alert_id AND `+isOver+`
		                     UNION ALL
		                     SELECT 1 FROM notify_outbox r
		                      WHERE m.alert_id IS NULL AND r.alert_id IS NULL AND r.route_id = m.route_id
		                        AND r.tenant_id = m.tenant_id AND r.created_at >= m.created_at
		                        AND r.dedup_key = m.dedup_key AND `+isOver+`)
		                THEN 'the alert was over before this message was delivered'
		           END AS moot
		      FROM notify_outbox m
		      JOIN notify_channels c ON c.id = m.channel_id
		     CROSS JOIN LATERAL (SELECT EXISTS (
		         SELECT 1 FROM notify_outbox f
		          WHERE f.route_id = m.route_id AND f.alert_id = m.alert_id AND f.kind = 'alert.fire') AS already) fired
		     CROSS JOIN LATERAL (
		         SELECT max(f.next_attempt_at) FILTER (WHERE f.retry_to IS NULL OR m.retry_to <@ f.retry_to) AS after,
		                array_agg(DISTINCT put_off) FILTER (WHERE put_off IS NOT NULL) AS not_yet
		           FROM (
		             SELECT f.next_attempt_at, f.retry_to FROM notify_outbox f
		              WHERE f.route_id = m.route_id AND f.alert_id = m.alert_id
		                AND (f.kind = 'alert.fire' OR f.kind = 'alert.withheld' AND NOT fired.already)
		                AND m.kind IN ('alert.ack', 'alert.resolve')
		                AND f.state = 'pending' AND (f.id <> ALL($1) OR f.claimed_by <> $2)
		             UNION ALL
		             SELECT f.next_attempt_at, f.retry_to FROM notify_outbox f
		              WHERE m.alert_id IS NULL AND m.kind IN ('alert.ack', 'alert.resolve')
		                AND f.channel_id = m.channel_id AND f.route_id = m.route_id AND f.alert_id IS NULL
		                AND f.kind IN (`+alertAnnounced+`) AND f.dedup_key IN (m.dedup_key, m.dedup_key || '-withheld')
		                AND f.state = 'pending' AND (f.id <> ALL($1) OR f.claimed_by <> $2)
		             UNION ALL
		             SELECT f.next_attempt_at, f.retry_to FROM notify_outbox f
		              WHERE f.route_id = m.route_id AND f.kind = 'incident.open' AND f.incident_id = m.incident_id
		                AND m.kind = 'incident.resolve'
		                AND f.state = 'pending' AND (f.id <> ALL($1) OR f.claimed_by <> $2)
		           ) f LEFT JOIN LATERAL unnest(f.retry_to) put_off ON true) first
		     WHERE m.id = ANY($1)
		), mine AS (SELECT *, wanted AND moot IS NULL AND after IS NULL AS keep FROM found)
		UPDATE notify_outbox o
		   SET state      = CASE WHEN mine.moot IS NULL THEN o.state WHEN o.retry_to IS NULL THEN 'dropped' ELSE 'sent' END,
		       last_error = COALESCE(mine.moot, o.last_error),
		       claimed_at = CASE WHEN mine.keep THEN now() END,
		       claimed_by = CASE WHEN mine.keep THEN o.claimed_by ELSE '' END,
		       next_attempt_at = GREATEST(o.next_attempt_at, mine.after)
		  FROM mine
		 WHERE o.id = mine.id AND o.state = 'pending' AND o.claimed_by = $2
		RETURNING o.id, mine.keep, mine.not_yet`, ids, worker)
	if err != nil {
		return nil, err
	}
	out := make(map[int64][]string, len(ids))
	var id int64
	var kept bool
	var notYet []string
	if _, err := pgx.ForEachRow(rows, []any{&id, &kept, &notYet}, func() error {
		if kept {
			out[id] = slices.Clone(notYet)
		}
		return nil
	}); err != nil {
		return nil, err
	}
	return out, nil
}

// isOver is whether the message r, apart from those that KeepClaims was asked about, tells a
// route the end of an alert and has gone out, or is on its way from another server.
const isOver = `r.kind = 'alert.resolve' AND r.id <> ALL($1)
		                        AND (r.state <> 'pending' OR r.sent_at IS NOT NULL OR r.claimed_by NOT IN ('', $2))`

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
// What was delivered, and is owed only to recipients who were put off, ends as sent.
func (s *Store) MarkTerminal(ctx context.Context, worker string, ids []int64, state model.OutboxState, errText string) error {
	if len(ids) == 0 {
		return nil
	}
	_, err := s.pool.Exec(ctx, `
		WITH ended AS (
		    UPDATE notify_outbox
		       SET state = CASE WHEN retry_to IS NULL THEN $2 ELSE 'sent' END, claimed_at = NULL, claimed_by = '',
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

// DropFollowUps ends what is still to be sent about alerts and incidents whose announcement is
// among these messages and has failed, unless the same channel has been told of them in another
// way, or may have it all the same. The key is there for an alert that has been deleted
// meanwhile; a message that it is withheld has one of its own, made from that of the others.
func (s *Store) DropFollowUps(ctx context.Context, ids []int64) error {
	if len(ids) == 0 {
		return nil
	}
	_, err := s.pool.Exec(ctx, `
		UPDATE notify_outbox f
		   SET state = 'dropped', claimed_at = NULL, claimed_by = '',
		       last_error = 'what this follows up on was never delivered'
		  FROM (SELECT *, CASE kind WHEN 'alert.withheld' THEN left(dedup_key, -length('-withheld'))
		                            ELSE dedup_key END AS about
		          FROM notify_outbox) a
		 WHERE a.id = ANY($1) AND a.state IN ('failed', 'dropped')
		   AND a.kind NOT IN (`+followUps+`)
		   AND f.state = 'pending' AND f.channel_id = a.channel_id AND f.route_id = a.route_id
		   AND f.kind IN (`+followUps+`)
		   AND (f.alert_id = a.alert_id OR f.incident_id = a.incident_id
		        OR f.dedup_key = a.about AND a.about <> '')
		   AND NOT EXISTS (
		         SELECT 1 FROM notify_outbox o
		          WHERE o.route_id = a.route_id AND o.channel_id = a.channel_id
		            AND (o.alert_id = a.alert_id OR o.incident_id = a.incident_id)
		            AND o.kind NOT IN (`+followUps+`) AND (o.state IN ('pending', 'sent') OR o.sent_at IS NOT NULL))
		   -- Apart, because no index serves it, and few alerts are deleted.
		   AND (a.alert_id IS NOT NULL OR a.incident_id IS NOT NULL OR NOT EXISTS (
		         SELECT 1 FROM notify_outbox o
		          WHERE o.route_id = a.route_id AND o.channel_id = a.channel_id
		            AND o.dedup_key IN (a.about, a.about || '-withheld')
		            AND o.kind NOT IN (`+followUps+`) AND (o.state IN ('pending', 'sent') OR o.sent_at IS NOT NULL)))`, ids)
	return err
}

// ReleaseStaleClaims returns messages claimed by a worker that never finished.
//
// Without this, a collector killed mid-delivery leaves its batch claimed for ever and
// those notifications are never sent and never reported as failed -- the silent
// outcome. The age has to exceed the longest a delivery can legitimately take, or a slow
// endpoint would have its work stolen and delivered twice.
//
// It applies to claims by nobody that is known. What another server has claimed is Recover's to
// decide, which knows whether that server is still there. What this worker has claimed for a
// channel that it is not busy with needs no age: the database was away in the middle of a turn,
// and there is no reason to have a page wait for minutes once it is back. The caller has to see
// to it that no turn begins between its looking at what is busy and the end of this.
func (s *Store) ReleaseStaleClaims(ctx context.Context, tenantID int64, olderThan time.Duration, worker string, busy []int64) (int64, error) {
	tag, err := s.pool.Exec(ctx, `
		UPDATE notify_outbox
		   SET claimed_at = NULL, claimed_by = ''
		 WHERE tenant_id = $1 AND state = 'pending' AND claimed_at IS NOT NULL
		   AND CASE WHEN claimed_by = $3 THEN channel_id <> ALL(COALESCE($4::bigint[], '{}'))
		            ELSE claimed_at < now() - $2::interval AND node_gone(claimed_by, '0') IS NULL END`,
		tenantID, olderThan.String(), worker, busy)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

// DropForDisabledChannels ends obligations to channels that have since been turned off, and
// returns how many.
//
// Those about alerts and incidents are deleted. What was waiting may no longer be true when the
// channel is turned on again, so it must not go out then; and a row that says "dropped" would
// be taken for a message by the sweeps, which are what tells the channel of the alerts that are
// still firing by then, and that those it was told of are over.
//
// An announcement that may have arrived although nobody said so is not deleted: somebody may be
// being called because of it, and without it the end would never be told. While it is true it
// waits for the channel to be turned on again, and once it is over it counts as failed.
//
// The others are kept as dropped, not failed. An operator who disabled a channel on purpose
// should not then read that twelve messages to it failed and go looking for a broken endpoint.
//
// What is on its way at this moment is left alone until it is known what became of it.
func (s *Store) DropForDisabledChannels(ctx context.Context, tenantID int64) (int64, error) {
	var n int64
	err := s.pool.QueryRow(ctx, `
		WITH off AS (
		    SELECT o.id, o.retry_to IS NOT NULL AS arrived, unsure.yes AS unsure,
		           o.alert_id IS NOT NULL OR o.incident_id IS NOT NULL AS swept
		      FROM notify_outbox o JOIN notify_channels c ON c.id = o.channel_id AND NOT c.enabled
		      CROSS JOIN LATERAL (SELECT o.retry_to IS NULL AND o.kind NOT IN (`+followUps+`)
		                                 AND (o.alert_id IS NOT NULL OR o.incident_id IS NOT NULL)
		                                 AND (o.sent_at IS NOT NULL OR o.attempts > 0 AND c.kind = '`+string(model.ChannelPagerDuty)+`') AS yes) unsure
		     WHERE o.tenant_id = $1 AND o.state = 'pending' AND o.claimed_at IS NULL
		       AND NOT (unsure.yes AND (
		               EXISTS (SELECT 1 FROM alerts a WHERE a.id = o.alert_id AND a.resolved_at IS NULL)
		            OR EXISTS (SELECT 1 FROM incidents i WHERE i.id = o.incident_id AND i.resolved_at IS NULL)))
		       FOR UPDATE OF o
		), deleted AS (
		    DELETE FROM notify_outbox o USING off WHERE o.id = off.id AND off.swept AND NOT off.arrived AND NOT off.unsure
		), ended AS (
		    UPDATE notify_outbox o
		       SET state = CASE WHEN off.arrived THEN 'sent' WHEN off.unsure THEN 'failed' ELSE 'dropped' END,
		           last_error = 'the channel was disabled before this message was delivered'
		      FROM off
		     WHERE o.id = off.id AND (off.arrived OR off.unsure OR NOT off.swept)
		    RETURNING o.id, o.compliance_policy_id, o.state
		), dropped AS (SELECT * FROM ended WHERE state = 'dropped'), `+unannounce+`
		SELECT count(*) FROM off`, tenantID).Scan(&n)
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
//
// Nor are those about an alert or an incident that is still open. They are how it is known
// whom to tell when it ends.
func (s *Store) PruneNotifications(ctx context.Context, age time.Duration) (int64, error) {
	tag, err := s.pool.Exec(ctx, `
		DELETE FROM notify_outbox o
		 WHERE state <> 'pending' AND created_at < now() - $1::interval
		   AND NOT EXISTS (SELECT 1 FROM alerts a WHERE a.id = o.alert_id AND a.resolved_at IS NULL)
		   AND NOT EXISTS (SELECT 1 FROM incidents i WHERE i.id = o.incident_id AND i.resolved_at IS NULL)`, age.String())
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
	out, err := s.scanAlertSubject(s.pool.QueryRow(ctx, alertSubject+`
		 WHERE a.tenant_id = $1 AND a.id = $2`, tenantID, alertID))
	if errors.Is(err, pgx.ErrNoRows) {
		return out, ErrNotFound
	}
	return out, err
}

const alertSubject = `
		SELECT a.id, a.tenant_id, a.rule_id, a.device_id, a.if_id, a.fingerprint,
		       a.severity, a.state, a.metric, a.value, a.threshold, a.summary,
		       a.suppress_reason, a.suppressed_by, a.root_cause_device_id, a.count,
		       a.starts_at, a.last_seen_at, a.fired_at, a.resolved_at,
		       a.acked_by, a.acked_at, a.enrichment, a.ended_because,
		       d.id, d.tenant_id, d.site_id, d.hostname, host(d.mgmt_ip),
		       d.platform, d.vendor, d.role, d.status, d.labels,
		       i.name, i.alias, rc.hostname,
		       COALESCE(r.name, '')
		  FROM alerts a
		  JOIN devices d ON d.id = a.device_id
		  LEFT JOIN interfaces i ON i.id = a.if_id
		  LEFT JOIN devices rc ON rc.id = a.root_cause_device_id
		  LEFT JOIN alert_rules r ON r.id = a.rule_id`

func (s *Store) scanAlertSubject(row pgx.Row) (AlertSubject, error) {
	var out AlertSubject
	var enrichment, labels []byte
	var ifName, ifAlias, rootCause *string
	var ifID *int64
	var siteID *int64
	var mgmtIP string

	err := row.Scan(
		&out.Alert.ID, &out.Alert.TenantID, &out.Alert.RuleID, &out.Alert.DeviceID,
		&ifID, &out.Alert.Fingerprint, &out.Alert.Severity, &out.Alert.State,
		&out.Alert.Metric, &out.Alert.Value, &out.Alert.Threshold, &out.Alert.Summary,
		&out.Alert.SuppressReason, &out.Alert.SuppressedBy, &out.Alert.RootCauseDeviceID,
		&out.Alert.Count, &out.Alert.StartsAt, &out.Alert.LastSeenAt,
		&out.Alert.FiredAt, &out.Alert.ResolvedAt, &out.Alert.AckedBy, &out.Alert.AckedAt,
		&enrichment, &out.Alert.EndedBecause,
		&out.Device.ID, &out.Device.TenantID, &siteID, &out.Device.Hostname, &mgmtIP,
		&out.Device.Platform, &out.Device.Vendor, &out.Device.Role, &out.Device.Status, &labels,
		&ifName, &ifAlias, &rootCause,
		&out.RuleName)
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
	if len(labels) > 0 {
		// A route can ask for devices by their labels.
		_ = json.Unmarshal(labels, &out.Device.Labels)
	}
	if rootCause != nil {
		// As it is now: what an alert was opened with says nothing about why it is withheld since.
		out.Alert.Enrichment = orEmptyAny(out.Alert.Enrichment)
		out.Alert.Enrichment["root_cause_hostname"] = *rootCause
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
