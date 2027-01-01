package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/pratapdalai/vantage-nms/internal/model"
)

// ---------------------------------------------------------------------------
// Rules
// ---------------------------------------------------------------------------

const ruleCols = `
	id, tenant_id, name, description, enabled, target_kind, metric, comparison,
	threshold, for_duration_sec, clear_duration_sec, severity, selector,
	created_at, updated_at, kind, event_match, clear_match, window_sec, clear_mode`

func scanRule(row pgx.Row) (model.AlertRule, error) {
	var r model.AlertRule
	var forSec, clearSec, windowSec int
	var sel, match, clearMatch []byte
	var clearMode string
	err := row.Scan(&r.ID, &r.TenantID, &r.Name, &r.Description, &r.Enabled,
		&r.TargetKind, &r.Metric, &r.Comparison, &r.Threshold,
		&forSec, &clearSec, &r.Severity, &sel, &r.CreatedAt, &r.UpdatedAt,
		&r.Kind, &match, &clearMatch, &windowSec, &clearMode)
	if err != nil {
		return r, err
	}
	r.ForDuration = time.Duration(forSec) * time.Second
	r.ClearDuration = time.Duration(clearSec) * time.Second
	if len(sel) > 0 {
		_ = json.Unmarshal(sel, &r.Selector)
	}
	// A rule stored before this column existed is a metric rule; the column defaults
	// say so, but a row written by hand might not.
	if r.Kind == "" {
		r.Kind = model.RuleMetric
	}
	if r.Kind == model.RuleEvent {
		spec := model.EventSpec{
			Window: time.Duration(windowSec) * time.Second,
			Clear:  model.ClearMode(clearMode),
		}
		// A failed unmarshal here must not silently yield a rule that matches
		// everything: an EventSpec with an empty match is refused by the engine, which
		// skips the rule and says so, rather than firing on every event received.
		if err := json.Unmarshal(match, &spec.Match); err != nil {
			return r, fmt.Errorf("rule %d: event_match is not readable: %w", r.ID, err)
		}
		if spec.Clear == model.ClearMatch {
			var cm model.EventMatch
			if err := json.Unmarshal(clearMatch, &cm); err != nil {
				return r, fmt.Errorf("rule %d: clear_match is not readable: %w", r.ID, err)
			}
			spec.ClearMatch = &cm
		}
		r.Event = &spec
	}
	return r, nil
}

// ruleStorage flattens a rule's event half into the columns it is stored in. A metric
// rule stores the inert values the CHECK constraint requires of it.
func ruleStorage(r model.AlertRule) (match, clearMatch []byte, windowSec int, clearMode string, err error) {
	match, clearMatch = []byte(`{}`), []byte(`{}`)
	if r.Kind != model.RuleEvent || r.Event == nil {
		return match, clearMatch, 0, "", nil
	}
	spec := r.Event.Normalise()
	if match, err = json.Marshal(spec.Match); err != nil {
		return nil, nil, 0, "", err
	}
	if spec.Clear == model.ClearMatch && spec.ClearMatch != nil {
		if clearMatch, err = json.Marshal(spec.ClearMatch); err != nil {
			return nil, nil, 0, "", err
		}
	}
	return match, clearMatch, int(spec.Window / time.Second), string(spec.Clear), nil
}

// ListAlertRules returns rules for a tenant, optionally only the enabled ones.
func (s *Store) ListAlertRules(ctx context.Context, tenantID int64, enabledOnly bool) ([]model.AlertRule, error) {
	q := `SELECT ` + ruleCols + ` FROM alert_rules WHERE tenant_id = $1`
	if enabledOnly {
		q += ` AND enabled`
	}
	q += ` ORDER BY name`

	rows, err := s.pool.Query(ctx, q, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []model.AlertRule
	for rows.Next() {
		r, err := scanRule(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// GetAlertRule fetches one rule.
func (s *Store) GetAlertRule(ctx context.Context, tenantID, id int64) (model.AlertRule, error) {
	row := s.pool.QueryRow(ctx,
		`SELECT `+ruleCols+` FROM alert_rules WHERE tenant_id=$1 AND id=$2`, tenantID, id)
	r, err := scanRule(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return r, ErrNotFound
	}
	return r, err
}

// SaveAlertRule inserts or updates a rule. An update also closes the alerts that the rule has
// open, because they were raised under the rule as it was.
//
// That is one transaction, and the change of the rule comes first in it. An evaluation may be
// under way with the rule as it was, and InsertAlert reads the rule again and holds it. So an
// alert is either stored before the change, and closed by it, or not stored at all.
func (s *Store) SaveAlertRule(ctx context.Context, r model.AlertRule) (model.AlertRule, error) {
	sel, err := json.Marshal(r.Selector)
	if err != nil {
		return r, err
	}
	match, clearMatch, windowSec, clearMode, err := ruleStorage(r)
	if err != nil {
		return r, err
	}
	kind := r.Kind
	if kind == "" {
		kind = model.RuleMetric
	}

	if r.ID > 0 {
		because := "Its rule was changed, and is evaluated anew. If the condition is still met, that is a new alert."
		if !r.Enabled {
			because = "Its rule was disabled."
		}
		var out model.AlertRule
		err := s.InTxRetry(ctx, func(tx pgx.Tx) (err error) {
			out, err = scanRule(tx.QueryRow(ctx, `
			UPDATE alert_rules SET
				name=$3, description=$4, enabled=$5, target_kind=$6, metric=$7,
				comparison=$8, threshold=$9, for_duration_sec=$10,
				clear_duration_sec=$11, severity=$12, selector=$13, kind=$14,
				event_match=$15, clear_match=$16, window_sec=$17, clear_mode=$18,
				updated_at=now()
			WHERE tenant_id=$1 AND id=$2
			RETURNING `+ruleCols,
				r.TenantID, r.ID, r.Name, r.Description, r.Enabled, string(r.TargetKind),
				r.Metric, string(r.Comparison), r.Threshold,
				int(r.ForDuration.Seconds()), int(r.ClearDuration.Seconds()),
				string(r.Severity), sel, string(kind), match, clearMatch, windowSec, clearMode))
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			if err != nil {
				return err
			}
			// In the order of their ids, like everything here that locks more than one alert.
			_, err = tx.Exec(ctx, `
				WITH open AS (
				    SELECT id FROM alerts WHERE rule_id = $1 AND resolved_at IS NULL
				     ORDER BY id FOR UPDATE)
				UPDATE alerts a SET state = 'resolved', resolved_at = clock_timestamp(),
				       ended_because = $2
				  FROM open WHERE a.id = open.id`, r.ID, because)
			return err
		})
		return out, err
	}

	row := s.pool.QueryRow(ctx, `
		INSERT INTO alert_rules (tenant_id, name, description, enabled, target_kind,
			metric, comparison, threshold, for_duration_sec, clear_duration_sec,
			severity, selector, kind, event_match, clear_match, window_sec, clear_mode)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17)
		RETURNING `+ruleCols,
		r.TenantID, r.Name, r.Description, r.Enabled, string(r.TargetKind),
		r.Metric, string(r.Comparison), r.Threshold,
		int(r.ForDuration.Seconds()), int(r.ClearDuration.Seconds()),
		string(r.Severity), sel, string(kind), match, clearMatch, windowSec, clearMode)
	return scanRule(row)
}

// DeleteAlertRule removes a rule and its alerts, and has the routes that announced one of them
// told that it is over.
func (s *Store) DeleteAlertRule(ctx context.Context, tenantID, id int64, last LastWord) error {
	return s.deleteWithAlerts(ctx, "alert_rules", "rule_id", tenantID, id, last)
}

// ---------------------------------------------------------------------------
// Alerts
// ---------------------------------------------------------------------------

const alertCols = `
	a.id, a.tenant_id, a.rule_id, a.device_id, a.if_id, a.fingerprint,
	a.severity, a.state, a.metric, a.value, a.threshold, a.summary,
	a.suppress_reason, a.suppressed_by, a.root_cause_device_id, a.count,
	a.starts_at, a.last_seen_at, a.fired_at, a.resolved_at,
	a.acked_by, a.acked_at, a.actioned, a.enrichment, a.ended_because`

func (s *Store) scanAlert(row pgx.Row) (model.Alert, error) {
	var a model.Alert
	var enr []byte
	err := row.Scan(&a.ID, &a.TenantID, &a.RuleID, &a.DeviceID, &a.IfID, &a.Fingerprint,
		&a.Severity, &a.State, &a.Metric, &a.Value, &a.Threshold, &a.Summary,
		&a.SuppressReason, &a.SuppressedBy, &a.RootCauseDeviceID, &a.Count,
		&a.StartsAt, &a.LastSeenAt, &a.FiredAt, &a.ResolvedAt,
		&a.AckedBy, &a.AckedAt, &a.Actioned, &enr, &a.EndedBecause)
	if err != nil {
		return a, err
	}
	if len(enr) > 0 {
		_ = json.Unmarshal(enr, &a.Enrichment)
	}
	s.maskAlert(&a)
	return a, nil
}

// GetOpenAlertByFingerprint finds the currently open alert for a (rule, target) pair.
func (s *Store) GetOpenAlertByFingerprint(ctx context.Context, tenantID int64, fp string) (model.Alert, error) {
	row := s.pool.QueryRow(ctx,
		`SELECT `+alertCols+` FROM alerts a
		 WHERE a.tenant_id=$1 AND a.fingerprint=$2 AND a.resolved_at IS NULL`,
		tenantID, fp)
	a, err := s.scanAlert(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return a, ErrNotFound
	}
	return a, err
}

// ErrRuleChanged says that a rule has been changed, disabled or deleted since it was read.
var ErrRuleChanged = errors.New("the rule has been changed since it was read")

// InsertAlert creates a new alert row, if its rule is still the one of ruleUpdatedAt and is
// enabled, and returns ErrRuleChanged otherwise.
//
// A cycle works with the rules it read at its start. An alert stored for a rule that has been
// disabled since would never be looked at again, and stay open for ever. See SaveAlertRule.
// It returns ErrNotFound if something that the alert names has been deleted meanwhile.
func (s *Store) InsertAlert(ctx context.Context, a model.Alert, ruleUpdatedAt time.Time) (model.Alert, error) {
	enr, err := json.Marshal(orEmptyAny(a.Enrichment))
	if err != nil {
		return a, err
	}
	err = s.rowHeld(ctx, func(row pgx.Row) (err error) { a, err = s.scanAlert(row); return err }, `
		INSERT INTO alerts (tenant_id, rule_id, device_id, if_id, fingerprint,
			severity, state, metric, value, threshold, summary,
			suppress_reason, suppressed_by, root_cause_device_id,
			starts_at, last_seen_at, fired_at, enrichment, firing_since)
		SELECT $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,
		       CASE WHEN $7 = 'firing' THEN now() END
		  FROM alert_rules r
		 WHERE r.id = $2 AND r.tenant_id = $1 AND r.enabled AND r.updated_at = $19
		   FOR SHARE OF r
		RETURNING `+strings.ReplaceAll(alertCols, "a.", ""),
		a.TenantID, a.RuleID, a.DeviceID, a.IfID, a.Fingerprint,
		string(a.Severity), string(a.State), a.Metric, a.Value, a.Threshold, a.Summary,
		string(a.SuppressReason), a.SuppressedBy, a.RootCauseDeviceID,
		a.StartsAt, a.LastSeenAt, a.FiredAt, enr, ruleUpdatedAt)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		err = ErrRuleChanged
	case refersToNothing(err):
		err = ErrNotFound
	}
	return a, err
}

// refersToNothing says that a row was refused because something it refers to is not there, or
// no longer.
func refersToNothing(err error) bool {
	var pe *pgconn.PgError
	return errors.As(err, &pe) && pe.Code == "23503"
}

// RefreshAlert records a repeat breach: it bumps the counter and the last-seen time
// rather than creating another row. Deduplication is therefore structural.
//
// The caller decided on the new state from the alert as it read it. If the alert has been
// closed or acknowledged since, that was somebody's decision and not to be overwritten:
// nothing is changed and ErrNotFound returned, and the next cycle starts from what is there.
// An acknowledgement lasts as long as the alert, also while that is withheld.
// The same if a device or an alert that this one is blamed on has been deleted.
func (s *Store) RefreshAlert(ctx context.Context, id int64, value float64, state model.AlertState, reason model.SuppressReason, suppressedBy *int64, rootCause *int64) error {
	tag, err := s.execHeld(ctx, `
		UPDATE alerts SET
			count           = count + 1,
			last_seen_at    = now(),
			value           = $2,
			state           = $3,
			suppress_reason = $4,
			suppressed_by   = $5,
			root_cause_device_id = $6,
			fired_at        = CASE WHEN $3 = 'firing' AND fired_at IS NULL
			                       THEN now() ELSE fired_at END,
			firing_since    = CASE WHEN $3 = 'firing' AND state <> 'firing'
			                       THEN now() ELSE firing_since END
		WHERE id = $1 AND resolved_at IS NULL
		  AND NOT ((state = 'acknowledged' OR acked_at IS NOT NULL) AND $3 IN ('pending', 'firing'))`,
		id, value, string(state), string(reason), suppressedBy, rootCause)
	if refersToNothing(err) || err == nil && tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return err
}

// ResolveAlert closes an alert, and returns ErrNotFound if it is not open any more. Then
// somebody else has closed it, and telling others about it is not for the caller to do.
func (s *Store) ResolveAlert(ctx context.Context, id int64) error { return s.EndAlert(ctx, id, "") }

// EndAlert is ResolveAlert for an alert that ends although nobody has seen its condition end.
// because is a sentence that says why, for whoever reads "resolved" and wonders.
func (s *Store) EndAlert(ctx context.Context, id int64, because string) error {
	tag, err := s.execHeld(ctx, `
		UPDATE alerts SET state='resolved', resolved_at=now(), ended_because=$2
		WHERE id=$1 AND resolved_at IS NULL`, id, because)
	if err == nil && tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return err
}

// ForgetAlert removes an alert whose condition did not last as long as its rule demands. Nobody
// was to hear of it, and a value that touches the limit now and then would otherwise leave a
// row each time in a table that is kept for ever. It returns ErrNotFound for one that somebody
// has heard of all the same, or has acknowledged, or that an incident accounts for: that one is
// to be resolved.
func (s *Store) ForgetAlert(ctx context.Context, id int64) error {
	tag, err := s.execHeld(ctx, `
		DELETE FROM alerts a
		 WHERE id = $1 AND resolved_at IS NULL AND fired_at IS NULL AND acked_at IS NULL AND incident_id IS NULL
		   AND NOT EXISTS (SELECT 1 FROM notify_outbox o WHERE o.alert_id = a.id)`, id)
	if err == nil && tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return err
}

// explained are the parts of an alert's enrichment that say why it is withheld.
const explained = `ARRAY['suppressed_because', 'explanation', 'root_cause_device', 'collector_scope_evidence']`

// ExplainAlert replaces what an alert says about why it is withheld, which is nothing if it is
// not any more.
func (s *Store) ExplainAlert(ctx context.Context, id int64, why map[string]any) error {
	b, err := json.Marshal(orEmptyAny(why))
	if err != nil {
		return err
	}
	_, err = s.execHeld(ctx, `UPDATE alerts SET enrichment = (enrichment - `+explained+`) || $2::jsonb WHERE id = $1`, id, b)
	return err
}

// ResolveAlertsOfDisabledRules closes the alerts that are open although their rule is
// disabled, and returns how many. Nothing evaluates such a rule, so nothing else ever would.
//
// Disabling a rule closes its alerts, so there should be none. They are left by a version from
// before that was one transaction, which can be at work beside this one during an upgrade, and
// by a rule that was disabled in the database itself.
func (s *Store) ResolveAlertsOfDisabledRules(ctx context.Context, tenantID int64) (int64, error) {
	tag, err := s.execHeld(ctx, `
		WITH left_over AS (
		    SELECT a.id FROM alerts a JOIN alert_rules r ON r.id = a.rule_id AND NOT r.enabled
		     WHERE a.tenant_id = $1 AND a.resolved_at IS NULL
		     ORDER BY a.id FOR UPDATE OF a)
		UPDATE alerts a SET state = 'resolved', resolved_at = now(), ended_because = 'Its rule is disabled.'
		  FROM left_over WHERE a.id = left_over.id`, tenantID)
	return tag.RowsAffected(), err
}

// AckAlert acknowledges an alert and marks it as actioned, feeding the alert-quality
// loop that identifies rules whose output nobody ever acts on.
func (s *Store) AckAlert(ctx context.Context, tenantID, id int64, who string) error {
	tag, err := s.pool.Exec(ctx, `
		UPDATE alerts SET state='acknowledged', acked_by=$3, acked_at=now(), actioned=TRUE
		WHERE tenant_id=$1 AND id=$2 AND resolved_at IS NULL`, tenantID, id, who)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// SetAlertActioned explicitly records whether an alert was worth acting on.
func (s *Store) SetAlertActioned(ctx context.Context, tenantID, id int64, actioned bool) error {
	tag, err := s.pool.Exec(ctx,
		`UPDATE alerts SET actioned=$3 WHERE tenant_id=$1 AND id=$2`, tenantID, id, actioned)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// AlertFilter narrows an alert listing.
type AlertFilter struct {
	// State is "open" (the default: not yet resolved), "resolved", "all", or a
	// concrete state such as "firing" or "acknowledged".
	State    string
	Severity string
	DeviceID *int64
	RuleID   *int64
	// Suppressed selects on suppression. nil returns both; false returns only the
	// alerts that reached a human; true returns only those withheld.
	//
	// Keeping this separate from State matters: "what am I being asked to look at"
	// and "what was withheld on my behalf" are the two questions an operator has, and
	// a single state enum cannot answer both, because a suppressed alert is also
	// open.
	Suppressed *bool
	// IncidentID returns only the alerts filed under one incident -- what the incident
	// actually stands in for, rather than what a suppression reason implies it does.
	IncidentID *int64
	Limit      int
	Offset     int
}

// AlertView is an alert decorated with names for display.
type AlertView struct {
	model.Alert
	DeviceHostname    string `json:"device_hostname"`
	InterfaceName     string `json:"interface_name,omitempty"`
	RootCauseHostname string `json:"root_cause_hostname,omitempty"`
}

// ListAlerts returns decorated alerts plus a total count.
func (s *Store) ListAlerts(ctx context.Context, tenantID int64, f AlertFilter) ([]AlertView, int, error) {
	var where []string
	var args []any
	args = append(args, tenantID)
	where = append(where, "a.tenant_id = $1")

	switch f.State {
	case "", "open":
		where = append(where, "a.resolved_at IS NULL")
	case "resolved":
		where = append(where, "a.resolved_at IS NOT NULL")
	case "all":
		// No constraint.
	default:
		args = append(args, f.State)
		where = append(where, fmt.Sprintf("a.state = $%d", len(args)))
	}
	if f.Suppressed != nil {
		if *f.Suppressed {
			where = append(where, "a.suppress_reason <> ''")
		} else {
			where = append(where, "a.suppress_reason = ''")
		}
	}
	if f.Severity != "" {
		args = append(args, f.Severity)
		where = append(where, fmt.Sprintf("a.severity = $%d", len(args)))
	}
	if f.DeviceID != nil {
		args = append(args, *f.DeviceID)
		where = append(where, fmt.Sprintf("a.device_id = $%d", len(args)))
	}
	if f.RuleID != nil {
		args = append(args, *f.RuleID)
		where = append(where, fmt.Sprintf("a.rule_id = $%d", len(args)))
	}
	if f.IncidentID != nil {
		args = append(args, *f.IncidentID)
		where = append(where, fmt.Sprintf("a.incident_id = $%d", len(args)))
	}
	clause := strings.Join(where, " AND ")

	var total int
	if err := s.pool.QueryRow(ctx,
		`SELECT count(*) FROM alerts a WHERE `+clause, args...).Scan(&total); err != nil {
		return nil, 0, err
	}

	limit := f.Limit
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	args = append(args, limit, f.Offset)

	q := fmt.Sprintf(`
		SELECT %s, d.hostname, COALESCE(i.name,''), r.name, COALESCE(rc.hostname,'')
		FROM alerts a
		JOIN devices d ON d.id = a.device_id
		JOIN alert_rules r ON r.id = a.rule_id
		LEFT JOIN interfaces i ON i.id = a.if_id
		LEFT JOIN devices rc ON rc.id = a.root_cause_device_id
		WHERE %s
		ORDER BY
			CASE a.severity WHEN 'critical' THEN 5 WHEN 'major' THEN 4
			                WHEN 'minor' THEN 3 WHEN 'warning' THEN 2 ELSE 1 END DESC,
			a.last_seen_at DESC
		LIMIT $%d OFFSET $%d`, alertCols, clause, len(args)-1, len(args))

	rows, err := s.pool.Query(ctx, q, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	var out []AlertView
	for rows.Next() {
		var v AlertView
		var enr []byte
		err := rows.Scan(&v.ID, &v.TenantID, &v.RuleID, &v.DeviceID, &v.IfID,
			&v.Fingerprint, &v.Severity, &v.State, &v.Metric, &v.Value, &v.Threshold,
			&v.Summary, &v.SuppressReason, &v.SuppressedBy, &v.RootCauseDeviceID,
			&v.Count, &v.StartsAt, &v.LastSeenAt, &v.FiredAt, &v.ResolvedAt,
			&v.AckedBy, &v.AckedAt, &v.Actioned, &enr, &v.EndedBecause,
			&v.DeviceHostname, &v.InterfaceName, &v.RuleName, &v.RootCauseHostname)
		if err != nil {
			return nil, 0, err
		}
		if len(enr) > 0 {
			_ = json.Unmarshal(enr, &v.Enrichment)
		}
		s.maskAlert(&v.Alert)
		out = append(out, v)
	}
	return out, total, rows.Err()
}

// NoiseStats quantifies how much alert noise suppression removed. This is the number
// the product is sold on, so it is computed from stored state, not estimated.
type NoiseStats struct {
	WindowHours     int     `json:"window_hours"`
	RawAlerts       int     `json:"raw_alerts"`
	Notified        int     `json:"notified"`
	Suppressed      int     `json:"suppressed"`
	SuppressionRate float64 `json:"suppression_rate"`
	Actioned        int     `json:"actioned"`
	NeverActioned   int     `json:"never_actioned"`
}

// NoiseStatsFor computes suppression effectiveness over a window.
func (s *Store) NoiseStatsFor(ctx context.Context, tenantID int64, window time.Duration) (NoiseStats, error) {
	st := NoiseStats{WindowHours: int(window.Hours())}
	err := s.pool.QueryRow(ctx, `
		SELECT count(*),
		       count(*) FILTER (WHERE fired_at IS NOT NULL),
		       count(*) FILTER (WHERE suppress_reason <> ''),
		       count(*) FILTER (WHERE actioned IS TRUE),
		       count(*) FILTER (WHERE actioned IS NOT TRUE AND fired_at IS NOT NULL)
		FROM alerts
		WHERE tenant_id = $1 AND starts_at > now() - $2::interval`,
		tenantID, window.String()).
		Scan(&st.RawAlerts, &st.Notified, &st.Suppressed, &st.Actioned, &st.NeverActioned)
	if err != nil {
		return st, err
	}
	if st.RawAlerts > 0 {
		st.SuppressionRate = float64(st.Suppressed) / float64(st.RawAlerts)
	}
	return st, nil
}

// RuleQuality reports, per rule, how often its alerts were actually acted upon.
// Rules with many alerts and no actions are noise and should be retuned or retired —
// the feedback loop no incumbent ships (strategy Gap 3).
type RuleQuality struct {
	RuleID         int64   `json:"rule_id"`
	RuleName       string  `json:"rule_name"`
	Fired          int     `json:"fired"`
	Actioned       int     `json:"actioned"`
	ActionRate     float64 `json:"action_rate"`
	Recommendation string  `json:"recommendation"`
}

// RuleQualityReport ranks rules by how much noise they produce.
func (s *Store) RuleQualityReport(ctx context.Context, tenantID int64, window time.Duration) ([]RuleQuality, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT r.id, r.name,
		       count(a.id) FILTER (WHERE a.fired_at IS NOT NULL) AS fired,
		       count(a.id) FILTER (WHERE a.actioned IS TRUE)     AS actioned
		FROM alert_rules r
		LEFT JOIN alerts a ON a.rule_id = r.id
		     AND a.starts_at > now() - $2::interval
		WHERE r.tenant_id = $1
		GROUP BY r.id, r.name
		ORDER BY fired DESC`, tenantID, window.String())
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []RuleQuality
	for rows.Next() {
		var q RuleQuality
		if err := rows.Scan(&q.RuleID, &q.RuleName, &q.Fired, &q.Actioned); err != nil {
			return nil, err
		}
		if q.Fired > 0 {
			q.ActionRate = float64(q.Actioned) / float64(q.Fired)
		}
		switch {
		case q.Fired == 0:
			q.Recommendation = "no alerts in window — nothing to judge"
		case q.Fired >= 20 && q.ActionRate == 0:
			q.Recommendation = "high volume, never actioned — strong candidate to retire or raise the threshold"
		case q.Fired >= 10 && q.ActionRate < 0.1:
			q.Recommendation = "mostly ignored — consider raising the threshold or lengthening the for-duration"
		case q.ActionRate > 0.5:
			q.Recommendation = "healthy signal"
		default:
			q.Recommendation = "acceptable"
		}
		out = append(out, q)
	}
	return out, rows.Err()
}

// ---------------------------------------------------------------------------
func orEmptyAny(m map[string]any) map[string]any {
	if m == nil {
		return map[string]any{}
	}
	return m
}
