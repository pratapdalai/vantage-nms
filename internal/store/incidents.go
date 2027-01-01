package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/pratapdalai/vantage-nms/internal/model"
)

// incidentColumns is listed once because four queries read the same row shape and a
// column added to one and not the others is a bug that only shows up in one view.
const incidentColumns = `i.id, i.tenant_id, i.title, i.severity, i.state,
	i.root_cause_device_id, i.root_cause_alert_id, i.alert_count, i.suppressed_count,
	i.starts_at, i.resolved_at, i.enrichment, coalesce(d.hostname, '')`

// incidentFrom carries the join that turns a root-cause id into a name.
const incidentFrom = ` FROM incidents i LEFT JOIN devices d ON d.id = i.root_cause_device_id`

func scanIncident(row pgx.Row) (model.Incident, error) {
	var inc model.Incident
	var enr []byte
	err := row.Scan(&inc.ID, &inc.TenantID, &inc.Title, &inc.Severity, &inc.State,
		&inc.RootCauseDeviceID, &inc.RootCauseAlertID, &inc.AlertCount,
		&inc.SuppressedCount, &inc.StartsAt, &inc.ResolvedAt, &enr,
		&inc.RootCauseHostname)
	if err != nil {
		return inc, err
	}
	if len(enr) > 0 {
		// A malformed enrichment must not hide the incident. The evidence is an
		// explanation, not the thing being reported, so losing it is a degraded view
		// rather than a failed one.
		_ = json.Unmarshal(enr, &inc.Enrichment)
	}
	return inc, nil
}

// IncidentFilter selects which incidents to list.
type IncidentFilter struct {
	// State is "open" (the default), "resolved", or "all".
	State string
	Limit int
}

// ListIncidents returns a tenant's incidents, newest first.
func (s *Store) ListIncidents(ctx context.Context, tenantID int64, f IncidentFilter) ([]model.Incident, int, error) {
	where := []string{"i.tenant_id = $1"}
	switch f.State {
	case "", "open":
		where = append(where, "i.resolved_at IS NULL")
	case "resolved":
		where = append(where, "i.resolved_at IS NOT NULL")
	case "all":
		// No constraint.
	default:
		return nil, 0, fmt.Errorf("unknown incident state %q", f.State)
	}
	clause := strings.Join(where, " AND ")

	var total int
	if err := s.pool.QueryRow(ctx,
		`SELECT count(*)`+incidentFrom+` WHERE `+clause, tenantID).Scan(&total); err != nil {
		return nil, 0, err
	}

	limit := f.Limit
	if limit <= 0 || limit > 500 {
		limit = 100
	}

	rows, err := s.pool.Query(ctx,
		`SELECT `+incidentColumns+incidentFrom+` WHERE `+clause+
			` ORDER BY i.starts_at DESC LIMIT $2`, tenantID, limit)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	var out []model.Incident
	for rows.Next() {
		inc, err := scanIncident(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, inc)
	}
	return out, total, rows.Err()
}

// ListOpenIncidents returns the tenant's unresolved incidents, newest first. It is the
// hot path the UI banner polls, so it stays a call of its own rather than a filter the
// caller has to spell correctly.
func (s *Store) ListOpenIncidents(ctx context.Context, tenantID int64) ([]model.Incident, error) {
	out, _, err := s.ListIncidents(ctx, tenantID, IncidentFilter{State: "open"})
	return out, err
}

// GetIncident returns one incident by id, scoped to the tenant.
func (s *Store) GetIncident(ctx context.Context, tenantID, id int64) (model.Incident, error) {
	inc, err := scanIncident(s.pool.QueryRow(ctx,
		`SELECT `+incidentColumns+incidentFrom+` WHERE i.tenant_id = $1 AND i.id = $2`,
		tenantID, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return inc, ErrNotFound
	}
	return inc, err
}

// OpenIncidentByTitle returns the open incident with this title, if there is one.
//
// Title is the identity here because the correlating incidents this serves are
// singular per tenant -- there is only ever one "collector has lost sight of the
// estate" in flight -- so a stable title is enough to find it again next cycle without
// a second table to remember the id in.
func (s *Store) OpenIncidentByTitle(ctx context.Context, tenantID int64, title string) (model.Incident, bool, error) {
	inc, err := scanIncident(s.pool.QueryRow(ctx,
		`SELECT `+incidentColumns+incidentFrom+
			` WHERE i.tenant_id = $1 AND i.title = $2 AND i.resolved_at IS NULL
		 ORDER BY i.starts_at DESC LIMIT 1`, tenantID, title))
	if errors.Is(err, pgx.ErrNoRows) {
		return inc, false, nil
	}
	if err != nil {
		return inc, false, err
	}
	return inc, true, nil
}

// IncidentEndedAt returns when the last incident with a title was closed: now if one is open still,
// which is for a caller that is about to close it, and the zero time if there never was one.
func (s *Store) IncidentEndedAt(ctx context.Context, tenantID int64, title string) (time.Time, error) {
	var at *time.Time
	err := s.pool.QueryRow(ctx, `
		SELECT max(COALESCE(resolved_at, now())) FROM incidents WHERE tenant_id = $1 AND title = $2`,
		tenantID, title).Scan(&at)
	if err != nil || at == nil {
		return time.Time{}, err
	}
	return *at, nil
}

// OpenIncident creates an incident, or updates the counts and evidence on the open one
// with the same title. starts_at is left alone on update so the incident keeps the time
// the condition began rather than the time it was last confirmed.
// It reports whether the incident was newly opened, the same way
// ResolveIncidentByTitle reports whether anything was closed, and for the same reason:
// the caller has to be able to act exactly once on a transition. Without it, a caller
// that notifies on an open would notify on every cycle the condition persists, because
// a refresh and an open are indistinguishable in the returned row.
func (s *Store) OpenIncident(ctx context.Context, inc model.Incident) (model.Incident, bool, error) {
	enr, err := json.Marshal(inc.Enrichment)
	if err != nil {
		return inc, false, fmt.Errorf("encode incident evidence: %w", err)
	}
	if inc.Enrichment == nil {
		enr = []byte(`{}`)
	}

	existing, found, err := s.OpenIncidentByTitle(ctx, inc.TenantID, inc.Title)
	if err != nil {
		return inc, false, err
	}
	if found {
		// The evidence is refreshed every cycle on purpose: an operator reading this
		// mid-incident needs the current picture, not the picture at the moment it
		// was first suspected.
		_, err := s.execHeld(ctx, `
			UPDATE incidents
			SET severity = $2, alert_count = $3, suppressed_count = $4, enrichment = $5
			WHERE id = $1`,
			existing.ID, string(inc.Severity), inc.AlertCount, inc.SuppressedCount, enr)
		if err != nil {
			return inc, false, err
		}
		existing.Severity = inc.Severity
		existing.AlertCount = inc.AlertCount
		existing.SuppressedCount = inc.SuppressedCount
		existing.Enrichment = inc.Enrichment
		return existing, false, nil
	}

	err = s.rowHeld(ctx, func(row pgx.Row) error { return row.Scan(&inc.ID, &inc.StartsAt) }, `
		INSERT INTO incidents
			(tenant_id, title, severity, state, root_cause_device_id,
			 alert_count, suppressed_count, enrichment)
		VALUES ($1,$2,$3,'firing',$4,$5,$6,$7)
		RETURNING id, starts_at`,
		inc.TenantID, inc.Title, string(inc.Severity), inc.RootCauseDeviceID,
		inc.AlertCount, inc.SuppressedCount, enr)
	if err != nil {
		return inc, false, err
	}
	inc.State = model.AlertFiring
	return inc, true, nil
}

// ResolveIncidentByTitle closes the open incident with this title, if any. It reports
// whether something was closed, so the caller can log a recovery exactly once.
//
// The alerts' incident_id links are left in place deliberately: a resolved incident
// still has to be able to show what it stood for, which is the whole of its value after
// the fact.
func (s *Store) ResolveIncidentByTitle(ctx context.Context, tenantID int64, title string) (bool, error) {
	tag, err := s.execHeld(ctx, `
		UPDATE incidents SET state = 'resolved', resolved_at = now()
		WHERE tenant_id = $1 AND title = $2 AND resolved_at IS NULL`, tenantID, title)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() > 0, nil
}

// AttachSuppressedToIncident files every currently open alert withheld for this reason
// under the incident, and reports how many it moved.
//
// This is what makes the incident inspectable rather than merely assertive: the view
// can then show the exact alerts it stands in for, instead of re-deriving them from a
// suppression reason and hoping the two agree. It runs after the rules, because the
// incident does not exist until the cycle has seen the whole estate.
func (s *Store) AttachSuppressedToIncident(ctx context.Context, tenantID, incidentID int64, reason model.SuppressReason) (int64, error) {
	tag, err := s.execHeld(ctx, `
		UPDATE alerts SET incident_id = $2
		WHERE tenant_id = $1
		  AND resolved_at IS NULL
		  AND suppress_reason = $3
		  AND incident_id IS DISTINCT FROM $2`, tenantID, incidentID, string(reason))
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}
