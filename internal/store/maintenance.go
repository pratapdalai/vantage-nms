package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/pratapdalai/vantage-nms/internal/model"
)

const maintenanceColumns = `id, tenant_id, name, selector, starts_at, ends_at, created_by`

func scanMaintenance(row pgx.Row) (model.MaintenanceWindow, error) {
	var m model.MaintenanceWindow
	var sel []byte
	if err := row.Scan(&m.ID, &m.TenantID, &m.Name, &sel,
		&m.StartsAt, &m.EndsAt, &m.CreatedBy); err != nil {
		return m, err
	}
	if len(sel) > 0 {
		// A selector that will not parse must not read as "matches everything", which
		// is what an empty Selector means. Reporting the row as broken is the only
		// safe failure here: silently widening a suppression scope is the one outcome
		// an operator could not detect.
		if err := json.Unmarshal(sel, &m.Selector); err != nil {
			return m, fmt.Errorf("maintenance window %d has an unreadable selector: %w", m.ID, err)
		}
	}
	return m, nil
}

// ListActiveMaintenance returns windows covering now. It is the engine's hot path and
// stays a call of its own rather than a filter the caller has to spell correctly.
func (s *Store) ListActiveMaintenance(ctx context.Context, tenantID int64) ([]model.MaintenanceWindow, error) {
	out, _, err := s.ListMaintenance(ctx, tenantID, MaintenanceFilter{State: "active"})
	return out, err
}

// MaintenanceFilter selects which windows to list.
type MaintenanceFilter struct {
	// State is "active" (covering now), "scheduled" (not started), "past" (ended), or
	// "all" (the default).
	State string
	Limit int
}

// ListMaintenance returns a tenant's windows. Active first, then soonest-starting, then
// most recently ended -- which is the order an operator reads them in: what is silent
// now, what is about to be, and what was.
func (s *Store) ListMaintenance(ctx context.Context, tenantID int64, f MaintenanceFilter) ([]model.MaintenanceWindow, int, error) {
	where := []string{"tenant_id = $1"}
	switch f.State {
	case "", "all":
		// No constraint.
	case "active":
		where = append(where, "starts_at <= now() AND ends_at > now()")
	case "scheduled":
		where = append(where, "starts_at > now()")
	case "past":
		where = append(where, "ends_at <= now()")
	default:
		return nil, 0, fmt.Errorf("unknown maintenance state %q", f.State)
	}
	clause := strings.Join(where, " AND ")

	var total int
	if err := s.pool.QueryRow(ctx,
		`SELECT count(*) FROM maintenance_windows WHERE `+clause, tenantID).Scan(&total); err != nil {
		return nil, 0, err
	}

	limit := f.Limit
	if limit <= 0 || limit > 500 {
		limit = 200
	}

	rows, err := s.pool.Query(ctx,
		`SELECT `+maintenanceColumns+` FROM maintenance_windows WHERE `+clause+`
		 ORDER BY (starts_at <= now() AND ends_at > now()) DESC,
		          starts_at > now() DESC,
		          starts_at ASC
		 LIMIT $2`, tenantID, limit)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	var out []model.MaintenanceWindow
	for rows.Next() {
		m, err := scanMaintenance(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, m)
	}
	return out, total, rows.Err()
}

// GetMaintenance returns one window by id, scoped to the tenant.
func (s *Store) GetMaintenance(ctx context.Context, tenantID, id int64) (model.MaintenanceWindow, error) {
	m, err := scanMaintenance(s.pool.QueryRow(ctx,
		`SELECT `+maintenanceColumns+` FROM maintenance_windows
		 WHERE tenant_id = $1 AND id = $2`, tenantID, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return m, ErrNotFound
	}
	return m, err
}

// CreateMaintenance adds a suppression window.
func (s *Store) CreateMaintenance(ctx context.Context, m model.MaintenanceWindow) (model.MaintenanceWindow, error) {
	sel, err := json.Marshal(m.Selector)
	if err != nil {
		return m, err
	}
	err = s.pool.QueryRow(ctx, `
		INSERT INTO maintenance_windows (tenant_id, name, selector, starts_at, ends_at, created_by)
		VALUES ($1,$2,$3,$4,$5,$6) RETURNING id`,
		m.TenantID, m.Name, sel, m.StartsAt, m.EndsAt, m.CreatedBy).Scan(&m.ID)
	return m, err
}

// UpdateMaintenance replaces a window's name, scope and times.
//
// A window that has already ended is left alone: rewriting it would change the record
// of what was silenced and when, which is the one thing an after-the-fact reader of an
// incident needs to be able to trust. Shortening a running window is allowed and is how
// "end it now" is expressed.
func (s *Store) UpdateMaintenance(ctx context.Context, m model.MaintenanceWindow) (model.MaintenanceWindow, error) {
	sel, err := json.Marshal(m.Selector)
	if err != nil {
		return m, err
	}
	tag, err := s.pool.Exec(ctx, `
		UPDATE maintenance_windows
		SET name = $3, selector = $4, starts_at = $5, ends_at = $6
		WHERE tenant_id = $1 AND id = $2 AND ends_at > now()`,
		m.TenantID, m.ID, m.Name, sel, m.StartsAt, m.EndsAt)
	if err != nil {
		return m, err
	}
	if tag.RowsAffected() == 0 {
		// Either it is not there, or it has already ended. Both are "there is nothing
		// here you can still change".
		return m, ErrNotFound
	}
	return m, nil
}

// EndMaintenanceNow closes a running window immediately, which is the action an
// operator actually wants when the work finished early: monitoring should resume, but
// the record that the window existed, and for how long, must survive.
func (s *Store) EndMaintenanceNow(ctx context.Context, tenantID, id int64) (model.MaintenanceWindow, error) {
	m, err := scanMaintenance(s.pool.QueryRow(ctx, `
		UPDATE maintenance_windows SET ends_at = now()
		WHERE tenant_id = $1 AND id = $2 AND ends_at > now()
		RETURNING `+maintenanceColumns, tenantID, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return m, ErrNotFound
	}
	return m, err
}

// DeleteMaintenance removes a window outright.
func (s *Store) DeleteMaintenance(ctx context.Context, tenantID, id int64) error {
	tag, err := s.pool.Exec(ctx,
		`DELETE FROM maintenance_windows WHERE tenant_id = $1 AND id = $2`, tenantID, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// MaintenanceCoverage reports which devices a selector currently covers.
//
// It walks the whole estate rather than translating the selector into SQL, so that the
// answer comes from the same code the alerting engine uses. Two implementations of
// "what does this match" would eventually disagree, and the shape of that bug is an
// operator being shown a preview the product then does not honour.
func (s *Store) MaintenanceCoverage(ctx context.Context, tenantID int64, sel model.Selector, sample int) (MaintenanceCoverageResult, error) {
	var res MaintenanceCoverageResult
	if sample <= 0 {
		sample = 25
	}
	err := s.EachDevice(ctx, tenantID, func(d model.Device) error {
		res.Estate++
		if !sel.Matches(d) {
			return nil
		}
		res.Matched++
		if len(res.Devices) < sample {
			res.Devices = append(res.Devices, MaintenanceCoverageDevice{
				ID: d.ID, Hostname: d.Hostname, Role: string(d.Role),
				Platform: d.Platform, Status: string(d.Status),
			})
		}
		return nil
	})
	if err != nil {
		return res, err
	}
	res.MatchesEverything = sel.IsEmpty()
	return res, nil
}

// MaintenanceCoverageResult answers "what will this silence", in the terms an operator
// needs before agreeing to it.
type MaintenanceCoverageResult struct {
	// Matched is the full count; Devices is a sample of them, capped so that a window
	// covering a large estate does not return the inventory.
	Matched           int                         `json:"matched"`
	Estate            int                         `json:"estate"`
	Devices           []MaintenanceCoverageDevice `json:"devices"`
	MatchesEverything bool                        `json:"matches_everything"`
}

// MaintenanceCoverageDevice is the little of a device the preview needs.
type MaintenanceCoverageDevice struct {
	ID       int64  `json:"id"`
	Hostname string `json:"hostname"`
	Role     string `json:"role"`
	Platform string `json:"platform"`
	Status   string `json:"status"`
}
