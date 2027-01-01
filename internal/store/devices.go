package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/pratapdalai/vantage-nms/internal/model"
)

// ErrNotFound is returned when a requested row does not exist.
var ErrNotFound = errors.New("not found")

// ErrConflict is returned when a write was conditional on a row still being as the caller
// read it, and somebody else has changed it since.
var ErrConflict = errors.New("changed by somebody else")

const deviceCols = `
	id, tenant_id, site_id, collector_id, credential_id,
	hostname, mgmt_ip, platform, vendor, model, os_version, serial_number,
	sys_object_id, sys_descr, sys_name, sys_location,
	role, status, poll_interval_sec, monitored,
	first_seen, last_seen, last_polled, last_changed, labels`

func scanDevice(row pgx.Row) (model.Device, error) {
	var d model.Device
	var labels []byte
	err := row.Scan(
		&d.ID, &d.TenantID, &d.SiteID, &d.CollectorID, &d.CredentialID,
		&d.Hostname, &d.MgmtIP, &d.Platform, &d.Vendor, &d.Model, &d.OSVersion,
		&d.SerialNumber, &d.SysObjectID, &d.SysDescr, &d.SysName, &d.SysLocation,
		&d.Role, &d.Status, &d.PollIntervalSec, &d.Monitored,
		&d.FirstSeen, &d.LastSeen, &d.LastPolled, &d.LastChanged, &labels,
	)
	if err != nil {
		return d, err
	}
	if len(labels) > 0 {
		_ = json.Unmarshal(labels, &d.Labels)
	}
	return d, nil
}

// UpsertDevice inserts or updates a device keyed on (tenant, management IP).
//
// Discovery calls this repeatedly; identity fields are only overwritten when the new
// value is non-empty, so a later cheap probe cannot erase what a richer probe learned.
func (s *Store) UpsertDevice(ctx context.Context, d model.Device) (model.Device, error) {
	labels, err := json.Marshal(orEmptyMap(d.Labels))
	if err != nil {
		return model.Device{}, err
	}
	if d.PollIntervalSec <= 0 {
		d.PollIntervalSec = 60
	}
	if d.Role == "" {
		d.Role = model.RoleUnknown
	}
	if d.Status == "" {
		d.Status = model.StatusUnknown
	}
	if d.Platform == "" {
		d.Platform = "generic"
	}

	row := s.pool.QueryRow(ctx, `
		INSERT INTO devices (
			tenant_id, site_id, collector_id, credential_id, hostname, mgmt_ip,
			platform, vendor, model, os_version, serial_number,
			sys_object_id, sys_descr, sys_name, sys_location,
			role, status, poll_interval_sec, monitored, labels)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20)
		ON CONFLICT (tenant_id, mgmt_ip) DO UPDATE SET
			hostname      = COALESCE(NULLIF(EXCLUDED.hostname, ''), devices.hostname),
			platform      = CASE WHEN EXCLUDED.platform = 'generic'
			                     THEN devices.platform ELSE EXCLUDED.platform END,
			vendor        = COALESCE(NULLIF(EXCLUDED.vendor, ''), devices.vendor),
			model         = COALESCE(NULLIF(EXCLUDED.model, ''), devices.model),
			os_version    = COALESCE(NULLIF(EXCLUDED.os_version, ''), devices.os_version),
			serial_number = COALESCE(NULLIF(EXCLUDED.serial_number, ''), devices.serial_number),
			sys_object_id = COALESCE(NULLIF(EXCLUDED.sys_object_id, ''), devices.sys_object_id),
			sys_descr     = COALESCE(NULLIF(EXCLUDED.sys_descr, ''), devices.sys_descr),
			sys_name      = COALESCE(NULLIF(EXCLUDED.sys_name, ''), devices.sys_name),
			sys_location  = COALESCE(NULLIF(EXCLUDED.sys_location, ''), devices.sys_location),
			site_id       = COALESCE(EXCLUDED.site_id, devices.site_id),
			credential_id = COALESCE(EXCLUDED.credential_id, devices.credential_id),
			collector_id  = COALESCE(EXCLUDED.collector_id, devices.collector_id),
			role          = CASE WHEN EXCLUDED.role = 'unknown'
			                     THEN devices.role ELSE EXCLUDED.role END,
			last_seen     = now()
		RETURNING `+deviceCols,
		d.TenantID, d.SiteID, d.CollectorID, d.CredentialID, d.Hostname, d.MgmtIP,
		d.Platform, d.Vendor, d.Model, d.OSVersion, d.SerialNumber,
		d.SysObjectID, d.SysDescr, d.SysName, d.SysLocation,
		string(d.Role), string(d.Status), d.PollIntervalSec, d.Monitored, labels,
	)
	return scanDevice(row)
}

// GetDevice fetches one device by id.
func (s *Store) GetDevice(ctx context.Context, tenantID, id int64) (model.Device, error) {
	row := s.pool.QueryRow(ctx,
		`SELECT `+deviceCols+` FROM devices WHERE tenant_id=$1 AND id=$2`, tenantID, id)
	d, err := scanDevice(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return d, ErrNotFound
	}
	return d, err
}

// GetDeviceByIP fetches one device by management address.
func (s *Store) GetDeviceByIP(ctx context.Context, tenantID int64, ip netip.Addr) (model.Device, error) {
	row := s.pool.QueryRow(ctx,
		`SELECT `+deviceCols+` FROM devices WHERE tenant_id=$1 AND mgmt_ip=$2`, tenantID, ip)
	d, err := scanDevice(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return d, ErrNotFound
	}
	return d, err
}

// DeviceFilter narrows a device listing.
type DeviceFilter struct {
	SiteID    *int64
	Platform  string
	Role      string
	Status    string
	Search    string
	Monitored *bool
	Limit     int
	Offset    int
}

// Page sizes for ListDevices. These bound one HTTP response; they are deliberately not
// a bound on how many devices the product can carry, which is what EachDevice is for.
const (
	DefaultDevicePage = 200
	MaxDevicePage     = 1000
)

// deviceWalkBatch is how many rows EachDevice fetches per round-trip. Large enough that
// a big estate costs few queries, small enough that one batch is not a memory event.
const deviceWalkBatch = 2000

// EachDevice calls fn once for every device of a tenant.
//
// This exists because a dependency tree, a link index and an alert evaluation are not
// page-shaped: each is wrong if it sees only part of the estate. They all used to call
// ListDevices with a limit of 1000 and take what came back, so past a thousand devices
// the topology silently truncated, everything beyond it became a parentless root with
// no suppression, and -- worst -- the alerting engine simply never evaluated those
// devices at all. Nothing reported a problem, because from the caller's side a short
// page and a small estate look identical.
//
// It walks by primary key rather than by OFFSET. Discovery inserts devices while these
// walks run, and OFFSET combined with an ORDER BY on a mutable column skips rows
// whenever an earlier row shifts under the cursor; ordering by id means a row either
// has an id the walk has already passed or one it has not, so none is visited twice or
// missed. Devices created mid-walk may or may not be seen, which is correct: the next
// rebuild covers them.
//
// fn must not retain the whole set unless it needs it -- callers that want only a
// couple of fields should copy those out and let the rest go.
func (s *Store) EachDevice(ctx context.Context, tenantID int64, fn func(model.Device) error) error {
	var lastID int64
	for {
		rows, err := s.pool.Query(ctx, `
			SELECT `+deviceCols+` FROM devices
			WHERE tenant_id = $1 AND id > $2
			ORDER BY id
			LIMIT $3`, tenantID, lastID, deviceWalkBatch)
		if err != nil {
			return err
		}

		n := 0
		// Collect the batch before calling fn: fn may itself query, and holding rows
		// open across that would occupy a pooled connection for the whole walk.
		batch := make([]model.Device, 0, deviceWalkBatch)
		for rows.Next() {
			d, err := scanDevice(rows)
			if err != nil {
				rows.Close()
				return err
			}
			batch = append(batch, d)
			n++
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return err
		}
		rows.Close()

		for i := range batch {
			if batch[i].ID > lastID {
				lastID = batch[i].ID
			}
			if err := fn(batch[i]); err != nil {
				return err
			}
		}
		if n < deviceWalkBatch {
			return nil
		}
	}
}

// ListDevices returns devices matching the filter, plus the total match count.
func (s *Store) ListDevices(ctx context.Context, tenantID int64, f DeviceFilter) ([]model.Device, int, error) {
	var where []string
	var args []any
	add := func(clause string, v any) {
		args = append(args, v)
		where = append(where, fmt.Sprintf(clause, len(args)))
	}
	args = append(args, tenantID)
	where = append(where, "tenant_id = $1")

	if f.SiteID != nil {
		add("site_id = $%d", *f.SiteID)
	}
	if f.Platform != "" {
		add("platform = $%d", f.Platform)
	}
	if f.Role != "" {
		add("role = $%d", f.Role)
	}
	if f.Status != "" {
		add("status = $%d", f.Status)
	}
	if f.Monitored != nil {
		add("monitored = $%d", *f.Monitored)
	}
	if f.Search != "" {
		args = append(args, f.Search)
		where = append(where, fmt.Sprintf(
			"(hostname ILIKE '%%' || $%d || '%%' OR host(mgmt_ip) ILIKE '%%' || $%d || '%%')",
			len(args), len(args)))
	}

	clause := strings.Join(where, " AND ")

	var total int
	if err := s.pool.QueryRow(ctx,
		`SELECT count(*) FROM devices WHERE `+clause, args...).Scan(&total); err != nil {
		return nil, 0, err
	}

	// Clamp, never silently shrink. This used to turn any limit above the maximum into
	// 200 -- so a caller asking for 5000 got 200 rows beside a total reporting tens of
	// thousands, and read it as "that is all there is". A request for more than the
	// page maximum is answered with the maximum.
	limit := f.Limit
	switch {
	case limit <= 0:
		limit = DefaultDevicePage
	case limit > MaxDevicePage:
		limit = MaxDevicePage
	}
	args = append(args, limit, f.Offset)
	q := fmt.Sprintf(`SELECT %s FROM devices WHERE %s
		ORDER BY hostname, mgmt_ip LIMIT $%d OFFSET $%d`,
		deviceCols, clause, len(args)-1, len(args))

	rows, err := s.pool.Query(ctx, q, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	var out []model.Device
	for rows.Next() {
		d, err := scanDevice(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, d)
	}
	return out, total, rows.Err()
}

// ListPollableDevices returns monitored devices whose poll interval has elapsed. With a
// node, only its share of them.
//
// The servers that poll divide the devices without talking to each other: each device goes to
// the server whose name makes the highest hash with it. All of them come to the same answer,
// and one that comes or goes moves only the devices it takes or leaves. The name is used and
// not the id, so that a server keeps its devices, and with them the last counters it read,
// over a restart.
func (s *Store) ListPollableDevices(ctx context.Context, limit int, node string) ([]model.Device, error) {
	rows, err := s.pool.Query(ctx, `
		WITH alive AS (
			SELECT id, polling_off_until > now() AS off,
			       hashtextextended(CASE WHEN count(*) OVER (PARTITION BY name) = 1 THEN name ELSE id END, 0) AS key
			  FROM cluster_nodes WHERE `+nodeAlive+` AND 'poller' = ANY(roles)
		), pollers AS (
			SELECT id, key FROM alive
			 WHERE off IS NOT TRUE OR NOT EXISTS (SELECT 1 FROM alive WHERE off IS NOT TRUE)
		)
		SELECT `+deviceCols+` FROM devices
		WHERE ($2 = '' OR $2 = (SELECT p.id FROM pollers p
		                         ORDER BY hashint8extended(devices.id, p.key) DESC, p.id LIMIT 1))
		  AND monitored
		  AND status <> 'maintenance'
		  AND (last_polled IS NULL
		       OR last_polled < now() - make_interval(secs => poll_interval_sec))
		ORDER BY last_polled NULLS FIRST
		LIMIT $1`, limit, node)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []model.Device
	for rows.Next() {
		d, err := scanDevice(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// RecentlySeenDevices returns a few devices that some server has seen a moment ago, chosen at
// random, for a server that wants to know whether it sees anything at all.
func (s *Store) RecentlySeenDevices(ctx context.Context, except []int64, limit int) ([]model.Device, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT `+deviceCols+` FROM devices
		 WHERE monitored AND status IN ('up', 'degraded') AND id <> ALL($1::bigint[])
		   AND last_seen > now() - GREATEST(interval '5 minutes', make_interval(secs => 3 * poll_interval_sec))
		 ORDER BY random() LIMIT $2`, except, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []model.Device
	for rows.Next() {
		d, err := scanDevice(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// MarkPolled records a completed poll cycle and the resulting status.
//
// Down and unreachable are the same to a poll. Which of the two it is, is for the evaluation to
// find out, see MarkUnreachable, and is not a change of the device's.
func (s *Store) MarkPolled(ctx context.Context, deviceID int64, status model.DeviceStatus) error {
	_, err := s.pool.Exec(ctx, `
		UPDATE devices SET
			last_polled  = now(),
			last_seen    = CASE WHEN $2 IN ('up','degraded') THEN now() ELSE last_seen END,
			last_changed = CASE WHEN status = $2 OR status IN ('down','unreachable') AND $2 IN ('down','unreachable')
			                    THEN last_changed ELSE now() END,
			status       = $2
		WHERE id = $1`, deviceID, string(status))
	return err
}

// MarkUnreachable notes that a device which is down cannot be reached because of something
// upstream of it. It says nothing if the device is not down any more: the caller knows it from
// a moment ago, and the poller may have found it answering since. Nor is it a poll, so the
// device is asked again when it was due anyway.
func (s *Store) MarkUnreachable(ctx context.Context, deviceID int64) error {
	_, err := s.execHeld(ctx, `UPDATE devices SET status = 'unreachable' WHERE id = $1 AND status = 'down'`, deviceID)
	return err
}

// UpdateDeviceFields applies a partial update from the API.
func (s *Store) UpdateDeviceFields(ctx context.Context, tenantID, id int64, fields map[string]any) error {
	allowed := map[string]bool{
		"hostname": true, "site_id": true, "role": true, "monitored": true,
		"poll_interval_sec": true, "credential_id": true, "collector_id": true,
		"status": true,
	}
	var sets []string
	var args []any
	args = append(args, tenantID, id)
	for k, v := range fields {
		if !allowed[k] {
			return fmt.Errorf("field %q is not updatable", k)
		}
		args = append(args, v)
		sets = append(sets, fmt.Sprintf("%s = $%d", k, len(args)))
	}
	if len(sets) == 0 {
		return nil
	}
	tag, err := s.pool.Exec(ctx, fmt.Sprintf(
		`UPDATE devices SET %s WHERE tenant_id=$1 AND id=$2`,
		strings.Join(sets, ", ")), args...)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// DeleteDevice removes a device and everything hanging off it, and has the routes that
// announced one of its alerts told that it is over. Incidents blamed on it end with it; they
// stay in the table, so store.UntoldEndings finds who is to be told.
func (s *Store) DeleteDevice(ctx context.Context, tenantID, id int64, last LastWord) error {
	return s.deleteWithAlerts(ctx, "devices", "device_id", tenantID, id, last)
}

// DeviceCounts is a status rollup for the dashboard.
type DeviceCounts struct {
	Total       int `json:"total"`
	Up          int `json:"up"`
	Down        int `json:"down"`
	Degraded    int `json:"degraded"`
	Unreachable int `json:"unreachable"`
	Unknown     int `json:"unknown"`
	Maintenance int `json:"maintenance"`
}

// CountDevicesByStatus returns the status rollup.
func (s *Store) CountDevicesByStatus(ctx context.Context, tenantID int64) (DeviceCounts, error) {
	var c DeviceCounts
	rows, err := s.pool.Query(ctx,
		`SELECT status, count(*) FROM devices WHERE tenant_id=$1 GROUP BY status`, tenantID)
	if err != nil {
		return c, err
	}
	defer rows.Close()
	for rows.Next() {
		var st string
		var n int
		if err := rows.Scan(&st, &n); err != nil {
			return c, err
		}
		c.Total += n
		switch model.DeviceStatus(st) {
		case model.StatusUp:
			c.Up = n
		case model.StatusDown:
			c.Down = n
		case model.StatusDegraded:
			c.Degraded = n
		case model.StatusUnreachable:
			c.Unreachable = n
		case model.StatusMaintenance:
			c.Maintenance = n
		default:
			c.Unknown = n
		}
	}
	return c, rows.Err()
}

// TouchCredentialUse records per-use credential access for the audit trail.
func (s *Store) TouchCredentialUse(ctx context.Context, credID int64) error {
	_, err := s.pool.Exec(ctx,
		`UPDATE credentials SET last_used_at = now() WHERE id = $1`, credID)
	return err
}

func orEmptyMap(m map[string]string) map[string]string {
	if m == nil {
		return map[string]string{}
	}
	return m
}
