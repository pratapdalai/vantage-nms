package store

import (
	"context"
	"errors"
	"net/netip"

	"github.com/jackc/pgx/v5"

	"github.com/pratapdalai/vantage-nms/internal/model"
)

const ifCols = `
	id, device_id, tenant_id, ifindex, name, alias, description,
	iftype, phys_addr, speed_bps, mtu, admin_status, oper_status,
	vrf, monitored, last_changed, updated_at`

func scanInterface(row pgx.Row) (model.Interface, error) {
	var i model.Interface
	err := row.Scan(
		&i.ID, &i.DeviceID, &i.TenantID, &i.IfIndex, &i.Name, &i.Alias, &i.Description,
		&i.IfType, &i.PhysAddr, &i.SpeedBps, &i.MTU, &i.AdminStatus, &i.OperStatus,
		&i.VRF, &i.Monitored, &i.LastChanged, &i.UpdatedAt,
	)
	return i, err
}

// UpsertInterfaces replaces the interface set for a device in one transaction.
//
// It deliberately does not touch interface addresses. It used to: it deleted every
// address and reinserted whatever the caller had set on the Interface. The poller
// calls this on every cycle to refresh operational state and does not collect
// addresses, so each poll silently erased the addressing discovery had found, and the
// table was empty within one interval of any discovery. Path trace could then never
// resolve a start device from an IP, and the address-based device lookups in
// topology.go had nothing to match on.
//
// Addresses are owned by ReplaceInterfaceAddresses and written only by discovery,
// which is the only caller that reads them. They change rarely enough that
// rediscovery is the right refresh point; what is not acceptable is a frequent writer
// that has no addresses to offer deciding there are none.
//
// Returns the stored interfaces keyed by ifIndex so the poller can map metric samples
// to interface ids without a second query.
func (s *Store) UpsertInterfaces(ctx context.Context, deviceID, tenantID int64, ifs []model.Interface) (map[int]model.Interface, error) {
	out := make(map[int]model.Interface, len(ifs))

	err := s.InTx(ctx, func(tx pgx.Tx) error {
		for _, i := range ifs {
			row := tx.QueryRow(ctx, `
				INSERT INTO interfaces (
					device_id, tenant_id, ifindex, name, alias, description,
					iftype, phys_addr, speed_bps, mtu, admin_status, oper_status,
					vrf, monitored, updated_at)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14, now())
				ON CONFLICT (device_id, ifindex) DO UPDATE SET
					name         = EXCLUDED.name,
					alias        = EXCLUDED.alias,
					description  = EXCLUDED.description,
					-- 0 is no type. It means that this column was lost on the way, and
					-- a port does not stop being a real one because of that.
					iftype       = CASE WHEN EXCLUDED.iftype = 0 THEN interfaces.iftype ELSE EXCLUDED.iftype END,
					phys_addr    = COALESCE(NULLIF(EXCLUDED.phys_addr,''), interfaces.phys_addr),
					speed_bps    = EXCLUDED.speed_bps,
					mtu          = EXCLUDED.mtu,
					admin_status = EXCLUDED.admin_status,
					oper_status  = EXCLUDED.oper_status,
					vrf          = EXCLUDED.vrf,
					last_changed = CASE WHEN interfaces.oper_status <> EXCLUDED.oper_status
					                    THEN now() ELSE interfaces.last_changed END,
					updated_at   = now()
				RETURNING `+ifCols,
				deviceID, tenantID, i.IfIndex, i.Name, i.Alias, i.Description,
				i.IfType, i.PhysAddr, int64(i.SpeedBps), i.MTU,
				string(i.AdminStatus), string(i.OperStatus), i.VRF, i.Monitored,
			)
			stored, err := scanInterface(row)
			if err != nil {
				return err
			}

			out[stored.IfIndex] = stored
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// interfaceWalkBatch is how many interface rows EachInterface fetches per round-trip.
// Interfaces outnumber devices by one or two orders of magnitude -- a 48-port switch is
// the small case -- so the batch is correspondingly larger.
const interfaceWalkBatch = 5000

// EachInterface calls fn once for every interface of a tenant.
//
// This replaces calling ListInterfaces once per device. The link index, alert
// evaluation and the topology map each need the interfaces of the whole estate, and
// asking per device cost two queries per device -- one for the interfaces, one for
// their addresses -- so a rebuild of fifty thousand devices issued a hundred thousand
// queries to assemble data that is four of them. The per-device call remains, and is
// still right for path trace, which genuinely wants one device at a time.
//
// Addresses are deliberately not populated. None of the whole-estate callers reads
// them, and fetching them would reinstate half the cost this exists to remove;
// ListInterfaces still populates them for the callers that do. An interface from here
// therefore has a nil Addresses field, which means "not loaded", not "none".
//
// Like EachDevice it walks by primary key rather than by OFFSET, so rows inserted by a
// concurrent discovery cannot shift the cursor and cause a row to be skipped.
func (s *Store) EachInterface(ctx context.Context, tenantID int64, fn func(model.Interface) error) error {
	var lastID int64
	for {
		rows, err := s.pool.Query(ctx, `
			SELECT `+ifCols+` FROM interfaces
			WHERE tenant_id = $1 AND id > $2
			ORDER BY id
			LIMIT $3`, tenantID, lastID, interfaceWalkBatch)
		if err != nil {
			return err
		}

		// Materialise the batch before calling fn: fn may query, and holding rows open
		// across that would tie up a pooled connection for the whole walk.
		batch := make([]model.Interface, 0, interfaceWalkBatch)
		for rows.Next() {
			i, err := scanInterface(rows)
			if err != nil {
				rows.Close()
				return err
			}
			batch = append(batch, i)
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
		if len(batch) < interfaceWalkBatch {
			return nil
		}
	}
}

// ListInterfaces returns a device's interfaces with addresses populated.
func (s *Store) ListInterfaces(ctx context.Context, tenantID, deviceID int64) ([]model.Interface, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT `+ifCols+` FROM interfaces
		 WHERE tenant_id=$1 AND device_id=$2 ORDER BY ifindex`, tenantID, deviceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []model.Interface
	byID := map[int64]int{}
	for rows.Next() {
		i, err := scanInterface(rows)
		if err != nil {
			return nil, err
		}
		byID[i.ID] = len(out)
		out = append(out, i)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return out, nil
	}

	arows, err := s.pool.Query(ctx,
		`SELECT interface_id, addr FROM interface_addresses WHERE device_id=$1`, deviceID)
	if err != nil {
		return nil, err
	}
	defer arows.Close()
	for arows.Next() {
		var ifID int64
		var p netip.Prefix
		if err := arows.Scan(&ifID, &p); err != nil {
			return nil, err
		}
		if idx, ok := byID[ifID]; ok {
			out[idx].Addresses = append(out[idx].Addresses, p)
		}
	}
	return out, arows.Err()
}

// GetInterface fetches a single interface.
func (s *Store) GetInterface(ctx context.Context, tenantID, id int64) (model.Interface, error) {
	row := s.pool.QueryRow(ctx,
		`SELECT `+ifCols+` FROM interfaces WHERE tenant_id=$1 AND id=$2`, tenantID, id)
	i, err := scanInterface(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return i, ErrNotFound
	}
	return i, err
}

// FindInterfaceByName resolves a port name to an interface on a device. Used when
// resolving LLDP/CDP remote port identifiers to real interfaces.
func (s *Store) FindInterfaceByName(ctx context.Context, deviceID int64, name string) (model.Interface, error) {
	row := s.pool.QueryRow(ctx, `
		SELECT `+ifCols+` FROM interfaces
		WHERE device_id = $1 AND (lower(name) = lower($2) OR lower(alias) = lower($2))
		LIMIT 1`, deviceID, name)
	i, err := scanInterface(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return i, ErrNotFound
	}
	return i, err
}

// FindInterfaceByMAC resolves an LLDP chassis/port MAC to an interface.
func (s *Store) FindInterfaceByMAC(ctx context.Context, tenantID int64, mac string) (model.Interface, error) {
	row := s.pool.QueryRow(ctx, `
		SELECT `+ifCols+` FROM interfaces
		WHERE tenant_id = $1 AND phys_addr <> '' AND lower(phys_addr) = lower($2)
		LIMIT 1`, tenantID, mac)
	i, err := scanInterface(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return i, ErrNotFound
	}
	return i, err
}

// InterfaceCounts summarises port state for the dashboard.
type InterfaceCounts struct {
	Total int `json:"total"`
	Up    int `json:"up"`
	Down  int `json:"down"`
	Admin int `json:"admin_down"`
}

// CountInterfaces returns the interface state rollup.
func (s *Store) CountInterfaces(ctx context.Context, tenantID int64) (InterfaceCounts, error) {
	var c InterfaceCounts
	err := s.pool.QueryRow(ctx, `
		SELECT count(*),
		       count(*) FILTER (WHERE oper_status = 'up'),
		       count(*) FILTER (WHERE oper_status <> 'up' AND admin_status = 'up'),
		       count(*) FILTER (WHERE admin_status <> 'up')
		FROM interfaces WHERE tenant_id = $1`, tenantID).
		Scan(&c.Total, &c.Up, &c.Down, &c.Admin)
	return c, err
}

// ReplaceInterfaceAddresses sets the addresses of a device's interfaces, keyed by
// ifIndex, replacing whatever was stored before.
//
// Only interfaces present in byIfIndex are touched. An ifIndex mapped to an empty
// slice has its addresses cleared, which is how an interface that genuinely lost its
// addressing is recorded; an ifIndex simply absent from the map is left alone. The
// distinction matters because a caller that collected nothing -- because the device
// refused the table, not because the device has no addresses -- must not be able to
// erase good data by accident. See UpsertInterfaces for the bug that taught this.
func (s *Store) ReplaceInterfaceAddresses(ctx context.Context, deviceID, tenantID int64, byIfIndex map[int][]netip.Prefix) error {
	if len(byIfIndex) == 0 {
		return nil
	}
	return s.InTx(ctx, func(tx pgx.Tx) error {
		for ifIndex, prefixes := range byIfIndex {
			var ifID int64
			err := tx.QueryRow(ctx,
				`SELECT id FROM interfaces WHERE device_id = $1 AND ifindex = $2`,
				deviceID, ifIndex).Scan(&ifID)
			if errors.Is(err, pgx.ErrNoRows) {
				// The address table named an ifIndex that is not in the interface
				// table. Real agents do this when the two are read a moment apart.
				continue
			}
			if err != nil {
				return err
			}
			if _, err := tx.Exec(ctx,
				`DELETE FROM interface_addresses WHERE interface_id = $1`, ifID); err != nil {
				return err
			}
			for _, p := range prefixes {
				if !p.IsValid() {
					continue
				}
				if _, err := tx.Exec(ctx, `
					INSERT INTO interface_addresses (interface_id, device_id, tenant_id, addr)
					VALUES ($1,$2,$3,$4) ON CONFLICT DO NOTHING`,
					ifID, deviceID, tenantID, p); err != nil {
					return err
				}
			}
		}
		return nil
	})
}
