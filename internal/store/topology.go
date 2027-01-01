package store

import (
	"context"
	"fmt"
	"net/netip"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/pratapdalai/vantage-nms/internal/model"
)

// ---------------------------------------------------------------------------
// Neighbour sightings
// ---------------------------------------------------------------------------

// ReplaceNeighbors swaps a device's adjacency sightings for a given source.
func (s *Store) ReplaceNeighbors(ctx context.Context, tenantID, deviceID int64, source model.DiscoverySource, ns []model.Neighbor) error {
	return s.InTx(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx,
			`DELETE FROM neighbors WHERE device_id=$1 AND source=$2`,
			deviceID, string(source)); err != nil {
			return err
		}
		for _, n := range ns {
			if _, err := tx.Exec(ctx, `
				INSERT INTO neighbors (
					tenant_id, device_id, local_ifindex, local_if_name, source,
					remote_chassis_id, remote_sys_name, remote_port_id,
					remote_port_descr, remote_mgmt_addr, remote_platform, seen_at)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11, now())
				ON CONFLICT (device_id, local_ifindex, source, remote_chassis_id, remote_port_id)
				DO UPDATE SET seen_at = now(),
				              remote_sys_name   = EXCLUDED.remote_sys_name,
				              remote_port_descr = EXCLUDED.remote_port_descr,
				              remote_mgmt_addr  = EXCLUDED.remote_mgmt_addr,
				              remote_platform   = EXCLUDED.remote_platform`,
				tenantID, deviceID, n.LocalIfIdx, n.LocalIfName, string(source),
				n.RemoteChassisID, n.RemoteSysName, n.RemotePortID,
				n.RemotePortDescr, n.RemoteMgmtAddr, n.RemotePlatform); err != nil {
				return err
			}
		}
		return nil
	})
}

// ListAllNeighbors returns every sighting for a tenant, for link resolution.
func (s *Store) ListAllNeighbors(ctx context.Context, tenantID int64) ([]model.Neighbor, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT device_id, local_ifindex, local_if_name, source,
		       remote_chassis_id, remote_sys_name, remote_port_id,
		       remote_port_descr, remote_mgmt_addr, remote_platform, seen_at
		FROM neighbors WHERE tenant_id = $1`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []model.Neighbor
	for rows.Next() {
		var n model.Neighbor
		if err := rows.Scan(&n.DeviceID, &n.LocalIfIdx, &n.LocalIfName, &n.Source,
			&n.RemoteChassisID, &n.RemoteSysName, &n.RemotePortID,
			&n.RemotePortDescr, &n.RemoteMgmtAddr, &n.RemotePlatform, &n.SeenAt); err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// ---------------------------------------------------------------------------
// Links
// ---------------------------------------------------------------------------

// UpsertLink stores a resolved adjacency. A/B are normalised by the caller.
func (s *Store) UpsertLink(ctx context.Context, l model.Link) error {
	_, err := s.pool.Exec(ctx, `
		INSERT INTO links (tenant_id, a_device_id, a_if_id, b_device_id, b_if_id,
		                   layer, source, confidence, first_seen, last_seen)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8, now(), now())
		ON CONFLICT (a_device_id, COALESCE(a_if_id, 0), b_device_id, COALESCE(b_if_id, 0), layer)
		DO UPDATE SET last_seen  = now(),
		              source     = EXCLUDED.source,
		              confidence = GREATEST(links.confidence, EXCLUDED.confidence)`,
		l.TenantID, l.ADeviceID, l.AIfID, l.BDeviceID, l.BIfID,
		string(l.Layer), string(l.Source), l.Confidence)
	return err
}

// ListLinks returns all links for a tenant.
func (s *Store) ListLinks(ctx context.Context, tenantID int64) ([]model.Link, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id, tenant_id, a_device_id, a_if_id, b_device_id, b_if_id,
		       layer, source, confidence, first_seen, last_seen
		FROM links WHERE tenant_id = $1`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []model.Link
	for rows.Next() {
		var l model.Link
		if err := rows.Scan(&l.ID, &l.TenantID, &l.ADeviceID, &l.AIfID,
			&l.BDeviceID, &l.BIfID, &l.Layer, &l.Source, &l.Confidence,
			&l.FirstSeen, &l.LastSeen); err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

// PruneStaleLinks deletes links not confirmed since the cutoff.
func (s *Store) PruneStaleLinks(ctx context.Context, tenantID int64, cutoff time.Time) (int64, error) {
	tag, err := s.pool.Exec(ctx,
		`DELETE FROM links WHERE tenant_id=$1 AND last_seen < $2`, tenantID, cutoff)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

// ---------------------------------------------------------------------------
// Dependency tree
// ---------------------------------------------------------------------------

// Dependency is one node of the materialised reachability tree.
type Dependency struct {
	DeviceID        int64  `json:"device_id"`
	ParentDeviceID  *int64 `json:"parent_device_id,omitempty"`
	RootDeviceID    *int64 `json:"root_device_id,omitempty"`
	Depth           int    `json:"depth"`
	DownstreamCount int    `json:"downstream_count"`
}

// TopologyLock is the right to rebuild one tenant's topology.
type TopologyLock struct {
	conn     *pgxpool.Conn
	tenantID int64
}

// WithTopologyLock runs fn while nobody else rebuilds the tenant's topology, on this server or
// on another. A rebuild reads the inventory first and replaces the whole tree last, so of two
// at once the one that read earlier could be the one that writes later, and what was discovered
// in between would be left without a parent.
//
// The lock is held on a connection of its own while fn uses others. Rebuilds on this server
// queue before they ask for one, or enough of them would hold every connection of the pool
// while waiting for the one that has the lock, and that one would wait for a connection.
func (s *Store) WithTopologyLock(ctx context.Context, tenantID int64, fn func(*TopologyLock) error) error {
	select {
	case s.rebuilding <- struct{}{}:
		defer func() { <-s.rebuilding }()
	case <-ctx.Done():
		return fmt.Errorf("wait for another rebuild of the topology: %w", ctx.Err())
	}
	conn, err := s.pool.Acquire(ctx)
	if err != nil {
		return err
	}
	defer conn.Release()
	const key = `hashtextextended('topology', $1)`
	if _, err := conn.Exec(ctx, `SELECT pg_advisory_lock(`+key+`)`, tenantID); err != nil {
		// Whether it was granted is not known, and a pooled connection must not keep it.
		_ = conn.Conn().Close(context.WithoutCancel(ctx))
		return fmt.Errorf("wait for another rebuild of the topology: %w", err)
	}
	defer func() {
		c, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if _, err := conn.Exec(c, `SELECT pg_advisory_unlock(`+key+`)`, tenantID); err != nil {
			_ = conn.Conn().Close(c)
		}
	}()
	return fn(&TopologyLock{conn: conn, tenantID: tenantID})
}

// ReplaceDependencies atomically swaps the dependency tree for the tenant. It uses the
// connection that holds the lock: if that has been lost, so has the lock, and the tree must
// not be written by somebody who may no longer be the only one.
func (l *TopologyLock) ReplaceDependencies(ctx context.Context, deps []Dependency) error {
	return pgx.BeginFunc(ctx, l.conn, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx,
			`DELETE FROM device_dependencies WHERE tenant_id = $1`, l.tenantID); err != nil {
			return err
		}
		for _, d := range deps {
			if _, err := tx.Exec(ctx, `
				INSERT INTO device_dependencies
					(tenant_id, device_id, parent_device_id, root_device_id,
					 depth, downstream_count, computed_at)
				VALUES ($1,$2,$3,$4,$5,$6, now())`,
				l.tenantID, d.DeviceID, d.ParentDeviceID, d.RootDeviceID,
				d.Depth, d.DownstreamCount); err != nil {
				return err
			}
		}
		return nil
	})
}

// GetDependency returns one device's dependency record.
func (s *Store) GetDependency(ctx context.Context, deviceID int64) (Dependency, error) {
	var d Dependency
	err := s.pool.QueryRow(ctx, `
		SELECT device_id, parent_device_id, root_device_id, depth, downstream_count
		FROM device_dependencies WHERE device_id = $1`, deviceID).
		Scan(&d.DeviceID, &d.ParentDeviceID, &d.RootDeviceID, &d.Depth, &d.DownstreamCount)
	if err == pgx.ErrNoRows {
		return d, ErrNotFound
	}
	return d, err
}

// FailedUpstream describes a broken dependency chain above a device.
//
// Two devices on that chain matter, and they are usually not the same one:
//
//   - Nearest is the closest failed ancestor. It is what this device is an immediate
//     symptom of, and it is the right thing to link a suppressed alert to, because
//     following those links walks the chain one hop at a time.
//   - Root is the highest failed ancestor — the one that has no failed ancestor of its
//     own. It is the device an engineer should actually go and fix.
//
// Reporting Nearest as the root cause is a subtle but real failure: during a core
// outage it sends the responder to a distribution switch that is itself a casualty.
type FailedUpstream struct {
	NearestID       int64
	NearestHostname string
	RootID          int64
	RootHostname    string
	// Hops is the distance from the device to Root.
	Hops int
	// Failed are all of the failed ancestors, also those that explain nothing, and Since is when the
	// last of those failed that do, as far as that is known. Only DependencyTree.FailedAncestor says so.
	Failed []int64
	Since  time.Time
}

// FailedAncestor walks from a device toward the topology root and reports the failed
// ancestors above it that explain why it cannot be reached. That excludes one after whose failure
// the device, or something between the two, has answered; see DependencyTree.FailedAncestor, which
// has to come to the same result.
//
// This single query is the heart of dependency-aware suppression: if it reports a
// chain, the alert under evaluation is a symptom, not a cause.
func (s *Store) FailedAncestor(ctx context.Context, deviceID int64) (FailedUpstream, bool, error) {
	var up FailedUpstream

	rows, err := s.pool.Query(ctx, `
		WITH RECURSIVE chain AS (
			-- before is until when something below the device has answered, answered the same
			-- with the device itself.
			SELECT dd.device_id, dd.parent_device_id, 0 AS hops,
			       '-infinity'::timestamptz AS before, `+answeredSQL("d")+` AS answered
			FROM device_dependencies dd
			JOIN devices d ON d.id = dd.device_id
			WHERE dd.device_id = $1
		UNION ALL
			SELECT dd.device_id, dd.parent_device_id, chain.hops + 1,
			       chain.answered, GREATEST(chain.answered, `+answeredSQL("d")+`)
			FROM device_dependencies dd
			JOIN chain ON dd.device_id = chain.parent_device_id
			JOIN devices d ON d.id = dd.device_id
			-- Guard against a cycle introduced by bad topology data.
			WHERE chain.hops < 64
		)
		SELECT d.id, d.hostname, chain.hops
		FROM chain
		JOIN devices d ON d.id = chain.device_id
		WHERE chain.hops > 0
		  AND d.status IN ('down', 'unreachable')
		  AND (d.last_changed IS NULL OR chain.before <= d.last_changed)
		ORDER BY chain.hops`, deviceID)
	if err != nil {
		return up, false, err
	}
	defer rows.Close()

	found := false
	for rows.Next() {
		var id int64
		var hostname string
		var hops int
		if err := rows.Scan(&id, &hostname, &hops); err != nil {
			return up, false, err
		}
		if !found {
			up.NearestID, up.NearestHostname = id, hostname
			found = true
		}
		// Rows arrive nearest-first, so the last one standing is the topmost.
		up.RootID, up.RootHostname, up.Hops = id, hostname, hops
	}
	if err := rows.Err(); err != nil {
		return up, false, err
	}
	return up, found, nil
}

// SetTopologyRoots replaces the explicitly designated roots.
func (s *Store) SetTopologyRoots(ctx context.Context, tenantID int64, deviceIDs []int64) error {
	return s.InTx(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx,
			`DELETE FROM topology_roots WHERE tenant_id=$1`, tenantID); err != nil {
			return err
		}
		for _, id := range deviceIDs {
			if _, err := tx.Exec(ctx,
				`INSERT INTO topology_roots (tenant_id, device_id) VALUES ($1,$2)
				 ON CONFLICT DO NOTHING`, tenantID, id); err != nil {
				return err
			}
		}
		return nil
	})
}

// ListTopologyRoots returns the designated roots.
func (s *Store) ListTopologyRoots(ctx context.Context, tenantID int64) ([]int64, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT device_id FROM topology_roots WHERE tenant_id=$1`, tenantID)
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

// ---------------------------------------------------------------------------
// Routes
// ---------------------------------------------------------------------------

// ReplaceRoutes swaps a device's forwarding table.
func (s *Store) ReplaceRoutes(ctx context.Context, tenantID, deviceID int64, rs []model.Route) error {
	return s.InTx(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `DELETE FROM routes WHERE device_id=$1`, deviceID); err != nil {
			return err
		}
		for _, r := range rs {
			if !r.Prefix.IsValid() {
				continue
			}
			var nh *netip.Addr
			if r.NextHop.IsValid() {
				nh = &r.NextHop
			}
			vrf := r.VRF
			if vrf == "" {
				vrf = "default"
			}
			if _, err := tx.Exec(ctx, `
				INSERT INTO routes (tenant_id, device_id, vrf, prefix, next_hop,
				                    out_ifindex, out_if_name, protocol, metric,
				                    admin_distance, updated_at)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10, now())
				ON CONFLICT (device_id, vrf, prefix, next_hop) DO UPDATE SET
					out_ifindex = EXCLUDED.out_ifindex,
					out_if_name = EXCLUDED.out_if_name,
					protocol    = EXCLUDED.protocol,
					metric      = EXCLUDED.metric,
					updated_at  = now()`,
				tenantID, deviceID, vrf, r.Prefix, nh,
				r.OutIfIdx, r.OutIfName, r.Protocol, r.Metric, r.AdminDist); err != nil {
				return err
			}
		}
		return nil
	})
}

// LookupRoute performs a longest-prefix match for dst on a device's table.
func (s *Store) LookupRoute(ctx context.Context, deviceID int64, vrf string, dst netip.Addr) (model.Route, error) {
	if vrf == "" {
		vrf = "default"
	}
	var r model.Route
	var nh *netip.Addr
	err := s.pool.QueryRow(ctx, `
		SELECT device_id, vrf, prefix, next_hop, out_ifindex, out_if_name,
		       protocol, metric, admin_distance, updated_at
		FROM routes
		WHERE device_id = $1 AND vrf = $2 AND prefix >>= $3
		ORDER BY masklen(prefix) DESC, admin_distance ASC, metric ASC
		LIMIT 1`, deviceID, vrf, dst).
		Scan(&r.DeviceID, &r.VRF, &r.Prefix, &nh, &r.OutIfIdx, &r.OutIfName,
			&r.Protocol, &r.Metric, &r.AdminDist, &r.UpdatedAt)
	if err == pgx.ErrNoRows {
		return r, ErrNotFound
	}
	if err != nil {
		return r, err
	}
	if nh != nil {
		r.NextHop = *nh
	}
	return r, nil
}

// FindDeviceOwningAddress returns the device that has addr configured on an interface.
// The path tracer uses this to turn a next-hop address into the next device.
func (s *Store) FindDeviceOwningAddress(ctx context.Context, tenantID int64, addr netip.Addr) (int64, int64, error) {
	var devID, ifID int64
	err := s.pool.QueryRow(ctx, `
		SELECT device_id, interface_id FROM interface_addresses
		WHERE tenant_id = $1 AND host(addr) = host($2::inet)
		LIMIT 1`, tenantID, addr).Scan(&devID, &ifID)
	if err == pgx.ErrNoRows {
		return 0, 0, ErrNotFound
	}
	return devID, ifID, err
}

// FindDevicesOnSubnet returns devices with an interface inside the given prefix,
// used for subnet-inferred L3 adjacency and as a path-trace fallback.
func (s *Store) FindDevicesOnSubnet(ctx context.Context, tenantID int64, p netip.Prefix) ([]int64, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT DISTINCT device_id FROM interface_addresses
		WHERE tenant_id = $1 AND addr << $2::cidr`, tenantID, p)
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
