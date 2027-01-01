package store

import (
	"context"
	"time"
)

// VisibilityEvidence describes how much of an estate the collector can currently see,
// and how much of what it cannot see is explained by a device being down.
//
// The distinction is the whole point. Dependency suppression answers "which device
// failed"; it cannot answer "did anything fail at all, or did we just stop being able
// to look". A device that is unreachable with a failed device above it is explained --
// some switch broke and this is its casualty. A device that is unreachable with nothing
// broken above it is a device we have simply lost sight of, and when that happens to
// much of the estate at once, across parts that do not depend on each other, the only
// thing those failures have in common is the collector and the path it watches from.
type VisibilityEvidence struct {
	// Monitored is the number of devices expected to be visible, excluding any in a
	// maintenance state, since those are not expected to answer.
	Monitored int

	// Unseen is how many of them the collector cannot currently read: down or
	// unreachable, or answering ICMP while their SNMP agent stays silent. The second
	// case matters as much as the first -- a device that pings but cannot be polled is
	// alive and unmonitored, and dependency suppression never engages for it because
	// nothing above it is down.
	Unseen int

	// Unexplained is how many of the unseen have no failed device above them in the
	// dependency tree that accounts for it, see FailedAncestor. Each one is, as far as the
	// topology is concerned, its own separate root cause.
	Unexplained int
}

// VisibilitySnapshot measures how much of a tenant's estate the collector can see.
//
// snmpWindow bounds how old an SNMP reachability sample may be and still count. Without
// it, a device that was polled once months ago and never again would be read as a live
// failure forever; with it, a sample that has aged out simply stops being evidence.
func (s *Store) VisibilitySnapshot(ctx context.Context, tenantID int64, snmpWindow time.Duration) (VisibilityEvidence, error) {
	var ev VisibilityEvidence

	// The recursive term walks parent pointers upward from each unseen device. The hop
	// guard is the same one FailedAncestor uses: bad topology data must not be able to
	// spin this query, and no real estate is sixty-four tiers deep.
	err := s.pool.QueryRow(ctx, `
		WITH RECURSIVE
		latest_snmp AS (
			SELECT DISTINCT ON (device_id) device_id, value
			FROM metrics
			WHERE tenant_id = $1
			  AND metric = 'snmp.reachable'
			  AND time > now() - $2::interval
			ORDER BY device_id, time DESC
		),
		expected AS (
			SELECT id, status FROM devices
			WHERE tenant_id = $1 AND monitored AND status <> 'maintenance'
		),
		unseen AS (
			SELECT e.id
			FROM expected e
			LEFT JOIN latest_snmp s ON s.device_id = e.id
			WHERE e.status IN ('down', 'unreachable') OR s.value = 0
		),
		chain AS (
			-- answered is until when something below the ancestor has answered.
			SELECT u.id AS origin, dd.parent_device_id AS anc, 0 AS hops, `+answeredSQL("d")+` AS answered
			FROM unseen u
			JOIN devices d ON d.id = u.id
			JOIN device_dependencies dd ON dd.device_id = u.id
			WHERE dd.parent_device_id IS NOT NULL
		UNION ALL
			SELECT c.origin, dd.parent_device_id, c.hops + 1, GREATEST(c.answered, `+answeredSQL("d")+`)
			FROM chain c
			JOIN devices d ON d.id = c.anc
			JOIN device_dependencies dd ON dd.device_id = c.anc
			WHERE dd.parent_device_id IS NOT NULL AND c.hops < 64
		),
		explained AS (
			SELECT DISTINCT c.origin
			FROM chain c
			JOIN devices a ON a.id = c.anc
			WHERE a.status IN ('down', 'unreachable')
			  AND (a.last_changed IS NULL OR c.answered <= a.last_changed)
		)
		SELECT
			(SELECT count(*) FROM expected),
			(SELECT count(*) FROM unseen),
			(SELECT count(*) FROM unseen u
			  WHERE NOT EXISTS (SELECT 1 FROM explained e WHERE e.origin = u.id))`,
		tenantID, snmpWindow.String()).Scan(&ev.Monitored, &ev.Unseen, &ev.Unexplained)
	if err != nil {
		return ev, err
	}
	return ev, nil
}
