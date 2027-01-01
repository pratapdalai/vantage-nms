package store

import (
	"context"
	"net/netip"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/pratapdalai/vantage-nms/internal/model"
)

// DependencyTree is the dependency tree of a tenant and the links between its devices, read at
// once. An evaluation asks about every device that is in trouble, which in an outage is most
// of them, and to ask the database for each would take longest just then.
type DependencyTree struct {
	nodes map[int64]Dependency
	// linked are the neighbours of a device, and ports the devices at the other end of an
	// interface.
	linked map[int64][]int64
	ports  map[int64][]int64
}

// DependencyTree reads the tree and the links of a tenant.
func (s *Store) DependencyTree(ctx context.Context, tenantID int64) (*DependencyTree, error) {
	t := &DependencyTree{nodes: map[int64]Dependency{}, linked: map[int64][]int64{}, ports: map[int64][]int64{}}
	rows, err := s.pool.Query(ctx, `
		SELECT device_id, parent_device_id, root_device_id, depth, downstream_count
		  FROM device_dependencies WHERE tenant_id = $1`, tenantID)
	if err != nil {
		return nil, err
	}
	nodes, err := pgx.CollectRows(rows, pgx.RowToStructByPos[Dependency])
	if err != nil {
		return nil, err
	}
	for _, n := range nodes {
		t.nodes[n.DeviceID] = n
	}
	links, err := s.ListLinks(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	end := func(device int64, port *int64, other int64) {
		if device == other {
			return
		}
		t.linked[device] = append(t.linked[device], other)
		if port != nil {
			t.ports[*port] = append(t.ports[*port], other)
		}
	}
	for _, l := range links {
		end(l.ADeviceID, l.AIfID, l.BDeviceID)
		end(l.BDeviceID, l.BIfID, l.ADeviceID)
	}
	return t, nil
}

// Of returns the place of one device in the tree.
func (t *DependencyTree) Of(deviceID int64) (Dependency, bool) {
	d, ok := t.nodes[deviceID]
	return d, ok
}

// above calls visit for each device on the way from a device to its root, the nearest first,
// until it returns false. The limit is the one of FailedAncestor, for the same reason.
func (t *DependencyTree) above(deviceID int64, visit func(id int64, hops int) bool) {
	for hops := 1; hops <= 64; hops++ {
		n, ok := t.nodes[deviceID]
		if !ok || n.ParentDeviceID == nil {
			return
		}
		deviceID = *n.ParentDeviceID
		if !visit(deviceID, hops) {
			return
		}
	}
}

// Above returns the devices on the way from a device to its root.
func (t *DependencyTree) Above(deviceID int64) []int64 {
	var ids []int64
	t.above(deviceID, func(id int64, _ int) bool {
		ids = append(ids, id)
		return true
	})
	return ids
}

// Behind reports whether the way to a device leads through another one.
func (t *DependencyTree) Behind(deviceID, through int64) bool {
	found := false
	t.above(deviceID, func(id int64, _ int) bool {
		found = id == through
		return !found
	})
	return found
}

// FailedAncestor is Store.FailedAncestor, answered from the tree and the given states.
//
// A device that failed explains nothing about one that has answered since, nor about what is
// behind that one: there is another way to them. A core switch that is one of two can be dead for
// days, and what dies behind it on the second day is news.
func (t *DependencyTree) FailedAncestor(deviceID int64, states map[int64]DeviceState) (FailedUpstream, bool) {
	var up FailedUpstream
	found := false
	// answered is until when something on the way, up to the device looked at, has answered.
	answered := states[deviceID].answered()
	t.above(deviceID, func(id int64, hops int) bool {
		st := states[id]
		before := answered
		if at := st.answered(); at.After(answered) {
			answered = at
		}
		if !st.Failed() {
			return true
		}
		up.Failed = append(up.Failed, id)
		if st.LastChanged != nil && before.After(*st.LastChanged) {
			return true
		}
		if !found {
			up.NearestID, up.NearestHostname = id, st.Hostname
			found = true
		}
		up.RootID, up.RootHostname, up.Hops = id, st.Hostname, hops
		if st.LastChanged != nil && st.LastChanged.After(up.Since) {
			up.Since = *st.LastChanged
		}
		return true
	})
	return up, found
}

// Neighbours returns the devices that an interface is known to lead to, and nothing if none is
// known. It does not guess: a neighbour of which it is not known by which port it is reached would
// be blamed for whatever happens to any other port, and that would then not be reported.
func (t *DependencyTree) Neighbours(ifID *int64) []int64 {
	if ifID == nil {
		return nil
	}
	return t.ports[*ifID]
}

// Linked returns all neighbours of a device.
func (t *DependencyTree) Linked(deviceID int64) []int64 { return t.linked[deviceID] }

// DeviceState is what decides whether something else can be blamed on a device, or on what is
// above it.
type DeviceState struct {
	ID       int64
	Hostname string
	Status   model.DeviceStatus
	// LastSeen is when the device answered last.
	LastSeen time.Time
	// PollInterval is how often it is asked, in seconds.
	PollInterval int
	// LastChanged is when its status changed, and so for one that has failed since when.
	LastChanged *time.Time
	// OpenAlert is the worst alert that is open for it, and of those the oldest.
	OpenAlert *int64
}

// Failed reports whether the device cannot be reached.
func (d DeviceState) Failed() bool {
	return d.Status == model.StatusDown || d.Status == model.StatusUnreachable
}

// Answering reports whether the device answered when it was last asked.
func (d DeviceState) Answering() bool {
	return d.Status == model.StatusUp || d.Status == model.StatusDegraded
}

// Leeway is how long it takes at the most until the polls show what has become of the device after
// another one has failed or has come back: two of its poll intervals, and not less than two
// minutes. A core switch whose management fails a moment before the rest of it lets the devices
// behind it answer once more, and that does not mean that they do without it.
func (d DeviceState) Leeway() time.Duration {
	return max(2*time.Minute, 2*time.Duration(d.PollInterval)*time.Second)
}

// answered returns the moment up to which nothing can have failed that the device depends on.
// answeredSQL is the same for the database.
func (d DeviceState) answered() time.Time {
	if d.ID == 0 {
		return time.Time{} // It is not known at all.
	}
	return d.LastSeen.Add(-d.Leeway())
}

// answeredSQL is DeviceState.answered for a row of devices.
func answeredSQL(d string) string {
	return d + `.last_seen - GREATEST(interval '2 minutes', make_interval(secs => 2.0 * ` + d + `.poll_interval_sec))`
}

// DeviceStates returns the state of every device of a tenant.
func (s *Store) DeviceStates(ctx context.Context, tenantID int64) (map[int64]DeviceState, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT d.id, d.hostname, d.status, d.last_seen, d.poll_interval_sec, d.last_changed, a.id
		  FROM devices d
		  LEFT JOIN (SELECT DISTINCT ON (device_id) device_id, id FROM alerts
		              WHERE tenant_id = $1 AND resolved_at IS NULL
		              ORDER BY device_id, `+severityRank("severity")+` DESC, id) a ON a.device_id = d.id
		 WHERE d.tenant_id = $1`, tenantID)
	if err != nil {
		return nil, err
	}
	list, err := pgx.CollectRows(rows, pgx.RowToStructByPos[DeviceState])
	if err != nil {
		return nil, err
	}
	out := make(map[int64]DeviceState, len(list))
	for _, d := range list {
		out[d.ID] = d
	}
	return out, nil
}

// EventsAbout looks for addresses of the given devices in the events that a rule counts for one
// group since a moment. Those that had arrived when a person closed the last alert of the group are
// not counted, as in EvaluateEventRule. It returns the device that was found if each of the events
// names one of them, and 0 if there is an event that names none, or no event at all.
//
// "BGP session with 10.0.0.1 lost" is not news about the device that says so while 10.0.0.1 is
// down. Only addresses are looked for: a short host name is found in too much that is not
// about it.
func (s *Store) EventsAbout(ctx context.Context, tenantID int64, rule model.AlertRule, deviceID int64, key string,
	since time.Time, closed *time.Time, devices []int64, mgmt []netip.Addr) (int64, error) {

	b := &sqlBuilder{}
	addrs := make([]string, len(mgmt))
	for i, a := range mgmt {
		addrs[i] = a.String()
	}
	ids, own := b.arg(devices), b.arg(addrs)
	q := `
		WITH named AS (
		    SELECT device_id, host(addr) AS addr FROM interface_addresses WHERE device_id = ANY(` + ids + `::bigint[])
		    UNION
		    SELECT * FROM unnest(` + ids + `::bigint[], ` + own + `::text[])
		)
		SELECT CASE WHEN count(*) > 0 AND count(*) = count(who.device_id) THEN min(who.device_id) ELSE 0 END
		  FROM events e
		  LEFT JOIN LATERAL (
		       SELECT n.device_id FROM named n
		        WHERE concat_ws(' ', e.message, e.varbinds::text) ~
		              ('(^|[^0-9])' || replace(n.addr, '.', '\.') || '([^0-9]|$)')
		        LIMIT 1) who ON TRUE
		 WHERE e.tenant_id = ` + b.arg(tenantID) + ` AND e.device_id = ` + b.arg(deviceID) + `
		   AND e.time >= ` + b.arg(since) + `
		   AND e.received_at > COALESCE(` + b.arg(closed) + `::timestamptz, '-infinity')
		   AND ` + eventMatchSQL(b, rule.Event.Match) + `
		   AND COALESCE(` + eventKeySQL(b, rule) + `, '') = ` + b.arg(key)
	var who int64
	err := s.pool.QueryRow(ctx, q, b.args...).Scan(&who)
	return who, err
}
