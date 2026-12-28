package store

import (
	"context"
	"fmt"
	"time"

	"github.com/pratapdalai/vantage-nms/internal/model"
)

// The measurements a report is built from.
//
// Every aggregation in this file happens in the database. A month of one-minute polls
// across a thousand devices is forty-three million samples; computing a percentile or a
// trend line in Go would mean reading all of them across the wire to throw away all but
// nine numbers per subject. PostgreSQL has percentile_cont and the regr_* aggregates,
// so the report asks for the nine numbers.
//
// The window is half-open everywhere: >= start AND < end. A sample at the boundary
// belongs to one period, not to both.

// ---------------------------------------------------------------------------
// Availability
// ---------------------------------------------------------------------------

// ReachabilityCount is how many poll cycles a device was seen in, and how many of those
// it answered.
type ReachabilityCount struct {
	DeviceID        int64
	UpBuckets       int64
	SeenBuckets     int64
	PollIntervalSec int
}

// Outage is one contiguous run of poll cycles in which a device answered nothing.
type Outage struct {
	DeviceID int64
	Start    time.Time
	End      time.Time
}

// reachabilityBucketCTE buckets samples by the device's own poll interval and reduces
// each bucket to one verdict.
//
// Two things need explaining. The bucket is the device's poll_interval_sec, because
// availability has to be expressed as a share of the cycles that should have happened,
// and a device polled every five minutes cannot be compared with one polled every
// thirty seconds by counting rows. And the verdict is max(value) across BOTH
// reachability metrics, so a device that answers ICMP but not SNMP counts as up: what
// is being measured here is whether the device was reachable, and an SNMP agent that
// has stopped answering while the box forwards traffic is a different fault with its
// own rule. Folding it into downtime would report a switch as down to a customer whose
// traffic never stopped.
const reachabilityBucketCTE = `
	WITH b AS (
		SELECT m.device_id,
		       (floor(extract(epoch FROM m.time)
		              / GREATEST(d.poll_interval_sec, 1)))::bigint AS bucket,
		       GREATEST(d.poll_interval_sec, 1)::bigint AS sec,
		       max(m.value) AS reachable
		FROM metrics m
		JOIN devices d ON d.id = m.device_id
		WHERE m.tenant_id = $1
		  AND m.device_id = ANY($2)
		  AND m.if_id IS NULL
		  AND m.metric = ANY($3)
		  AND m.time >= $4 AND m.time < $5
		GROUP BY m.device_id, 2, 3
	)`

// ReachabilityCounts returns, per device, how many poll cycles produced a sample in the
// window and how many of those the device answered.
//
// What it cannot report is the cycles that produced nothing at all, because there is no
// row to count: that is the caller's subtraction against the window length, and it is
// the figure this product refuses to fold into "up".
func (s *Store) ReachabilityCounts(ctx context.Context, tenantID int64, deviceIDs []int64,
	start, end time.Time) ([]ReachabilityCount, error) {

	rows, err := s.pool.Query(ctx, reachabilityBucketCTE+`
		SELECT device_id,
		       count(*) FILTER (WHERE reachable > 0) AS up,
		       count(*)                              AS seen,
		       max(sec)                              AS sec
		FROM b
		GROUP BY device_id`,
		tenantID, deviceIDs,
		[]string{model.MetricICMPReachable, model.MetricSNMPReachable},
		start, end)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []ReachabilityCount
	for rows.Next() {
		var c ReachabilityCount
		var sec int64
		if err := rows.Scan(&c.DeviceID, &c.UpBuckets, &c.SeenBuckets, &sec); err != nil {
			return nil, err
		}
		c.PollIntervalSec = int(sec)
		out = append(out, c)
	}
	return out, rows.Err()
}

// ReachabilityOutages returns each contiguous period a device answered nothing.
//
// Intervals rather than a count of failed polls, for three reasons: the number of
// separate outages is a different fact from the time lost to them, the longest single
// outage is usually the only one anybody remembers, and attribution needs intervals to
// intersect against maintenance windows and upstream failures. Consecutive buckets are
// merged by the classic gaps-and-islands trick -- within a run of consecutive integers,
// bucket minus row_number is constant -- which keeps the result proportional to the
// number of outages rather than to the number of failed polls. A device down for a
// fortnight is one row here, not twenty thousand.
func (s *Store) ReachabilityOutages(ctx context.Context, tenantID int64, deviceIDs []int64,
	start, end time.Time) ([]Outage, error) {

	rows, err := s.pool.Query(ctx, reachabilityBucketCTE+`,
		down AS (
			SELECT device_id, bucket, sec,
			       bucket - row_number() OVER (PARTITION BY device_id ORDER BY bucket) AS grp
			FROM b
			WHERE reachable = 0
		)
		SELECT device_id,
		       to_timestamp(min(bucket) * max(sec))       AS starts_at,
		       to_timestamp((max(bucket) + 1) * max(sec)) AS ends_at
		FROM down
		GROUP BY device_id, grp
		ORDER BY device_id, starts_at`,
		tenantID, deviceIDs,
		[]string{model.MetricICMPReachable, model.MetricSNMPReachable},
		start, end)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []Outage
	for rows.Next() {
		var o Outage
		if err := rows.Scan(&o.DeviceID, &o.Start, &o.End); err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	return out, rows.Err()
}

// AttributedInterval is a period in which a device could not be seen because something
// it depends on had failed -- and the name of the thing that failed.
type AttributedInterval struct {
	DeviceID  int64
	Start     time.Time
	End       time.Time
	RootCause string
}

// DependencySuppressed returns the periods in which each device's own alerts were
// withheld because an upstream device was down.
//
// This is the query no incumbent can write, because it needs the dependency graph as it
// was at the time. The alerting engine already recorded the judgement -- the alert
// exists, it is in state suppressed, its reason is dependency_down and it names the
// device actually at fault -- so the report reads the engine's own reasoning rather
// than attempting to re-derive it from a topology that has since changed.
//
// An alert that has not resolved is treated as running to the end of the window, not to
// now: a report about November must not have its figures moved by how long the fault
// continued into December.
func (s *Store) DependencySuppressed(ctx context.Context, tenantID int64, deviceIDs []int64,
	start, end time.Time) ([]AttributedInterval, error) {

	rows, err := s.pool.Query(ctx, `
		SELECT a.device_id,
		       GREATEST(a.starts_at, $4) AS s,
		       LEAST(COALESCE(a.resolved_at, $5), $5) AS e,
		       COALESCE(rc.hostname, '')
		FROM alerts a
		LEFT JOIN devices rc ON rc.id = a.root_cause_device_id
		WHERE a.tenant_id = $1
		  AND a.device_id = ANY($2)
		  AND a.suppress_reason = $3
		  AND a.starts_at < $5
		  AND COALESCE(a.resolved_at, now()) > $4
		ORDER BY a.device_id, s`,
		tenantID, deviceIDs, string(model.SuppressDependency), start, end)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []AttributedInterval
	for rows.Next() {
		var iv AttributedInterval
		if err := rows.Scan(&iv.DeviceID, &iv.Start, &iv.End, &iv.RootCause); err != nil {
			return nil, err
		}
		if iv.End.After(iv.Start) {
			out = append(out, iv)
		}
	}
	return out, rows.Err()
}

// ---------------------------------------------------------------------------
// Capacity
// ---------------------------------------------------------------------------

// CapacityStat is the shape of one subject's utilisation over the window.
type CapacityStat struct {
	DeviceID int64
	IfID     int64
	P95      float64
	Peak     float64
	Mean     float64
	Samples  int64
	// SlopePerDay is percentage points per day from a least-squares fit over daily
	// means. Days is how many daily means it was fitted to, and Fit is how much of the
	// variation the line explains. All three are needed to decide whether a projection
	// may be offered at all; see reporting.Project.
	SlopePerDay float64
	Fit         float64
	Days        int64
	HasTrend    bool
}

// capacityQuery is one statement because the percentiles and the trend are read from
// the same scan. The two substitutions are which column identifies a subject and how
// the subjects are restricted; both are compile-time constants from the two callers
// below, and the values a caller supplies travel as bound parameters as everywhere else
// in this package.
//
// Daily means rather than raw samples for the regression: a fit over a month of
// one-minute samples is dominated by the daily cycle -- every working day's morning
// ramp pulls the line one way and every night pulls it back -- and what the report is
// asked for is the direction of travel across days, not the shape of a day. The x axis
// is days since the epoch so the slope is already in points per day and no unit
// conversion stands between the fit and the answer.
const capacityQuery = `
	WITH s AS (
		SELECT %[1]s AS subject_id, m.device_id, m.value, m.time
		FROM metrics m
		WHERE m.tenant_id = $1
		  AND m.metric = $2
		  AND %[2]s
		  AND m.time >= $4 AND m.time < $5
	),
	agg AS (
		SELECT subject_id, min(device_id) AS device_id,
		       percentile_cont(0.95) WITHIN GROUP (ORDER BY value) AS p95,
		       max(value) AS peak,
		       avg(value) AS mean,
		       count(*)   AS samples
		FROM s GROUP BY subject_id
	),
	daily AS (
		SELECT subject_id, date_trunc('day', time) AS d, avg(value) AS v
		FROM s GROUP BY subject_id, 2
	),
	tr AS (
		SELECT subject_id,
		       regr_slope(v, extract(epoch FROM d) / 86400.0) AS slope,
		       regr_r2(v, extract(epoch FROM d) / 86400.0)    AS fit,
		       count(*)                                       AS days
		FROM daily GROUP BY subject_id
	)
	SELECT agg.subject_id, agg.device_id, agg.p95, agg.peak, agg.mean, agg.samples,
	       tr.slope, tr.fit, tr.days
	FROM agg LEFT JOIN tr ON tr.subject_id = agg.subject_id
	ORDER BY agg.p95 DESC`

// InterfaceCapacity returns utilisation statistics per interface.
func (s *Store) InterfaceCapacity(ctx context.Context, tenantID int64, metric string,
	ifIDs []int64, start, end time.Time) ([]CapacityStat, error) {

	return s.capacity(ctx, fmt.Sprintf(capacityQuery, "m.if_id", "m.if_id = ANY($3)"),
		tenantID, metric, ifIDs, start, end, true)
}

// DeviceCapacity returns utilisation statistics per device, for the metrics that
// describe a device rather than a port.
func (s *Store) DeviceCapacity(ctx context.Context, tenantID int64, metric string,
	deviceIDs []int64, start, end time.Time) ([]CapacityStat, error) {

	return s.capacity(ctx, fmt.Sprintf(capacityQuery, "m.device_id",
		"m.device_id = ANY($3) AND m.if_id IS NULL"),
		tenantID, metric, deviceIDs, start, end, false)
}

func (s *Store) capacity(ctx context.Context, query string, tenantID int64, metric string,
	ids []int64, start, end time.Time, perInterface bool) ([]CapacityStat, error) {

	rows, err := s.pool.Query(ctx, query, tenantID, metric, ids, start, end)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []CapacityStat
	for rows.Next() {
		var (
			st              CapacityStat
			subject, device int64
			slope, fit      *float64
			days            *int64
		)
		if err := rows.Scan(&subject, &device, &st.P95, &st.Peak, &st.Mean, &st.Samples,
			&slope, &fit, &days); err != nil {
			return nil, err
		}
		st.DeviceID = device
		if perInterface {
			st.IfID = subject
		}
		// regr_slope and regr_r2 are NULL for a single day, and regr_r2 is also NULL
		// when the x values do not vary -- which is exactly the case where a trend is
		// meaningless. A nil here is the database declining to answer, and it is
		// carried through as "no trend" rather than quietly read as a slope of zero.
		if slope != nil && fit != nil && days != nil {
			st.SlopePerDay, st.Fit, st.Days, st.HasTrend = *slope, *fit, *days, true
		} else if days != nil {
			st.Days = *days
		}
		out = append(out, st)
	}
	return out, rows.Err()
}

// ---------------------------------------------------------------------------
// Inventory
// ---------------------------------------------------------------------------

// LastSampleAt is when a device last produced any measurement inside a window. A
// monitored device with no sample at all is the inventory report's most useful finding:
// it is in the estate, it is marked as watched, and nothing is watching it.
func (s *Store) LastSampleAt(ctx context.Context, tenantID int64, deviceIDs []int64,
	start, end time.Time) (map[int64]time.Time, error) {

	rows, err := s.pool.Query(ctx, `
		SELECT device_id, max(time)
		FROM metrics
		WHERE tenant_id = $1 AND device_id = ANY($2)
		  AND time >= $3 AND time < $4
		GROUP BY device_id`,
		tenantID, deviceIDs, start, end)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := map[int64]time.Time{}
	for rows.Next() {
		var id int64
		var at time.Time
		if err := rows.Scan(&id, &at); err != nil {
			return nil, err
		}
		out[id] = at
	}
	return out, rows.Err()
}

// InterfaceCountsByDevice is how many interfaces each device has, for the inventory
// report. One query rather than one per device: an estate of two thousand devices would
// otherwise make an inventory report two thousand round trips.
func (s *Store) InterfaceCountsByDevice(ctx context.Context, tenantID int64,
	deviceIDs []int64) (map[int64]int, error) {

	rows, err := s.pool.Query(ctx, `
		SELECT device_id, count(*) FROM interfaces
		WHERE tenant_id = $1 AND device_id = ANY($2)
		GROUP BY device_id`,
		tenantID, deviceIDs)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := map[int64]int{}
	for rows.Next() {
		var id int64
		var n int
		if err := rows.Scan(&id, &n); err != nil {
			return nil, err
		}
		out[id] = n
	}
	return out, rows.Err()
}
