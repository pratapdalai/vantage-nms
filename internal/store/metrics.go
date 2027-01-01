package store

import (
	"context"
	"fmt"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/pratapdalai/vantage-nms/internal/model"
)

// WriteSamples bulk-inserts time-series points via COPY, which is an order of
// magnitude faster than individual INSERTs and is what makes per-interface polling
// at scale affordable.
func (s *Store) WriteSamples(ctx context.Context, samples []model.Sample) (int64, error) {
	if len(samples) == 0 {
		return 0, nil
	}
	rows := make([][]any, 0, len(samples))
	for _, sm := range samples {
		rows = append(rows, []any{
			sm.Time, sm.TenantID, sm.DeviceID, sm.IfID, sm.Metric, sm.Value,
		})
	}
	return s.pool.CopyFrom(ctx,
		pgx.Identifier{"metrics"},
		[]string{"time", "tenant_id", "device_id", "if_id", "metric", "value"},
		pgx.CopyFromRows(rows),
	)
}

// LatestSample is the most recent value of one metric on one target.
type LatestSample struct {
	DeviceID int64     `json:"device_id"`
	IfID     *int64    `json:"if_id,omitempty"`
	Metric   string    `json:"metric"`
	Value    float64   `json:"value"`
	Time     time.Time `json:"time"`
}

// LatestDeviceMetrics returns the newest value of each named metric for a device,
// looking back only as far as `window` so stale data is not mistaken for current.
func (s *Store) LatestDeviceMetrics(ctx context.Context, deviceID int64, metrics []string, window time.Duration) (map[string]LatestSample, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT DISTINCT ON (metric) metric, value, time
		FROM metrics
		WHERE device_id = $1 AND if_id IS NULL
		  AND metric = ANY($2) AND time > now() - $3::interval
		ORDER BY metric, time DESC`,
		deviceID, metrics, window.String())
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := map[string]LatestSample{}
	for rows.Next() {
		var ls LatestSample
		if err := rows.Scan(&ls.Metric, &ls.Value, &ls.Time); err != nil {
			return nil, err
		}
		ls.DeviceID = deviceID
		out[ls.Metric] = ls
	}
	return out, rows.Err()
}

// LatestInterfaceMetric returns the newest value of one metric for every interface of
// a tenant. The alerting engine uses this to evaluate interface rules in a single
// query rather than one query per port.
//
// A device that is asked less often than twice in the window gets a longer one: two of its poll
// intervals. Otherwise it would have no value between one poll and the next. Those are looked up
// device by device, so that one of them does not make the search longer for all the others.
func (s *Store) LatestInterfaceMetric(ctx context.Context, tenantID int64, metric string, window time.Duration) ([]LatestSample, error) {
	return s.latest(ctx, metric, `
		(SELECT DISTINCT ON (if_id) device_id, if_id, value, time
		   FROM metrics
		  WHERE tenant_id = $1 AND if_id IS NOT NULL
		    AND metric = $2 AND time > now() - $3::interval
		  ORDER BY if_id, time DESC)
		UNION ALL
		SELECT m.* FROM devices d CROSS JOIN LATERAL (
		       SELECT DISTINCT ON (if_id) device_id, if_id, value, time
		         FROM metrics
		        WHERE device_id = d.id AND if_id IS NOT NULL AND metric = $2 AND `+slowDeviceTime(2)+`
		        ORDER BY if_id, time DESC) m
		 WHERE `+slowDevice(2), tenantID, metric, window.String())
}

// slowDevice is the condition for a device d that is polled fewer times than given in the window
// $3, and slowDeviceTime the one for the samples of so many of its poll intervals that are older
// than the window.
func slowDevice(polls int) string {
	return fmt.Sprintf(`d.tenant_id = $1 AND d.monitored AND make_interval(secs => %d.0 * d.poll_interval_sec) > $3::interval`, polls)
}

func slowDeviceTime(polls int) string {
	return fmt.Sprintf(`time <= now() - $3::interval AND time > now() - make_interval(secs => %d.0 * d.poll_interval_sec)`, polls)
}

// latest reads the newest value of each target. The query may return more than one.
func (s *Store) latest(ctx context.Context, metric, query string, args ...any) ([]LatestSample, error) {
	rows, err := s.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	type target struct{ device, iface int64 }
	at := map[target]int{}
	var out []LatestSample
	for rows.Next() {
		ls := LatestSample{Metric: metric}
		if err := rows.Scan(&ls.DeviceID, &ls.IfID, &ls.Value, &ls.Time); err != nil {
			return nil, err
		}
		t := target{device: ls.DeviceID}
		if ls.IfID != nil {
			t.iface = *ls.IfID
		}
		i, known := at[t]
		switch {
		case !known:
			at[t] = len(out)
			out = append(out, ls)
		case ls.Time.After(out[i].Time):
			out[i] = ls
		}
	}
	return out, rows.Err()
}

// LatestDeviceMetricAll returns the newest value of one metric for every device, with a longer
// window for one that is polled seldom, as LatestInterfaceMetric does.
func (s *Store) LatestDeviceMetricAll(ctx context.Context, tenantID int64, metric string, window time.Duration) ([]LatestSample, error) {
	return s.latest(ctx, metric, `
		(SELECT DISTINCT ON (device_id) device_id, if_id, value, time
		   FROM metrics
		  WHERE tenant_id = $1 AND if_id IS NULL
		    AND metric = $2 AND time > now() - $3::interval
		  ORDER BY device_id, time DESC)
		UNION ALL
		SELECT m.* FROM devices d CROSS JOIN LATERAL (
		       SELECT device_id, if_id, value, time
		         FROM metrics
		        WHERE device_id = d.id AND if_id IS NULL AND metric = $2 AND `+slowDeviceTime(2)+`
		        ORDER BY time DESC LIMIT 1) m
		 WHERE `+slowDevice(2), tenantID, metric, window.String())
}

// AnsweringSince returns since when each device has answered every poll within a window: SNMP, or
// ping where SNMP is not used. A device is left out if it failed the last poll, or has answered
// only one since it did. For a device that is polled seldom the window is as long as three polls
// take: in a shorter one there would never be two.
func (s *Store) AnsweringSince(ctx context.Context, tenantID int64, window time.Duration) (map[int64]time.Time, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT DISTINCT ON (device_id) device_id, COALESCE(since, now()), polls
		  FROM (SELECT device_id, metric, min(time) FILTER (WHERE lasts) AS since, count(*) FILTER (WHERE lasts) AS polls
		          FROM (SELECT device_id, metric, time,
		                       time > COALESCE(max(time) FILTER (WHERE value <= 0)
		                                       OVER (PARTITION BY device_id, metric), '-infinity') AS lasts
		                  FROM (SELECT device_id, metric, time, value
		                          FROM metrics
		                         WHERE tenant_id = $1 AND if_id IS NULL AND metric IN ($2, $4)
		                           AND time > now() - $3::interval
		                         UNION ALL
		                        SELECT m.* FROM devices d CROSS JOIN LATERAL (
		                               SELECT device_id, metric, time, value
		                                 FROM metrics
		                                WHERE device_id = d.id AND if_id IS NULL AND metric IN ($2, $4)
		                                  AND `+slowDeviceTime(3)+`) m
		                         WHERE `+slowDevice(3)+`) asked) polled
		         GROUP BY device_id, metric) answered
		 ORDER BY device_id, metric = $2 DESC`,
		tenantID, model.MetricSNMPReachable, window.String(), model.MetricICMPReachable)
	if err != nil {
		return nil, err
	}
	out := map[int64]time.Time{}
	var id int64
	var since time.Time
	var polls int
	_, err = pgx.ForEachRow(rows, []any{&id, &since, &polls}, func() error {
		if polls >= 2 {
			out[id] = since
		}
		return nil
	})
	return out, err
}

// SeriesPoint is one bucket of a downsampled range query.
type SeriesPoint struct {
	Time  time.Time `json:"t"`
	Avg   float64   `json:"avg"`
	Min   float64   `json:"min"`
	Max   float64   `json:"max"`
	Count int       `json:"n"`
}

// QueryRangeOpts selects a series.
type QueryRangeOpts struct {
	DeviceID int64
	IfID     *int64
	Metric   string
	From     time.Time
	To       time.Time
	// Buckets is the desired number of output points; the bucket width is derived
	// from it so a chart never receives more points than it can draw.
	Buckets int
}

// QueryRange returns a time-bucketed series. Bucketing happens in the database so a
// year of 30-second data does not cross the wire to render a 400-pixel chart.
func (s *Store) QueryRange(ctx context.Context, o QueryRangeOpts) ([]SeriesPoint, error) {
	if o.Buckets <= 0 || o.Buckets > 2000 {
		o.Buckets = 300
	}
	span := o.To.Sub(o.From)
	if span <= 0 {
		span = time.Hour
		o.From = o.To.Add(-span)
	}
	width := span / time.Duration(o.Buckets)
	if width < time.Second {
		width = time.Second
	}

	q := `
		SELECT to_timestamp(floor(extract(epoch FROM time) / $1) * $1) AS bucket,
		       avg(value), min(value), max(value), count(*)
		FROM metrics
		WHERE device_id = $2 AND metric = $3 AND time >= $4 AND time < $5
		  AND ` + ifPredicate(o.IfID) + `
		GROUP BY bucket ORDER BY bucket`

	args := []any{width.Seconds(), o.DeviceID, o.Metric, o.From, o.To}
	if o.IfID != nil {
		args = append(args, *o.IfID)
	}

	rows, err := s.pool.Query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []SeriesPoint
	for rows.Next() {
		var p SeriesPoint
		if err := rows.Scan(&p.Time, &p.Avg, &p.Min, &p.Max, &p.Count); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func ifPredicate(ifID *int64) string {
	if ifID == nil {
		return "if_id IS NULL"
	}
	return "if_id = $6"
}

// CounterState holds the previous reading of a monotonic counter so the poller can
// turn octet counters into rates without keeping state in memory across restarts.
type CounterState struct {
	Value float64
	Time  time.Time
}

// PreviousCounter returns the prior sample of a counter metric for rate derivation.
func (s *Store) PreviousCounter(ctx context.Context, deviceID int64, ifID *int64, metric string, before time.Time) (CounterState, bool, error) {
	q := `
		SELECT value, time FROM metrics
		WHERE device_id = $1 AND metric = $2 AND time < $3 AND ` +
		ifPredicateN(ifID, 4) + `
		ORDER BY time DESC LIMIT 1`
	args := []any{deviceID, metric, before}
	if ifID != nil {
		args = append(args, *ifID)
	}

	var cs CounterState
	err := s.pool.QueryRow(ctx, q, args...).Scan(&cs.Value, &cs.Time)
	if err == pgx.ErrNoRows {
		return cs, false, nil
	}
	if err != nil {
		return cs, false, err
	}
	return cs, true, nil
}

func ifPredicateN(ifID *int64, n int) string {
	if ifID == nil {
		return "if_id IS NULL"
	}
	return "if_id = $" + strconv.Itoa(n)
}

// MetricsStats reports ingestion health for self-monitoring (strategy §9.12).
type MetricsStats struct {
	SamplesLastHour int64     `json:"samples_last_hour"`
	DistinctMetrics int       `json:"distinct_metrics"`
	NewestSample    time.Time `json:"newest_sample"`
	Partitions      int       `json:"partitions"`
	Timescale       bool      `json:"timescale"`
}

// MetricsHealth returns ingestion statistics.
func (s *Store) MetricsHealth(ctx context.Context, tenantID int64) (MetricsStats, error) {
	var st MetricsStats
	st.Timescale = s.timescale
	err := s.pool.QueryRow(ctx, `
		SELECT count(*), count(DISTINCT metric), COALESCE(max(time), to_timestamp(0))
		FROM metrics WHERE tenant_id = $1 AND time > now() - interval '1 hour'`,
		tenantID).Scan(&st.SamplesLastHour, &st.DistinctMetrics, &st.NewestSample)
	if err != nil {
		return st, err
	}
	_ = s.pool.QueryRow(ctx, `
		SELECT count(*) FROM pg_class c
		JOIN pg_inherits i ON i.inhrelid = c.oid
		JOIN pg_class p ON p.oid = i.inhparent
		WHERE p.relname = 'metrics'`).Scan(&st.Partitions)
	return st, nil
}

// MetricNamesSeen returns the set of metric names this tenant has actually recorded
// within the window.
//
// The rule editor needs it to tell two very different situations apart: a metric that
// is not in the catalog (the rule cannot work) and a metric that is in the catalog but
// which nothing in this estate reports (the rule will save, enable, and then sit
// silent forever). The second is the more dangerous of the two, because a silent rule
// is indistinguishable from a healthy network.
//
// DISTINCT over a week of samples would be an expensive way to ask; this uses a
// loose index scan -- a recursive walk that skips to the next distinct metric rather
// than reading every row for each one -- so the cost is proportional to the number of
// metric names, not to the number of samples.
func (s *Store) MetricNamesSeen(ctx context.Context, tenantID int64, window time.Duration) (map[string]bool, error) {
	rows, err := s.pool.Query(ctx, `
		WITH RECURSIVE walk AS (
			SELECT (SELECT min(metric) FROM metrics WHERE tenant_id = $1) AS metric
			UNION ALL
			SELECT (SELECT min(m.metric) FROM metrics m
			        WHERE m.tenant_id = $1 AND m.metric > w.metric)
			FROM walk w WHERE w.metric IS NOT NULL
		)
		SELECT metric FROM walk
		WHERE metric IS NOT NULL
		  AND EXISTS (
		      SELECT 1 FROM metrics m
		      WHERE m.tenant_id = $1 AND m.metric = walk.metric
		        AND m.time > now() - $2::interval
		      LIMIT 1
		  )`,
		tenantID, window.String())
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	seen := map[string]bool{}
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		seen[name] = true
	}
	return seen, rows.Err()
}
