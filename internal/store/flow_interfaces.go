package store

import (
	"cmp"
	"context"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/pratapdalai/vantage-nms/internal/model"
)

// FlowInterface compares what flow data says about an interface with what the interface
// counted itself.
type FlowInterface struct {
	DeviceID int64   `json:"device_id"`
	Hostname string  `json:"hostname"`
	IfIndex  int64   `json:"if_index"`
	Name     string  `json:"name"`
	Alias    string  `json:"alias,omitempty"`
	SpeedBps int64   `json:"speed_bps"`
	InBps    float64 `json:"in_bps"`
	OutBps   float64 `json:"out_bps"`
	// Nil where the interface was not polled in that time.
	InCountedBps  *float64 `json:"in_counted_bps"`
	OutCountedBps *float64 `json:"out_counted_bps"`
	// ComparedSec is how much of the window the figures are about: the part in which the
	// device sent flow data, and the interface was polled if it was polled at all.
	ComparedSec int `json:"compared_sec"`

	id int64
}

// FlowInterfaces is what flow data says about interfaces, against their counters.
type FlowInterfaces struct {
	From, To time.Time
	// Seen are the interfaces in flow data, busiest first.
	Seen []FlowInterface
	// Unseen are interfaces of the same devices that carried traffic, by their counters, and
	// that no flow data mentions.
	Unseen []FlowInterface
}

const (
	// flowBucket is the grain of the comparison. Each interface is polled at least once in
	// most of them.
	flowBucket = 10 * time.Minute
	// unseenFrom is how busy an interface has to be for it to matter that no flow data
	// mentions it, in bits a second.
	unseenFrom = 100000
)

// FlowInterfaces lists the interfaces with traffic in flow data, each with the average its
// counters give for the same time, and the busy ones that flow data does not mention.
//
// This is how a missing sampling rate is found, or an interface on which nobody turned the
// export on. Nothing in flow data itself can show either: the figures are only smaller.
//
// Both averages are over the same minutes, those in which there is flow data from the
// device and a sample of the interface. Otherwise a device that began to export an hour ago
// would seem, over a day, to account for a twenty-fourth of its traffic, and whoever looks
// would correct a sampling rate that is right.
func (s *Store) FlowInterfaces(ctx context.Context, tenantID int64, f model.FlowFilter, limit int) (FlowInterfaces, error) {
	ans := FlowInterfaces{From: f.From.UTC().Truncate(time.Minute), To: f.To.UTC().Truncate(time.Minute)}
	type port struct{ device, ifindex int64 }
	var (
		flows = map[port]map[int64][2]float64{} // bytes in and out, by bucket
		heard = map[int64]map[int64]bool{}      // the buckets with flow data from a device
	)
	err := s.flowRead(ctx, func(ctx context.Context, tx pgx.Tx) error {
		args := sqlArgs{tenantID, ans.From, ans.To, flowBucket.Seconds()}
		device := ""
		if f.DeviceID != nil {
			device = " AND device_id = " + args.add(*f.DeviceID)
		}
		rows, err := tx.Query(ctx, `
			WITH m AS (
				SELECT date_trunc('hour', time, 'UTC') AS hour, floor(extract(epoch FROM time) / $4)::bigint AS bucket,
					device_id, in_if, out_if, egress, sum(bytes) AS bytes
				FROM flow_minutes WHERE tenant_id = $1 AND time >= $2 AND time < $3`+device+` GROUP BY 1, 2, 3, 4, 5, 6
			), `+sidesCTE(`tenant_id = $1 AND hour >= date_trunc('hour', $2::timestamptz, 'UTC') AND hour < $3`+device)+`
			SELECT m.device_id, m.bucket, m.in_if, m.out_if, sum(m.bytes)::float8 FROM m`+joinSides+` GROUP BY 1, 2, 3, 4`, args...)
		if err != nil {
			return err
		}
		add := func(p port, bucket int64, in, out float64) {
			if p.ifindex == 0 {
				return // the exporter does not know
			}
			if flows[p] == nil {
				flows[p] = map[int64][2]float64{}
			}
			v := flows[p][bucket]
			flows[p][bucket] = [2]float64{v[0] + in, v[1] + out}
		}
		var (
			dev, bucket, in, out int64
			bytes                float64
		)
		if _, err := pgx.ForEachRow(rows, []any{&dev, &bucket, &in, &out, &bytes}, func() error {
			if heard[dev] == nil {
				heard[dev] = map[int64]bool{}
			}
			heard[dev][bucket] = true
			add(port{dev, in}, bucket, bytes, 0)
			add(port{dev, out}, bucket, 0, bytes)
			return nil
		}); err != nil {
			return err
		}
		if len(flows) == 0 {
			return nil
		}
		// The first and the last are seldom whole: collection began in one, and for the other
		// more is still to come.
		devices := make([]int64, 0, len(heard))
		for dev, buckets := range heard {
			devices = append(devices, dev)
			if len(buckets) >= 3 {
				first, last := int64(1<<62), int64(0)
				for b := range buckets {
					first, last = min(first, b), max(last, b)
				}
				delete(buckets, first)
				delete(buckets, last)
			}
		}

		byName, hosts := map[port]FlowInterface{}, map[int64]string{}
		if rows, err = tx.Query(ctx, `
			SELECT COALESCE(f.id, 0), d.id, d.hostname, COALESCE(f.ifindex, 0), COALESCE(f.name, ''), COALESCE(f.alias, ''), COALESCE(f.speed_bps, 0)
			FROM devices d LEFT JOIN interfaces f ON f.device_id = d.id WHERE d.tenant_id = $1 AND d.id = ANY($2)`, tenantID, devices); err != nil {
			return err
		}
		var i FlowInterface
		if _, err := pgx.ForEachRow(rows, []any{&i.id, &i.DeviceID, &i.Hostname, &i.IfIndex, &i.Name, &i.Alias, &i.SpeedBps}, func() error {
			hosts[i.DeviceID] = i.Hostname
			if i.id != 0 {
				byName[port{i.DeviceID, i.IfIndex}] = i
			}
			return nil
		}); err != nil {
			return err
		}

		// The busiest are picked before they are compared: the counters of all of them could be
		// millions of samples.
		busiest := make([]port, 0, len(flows))
		most := map[port]float64{}
		for p, buckets := range flows {
			var in, out float64
			for _, v := range buckets {
				in, out = in+v[0], out+v[1]
			}
			most[p] = max(in, out)
			busiest = append(busiest, p)
		}
		slices.SortFunc(busiest, func(a, b port) int {
			return cmp.Or(cmp.Compare(most[b], most[a]), cmp.Compare(a.device, b.device), cmp.Compare(a.ifindex, b.ifindex))
		})
		busiest = busiest[:min(len(busiest), limit)]

		var ids, silent []int64
		for _, p := range busiest {
			if i, ok := byName[p]; ok {
				ids = append(ids, i.id)
			}
		}
		silentPorts := map[int64]port{}
		for p, i := range byName {
			if flows[p] == nil {
				silent, silentPorts[i.id] = append(silent, i.id), p
			}
		}
		counted, err := countedBuckets(ctx, tx, ids, ans.From, ans.To)
		if err != nil {
			return err
		}
		for _, p := range busiest {
			i := byName[p]
			i.DeviceID, i.Hostname, i.IfIndex = p.device, hosts[p.device], p.ifindex
			i.compare(flows[p], counted[i.id], heard[p.device], ans.From, ans.To)
			ans.Seen = append(ans.Seen, i)
		}

		// Of the others, the last hour is enough to tell which are in use.
		recent := ans.From
		if at := ans.To.Add(-time.Hour); at.After(recent) {
			recent = at
		}
		if counted, err = countedBuckets(ctx, tx, silent, recent, ans.To); err != nil {
			return err
		}
		for id, buckets := range counted {
			i := byName[silentPorts[id]]
			all := map[int64]bool{}
			for b := range buckets {
				all[b] = true
			}
			i.compare(nil, buckets, all, recent, ans.To)
			if deref(i.InCountedBps) >= unseenFrom || deref(i.OutCountedBps) >= unseenFrom {
				ans.Unseen = append(ans.Unseen, i)
			}
		}
		slices.SortFunc(ans.Unseen, func(a, b FlowInterface) int {
			return cmp.Or(cmp.Compare(max(deref(b.InCountedBps), deref(b.OutCountedBps)), max(deref(a.InCountedBps), deref(a.OutCountedBps))),
				cmp.Compare(a.id, b.id))
		})
		ans.Unseen = ans.Unseen[:min(len(ans.Unseen), limit)]
		return nil
	})
	return ans, err
}

func deref(v *float64) float64 {
	if v == nil {
		return 0
	}
	return *v
}

// countedBuckets reads the average of the counters of some interfaces for each bucket, in
// and out. A direction without samples is negative.
func countedBuckets(ctx context.Context, tx pgx.Tx, ids []int64, from, to time.Time) (map[int64]map[int64][2]float64, error) {
	out := map[int64]map[int64][2]float64{}
	if len(ids) == 0 {
		return out, nil
	}
	// One look into the index for each interface. Left to itself the planner may read all
	// samples of the day.
	rows, err := tx.Query(ctx, `
		SELECT i.id, x.bucket, x.in_bps, x.out_bps FROM unnest($1::bigint[]) i(id) CROSS JOIN LATERAL (
			SELECT floor(extract(epoch FROM time) / $2)::bigint AS bucket,
				COALESCE(avg(value) FILTER (WHERE metric = $3), -1) AS in_bps, COALESCE(avg(value) FILTER (WHERE metric = $4), -1) AS out_bps
			FROM metrics WHERE if_id = i.id AND metric IN ($3, $4) AND time >= $5 AND time < $6 GROUP BY 1
		) x`, ids, flowBucket.Seconds(), model.MetricIfInBps, model.MetricIfOutBps, from, to)
	if err != nil {
		return nil, err
	}
	var (
		id, bucket int64
		v          [2]float64
	)
	_, err = pgx.ForEachRow(rows, []any{&id, &bucket, &v[0], &v[1]}, func() error {
		if out[id] == nil {
			out[id] = map[int64][2]float64{}
		}
		out[id][bucket] = v
		return nil
	})
	return out, err
}

// compare fills in the averages, over the buckets that say something about both.
func (i *FlowInterface) compare(flows, counted map[int64][2]float64, heard map[int64]bool, from, to time.Time) {
	var (
		bytes, bits [2]float64 // bits counted by the interface
		secs        float64
		polled      [2]float64 // seconds
	)
	for b := range heard {
		c, ok := counted[b]
		if len(counted) > 0 && !ok {
			continue
		}
		start, end := time.Unix(b*int64(flowBucket/time.Second), 0), time.Unix((b+1)*int64(flowBucket/time.Second), 0)
		if start.Before(from) {
			start = from
		}
		if end.After(to) {
			end = to
		}
		n := end.Sub(start).Seconds()
		if n <= 0 {
			continue
		}
		secs += n
		for side := range bytes {
			bytes[side] += flows[b][side]
			if ok && c[side] >= 0 {
				bits[side] += c[side] * n
				polled[side] += n
			}
		}
	}
	if secs == 0 {
		// Polling began only just now, in the part that was left out for not being whole.
		// What flow data says stands without it.
		if len(counted) > 0 {
			i.compare(flows, nil, heard, from, to)
		}
		return
	}
	i.ComparedSec = int(secs)
	i.InBps, i.OutBps = bytes[0]*8/secs, bytes[1]*8/secs
	average := func(side int) *float64 {
		if polled[side] == 0 {
			return nil
		}
		v := bits[side] / polled[side]
		return &v
	}
	i.InCountedBps, i.OutCountedBps = average(0), average(1)
}
