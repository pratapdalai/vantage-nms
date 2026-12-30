package store

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/pratapdalai/vantage-nms/internal/model"
)

// FlowSender is what the collector knows about an address that flow data comes from.
type FlowSender struct {
	State    model.EventSourceState
	DeviceID int64
	// Sampling is the rate an operator has set, 0 for none.
	Sampling uint32
}

// FlowSenders returns every address flow data would be accepted from, and the ones it is
// known not to be.
//
// It is all of them at once, and not a lookup for each datagram, because the port has no
// authentication: a flood from invented addresses would otherwise be a flood of queries.
//
// An address that two devices have -- a virtual gateway, or the same private range in two
// VRFs -- belongs to neither until somebody says which. Guessing would file one device's
// traffic under another.
func (s *Store) FlowSenders(ctx context.Context, tenantID int64) (map[netip.Addr]FlowSender, error) {
	out := map[netip.Addr]FlowSender{}
	rows, err := s.pool.Query(ctx, `
		SELECT host(addr), min(device_id), count(DISTINCT device_id), bool_or(mgmt), min(device_id) FILTER (WHERE mgmt)
		FROM (
			SELECT mgmt_ip AS addr, id AS device_id, TRUE AS mgmt FROM devices WHERE tenant_id = $1
			UNION ALL
			SELECT host(addr)::inet, device_id, FALSE FROM interface_addresses WHERE tenant_id = $1
		) a GROUP BY host(addr)`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var (
			addr  string
			id, n int64
			mgmt  bool
			byIP  *int64
		)
		if err := rows.Scan(&addr, &id, &n, &mgmt, &byIP); err != nil {
			return nil, err
		}
		ip, err := netip.ParseAddr(addr)
		if err != nil {
			continue
		}
		switch {
		case mgmt:
			out[ip] = FlowSender{State: model.SourceResolved, DeviceID: *byIP}
		case n == 1:
			out[ip] = FlowSender{State: model.SourceResolved, DeviceID: id}
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	decided, err := s.pool.Query(ctx, `
		SELECT host(source_ip), state, device_id, decided, sampling_override
		FROM flow_exporters WHERE tenant_id = $1 AND (decided OR sampling_override > 0)`, tenantID)
	if err != nil {
		return nil, err
	}
	defer decided.Close()
	for decided.Next() {
		var (
			addr, state string
			device      *int64
			byHand      bool
			rate        int64
		)
		if err := decided.Scan(&addr, &state, &device, &byHand, &rate); err != nil {
			return nil, err
		}
		ip, err := netip.ParseAddr(addr)
		if err != nil {
			continue
		}
		snd := out[ip]
		if byHand {
			switch {
			case model.EventSourceState(state) == model.SourceIgnored:
				snd = FlowSender{State: model.SourceIgnored}
			// The device can have been deleted since. Then inventory decides again.
			case model.EventSourceState(state) == model.SourceResolved && device != nil:
				snd = FlowSender{State: model.SourceResolved, DeviceID: *device}
			}
		}
		if snd.State == "" {
			continue
		}
		snd.Sampling = uint32(rate)
		out[ip] = snd
	}
	return out, decided.Err()
}

// EnsureFlowPartitions pre-creates daily partitions from yesterday through +ahead days.
// Yesterday, because a flow is counted in the minutes it took place in.
func (s *Store) EnsureFlowPartitions(ctx context.Context, ahead int) error {
	today := time.Now().UTC().Truncate(24 * time.Hour)
	for i := -1; i <= ahead; i++ {
		day := today.AddDate(0, 0, i)
		if _, err := s.pool.Exec(ctx, `SELECT ensure_flow_partition($1::date)`, day); err != nil {
			return fmt.Errorf("ensure flow partition %s: %w", day.Format("2006-01-02"), err)
		}
	}
	return nil
}

// FlowMinutesFrom is the day that the minutes begin with, if traffic from before that is
// known by the hour. It is zero otherwise. How long they are kept says less than that: the
// time may have been shorter until yesterday.
func (s *Store) FlowMinutesFrom(ctx context.Context, tenantID int64) (from time.Time, err error) {
	err = s.pool.QueryRow(ctx, `
		SELECT to_timestamp(min(right(c.relname, 8)) || ' 00+00', 'YYYYMMDD HH24TZH')
		FROM pg_inherits i JOIN pg_class c ON c.oid = i.inhrelid
		WHERE i.inhparent = 'flow_minutes'::regclass AND c.relname ~ '_[0-9]{8}$'
		HAVING min(right(c.relname, 8)) IS NOT NULL AND EXISTS (
			SELECT 1 FROM flow_hour_writes w WHERE w.tenant_id = $1 AND w.hour < to_timestamp(min(right(c.relname, 8)) || ' 00+00', 'YYYYMMDD HH24TZH'))`,
		tenantID).Scan(&from)
	if errors.Is(err, pgx.ErrNoRows) {
		return time.Time{}, nil
	}
	return from.UTC(), err
}

// DropFlowPartitionsBefore removes partitions wholly older than each table's cutoff. A zero
// cutoff keeps everything. Minutes only go once they have been added up by the hour.
func (s *Store) DropFlowPartitionsBefore(ctx context.Context, minutes, hours time.Time, keep FlowKeep) (int, error) {
	n := 0
	if !minutes.IsZero() {
		if err := s.sumBeforeDropping(ctx, minutes.UTC().Truncate(24*time.Hour), hours, keep); err != nil {
			return 0, err
		}
	}
	for parent, cutoff := range map[string]time.Time{"flow_minutes": minutes, "flow_hours": hours} {
		if cutoff.IsZero() {
			continue
		}
		d, err := s.dropPartitionsBefore(ctx, parent, cutoff)
		n += d
		if err != nil {
			return n, err
		}
	}
	for _, q := range []string{
		`DELETE FROM flow_exporter_hours WHERE hour < now() - interval '30 days'`,
		`DELETE FROM flow_batches WHERE written_at < now() - interval '1 day'`,
		// An address that nobody has claimed, and that has stopped, was most likely a
		// mistake or an attempt.
		`DELETE FROM flow_exporters WHERE state = 'unknown' AND NOT decided AND last_seen < now() - interval '7 days'`,
	} {
		if _, err := s.pool.Exec(ctx, q); err != nil {
			return n, err
		}
	}
	if !minutes.IsZero() {
		// Only read together with the minutes.
		if _, err := s.pool.Exec(ctx, `DELETE FROM flow_pairs WHERE hour < $1`, minutes.UTC().Truncate(24*time.Hour)); err != nil {
			return n, err
		}
	}
	if !hours.IsZero() {
		for _, t := range []string{"flow_hour_writes", "flow_hour_sums"} {
			if _, err := s.pool.Exec(ctx, `DELETE FROM `+t+` WHERE hour < $1`, hours.UTC().Truncate(24*time.Hour)); err != nil {
				return n, err
			}
		}
	}
	return n, nil
}

// sumBeforeDropping adds up what is left of the hours before a day. Late data has an hour
// added up again, and if collection stops in between, the sum that is there is an old one:
// it would be passed over for minutes that no longer exist.
func (s *Store) sumBeforeDropping(ctx context.Context, day, hours time.Time, keep FlowKeep) error {
	const stale = `
		SELECT DISTINCT w.tenant_id FROM flow_hour_writes w LEFT JOIN flow_hour_sums s USING (tenant_id, hour)
		WHERE w.hour < $1 AND w.hour >= $2 AND s.writes IS DISTINCT FROM w.writes`
	left := func() ([]int64, error) {
		rows, err := s.pool.Query(ctx, stale, day, hours) // the ones that are going too do not matter
		if err != nil {
			return nil, err
		}
		return pgx.CollectRows(rows, pgx.RowTo[int64])
	}
	tenants, err := left()
	if err != nil || len(tenants) == 0 {
		return err
	}
	keep.Rest = 0
	for _, t := range tenants {
		if _, err := s.SumFlowHours(ctx, t, day, keep, 1000); err != nil {
			return fmt.Errorf("the minutes before %s are kept: %w", day.Format("2006-01-02"), err)
		}
	}
	if tenants, err = left(); err == nil && len(tenants) > 0 {
		err = fmt.Errorf("the minutes before %s are kept: they have not all been added up by the hour yet", day.Format("2006-01-02"))
	}
	return err
}

// mostBytes is a sum in SQL, in what the column can hold. There is no real traffic near it,
// but there are devices with a broken counter, and one of them must not make every query,
// or every write, of everybody fail.
func mostBytes(sum string) string { return "LEAST(" + sum + ", 9223372036854775807)::bigint" }

func addBounded(a, b int64) int64 {
	if s := a + b; s >= a {
		return s
	}
	return math.MaxInt64
}

// IsUnreachable reports that the database is away, or takes nothing from anybody. Trying
// again is right for as long as that lasts.
func IsUnreachable(err error) bool {
	var (
		pg      *pgconn.PgError
		connect *pgconn.ConnectError
	)
	switch {
	case err == nil:
		return false
	case errors.As(err, &connect):
		return true
	case errors.As(err, &pg):
		switch pg.Code[:2] {
		case "08", "53", "57": // connections, room, and an operator who stops it
			return pg.Code != "57014"
		}
		return pg.Code == "25006" // a standby
	}
	return !errors.Is(err, context.DeadlineExceeded) && !errors.Is(err, context.Canceled)
}

// WriteFlows stores a batch, and notes which hours have changed, all or nothing. A batch
// that has been stored before is left alone.
func (s *Store) WriteFlows(ctx context.Context, tenantID int64, batch string, rows []model.FlowRow) error {
	if len(rows) == 0 {
		return nil
	}
	type pair struct {
		hour              time.Time
		device, in, outIf int64
		egress            bool
	}
	hours, pairs := map[time.Time]bool{}, map[pair][3]int64{}
	for i := range rows {
		r := &rows[i]
		h := r.Time.UTC().Truncate(time.Hour)
		hours[h] = true
		p := pair{h, r.DeviceID, int64(r.InIf), int64(r.OutIf), r.Egress}
		pairs[p] = [3]int64{addBounded(pairs[p][0], r.Bytes), addBounded(pairs[p][1], r.Packets), max(pairs[p][2], r.Rate, 1)}
	}
	return s.InTx(ctx, func(tx pgx.Tx) error {
		if tag, err := tx.Exec(ctx, `INSERT INTO flow_batches (id) VALUES ($1) ON CONFLICT DO NOTHING`, batch); err != nil || tag.RowsAffected() == 0 {
			return err
		}
		if _, err := tx.CopyFrom(ctx, pgx.Identifier{"flow_minutes"}, []string{
			"time", "tenant_id", "device_id", "in_if", "out_if", "egress", "folded",
			"conv", "src", "dst", "src_port", "dst_port", "proto", "app_port", "tos", "tcp_flags",
			"src_as", "dst_as", "bytes", "packets", "flows",
		}, pgx.CopyFromSlice(len(rows), func(i int) ([]any, error) {
			r := &rows[i]
			return []any{
				r.Time, tenantID, r.DeviceID, int64(r.InIf), int64(r.OutIf), r.Egress, r.Folded,
				conversationID(r), r.Src, r.Dst, int32(r.SrcPort), int32(r.DstPort), int16(r.Proto), int32(r.AppPort), int16(r.TOS), int16(r.TCPFlags),
				int64(r.SrcAS), int64(r.DstAS), r.Bytes, r.Packets, r.Flows,
			}, nil
		})); err != nil {
			return err
		}
		// In one order, so that two collectors writing the same hours cannot each hold the
		// one the other wants.
		_, err := tx.Exec(ctx, `
			INSERT INTO flow_hour_writes (tenant_id, hour)
			SELECT $1, h FROM unnest($2::timestamptz[]) h ORDER BY h
			ON CONFLICT (tenant_id, hour) DO UPDATE SET writes = flow_hour_writes.writes + 1`,
			tenantID, keysOf(hours))
		if err != nil {
			return err
		}
		var (
			at             []time.Time
			dev, in, outIf []int64
			egress         []bool
			bytes, packets []int64
			rates          []int64
		)
		for p, n := range pairs {
			at, dev, in, outIf = append(at, p.hour), append(dev, p.device), append(in, p.in), append(outIf, p.outIf)
			egress, bytes, packets = append(egress, p.egress), append(bytes, n[0]), append(packets, n[1])
			rates = append(rates, n[2])
		}
		_, err = tx.Exec(ctx, `
			INSERT INTO flow_pairs AS p (tenant_id, hour, device_id, in_if, out_if, egress, bytes, packets, rate)
			SELECT $1, u.* FROM unnest($2::timestamptz[], $3::bigint[], $4::bigint[], $5::bigint[], $6::boolean[], $7::bigint[], $8::bigint[], $9::bigint[]) u
			ORDER BY 2, 3, 4, 5, 6
			ON CONFLICT (tenant_id, hour, device_id, in_if, out_if, egress)
			DO UPDATE SET bytes = `+mostBytes("p.bytes::numeric + EXCLUDED.bytes")+`,
				packets = `+mostBytes("p.packets::numeric + EXCLUDED.packets")+`, rate = GREATEST(p.rate, EXCLUDED.rate)`,
			tenantID, at, dev, in, outIf, egress, bytes, packets, rates)
		return err
	})
}

func keysOf(m map[time.Time]bool) []time.Time {
	out := make([]time.Time, 0, len(m))
	for t := range m {
		out = append(out, t)
	}
	return out
}

// IsMissingPartition reports a write into a day that no partition covers.
func IsMissingPartition(err error) bool {
	var pg *pgconn.PgError
	return errors.As(err, &pg) && pg.Code == "23514"
}

// FlowTally is what one address sent since the last time, and what is known about it.
type FlowTally struct {
	SourceIP     netip.Addr
	State        model.EventSourceState
	DeviceID     int64
	Format       string
	AgentIP      netip.Addr
	Sampling     int64
	SamplingSeen bool
	ClockSkewSec int64
	Held         int64
	LastSeen     time.Time
	// Described is what it has said about its records, nil if that has not changed.
	Described []byte
	model.FlowCounts
}

// maxUnknownExporters bounds the addresses kept that no device has. Anybody who can reach
// the port can invent more of them than there is room for.
const maxUnknownExporters = 1000

// stillDecided is that somebody has said whose an address is, or that nobody's, and that it
// still means something: a device they chose can have been deleted.
const stillDecided = `(decided AND NOT (state = 'resolved' AND device_id IS NULL))`

// FlowDescriptions returns what the exporters heard from since a moment have said about
// their records. See FlowTally.Described.
func (s *Store) FlowDescriptions(ctx context.Context, tenantID int64, since time.Time) (map[netip.Addr][]byte, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT host(source_ip), described::text FROM flow_exporters
		WHERE tenant_id = $1 AND last_seen >= $2 AND described IS NOT NULL`, tenantID, since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[netip.Addr][]byte{}
	for rows.Next() {
		var addr, described string
		if err := rows.Scan(&addr, &described); err != nil {
			return nil, err
		}
		if ip, err := netip.ParseAddr(addr); err == nil {
			out[ip] = []byte(described)
		}
	}
	return out, rows.Err()
}

// RecordFlowExporters adds up what each address sent.
func (s *Store) RecordFlowExporters(ctx context.Context, tenantID int64, tallies []FlowTally) error {
	return s.InTx(ctx, func(tx pgx.Tx) error {
		var unknown int64
		if err := tx.QueryRow(ctx, `
			SELECT count(*) FROM flow_exporters WHERE tenant_id = $1 AND state = 'unknown'`, tenantID).Scan(&unknown); err != nil {
			return err
		}
		for _, t := range tallies {
			var agent, device any
			if t.AgentIP.IsValid() && t.AgentIP != t.SourceIP {
				agent = t.AgentIP
			}
			if t.DeviceID != 0 {
				device = t.DeviceID
			}
			var described any
			if t.Described != nil {
				described = string(t.Described)
			}
			insert := t.State != model.SourceUnknown || unknown < maxUnknownExporters
			// What somebody has decided stays. A device that is gone by now is left out, so
			// that one deletion does not cost everybody their counts.
			tag, err := tx.Exec(ctx, `
				UPDATE flow_exporters SET
					state = CASE WHEN `+stillDecided+` THEN state ELSE $3 END,
					device_id = CASE WHEN `+stillDecided+` THEN device_id ELSE (SELECT id FROM devices WHERE id = $4::bigint) END,
					decided = `+stillDecided+`, described = COALESCE($12::jsonb, described),
					format = COALESCE(NULLIF($5, ''), format), agent_ip = COALESCE($6::inet, agent_ip),
					sampling = CASE WHEN $7 THEN $8 ELSE sampling END,
					clock_skew_sec = CASE WHEN $5 <> '' THEN $9 ELSE clock_skew_sec END,
					held = $10, last_seen = GREATEST(last_seen, $11)
				WHERE tenant_id = $1 AND source_ip = $2`,
				tenantID, t.SourceIP, string(t.State), device, t.Format, agent,
				t.SamplingSeen, t.Sampling, t.ClockSkewSec, t.Held, t.LastSeen, described)
			if err != nil {
				return err
			}
			if tag.RowsAffected() == 0 {
				if !insert {
					continue
				}
				if _, err := tx.Exec(ctx, `
					INSERT INTO flow_exporters (tenant_id, source_ip, state, device_id, format, agent_ip,
						sampling, clock_skew_sec, held, first_seen, last_seen, described)
					VALUES ($1, $2, $3, (SELECT id FROM devices WHERE id = $4::bigint), $5, $6::inet, $7, $8, $9, $10, $10, $11::jsonb)
					ON CONFLICT (tenant_id, source_ip) DO NOTHING`,
					tenantID, t.SourceIP, string(t.State), device, t.Format, agent,
					t.Sampling, t.ClockSkewSec, t.Held, t.LastSeen, described); err != nil {
					return err
				}
				if t.State == model.SourceUnknown {
					unknown++
				}
			}
			if _, err := tx.Exec(ctx, `
				INSERT INTO flow_exporter_hours AS h (tenant_id, source_ip, hour, datagrams, records, sequenced, lost,
					refused, limited, dropped, malformed, undescribed, unscaled)
				VALUES ($1, $2, date_trunc('hour', $3::timestamptz, 'UTC'), $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
				ON CONFLICT (tenant_id, source_ip, hour) DO UPDATE SET
					datagrams = h.datagrams + EXCLUDED.datagrams, records = h.records + EXCLUDED.records,
					sequenced = h.sequenced + EXCLUDED.sequenced, lost = h.lost + EXCLUDED.lost,
					refused = h.refused + EXCLUDED.refused, limited = h.limited + EXCLUDED.limited,
					dropped = h.dropped + EXCLUDED.dropped, malformed = h.malformed + EXCLUDED.malformed,
					undescribed = h.undescribed + EXCLUDED.undescribed, unscaled = h.unscaled + EXCLUDED.unscaled`,
				tenantID, t.SourceIP, t.LastSeen, t.Datagrams, t.Records, t.Sequenced, t.Lost,
				t.Refused, t.Limited, t.Dropped, t.Malformed, t.Undescribed, t.Unscaled); err != nil {
				return err
			}
		}
		return nil
	})
}

// ListFlowExporters returns every address flow data has come from, with what it sent since
// a moment.
func (s *Store) ListFlowExporters(ctx context.Context, tenantID int64, since time.Time) ([]model.FlowExporter, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT host(e.source_ip), CASE WHEN e.state = 'resolved' AND e.device_id IS NULL THEN 'unknown' ELSE e.state END,
			e.device_id, COALESCE(d.hostname, ''), `+stillDecided+`, e.format, host(e.agent_ip),
			e.sampling, e.sampling_override, e.clock_skew_sec, e.held, e.first_seen, e.last_seen,
			COALESCE(h.datagrams, 0), COALESCE(h.records, 0), COALESCE(h.sequenced, 0), GREATEST(COALESCE(h.lost, 0), 0),
			COALESCE(h.refused, 0), COALESCE(h.limited, 0), COALESCE(h.dropped, 0), COALESCE(h.malformed, 0),
			COALESCE(h.undescribed, 0), COALESCE(h.unscaled, 0)
		FROM flow_exporters e
		LEFT JOIN devices d ON d.id = e.device_id
		LEFT JOIN (
			SELECT source_ip, sum(datagrams)::bigint AS datagrams, sum(records)::bigint AS records,
				sum(sequenced)::bigint AS sequenced, sum(lost)::bigint AS lost, sum(refused)::bigint AS refused,
				sum(limited)::bigint AS limited, sum(dropped)::bigint AS dropped, sum(malformed)::bigint AS malformed,
				sum(undescribed)::bigint AS undescribed, sum(unscaled)::bigint AS unscaled
			FROM flow_exporter_hours WHERE tenant_id = $1 AND hour >= date_trunc('hour', $2::timestamptz, 'UTC')
			GROUP BY source_ip
		) h ON h.source_ip = e.source_ip
		WHERE e.tenant_id = $1
		ORDER BY e.state = 'resolved' AND e.device_id IS NOT NULL, d.hostname, e.source_ip`, tenantID, since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.FlowExporter{}
	for rows.Next() {
		var (
			e           model.FlowExporter
			addr, state string
			agent       *string
		)
		if err := rows.Scan(&addr, &state, &e.DeviceID, &e.Hostname, &e.Decided, &e.Format, &agent,
			&e.Sampling, &e.SamplingOverride, &e.ClockSkewSec, &e.Held, &e.FirstSeen, &e.LastSeen,
			&e.Datagrams, &e.Records, &e.Sequenced, &e.Lost, &e.Refused, &e.Limited, &e.Dropped, &e.Malformed,
			&e.Undescribed, &e.Unscaled); err != nil {
			return nil, err
		}
		e.State = model.EventSourceState(state)
		e.SourceIP, _ = netip.ParseAddr(addr)
		if agent != nil {
			e.AgentIP, _ = netip.ParseAddr(*agent)
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// DecideFlowExporter records what somebody has said about an address: whose it is, that it
// is to be ignored, or, with unknown, that inventory should decide again. A nil sampling
// leaves the rate alone. It returns what was so before.
func (s *Store) DecideFlowExporter(ctx context.Context, tenantID int64, ip netip.Addr, state model.EventSourceState, deviceID *int64, sampling *int64) (before FlowDecision, err error) {
	err = s.pool.QueryRow(ctx, `
		WITH before AS (
			SELECT state, device_id, sampling_override FROM flow_exporters WHERE tenant_id = $1 AND source_ip = $2 FOR UPDATE
		)
		UPDATE flow_exporters e SET
			state = CASE WHEN $3 = '' THEN e.state ELSE $3 END,
			device_id = CASE WHEN $3 = '' THEN e.device_id ELSE $4::bigint END,
			decided = CASE WHEN $3 = '' THEN e.decided ELSE $3 <> 'unknown' END,
			sampling_override = COALESCE($5, e.sampling_override)
		FROM before WHERE e.tenant_id = $1 AND e.source_ip = $2
		RETURNING before.state, before.device_id, before.sampling_override`, tenantID, ip, string(state), deviceID, sampling).
		Scan(&before.State, &before.DeviceID, &before.Sampling)
	if errors.Is(err, pgx.ErrNoRows) {
		err = ErrNotFound
	}
	return before, err
}

// FlowDecision is whose data an address sends, and the rate that was set for it.
type FlowDecision struct {
	State    string
	DeviceID *int64
	Sampling int64
}

// ---------------------------------------------------------------------------
// Adding up hours
// ---------------------------------------------------------------------------

// Hours are UTC's throughout. Without saying so they would be those of the database's time
// zone, and in India or Nepal those begin in the middle of the ones used here.

// Counting once.
//
// A device can account for packets as they come in, as they go out, or both, and then it
// reports everything twice. sidesCTE names the side to count for each pair of interfaces:
// the one that saw more of what went between them in that hour. See flow_pairs for why
// that is not decided by conversation. The same decision holds whatever a request filters
// by, so that the lines of a breakdown and the pages behind them agree.
func sidesCTE(where string) string {
	return `sides AS MATERIALIZED (
		SELECT DISTINCT ON (hour, device_id, in_if, out_if) hour, device_id, in_if, out_if, egress
		FROM flow_pairs WHERE ` + where + `
		ORDER BY hour, device_id, in_if, out_if, bytes DESC, packets DESC, egress
	)`
}

// joinSides leaves the rows of m that were seen from the side to count.
const joinSides = ` JOIN sides ON sides.hour = m.hour AND sides.device_id = m.device_id
		AND sides.in_if = m.in_if AND sides.out_if = m.out_if AND sides.egress = m.egress`

// A conversation that crosses several devices is reported by each. seenByCTE names the
// device to count for each conversation, from the rows of d: within an hour, or the part of
// it that was asked for, the one that looked at most of its packets, and of several that
// looked at as many, the one that saw most. A device that samples is only believed where no
// better one has seen the conversation: what it caught of a short one stands for many
// others, which would be counted a second time. The most and not the first, because others
// may have joined late or lost records; and one, not the average, because the figures have
// to add up to something that was measured. A conversation that moved from one path to
// another within the hour is therefore counted low.
//
// The exception is a device that samples and yet knows better: it caught so many packets
// of the conversation that chance does not explain the figure, and the figure is more than
// twice that of the better witness. That one then saw only the end of it, or it samples as
// well and does not say so. The figure is that of one way through the device: of a core
// router with a firewall attached to it, every packet passes the core twice.
//
// Where several devices sample, this errs the other way for short conversations: each
// catches some that the others missed, and nothing in the data says that those crossed
// them too. Whoever shows the estate's total has to say so.
//
// What was added together because it was small has no conversations to compare. Of that,
// sharesCTE counts for each device the share that it was left of the rest, by protocol. A
// device whose conversations nobody else has seen counts in full. Two that see all the same
// ones share them, and share what they added up in the same proportion. Of a protocol that
// has nothing but small conversations, such as ICMP, it is the share of everything the
// device reported in that hour.
//
// where is the condition for flow_pairs, as for sidesCTE. The rates are those that the
// figures were multiplied by when they came in, whatever has become of the exporter since.
func seenByCTE(where string) string {
	return `rates AS (
		SELECT hour, device_id, max(rate) AS rate FROM flow_pairs WHERE ` + where + ` GROUP BY 1, 2
	), seen_by AS (
		SELECT DISTINCT ON (hour, conv) hour, conv, by_device
		FROM (
			SELECT *, most_p >= 30 * rate AND most > 2 * first_value(b) OVER best AS better, row_number() OVER best AS place
			FROM (
				SELECT seen.*, COALESCE(rate, 1) AS rate FROM (
					SELECT hour, conv, by_device, sum(b) AS b, sum(p) AS p, max(b) AS most, max(p) AS most_p
					FROM (SELECT hour, conv, by_device, sum(bytes) AS b, sum(packets) AS p FROM d WHERE NOT folded GROUP BY 1, 2, 3, way_in, way_out) ways
					GROUP BY 1, 2, 3
				) seen LEFT JOIN rates ON rates.device_id = by_device AND rates.hour = seen.hour
			) x WINDOW best AS (PARTITION BY hour, conv ORDER BY rate, b DESC, p DESC, by_device)
		) y
		ORDER BY hour, conv, better DESC, CASE WHEN better THEN most END DESC, place
	)`
}

const joinSeenBy = ` JOIN seen_by ON seen_by.hour = d.hour AND seen_by.conv = d.conv AND seen_by.by_device = d.by_device`

const sharesCTE = `shares AS MATERIALIZED (
		SELECT d.hour, d.by_device, d.of_proto,
			COALESCE(sum(d.bytes) FILTER (WHERE seen_by.hour IS NOT NULL), 0) AS won, sum(d.bytes) AS had
		FROM d LEFT` + joinSeenBy + ` WHERE NOT d.folded GROUP BY 1, 2, 3 HAVING sum(d.bytes) > 0
	), all_shares AS (
		SELECT hour, by_device, sum(won) AS won, sum(had) AS had FROM shares GROUP BY 1, 2
	)`

// sharedOut is the part of a figure of something added together that counts for the estate.
// It multiplies first: a share that has been rounded can put the result on the other side
// of a half.
func sharedOut(col string) string {
	return `round(` + col + ` * COALESCE(shares.won, all_shares.won, 1) / COALESCE(shares.had, all_shares.had, 1))::bigint`
}

// conversationID stands for everything that tells one conversation from another. Comparing
// that itself, two addresses and all, made an hour of a middling estate take nine seconds.
// Two different ones with the same number would be taken for one. Among a million there is
// one chance in thirty million of a pair.
func conversationID(r *model.FlowRow) int64 {
	var b [39]byte
	src, dst := r.Src.As16(), r.Dst.As16()
	copy(b[:], src[:])
	copy(b[16:], dst[:])
	binary.BigEndian.PutUint16(b[32:], r.SrcPort)
	binary.BigEndian.PutUint16(b[34:], r.DstPort)
	binary.BigEndian.PutUint16(b[36:], r.AppPort)
	b[38] = r.Proto
	h := sha256.Sum256(b[:])
	return int64(binary.BigEndian.Uint64(h[:]))
}

// FlowKeep is what stays apart when an hour is added up.
type FlowKeep struct {
	// PerDevice is how many conversations of each device keep a row of their own.
	PerDevice int
	// Rest is how long an hour that has been added up is left alone, even though more has
	// come in for it. Half-hour-long conversations go on arriving for the hour before, and
	// it would otherwise be added up afresh every minute. Until then it is read from the
	// minutes.
	Rest time.Duration
}

// SumFlowHours adds up the hours that are over and have changed. It returns how many it
// did.
func (s *Store) SumFlowHours(ctx context.Context, tenantID int64, settled time.Time, keep FlowKeep, limit int) (int, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT w.hour FROM flow_hour_writes w LEFT JOIN flow_hour_sums s USING (tenant_id, hour)
		WHERE w.tenant_id = $1 AND w.hour + interval '1 hour' <= $2 AND s.writes IS DISTINCT FROM w.writes
			AND (s.summed_at IS NULL OR s.summed_at <= now() - make_interval(secs => $4))
		ORDER BY w.hour LIMIT $3`, tenantID, settled, limit, keep.Rest.Seconds())
	if err != nil {
		return 0, err
	}
	hours, err := pgx.CollectRows(rows, pgx.RowTo[time.Time])
	if err != nil {
		return 0, err
	}
	n, failed := 0, error(nil)
	for _, h := range hours {
		if err := s.sumFlowHour(ctx, tenantID, h, keep); err != nil {
			// The others are not to wait for one that cannot be done.
			failed = errors.Join(failed, fmt.Errorf("add up flows of %s: %w", h.UTC().Format(time.RFC3339), err))
			if ctx.Err() != nil {
				break
			}
			continue
		}
		n++
	}
	return n, failed
}

func (s *Store) sumFlowHour(ctx context.Context, tenantID int64, hour time.Time, keep FlowKeep) error {
	if keep.PerDevice <= 0 {
		keep.PerDevice = 2000
	}
	// Everything it reads has to be from one moment: the rows and the number that says how
	// many times they have been written.
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead})
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if _, err := tx.Exec(ctx, flowPlanner); err != nil {
		return err
	}

	// One node at a time. Another one that has it will do.
	var mine bool
	if err := tx.QueryRow(ctx, `SELECT pg_try_advisory_xact_lock(hashtextextended('flow_hours', $1))`, tenantID).Scan(&mine); err != nil || !mine {
		return err
	}
	var writes int64
	if err := tx.QueryRow(ctx, `SELECT writes FROM flow_hour_writes WHERE tenant_id = $1 AND hour = $2`, tenantID, hour).Scan(&writes); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM flow_hours WHERE tenant_id = $1 AND time = $2`, tenantID, hour); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `
		WITH m AS (
			SELECT date_trunc('hour', time, 'UTC') AS hour, device_id, in_if, out_if, egress, folded, conv, src, dst,
				proto, app_port, tos, src_as, dst_as, bytes, packets, flows
			FROM flow_minutes WHERE tenant_id = $1 AND time >= $2 AND time < $2::timestamptz + interval '1 hour'
		), `+sidesCTE(`tenant_id = $1 AND hour = $2`)+`,
		d AS (SELECT m.hour, conv, m.device_id AS by_device, folded, proto AS of_proto, m.in_if AS way_in, m.out_if AS way_out, bytes, packets FROM m`+joinSides+`),
		`+seenByCTE(`tenant_id = $1 AND hour = $2`)+`, `+sharesCTE+`,
		-- What counts for the device, and of that what counts for the estate. The other side of
		-- a device is stored too, with nothing in the columns that count.
		counts AS (
			SELECT m.*, sides.hour IS NOT NULL AS here, sides.hour IS NOT NULL AND (m.folded OR seen_by.hour IS NOT NULL) AS there,
				CASE WHEN m.folded THEN `+sharedOut("m.bytes")+` ELSE m.bytes END AS shared_bytes,
				CASE WHEN m.folded THEN `+sharedOut("m.packets")+` ELSE m.packets END AS shared_packets,
				CASE WHEN m.folded THEN `+sharedOut("m.flows")+` ELSE m.flows END AS shared_flows
			FROM m LEFT`+joinSides+`
			LEFT JOIN seen_by ON NOT m.folded AND seen_by.hour = m.hour AND seen_by.conv = m.conv AND seen_by.by_device = m.device_id
			LEFT JOIN shares ON m.folded AND shares.hour = m.hour AND shares.by_device = m.device_id AND shares.of_proto = m.proto
			LEFT JOIN all_shares ON m.folded AND all_shares.hour = m.hour AND all_shares.by_device = m.device_id
		),
		apart AS (
			SELECT device_id, in_if, out_if, egress, folded, src, dst, proto, app_port, tos, src_as, dst_as,
				sum(bytes) AS bytes, sum(packets) AS packets, sum(flows) AS flows,
				sum(bytes) FILTER (WHERE here) AS db, sum(packets) FILTER (WHERE here) AS dp, sum(flows) FILTER (WHERE here) AS df,
				sum(shared_bytes) FILTER (WHERE there) AS eb, sum(shared_packets) FILTER (WHERE there) AS ep,
				sum(shared_flows) FILTER (WHERE there) AS ef
			FROM counts
			GROUP BY device_id, in_if, out_if, egress, folded, src, dst, proto, app_port, tos, src_as, dst_as
		), ranked AS (
			SELECT *, folded OR row_number() OVER (PARTITION BY device_id, folded ORDER BY bytes DESC, src, dst, proto, app_port) > $3 AS fold
			FROM apart
		)
		INSERT INTO flow_hours (time, tenant_id, device_id, in_if, out_if, egress, folded, src, dst, proto, app_port, tos,
			src_as, dst_as, bytes, packets, flows, device_bytes, device_packets, device_flows, estate_bytes, estate_packets, estate_flows)
		SELECT $2, $1, device_id, in_if, out_if, egress, fold,
			CASE WHEN fold THEN '::'::inet ELSE src END, CASE WHEN fold THEN '::'::inet ELSE dst END, proto,
			CASE WHEN fold AND NOT (proto = 6 AND app_port = ANY($4) OR proto = 17 AND app_port = ANY($5)) THEN 0 ELSE app_port END,
			CASE WHEN fold THEN 0 ELSE tos END, CASE WHEN fold THEN 0 ELSE src_as END, CASE WHEN fold THEN 0 ELSE dst_as END,
			`+mostBytes("sum(bytes)")+`, `+mostBytes("sum(packets)")+`, `+mostBytes("sum(flows)")+`,
			`+mostBytes("COALESCE(sum(db), 0)")+`, `+mostBytes("COALESCE(sum(dp), 0)")+`, `+mostBytes("COALESCE(sum(df), 0)")+`,
			`+mostBytes("COALESCE(sum(eb), 0)")+`, `+mostBytes("COALESCE(sum(ep), 0)")+`, `+mostBytes("COALESCE(sum(ef), 0)")+`
		FROM ranked GROUP BY 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14`,
		tenantID, hour, keep.PerDevice, model.NamedPorts(6), model.NamedPorts(17)); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO flow_hour_sums (tenant_id, hour, writes) VALUES ($1, $2, $3)
		ON CONFLICT (tenant_id, hour) DO UPDATE SET writes = EXCLUDED.writes, summed_at = now()`, tenantID, hour, writes); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// ---------------------------------------------------------------------------
// Reading
// ---------------------------------------------------------------------------

// FlowTop is one line of a breakdown.
type FlowTop struct {
	Key     string // the parts of it, separated by |
	Bytes   int64
	Packets int64
	Flows   int64
}

// FlowPoint is the traffic of one line in one interval. Key is empty for all of it.
type FlowPoint struct {
	Time  time.Time
	Key   string
	Bytes int64
}

// FlowAnswer is a breakdown of traffic.
type FlowAnswer struct {
	From, To time.Time
	Step     time.Duration
	Hourly   bool

	Total  FlowTop
	Folded FlowTop // the part of Total that no address is known for
	// Unplaced is not in Total: traffic whose addresses or port were not kept, so that
	// nobody can say whether the filter matches it. It is the most that can be missing.
	Unplaced FlowTop
	Top      []FlowTop
	Points   []FlowPoint
}

// flowKey is the line of a breakdown that a row belongs to: the columns that say so, and
// the SQL that makes one text of them. Every column is one that both tables have, and none
// of it comes from a request.
type flowKey struct{ cols, sql string }

var flowKeys = map[model.FlowDimension]flowKey{
	model.FlowBySource:       {`src`, `host(src)`},
	model.FlowByDestination:  {`dst`, `host(dst)`},
	model.FlowByHost:         {`src, dst`, `host(e.addr)`},
	model.FlowByConversation: {`src, dst, proto, app_port`, `host(src) || '|' || host(dst) || '|' || proto || '|' || app_port`},
	model.FlowByApplication:  {`proto, app_port`, `proto || '|' || app_port`},
	model.FlowByProtocol:     {`proto`, `proto::text`},
	model.FlowByDSCP:         {`tos`, `(tos >> 2)::text`},
	model.FlowByDevice:       {`device_id`, `device_id::text`},
	model.FlowByInInterface:  {`device_id, in_if`, `device_id || '|' || in_if`},
	model.FlowByOutInterface: {`device_id, out_if`, `device_id || '|' || out_if`},
	model.FlowBySourceAS:     {`src_as`, `src_as::text`},
	model.FlowByDestAS:       {`dst_as`, `dst_as::text`},
}

// needsAddress are the breakdowns in which folded traffic cannot be placed.
func needsAddress(d model.FlowDimension) bool {
	switch d {
	case model.FlowBySource, model.FlowByDestination, model.FlowByHost, model.FlowByConversation,
		model.FlowBySourceAS, model.FlowByDestAS, model.FlowByDSCP:
		return true
	}
	return false
}

// FineWindow is the longest window that is read to the minute.
const FineWindow = 6 * time.Hour

// flowTimeout is the longest a question about traffic may take. Longer than that, and
// whoever asked has gone.
const flowTimeout = 45 * time.Second

// flowReaders is how many of these questions are worked on at once. Each takes a processor
// and a lot of memory for as long as it takes, on one of a few connections that polling and
// alerting need too.
const flowReaders = 3

// ErrFlowBusy is a question about traffic that did not get its turn.
var ErrFlowBusy = errors.New("others are asking about traffic at the moment")

// flowRead runs a question about traffic, when it is its turn, with room to sort in. These
// queries group hundreds of thousands of rows; with what the database allows by default
// they do it on disk.
func (s *Store) flowRead(ctx context.Context, ask func(context.Context, pgx.Tx) error) error {
	ctx, cancel := context.WithTimeout(ctx, flowTimeout)
	defer cancel()
	select {
	case s.flowReading <- struct{}{}:
		defer func() { <-s.flowReading }()
	case <-ctx.Done():
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return ErrFlowBusy
		}
		return ctx.Err()
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	// The planner cannot tell how many rows are left when each conversation is counted once.
	// It guesses three, and picks the ways to join that suit three.
	if _, err := tx.Exec(ctx, flowPlanner); err != nil {
		return err
	}
	return ask(ctx, tx)
}

const flowPlanner = `SET LOCAL work_mem = '64MB'; SET LOCAL enable_mergejoin = off; SET LOCAL enable_nestloop = off`

type sqlArgs []any

func (a *sqlArgs) add(v any) string {
	*a = append(*a, v)
	return "$" + strconv.Itoa(len(*a))
}

// flowSource builds the WITH items that end in one named c: time, folded, the columns
// asked for and the figures of the traffic a filter selects,
// each conversation counted once, whichever table it comes from.
func flowSource(a *sqlArgs, tenantID int64, f model.FlowFilter, cols string, hourly bool) string {
	tenant, from, to := a.add(tenantID), a.add(f.From), a.add(f.To)
	pairs := "tenant_id = " + tenant + " AND hour >= date_trunc('hour', " + from + "::timestamptz, 'UTC') AND hour < " + to

	// What both tables are asked.
	where := []string{"tenant_id = " + tenant, "time >= " + from, "time < " + to}
	estate := f.DeviceID == nil
	of := "estate"
	if !estate {
		id := a.add(*f.DeviceID)
		where = append(where, "device_id = "+id)
		pairs += " AND device_id = " + id
		of = "device"
	}
	if f.Src != nil {
		where = append(where, "NOT folded AND src <<= "+a.add(*f.Src)+"::inet")
	}
	if f.Dst != nil {
		where = append(where, "NOT folded AND dst <<= "+a.add(*f.Dst)+"::inet")
	}
	if f.Host != nil {
		p := a.add(*f.Host)
		where = append(where, "NOT folded AND (src <<= "+p+"::inet OR dst <<= "+p+"::inet)")
	}
	about, ofAbout := "TRUE", "TRUE" // the application, by the names of the tables and by those of d
	if f.Proto != nil {
		n := a.add(*f.Proto)
		about, ofAbout = "proto = "+n, "of_proto = "+n
	}
	if f.Port != nil {
		n := a.add(*f.Port)
		about, ofAbout = about+" AND app_port = "+n, ofAbout+" AND of_port = "+n
	}
	iface := interfaceCondition(a, f)
	cond := strings.Join(where, " AND ")

	// Only what is asked for goes through the joins. With all of it, they do not fit in
	// memory.
	cols = "folded, " + cols
	open := ""
	if hourly {
		open = ` AND NOT EXISTS (SELECT 1 FROM summed s WHERE s.hour = date_trunc('hour', time, 'UTC'))`
	}
	// What was added together is shared out by the whole protocol, or by everything, so that
	// the applications add up to it. Which one was asked for can therefore only be looked at
	// after that.
	shared := estate && !f.ByAddress()
	early := about
	if shared {
		early = "TRUE"
	}
	q := sidesCTE(pairs) + `, d AS (
		SELECT m.hour, m.conv, m.device_id AS by_device, m.proto AS of_proto, m.app_port AS of_port, m.in_if AS way_in, m.out_if AS way_out, m.time, ` + prefixed(cols, "m") + `,
			bytes, packets, flows FROM (
			SELECT *, date_trunc('hour', time, 'UTC') AS hour FROM flow_minutes WHERE ` + cond + open + ` AND ` + early + ` AND ` + iface + `
		) m` + joinSides + `
	), `
	switch {
	case !estate:
		q += `fine AS (SELECT time, ` + cols + `, bytes, packets, flows FROM d)`
	case !shared:
		q += seenByCTE(pairs) + `, fine AS (SELECT time, ` + cols + `, bytes, packets, flows FROM d` + joinSeenBy + `)`
	default:
		q += seenByCTE(pairs) + `, ` + sharesCTE + `, fine AS (
			SELECT time, ` + cols + `, bytes, packets, flows FROM d` + joinSeenBy + ` WHERE NOT folded AND ` + ofAbout + `
			UNION ALL
			SELECT * FROM (
				SELECT time, ` + cols + `, ` + sharedOut("bytes") + ` AS bytes, ` + sharedOut("packets") + ` AS packets, ` + sharedOut("flows") + ` AS flows
				FROM d LEFT JOIN shares USING (hour, by_device, of_proto) LEFT JOIN all_shares USING (hour, by_device)
				WHERE folded AND ` + ofAbout + `
			) x WHERE bytes > 0 OR packets > 0 OR flows > 0 -- a device that was left nothing has no line
		)`
	}
	if !hourly {
		return q + `, c AS (SELECT * FROM fine)`
	}
	return summedCTE(tenant, from, to) + `, ` + q + `, c AS (
		SELECT * FROM fine
		UNION ALL
		SELECT time, ` + cols + `, ` + of + `_bytes, ` + of + `_packets, ` + of + `_flows
		FROM flow_hours WHERE ` + cond + ` AND ` + about + ` AND ` + iface + `
			AND (` + of + `_flows > 0 OR ` + of + `_packets > 0 OR ` + of + `_bytes > 0) AND time IN (SELECT hour FROM summed)
	)`
}

// summedCTE lists the hours that can be read from the table of hours.
func summedCTE(tenant, from, to string) string {
	return `summed AS MATERIALIZED (
		SELECT s.hour FROM flow_hour_sums s JOIN flow_hour_writes w USING (tenant_id, hour)
		WHERE s.tenant_id = ` + tenant + ` AND s.hour >= ` + from + ` AND s.hour < ` + to + ` AND s.writes = w.writes
	)`
}

func interfaceCondition(a *sqlArgs, f model.FlowFilter) string {
	if f.DeviceID == nil || f.IfIndex == nil {
		return "TRUE"
	}
	i := a.add(*f.IfIndex)
	switch f.Side {
	case "in":
		return "in_if = " + i
	case "out":
		return "out_if = " + i
	}
	return "(in_if = " + i + " OR out_if = " + i + ")"
}

// unplacedQuery adds up the traffic of which nobody can say whether a filter matches it,
// because what the filter is about was not kept. ok is false where there is no such
// traffic.
func unplacedQuery(a *sqlArgs, tenantID int64, f model.FlowFilter, hourly bool) (q string, ok bool) {
	var which string
	if f.Port != nil {
		// A port that has a name keeps it. The others were added together as port 0.
		var unnamed []int16
		for _, p := range []uint8{6, 17, 33, 132, 136} {
			if (f.Proto == nil || int(p) == *f.Proto) && !model.AppIsNamed(p, uint16(*f.Port)) && *f.Port != 0 {
				unnamed = append(unnamed, int16(p))
			}
		}
		which = "app_port = 0 AND proto = ANY(" + a.add(unnamed) + "::smallint[])"
		if f.ByAddress() {
			which = "(app_port = " + a.add(*f.Port) + " OR " + which + ")"
		} else if len(unnamed) == 0 {
			return "", false
		}
	} else if !f.ByAddress() {
		return "", false
	} else {
		which = "TRUE"
	}
	tenant, from, to := a.add(tenantID), a.add(f.From), a.add(f.To)
	pairs := "tenant_id = " + tenant + " AND hour >= date_trunc('hour', " + from + "::timestamptz, 'UTC') AND hour < " + to
	cond := "folded AND tenant_id = " + tenant + " AND time >= " + from + " AND time < " + to + " AND " + which + " AND " + interfaceCondition(a, f)
	if f.DeviceID != nil {
		id := a.add(*f.DeviceID)
		cond += " AND device_id = " + id
		pairs += " AND device_id = " + id
	}
	if f.Proto != nil {
		cond += " AND proto = " + a.add(*f.Proto)
	}
	open := ""
	head := "WITH "
	if hourly {
		head += summedCTE(tenant, from, to) + ", "
		open = " AND NOT EXISTS (SELECT 1 FROM summed s WHERE s.hour = date_trunc('hour', time, 'UTC'))"
	}
	q = head + sidesCTE(pairs) + `, u AS (
		SELECT bytes, packets, flows FROM (
			SELECT *, date_trunc('hour', time, 'UTC') AS hour FROM flow_minutes WHERE ` + cond + open + `
		) m` + joinSides
	if hourly {
		q += ` UNION ALL SELECT device_bytes, device_packets, device_flows FROM flow_hours WHERE ` + cond + ` AND time IN (SELECT hour FROM summed)`
	}
	return q + `) SELECT ` + mostBytes("COALESCE(sum(bytes), 0)") + `, ` + mostBytes("COALESCE(sum(packets), 0)") + `, ` +
		mostBytes("COALESCE(sum(flows), 0)") + ` FROM u`, true
}

func prefixed(cols, table string) string {
	parts := strings.Split(cols, ", ")
	for i, p := range parts {
		parts[i] = table + "." + p
	}
	return strings.Join(parts, ", ")
}

// FlowBreakdown returns the largest lines of a breakdown, and how they went over time.
func (s *Store) FlowBreakdown(ctx context.Context, tenantID int64, f model.FlowFilter, by model.FlowDimension, limit, points int, detailFrom time.Time) (FlowAnswer, error) {
	key, ok := flowKeys[by]
	if !ok {
		return FlowAnswer{}, fmt.Errorf("no breakdown by %q", by)
	}
	span := f.To.Sub(f.From)
	ans := FlowAnswer{From: f.From, To: f.To, Hourly: span > FineWindow || f.From.Before(detailFrom)}
	unit := time.Minute
	if ans.Hourly {
		unit = time.Hour
	}
	// An interval is a whole number of what is stored, or some would hold more rows than
	// others and the line would show it.
	ans.From, ans.To = f.From.UTC().Truncate(unit), f.To.UTC()
	if cut := ans.To.Truncate(unit); cut.Before(ans.To) {
		ans.To = cut.Add(unit)
	}
	f.From, f.To = ans.From, ans.To
	ans.Step = max(unit, (ans.To.Sub(ans.From)/time.Duration(max(points, 1)) + unit - 1).Truncate(unit))

	var a sqlArgs
	with := flowSource(&a, tenantID, f, key.cols, ans.Hourly)
	from := "c"
	if by == model.FlowByHost {
		// Both ends. A conversation of a host with itself is one, not two.
		from = "c CROSS JOIN LATERAL (SELECT src AS addr UNION SELECT dst) e"
		if f.Host != nil {
			from += " WHERE e.addr <<= " + a.add(*f.Host) + "::inet"
		}
	}
	placed := "TRUE"
	if needsAddress(by) {
		placed = "NOT folded"
	}
	step, start, n := a.add(ans.Step.Seconds()), a.add(ans.From), a.add(limit)

	err := s.flowRead(ctx, func(ctx context.Context, tx pgx.Tx) error {
		var u sqlArgs
		if q, ok := unplacedQuery(&u, tenantID, f, ans.Hourly); ok {
			if err := tx.QueryRow(ctx, q, u...).Scan(&ans.Unplaced.Bytes, &ans.Unplaced.Packets, &ans.Unplaced.Flows); err != nil {
				return err
			}
		}
		rows, err := tx.Query(ctx, `
			WITH `+with+`,
			k AS MATERIALIZED (
				SELECT `+key.sql+` AS key, `+placed+` AS placed,
					floor(extract(epoch FROM time - `+start+`::timestamptz) / `+step+`)::bigint AS slot,
					sum(bytes) AS b, sum(packets) AS p, sum(flows) AS f
				FROM `+from+` GROUP BY 1, 2, 3
			), top AS (
				SELECT key, sum(b) AS b, sum(p) AS p, sum(f) AS f FROM k WHERE placed GROUP BY key
				ORDER BY b DESC, key LIMIT `+n+`
			)
			SELECT 'total', '', 0::bigint, `+mostBytes("COALESCE(sum(bytes), 0)")+`, `+mostBytes("COALESCE(sum(packets), 0)")+`, `+mostBytes("COALESCE(sum(flows), 0)")+` FROM c
			UNION ALL
			SELECT 'folded', '', 0, `+mostBytes("COALESCE(sum(bytes), 0)")+`, `+mostBytes("COALESCE(sum(packets), 0)")+`, `+mostBytes("COALESCE(sum(flows), 0)")+` FROM c WHERE folded
			UNION ALL
			SELECT 'top', key, 0, `+mostBytes("b")+`, `+mostBytes("p")+`, `+mostBytes("f")+` FROM top
			UNION ALL
			SELECT 'all', '', floor(extract(epoch FROM time - `+start+`::timestamptz) / `+step+`)::bigint, `+mostBytes("sum(bytes)")+`, 0, 0 FROM c GROUP BY 3
			UNION ALL
			SELECT 'point', key, slot, `+mostBytes("k.b")+`, 0, 0 FROM k JOIN top USING (key) WHERE placed`, a...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var (
				kind string
				slot int64
				t    FlowTop
			)
			if err := rows.Scan(&kind, &t.Key, &slot, &t.Bytes, &t.Packets, &t.Flows); err != nil {
				return err
			}
			switch kind {
			case "total":
				ans.Total = t
			case "folded":
				ans.Folded = t
			case "top":
				ans.Top = append(ans.Top, t)
			default:
				ans.Points = append(ans.Points, FlowPoint{ans.From.Add(time.Duration(slot) * ans.Step), t.Key, t.Bytes})
			}
		}
		return rows.Err()
	})
	sortTop(ans.Top)
	return ans, err
}

func sortTop(top []FlowTop) {
	// The parts of a UNION have no order.
	for i := 1; i < len(top); i++ {
		for j := i; j > 0 && (top[j].Bytes > top[j-1].Bytes || top[j].Bytes == top[j-1].Bytes && top[j].Key < top[j-1].Key); j-- {
			top[j], top[j-1] = top[j-1], top[j]
		}
	}
}

// ListFlowRecords returns the conversations themselves, as each device reported them.
// Nothing is left out for having been seen by another device as well.
func (s *Store) ListFlowRecords(ctx context.Context, tenantID int64, f model.FlowFilter, limit int) ([]model.FlowRow, error) {
	a := sqlArgs{tenantID, f.From, f.To}
	q := `SELECT min(time), max(time), device_id, in_if, out_if, egress, folded, src, dst, src_port, dst_port, proto, app_port, tos,
			bit_or(tcp_flags)::smallint, src_as, dst_as, ` + mostBytes("sum(bytes)") + `, ` + mostBytes("sum(packets)") + `, ` + mostBytes("sum(flows)") + `
		FROM flow_minutes WHERE tenant_id = $1 AND time >= $2 AND time < $3 AND NOT folded`
	if f.DeviceID != nil {
		q += " AND device_id = " + a.add(*f.DeviceID) + " AND " + interfaceCondition(&a, f)
	}
	if f.Src != nil {
		q += " AND src <<= " + a.add(*f.Src) + "::inet"
	}
	if f.Dst != nil {
		q += " AND dst <<= " + a.add(*f.Dst) + "::inet"
	}
	if f.Host != nil {
		p := a.add(*f.Host)
		q += " AND (src <<= " + p + "::inet OR dst <<= " + p + "::inet)"
	}
	if f.Port != nil {
		q += " AND app_port = " + a.add(*f.Port)
	}
	if f.Proto != nil {
		q += " AND proto = " + a.add(*f.Proto)
	}
	q += ` GROUP BY device_id, in_if, out_if, egress, folded, src, dst, src_port, dst_port, proto, app_port, tos, src_as, dst_as
		ORDER BY sum(bytes) DESC, min(time), src, dst, src_port LIMIT ` + a.add(limit)
	out := []model.FlowRow{}
	err := s.flowRead(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, q, a...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var (
				r                                     model.FlowRow
				in, outIf, srcAS, dstAS, sport, dport int64
				proto, app, tos, flags                int64
				src, dst                              netip.Prefix
			)
			if err := rows.Scan(&r.Time, &r.LastTime, &r.DeviceID, &in, &outIf, &r.Egress, &r.Folded, &src, &dst, &sport, &dport,
				&proto, &app, &tos, &flags, &srcAS, &dstAS, &r.Bytes, &r.Packets, &r.Flows); err != nil {
				return err
			}
			r.InIf, r.OutIf, r.SrcAS, r.DstAS = uint32(in), uint32(outIf), uint32(srcAS), uint32(dstAS)
			r.SrcPort, r.DstPort, r.AppPort = uint16(sport), uint16(dport), uint16(app)
			r.Proto, r.TOS, r.TCPFlags = uint8(proto), uint8(tos), uint8(flags)
			r.Src, r.Dst = src.Addr(), dst.Addr()
			out = append(out, r)
		}
		return rows.Err()
	})
	return out, err
}

// NameAddresses finds the devices that have some addresses.
func (s *Store) NameAddresses(ctx context.Context, tenantID int64, addrs []netip.Addr) (map[netip.Addr]string, error) {
	out := map[netip.Addr]string{}
	if len(addrs) == 0 {
		return out, nil
	}
	text := make([]string, len(addrs))
	for i, a := range addrs {
		text[i] = a.String()
	}
	rows, err := s.pool.Query(ctx, `
		SELECT addr, min(hostname) FROM (
			SELECT host(mgmt_ip) AS addr, hostname FROM devices WHERE tenant_id = $1 AND host(mgmt_ip) = ANY($2::text[])
			UNION
			SELECT host(a.addr), d.hostname FROM interface_addresses a JOIN devices d ON d.id = a.device_id
			WHERE a.tenant_id = $1 AND host(a.addr) = ANY($2::text[])
		) n GROUP BY addr HAVING count(*) = 1`, tenantID, text)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var addr, name string
		if err := rows.Scan(&addr, &name); err != nil {
			return nil, err
		}
		if ip, err := netip.ParseAddr(addr); err == nil {
			out[ip] = name
		}
	}
	return out, rows.Err()
}

// FlowNames are the names of devices and of their interfaces.
type FlowNames struct {
	Devices    map[int64]string
	Interfaces map[[2]int64]string // by device and ifIndex
}

// NameFlowDevices looks up the devices a breakdown mentions.
func (s *Store) NameFlowDevices(ctx context.Context, tenantID int64, ids []int64) (FlowNames, error) {
	n := FlowNames{Devices: map[int64]string{}, Interfaces: map[[2]int64]string{}}
	if len(ids) == 0 {
		return n, nil
	}
	rows, err := s.pool.Query(ctx, `
		SELECT d.id, d.hostname, COALESCE(i.ifindex, 0), COALESCE(i.name, '')
		FROM devices d LEFT JOIN interfaces i ON i.device_id = d.id
		WHERE d.tenant_id = $1 AND d.id = ANY($2)`, tenantID, ids)
	if err != nil {
		return n, err
	}
	defer rows.Close()
	for rows.Next() {
		var (
			id, ifindex int64
			host, name  string
		)
		if err := rows.Scan(&id, &host, &ifindex, &name); err != nil {
			return n, err
		}
		n.Devices[id] = host
		if name != "" {
			n.Interfaces[[2]int64{id, ifindex}] = name
		}
	}
	return n, rows.Err()
}

// CountFlowExporters is how many devices have sent flow data since a moment, and how many
// of those look at only some of their packets.
func (s *Store) CountFlowExporters(ctx context.Context, tenantID int64, since time.Time) (all, sampling int, err error) {
	err = s.pool.QueryRow(ctx, `
		SELECT count(DISTINCT device_id), count(DISTINCT device_id) FILTER (
			WHERE CASE WHEN sampling_override > 0 THEN sampling_override ELSE sampling END > 1)
		FROM flow_exporters WHERE tenant_id = $1 AND state = 'resolved' AND last_seen >= $2`, tenantID, since).Scan(&all, &sampling)
	return all, sampling, err
}
