package store

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/pratapdalai/vantage-nms/internal/model"
)

// WriteEvents bulk-inserts received events via COPY.
//
// Events arrive in bursts by nature -- a reboot emits dozens, a flapping link emits
// hundreds, and a device left in debug emits thousands a second -- so the write path
// is a batch path. Inserting one row per message would make the collector's own
// database round-trips the bottleneck during exactly the incident the events describe.
func (s *Store) WriteEvents(ctx context.Context, events []model.Event) (int64, error) {
	if len(events) == 0 {
		return 0, nil
	}

	rev := 0
	if s.eventMask != nil {
		rev = model.RedactRev
	}
	rows := make([][]any, 0, len(events))
	for _, e := range events {
		varbinds := []byte("{}")
		if len(e.Varbinds) > 0 {
			vb, _ := s.maskVarbinds(e.Varbinds)
			if b, err := json.Marshal(vb); err == nil {
				varbinds = b
			}
		}

		msg, truncated := e.Message, e.Truncated
		if len(msg) > model.MaxEventMessageBytes {
			msg = msg[:model.MaxEventMessageBytes]
			truncated = true
		}
		app, msg := s.maskTagged(e.AppName, msg)
		if len(msg) > model.MaxEventMessageBytes {
			msg = msg[:model.MaxEventMessageBytes]
			truncated = true
		}

		rows = append(rows, []any{
			e.Time, e.ReceivedAt, e.ClockSkewSec,
			e.TenantID, string(e.Kind),
			e.SourceIP.String(), e.DeviceID, e.Hostname,
			e.Facility, e.SeverityNum, string(e.Severity),
			app, s.maskField(e.ProcID), s.maskField(e.MsgID),
			msg, truncated,
			e.TrapOID, e.TrapName, varbinds, rev,
		})
	}

	// The time allowed is for the database. Masking a flood of long messages takes some of
	// it, and a batch must not be lost because it was slow to read.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	return s.pool.CopyFrom(ctx,
		pgx.Identifier{"events"},
		[]string{
			"time", "received_at", "clock_skew_sec",
			"tenant_id", "kind",
			"source_ip", "device_id", "hostname",
			"facility", "severity_num", "severity",
			"app_name", "proc_id", "msg_id",
			"message", "truncated",
			"trap_oid", "trap_name", "varbinds", "redact_rev",
		},
		pgx.CopyFromRows(rows),
	)
}

// EventSenderIdentity is what the pipeline learned about one source address.
type EventSenderIdentity struct {
	DeviceID *int64
	Hostname string
	State    model.EventSourceState
}

// ResolveEventSender maps a datagram's source address to a device.
//
// Two lookups, in this order, because they answer different questions:
//
//  1. devices.mgmt_ip -- the address we poll. Correct whenever the device sends from
//     the same interface we reach it on, which is the simple case.
//  2. interface_addresses -- every address SNMP has told us the device owns. This is
//     the case that matters in a real network, because a router configured with
//     `logging source-interface Loopback0` sends from an address that is deliberately
//     not its management address, and matching only mgmt_ip would leave every event
//     from a correctly configured core router unattributed.
//
// An address that matches neither is not an error and not a new device. It is
// recorded as an unknown sender for a human to adopt or ignore; see the event_sources
// table in migration 0011 for why both easy answers are wrong.
func (s *Store) ResolveEventSender(ctx context.Context, tenantID int64, ip netip.Addr) (EventSenderIdentity, error) {
	var (
		id       int64
		hostname string
	)

	err := s.pool.QueryRow(ctx, `
		SELECT id, hostname FROM devices
		WHERE tenant_id = $1 AND mgmt_ip = $2::inet
		LIMIT 1`, tenantID, ip.String()).Scan(&id, &hostname)
	if err == nil {
		return EventSenderIdentity{DeviceID: &id, Hostname: hostname, State: model.SourceResolved}, nil
	}
	if err != pgx.ErrNoRows {
		return EventSenderIdentity{}, err
	}

	err = s.pool.QueryRow(ctx, `
		SELECT d.id, d.hostname
		FROM interface_addresses ia
		JOIN devices d ON d.id = ia.device_id
		WHERE ia.tenant_id = $1 AND ia.addr = $2::inet
		LIMIT 1`, tenantID, ip.String()).Scan(&id, &hostname)
	if err == nil {
		return EventSenderIdentity{DeviceID: &id, Hostname: hostname, State: model.SourceResolved}, nil
	}
	if err != pgx.ErrNoRows {
		return EventSenderIdentity{}, err
	}

	// Already-decided senders: an operator may have marked this address ignored,
	// in which case the pipeline must stop storing its events rather than keep
	// filing them as unknown forever.
	var state string
	err = s.pool.QueryRow(ctx, `
		SELECT state FROM event_sources
		WHERE tenant_id = $1 AND source_ip = $2::inet`, tenantID, ip.String()).Scan(&state)
	if err == nil && model.EventSourceState(state) == model.SourceIgnored {
		return EventSenderIdentity{State: model.SourceIgnored}, nil
	}
	if err != nil && err != pgx.ErrNoRows {
		return EventSenderIdentity{}, err
	}

	return EventSenderIdentity{State: model.SourceUnknown}, nil
}

// SourceTally is one source's contribution over a flush interval.
type SourceTally struct {
	SourceIP        netip.Addr
	DeviceID        *int64
	ClaimedHostname string
	State           model.EventSourceState
	Accepted        int64
	Dropped         int64
	LastSeen        time.Time
}

// RecordEventSources upserts the sender table for a batch.
//
// Accepted and dropped are accumulated separately and never collapsed. "We have not
// heard from this device" and "we are discarding everything this device sends" look
// identical from the events table, and they call for opposite actions -- the first
// sends an engineer to the device, the second sends them to the rate limit.
func (s *Store) RecordEventSources(ctx context.Context, tenantID int64, tallies []SourceTally) error {
	if len(tallies) == 0 {
		return nil
	}
	return s.InTx(ctx, func(tx pgx.Tx) error {
		for _, t := range tallies {
			_, err := tx.Exec(ctx, `
				INSERT INTO event_sources (
					tenant_id, source_ip, state, device_id, claimed_hostname,
					first_seen, last_seen, event_count, dropped_count)
				VALUES ($1, $2::inet, $3, $4, $5, $6, $6, $7, $8)
				ON CONFLICT (tenant_id, source_ip) DO UPDATE SET
					-- An operator's decision outranks what the pipeline inferred.
					-- Without this guard, the next event from an ignored address
					-- would quietly reset it to unknown and it would reappear in
					-- the review queue the operator just cleared.
					state = CASE
						WHEN event_sources.state = 'ignored' THEN 'ignored'
						ELSE EXCLUDED.state
					END,
					device_id = COALESCE(EXCLUDED.device_id, event_sources.device_id),
					claimed_hostname = CASE
						WHEN EXCLUDED.claimed_hostname <> '' THEN EXCLUDED.claimed_hostname
						ELSE event_sources.claimed_hostname
					END,
					last_seen = GREATEST(event_sources.last_seen, EXCLUDED.last_seen),
					event_count = event_sources.event_count + EXCLUDED.event_count,
					dropped_count = event_sources.dropped_count + EXCLUDED.dropped_count`,
				tenantID, t.SourceIP.String(), string(t.State), t.DeviceID,
				t.ClaimedHostname, t.LastSeen, t.Accepted, t.Dropped)
			if err != nil {
				return fmt.Errorf("upsert event source %s: %w", t.SourceIP, err)
			}
		}
		return nil
	})
}

// ListEventSources returns senders, newest activity first.
func (s *Store) ListEventSources(ctx context.Context, tenantID int64, state model.EventSourceState, limit int) ([]model.EventSource, error) {
	if limit <= 0 || limit > 500 {
		limit = 200
	}

	// Qualified with the alias: event_sources and devices both carry tenant_id, so
	// an unqualified reference is ambiguous and the join fails at runtime rather
	// than at compile time.
	args := []any{tenantID, limit}
	where := "s.tenant_id = $1"
	if state != "" {
		args = append(args, string(state))
		where += " AND s.state = $3"
	}

	rows, err := s.pool.Query(ctx, `
		SELECT host(s.source_ip), s.state, s.device_id, COALESCE(d.hostname, ''),
		       s.claimed_hostname, s.first_seen, s.last_seen,
		       s.event_count, s.dropped_count
		FROM event_sources s
		LEFT JOIN devices d ON d.id = s.device_id
		WHERE `+where+`
		ORDER BY s.last_seen DESC
		LIMIT $2`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []model.EventSource
	for rows.Next() {
		var (
			src  model.EventSource
			ipS  string
			st   string
			host string
		)
		if err := rows.Scan(&ipS, &st, &src.DeviceID, &host, &src.ClaimedHostname,
			&src.FirstSeen, &src.LastSeen, &src.EventCount, &src.DroppedCount); err != nil {
			return nil, err
		}
		src.TenantID = tenantID
		src.State = model.EventSourceState(st)
		src.Hostname = host
		a, err := netip.ParseAddr(ipS)
		if err != nil {
			// host() returns a bare address, so this cannot happen -- and if it
			// starts to, saying so is better than storing the zero Addr, which
			// renders as the string "invalid IP" and looks like device data.
			return nil, fmt.Errorf("event source address %q is not an address: %w", ipS, err)
		}
		src.SourceIP = a
		out = append(out, src)
	}
	return out, rows.Err()
}

// SetEventSourceState records an operator's decision about a sender.
//
// Adopting a source onto a device does not rewrite the events already stored against
// it. That is deliberate: those events arrived before anyone knew whose they were,
// and retrospectively attributing them would make the record say the product knew
// something it did not. New events resolve to the device from the moment of the
// decision.
func (s *Store) SetEventSourceState(ctx context.Context, tenantID int64, ip netip.Addr, state model.EventSourceState, deviceID *int64) error {
	tag, err := s.pool.Exec(ctx, `
		INSERT INTO event_sources (tenant_id, source_ip, state, device_id)
		VALUES ($1, $2::inet, $3, $4)
		ON CONFLICT (tenant_id, source_ip) DO UPDATE SET
			state = EXCLUDED.state,
			device_id = EXCLUDED.device_id`,
		tenantID, ip.String(), string(state), deviceID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// ListEvents returns events matching a filter, newest first, with the total count.
func (s *Store) ListEvents(ctx context.Context, tenantID int64, f model.EventFilter) ([]model.Event, int, error) {
	where := []string{"e.tenant_id = $1"}
	args := []any{tenantID}
	add := func(clause string, v any) {
		args = append(args, v)
		where = append(where, fmt.Sprintf(clause, len(args)))
	}

	// A time window is always applied. Without one, every filter below degrades into
	// a scan of every partition -- and the partitions are daily, so "every partition"
	// grows without bound for as long as the install has been running.
	since := f.Since
	if since.IsZero() {
		since = time.Now().Add(-24 * time.Hour)
	}
	add("e.time >= $%d", since)
	if !f.Until.IsZero() {
		add("e.time <= $%d", f.Until)
	}

	if len(f.DeviceIDs) > 0 {
		add("e.device_id = ANY($%d)", f.DeviceIDs)
	}
	if len(f.Kinds) > 0 {
		kinds := make([]string, 0, len(f.Kinds))
		for _, k := range f.Kinds {
			kinds = append(kinds, string(k))
		}
		add("e.kind = ANY($%d)", kinds)
	}
	if f.MinSeverityNum != nil {
		// The syslog scale is inverted: "at least error" means severity_num <= 3.
		// Stating that here, once, is why callers pass an intent rather than an
		// operator -- the inversion is wrong in half the products that expose it.
		add("e.severity_num <= $%d", *f.MinSeverityNum)
	}
	if len(f.Facilities) > 0 {
		add("e.facility = ANY($%d)", f.Facilities)
	}
	if f.TrapOID != "" {
		add("e.trap_oid = $%d", f.TrapOID)
	}
	if f.SourceIP != nil {
		add("e.source_ip = $%d::inet", f.SourceIP.String())
	}
	if f.Unresolved {
		where = append(where, "e.device_id IS NULL")
	}
	if search := strings.TrimSpace(f.Search); search != "" {
		args = append(args, "%"+search+"%")
		where = append(where, fmt.Sprintf(
			"(e.message ILIKE $%d OR e.app_name ILIKE $%d)", len(args), len(args)))
		where = append(where, s.maskedOnly())
	}

	clause := strings.Join(where, " AND ")

	var total int
	if err := s.pool.QueryRow(ctx,
		`SELECT count(*) FROM events e WHERE `+clause, args...).Scan(&total); err != nil {
		return nil, 0, err
	}

	limit := f.Limit
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	args = append(args, limit, f.Offset)

	rows, err := s.pool.Query(ctx, `
		SELECT e.id, e.time, e.received_at, e.clock_skew_sec, e.kind,
		       host(e.source_ip), e.device_id, COALESCE(d.hostname, e.hostname),
		       e.facility, e.severity_num, e.severity,
		       e.app_name, e.proc_id, e.msg_id, e.message, e.truncated,
		       e.trap_oid, e.trap_name, e.varbinds
		FROM events e
		LEFT JOIN devices d ON d.id = e.device_id
		WHERE `+clause+`
		ORDER BY e.time DESC, e.id DESC
		LIMIT $`+strconv.Itoa(len(args)-1)+` OFFSET $`+strconv.Itoa(len(args)), args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	var out []model.Event
	for rows.Next() {
		var (
			e        model.Event
			ipS      string
			kind     string
			sev      string
			varbinds []byte
		)
		if err := rows.Scan(&e.ID, &e.Time, &e.ReceivedAt, &e.ClockSkewSec, &kind,
			&ipS, &e.DeviceID, &e.Hostname,
			&e.Facility, &e.SeverityNum, &sev,
			&e.AppName, &e.ProcID, &e.MsgID, &e.Message, &e.Truncated,
			&e.TrapOID, &e.TrapName, &varbinds); err != nil {
			return nil, 0, err
		}
		e.TenantID = tenantID
		e.Kind = model.EventKind(kind)
		e.Severity = model.Severity(sev)
		a, err := netip.ParseAddr(ipS)
		if err != nil {
			return nil, 0, fmt.Errorf("event %d source address %q is not an address: %w", e.ID, ipS, err)
		}
		e.SourceIP = a
		if len(varbinds) > 0 {
			_ = json.Unmarshal(varbinds, &e.Varbinds)
			if len(e.Varbinds) == 0 {
				e.Varbinds = nil
			}
		}
		// Again on the way out: a collector that predates masking on the way in may still
		// be running, and what is in the table from before may not have been reached yet.
		e.AppName, e.Message = s.maskTagged(e.AppName, e.Message)
		e.ProcID, e.MsgID = s.maskField(e.ProcID), s.maskField(e.MsgID)
		e.Varbinds, _ = s.maskVarbinds(e.Varbinds)
		out = append(out, e)
	}
	return out, total, rows.Err()
}

// EventHistogram buckets event counts over a window.
//
// The severity breakdown travels with every bucket because a bare count hides the
// only thing worth seeing: an hour with two thousand info messages and one critical
// looks busier than an hour with three criticals, and the second hour is the one that
// needs a person.
func (s *Store) EventHistogram(ctx context.Context, tenantID int64, since time.Time, bucket time.Duration) ([]model.EventCountBucket, error) {
	if bucket <= 0 {
		bucket = time.Hour
	}
	rows, err := s.pool.Query(ctx, `
		SELECT to_timestamp(floor(extract(epoch FROM e.time) / $3) * $3) AS b,
		       e.severity, count(*)
		FROM events e
		WHERE e.tenant_id = $1 AND e.time >= $2
		GROUP BY b, e.severity
		ORDER BY b`,
		tenantID, since, bucket.Seconds())
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	index := map[time.Time]*model.EventCountBucket{}
	var order []time.Time
	for rows.Next() {
		var (
			at  time.Time
			sev string
			n   int64
		)
		if err := rows.Scan(&at, &sev, &n); err != nil {
			return nil, err
		}
		b, ok := index[at]
		if !ok {
			b = &model.EventCountBucket{Bucket: at, BySeverity: map[model.Severity]int64{}}
			index[at] = b
			order = append(order, at)
		}
		b.Count += n
		b.BySeverity[model.Severity(sev)] += n
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	out := make([]model.EventCountBucket, 0, len(order))
	for _, at := range order {
		out = append(out, *index[at])
	}
	return out, nil
}

// ListenerStats is the accumulated health of one listener.
type ListenerStats struct {
	Listener     string    `json:"listener"`
	UpdatedAt    time.Time `json:"updated_at"`
	Received     int64     `json:"received"`
	Stored       int64     `json:"stored"`
	Unparseable  int64     `json:"unparseable"`
	RateLimited  int64     `json:"rate_limited"`
	Unauthorised int64     `json:"unauthorised"`
	QueueDropped int64     `json:"queue_dropped"`
}

// AddListenerStats accumulates a listener's counters.
//
// These are deltas, added to what is stored, so a server restart does not reset the
// operator's view of how much has been refused. The numbers are the only evidence a
// UDP listener leaves: there is no sender to return an error to, and a discarded
// datagram is otherwise indistinguishable from one that was never sent.
func (s *Store) AddListenerStats(ctx context.Context, tenantID int64, st ListenerStats) error {
	_, err := s.pool.Exec(ctx, `
		INSERT INTO event_listener_stats (
			tenant_id, listener, updated_at, received, stored,
			unparseable, rate_limited, unauthorised, queue_dropped)
		VALUES ($1, $2, now(), $3, $4, $5, $6, $7, $8)
		ON CONFLICT (tenant_id, listener) DO UPDATE SET
			updated_at    = now(),
			received      = event_listener_stats.received + EXCLUDED.received,
			stored        = event_listener_stats.stored + EXCLUDED.stored,
			unparseable   = event_listener_stats.unparseable + EXCLUDED.unparseable,
			rate_limited  = event_listener_stats.rate_limited + EXCLUDED.rate_limited,
			unauthorised  = event_listener_stats.unauthorised + EXCLUDED.unauthorised,
			queue_dropped = event_listener_stats.queue_dropped + EXCLUDED.queue_dropped`,
		tenantID, st.Listener, st.Received, st.Stored,
		st.Unparseable, st.RateLimited, st.Unauthorised, st.QueueDropped)
	return err
}

// ListenerHealth returns every listener's counters.
func (s *Store) ListenerHealth(ctx context.Context, tenantID int64) ([]ListenerStats, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT listener, updated_at, received, stored,
		       unparseable, rate_limited, unauthorised, queue_dropped
		FROM event_listener_stats
		WHERE tenant_id = $1
		ORDER BY listener`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []ListenerStats
	for rows.Next() {
		var ls ListenerStats
		if err := rows.Scan(&ls.Listener, &ls.UpdatedAt, &ls.Received, &ls.Stored,
			&ls.Unparseable, &ls.RateLimited, &ls.Unauthorised, &ls.QueueDropped); err != nil {
			return nil, err
		}
		out = append(out, ls)
	}
	return out, rows.Err()
}

// EnsureEventPartitions pre-creates daily partitions from today through +ahead days.
func (s *Store) EnsureEventPartitions(ctx context.Context, ahead int) error {
	today := time.Now().UTC().Truncate(24 * time.Hour)
	// One day behind as well as `ahead` forward. An event whose clock is a few hours
	// slow lands in yesterday's partition, and at 00:30 on a fresh install that
	// partition does not otherwise exist -- which would reject the write of a
	// perfectly ordinary late message.
	for i := -1; i <= ahead; i++ {
		day := today.AddDate(0, 0, i)
		if _, err := s.pool.Exec(ctx,
			`SELECT ensure_events_partition($1::date)`, day); err != nil {
			return fmt.Errorf("ensure events partition %s: %w", day.Format("2006-01-02"), err)
		}
	}
	return nil
}

// DropEventPartitionsBefore removes event partitions wholly older than the cutoff.
func (s *Store) DropEventPartitionsBefore(ctx context.Context, cutoff time.Time) (int, error) {
	return s.dropPartitionsBefore(ctx, "events", cutoff)
}

// dropPartitionsBefore is the shared implementation behind the metric and event
// retention sweeps. Both are "drop whole partitions older than a date", and two
// copies of that would eventually disagree about the naming convention.
func (s *Store) dropPartitionsBefore(ctx context.Context, parent string, cutoff time.Time) (int, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT c.relname
		FROM pg_class c
		JOIN pg_inherits i ON i.inhrelid = c.oid
		JOIN pg_class p ON p.oid = i.inhparent
		WHERE p.relname = $1 AND c.relname ~ ('^' || $1 || '_[0-9]{8}$')`, parent)
	if err != nil {
		return 0, err
	}
	var names []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			rows.Close()
			return 0, err
		}
		names = append(names, n)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}

	dropped := 0
	cut := cutoff.UTC().Format("20060102")
	for _, n := range names {
		if strings.TrimPrefix(n, parent+"_") >= cut {
			continue
		}
		if _, err := s.pool.Exec(ctx, fmt.Sprintf("DROP TABLE IF EXISTS %q", n)); err != nil {
			return dropped, err
		}
		dropped++
	}
	return dropped, nil
}
