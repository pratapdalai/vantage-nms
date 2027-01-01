package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/pratapdalai/vantage-nms/internal/model"
)

// ---------------------------------------------------------------------------
// Servers
// ---------------------------------------------------------------------------

// ClusterNode is one run of the server, as the others see it.
type ClusterNode struct {
	ID         string          `json:"id"`
	Name       string          `json:"name"`
	Hostname   string          `json:"hostname"`
	Listen     string          `json:"listen"`
	Version    string          `json:"version"`
	PID        int             `json:"pid"`
	Roles      []string        `json:"roles"`
	StartedAt  time.Time       `json:"started_at"`
	LastSeenAt time.Time       `json:"last_seen_at"`
	StoppedAt  *time.Time      `json:"stopped_at,omitempty"`
	DeadAfter  time.Duration   `json:"-"`
	KeyID      string          `json:"-"`
	SessionID  string          `json:"-"`
	Status     json.RawMessage `json:"status"`
	// Fingerprints are of what has to be the same on every server, by the name of the group.
	Fingerprints map[string]string `json:"-"`

	// ClockOffset is how far its clock is ahead of the database's.
	ClockOffset time.Duration `json:"-"`

	PollingOffUntil  *time.Time `json:"polling_off_until,omitempty"`
	PollingOffReason string     `json:"polling_off_reason,omitempty"`

	// Alive is the database's judgement at the moment of reading. A run that has gone silent and
	// has been followed by another of the same name is not, without waiting to be sure.
	Alive bool `json:"alive"`
	// SeenAgo is how long it has not been heard from, by the database's clock.
	SeenAgo time.Duration `json:"-"`
}

// Has says whether a server has been allowed to do something.
func (n ClusterNode) Has(role string) bool {
	for _, r := range n.Roles {
		if r == role {
			return true
		}
	}
	return false
}

// Heartbeat is what a server says about itself every few seconds.
type Heartbeat struct {
	ClusterNode
	// Leases are the ones it holds and wants to keep.
	Leases []string
}

// HeartbeatAnswer is what the database says back.
type HeartbeatAnswer struct {
	Now time.Time
	// Database identifies the server that answered and the time it was started, so that a
	// failover is noticed even where the address stays the same.
	Database string
	// Kept are the leases that were still held and have been extended.
	Kept map[string]bool
}

const nodeAlive = `(stopped_at IS NULL AND last_seen_at >= now() - dead_after)`

// nodeRunning is nodeAlive for what people are told, about a row called n. A server that was
// killed and has been started again would otherwise count twice for a while, and do what its
// configuration no longer has it do.
const nodeRunning = `(n.stopped_at IS NULL AND n.last_seen_at >= now() - n.dead_after
	AND NOT EXISTS (SELECT 1 FROM cluster_nodes o WHERE o.name = n.name AND o.id <> n.id
		AND o.started_at > n.last_seen_at AND ` + nodeAlive + `))`

// Beat records that a server is alive and renews its leases, in one round trip. It has
// connections of its own: a server too busy to get one from the pool is not a dead server.
func (s *Store) Beat(ctx context.Context, h Heartbeat) (HeartbeatAnswer, error) {
	ans := HeartbeatAnswer{Kept: map[string]bool{}}
	if h.Leases == nil {
		h.Leases = []string{}
	}
	if h.Roles == nil {
		h.Roles = []string{}
	}
	status := h.Status
	if len(status) == 0 {
		status = json.RawMessage(`{}`)
	}
	prints := h.Fingerprints
	if prints == nil {
		prints = map[string]string{}
	}
	// A clock that is years off is shown as weeks. It must not keep the server from starting.
	offset := max(math.MinInt32, min(math.MaxInt32, h.ClockOffset.Milliseconds()))
	b := &pgx.Batch{}
	b.Queue(`
		INSERT INTO cluster_nodes AS n (id, name, hostname, listen, version, pid, roles, dead_after,
			key_id, session_id, clock_offset_ms, status, fingerprints)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8::interval,$9,$10,$11,$12,$13)
		ON CONFLICT (id) DO UPDATE SET
			last_seen_at = now(), stopped_at = NULL, dead_after = EXCLUDED.dead_after, roles = EXCLUDED.roles,
			clock_offset_ms = EXCLUDED.clock_offset_ms, status = EXCLUDED.status
		RETURNING clock_timestamp(),
			concat(inet_server_addr(), ':', inet_server_port(), ' ', pg_postmaster_start_time())`,
		h.ID, h.Name, h.Hostname, h.Listen, h.Version, h.PID, h.Roles, h.DeadAfter.String(),
		h.KeyID, h.SessionID, offset, status, prints).
		QueryRow(func(row pgx.Row) error { return row.Scan(&ans.Now, &ans.Database) })
	b.Queue(`
		UPDATE cluster_leases SET expires_at = clock_timestamp() + $3::interval
		 WHERE holder = $1 AND name = ANY($2) AND expires_at > clock_timestamp()
		RETURNING name`, h.ID, h.Leases, h.DeadAfter.String()).
		Query(func(rows pgx.Rows) error {
			for rows.Next() {
				var name string
				if err := rows.Scan(&name); err != nil {
					return err
				}
				ans.Kept[name] = true
			}
			return rows.Err()
		})
	return ans, s.beat.SendBatch(ctx, b).Close()
}

// StopNode records an orderly end, which frees everything the server had claimed at once.
func (s *Store) StopNode(ctx context.Context, id string) error {
	_, err := s.beat.Exec(ctx, `
		WITH l AS (UPDATE cluster_leases SET holder = '', expires_at = clock_timestamp() WHERE holder = $1)
		UPDATE cluster_nodes SET stopped_at = now(), last_seen_at = now() WHERE id = $1`, id)
	return err
}

// ListNodes returns the servers that are running or have gone within the last while, newest
// run of each name first.
func (s *Store) ListNodes(ctx context.Context, within time.Duration) ([]ClusterNode, error) {
	return s.nodes(ctx, `n.last_seen_at > now() - $1::interval`, within.String())
}

// RunningNodes returns the servers that are running.
func (s *Store) RunningNodes(ctx context.Context) ([]ClusterNode, error) {
	return s.nodes(ctx, nodeRunning)
}

func (s *Store) nodes(ctx context.Context, which string, args ...any) ([]ClusterNode, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id, name, hostname, listen, version, pid, roles, started_at, last_seen_at, stopped_at,
		       (EXTRACT(EPOCH FROM dead_after) * 1000)::bigint, key_id, session_id, clock_offset_ms,
		       polling_off_until, polling_off_reason, status, fingerprints, `+nodeRunning+`,
		       GREATEST(0, EXTRACT(EPOCH FROM clock_timestamp() - last_seen_at) * 1000)::bigint
		  FROM cluster_nodes n
		 WHERE `+which+`
		 ORDER BY name, started_at DESC, id`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ClusterNode{}
	for rows.Next() {
		var n ClusterNode
		var dead, offset, ago int64
		if err := rows.Scan(&n.ID, &n.Name, &n.Hostname, &n.Listen, &n.Version, &n.PID, &n.Roles,
			&n.StartedAt, &n.LastSeenAt, &n.StoppedAt, &dead, &n.KeyID, &n.SessionID, &offset,
			&n.PollingOffUntil, &n.PollingOffReason, &n.Status, &n.Fingerprints, &n.Alive, &ago); err != nil {
			return nil, err
		}
		n.DeadAfter = time.Duration(dead) * time.Millisecond
		n.ClockOffset = time.Duration(offset) * time.Millisecond
		n.SeenAgo = time.Duration(ago) * time.Millisecond
		if n.PollingOffUntil != nil && !n.PollingOffUntil.After(n.LastSeenAt.Add(n.SeenAgo)) {
			n.PollingOffUntil, n.PollingOffReason = nil, ""
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// PruneNodes forgets servers that have been gone for a while.
func (s *Store) PruneNodes(ctx context.Context, after time.Duration) error {
	_, err := s.pool.Exec(ctx, `DELETE FROM cluster_nodes WHERE last_seen_at < now() - $1::interval`, after.String())
	return err
}

// OtherPollers says whether another server is there that polls.
func (s *Store) OtherPollers(ctx context.Context, node string) (bool, error) {
	var yes bool
	err := s.pool.QueryRow(ctx, `
		SELECT EXISTS (SELECT 1 FROM cluster_nodes
		                WHERE id <> $1 AND `+nodeAlive+` AND 'poller' = ANY(roles)
		                  AND (polling_off_until IS NULL OR polling_off_until <= clock_timestamp()))`, node).Scan(&yes)
	return yes, err
}

// StepAside leaves this server's share of the polling to the others for a while, and has the
// devices it lost polled again now by whoever takes over. It does nothing, and says so,
// where no other server is there to do it.
func (s *Store) StepAside(ctx context.Context, node, reason string, d time.Duration, lost []int64) (bool, error) {
	done := false
	err := s.InTx(ctx, func(tx pgx.Tx) error {
		// One at a time, or two servers could each leave it to the other.
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('cluster_polling', 0))`); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `
			UPDATE cluster_nodes SET polling_off_until = clock_timestamp() + $2::interval, polling_off_reason = $3
			 WHERE id = $1 AND EXISTS (
				SELECT 1 FROM cluster_nodes
				 WHERE id <> $1 AND `+nodeAlive+` AND 'poller' = ANY(roles)
				   AND (polling_off_until IS NULL OR polling_off_until <= clock_timestamp()))`,
			node, d.String(), reason)
		if err != nil || tag.RowsAffected() == 0 {
			return err
		}
		done = true
		_, err = tx.Exec(ctx, `UPDATE devices SET last_polled = NULL WHERE id = ANY($1)`, lost)
		return err
	})
	return done && err == nil, err
}

// ---------------------------------------------------------------------------
// Leases
// ---------------------------------------------------------------------------

// Lease is the right to do something that only one server may do at a time.
type Lease struct {
	Name   string
	Holder string
	Epoch  int64
}

// ErrLeaseLost is returned for a write by a server that is no longer the one to make it.
var ErrLeaseLost = errors.New("another server has taken this work over")

type leaseKey struct{}

// WithLease marks work as done under a lease. Whatever writes alerts then checks, in the
// same transaction, that the lease is still held.
//
// That a server stops when it cannot renew is not enough. A virtual machine that is suspended
// for a minute wakes up in the middle of a statement, with its own clock none the wiser.
func WithLease(ctx context.Context, l Lease) context.Context {
	return context.WithValue(ctx, leaseKey{}, l)
}

// LeaseOf returns the lease that work is done under, if any.
func LeaseOf(ctx context.Context) (Lease, bool) {
	l, ok := ctx.Value(leaseKey{}).(Lease)
	return l, ok
}

// AcquireLease takes a lease that nobody holds any longer.
func (s *Store) AcquireLease(ctx context.Context, name, holder string, ttl time.Duration) (Lease, bool, error) {
	l := Lease{Name: name, Holder: holder}
	err := s.beat.QueryRow(ctx, `
		INSERT INTO cluster_leases AS l (name, holder, acquired_at, expires_at)
		VALUES ($1, $2, clock_timestamp(), clock_timestamp() + $3::interval)
		ON CONFLICT (name) DO UPDATE SET holder = $2, epoch = l.epoch + 1,
			acquired_at = clock_timestamp(), expires_at = clock_timestamp() + $3::interval
		WHERE l.expires_at <= clock_timestamp()
		RETURNING epoch`, name, holder, ttl.String()).Scan(&l.Epoch)
	if errors.Is(err, pgx.ErrNoRows) {
		return l, false, nil
	}
	return l, err == nil, err
}

// ReleaseLease lets the next server have it without waiting for it to run out.
func (s *Store) ReleaseLease(ctx context.Context, l Lease) error {
	_, err := s.beat.Exec(ctx, `
		UPDATE cluster_leases SET holder = '', expires_at = clock_timestamp()
		 WHERE name = $1 AND holder = $2 AND epoch = $3`, l.Name, l.Holder, l.Epoch)
	return err
}

// LeaseView is a lease as it stands.
type LeaseView struct {
	Name       string    `json:"name"`
	Holder     string    `json:"holder"`
	Epoch      int64     `json:"epoch"`
	AcquiredAt time.Time `json:"acquired_at"`
	Held       bool      `json:"held"`
}

// ListLeases returns every lease there has been.
func (s *Store) ListLeases(ctx context.Context) ([]LeaseView, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT name, holder, epoch, acquired_at, expires_at > clock_timestamp()
		  FROM cluster_leases ORDER BY name`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[LeaseView])
}

// held runs one statement, and first the check that the lease it is done under is still
// held, where there is one. The two are sent together and are one transaction.
func (s *Store) held(ctx context.Context, sql string, args []any, read func(pgx.Rows) error) (pgconn.CommandTag, error) {
	b := &pgx.Batch{}
	if l, ok := LeaseOf(ctx); ok {
		b.Queue(`SELECT require_lease($1, $2, $3)`, l.Name, l.Holder, l.Epoch)
	}
	b.Queue(sql, args...)
	br := s.pool.SendBatch(ctx, b)
	run := func() (pgconn.CommandTag, error) {
		if b.Len() == 2 {
			if _, err := br.Exec(); err != nil {
				return pgconn.CommandTag{}, err
			}
		}
		if read == nil {
			return br.Exec()
		}
		rows, err := br.Query()
		if err != nil {
			return pgconn.CommandTag{}, err
		}
		defer rows.Close()
		if err := read(rows); err != nil {
			return pgconn.CommandTag{}, err
		}
		rows.Close()
		return rows.CommandTag(), rows.Err()
	}
	tag, err := run()
	// The commit is part of closing.
	if cerr := br.Close(); err == nil {
		err = cerr
	}
	var pe *pgconn.PgError
	if errors.As(err, &pe) && pe.Code == "VN001" {
		err = ErrLeaseLost
	}
	return tag, err
}

func (s *Store) execHeld(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	return s.held(ctx, sql, args, nil)
}

// rowHeld is held for a statement that returns one row.
func (s *Store) rowHeld(ctx context.Context, scan func(pgx.Row) error, sql string, args ...any) error {
	_, err := s.held(ctx, sql, args, func(rows pgx.Rows) error {
		if !rows.Next() {
			if err := rows.Err(); err != nil {
				return err
			}
			return pgx.ErrNoRows
		}
		return scan(rows)
	})
	return err
}

// ChoreDue says whether something done now and then is due, and counts it as done if so.
func (s *Store) ChoreDue(ctx context.Context, name string, every time.Duration) (bool, error) {
	tag, err := s.execHeld(ctx, `
		INSERT INTO cluster_chores AS c (name, last_run_at) VALUES ($1, now())
		ON CONFLICT (name) DO UPDATE SET last_run_at = now()
		 WHERE c.last_run_at <= now() - $2::interval`, name, every.String())
	return err == nil && tag.RowsAffected() > 0, err
}

// ---------------------------------------------------------------------------
// Work that a server left behind
// ---------------------------------------------------------------------------

// RecoverOptions are how long each kind of work is left with a server that has not said
// goodbye.
type RecoverOptions struct {
	// Push is how long one device's change can take. Until then the server that has gone
	// may only have been cut off from the database, and still be talking to the device.
	Push time.Duration
	// Notify is how long a delivery can take.
	Notify time.Duration
	// Backup is for claims by servers that are not in the table.
	Backup time.Duration
	// Report is how long a report can take. One that has been running for longer is not
	// running, whoever started it.
	Report time.Duration
}

// Recovered counts what was taken back.
type Recovered struct {
	Discovery, DiscoveryFailed, Backups, Pushes, PlansGivenUp, Notifications, Reports int64
}

// Any says whether there was anything.
func (r Recovered) Any() bool { return r != Recovered{} }

// maxDiscoveryClaims is how often a discovery is started before it is given up.
const maxDiscoveryClaims = 3

const abandonedReport = "The server working on this report stopped, or lost the database, before the report was finished."

// Recover returns what servers that are gone had claimed to those that are left. What a
// living server holds is never touched, however long it takes. The age limits are for
// claims whose maker is not known.
func (s *Store) Recover(ctx context.Context, o RecoverOptions) (Recovered, error) {
	var r Recovered
	var errs []error
	count := func(into *int64, sql string, args ...any) {
		tag, err := s.pool.Exec(ctx, sql, args...)
		if err != nil {
			errs = append(errs, err)
			return
		}
		*into = tag.RowsAffected()
	}
	count(&r.DiscoveryFailed, `
		UPDATE discovery_jobs SET state = 'failed', finished_at = now(),
		       error = 'The server working on this discovery stopped before it was finished, and so did the ones that tried again.'
		 WHERE state = 'running' AND claims >= $1
		   AND COALESCE(node_gone(claimed_by, '0'), started_at < now() - interval '1 hour')`, maxDiscoveryClaims)
	count(&r.Discovery, `
		UPDATE discovery_jobs SET state = 'pending', started_at = NULL, claimed_by = ''
		 WHERE state = 'running'
		   AND COALESCE(node_gone(claimed_by, '0'), started_at < now() - interval '1 hour')`)
	count(&r.Backups, `
		UPDATE config_state SET claimed_at = NULL, claimed_by = ''
		 WHERE claimed_at IS NOT NULL
		   AND COALESCE(node_gone(claimed_by, '0'), claimed_at < now() - $1::interval)`, o.Backup.String())
	// Planning only reads, so there is nothing to wait for. A server from before servers knew
	// of each other is not in the table and does not renew its claims, so what tells whether it
	// is alive is that devices are still being finished. A change taken from it while it is at
	// work would be typed into the same devices twice.
	count(&r.Pushes, `
		UPDATE config_push_jobs j SET claimed_by = NULL, claimed_at = NULL
		 WHERE claimed_by IS NOT NULL
		   AND COALESCE(node_gone(claimed_by, CASE WHEN state = 'planning' THEN '0'::interval ELSE $1::interval END),
		                GREATEST(claimed_at, (SELECT max(GREATEST(t.started_at, t.finished_at))
		                                        FROM config_push_tasks t WHERE t.job_id = j.id))
		                < now() - 3 * $1::interval)`, o.Push.String())
	// A plan can be asked of a server that has configuration push switched off. If that one is
	// gone and no other takes up changes, nobody would ever finish it. A change that was
	// approved and is in the same position is ended by ClaimPushEndings, because devices
	// may have been written to, and somebody has to say what became of them.
	count(&r.PlansGivenUp, `
		UPDATE config_push_jobs SET state = 'failed', finished_at = now(), redact_seq = redact_seq + 1,
		       error = 'The server that was planning this change stopped, and no other server has configuration push switched on. Ask for the change again.'
		 WHERE state = 'planning' AND claimed_by IS NULL AND requested_at < now() - interval '15 minutes'
		   AND `+nobodyPushes)
	count(&r.Notifications, `
		UPDATE notify_outbox SET claimed_at = NULL, claimed_by = ''
		 WHERE state = 'pending' AND claimed_at IS NOT NULL AND node_gone(claimed_by, $1::interval)`, o.Notify.String())
	if err := s.InTx(ctx, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			UPDATE report_runs SET state = 'failed', finished_at = now(), abandoned = TRUE, error = $1
			 WHERE state = 'running'
			   AND (node_gone(node, '0') OR started_at < now() - $2::interval)`, abandonedReport, o.Report.String())
		if err != nil || tag.RowsAffected() == 0 {
			return err
		}
		r.Reports = tag.RowsAffected()
		return repeatAbandonedReports(ctx, tx)
	}); err != nil {
		errs = append(errs, err)
	}
	return r, errors.Join(errs...)
}

// NodeNotice is a server that was lost or is back, and that nobody has been told about.
type NodeNotice struct {
	ID, Name string
	Back     bool
	// LastSeen is when it was last heard from, before it was lost.
	LastSeen time.Time
	// Restarted is a server that was lost and is already running again.
	Restarted bool
	// Key tells this occasion apart from others of the same server.
	Key string
	// Roles are what it did, and Running what the servers that are running do.
	Roles, Running []string
}

// Left is what became of the work of a server that was lost.
func (n NodeNotice) Left() model.WorkLeft { return model.LeftBehind(n.Roles, n.Running) }

// NodeNotices returns what there is to tell. Each is returned until NoticedNode is called
// for it.
func (s *Store) NodeNotices(ctx context.Context) ([]NodeNotice, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT n.id, n.name, n.lost_noticed_at IS NOT NULL, n.last_seen_at,
		       EXISTS (SELECT 1 FROM cluster_nodes o WHERE o.name = n.name AND o.id <> n.id
		                  AND o.started_at > n.last_seen_at AND `+nodeAlive+`),
		       n.id || '@' || EXTRACT(EPOCH FROM COALESCE(n.lost_noticed_at, n.last_seen_at))::bigint,
		       n.roles, ARRAY(SELECT DISTINCT unnest(roles) FROM cluster_nodes n WHERE `+nodeRunning+`)
		  FROM cluster_nodes n
		 WHERE n.stopped_at IS NULL AND n.back_noticed_at IS NULL
		   AND CASE WHEN n.lost_noticed_at IS NULL
		            THEN n.last_seen_at < now() - n.dead_after
		            ELSE n.last_seen_at >= now() - n.dead_after
		              OR EXISTS (SELECT 1 FROM cluster_nodes o WHERE o.name = n.name AND o.id <> n.id
		                          AND o.started_at > n.last_seen_at AND `+nodeAlive+`)
		       END
		 ORDER BY n.last_seen_at`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []NodeNotice
	for rows.Next() {
		var n NodeNotice
		if err := rows.Scan(&n.ID, &n.Name, &n.Back, &n.LastSeen, &n.Restarted, &n.Key, &n.Roles, &n.Running); err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// NoticedNode records that a notice has been dealt with, and what it was in the audit log.
func (s *Store) NoticedNode(ctx context.Context, n NodeNotice) error {
	e := &AuditEntry{Actor: "system", Action: model.AuditServerLost, ObjectKind: "server", ObjectID: n.Name,
		Detail: map[string]any{"node_id": n.ID, "last_seen": n.LastSeen.UTC().Format(time.RFC3339), "work": n.Roles}}
	switch left := n.Left(); {
	case n.Back:
		e.Action, e.Detail = model.AuditServerBack, map[string]any{"node_id": n.ID, "restarted": n.Restarted}
	case n.Restarted:
		// What nobody did in between is being done again, by the same server.
		e.Detail["restarted"] = true
	default:
		if len(left.Undone) > 0 {
			e.Detail["done_by_nobody"] = left.Undone
		}
		if len(left.Unheard) > 0 {
			e.Detail["devices_not_heard"] = left.Unheard
		}
	}
	var err error
	if e.TenantID, err = s.DefaultTenantID(ctx); err != nil {
		return err
	}
	sql := `UPDATE cluster_nodes SET lost_noticed_at = now(),
	               back_noticed_at = CASE WHEN $2 THEN now() END
	         WHERE id = $1`
	if n.Back {
		// The same process can be lost again. One that has been replaced cannot.
		sql = `UPDATE cluster_nodes SET lost_noticed_at = CASE WHEN $2 THEN lost_noticed_at END,
		              back_noticed_at = CASE WHEN $2 THEN now() END
		        WHERE id = $1`
	}
	return s.inAudited(ctx, func(tx pgx.Tx) (*AuditEntry, error) {
		tag, err := tx.Exec(ctx, sql, n.ID, n.Restarted)
		if err != nil || tag.RowsAffected() == 0 {
			return nil, err
		}
		return e, nil
	})
}

// ---------------------------------------------------------------------------
// Starting several servers at once
// ---------------------------------------------------------------------------

// WithSetupLock runs what only one server may do at a time while starting: applying
// migrations, creating partitions, settling which key is in use. fn must not call it again.
func (s *Store) WithSetupLock(ctx context.Context, fn func() error) error {
	conn, err := s.beat.Acquire(ctx)
	if err != nil {
		return err
	}
	defer conn.Release()
	if _, err := conn.Exec(ctx, `SELECT pg_advisory_lock(hashtextextended('vantage_setup', 0))`); err != nil {
		// Whether it was granted is not known, and a pooled connection must not keep it.
		_ = conn.Conn().Close(context.WithoutCancel(ctx))
		return fmt.Errorf("wait for another server that is starting: %w", err)
	}
	defer func() {
		c, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if _, err := conn.Exec(c, `SELECT pg_advisory_unlock(hashtextextended('vantage_setup', 0))`); err != nil {
			_ = conn.Conn().Close(c)
		}
	}()
	return fn()
}

// ClusterSecret returns something every server needs the same copy of, sealed, and the key
// it was sealed with. ErrNotFound where there is none yet.
func (s *Store) ClusterSecret(ctx context.Context, name string) (sealed []byte, keyID string, err error) {
	err = s.pool.QueryRow(ctx, `SELECT secret_enc, key_id FROM cluster_secrets WHERE name = $1`, name).Scan(&sealed, &keyID)
	if errors.Is(err, pgx.ErrNoRows) {
		err = ErrNotFound
	}
	return sealed, keyID, err
}

// SetClusterSecret stores one, replacing any there was.
func (s *Store) SetClusterSecret(ctx context.Context, name string, sealed []byte, keyID string) error {
	_, err := s.pool.Exec(ctx, `
		INSERT INTO cluster_secrets (name, secret_enc, key_id) VALUES ($1, $2, $3)
		ON CONFLICT (name) DO UPDATE SET secret_enc = $2, key_id = $3, created_at = now()`, name, sealed, keyID)
	return err
}

// ForgetClusterSecrets drops them all, for a database that is given a new key.
func (s *Store) ForgetClusterSecrets(ctx context.Context) error {
	_, err := s.pool.Exec(ctx, `DELETE FROM cluster_secrets`)
	return err
}

// SealedUnder counts what is sealed in the database, by the key it was sealed with.
func (s *Store) SealedUnder(ctx context.Context) (map[string]int64, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT key_id, count(*) FROM (
			SELECT key_id FROM credentials WHERE secret_enc IS NOT NULL
			UNION ALL SELECT key_id FROM config_redaction_keys
			UNION ALL SELECT key_id FROM notify_channels WHERE secret_enc IS NOT NULL
			UNION ALL SELECT key_id FROM sso_providers WHERE secret_enc IS NOT NULL
		) k WHERE key_id LIKE 'local:%' GROUP BY 1`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int64{}
	for rows.Next() {
		var id string
		var n int64
		if err := rows.Scan(&id, &n); err != nil {
			return nil, err
		}
		out[id] = n
	}
	return out, rows.Err()
}

// serverMark ends the application name of every connection a server makes.
const serverMark = "vantage-server"

// applicationName is what a connection calls itself in pg_stat_activity, given the name that
// the connection string asks for. PostgreSQL cuts it off at 63 bytes.
func applicationName(asked string) string {
	if asked == "" {
		return serverMark
	}
	return strings.ToValidUTF8(asked[:min(len(asked), 45)], "") + " " + serverMark
}

// OlderServers returns from where a server is connected that is too old to know of others. It
// is not in cluster_nodes and takes no notice of who is: it polls every device a second time
// and starts whatever work it finds.
//
// Such a server gave its connections no name, or only the one that the connection string asks
// for. What it asked last tells it from a program that only reads: it writes what it polled. A
// connection that was recognised stays so until it is closed, whatever it asks next.
func (s *Store) OlderServers(ctx context.Context) ([]string, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT pid || '@' || backend_start, COALESCE(host(client_addr), 'the machine of the database'),
		       query ~* '(\ySKIP LOCKED\y|\y(INSERT INTO|UPDATE|COPY)\s+"?(devices|interfaces|metric|alerts|config_|discovery_jobs|notify_outbox))'
		  FROM pg_stat_activity
		 WHERE datname = current_database() AND usename = current_user AND pid <> pg_backend_pid()
		   AND application_name NOT LIKE '%' || $1 AND application_name NOT ILIKE '%psql%'
		   AND query IS NOT NULL
		 ORDER BY 2`, serverMark)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	s.older.mu.Lock()
	defer s.older.mu.Unlock()
	known, out := map[string]bool{}, []string{}
	for rows.Next() {
		var conn, from string
		var writes bool
		if err := rows.Scan(&conn, &from, &writes); err != nil {
			return nil, err
		}
		if !writes && !s.older.known[conn] {
			continue
		}
		known[conn] = true
		if !slices.Contains(out, from) {
			out = append(out, from)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	s.older.known = known
	return out, nil
}

// ---------------------------------------------------------------------------
// A database that fails over
// ---------------------------------------------------------------------------

// connections are the sockets of a pool, so that they can be closed under it.
//
// When the machine a database runs on goes away, nothing tells the connections to it. A
// query already sent waits for an answer until the operating system gives up, which takes
// a quarter of an hour, and the pool cannot be asked to interrupt it.
type connections struct {
	mu   sync.Mutex
	open map[*trackedConn]struct{}
}

type trackedConn struct {
	net.Conn
	of *connections
}

func (c *trackedConn) Close() error {
	c.of.mu.Lock()
	delete(c.of.open, c)
	c.of.mu.Unlock()
	return c.Conn.Close()
}

// dial wraps a pgx dial function so that what it opens is known.
func (cs *connections) dial(next pgconn.DialFunc) pgconn.DialFunc {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := next(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		t := &trackedConn{Conn: c, of: cs}
		cs.mu.Lock()
		cs.open[t] = struct{}{}
		cs.mu.Unlock()
		return t, nil
	}
}

// DropConnections closes every connection to the database except the heartbeat's. New ones
// are made as they are needed, to wherever the database is now.
func (s *Store) DropConnections() int {
	s.conns.mu.Lock()
	all := make([]*trackedConn, 0, len(s.conns.open))
	for c := range s.conns.open {
		all = append(all, c)
	}
	s.conns.mu.Unlock()
	for _, c := range all {
		_ = c.Close()
	}
	// Or the pool would hand out each of those that were idle, once.
	s.pool.Reset()
	return len(all)
}

// ResetHeartbeat makes the heartbeat connect anew.
func (s *Store) ResetHeartbeat() { s.beat.Reset() }

// Reachable asks whether the database answers, and gives it a few seconds to.
func (s *Store) Reachable(ctx context.Context) bool {
	c, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	return s.pool.Ping(c) == nil
}

// Refusal is an error that says no to what was asked, for a reason that will not go away by
// asking again.
type Refusal string

func (r Refusal) Error() string { return string(r) }

// Broken says whether an error says something about the connection and not about what was
// asked.
func Broken(err error) bool {
	// These are answers, and asking again would only get the same one.
	for _, answer := range []error{pgx.ErrNoRows, ErrNotFound, ErrNoConfigBody, ErrPushClaimLost, ErrPushLapsed, ErrDeviceBusy, ErrPushUnfinished,
		ErrLeaseLost, ErrRuleChanged} {
		if errors.Is(err, answer) {
			return false
		}
	}
	var no Refusal
	if errors.As(err, &no) {
		return false
	}
	var pe *pgconn.PgError
	// 53300 is too many connections, which is what all servers coming back at once can cause.
	return err != nil && (ReadOnly(err) || !errors.As(err, &pe) || pe.Code == "53300")
}

// Refusing says whether a database that can be reached has said that it takes nothing from
// anybody for now.
func Refusing(err error) bool {
	var pe *pgconn.PgError
	var ce *pgconn.ConnectError
	return IsUnreachable(err) && (errors.As(err, &pe) || errors.As(err, &ce))
}

// ReadOnly says whether an error came from a database that does not take writes, which a
// primary becomes when another has taken its place.
func ReadOnly(err error) bool {
	var pe *pgconn.PgError
	return errors.As(err, &pe) && (pe.Code == "25006" || pe.Code == "57P01" || pe.Code == "57P02" || pe.Code == "57P03")
}
