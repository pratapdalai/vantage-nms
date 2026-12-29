package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// AuditEntry is one append-only record of a privileged action.
type AuditEntry struct {
	ID         int64          `json:"id"`
	TenantID   int64          `json:"tenant_id"`
	At         time.Time      `json:"at"`
	Actor      string         `json:"actor"`
	Action     string         `json:"action"`
	ObjectKind string         `json:"object_kind,omitempty"`
	ObjectID   string         `json:"object_id,omitempty"`
	Detail     map[string]any `json:"detail,omitempty"`
	SourceIP   string         `json:"source_ip,omitempty"`
}

// Audit appends an audit record. Failures are returned but callers generally log and
// continue: losing an audit row must not break an operation, though it must be noisy.
//
// Where losing the row is NOT acceptable -- the entry is the only record that an
// exception was granted, or that a guess at a credential was answered -- the write that
// needs recording takes the entry with it and both go in one transaction. See inAudited.
func (s *Store) Audit(ctx context.Context, e AuditEntry) error {
	return appendAudit(ctx, s.pool, e)
}

// ErrNotAudited is returned when something was not done because it could not be recorded.
var ErrNotAudited = errors.New("could not be written to the audit log")

// inAudited runs fn in a transaction and appends the audit entry it returns to the same
// one, so that neither can happen without the other. A nil entry records nothing.
func (s *Store) inAudited(ctx context.Context, fn func(tx pgx.Tx) (*AuditEntry, error)) error {
	return s.InTx(ctx, func(tx pgx.Tx) error {
		e, err := fn(tx)
		if err != nil || e == nil {
			return err
		}
		if err := appendAudit(ctx, tx, *e); err != nil {
			return fmt.Errorf("%w: %w", ErrNotAudited, err)
		}
		return nil
	})
}

// execer is what a pool and a transaction have in common.
type execer interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
}

func appendAudit(ctx context.Context, q execer, e AuditEntry) error {
	detail, err := json.Marshal(orEmptyAny(e.Detail))
	if err != nil {
		return err
	}
	var ip *netip.Addr
	if e.SourceIP != "" {
		if a, err := netip.ParseAddr(e.SourceIP); err == nil {
			ip = &a
		}
	}
	_, err = q.Exec(ctx, `
		INSERT INTO audit_log (tenant_id, actor, action, object_kind, object_id, detail, source_ip)
		VALUES ($1,$2,$3,$4,$5,$6,$7)`,
		e.TenantID, e.Actor, e.Action, e.ObjectKind, e.ObjectID, detail, ip)
	return err
}

// AuditFilter narrows the trail. Every field is optional; the zero value asks for the
// newest page of everything.
type AuditFilter struct {
	// Actor matches a substring of the email, case-insensitively, because the reader
	// usually remembers a name and not the exact address.
	Actor string
	// Actions restricts to these exact codes. The API fills it either from an explicit
	// action or by expanding a category, so the database never learns the grouping.
	Actions    []string
	ObjectKind string
	ObjectID   string
	// Since and Until bound the window, half-open: at >= Since, at < Until.
	Since time.Time
	Until time.Time
	// Query matches actor, action, object id, or anything in detail. The detail match
	// is what makes a window findable by the name its operator gave it.
	Query string
	// Security and Silences select by what the action does rather than what it is
	// called, so "show me everything that hid a fault" survives new actions being
	// added. Nil means no constraint.
	Security *bool
	Silences *bool

	// CursorAt and CursorID page backwards in time. Keyset rather than OFFSET: the log
	// is append-only and unbounded, so an offset deep into it costs the database a
	// scan of everything above it, and a row inserted mid-read shifts every later page
	// by one — which in an audit trail means a row can be skipped entirely by someone
	// paging through an active system.
	CursorAt time.Time
	CursorID int64

	Limit int
}

// SecurityActions and SilencingActions are set by the API from the model catalog. The
// store does not import model, so the classification arrives as data.
type AuditClassification struct {
	Security  []string
	Silencing []string
}

const auditColumns = `id, tenant_id, at, actor, action, object_kind, object_id, detail,
	COALESCE(host(source_ip), '')`

// AuditPage is one page of the trail plus the cursor for the page below it.
type AuditPage struct {
	Entries []AuditEntry
	// NextAt and NextID address the row after the last one returned. Zero when the
	// page reached the end of the trail.
	NextAt  time.Time
	NextID  int64
	HasMore bool
}

// ListAuditPage returns one page of audit entries, newest first.
//
// It deliberately returns no total count. Counting an append-only table that is never
// pruned costs a full index scan on every page load, and the number answers no question
// an operator has: "4,812,003 entries" is not information. The cursor says whether
// there is more, which is the only part that affects what the reader can do next.
func (s *Store) ListAuditPage(ctx context.Context, tenantID int64, f AuditFilter, class AuditClassification) (AuditPage, error) {
	var where []string
	var args []any

	args = append(args, tenantID)
	where = append(where, "tenant_id = $1")

	if f.Actor != "" {
		args = append(args, "%"+f.Actor+"%")
		where = append(where, fmt.Sprintf("actor ILIKE $%d", len(args)))
	}
	if len(f.Actions) > 0 {
		args = append(args, f.Actions)
		where = append(where, fmt.Sprintf("action = ANY($%d)", len(args)))
	}
	if f.ObjectKind != "" {
		args = append(args, f.ObjectKind)
		where = append(where, fmt.Sprintf("object_kind = $%d", len(args)))
	}
	if f.ObjectID != "" {
		args = append(args, f.ObjectID)
		where = append(where, fmt.Sprintf("object_id = $%d", len(args)))
	}
	if !f.Since.IsZero() {
		args = append(args, f.Since)
		where = append(where, fmt.Sprintf("at >= $%d", len(args)))
	}
	if !f.Until.IsZero() {
		args = append(args, f.Until)
		where = append(where, fmt.Sprintf("at < $%d", len(args)))
	}
	if f.Security != nil {
		args = append(args, class.Security)
		if *f.Security {
			where = append(where, fmt.Sprintf("action = ANY($%d)", len(args)))
		} else {
			where = append(where, fmt.Sprintf("NOT (action = ANY($%d))", len(args)))
		}
	}
	if f.Silences != nil {
		args = append(args, class.Silencing)
		if *f.Silences {
			where = append(where, fmt.Sprintf("action = ANY($%d)", len(args)))
		} else {
			where = append(where, fmt.Sprintf("NOT (action = ANY($%d))", len(args)))
		}
	}
	if q := strings.TrimSpace(f.Query); q != "" {
		args = append(args, "%"+q+"%")
		n := len(args)
		// detail::text is a deliberate blunt instrument: detail has no fixed shape, so
		// the alternative is a dozen typed filters for keys that differ per action. The
		// reader is looking for a remembered string — a window name, a seed CIDR, a
		// hostname — and does not know or care which key held it.
		where = append(where, fmt.Sprintf(
			"(actor ILIKE $%d OR action ILIKE $%d OR object_id ILIKE $%d OR detail::text ILIKE $%d)",
			n, n, n, n))
	}

	// Keyset: strictly older than the cursor in (at, id) order. The id tiebreak matters
	// because at defaults to now() and several rows can share a timestamp to the
	// microsecond during one request — without it a page boundary landing inside such a
	// group would drop or repeat rows.
	if !f.CursorAt.IsZero() {
		args = append(args, f.CursorAt, f.CursorID)
		where = append(where, fmt.Sprintf("(at, id) < ($%d, $%d)", len(args)-1, len(args)))
	}

	limit := f.Limit
	if limit <= 0 {
		limit = 100
	}
	if limit > 500 {
		limit = 500
	}
	// Fetch one extra to learn whether a further page exists without counting.
	args = append(args, limit+1)

	q := fmt.Sprintf(`SELECT %s FROM audit_log WHERE %s ORDER BY at DESC, id DESC LIMIT $%d`,
		auditColumns, strings.Join(where, " AND "), len(args))

	rows, err := s.pool.Query(ctx, q, args...)
	if err != nil {
		return AuditPage{}, err
	}
	defer rows.Close()

	var page AuditPage
	for rows.Next() {
		var e AuditEntry
		var detail []byte
		if err := rows.Scan(&e.ID, &e.TenantID, &e.At, &e.Actor, &e.Action,
			&e.ObjectKind, &e.ObjectID, &detail, &e.SourceIP); err != nil {
			return AuditPage{}, err
		}
		if len(detail) > 0 {
			_ = json.Unmarshal(detail, &e.Detail)
		}
		page.Entries = append(page.Entries, e)
	}
	if err := rows.Err(); err != nil {
		return AuditPage{}, err
	}

	if len(page.Entries) > limit {
		page.Entries = page.Entries[:limit]
		last := page.Entries[len(page.Entries)-1]
		page.HasMore = true
		page.NextAt = last.At
		page.NextID = last.ID
	}
	return page, nil
}

// ListAudit returns the newest entries, unfiltered. Kept for the summary view on the
// settings page, which wants a glance and not a search.
func (s *Store) ListAudit(ctx context.Context, tenantID int64, limit int) ([]AuditEntry, error) {
	page, err := s.ListAuditPage(ctx, tenantID, AuditFilter{Limit: limit}, AuditClassification{})
	if err != nil {
		return nil, err
	}
	return page.Entries, nil
}

// AuditObjectHistory returns the trail for one object, oldest first, which is the order
// a history is read in. Used by the object-scoped view: "everything that happened to
// this device".
func (s *Store) AuditObjectHistory(ctx context.Context, tenantID int64, kind, id string, limit int) ([]AuditEntry, error) {
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	rows, err := s.pool.Query(ctx, fmt.Sprintf(`
		SELECT %s FROM audit_log
		WHERE tenant_id = $1 AND object_kind = $2 AND object_id = $3
		ORDER BY at ASC, id ASC LIMIT $4`, auditColumns), tenantID, kind, id, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []AuditEntry
	for rows.Next() {
		var e AuditEntry
		var detail []byte
		if err := rows.Scan(&e.ID, &e.TenantID, &e.At, &e.Actor, &e.Action,
			&e.ObjectKind, &e.ObjectID, &detail, &e.SourceIP); err != nil {
			return nil, err
		}
		if len(detail) > 0 {
			_ = json.Unmarshal(detail, &e.Detail)
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// AuditActivity is one bucket of the activity sparkline above the trail.
type AuditActivity struct {
	Bucket time.Time `json:"bucket"`
	Count  int       `json:"count"`
}

// AuditActivityByDay counts entries per day over a window, for the shape of activity
// above the table. A gap in an append-only log is itself worth seeing: a day with no
// rows on a system with operators is either a quiet day or a trail that stopped being
// written, and the reader should be able to tell those apart at a glance.
func (s *Store) AuditActivityByDay(ctx context.Context, tenantID int64, since time.Time) ([]AuditActivity, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT date_trunc('day', at) AS bucket, count(*)
		FROM audit_log WHERE tenant_id = $1 AND at >= $2
		GROUP BY bucket ORDER BY bucket ASC`, tenantID, since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []AuditActivity
	for rows.Next() {
		var a AuditActivity
		if err := rows.Scan(&a.Bucket, &a.Count); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}
