package store

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/pratapdalai/vantage-nms/internal/clientip"
	"github.com/pratapdalai/vantage-nms/internal/model"
)

// Limits on wrong passwords.
//
// What makes somebody wait is the pair: one account, from one address. A few tries are free,
// and after each further one the wait doubles. An attacker therefore shuts out nobody but
// whoever tries the same account from the same address, and nobody at all for long.
//
// The totals never refuse anything. While too many passwords have been wrong for one account,
// wherever they came from, or from one address, whatever the account, fewer tries are free.
// So a guesser with a thousand addresses, or a list of a thousand accounts, gets little out
// of either. The administrator who needs the break-glass account at that moment still has
// tries of their own, and so has everybody behind the same proxy.
//
// All of it is the same for an account that does not exist, or the difference would tell.
const (
	pairFree           = 10 // tries before the first wait
	pairFreeForAccount = 3  // while the account is being guessed at
	pairFreeForAddress = 1  // while the address is trying one account after the other

	firstWait   = 5 * time.Second
	longestWait = 15 * time.Minute

	// Within an hour. A total sinks by as much in that time.
	accountLimit = 50
	addressLimit = 100
	ssoLimit     = 100
	// everyoneLimit only ends the entries in the audit log for each single failure.
	everyoneLimit = 1000
)

// SignInTry is one attempt to show that one knows the password of an account.
type SignInTry struct {
	TenantID int64
	// Account is the address the account is stored under, or for one that does not exist,
	// what was typed.
	Account string
	From    netip.Addr
}

// SignInLimited is returned for a try that comes too early.
type SignInLimited struct{ RetryAfter time.Duration }

func (e *SignInLimited) Error() string {
	return fmt.Sprintf("too many failed sign-ins; the next try is in %s", e.RetryAfter)
}

// SignInCount is what a try was counted as.
type SignInCount struct {
	Failures int // of this account from this address, with this one
	Waits    int // how often that has led to a wait, with this time
}

func (t SignInTry) account() string { return NormaliseEmail(t.Account) }
func (t SignInTry) pair() string    { return clientip.Site(t.From) + " " + t.account() }

// SignInRefused says whether the next try is still to come, as a *SignInLimited, and if so
// counts this one as refused. It is cheap, and there to be asked before anything that is not.
func (s *Store) SignInRefused(ctx context.Context, t SignInTry) error {
	var refused int64
	var failures, wait float64
	err := s.pool.QueryRow(ctx, `
		UPDATE sign_in_limits SET unlogged = unlogged + 1
		 WHERE tenant_id = $1 AND scope = 'pair' AND key = $2 AND blocked_until > clock_timestamp()
		RETURNING unlogged, failures, EXTRACT(EPOCH FROM blocked_until - clock_timestamp())::float8`,
		t.TenantID, t.pair()).Scan(&refused, &failures, &wait)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if worthSaying(refused) {
		by, err := s.signInTotalsLimited(ctx, t)
		if err == nil && len(by) == 0 {
			err = s.Audit(ctx, t.limited(limitPair, map[string]any{"failures": int64(failures), "refused_since": refused}))
		}
		if err != nil {
			s.log.Error("cannot record that sign-ins are being refused", "error", err)
		}
	}
	return &SignInLimited{RetryAfter: max(time.Second, time.Duration(math.Ceil(wait))*time.Second)}
}

// BeginSignIn counts a try as failed before the password is looked at, and SignInSucceeded
// takes that back. The other way round, any number of guesses sent at once would all find that
// none had failed yet. It returns a *SignInLimited if it is too early for another try.
func (s *Store) BeginSignIn(ctx context.Context, t SignInTry) (SignInCount, error) {
	var c SignInCount
	by, err := s.signInTotalsLimited(ctx, t)
	if err != nil {
		return c, err
	}
	free := pairFree
	if by["account"] {
		free = pairFreeForAccount
	}
	if by["address"] {
		free = pairFreeForAddress
	}
	// One statement, whose condition and arithmetic are about the row as it is once it is
	// locked. No two tries can both be the last free one.
	const sql = `
		INSERT INTO sign_in_limits AS l (tenant_id, scope, key, failures, waits, blocked_until, counted_at, expires_at)
		VALUES ($1, 'pair', $2, 1, CASE WHEN 1 >= $3::int THEN 1 ELSE 0 END,
		        CASE WHEN 1 >= $3::int THEN clock_timestamp() + make_interval(secs => $4::float8) END,
		        clock_timestamp(), clock_timestamp() + interval '1 hour')
		ON CONFLICT (tenant_id, scope, key) DO UPDATE SET
			(failures, waits, blocked_until, unlogged, counted_at, expires_at) = (
				SELECT n, w,
				       CASE WHEN n >= $3::int THEN t + make_interval(secs => LEAST($5::float8, $4::float8 * 2 ^ LEAST(w - 1, 30))) END,
				       CASE WHEN stale THEN 0 ELSE l.unlogged END, t,
				       -- One slip is soon forgotten, and a long series is not.
				       t + LEAST(n, 24) * interval '1 hour'
				  FROM (SELECT clock_timestamp() AS t, l.expires_at <= clock_timestamp() AS stale) a,
				       LATERAL (SELECT CASE WHEN stale THEN 1 ELSE l.failures + 1 END AS n) b,
				       LATERAL (SELECT CASE WHEN stale THEN 0 ELSE l.waits END + CASE WHEN n >= $3::int THEN 1 ELSE 0 END AS w) c)
		 WHERE l.blocked_until IS NULL OR l.blocked_until <= clock_timestamp()
		RETURNING failures::int, waits`
	for range 3 {
		err := s.pool.QueryRow(ctx, sql, t.TenantID, t.pair(), free, firstWait.Seconds(), longestWait.Seconds()).
			Scan(&c.Failures, &c.Waits)
		if !errors.Is(err, pgx.ErrNoRows) {
			return c, err
		}
		if err := s.SignInRefused(ctx, t); err != nil {
			return c, err
		}
		// The wait ended in between.
	}
	return c, &SignInLimited{RetryAfter: time.Second}
}

// SignInSucceeded forgets the failures of an account, except those from other addresses. It
// returns how many tries with this account from this address had failed before.
func (s *Store) SignInSucceeded(ctx context.Context, t SignInTry) (int, error) {
	failed := 0
	err := s.pool.QueryRow(ctx, `
		WITH gone AS (
			DELETE FROM sign_in_limits
			 WHERE tenant_id = $1 AND ((scope = 'pair' AND key = $2) OR (scope = 'account' AND key = $3))
			RETURNING scope, failures)
		SELECT COALESCE(max(failures) FILTER (WHERE scope = 'pair'), 1)::int - 1 FROM gone`,
		t.TenantID, t.pair(), t.account()).Scan(&failed)
	return max(0, failed), err
}

// ForgetSignIns forgets every failure of an account. For when it has been given another
// password: whoever was told the new one must not wait for what was tried with the old.
func (s *Store) ForgetSignIns(ctx context.Context, tenantID int64, account string) error {
	_, err := s.pool.Exec(ctx, `
		DELETE FROM sign_in_limits
		 WHERE tenant_id = $1 AND ((scope = 'account' AND key = $2)
		    OR (scope = 'pair' AND substr(key, strpos(key, ' ') + 1) = $2))`, tenantID, NormaliseEmail(account))
	return err
}

// SignInFailed adds a wrong password to the totals and writes the audit entry for it. Where
// there have been too many, it writes one entry for that, and after it only one each time the
// number has grown tenfold: an audit log that anybody can fill is one that nobody reads.
func (s *Store) SignInFailed(ctx context.Context, t SignInTry, c SignInCount, e AuditEntry) error {
	return s.countFailure(ctx, t, c.Waits == 1, e,
		total{"account", t.account(), accountLimit},
		total{"address", clientip.Site(t.From), addressLimit})
}

// SSOFailed is SignInFailed for somebody who comes back from an identity provider and is not
// let in. Nothing is guessed there, so it is only about the audit log.
func (s *Store) SSOFailed(ctx context.Context, tenantID int64, from netip.Addr, e AuditEntry) error {
	return s.countFailure(ctx, SignInTry{TenantID: tenantID, From: from}, false, e,
		total{"sso", clientip.Site(from), ssoLimit})
}

// total is something that failures are added up for.
type total struct {
	scope, key string
	limit      int
}

const limitPair = "this account from this address"

var limitNames = map[string]string{
	"account":  "this account, from any address",
	"address":  "any account, from this address",
	"sso":      "single sign-on, from this address",
	"everyone": "all sign-ins",
}

func (t SignInTry) limited(limit string, detail map[string]any) AuditEntry {
	detail["limit"] = limit
	e := AuditEntry{TenantID: t.TenantID, Actor: t.Account, Action: model.AuditLoginLimited, Detail: detail}
	if t.From.IsValid() {
		e.SourceIP = t.From.String()
	}
	return e
}

// totalNow is what a total has sunk to, and stillLimited whether it is over its limit. Both
// are about the row l and take the limit as $4.
const (
	totalNow     = `GREATEST(0, l.failures - EXTRACT(EPOCH FROM clock_timestamp() - l.counted_at) * $4::float8 / 3600)`
	stillLimited = `(l.limited AND ` + totalNow + ` >= $4::float8 / 2)`
)

func (s *Store) countFailure(ctx context.Context, t SignInTry, firstWait bool, e AuditEntry, totals ...total) error {
	// Always in the same order, and everybody's last, so that no two wait for each other.
	totals = append(totals, total{"everyone", "", everyoneLimit})
	return s.InTx(ctx, func(tx pgx.Tx) error {
		type state struct {
			level    float64
			limited  bool
			unlogged int64
		}
		now := make([]state, len(totals))
		b := &pgx.Batch{}
		for i, o := range totals {
			b.Queue(`
				INSERT INTO sign_in_limits AS l (tenant_id, scope, key, failures, counted_at, expires_at)
				VALUES ($1, $2, $3, 1, clock_timestamp(), clock_timestamp() + make_interval(secs => 3600 / $4::float8))
				ON CONFLICT (tenant_id, scope, key) DO UPDATE SET
					(failures, limited, unlogged, counted_at, expires_at) = (
						SELECT n, was OR n >= $4::float8, CASE WHEN was THEN l.unlogged + 1 ELSE 0 END,
						       clock_timestamp(), clock_timestamp() + make_interval(secs => 3600 * n / $4::float8)
						  -- No higher than this, so that it has sunk far enough an hour after the end.
						  FROM (SELECT LEAST(1.5 * $4::float8, `+totalNow+` + 1) AS n, `+stillLimited+` AS was) a)
				RETURNING failures, limited, unlogged`, t.TenantID, o.scope, o.key, o.limit).
				QueryRow(func(row pgx.Row) error {
					return row.Scan(&now[i].level, &now[i].limited, &now[i].unlogged)
				})
		}
		if err := tx.SendBatch(ctx, b).Close(); err != nil {
			return err
		}

		// Whether it was over its limit before this one already.
		already := func(i int) bool { return now[i].limited && now[i].unlogged > 0 }
		flood := already(len(totals) - 1)
		quiet := false
		for i := range totals {
			quiet = quiet || already(i)
		}
		var entries []AuditEntry
		if !quiet {
			entries = append(entries, e)
			if firstWait {
				entries = append(entries, t.limited(limitPair, map[string]any{"failures": pairFree}))
			}
		}
		for i, o := range totals {
			if !now[i].limited || (flood && o.scope != "everyone") {
				continue
			}
			who := t
			switch o.scope {
			case "everyone":
				who.From = netip.Addr{}
				fallthrough
			case "address", "sso":
				who.Account = "unknown"
			}
			if !already(i) {
				entries = append(entries, who.limited(limitNames[o.scope], map[string]any{"failures": int64(now[i].level)}))
			} else if worthSaying(now[i].unlogged) {
				entries = append(entries, who.limited(limitNames[o.scope], map[string]any{"failures_since": now[i].unlogged}))
			}
		}
		for _, e := range entries {
			if err := appendAudit(ctx, tx, e); err != nil {
				return err
			}
		}
		return nil
	})
}

// worthSaying is true for 10, 100, 1000 and so on.
func worthSaying(n int64) bool {
	for n >= 10 && n%10 == 0 {
		n /= 10
		if n == 1 {
			return true
		}
	}
	return false
}

// signInTotalsLimited returns which totals that a try counts towards are over their limit.
func (s *Store) signInTotalsLimited(ctx context.Context, t SignInTry) (map[string]bool, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT l.scope FROM sign_in_limits l
		  JOIN (VALUES ('account', $2::text, $3::float8), ('address', $5::text, $4::float8), ('everyone', '', $6::float8))
		       AS o (scope, key, lim) ON o.scope = l.scope AND o.key = l.key
		 WHERE l.tenant_id = $1 AND l.limited
		   AND l.failures - EXTRACT(EPOCH FROM clock_timestamp() - l.counted_at) * o.lim / 3600 >= o.lim / 2`,
		t.TenantID, t.account(), accountLimit, addressLimit, clientip.Site(t.From), everyoneLimit)
	if err != nil {
		return nil, err
	}
	scopes, err := pgx.CollectRows(rows, pgx.RowTo[string])
	by := map[string]bool{}
	for _, scope := range scopes {
		by[scope] = true
	}
	return by, err
}

// PruneSignInLimits removes what has run out. There can never be much more than an hour's
// worth, or a day's of accounts that were tried again and again: a row is only made for a
// password that has been checked, and few can be at once.
func (s *Store) PruneSignInLimits(ctx context.Context) (int64, error) {
	tag, err := s.pool.Exec(ctx, `
		DELETE FROM sign_in_limits WHERE (tenant_id, scope, key) IN (
			SELECT tenant_id, scope, key FROM sign_in_limits WHERE expires_at <= clock_timestamp()
			   -- One that is being counted has not run out.
			   FOR UPDATE SKIP LOCKED)`)
	return tag.RowsAffected(), err
}
