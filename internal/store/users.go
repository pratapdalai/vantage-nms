package store

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// Role is a coarse RBAC role. Scoped (per-site, per-tenant) permissions build on top.
type Role string

const (
	RoleAdmin    Role = "admin"
	RoleOperator Role = "operator"
	RoleViewer   Role = "viewer"
)

// CanWrite reports whether the role may mutate configuration.
func (r Role) CanWrite() bool { return r == RoleAdmin || r == RoleOperator }

// CanAdmin reports whether the role may manage users and credentials.
func (r Role) CanAdmin() bool { return r == RoleAdmin }

// Valid reports whether a role is one the product knows.
func (r Role) Valid() bool {
	return r == RoleAdmin || r == RoleOperator || r == RoleViewer
}

// ErrLastAdmin is returned when a change would leave the tenant with no administrator
// who can sign in.
//
// It is a distinct error rather than a generic refusal because the caller has to say
// which rule was hit: an operator who is told "forbidden" will try again, and an
// operator who is told "this is the last administrator" will go and promote someone.
var ErrLastAdmin = errors.New("that would leave no administrator who can sign in")

// User is an account.
type User struct {
	ID          int64      `json:"id"`
	TenantID    int64      `json:"tenant_id"`
	Email       string     `json:"email"`
	DisplayName string     `json:"display_name"`
	Role        Role       `json:"role"`
	BreakGlass  bool       `json:"break_glass"`
	Disabled    bool       `json:"disabled"`
	CreatedAt   time.Time  `json:"created_at"`
	LastLoginAt *time.Time `json:"last_login_at,omitempty"`
	// SessionsVersion is carried in every token this account is issued. Bumping it
	// makes every existing token stale at once, with no clock involved.
	SessionsVersion int `json:"-"`
	passwordHash    *string
}

// PasswordHash returns the stored Argon2id hash, if any.
func (u User) PasswordHash() string {
	if u.passwordHash == nil {
		return ""
	}
	return *u.passwordHash
}

const userCols = `id, tenant_id, email, display_name, password_hash, role,
	break_glass, disabled, created_at, last_login_at, sessions_version`

func scanUser(row pgx.Row) (User, error) {
	var u User
	err := row.Scan(&u.ID, &u.TenantID, &u.Email, &u.DisplayName, &u.passwordHash,
		&u.Role, &u.BreakGlass, &u.Disabled, &u.CreatedAt, &u.LastLoginAt,
		&u.SessionsVersion)
	return u, err
}

// NormaliseEmail is the one place an address is canonicalised.
//
// Login looks accounts up case-insensitively, so creating "Ops@example.net" when
// "ops@example.net" exists has to be a conflict rather than a second account that
// shadows the first -- otherwise which of the two a sign-in reaches depends on row
// order, and an administrator reviewing the list sees two entries where the product
// behaves as though there is one.
func NormaliseEmail(email string) string {
	return strings.ToLower(strings.TrimSpace(email))
}

// EnsureUser creates or updates an account. It is for bootstrap, where two replicas
// starting at once must not race each other into a duplicate-key failure.
func (s *Store) EnsureUser(ctx context.Context, u User, passwordHash string) (User, error) {
	var ph *string
	if passwordHash != "" {
		ph = &passwordHash
	}
	row := s.pool.QueryRow(ctx, `
		INSERT INTO users (tenant_id, email, display_name, password_hash, role, break_glass)
		VALUES ($1,$2,$3,$4,$5,$6)
		ON CONFLICT (tenant_id, email) DO UPDATE SET
			display_name  = EXCLUDED.display_name,
			password_hash = COALESCE(EXCLUDED.password_hash, users.password_hash),
			role          = EXCLUDED.role
		RETURNING `+userCols,
		u.TenantID, NormaliseEmail(u.Email), u.DisplayName, ph, string(u.Role), u.BreakGlass)
	return scanUser(row)
}

// CreateUser adds an account, failing if the address is taken.
//
// Deliberately not the upsert above. An administrator typing an address that already
// exists has made a mistake, and answering it by quietly rewriting that account's
// display name and role would be the most dangerous kind of silent success: "add a
// viewer called ops@example.net" would demote the administrator of the same name, and
// the only trace would be an audit row saying a user was created.
func (s *Store) CreateUser(ctx context.Context, u User, passwordHash string) (User, error) {
	var ph *string
	if passwordHash != "" {
		ph = &passwordHash
	}
	row := s.pool.QueryRow(ctx, `
		INSERT INTO users (tenant_id, email, display_name, password_hash, role, break_glass)
		VALUES ($1,$2,$3,$4,$5,$6)
		RETURNING `+userCols,
		u.TenantID, NormaliseEmail(u.Email), u.DisplayName, ph, string(u.Role), u.BreakGlass)
	return scanUser(row)
}

// GetUserByEmail looks up an account for login.
func (s *Store) GetUserByEmail(ctx context.Context, tenantID int64, email string) (User, error) {
	row := s.pool.QueryRow(ctx,
		`SELECT `+userCols+` FROM users WHERE tenant_id=$1 AND lower(email)=lower($2)`,
		tenantID, email)
	u, err := scanUser(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return u, ErrNotFound
	}
	return u, err
}

// GetUser fetches an account by id.
func (s *Store) GetUser(ctx context.Context, id int64) (User, error) {
	row := s.pool.QueryRow(ctx, `SELECT `+userCols+` FROM users WHERE id=$1`, id)
	u, err := scanUser(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return u, ErrNotFound
	}
	return u, err
}

// GetTenantUser fetches an account by id within a tenant, so one tenant's
// administrator cannot address another's accounts by guessing an id.
func (s *Store) GetTenantUser(ctx context.Context, tenantID, id int64) (User, error) {
	row := s.pool.QueryRow(ctx,
		`SELECT `+userCols+` FROM users WHERE tenant_id=$1 AND id=$2`, tenantID, id)
	u, err := scanUser(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return u, ErrNotFound
	}
	return u, err
}

// ListUsers returns accounts for a tenant.
func (s *Store) ListUsers(ctx context.Context, tenantID int64) ([]User, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT `+userCols+` FROM users WHERE tenant_id=$1 ORDER BY email`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// TouchLogin records a successful sign-in.
func (s *Store) TouchLogin(ctx context.Context, id int64) error {
	_, err := s.pool.Exec(ctx, `UPDATE users SET last_login_at=now() WHERE id=$1`, id)
	return err
}

// CountUsers reports how many accounts exist, used to decide whether to bootstrap.
func (s *Store) CountUsers(ctx context.Context, tenantID int64) (int, error) {
	var n int
	err := s.pool.QueryRow(ctx,
		`SELECT count(*) FROM users WHERE tenant_id=$1`, tenantID).Scan(&n)
	return n, err
}

// UserUpdate carries the fields an administrator may change. A nil field is left alone,
// which is what lets one endpoint serve "rename", "change role" and "disable" without
// a caller that only wants to disable an account having to resend its role and risk
// overwriting a change someone else made in between.
type UserUpdate struct {
	DisplayName *string
	Role        *Role
	Disabled    *bool
	BreakGlass  *bool
}

// ErrNotBreakGlass is returned when an account cannot be the one that still works when
// everything else about signing in does not.
var ErrNotBreakGlass = errors.New(
	"a break-glass account has to be an administrator with a password, and must not sign in through a provider")

// usableAdmin is the condition that a row of users, called a in the statement, is an
// administrator who can sign in. Having the role is not enough: an account made for single
// sign-on has no password, and is of no use once its provider is turned off.
func usableAdmin(a string) string {
	return `(` + a + `.role = 'admin' AND NOT ` + a + `.disabled AND (` + a + `.password_hash IS NOT NULL
		OR EXISTS (SELECT 1 FROM user_identities ui JOIN sso_providers sp ON sp.id = ui.provider_id
		            WHERE ui.user_id = ` + a + `.id AND sp.enabled)))`
}

// sureAdmin is usableAdmin without those whom the settings of their provider turn away: who
// was refused the last time, or whose address is outside of the mail domains it is limited to.
//
// It is what the others have to be for one administrator to be removed or demoted by hand. Two
// whom the same mistake in the settings shuts out would otherwise each be removable because of
// the other. It does not ask whether anybody has signed in lately, since somebody is there who
// decides. Where nobody is, at a sign-in, more is asked: see SignInSSO.
func sureAdmin(a string) string {
	return `(` + a + `.role = 'admin' AND NOT ` + a + `.disabled AND (` + a + `.password_hash IS NOT NULL
		OR EXISTS (SELECT 1 FROM user_identities ui JOIN sso_providers sp ON sp.id = ui.provider_id
		            WHERE ui.user_id = ` + a + `.id AND sp.enabled AND NOT ui.refused
		              AND (cardinality(sp.allowed_domains) = 0 OR (position('@' IN ui.email) > 0
		                   AND lower(btrim(split_part(ui.email, '@', -1))) = ANY(sp.allowed_domains))))))`
}

// lastAdminGuard is the condition under which a row may stop being a usable
// administrator: either it is not one now, or another one exists that surely is.
//
// It is written into the UPDATE and DELETE statements rather than checked first,
// because a check followed by a write is not an invariant. Two administrators demoting
// each other at the same moment would both read "one other admin exists" and both
// proceed, and the product would be left with nobody who can sign in and no way to fix
// it short of the database. The statement alone does not prevent that either, since the two
// change different rows; see lockAccounts, which has to be held as well.
var lastAdminGuard = `(
	NOT ` + usableAdmin("users") + `
	OR EXISTS (
		SELECT 1 FROM users other
		WHERE other.tenant_id = users.tenant_id AND other.id <> users.id
		  AND ` + sureAdmin("other") + `
	)
)`

// UpdateUser applies an administrator's changes, refusing any that would leave the
// tenant without an administrator who can sign in.
func (s *Store) UpdateUser(ctx context.Context, tenantID, id int64, up UserUpdate) (User, error) {
	// Whether this change could strand the tenant: only a demotion or a disable can.
	strands := (up.Role != nil && *up.Role != RoleAdmin) || (up.Disabled != nil && *up.Disabled)

	guard := "TRUE"
	if strands {
		guard = lastAdminGuard
	}

	var role *string
	if up.Role != nil {
		r := string(*up.Role)
		role = &r
	}

	// Disabling an account ends its sessions for good: re-enabling it later must not
	// bring the old tokens back, because the reason it was disabled has not stopped
	// being true just because the account is wanted again.
	//
	// A role change does not bump the counter. The role is re-read per request, so the
	// change already applies; ending the session as well would sign someone out
	// mid-shift, and would do it on a promotion too.
	var u User
	err := s.InTx(ctx, func(tx pgx.Tx) error {
		if err := lockAccounts(ctx, tx, tenantID); err != nil {
			return err
		}
		var err error
		u, err = scanUser(tx.QueryRow(ctx, `
			UPDATE users SET
				display_name = COALESCE($3, display_name),
				role         = COALESCE($4, role),
				disabled     = COALESCE($5, disabled),
				break_glass  = COALESCE($6, break_glass AND COALESCE($4, role) = 'admin'),
				sessions_version = CASE
					WHEN $5 IS TRUE AND NOT disabled THEN sessions_version + 1
					ELSE sessions_version END
			WHERE tenant_id = $1 AND id = $2 AND `+guard+`
			RETURNING `+userCols, tenantID, id, up.DisplayName, role, up.Disabled, up.BreakGlass))
		if err != nil {
			return err
		}
		if up.BreakGlass != nil && *up.BreakGlass {
			var linked bool
			if err := tx.QueryRow(ctx,
				`SELECT EXISTS (SELECT 1 FROM user_identities WHERE user_id = $1)`, id).Scan(&linked); err != nil {
				return err
			}
			if linked || u.Role != RoleAdmin || u.PasswordHash() == "" {
				return ErrNotBreakGlass
			}
		}
		return checkBreakGlass(ctx, tx, tenantID)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return u, s.explainMissingUser(ctx, tenantID, id)
	}
	return u, err
}

// SetUserPassword replaces the stored hash and ends every session the account has.
//
// Ending the sessions is the point. A reset performed because a password may be known
// to someone else is a containment action, and one that leaves the existing sessions
// signed in has contained nothing.
// It returns the new sessions version, so a caller that wants to keep the session it
// is serving -- the person changing their own password -- can mint a replacement token
// under the value that is now current.
func (s *Store) SetUserPassword(ctx context.Context, tenantID, id int64, hash string) (int, error) {
	var version int
	err := s.pool.QueryRow(ctx, `
		UPDATE users SET password_hash = $3, sessions_version = sessions_version + 1
		WHERE tenant_id = $1 AND id = $2
		RETURNING sessions_version`, tenantID, id, hash).Scan(&version)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, ErrNotFound
	}
	return version, err
}

// DeleteUser removes an account, refusing to remove the last usable administrator.
func (s *Store) DeleteUser(ctx context.Context, tenantID, id int64) error {
	gone := false
	err := s.InTx(ctx, func(tx pgx.Tx) error {
		if err := lockAccounts(ctx, tx, tenantID); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx,
			`DELETE FROM users WHERE tenant_id = $1 AND id = $2 AND `+lastAdminGuard,
			tenantID, id)
		if err != nil {
			return err
		}
		gone = tag.RowsAffected() > 0
		return checkBreakGlass(ctx, tx, tenantID)
	})
	if err != nil {
		return err
	}
	if !gone {
		return s.explainMissingUser(ctx, tenantID, id)
	}
	return nil
}

// explainMissingUser decides which of the two reasons a guarded write matched no row:
// the account is not there, or the guard refused it. Reporting "not found" for a
// refusal would send an administrator looking for a deleted account.
func (s *Store) explainMissingUser(ctx context.Context, tenantID, id int64) error {
	var exists bool
	err := s.pool.QueryRow(ctx,
		`SELECT EXISTS (SELECT 1 FROM users WHERE tenant_id=$1 AND id=$2)`,
		tenantID, id).Scan(&exists)
	if err != nil {
		return err
	}
	if exists {
		return ErrLastAdmin
	}
	return ErrNotFound
}

// CountEnabledAdmins reports how many administrators can currently sign in. The UI
// uses it to explain why a control is disabled before it is pressed, rather than
// letting the press fail.
//
// Those whom their provider turned away are counted, or no control could be used to remove
// them. The refusal that is still possible then comes from lastAdminGuard.
func (s *Store) CountEnabledAdmins(ctx context.Context, tenantID int64) (int, error) {
	var n int
	err := s.pool.QueryRow(ctx, `
		SELECT count(*) FROM users u
		WHERE tenant_id=$1 AND `+usableAdmin("u"), tenantID).Scan(&n)
	return n, err
}
