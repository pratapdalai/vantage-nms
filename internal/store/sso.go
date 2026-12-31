package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/pratapdalai/vantage-nms/internal/model"
	"github.com/pratapdalai/vantage-nms/internal/vault"
)

// Why somebody a provider vouched for was not let in. Each is a different thing for an
// administrator to do, so each is told apart.
var (
	ErrSSODisabledAccount = errors.New("the account is disabled")
	ErrSSONoRole          = errors.New("none of the person's groups has a role here")
	ErrSSONoAddress       = errors.New("the provider gave no usable address")
	ErrSSOAddressUnproven = errors.New("the provider does not say that it verified the address")
	ErrSSODomain          = errors.New("the address is not in an allowed domain")
	ErrSSOBreakGlass      = errors.New("the address belongs to a break-glass account, which signs in with its password only")
	ErrSSOTaken           = errors.New("the account with this address belongs to somebody else at the provider")
	ErrSSONoAccount       = errors.New("there is no account with this address, and the provider may not create one")
)

// Why a change to how people sign in was refused.
var (
	// ErrNoBreakGlass is returned when requiring single sign-on, or a change made while it
	// is required, would leave no way in for when the provider is unreachable.
	ErrNoBreakGlass = errors.New("that would leave no break-glass administrator with a password")
	ErrNoProvider   = errors.New("single sign-on cannot be required without an enabled provider")
	ErrSSOInUse     = errors.New("people have signed in through this provider")
	ErrNoPublicURL  = errors.New("the address people reach this product at is not set")
)

// lockAccounts makes changes to who can sign in wait for each other, for the rest of the
// transaction.
//
// The rules about them are about more than one row: that one administrator remains, that one
// break-glass account does. A condition in the statement does not hold those, because two
// statements that change different rows do not wait for each other. Each sees the other's
// administrator still there, and between them they remove both.
func lockAccounts(ctx context.Context, tx pgx.Tx, tenantID int64) error {
	_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('accounts', $1))`, tenantID)
	return err
}

// checkBreakGlass returns ErrNoBreakGlass if single sign-on is required and no break-glass
// administrator could sign in. For the end of a transaction that holds the accounts.
func checkBreakGlass(ctx context.Context, tx pgx.Tx, tenantID int64) error {
	var ok bool
	err := tx.QueryRow(ctx, `
		SELECT NOT EXISTS (SELECT 1 FROM auth_settings WHERE tenant_id = $1 AND require_sso)
		    OR EXISTS (SELECT 1 FROM users
		                WHERE tenant_id = $1 AND break_glass AND role = 'admin'
		                  AND NOT disabled AND password_hash IS NOT NULL)`, tenantID).Scan(&ok)
	if err != nil {
		return err
	}
	if !ok {
		return ErrNoBreakGlass
	}
	return nil
}

// --- Providers ----------------------------------------------------------------

const ssoProviderCols = `p.id, p.tenant_id, p.key, p.name, p.issuer, p.client_id,
	p.secret_enc IS NOT NULL, p.enabled, p.scopes, p.email_claim, p.groups_claim, p.role_map,
	p.default_role, p.allowed_domains, p.trust_email, p.create_accounts, p.session_hours,
	p.created_at, p.updated_at, p.updated_by,
	(SELECT count(*) FROM user_identities i WHERE i.provider_id = p.id),
	(SELECT max(last_login_at) FROM user_identities i WHERE i.provider_id = p.id)`

func scanSSOProvider(row pgx.Row) (model.SSOProvider, error) {
	var p model.SSOProvider
	var roles []byte
	err := row.Scan(&p.ID, &p.TenantID, &p.Key, &p.Name, &p.Issuer, &p.ClientID,
		&p.HasSecret, &p.Enabled, &p.Scopes, &p.EmailClaim, &p.GroupsClaim, &roles,
		&p.DefaultRole, &p.AllowedDomains, &p.TrustEmail, &p.CreateAccounts, &p.SessionHours,
		&p.CreatedAt, &p.UpdatedAt, &p.UpdatedBy, &p.People, &p.LastLoginAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return p, ErrNotFound
	}
	if err != nil {
		return p, err
	}
	if err := json.Unmarshal(roles, &p.RoleMap); err != nil {
		return p, fmt.Errorf("role map of %s: %w", p.Key, err)
	}
	return p, nil
}

// ListSSOProviders returns every provider of a tenant.
func (s *Store) ListSSOProviders(ctx context.Context, tenantID int64) ([]model.SSOProvider, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT `+ssoProviderCols+` FROM sso_providers p WHERE p.tenant_id = $1 ORDER BY lower(p.name), p.id`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.SSOProvider{}
	for rows.Next() {
		p, err := scanSSOProvider(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// GetSSOProvider fetches one by its id.
func (s *Store) GetSSOProvider(ctx context.Context, tenantID, id int64) (model.SSOProvider, error) {
	return scanSSOProvider(s.pool.QueryRow(ctx,
		`SELECT `+ssoProviderCols+` FROM sso_providers p WHERE p.tenant_id = $1 AND p.id = $2`, tenantID, id))
}

// GetSSOProviderByKey fetches one by the name in its address.
func (s *Store) GetSSOProviderByKey(ctx context.Context, tenantID int64, key string) (model.SSOProvider, error) {
	return scanSSOProvider(s.pool.QueryRow(ctx,
		`SELECT `+ssoProviderCols+` FROM sso_providers p WHERE p.tenant_id = $1 AND p.key = $2`, tenantID, key))
}

// SSOProviderSecret opens the client secret of a provider, empty for one that has none.
func (s *Store) SSOProviderSecret(ctx context.Context, tenantID, id int64, vlt *vault.Vault) (string, error) {
	var blob []byte
	err := s.pool.QueryRow(ctx,
		`SELECT secret_enc FROM sso_providers WHERE tenant_id = $1 AND id = $2`, tenantID, id).Scan(&blob)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrNotFound
	}
	if err != nil || len(blob) == 0 {
		return "", err
	}
	sec, err := vlt.Open(blob)
	if err != nil {
		return "", fmt.Errorf("open the client secret: %w", err)
	}
	return sec.Token, nil
}

// SaveSSOProvider creates a provider, or changes the one with p.ID. A nil secret leaves the
// stored one alone, and an empty one removes it.
//
// Turning a provider off ends the sessions of everybody who has signed in through it. It is
// what an administrator does on learning that the provider can no longer be believed, and to
// leave in place whoever it already vouched for would be to believe it a little longer.
func (s *Store) SaveSSOProvider(ctx context.Context, p model.SSOProvider, secret *string, vlt *vault.Vault) (model.SSOProvider, error) {
	var blob []byte
	var keyID string
	if secret != nil && *secret != "" {
		var err error
		if blob, keyID, err = vlt.Seal(vault.Secret{Token: *secret}); err != nil {
			return p, fmt.Errorf("seal the client secret: %w", err)
		}
	}
	roles, err := json.Marshal(p.RoleMap)
	if err != nil {
		return p, err
	}

	err = s.InTx(ctx, func(tx pgx.Tx) error {
		if err := lockAccounts(ctx, tx, p.TenantID); err != nil {
			return err
		}
		if p.ID == 0 {
			return tx.QueryRow(ctx, `
				INSERT INTO sso_providers (tenant_id, key, name, issuer, client_id, secret_enc, key_id,
					enabled, scopes, email_claim, groups_claim, role_map, default_role,
					allowed_domains, trust_email, create_accounts, session_hours, updated_by)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18)
				RETURNING id`,
				p.TenantID, p.Key, p.Name, p.Issuer, p.ClientID, blob, keyID, p.Enabled, p.Scopes,
				p.EmailClaim, p.GroupsClaim, roles, p.DefaultRole, p.AllowedDomains, p.TrustEmail,
				p.CreateAccounts, p.SessionHours, p.UpdatedBy).Scan(&p.ID)
		}

		var wasEnabled, people bool
		var issuer, client string
		err := tx.QueryRow(ctx, `
			SELECT enabled, issuer, client_id, EXISTS (SELECT 1 FROM user_identities WHERE provider_id = p.id)
			  FROM sso_providers p WHERE tenant_id = $1 AND id = $2 FOR UPDATE`,
			p.TenantID, p.ID).Scan(&wasEnabled, &issuer, &client, &people)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		// A subject means something at one issuer only. At another, the same one can be
		// anybody, and would be let into the account of whoever had it at the first. And some
		// issuers, Entra ID for one, give the same person another one for each client.
		if people && (issuer != p.Issuer || client != p.ClientID) {
			return ErrSSOInUse
		}
		if _, err := tx.Exec(ctx, `
			UPDATE sso_providers SET
				name = $3, issuer = $4, client_id = $5,
				secret_enc = CASE WHEN $6 THEN $7::bytea ELSE secret_enc END,
				key_id     = CASE WHEN $6 THEN $8 ELSE key_id END,
				enabled = $9, scopes = $10, email_claim = $11, groups_claim = $12, role_map = $13,
				default_role = $14, allowed_domains = $15, trust_email = $16, create_accounts = $17,
				session_hours = $18, updated_by = $19, updated_at = now()
			WHERE tenant_id = $1 AND id = $2`,
			p.TenantID, p.ID, p.Name, p.Issuer, p.ClientID, secret != nil, blob, keyID, p.Enabled,
			p.Scopes, p.EmailClaim, p.GroupsClaim, roles, p.DefaultRole, p.AllowedDomains,
			p.TrustEmail, p.CreateAccounts, p.SessionHours, p.UpdatedBy); err != nil {
			return err
		}
		// Whom the settings turned away until now they may let in from here on.
		if _, err := tx.Exec(ctx,
			`UPDATE user_identities SET refused = FALSE WHERE provider_id = $1 AND refused`, p.ID); err != nil {
			return err
		}
		if wasEnabled && !p.Enabled {
			return s.closeProvider(ctx, tx, p.TenantID, p.ID)
		}
		if p.Enabled && people && len(p.AllowedDomains) > 0 {
			return adminLeft(ctx, tx, p.TenantID)
		}
		return nil
	})
	if err != nil {
		return p, err
	}
	return s.GetSSOProvider(ctx, p.TenantID, p.ID)
}

// adminLeft returns ErrLastAdmin if the settings, as they are now, leave nobody who can
// administer the product. For the end of a transaction that holds the accounts.
func adminLeft(ctx context.Context, tx pgx.Tx, tenantID int64) error {
	var yes bool
	err := tx.QueryRow(ctx,
		`SELECT EXISTS (SELECT 1 FROM users u WHERE u.tenant_id = $1 AND `+sureAdmin("u")+`)`, tenantID).Scan(&yes)
	if err == nil && !yes {
		err = ErrLastAdmin
	}
	return err
}

// DeleteSSOProvider removes a provider and everybody's link to it. The accounts stay, and
// those without a password can no longer sign in.
func (s *Store) DeleteSSOProvider(ctx context.Context, tenantID, id int64) error {
	return s.InTx(ctx, func(tx pgx.Tx) error {
		if err := lockAccounts(ctx, tx, tenantID); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx,
			`UPDATE sso_providers SET enabled = FALSE WHERE tenant_id = $1 AND id = $2`, tenantID, id)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		if err := s.closeProvider(ctx, tx, tenantID, id); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `DELETE FROM sso_providers WHERE tenant_id = $1 AND id = $2`, tenantID, id)
		return err
	})
}

// closeProvider ends the sessions a provider vouched for, after making sure that people can
// still get in without it.
func (s *Store) closeProvider(ctx context.Context, tx pgx.Tx, tenantID, id int64) error {
	if err := adminLeft(ctx, tx, tenantID); err != nil {
		return err
	}
	var required, other bool
	err := tx.QueryRow(ctx, `
		SELECT EXISTS (SELECT 1 FROM auth_settings WHERE tenant_id = $1 AND require_sso),
		       EXISTS (SELECT 1 FROM sso_providers WHERE tenant_id = $1 AND enabled)`,
		tenantID).Scan(&required, &other)
	if err != nil {
		return err
	}
	if required && !other {
		return ErrNoProvider
	}
	_, err = tx.Exec(ctx, `
		UPDATE users SET sessions_version = sessions_version + 1
		 WHERE id IN (SELECT user_id FROM user_identities WHERE provider_id = $1)`, id)
	return err
}

// --- Settings -----------------------------------------------------------------

// GetAuthSettings returns a tenant's choices about signing in, the defaults if none were made.
func (s *Store) GetAuthSettings(ctx context.Context, tenantID int64) (model.AuthSettings, error) {
	var a model.AuthSettings
	err := s.pool.QueryRow(ctx,
		`SELECT require_sso, public_url, updated_at, updated_by FROM auth_settings WHERE tenant_id = $1`,
		tenantID).Scan(&a.RequireSSO, &a.PublicURL, &a.UpdatedAt, &a.UpdatedBy)
	if errors.Is(err, pgx.ErrNoRows) {
		return a, nil
	}
	return a, err
}

// SaveAuthSettings stores them. Requiring single sign-on is refused while there is no
// provider to sign in through, or no way in for when it does not answer.
func (s *Store) SaveAuthSettings(ctx context.Context, tenantID int64, a model.AuthSettings) error {
	return s.InTx(ctx, func(tx pgx.Tx) error {
		if err := lockAccounts(ctx, tx, tenantID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO auth_settings (tenant_id, require_sso, public_url, updated_by)
			VALUES ($1,$2,$3,$4)
			ON CONFLICT (tenant_id) DO UPDATE SET
				require_sso = EXCLUDED.require_sso, public_url = EXCLUDED.public_url,
				updated_by = EXCLUDED.updated_by, updated_at = now()`,
			tenantID, a.RequireSSO, a.PublicURL, a.UpdatedBy); err != nil {
			return err
		}
		if !a.RequireSSO && a.PublicURL == "" {
			// Without an address no provider is offered, which is the same as turning all of
			// them off.
			var password bool
			if err := tx.QueryRow(ctx, `
				SELECT EXISTS (SELECT 1 FROM users WHERE tenant_id = $1 AND role = 'admin'
				                  AND NOT disabled AND password_hash IS NOT NULL)`,
				tenantID).Scan(&password); err != nil {
				return err
			}
			if !password {
				return ErrLastAdmin
			}
		}
		if !a.RequireSSO {
			return nil
		}
		if a.PublicURL == "" {
			return ErrNoPublicURL
		}
		var provider bool
		if err := tx.QueryRow(ctx,
			`SELECT EXISTS (SELECT 1 FROM sso_providers WHERE tenant_id = $1 AND enabled)`,
			tenantID).Scan(&provider); err != nil {
			return err
		}
		if !provider {
			return ErrNoProvider
		}
		return checkBreakGlass(ctx, tx, tenantID)
	})
}

// --- Signing in ---------------------------------------------------------------

// SSOSignIn is what happened when somebody came back from a provider.
type SSOSignIn struct {
	User User
	// Created and Linked say that this was the first time: an account was made for the
	// person, or one with their address was found.
	Created bool
	Linked  bool
	// PreviousRole is set if the provider changed the role.
	PreviousRole Role
	// KeptAdmin says that the provider would have taken the administrator role away, and
	// that it was kept because nobody else has it.
	KeptAdmin bool
}

// SignInSSO finds, links or creates the account of somebody a provider has vouched for, and
// brings its role up to date.
//
// On any error nothing is changed but this: that somebody who was let in before is now turned
// away is noted, and if it is their groups that no longer give them a role, their other
// sessions are ended too. SSOSignIn.User is filled in with an error where the account is
// known, for the audit trail.
func (s *Store) SignInSSO(ctx context.Context, p model.SSOProvider, who model.SSOPerson) (SSOSignIn, error) {
	var out SSOSignIn
	var refused error
	err := s.InTx(ctx, func(tx pgx.Tx) error {
		out, refused = SSOSignIn{}, nil
		if err := lockAccounts(ctx, tx, p.TenantID); err != nil {
			return err
		}
		// Read again under the lock: it may have been turned off while the person was
		// typing their password into it.
		var enabled bool
		err := tx.QueryRow(ctx, `SELECT enabled FROM sso_providers WHERE id = $1`, p.ID).Scan(&enabled)
		if errors.Is(err, pgx.ErrNoRows) || (err == nil && !enabled) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}

		role := Role(p.RoleFor(who.Groups))
		email := NormaliseEmail(who.Email)

		out.User, err = scanUser(tx.QueryRow(ctx, `
			SELECT `+userCols+` FROM users
			 WHERE tenant_id = $1 AND id = (
				SELECT user_id FROM user_identities WHERE provider_id = $2 AND subject = $3)`,
			p.TenantID, p.ID, who.Subject))
		known := err == nil
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}

		if !known {
			if err := addressUsable(p, who, email); err != nil {
				return err
			}
			out.User, err = scanUser(tx.QueryRow(ctx,
				`SELECT `+userCols+` FROM users WHERE tenant_id = $1 AND lower(email) = $2`, p.TenantID, email))
			switch {
			case errors.Is(err, pgx.ErrNoRows):
				return s.createFromSSO(ctx, tx, p, who, email, role, &out)
			case err != nil:
				return err
			case out.User.BreakGlass:
				return ErrSSOBreakGlass
			}
			var taken bool
			if err := tx.QueryRow(ctx,
				`SELECT EXISTS (SELECT 1 FROM user_identities WHERE provider_id = $1 AND user_id = $2)`,
				p.ID, out.User.ID).Scan(&taken); err != nil {
				return err
			}
			if taken {
				return ErrSSOTaken
			}
			out.Linked = true
		}

		if out.User.Disabled {
			return ErrSSODisabledAccount
		}
		// The only administrator who can sign in is not turned away or demoted. Setting up the
		// groups or the mail domains wrongly is easy, the one doing it is usually the only
		// administrator there is, and it would end there and then. Where there are several, all
		// may be turned away but the last to try: being refused is what makes the others not
		// count, so it is written down.
		var last bool
		if err := tx.QueryRow(ctx,
			`SELECT NOT `+lastAdminGuard+` FROM users WHERE id = $1`, out.User.ID).Scan(&last); err != nil {
			return err
		}
		if known && len(p.AllowedDomains) > 0 {
			// The limit holds on every sign-in and not only on the first, or narrowing it
			// would leave in everybody it was narrowed to keep out.
			if err := addressUsable(p, who, email); err != nil {
				if !last || out.User.PasswordHash() != "" {
					refused = err
					return noteRefused(ctx, tx, p.ID, who.Subject)
				}
				out.KeptAdmin = true
			}
		}
		if known && last && out.User.PasswordHash() == "" && p.DecidesRoles() && role == "" {
			role = out.User.Role
			out.KeptAdmin = true
		}
		if p.DecidesRoles() && role == "" {
			// The provider says that this person has no business here any more. That is as
			// true of the sessions they still have open as it is of this one.
			refused = ErrSSONoRole
			if known {
				if err := noteRefused(ctx, tx, p.ID, who.Subject); err != nil {
					return err
				}
				_, err := tx.Exec(ctx,
					`UPDATE users SET sessions_version = sessions_version + 1 WHERE id = $1`, out.User.ID)
				return err
			}
			return nil
		}

		if out.Linked {
			if _, err := tx.Exec(ctx, `
				INSERT INTO user_identities (tenant_id, user_id, provider_id, subject, email, last_login_at)
				VALUES ($1,$2,$3,$4,$5,now())`, p.TenantID, out.User.ID, p.ID, who.Subject, who.Email); err != nil {
				return err
			}
		} else if _, err := tx.Exec(ctx, `
			UPDATE user_identities SET email = $3, last_login_at = now(), refused = FALSE
			 WHERE provider_id = $1 AND subject = $2`, p.ID, who.Subject, who.Email); err != nil {
			return err
		}

		if p.DecidesRoles() && role != out.User.Role {
			if last {
				out.KeptAdmin = true
			} else {
				if _, err := tx.Exec(ctx,
					`UPDATE users SET role = $2 WHERE id = $1`, out.User.ID, string(role)); err != nil {
					return err
				}
				out.PreviousRole, out.User.Role = out.User.Role, role
			}
		}
		_, err = tx.Exec(ctx, `UPDATE users SET last_login_at = now() WHERE id = $1`, out.User.ID)
		return err
	})
	if err == nil {
		err = refused
	}
	return out, err
}

// noteRefused records that the settings of a provider turned away somebody it is known by.
func noteRefused(ctx context.Context, tx pgx.Tx, providerID int64, subject string) error {
	_, err := tx.Exec(ctx,
		`UPDATE user_identities SET refused = TRUE WHERE provider_id = $1 AND subject = $2`, providerID, subject)
	return err
}

// addressUsable reports why the address of somebody not seen before cannot be relied on.
func addressUsable(p model.SSOProvider, who model.SSOPerson, email string) error {
	for _, r := range who.Email {
		// The Kelvin sign is a k in lower case and the dotted capital I an i. The provider
		// takes such an address for another one than ours, and it can be anybody's there.
		if r >= utf8.RuneSelf && unicode.ToLower(r) < utf8.RuneSelf {
			return ErrSSONoAddress
		}
	}
	switch {
	case email == "" || len(email) > 320 || !strings.Contains(email, "@") || strings.ContainsAny(email, " \t\r\n<>"):
		return ErrSSONoAddress
	case !who.EmailTrusted:
		return ErrSSOAddressUnproven
	case !p.DomainAllowed(email):
		return ErrSSODomain
	}
	return nil
}

func (s *Store) createFromSSO(ctx context.Context, tx pgx.Tx, p model.SSOProvider, who model.SSOPerson,
	email string, role Role, out *SSOSignIn) error {

	if !p.CreateAccounts {
		return ErrSSONoAccount
	}
	if role == "" {
		return ErrSSONoRole
	}
	name := strings.TrimSpace(who.Name)
	if r := []rune(name); len(r) > 120 {
		name = string(r[:120])
	}
	if name == "" {
		name = email
	}
	var err error
	out.User, err = scanUser(tx.QueryRow(ctx, `
		INSERT INTO users (tenant_id, email, display_name, role, last_login_at)
		VALUES ($1,$2,$3,$4,now()) RETURNING `+userCols, p.TenantID, email, name, string(role)))
	if err != nil {
		return err
	}
	out.Created = true
	_, err = tx.Exec(ctx, `
		INSERT INTO user_identities (tenant_id, user_id, provider_id, subject, email, last_login_at)
		VALUES ($1,$2,$3,$4,$5,now())`, p.TenantID, out.User.ID, p.ID, who.Subject, who.Email)
	return err
}

// UserIdentity is an account's link to a provider, for people to read.
type UserIdentity struct {
	UserID       int64  `json:"-"`
	ProviderID   int64  `json:"provider_id"`
	ProviderName string `json:"provider"`
	Enabled      bool   `json:"enabled"`
	Email        string `json:"email"`
	// DecidesRole is a provider whose groups say what the role is, at every sign-in. One that
	// is set by hand lasts until the next.
	DecidesRole bool `json:"decides_role"`
}

// ListIdentities returns the links of a tenant's accounts, by account.
func (s *Store) ListIdentities(ctx context.Context, tenantID int64) (map[int64][]UserIdentity, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT i.user_id, p.id, p.name, p.enabled, i.email, p.role_map <> '[]'::jsonb
		  FROM user_identities i JOIN sso_providers p ON p.id = i.provider_id
		 WHERE i.tenant_id = $1 ORDER BY lower(p.name)`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64][]UserIdentity{}
	for rows.Next() {
		var i UserIdentity
		if err := rows.Scan(&i.UserID, &i.ProviderID, &i.ProviderName, &i.Enabled, &i.Email, &i.DecidesRole); err != nil {
			return nil, err
		}
		out[i.UserID] = append(out[i.UserID], i)
	}
	return out, rows.Err()
}

// SessionUser is an account, with what a request in its name depends on.
type SessionUser struct {
	User
	// RequireSSO is the tenant's setting, read with the account so that turning it on holds
	// from the next request, like everything else about a session.
	RequireSSO bool
}

// GetSessionUser fetches the account a session belongs to.
func (s *Store) GetSessionUser(ctx context.Context, tenantID, id int64) (SessionUser, error) {
	var u SessionUser
	row := s.pool.QueryRow(ctx, `
		SELECT `+userCols+`,
		       COALESCE((SELECT require_sso FROM auth_settings a WHERE a.tenant_id = $1), FALSE)
		  FROM users WHERE tenant_id = $1 AND id = $2`, tenantID, id)
	err := row.Scan(&u.ID, &u.TenantID, &u.Email, &u.DisplayName, &u.passwordHash,
		&u.Role, &u.BreakGlass, &u.Disabled, &u.CreatedAt, &u.LastLoginAt,
		&u.SessionsVersion, &u.RequireSSO)
	if errors.Is(err, pgx.ErrNoRows) {
		return u, ErrNotFound
	}
	return u, err
}
