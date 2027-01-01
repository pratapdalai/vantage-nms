package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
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
	ErrSSOChanged         = errors.New("the settings of the provider were changed during the sign-in")
	// ErrSSOUndecided goes with one of the others, or with the lower role that the groups give.
	ErrSSOUndecided = errors.New("it is not known whether the settings are wrong or the person was removed, so the account was left as it is")
	ErrSSOOnlyAdmin = errors.New("the account with this address is the only administrator who can surely sign in, and the person's groups at this provider give a lower role")
)

// Why a change to how people sign in was refused.
var (
	// ErrNoBreakGlass is returned when requiring single sign-on, or a change made while it
	// is required, would leave no way in for when the provider is unreachable.
	ErrNoBreakGlass = errors.New("that would leave no break-glass administrator with a password")
	ErrNoProvider   = errors.New("single sign-on cannot be required without an enabled provider")
	ErrSSOInUse     = errors.New("people have signed in through this provider")
	ErrNoPublicURL  = errors.New("the address people reach this product at is not set")
	ErrSSOUnshown   = errors.New("nobody has shown that the present settings let this administrator in")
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

		before, err := scanSSOProvider(tx.QueryRow(ctx,
			`SELECT `+ssoProviderCols+` FROM sso_providers p WHERE p.tenant_id = $1 AND p.id = $2 FOR UPDATE`,
			p.TenantID, p.ID))
		if err != nil {
			return err
		}
		people := before.People > 0
		// A subject means something at one issuer only. At another, the same one can be
		// anybody, and would be let into the account of whoever had it at the first. And some
		// issuers, Entra ID for one, give the same person another one for each client.
		if people && (before.Issuer != p.Issuer || before.ClientID != p.ClientID) {
			return ErrSSOInUse
		}
		// Only an administrator who can sign in for certain can be lost by a change. Where there
		// is none already, this is somebody who was let in to correct the settings, and the
		// address that is known of them may itself come from the mistake.
		had := adminLeft(ctx, tx, p.TenantID)
		if had != nil && !errors.Is(had, ErrLastAdmin) {
			return had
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
		if before.MayShutOutAdmins(p) {
			if _, err := tx.Exec(ctx,
				`UPDATE user_identities SET refused = FALSE WHERE provider_id = $1 AND refused`, p.ID); err != nil {
				return err
			}
		}
		// And the other way round. That goes for people at other providers as well: they are not
		// shut out, but whoever is shut out here must not depend on somebody there who may have
		// left. Not with every change: a new name would otherwise be another chance for an
		// administrator whom the provider has removed. See SignInSSO.
		stricter := p.MayShutOutAdmins(before)
		if stricter {
			if _, err := tx.Exec(ctx,
				`UPDATE user_identities SET vouch_holds = FALSE WHERE tenant_id = $1 AND vouch_holds`, p.TenantID); err != nil {
				return err
			}
		}
		if before.Enabled && !p.Enabled {
			return s.closeProvider(ctx, tx, p.TenantID, p.ID)
		}
		if had == nil && p.Enabled && people && stricter && len(p.AllowedDomains) > 0 {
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
// administer the product. For a transaction that holds the accounts.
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
//
// It takes somebody whom a provider lets in as an administrator by the settings as they are to
// turn that on, and by is who does it. Having come through a provider is not enough: the
// settings may have been changed since.
func (s *Store) SaveAuthSettings(ctx context.Context, tenantID, by int64, a model.AuthSettings) error {
	return s.InTx(ctx, func(tx pgx.Tx) error {
		if err := lockAccounts(ctx, tx, tenantID); err != nil {
			return err
		}
		var was bool
		if err := tx.QueryRow(ctx,
			`SELECT EXISTS (SELECT 1 FROM auth_settings WHERE tenant_id = $1 AND require_sso)`, tenantID).Scan(&was); err != nil {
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
		if !was {
			if shown, err := ssoShown(ctx, tx, tenantID, by); err != nil {
				return err
			} else if !shown {
				return ErrSSOUnshown
			}
		}
		return checkBreakGlass(ctx, tx, tenantID)
	})
}

func ssoShown(ctx context.Context, q rowQuerier, tenantID, userID int64) (shown bool, err error) {
	err = q.QueryRow(ctx, `
		SELECT EXISTS (SELECT 1 FROM user_identities i JOIN sso_providers p ON p.id = i.provider_id
		                WHERE i.tenant_id = $1 AND i.user_id = $2 AND i.vouch_holds AND p.enabled)`,
		tenantID, userID).Scan(&shown)
	return shown, err
}

// SSOShown reports whether a provider has let somebody in with nothing against their being an
// administrator, and nothing was changed since that could keep them out.
func (s *Store) SSOShown(ctx context.Context, tenantID, userID int64) (bool, error) {
	return ssoShown(ctx, s.pool, tenantID, userID)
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
	// Repair is set for an administrator whom the settings or the provider would have turned
	// away or demoted, and who is let in for one thing only: to correct the settings of this
	// provider. It says what was against them. The session must be marked as such, and must be
	// asked about with RepairNeeded as long as it lasts.
	Repair error
}

const (
	// vouchedFor is how long an administrator counts as one who can sign in after last having
	// done so. Longer than a holiday, or somebody who was removed would be let in to the
	// settings while the others are away; and not for ever, since nobody says so when one leaves
	// for good.
	vouchedFor = 30 * 24 * time.Hour
	// longestSession is how long somebody who has signed in may still be there. No provider can
	// be given more.
	longestSession = 12 * time.Hour
)

// standing is what is known about an administrator who comes back from a provider, and about
// the others.
type standing struct {
	// admin is whether the person is an administrator who can sign in so far, and password
	// whether they have one.
	admin, password bool
	// holds: this provider has let them in as one, and nothing was changed since that could keep
	// them out. present: a provider has within longestSession, or they used their password, so
	// they may still be signed in.
	holds, present bool

	// The same of any other administrator. For vouched, a provider has let them in as one within
	// vouchedFor and nothing was changed since; vouchedHere is that of this provider.
	otherPassword, otherVouched, otherVouchedHere, otherPresent bool
}

// sure reports whether there is another administrator who can sign in, as far as can be known.
func (s standing) sure() bool { return s.otherPassword || s.otherVouched }

// another reports whether there is another administrator who can correct the settings: a sure
// one, or one who may still be signed in.
func (s standing) another() bool { return s.sure() || s.otherPresent }

// decided reports whether the settings may be applied to the person with all that follows. That
// takes a sure other one, since the person may never be an administrator again. And it takes
// settings that are known to work, or that the person cannot be signed in any more, and at work
// on them.
func (s standing) decided() bool { return s.sure() && (s.holds || s.otherVouchedHere || !s.present) }

func standingOf(ctx context.Context, q rowQuerier, providerID, userID int64) (standing, error) {
	var s standing
	err := q.QueryRow(ctx, `
		WITH way AS (
			SELECT i.user_id, i.provider_id = $2 AS here, i.vouch_holds,
			       i.vouched_at > clock_timestamp() - make_interval(secs => $3) AS recently,
			       i.vouched_at > clock_timestamp() - make_interval(secs => $4) AS present
			  FROM user_identities i JOIN sso_providers p ON p.id = i.provider_id AND p.enabled
			 WHERE i.tenant_id = (SELECT tenant_id FROM users WHERE id = $1)
		), other AS (
			SELECT o.id, o.password_hash IS NOT NULL AS password
			  FROM users o JOIN users me ON me.tenant_id = o.tenant_id
			 WHERE me.id = $1 AND o.id <> me.id AND o.role = 'admin' AND NOT o.disabled
		)
		SELECT `+usableAdmin("users")+`, password_hash IS NOT NULL,
		       EXISTS (SELECT 1 FROM way WHERE user_id = $1 AND here AND vouch_holds),
		       EXISTS (SELECT 1 FROM way WHERE user_id = $1 AND present)
		           OR (password_hash IS NOT NULL AND last_login_at IS NOT NULL
		               AND last_login_at > clock_timestamp() - make_interval(secs => $4)),
		       EXISTS (SELECT 1 FROM other WHERE password),
		       EXISTS (SELECT 1 FROM way JOIN other ON other.id = user_id WHERE vouch_holds AND recently),
		       EXISTS (SELECT 1 FROM way JOIN other ON other.id = user_id WHERE vouch_holds AND recently AND here),
		       EXISTS (SELECT 1 FROM way JOIN other ON other.id = user_id WHERE present)
		  FROM users WHERE id = $1`, userID, providerID, vouchedFor.Seconds(), longestSession.Seconds()).
		Scan(&s.admin, &s.password, &s.holds, &s.present,
			&s.otherPassword, &s.otherVouched, &s.otherVouchedHere, &s.otherPresent)
	return s, err
}

// RepairNeeded reports whether somebody who was let in only to correct the settings of a
// provider would still be: there is no other administrator who can, and no other way in for them.
func (s *Store) RepairNeeded(ctx context.Context, providerID, userID int64) (bool, error) {
	o, err := standingOf(ctx, s.pool, providerID, userID)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	return err == nil && o.admin && !o.password && !o.holds && !o.another(), err
}

// SignInSSO finds, links or creates the account of somebody a provider has vouched for, and
// brings its role up to date.
//
// On any error nothing is changed but this: that somebody who was let in before is now turned
// away is noted, and if it is their groups that no longer give them a role, their other
// sessions are ended too. SSOSignIn.User is filled in with an error where the account is
// known, for the audit trail.
//
// # Administrators whom the settings shut out
//
// Setting up the groups or the mail domains wrongly is easy, whoever does it is often the only
// administrator there is, and being turned away they could never put it right. But the provider
// taking away somebody's role looks exactly the same from here. So an administrator whom the
// settings would turn away or demote is let in to correct them, and for nothing else, if this
// provider knows them, they have no password, and there is no other administrator who
//
//   - has a password, or
//   - was let in as an administrator by a provider within the last 30 days, with nothing changed
//     here since that could keep one out, or
//   - was let in like that within the last 12 hours, whatever was changed since: they may still
//     be signed in, and it may be they who are at work on the settings.
//
// That somebody has the role is not enough: they may have left, and would never come back to
// show it. Whoever is let in to correct the settings does not count for anybody else, keeps
// nobody out, and is signed out as soon as one of the three is true of another. So after a wrong
// setting has been saved, every administrator who comes back can correct it, at the latest 12
// hours after another was last let in; after a mistake or a change at the provider, which
// nothing here tells of, at the latest 30 days after.
//
// Where there is another, the settings are applied. But an administrator loses the role, or the
// sessions they have, only if one of the first two is true of another, and only if the settings
// are known to work: this provider let them in before and nothing was changed since, or it has
// let in another with what holds now. Or if they last signed in more than 12 hours ago, so
// that no session of theirs is left. Until then they are turned away and nothing else happens:
// trying out a change does not end the session in which it can be undone.
//
// What it cannot do. It does not help where the provider cannot say who somebody is, because of
// a wrong client secret for one: only a password does. And whoever may correct the groups can
// also give the administrator role to a group of their own. An administrator who was rightly
// removed at the provider, and nowhere else, can do so where none of the above is true of
// anybody. To disable the account here as well is what prevents it. And where the groups give a
// lower role, whoever loses the administrator role has lost it: if the other one who counted
// then had left within the 30 days, nobody is left. An administrator with a password prevents
// both.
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
		var changed time.Time
		err := tx.QueryRow(ctx, `SELECT enabled, updated_at FROM sso_providers WHERE id = $1`, p.ID).Scan(&enabled, &changed)
		if errors.Is(err, pgx.ErrNoRows) || (err == nil && !enabled) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if !changed.Equal(p.UpdatedAt) {
			// The person was asked about, and would be judged, by settings that hold no more.
			return ErrSSOChanged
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
			if who.GroupsErr != nil && p.DecidesRoles() {
				return who.GroupsErr
			}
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
		me, err := standingOf(ctx, tx, p.ID, out.User.ID)
		if err != nil {
			return err
		}
		var against error
		unreadable := false
		if known && len(p.AllowedDomains) > 0 {
			// The limit holds on every sign-in and not only on the first, or narrowing it
			// would leave in everybody it was narrowed to keep out.
			against = addressUsable(p, who, email)
			unreadable = who.InfoErr != nil && (errors.Is(against, ErrSSONoAddress) || errors.Is(against, ErrSSOAddressUnproven))
		}
		if against == nil && p.DecidesRoles() {
			if who.GroupsErr != nil {
				against, unreadable = who.GroupsErr, true
			} else if role == "" {
				against = ErrSSONoRole
			}
		}
		if !known && against != nil {
			// The rest is for people whom the provider has vouched for here before. This one may
			// have been given the address of the administrator who has the account.
			refused = against
			return nil
		}
		if lower := against == nil && p.DecidesRoles() && role != RoleAdmin; me.admin && (against != nil || lower) {
			why := against
			if lower {
				why = fmt.Errorf("the person's groups give the role %s here", role)
			}
			switch {
			case !known && !me.sure():
				return ErrSSOOnlyAdmin
			case !me.another() && !me.password:
				out.Repair = why
				if err := noteRefused(ctx, tx, p.ID, who.Subject, false); err != nil {
					return err
				}
				_, err := tx.Exec(ctx, `
					UPDATE user_identities SET email = CASE WHEN $3 = '' THEN email ELSE $3 END, last_login_at = now()
					 WHERE provider_id = $1 AND subject = $2`, p.ID, who.Subject, who.Email)
				return err
			case unreadable:
			case !me.decided():
				refused = fmt.Errorf("%w; %w", why, ErrSSOUndecided)
				return noteRefused(ctx, tx, p.ID, who.Subject, false)
			}
		}
		if against != nil {
			refused = against
			// The provider says that this person has no business here any more. That is as
			// true of the sessions they still have open as it is of this one.
			ended := against == ErrSSONoRole
			if err := noteRefused(ctx, tx, p.ID, who.Subject, ended); err != nil || !ended {
				return err
			}
			_, err := tx.Exec(ctx,
				`UPDATE users SET sessions_version = sessions_version + 1 WHERE id = $1`, out.User.ID)
			return err
		}
		if p.DecidesRoles() && role != out.User.Role {
			if _, err := tx.Exec(ctx,
				`UPDATE users SET role = $2 WHERE id = $1`, out.User.ID, string(role)); err != nil {
				return err
			}
			out.PreviousRole, out.User.Role = out.User.Role, role
		}

		if out.Linked {
			if _, err := tx.Exec(ctx, `
				INSERT INTO user_identities (tenant_id, user_id, provider_id, subject) VALUES ($1,$2,$3,$4)`,
				p.TenantID, out.User.ID, p.ID, who.Subject); err != nil {
				return err
			}
		}
		if err := noteLetIn(ctx, tx, p, who, out.User.Role); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `UPDATE users SET last_login_at = now() WHERE id = $1`, out.User.ID)
		return err
	})
	if err == nil {
		err = refused
	}
	return out, err
}

// noteRefused records that somebody whom a provider knows was turned away, and whether their
// sessions have ended with that.
func noteRefused(ctx context.Context, tx pgx.Tx, providerID int64, subject string, ended bool) error {
	_, err := tx.Exec(ctx, `
		UPDATE user_identities SET refused = TRUE, vouch_holds = FALSE,
		       vouched_at = CASE WHEN $3 THEN NULL ELSE vouched_at END
		 WHERE provider_id = $1 AND subject = $2`, providerID, subject, ended)
	return err
}

// noteLetIn records that somebody was let in in the ordinary way.
func noteLetIn(ctx context.Context, tx pgx.Tx, p model.SSOProvider, who model.SSOPerson, role Role) error {
	// Where the provider has no say in roles, it has none in whether they stay an administrator.
	vouched := !p.DecidesRoles() || role == RoleAdmin
	_, err := tx.Exec(ctx, `
		UPDATE user_identities SET email = CASE WHEN $3 = '' THEN email ELSE $3 END, last_login_at = now(),
		       refused = FALSE, vouch_holds = $4, vouched_at = CASE WHEN $4 THEN clock_timestamp() END
		 WHERE provider_id = $1 AND subject = $2`, p.ID, who.Subject, who.Email, vouched)
	return err
}

// addressUsable reports why the address of somebody not seen before cannot be relied on.
func addressUsable(p model.SSOProvider, who model.SSOPerson, email string) error {
	err := addressProblem(p, who, email)
	if who.InfoErr != nil && err != nil && err != ErrSSODomain {
		// The provider may have it, and could not be asked.
		err = fmt.Errorf("%w; %w", err, who.InfoErr)
	}
	return err
}

func addressProblem(p model.SSOProvider, who model.SSOPerson, email string) error {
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
	if _, err = tx.Exec(ctx, `
		INSERT INTO user_identities (tenant_id, user_id, provider_id, subject) VALUES ($1,$2,$3,$4)`,
		p.TenantID, out.User.ID, p.ID, who.Subject); err != nil {
		return err
	}
	return noteLetIn(ctx, tx, p, who, role)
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
