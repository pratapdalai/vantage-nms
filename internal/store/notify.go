package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/pratapdalai/vantage-nms/internal/model"
	"github.com/pratapdalai/vantage-nms/internal/vault"
)

// ---------------------------------------------------------------------------
// Channels
// ---------------------------------------------------------------------------

// notifyChannelColumns deliberately omits secret_enc. A read of a channel is a read of
// how it is configured, never of the credential that reaches it: the sealed column is
// fetched only by OpenChannelSecret below, which exists so that the one code path
// holding plaintext is a named, greppable function rather than a field that happens to
// be populated on some reads and not others.
const notifyChannelColumns = `
	id, tenant_id, name, kind, enabled, config, endpoint, secret_fp,
	(secret_enc IS NOT NULL AND length(secret_enc) > 0) AS has_secret,
	last_attempt_at, last_success_at, last_error, consec_failures,
	created_at, updated_at, created_by`

func scanChannel(row pgx.Row) (model.Channel, error) {
	var c model.Channel
	var cfg []byte
	if err := row.Scan(&c.ID, &c.TenantID, &c.Name, &c.Kind, &c.Enabled, &cfg,
		&c.Endpoint, &c.SecretFP, &c.HasSecret,
		&c.LastAttemptAt, &c.LastSuccessAt, &c.LastError, &c.ConsecFailures,
		&c.CreatedAt, &c.UpdatedAt, &c.CreatedBy); err != nil {
		return c, err
	}
	if len(cfg) > 0 {
		if err := json.Unmarshal(cfg, &c.Config); err != nil {
			// Reporting the row as broken rather than returning a zero config: a
			// channel whose configuration did not parse would otherwise read as a
			// webhook with no URL, and the operator would be told the field is empty
			// rather than unreadable.
			return c, fmt.Errorf("channel %d has an unreadable configuration: %w", c.ID, err)
		}
	}
	return c, nil
}

// ListChannels returns every channel for a tenant.
func (s *Store) ListChannels(ctx context.Context, tenantID int64) ([]model.Channel, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT `+notifyChannelColumns+` FROM notify_channels
		  WHERE tenant_id = $1 ORDER BY name`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.Channel{}
	for rows.Next() {
		c, err := scanChannel(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// GetChannel returns one channel.
func (s *Store) GetChannel(ctx context.Context, tenantID, id int64) (model.Channel, error) {
	c, err := scanChannel(s.pool.QueryRow(ctx,
		`SELECT `+notifyChannelColumns+` FROM notify_channels
		  WHERE tenant_id = $1 AND id = $2`, tenantID, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return c, ErrNotFound
	}
	return c, err
}

// SaveChannel inserts or updates a channel, sealing the secret if one is supplied.
//
// A zero-length secret means "leave the stored one alone", which is what makes editing
// a channel's recipient list possible without re-typing a webhook URL the operator
// cannot read back. It is distinguished from clearing: clearing is a separate call,
// because "I left the field blank" and "I want no credential on this channel" must not
// be the same gesture.
func (s *Store) SaveChannel(ctx context.Context, c model.Channel, secret string, vlt *vault.Vault) (model.Channel, error) {
	cfg, err := json.Marshal(c.Config)
	if err != nil {
		return c, err
	}

	var sealed []byte
	var keyID, fp string
	if secret != "" {
		sealed, keyID, err = vlt.Seal(vault.Secret{Token: secret})
		if err != nil {
			return c, fmt.Errorf("seal channel secret: %w", err)
		}
		key, err := s.RedactionKey(ctx, c.TenantID, vlt)
		if err != nil {
			return c, fmt.Errorf("fingerprint channel secret: %w", err)
		}
		fp = model.SecretFingerprint(key, secret)
	}

	if c.ID == 0 {
		row := s.pool.QueryRow(ctx, `
			INSERT INTO notify_channels
			    (tenant_id, name, kind, enabled, config, secret_enc, key_id,
			     endpoint, secret_fp, created_by)
			VALUES ($1,$2,$3,$4,$5,$6,COALESCE(NULLIF($7,''),'local'),$8,$9,$10)
			RETURNING `+notifyChannelColumns,
			c.TenantID, c.Name, string(c.Kind), c.Enabled, cfg, sealed, keyID,
			c.Endpoint, fp, c.CreatedBy)
		return scanChannel(row)
	}

	// On update, the secret columns are only touched when a new secret was given.
	row := s.pool.QueryRow(ctx, `
		UPDATE notify_channels
		   SET name = $3, kind = $4, enabled = $5, config = $6, endpoint = $7,
		       secret_enc = CASE WHEN $8::bytea IS NULL THEN secret_enc ELSE $8::bytea END,
		       key_id     = CASE WHEN $8::bytea IS NULL THEN key_id ELSE COALESCE(NULLIF($9,''),'local') END,
		       secret_fp  = CASE WHEN $8::bytea IS NULL THEN secret_fp ELSE $10 END,
		       updated_at = now()
		 WHERE tenant_id = $1 AND id = $2
		 RETURNING `+notifyChannelColumns,
		c.TenantID, c.ID, c.Name, string(c.Kind), c.Enabled, cfg, c.Endpoint,
		sealed, keyID, fp)
	out, err := scanChannel(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return out, ErrNotFound
	}
	return out, err
}

// DeleteChannel removes a channel and, by cascade, its routes and pending messages.
func (s *Store) DeleteChannel(ctx context.Context, tenantID, id int64) error {
	// Its queued messages go with it, so whatever they were announcing has to be owed
	// again before they do.
	tag, err := s.pool.Exec(ctx, `
		WITH dropped AS (
		    SELECT o.id, o.compliance_policy_id FROM notify_outbox o
		     WHERE o.tenant_id = $1 AND o.channel_id = $2 AND o.state = 'pending'
		), `+unannounce+`
		DELETE FROM notify_channels WHERE tenant_id = $1 AND id = $2`, tenantID, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// OpenChannelSecret decrypts one channel's credential.
//
// The only path to plaintext, named so it can be grepped for and audited. Callers hold
// the result for the length of one delivery and never store it.
func (s *Store) OpenChannelSecret(ctx context.Context, tenantID, id int64, vlt *vault.Vault) (string, error) {
	var blob []byte
	err := s.pool.QueryRow(ctx,
		`SELECT secret_enc FROM notify_channels WHERE tenant_id = $1 AND id = $2`,
		tenantID, id).Scan(&blob)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", err
	}
	if len(blob) == 0 {
		// Not an error: a webhook with no token is a legitimate configuration.
		return "", nil
	}
	sec, err := vlt.Open(blob)
	if err != nil {
		return "", fmt.Errorf("open channel secret: %w", err)
	}
	return sec.Token, nil
}

// RecordChannelAttempt updates a channel's standing health.
//
// consec_failures resets to zero on success rather than decrementing, because the
// number is read as "how long has this been broken" and a channel that fails nine times
// and succeeds once is working.
func (s *Store) RecordChannelAttempt(ctx context.Context, channelID int64, ok bool, errText string) error {
	_, err := s.pool.Exec(ctx, `
		UPDATE notify_channels
		   SET last_attempt_at = now(),
		       last_success_at = CASE WHEN $2 THEN now() ELSE last_success_at END,
		       last_error      = CASE WHEN $2 THEN '' ELSE left($3, 1000) END,
		       consec_failures = CASE WHEN $2 THEN 0 ELSE consec_failures + 1 END
		 WHERE id = $1`, channelID, ok, errText)
	return err
}

// ---------------------------------------------------------------------------
// Routes
// ---------------------------------------------------------------------------

const notifyRouteColumns = `
	r.id, r.tenant_id, r.channel_id, r.name, r.enabled, r.min_severity, r.selector,
	r.on_fire, r.on_resolve, r.on_ack, r.on_incident, r.include_suppressed,
	r.group_window_sec, r.max_per_message, r.created_at, r.updated_at, r.created_by,
	c.name, c.kind`

func scanRoute(row pgx.Row) (model.NotifyRoute, error) {
	var r model.NotifyRoute
	var sel []byte
	var windowSec int
	if err := row.Scan(&r.ID, &r.TenantID, &r.ChannelID, &r.Name, &r.Enabled,
		&r.MinSeverity, &sel, &r.OnFire, &r.OnResolve, &r.OnAck, &r.OnIncident,
		&r.IncludeSuppressed, &windowSec, &r.MaxPerMessage,
		&r.CreatedAt, &r.UpdatedAt, &r.CreatedBy,
		&r.ChannelName, &r.ChannelKind); err != nil {
		return r, err
	}
	r.GroupWindow = time.Duration(windowSec) * time.Second
	if len(sel) > 0 {
		// The same refusal as a maintenance window's selector, for the same reason in
		// mirror image: an unreadable selector must not read as "matches everything",
		// which here would widen who gets paged rather than widening what is silenced.
		if err := json.Unmarshal(sel, &r.Selector); err != nil {
			return r, fmt.Errorf("notification route %d has an unreadable selector: %w", r.ID, err)
		}
	}
	return r, nil
}

// ListRoutes returns every route, with its channel's name and kind joined in.
func (s *Store) ListRoutes(ctx context.Context, tenantID int64, enabledOnly bool) ([]model.NotifyRoute, error) {
	q := `SELECT ` + notifyRouteColumns + `
	        FROM notify_routes r
	        JOIN notify_channels c ON c.id = r.channel_id
	       WHERE r.tenant_id = $1`
	if enabledOnly {
		// The channel's own enabled flag counts here too: a route pointing at a
		// disabled channel is not a route anything should be enqueued onto, and
		// filtering it in one place stops every caller having to remember.
		q += ` AND r.enabled AND c.enabled`
	}
	q += ` ORDER BY r.name`
	rows, err := s.pool.Query(ctx, q, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.NotifyRoute{}
	for rows.Next() {
		r, err := scanRoute(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// GetRoute returns one route.
func (s *Store) GetRoute(ctx context.Context, tenantID, id int64) (model.NotifyRoute, error) {
	r, err := scanRoute(s.pool.QueryRow(ctx, `SELECT `+notifyRouteColumns+`
	    FROM notify_routes r JOIN notify_channels c ON c.id = r.channel_id
	   WHERE r.tenant_id = $1 AND r.id = $2`, tenantID, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return r, ErrNotFound
	}
	return r, err
}

// SaveRoute inserts or updates a route.
func (s *Store) SaveRoute(ctx context.Context, r model.NotifyRoute) (model.NotifyRoute, error) {
	sel, err := json.Marshal(r.Selector)
	if err != nil {
		return r, err
	}
	windowSec := int(r.GroupWindow / time.Second)

	if r.ID == 0 {
		var id int64
		err := s.pool.QueryRow(ctx, `
			INSERT INTO notify_routes
			    (tenant_id, channel_id, name, enabled, min_severity, selector,
			     on_fire, on_resolve, on_ack, on_incident, include_suppressed,
			     group_window_sec, max_per_message, created_by)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)
			RETURNING id`,
			r.TenantID, r.ChannelID, r.Name, r.Enabled, string(r.MinSeverity), sel,
			r.OnFire, r.OnResolve, r.OnAck, r.OnIncident, r.IncludeSuppressed,
			windowSec, r.MaxPerMessage, r.CreatedBy).Scan(&id)
		if err != nil {
			return r, err
		}
		return s.GetRoute(ctx, r.TenantID, id)
	}

	tag, err := s.pool.Exec(ctx, `
		UPDATE notify_routes
		   SET channel_id = $3, name = $4, enabled = $5, min_severity = $6, selector = $7,
		       on_fire = $8, on_resolve = $9, on_ack = $10, on_incident = $11,
		       include_suppressed = $12, group_window_sec = $13, max_per_message = $14,
		       updated_at = now()
		 WHERE tenant_id = $1 AND id = $2`,
		r.TenantID, r.ID, r.ChannelID, r.Name, r.Enabled, string(r.MinSeverity), sel,
		r.OnFire, r.OnResolve, r.OnAck, r.OnIncident, r.IncludeSuppressed,
		windowSec, r.MaxPerMessage)
	if err != nil {
		return r, err
	}
	if tag.RowsAffected() == 0 {
		return r, ErrNotFound
	}
	return s.GetRoute(ctx, r.TenantID, r.ID)
}

// DeleteRoute removes a route.
func (s *Store) DeleteRoute(ctx context.Context, tenantID, id int64) error {
	tag, err := s.pool.Exec(ctx,
		`DELETE FROM notify_routes WHERE tenant_id = $1 AND id = $2`, tenantID, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// SiteNames maps site ids to names.
//
// Added for notifications, which is the first thing in the product that needs it: a
// device hostname alone tells an on-call engineer which box, and the site tells them
// whether to drive anywhere. Loaded whole rather than joined per alert because an
// estate has tens of sites and thousands of devices, and the map is built once per
// evaluation cycle.
func (s *Store) SiteNames(ctx context.Context, tenantID int64) (map[int64]string, error) {
	rows, err := s.pool.Query(ctx, `SELECT id, name FROM sites WHERE tenant_id = $1`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]string{}
	for rows.Next() {
		var id int64
		var name string
		if err := rows.Scan(&id, &name); err != nil {
			return nil, err
		}
		out[id] = name
	}
	return out, rows.Err()
}

// ChannelIDByName resolves a channel by the name an operator typed into configuration.
//
// By name rather than by id because this is read from a YAML file: an id in a
// configuration file is a number somebody has to look up in a database, get wrong once,
// and then wonder why the change announcements are going to the wrong team. Matched
// case-insensitively for the same reason the unique index is.
func (s *Store) ChannelIDByName(ctx context.Context, tenantID int64, name string) (int64, error) {
	var id int64
	err := s.pool.QueryRow(ctx,
		`SELECT id FROM notify_channels WHERE tenant_id = $1 AND lower(name) = lower($2)`,
		tenantID, name).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, ErrNotFound
	}
	return id, err
}
