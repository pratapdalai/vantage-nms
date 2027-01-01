package store

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/pratapdalai/vantage-nms/internal/model"
	"github.com/pratapdalai/vantage-nms/internal/vault"
)

// ErrNoConfigBody is returned when a version exists but its body cannot be opened --
// almost always a KEK that has been replaced rather than rotated.
var ErrNoConfigBody = errors.New("the stored configuration cannot be decrypted with the current key")

// --- The redaction key ------------------------------------------------------

// RedactionKey returns the tenant's secret-fingerprint key, creating it on first use.
//
// It is created lazily rather than in the migration because it has to be sealed, and a
// migration has no vault. Created once and never rotated by this code: rotating it
// would re-fingerprint every secret in every stored version, so every configuration in
// the estate would appear to have had all its credentials changed at once.
//
// For the same reason a key that cannot be opened is an error rather than a cue to make
// a new one. A replaced KEK -- as opposed to a rotated one -- leaves this row
// unreadable, and the right answer is to stop and say which key sealed it. Quietly
// generating a replacement would let every capture succeed while making every
// credential in the estate look as though it had changed on the same night, which is
// the one alarm in this subsystem nobody could then trust.
func (s *Store) RedactionKey(ctx context.Context, tenantID int64, vlt *vault.Vault) ([]byte, error) {
	var blob []byte
	err := s.pool.QueryRow(ctx,
		`SELECT key_enc FROM config_redaction_keys WHERE tenant_id = $1`, tenantID).Scan(&blob)
	if err == nil {
		sec, err := vlt.Open(blob)
		if err != nil {
			return nil, Refusal(fmt.Sprintf("the key that secrets are masked with was sealed with a credential key that is not here; %s: %v", LostKeyRemedy, err))
		}
		return []byte(sec.Token), nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}

	if err := s.opensSomething(ctx, tenantID, vlt); err != nil {
		return nil, err
	}
	raw := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, raw); err != nil {
		return nil, err
	}
	// Carried in the Token field of a vault Secret so that the existing envelope
	// format covers it; a second envelope format for one 32-byte value would be a
	// second thing to rotate and a second thing to get wrong.
	sealed, keyID, err := vlt.Seal(vault.Secret{Token: string(raw)})
	if err != nil {
		return nil, fmt.Errorf("seal redaction key: %w", err)
	}
	// ON CONFLICT so that two collectors starting at once settle on one key rather
	// than one of them failing; whichever lands first wins and the other reads it.
	var stored []byte
	err = s.pool.QueryRow(ctx, `
		INSERT INTO config_redaction_keys (tenant_id, key_enc, key_id)
		VALUES ($1, $2, $3)
		ON CONFLICT (tenant_id) DO UPDATE SET tenant_id = EXCLUDED.tenant_id
		RETURNING key_enc`, tenantID, sealed, keyID).Scan(&stored)
	if err != nil {
		return nil, err
	}
	sec, err := vlt.Open(stored)
	if err != nil {
		return nil, Refusal(fmt.Sprintf("open redaction key: %v", err))
	}
	return []byte(sec.Token), nil
}

// LostKeyRemedy is what to do about something that has to be sealed with the key in use and
// is not.
const LostKeyRemedy = "if that key is lost, start this server once with VANTAGE_NEW_KEY=true"

// ForeignRedactionKeys counts the masking keys that are sealed with another key than this one.
func (s *Store) ForeignRedactionKeys(ctx context.Context, keyID string) (n int, err error) {
	err = s.pool.QueryRow(ctx, `SELECT count(*) FROM config_redaction_keys WHERE key_id <> $1`, keyID).Scan(&n)
	return n, err
}

// ReplaceRedactionKeys gives every tenant a new masking key, sealed with the key that vlt
// has, for when the one that the present ones are sealed with is lost. Every secret in a
// configuration then looks changed, once.
func (s *Store) ReplaceRedactionKeys(ctx context.Context, vlt *vault.Vault) error {
	return s.InTx(ctx, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT id FROM tenants ORDER BY id`)
		if err != nil {
			return err
		}
		tenants, err := pgx.CollectRows(rows, pgx.RowTo[int64])
		if err != nil {
			return err
		}
		for _, id := range tenants {
			raw := make([]byte, 32)
			if _, err := io.ReadFull(rand.Reader, raw); err != nil {
				return err
			}
			sealed, keyID, err := vlt.Seal(vault.Secret{Token: string(raw)})
			if err != nil {
				return fmt.Errorf("seal redaction key: %w", err)
			}
			if _, err := tx.Exec(ctx, `
				INSERT INTO config_redaction_keys (tenant_id, key_enc, key_id) VALUES ($1, $2, $3)
				ON CONFLICT (tenant_id) DO UPDATE SET key_enc = $2, key_id = $3
				 WHERE config_redaction_keys.key_id <> $3`, id, sealed, keyID); err != nil {
				return err
			}
		}
		return nil
	})
}

// opensSomething returns an error if there are things sealed for a tenant and this node
// can open none of them. Such a node was started with the wrong key-encryption key, and a
// masking key it made would be one that no other node could open.
func (s *Store) opensSomething(ctx context.Context, tenantID int64, vlt *vault.Vault) error {
	rows, err := s.pool.Query(ctx, `
		(SELECT secret_enc FROM credentials      WHERE tenant_id = $1 ORDER BY id DESC LIMIT 1) UNION ALL
		(SELECT body_enc   FROM config_versions  WHERE tenant_id = $1 ORDER BY id DESC LIMIT 1) UNION ALL
		(SELECT body_enc   FROM config_templates WHERE tenant_id = $1 ORDER BY id DESC LIMIT 1) UNION ALL
		(SELECT body_enc   FROM config_push_jobs WHERE tenant_id = $1 AND body_enc IS NOT NULL ORDER BY id DESC LIMIT 1)`, tenantID)
	if err != nil {
		return err
	}
	blobs, err := pgx.CollectRows(rows, pgx.RowTo[[]byte])
	if err != nil {
		return err
	}
	var failed error
	for _, b := range blobs {
		if _, failed = vlt.Open(b); failed == nil {
			return nil
		}
	}
	if failed != nil {
		return fmt.Errorf("%w: %v", ErrNoConfigBody, failed)
	}
	return nil
}

// --- Host keys ---------------------------------------------------------------

// HostKeyLookup returns what the device presented last time.
func (s *Store) HostKeyLookup(ctx context.Context, deviceID int64) (string, bool, error) {
	var fp string
	err := s.pool.QueryRow(ctx,
		`SELECT fingerprint FROM device_host_keys WHERE device_id = $1`, deviceID).Scan(&fp)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return fp, true, nil
}

// HostKeyRecord stores a first-contact key, or refreshes last_seen for a known one.
func (s *Store) HostKeyRecord(ctx context.Context, deviceID int64, fingerprint, keyType string) error {
	_, err := s.pool.Exec(ctx, `
		INSERT INTO device_host_keys (device_id, tenant_id, fingerprint, key_type)
		SELECT $1, d.tenant_id, $2, $3 FROM devices d WHERE d.id = $1
		ON CONFLICT (device_id) DO UPDATE
		   SET last_seen = now(),
		       fingerprint = EXCLUDED.fingerprint,
		       key_type = EXCLUDED.key_type`,
		deviceID, fingerprint, keyType)
	return err
}

// HostKeyTouch refreshes last_seen without changing the key.
func (s *Store) HostKeyTouch(ctx context.Context, deviceID int64) error {
	_, err := s.pool.Exec(ctx,
		`UPDATE device_host_keys SET last_seen = now() WHERE device_id = $1`, deviceID)
	return err
}

// HostKeyReject records a key that was offered and refused. Kept so the device page can
// show what was presented without the product having trusted it -- which is what an
// operator needs to decide whether this was an RMA or an interception.
func (s *Store) HostKeyReject(ctx context.Context, deviceID int64, offered string) error {
	_, err := s.pool.Exec(ctx, `
		UPDATE device_host_keys
		   SET rejected_fingerprint = $2, rejected_at = now()
		 WHERE device_id = $1`, deviceID, offered)
	return err
}

// HostKeyForget deletes the record so the next connection trusts on first use again.
// The audited escape hatch for a device that was genuinely replaced.
func (s *Store) HostKeyForget(ctx context.Context, tenantID, deviceID int64) error {
	_, err := s.pool.Exec(ctx,
		`DELETE FROM device_host_keys WHERE device_id = $1 AND tenant_id = $2`, deviceID, tenantID)
	return err
}

// HostKeyInfo is what the device page shows.
type HostKeyInfo struct {
	Fingerprint string     `json:"fingerprint"`
	KeyType     string     `json:"key_type"`
	FirstSeen   time.Time  `json:"first_seen"`
	LastSeen    time.Time  `json:"last_seen"`
	Rejected    string     `json:"rejected_fingerprint,omitempty"`
	RejectedAt  *time.Time `json:"rejected_at,omitempty"`
}

// HostKeyFor returns the recorded key for a device, if any.
func (s *Store) HostKeyFor(ctx context.Context, tenantID, deviceID int64) (*HostKeyInfo, error) {
	var h HostKeyInfo
	err := s.pool.QueryRow(ctx, `
		SELECT fingerprint, key_type, first_seen, last_seen,
		       rejected_fingerprint, rejected_at
		  FROM device_host_keys WHERE device_id = $1 AND tenant_id = $2`,
		deviceID, tenantID).Scan(&h.Fingerprint, &h.KeyType, &h.FirstSeen, &h.LastSeen,
		&h.Rejected, &h.RejectedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &h, nil
}

// --- Scheduling ----------------------------------------------------------------

// ConfigTarget is a device the worker has claimed.
type ConfigTarget struct {
	DeviceID     int64
	TenantID     int64
	Hostname     string
	MgmtIP       string
	Platform     string
	CredentialID *int64
	IntervalSec  int
	Trigger      string
}

// EnsureConfigState gives every monitored device a state row.
//
// Run on each scheduler tick rather than by a trigger on devices: a trigger is
// invisible at the point someone is reading the backup code, and discovery inserts
// devices in bulk where a per-row trigger is the expensive shape.
func (s *Store) EnsureConfigState(ctx context.Context, tenantID int64, defaultInterval time.Duration) (int64, error) {
	sec := int(defaultInterval.Seconds())
	if sec < 300 {
		sec = 86400
	}
	tag, err := s.pool.Exec(ctx, `
		INSERT INTO config_state (device_id, tenant_id, enabled, interval_sec)
		SELECT d.id, d.tenant_id, TRUE, $2
		  FROM devices d
		 WHERE d.tenant_id = $1
		   AND NOT EXISTS (SELECT 1 FROM config_state s WHERE s.device_id = d.id)
		ON CONFLICT (device_id) DO NOTHING`, tenantID, sec)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

// ReleaseOwnConfigClaims gives up what this worker still has claimed. It is asked for between
// two rounds, when there is nothing it can still be working on: the database was away when
// it had finished. What a server that is gone had claimed is dealt with by Recover.
func (s *Store) ReleaseOwnConfigClaims(ctx context.Context, worker string) (int64, error) {
	tag, err := s.pool.Exec(ctx, `
		UPDATE config_state SET claimed_at = NULL, claimed_by = ''
		 WHERE claimed_at IS NOT NULL AND claimed_by = $1`, worker)
	return tag.RowsAffected(), err
}

// ClaimConfigBackups takes up to limit due devices for this worker.
//
// FOR UPDATE SKIP LOCKED, the same pattern as discovery jobs, so that several
// collectors against one database never back up the same device twice in a cycle.
func (s *Store) ClaimConfigBackups(ctx context.Context, tenantID int64, limit int, worker string) ([]ConfigTarget, error) {
	if limit <= 0 {
		limit = 10
	}
	rows, err := s.pool.Query(ctx, `
		WITH due AS (
		    SELECT s.device_id
		      FROM config_state s
		      JOIN devices d ON d.id = s.device_id
		     WHERE s.tenant_id = $1
		       AND s.enabled
		       AND d.monitored
		       AND s.claimed_at IS NULL
		       AND (s.next_due_at IS NULL OR s.next_due_at <= now())
		     ORDER BY s.next_due_at NULLS FIRST
		     LIMIT $2
		     FOR UPDATE OF s SKIP LOCKED
		), claimed AS (
		    UPDATE config_state s
		       SET claimed_at = now(), claimed_by = $3
		      FROM due
		     WHERE s.device_id = due.device_id
		 RETURNING s.device_id, s.tenant_id, s.interval_sec
		)
		SELECT c.device_id, c.tenant_id, d.hostname, host(d.mgmt_ip), d.platform,
		       d.credential_id, c.interval_sec
		  FROM claimed c
		  JOIN devices d ON d.id = c.device_id`, tenantID, limit, worker)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]ConfigTarget, 0, limit)
	for rows.Next() {
		var t ConfigTarget
		if err := rows.Scan(&t.DeviceID, &t.TenantID, &t.Hostname, &t.MgmtIP,
			&t.Platform, &t.CredentialID, &t.IntervalSec); err != nil {
			return nil, err
		}
		t.Trigger = model.TriggerSchedule
		out = append(out, t)
	}
	return out, rows.Err()
}

// ReleaseConfigClaim clears a claim and sets the next due time.
func (s *Store) ReleaseConfigClaim(ctx context.Context, deviceID int64, next time.Time) error {
	_, err := s.pool.Exec(ctx, `
		UPDATE config_state
		   SET claimed_at = NULL, claimed_by = '', next_due_at = $2
		 WHERE device_id = $1`, deviceID, next)
	return err
}

// RequestBackup makes a device due immediately. Used by the "back up now" button and by
// the change-triggered path, where a configuration-change notification brings the next
// capture forward instead of waiting for the nightly run.
func (s *Store) RequestBackup(ctx context.Context, tenantID, deviceID int64, delay time.Duration) error {
	tag, err := s.pool.Exec(ctx, `
		UPDATE config_state
		   SET next_due_at = now() + $3::interval, enabled = TRUE
		 WHERE device_id = $1 AND tenant_id = $2
		   AND (next_due_at IS NULL OR next_due_at > now() + $3::interval)`,
		deviceID, tenantID, delay.String())
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		// Either the device has no state row yet or it is already due sooner. Create
		// the row if it is the former; being already due is not an error.
		_, err = s.pool.Exec(ctx, `
			INSERT INTO config_state (device_id, tenant_id, next_due_at)
			SELECT $1, $2, now() + $3::interval FROM devices WHERE id = $1 AND tenant_id = $2
			ON CONFLICT (device_id) DO NOTHING`, deviceID, tenantID, delay.String())
	}
	return err
}

// SetConfigBackupEnabled turns backup on or off for one device.
func (s *Store) SetConfigBackupEnabled(ctx context.Context, tenantID, deviceID int64, on bool) error {
	_, err := s.pool.Exec(ctx, `
		INSERT INTO config_state (device_id, tenant_id, enabled)
		SELECT $1, $2, $3 FROM devices WHERE id = $1 AND tenant_id = $2
		ON CONFLICT (device_id) DO UPDATE SET enabled = EXCLUDED.enabled`,
		deviceID, tenantID, on)
	return err
}

// --- Versions -------------------------------------------------------------------

// LatestConfigHash returns the newest stored hash for a device and kind, which is all
// the deduplication check needs. Reading the whole body to compare would mean
// decrypting every configuration in the estate on every cycle.
func (s *Store) LatestConfigHash(ctx context.Context, deviceID int64, kind model.ConfigKind) (string, int, int64, error) {
	var hash string
	var versionNo int
	var id int64
	err := s.pool.QueryRow(ctx, `
		SELECT content_hash, version_no, id
		  FROM config_versions
		 WHERE device_id = $1 AND kind = $2
		 ORDER BY version_no DESC LIMIT 1`, deviceID, kind).Scan(&hash, &versionNo, &id)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", 0, 0, nil
	}
	if err != nil {
		return "", 0, 0, err
	}
	return hash, versionNo, id, nil
}

// NewConfigVersion is one capture ready to store.
type NewConfigVersion struct {
	TenantID int64
	DeviceID int64
	Kind     model.ConfigKind
	// Platform is the driver whose patterns masked it.
	Platform string

	ContentHash string
	BodyEnc     []byte
	KeyID       string
	Redacted    string

	Lines    int
	Bytes    int
	Secrets  int
	Volatile int

	CapturedAt time.Time

	ChangedBy     string
	ChangedFrom   string
	ChangeEventID *int64

	LinesAdded   int
	LinesRemoved int
}

// InsertConfigVersion stores a new version, numbering it one past the current newest.
//
// The version number is computed inside the statement rather than read and incremented,
// so two collectors capturing the same device in the same second cannot produce two
// version 4s. The unique constraint on (device_id, kind, version_no) is the backstop.
func (s *Store) InsertConfigVersion(ctx context.Context, v NewConfigVersion) (int64, int, error) {
	if v.CapturedAt.IsZero() {
		v.CapturedAt = time.Now()
	}
	var id int64
	var versionNo int
	err := s.pool.QueryRow(ctx, `
		INSERT INTO config_versions (
		    tenant_id, device_id, kind, version_no, content_hash,
		    body_enc, key_id, redacted,
		    lines, bytes, secret_count, volatile_count, captured_at,
		    changed_by, changed_from, change_event_id,
		    lines_added, lines_removed, redact_rev, platform)
		SELECT $1, $2, $3,
		       COALESCE((SELECT max(version_no) FROM config_versions
		                  WHERE device_id = $2 AND kind = $3), 0) + 1,
		       $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17,
		       config_masking_rev($1, $18, $19, $20), $21
		RETURNING id, version_no`,
		v.TenantID, v.DeviceID, v.Kind, v.ContentHash, v.BodyEnc, v.KeyID, v.Redacted,
		v.Lines, v.Bytes, v.Secrets, v.Volatile, v.CapturedAt,
		v.ChangedBy, v.ChangedFrom, v.ChangeEventID,
		v.LinesAdded, v.LinesRemoved,
		model.RedactRev, s.masking.rules, s.masking.since, v.Platform).Scan(&id, &versionNo)
	if err != nil {
		return 0, 0, err
	}
	return id, versionNo, nil
}

const configVersionCols = `v.id, v.tenant_id, v.device_id, v.kind, v.version_no,
	v.content_hash, v.lines, v.bytes, v.secret_count, v.captured_at,
	v.changed_by, v.changed_from, v.change_event_id, v.lines_added, v.lines_removed,
	d.hostname, d.platform`

func scanConfigVersion(row pgx.Row) (model.ConfigVersion, error) {
	var v model.ConfigVersion
	err := row.Scan(&v.ID, &v.TenantID, &v.DeviceID, &v.Kind, &v.VersionNo,
		&v.ContentHash, &v.Lines, &v.Bytes, &v.SecretCount, &v.CapturedAt,
		&v.ChangedBy, &v.ChangedFrom, &v.ChangeEventID, &v.LinesAdded, &v.LinesRemoved,
		&v.Hostname, &v.Platform)
	return v, err
}

// ListConfigVersions returns the version history for one device and kind.
func (s *Store) ListConfigVersions(ctx context.Context, tenantID, deviceID int64,
	kind model.ConfigKind, limit int) ([]model.ConfigVersion, error) {

	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := s.pool.Query(ctx, `
		SELECT `+configVersionCols+`
		  FROM config_versions v JOIN devices d ON d.id = v.device_id
		 WHERE v.tenant_id = $1 AND v.device_id = $2 AND v.kind = $3
		 ORDER BY v.version_no DESC LIMIT $4`, tenantID, deviceID, kind, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]model.ConfigVersion, 0, limit)
	for rows.Next() {
		v, err := scanConfigVersion(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// GetConfigVersion returns one version's metadata.
func (s *Store) GetConfigVersion(ctx context.Context, tenantID, id int64) (model.ConfigVersion, error) {
	return scanConfigVersion(s.pool.QueryRow(ctx, `
		SELECT `+configVersionCols+`
		  FROM config_versions v JOIN devices d ON d.id = v.device_id
		 WHERE v.tenant_id = $1 AND v.id = $2`, tenantID, id))
}

// ConfigText returns the redacted rendering: the form every screen reads.
//
// Or ErrNotMasked, where that rendering was made under masking rules this build knows to
// be incomplete. A caller that can do something about it asks devconf.Remasker.
func (s *Store) ConfigText(ctx context.Context, tenantID, id int64) (string, error) {
	text, _, err := s.ConfigTextAndHash(ctx, tenantID, id)
	return text, err
}

// ConfigBody opens the sealed raw configuration.
//
// Separate from ConfigText, and authorised separately, because these are two different
// objects: one is a rendering with the credentials removed, the other is every
// credential on the device in plain text. The API gates the second on an administrator
// and writes an audit row before returning it.
func (s *Store) ConfigBody(ctx context.Context, tenantID, id int64, vlt *vault.Vault) (string, error) {
	var blob []byte
	err := s.pool.QueryRow(ctx,
		`SELECT body_enc FROM config_versions WHERE tenant_id = $1 AND id = $2`,
		tenantID, id).Scan(&blob)
	if err != nil {
		return "", err
	}
	sec, err := vlt.Open(blob)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrNoConfigBody, err)
	}
	return sec.Token, nil
}

// --- Runs and state ----------------------------------------------------------

// FinishBackup records the attempt and moves the device's standing position with it,
// in one transaction. Writing the run without the state -- or the other way round --
// leaves the estate list disagreeing with the device's own history, and an operator who
// finds those two screens disagreeing stops believing either.
func (s *Store) FinishBackup(ctx context.Context, r model.BackupRun, nextDue time.Time) (int64, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if r.FinishedAt.IsZero() {
		r.FinishedAt = time.Now()
	}
	if r.StartedAt.IsZero() {
		r.StartedAt = r.FinishedAt
	}
	if r.DurationMS == 0 {
		r.DurationMS = int(r.FinishedAt.Sub(r.StartedAt) / time.Millisecond)
	}
	if len(r.Error) > model.MaxBackupErrLen {
		r.Error = r.Error[:model.MaxBackupErrLen]
	}

	var runID int64
	err = tx.QueryRow(ctx, `
		INSERT INTO config_backup_runs (
		    tenant_id, device_id, started_at, finished_at, duration_ms,
		    outcome, trigger, error, running_version_id, startup_version_id, unsaved)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
		RETURNING id`,
		r.TenantID, r.DeviceID, r.StartedAt, r.FinishedAt, r.DurationMS,
		r.Outcome, r.Trigger, r.Error, r.RunningVersionID, r.StartupVersionID, r.Unsaved).Scan(&runID)
	if err != nil {
		return 0, err
	}

	// consec_failures counts only genuine failures. A skip is not a failure -- a device
	// with no SSH credential has not failed, it has not been set up -- and counting it
	// as one would put two hundred devices into a "failing" list that an operator then
	// has to filter by hand to find the three that are actually broken.
	_, err = tx.Exec(ctx, `
		INSERT INTO config_state (
		    device_id, tenant_id, last_checked_at, last_outcome, last_error,
		    consec_failures, unsaved, next_due_at, claimed_at, claimed_by,
		    last_changed_at, last_ok_at, startup_ok_at)
		VALUES ($1, $2, $3::timestamptz, $4, $5,
		        CASE WHEN $4 = 'failed' THEN 1 ELSE 0 END,
		        $6, $7::timestamptz, NULL, '',
		        CASE WHEN $4 = 'stored' THEN $3::timestamptz ELSE NULL END,
		        CASE WHEN $4 IN ('stored', 'unchanged') THEN $3::timestamptz ELSE NULL END,
		        CASE WHEN $4 IN ('stored', 'unchanged') AND $6::boolean IS NOT NULL
		             THEN $3::timestamptz ELSE NULL END)
		ON CONFLICT (device_id) DO UPDATE SET
		    last_checked_at = EXCLUDED.last_checked_at,
		    last_outcome    = EXCLUDED.last_outcome,
		    last_error      = EXCLUDED.last_error,
		    consec_failures = CASE WHEN $4 = 'failed'
		                           THEN config_state.consec_failures + 1 ELSE 0 END,
		    unsaved         = EXCLUDED.unsaved,
		    next_due_at     = EXCLUDED.next_due_at,
		    claimed_at      = NULL,
		    claimed_by      = '',
		    last_changed_at = CASE WHEN $4 = 'stored' THEN EXCLUDED.last_checked_at
		                          ELSE config_state.last_changed_at END,
		    last_ok_at      = COALESCE(EXCLUDED.last_ok_at, config_state.last_ok_at),
		    startup_ok_at   = COALESCE(EXCLUDED.startup_ok_at, config_state.startup_ok_at)`,
		r.DeviceID, r.TenantID, r.FinishedAt, string(r.Outcome), r.Error, r.Unsaved, nextDue)
	if err != nil {
		return 0, err
	}
	return runID, tx.Commit(ctx)
}

// ListBackupRuns returns the attempt history for one device.
func (s *Store) ListBackupRuns(ctx context.Context, tenantID, deviceID int64, limit int) ([]model.BackupRun, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := s.pool.Query(ctx, `
		SELECT r.id, r.tenant_id, r.device_id, r.started_at, r.finished_at,
		       r.duration_ms, r.outcome, r.trigger, r.error,
		       r.running_version_id, r.startup_version_id, r.unsaved, d.hostname
		  FROM config_backup_runs r JOIN devices d ON d.id = r.device_id
		 WHERE r.tenant_id = $1 AND r.device_id = $2
		 ORDER BY r.started_at DESC LIMIT $3`, tenantID, deviceID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]model.BackupRun, 0, limit)
	for rows.Next() {
		var r model.BackupRun
		if err := rows.Scan(&r.ID, &r.TenantID, &r.DeviceID, &r.StartedAt, &r.FinishedAt,
			&r.DurationMS, &r.Outcome, &r.Trigger, &r.Error,
			&r.RunningVersionID, &r.StartupVersionID, &r.Unsaved, &r.Hostname); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ConfigStateFilter narrows the estate list.
type ConfigStateFilter struct {
	Health   string // ok | never | failing | failed | skipped | off | unsaved
	Platform string
	Search   string
	Limit    int
}

// ListConfigState returns the estate's backup position in one query.
func (s *Store) ListConfigState(ctx context.Context, tenantID int64, f ConfigStateFilter) ([]model.ConfigState, error) {
	limit := f.Limit
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	args := []any{tenantID, limit}
	where := []string{"s.tenant_id = $1"}

	add := func(v any) string {
		args = append(args, v)
		return fmt.Sprintf("$%d", len(args))
	}
	switch f.Health {
	case "off":
		where = append(where, "NOT s.enabled")
	case "never":
		where = append(where, "s.enabled AND s.last_checked_at IS NULL")
	case "failing":
		where = append(where, "s.consec_failures >= 3")
	case "failed":
		where = append(where, "s.last_outcome = 'failed'")
	case "skipped":
		where = append(where, "s.last_outcome = 'skipped'")
	case "unsaved":
		where = append(where, "s.unsaved")
	case "ok":
		where = append(where, "s.enabled AND s.last_checked_at IS NOT NULL AND s.consec_failures = 0 AND s.last_outcome IN ('stored','unchanged')")
	}
	if f.Platform != "" {
		where = append(where, "d.platform = "+add(f.Platform))
	}
	if f.Search != "" {
		where = append(where, "d.hostname ILIKE "+add("%"+f.Search+"%"))
	}

	rows, err := s.pool.Query(ctx, `
		SELECT s.device_id, d.hostname, d.platform, s.enabled,
		       s.last_checked_at, s.last_changed_at, s.last_outcome, s.last_error,
		       s.consec_failures, s.unsaved, s.next_due_at,
		       COALESCE(rv.n, 0), COALESCE(sv.n, 0)
		  FROM config_state s
		  JOIN devices d ON d.id = s.device_id
		  LEFT JOIN LATERAL (
		      SELECT count(*) AS n FROM config_versions v
		       WHERE v.device_id = s.device_id AND v.kind = 'running') rv ON TRUE
		  LEFT JOIN LATERAL (
		      SELECT count(*) AS n FROM config_versions v
		       WHERE v.device_id = s.device_id AND v.kind = 'startup') sv ON TRUE
		 WHERE `+strings.Join(where, " AND ")+`
		 ORDER BY (s.consec_failures > 0) DESC, s.unsaved DESC NULLS LAST, d.hostname
		 LIMIT $2`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]model.ConfigState, 0, limit)
	for rows.Next() {
		var c model.ConfigState
		if err := rows.Scan(&c.DeviceID, &c.Hostname, &c.Platform, &c.Enabled,
			&c.LastCheckedAt, &c.LastChangedAt, &c.LastOutcome, &c.LastError,
			&c.ConsecFailures, &c.Unsaved, &c.NextDueAt,
			&c.RunningVersions, &c.StartupVersions); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// ConfigStateFor returns one device's position.
func (s *Store) ConfigStateFor(ctx context.Context, tenantID, deviceID int64) (*model.ConfigState, error) {
	list, err := s.ListConfigState(ctx, tenantID, ConfigStateFilter{Limit: 1000})
	if err != nil {
		return nil, err
	}
	for i := range list {
		if list[i].DeviceID == deviceID {
			return &list[i], nil
		}
	}
	return nil, nil
}

// --- The change list and the estate summary -----------------------------------

// ListConfigChanges returns stored versions across the estate, newest first: the
// "what changed on my network" screen.
func (s *Store) ListConfigChanges(ctx context.Context, tenantID int64, since time.Time,
	deviceID int64, attributedOnly bool, limit int) ([]model.ConfigVersion, error) {

	if limit <= 0 || limit > 500 {
		limit = 100
	}
	args := []any{tenantID, limit}
	where := []string{"v.tenant_id = $1", "v.version_no > 1"}
	add := func(v any) string {
		args = append(args, v)
		return fmt.Sprintf("$%d", len(args))
	}
	if !since.IsZero() {
		where = append(where, "v.captured_at >= "+add(since))
	}
	if deviceID > 0 {
		where = append(where, "v.device_id = "+add(deviceID))
	}
	if attributedOnly {
		where = append(where, "v.changed_by <> ''")
	}

	rows, err := s.pool.Query(ctx, `
		SELECT `+configVersionCols+`
		  FROM config_versions v JOIN devices d ON d.id = v.device_id
		 WHERE `+strings.Join(where, " AND ")+`
		 ORDER BY v.captured_at DESC LIMIT $2`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]model.ConfigVersion, 0, limit)
	for rows.Next() {
		v, err := scanConfigVersion(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// ConfigSummary is the estate's backup position in numbers.
type ConfigSummary struct {
	Devices     int `json:"devices"`
	Enabled     int `json:"enabled"`
	WithBackup  int `json:"with_backup"`
	NeverRun    int `json:"never_run"`
	Failing     int `json:"failing"`
	Skipped     int `json:"skipped"`
	Unsaved     int `json:"unsaved"`
	Versions    int `json:"versions"`
	Changes24h  int `json:"changes_24h"`
	Changes7d   int `json:"changes_7d"`
	Unattrib24h int `json:"unattributed_24h"`
	// HostKeyAlerts counts devices whose presented key stopped matching.
	HostKeyAlerts int `json:"host_key_alerts"`
}

// ConfigBackupSummary answers the dashboard in one round trip.
func (s *Store) ConfigBackupSummary(ctx context.Context, tenantID int64) (ConfigSummary, error) {
	var c ConfigSummary
	err := s.pool.QueryRow(ctx, `
		SELECT
		  (SELECT count(*) FROM config_state s WHERE s.tenant_id = $1),
		  (SELECT count(*) FROM config_state s WHERE s.tenant_id = $1 AND s.enabled),
		  (SELECT count(DISTINCT v.device_id) FROM config_versions v WHERE v.tenant_id = $1),
		  (SELECT count(*) FROM config_state s WHERE s.tenant_id = $1 AND s.enabled AND s.last_checked_at IS NULL),
		  (SELECT count(*) FROM config_state s WHERE s.tenant_id = $1 AND s.consec_failures >= 3),
		  (SELECT count(*) FROM config_state s WHERE s.tenant_id = $1 AND s.last_outcome = 'skipped'),
		  (SELECT count(*) FROM config_state s WHERE s.tenant_id = $1 AND s.unsaved),
		  (SELECT count(*) FROM config_versions v WHERE v.tenant_id = $1),
		  (SELECT count(*) FROM config_versions v WHERE v.tenant_id = $1 AND v.version_no > 1
		      AND v.captured_at > now() - interval '24 hours'),
		  (SELECT count(*) FROM config_versions v WHERE v.tenant_id = $1 AND v.version_no > 1
		      AND v.captured_at > now() - interval '7 days'),
		  (SELECT count(*) FROM config_versions v WHERE v.tenant_id = $1 AND v.version_no > 1
		      AND v.changed_by = '' AND v.captured_at > now() - interval '24 hours'),
		  (SELECT count(*) FROM device_host_keys k WHERE k.tenant_id = $1 AND k.rejected_at IS NOT NULL)`,
		tenantID).Scan(&c.Devices, &c.Enabled, &c.WithBackup, &c.NeverRun, &c.Failing,
		&c.Skipped, &c.Unsaved, &c.Versions, &c.Changes24h, &c.Changes7d,
		&c.Unattrib24h, &c.HostKeyAlerts)
	return c, err
}

// --- Searching configurations ---------------------------------------------------

// ConfigMatch is one line of one device's configuration that matched a search.
type ConfigMatch struct {
	DeviceID   int64     `json:"device_id"`
	Hostname   string    `json:"hostname"`
	Platform   string    `json:"platform"`
	VersionID  int64     `json:"version_id"`
	VersionNo  int       `json:"version_no"`
	Kind       string    `json:"kind"`
	CapturedAt time.Time `json:"captured_at"`
	LineNo     int       `json:"line_no"`
	Line       string    `json:"line"`
}

// SearchConfigs looks for a pattern across the newest configuration of every device.
//
// This is the question that justifies keeping configurations at all -- "which devices
// still have `ip http server` enabled", "which are still pointing at the old RADIUS
// server" -- and it is why the redacted rendering is stored as text rather than only
// inside the sealed body. Answering it over sealed blobs would mean decrypting the
// whole estate to run a comparison.
//
// It searches the redacted copy, so a search for a secret finds nothing. That is
// correct: the search is used by the whole read-only audience, and a product that lets
// an auditor grep the estate for a password has not protected anything by encrypting
// the body.
func (s *Store) SearchConfigs(ctx context.Context, tenantID int64, pattern string,
	kind model.ConfigKind, limit int) ([]ConfigMatch, error) {

	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	if kind == "" {
		kind = model.ConfigRunning
	}
	rows, err := s.pool.Query(ctx, `
		WITH newest AS (
		    SELECT DISTINCT ON (v.device_id) v.id, v.device_id, v.version_no,
		           v.kind, v.captured_at, v.redacted
		           , v.redact_rev
		      FROM config_versions v
		     WHERE v.tenant_id = $1 AND v.kind = $3
		     ORDER BY v.device_id, v.version_no DESC
		), hits AS (
		    SELECT n.id, n.device_id, n.version_no, n.kind, n.captured_at,
		           l.ord AS line_no, l.line
		      FROM newest n
		      CROSS JOIN LATERAL regexp_split_to_table(n.redacted, E'\n')
		           WITH ORDINALITY AS l(line, ord)
		     WHERE n.redact_rev >= $5 AND l.line ~ $2
		)
		SELECT h.device_id, d.hostname, d.platform, h.id, h.version_no, h.kind,
		       h.captured_at, h.line_no, h.line
		  FROM hits h JOIN devices d ON d.id = h.device_id
		 ORDER BY d.hostname, h.line_no
		 LIMIT $4`, tenantID, pattern, kind, limit, model.RedactRev)
	if err != nil {
		return nil, configSearchError(err, pattern)
	}
	defer rows.Close()

	out := make([]ConfigMatch, 0, 64)
	for rows.Next() {
		var m ConfigMatch
		if err := rows.Scan(&m.DeviceID, &m.Hostname, &m.Platform, &m.VersionID,
			&m.VersionNo, &m.Kind, &m.CapturedAt, &m.LineNo, &m.Line); err != nil {
			return nil, configSearchError(err, pattern)
		}
		out = append(out, m)
	}
	return out, configSearchError(rows.Err(), pattern)
}

// UnsearchableConfigs counts the devices SearchConfigs leaves out because the readable
// copy of their newest configuration is behind the masking rules.
func (s *Store) UnsearchableConfigs(ctx context.Context, tenantID int64, kind model.ConfigKind) (int, error) {
	if kind == "" {
		kind = model.ConfigRunning
	}
	var n int
	err := s.pool.QueryRow(ctx, `
		SELECT count(*) FROM config_versions v
		 WHERE v.tenant_id = $1 AND v.kind = $2 AND v.redact_rev < $3
		   AND NOT EXISTS (SELECT 1 FROM config_versions n
		                    WHERE n.device_id = v.device_id AND n.kind = v.kind
		                      AND n.version_no > v.version_no)`,
		tenantID, kind, model.RedactRev).Scan(&n)
	return n, err
}

// configSearchError turns a PostgreSQL regex failure into something an operator can
// act on. The raw message names a position in a pattern they did not know was being
// compiled by a database.
func configSearchError(err error, pattern string) error {
	if err == nil {
		return nil
	}
	if strings.Contains(err.Error(), "invalid regular expression") ||
		strings.Contains(err.Error(), "SQLSTATE 2201B") {
		return fmt.Errorf("the search pattern %q is not a valid regular expression", pattern)
	}
	return err
}

// --- Attribution -----------------------------------------------------------------

// ChangeEventCandidate is a configuration-change notification that might explain a
// stored version.
type ChangeEventCandidate struct {
	ID       int64
	Time     time.Time
	Message  string
	AppName  string
	SourceIP string
}

// ConfigChangeEvents returns the device's configuration-change notifications in a
// window, newest first.
//
// This is what makes a stored version name a person. The product already receives
// "%SYS-5-CONFIG_I: Configured from console by admin on vty0 (10.1.1.5)" -- the
// listener was built two slices ago -- so attribution costs one indexed query rather
// than an agent on the device, which is what the incumbents charge for.
func (s *Store) ConfigChangeEvents(ctx context.Context, tenantID, deviceID int64,
	tags []string, from, to time.Time, limit int) ([]ChangeEventCandidate, error) {

	if len(tags) == 0 {
		return nil, nil
	}
	if limit <= 0 || limit > 50 {
		limit = 10
	}
	rows, err := s.pool.Query(ctx, `
		SELECT id, time, message, app_name, host(source_ip)
		  FROM events
		 WHERE tenant_id = $1 AND device_id = $2
		   AND app_name = ANY($3)
		   AND time >= $4 AND time <= $5
		 ORDER BY time DESC LIMIT $6`,
		tenantID, deviceID, tags, from, to, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]ChangeEventCandidate, 0, limit)
	for rows.Next() {
		var c ChangeEventCandidate
		if err := rows.Scan(&c.ID, &c.Time, &c.Message, &c.AppName, &c.SourceIP); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// DevicesWithRecentConfigChangeEvents returns devices that announced a configuration
// change since a point in time, so the worker can bring their next capture forward.
func (s *Store) DevicesWithRecentConfigChangeEvents(ctx context.Context, tenantID int64,
	tags []string, since time.Time, limit int) ([]int64, error) {

	if len(tags) == 0 {
		return nil, nil
	}
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	rows, err := s.pool.Query(ctx, `
		SELECT DISTINCT e.device_id
		  FROM events e
		 WHERE e.tenant_id = $1 AND e.device_id IS NOT NULL
		   AND e.app_name = ANY($2) AND e.time > $3
		 LIMIT $4`, tenantID, tags, since, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]int64, 0, limit)
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// --- Retention -------------------------------------------------------------------

// PruneConfigVersions drops history beyond the configured depth and age.
//
// Two rules the sweep will not break: the newest version of each kind is never dropped,
// whatever its age -- a device whose configuration has not changed in two years still
// needs its backup -- and version 1 is kept, because it is the only record of what the
// device looked like when it arrived.
func (s *Store) PruneConfigVersions(ctx context.Context, keepPerDevice int, maxAge time.Duration) (int64, error) {
	if keepPerDevice < 2 {
		keepPerDevice = 2
	}
	tag, err := s.pool.Exec(ctx, `
		WITH ranked AS (
		    SELECT id, version_no,
		           row_number() OVER (PARTITION BY device_id, kind ORDER BY version_no DESC) AS rn,
		           captured_at
		      FROM config_versions
		)
		DELETE FROM config_versions v
		 USING ranked r
		 WHERE v.id = r.id
		   AND r.rn > 1
		   AND r.version_no > 1
		   AND (r.rn > $1 OR ($2::interval > interval '0'
		                      AND r.captured_at < now() - $2::interval))`,
		keepPerDevice, maxAge.String())
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

// PruneBackupRuns drops old attempt records. The runs are the noisiest table here --
// one row per device per day whether anything changed or not -- and unlike a version
// an old run answers no question once the state row has moved on.
func (s *Store) PruneBackupRuns(ctx context.Context, maxAge time.Duration) (int64, error) {
	if maxAge <= 0 {
		return 0, nil
	}
	tag, err := s.pool.Exec(ctx, `
		DELETE FROM config_backup_runs
		 WHERE started_at < now() - $1::interval`, maxAge.String())
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

// ConfigVersionAt returns a specific version number, or nil when it has been pruned.
//
// Used by the diff endpoint when the caller gives only a "to": clicking a row in the
// change list means "show me what this changed", and finding the previous id is work
// the server already has in front of it.
func (s *Store) ConfigVersionAt(ctx context.Context, tenantID, deviceID int64,
	kind model.ConfigKind, versionNo int) (*model.ConfigVersion, error) {

	v, err := scanConfigVersion(s.pool.QueryRow(ctx, `
		SELECT `+configVersionCols+`
		  FROM config_versions v JOIN devices d ON d.id = v.device_id
		 WHERE v.tenant_id = $1 AND v.device_id = $2 AND v.kind = $3 AND v.version_no = $4`,
		tenantID, deviceID, kind, versionNo))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &v, nil
}

// DevicesWithCredential reports which devices have a credential attached.
//
// Returned as a set in one query rather than joined into the state list, because the
// estate list is drawn for ten thousand devices and "has a credential" is the field
// that turns an unexplained "skipped" into an actionable one.
func (s *Store) DevicesWithCredential(ctx context.Context, tenantID int64) (map[int64]bool, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT d.id, (d.credential_id IS NOT NULL AND c.kind = 'ssh')
		  FROM devices d
		  LEFT JOIN credentials c ON c.id = d.credential_id
		 WHERE d.tenant_id = $1`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make(map[int64]bool, 256)
	for rows.Next() {
		var id int64
		var ok bool
		if err := rows.Scan(&id, &ok); err != nil {
			return nil, err
		}
		out[id] = ok
	}
	return out, rows.Err()
}

// ConfigTargetFor builds a single target for an on-demand capture.
func (s *Store) ConfigTargetFor(ctx context.Context, tenantID, deviceID int64) (ConfigTarget, error) {
	var t ConfigTarget
	err := s.pool.QueryRow(ctx, `
		SELECT d.id, d.tenant_id, d.hostname, host(d.mgmt_ip), d.platform,
		       d.credential_id, COALESCE(s.interval_sec, 86400)
		  FROM devices d
		  LEFT JOIN config_state s ON s.device_id = d.id
		 WHERE d.id = $1 AND d.tenant_id = $2`, deviceID, tenantID).
		Scan(&t.DeviceID, &t.TenantID, &t.Hostname, &t.MgmtIP, &t.Platform,
			&t.CredentialID, &t.IntervalSec)
	if errors.Is(err, pgx.ErrNoRows) {
		return t, ErrNotFound
	}
	return t, err
}
