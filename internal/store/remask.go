package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/pratapdalai/vantage-nms/internal/model"
	"github.com/pratapdalai/vantage-nms/internal/vault"
)

// Keeping what is already stored up to date with the masking rules.
//
// The readable copy of a configuration, a template or a change is made once, when it is
// stored, under the rules the product had that day. When the rules improve, the text
// written before the improvement still says what it said. Everything here exists so that
// such a row is never shown again until it has been made afresh from its sealed original.
//
// The direction of failure is chosen: a row that cannot be brought up to date is
// withheld, not shown as it is.

// ErrNotMasked is returned instead of a rendering made under older masking rules.
var ErrNotMasked = errors.New(
	"this text was masked under older rules and has not been masked again yet, so it is not shown")

// remaskLock is the advisory lock held by the one collector that is working through the
// backlog. The others look again a minute later. Nothing goes wrong without it -- they
// would write the same text -- but on an estate with years of history they would each
// spend the hours it takes.
const remaskLock = 0x56414e54_4d41534b

// SetMaskingRules says which masking patterns this process has loaded. Call it once, as
// soon as they are. See config_masking_requests in migration 0019 for what it prevents.
func (s *Store) SetMaskingRules(ctx context.Context, rules string) error {
	// The database's clock, because it is the one the request will be stamped with.
	var now time.Time
	if err := s.pool.QueryRow(ctx, `SELECT now()`).Scan(&now); err != nil {
		return err
	}
	s.masking.rules, s.masking.since = rules, now
	return nil
}

// MaskingRules is what SetMaskingRules was given.
func (s *Store) MaskingRules() string { return s.masking.rules }

// MaskingOutdated reports whether a tenant has asked for its text to be masked under
// patterns this process has not loaded.
func (s *Store) MaskingOutdated(ctx context.Context, tenantID int64) (bool, error) {
	var rev int
	err := s.pool.QueryRow(ctx, `SELECT config_masking_rev($1, 1, $2, $3)`,
		tenantID, s.masking.rules, s.masking.since).Scan(&rev)
	return rev == 0, err
}

// WithRemaskLock runs fn if no other collector is running it, and reports whether it did.
func (s *Store) WithRemaskLock(ctx context.Context, fn func()) (bool, error) {
	conn, err := s.pool.Acquire(ctx)
	if err != nil {
		return false, err
	}
	defer conn.Release()
	var got bool
	if err := conn.QueryRow(ctx, `SELECT pg_try_advisory_lock($1)`, int64(remaskLock)).Scan(&got); err != nil || !got {
		return false, err
	}
	defer func() {
		// Not on ctx, which may be what ended fn. If this fails the connection goes, and
		// the lock with it.
		c, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if _, err := conn.Exec(c, `SELECT pg_advisory_unlock($1)`, int64(remaskLock)); err != nil {
			_ = conn.Conn().Close(c)
		}
	}()
	fn()
	return true, nil
}

// StaleVersion is a stored configuration whose readable copy is out of date.
type StaleVersion struct {
	ID        int64
	TenantID  int64
	DeviceID  int64
	Hostname  string
	Platform  string
	Kind      model.ConfigKind
	VersionNo int
	Latest    bool
}

const staleVersionCols = `v.id, v.tenant_id, v.device_id, d.hostname, d.platform, v.kind,
	v.version_no,
	NOT EXISTS (SELECT 1 FROM config_versions n
	             WHERE n.device_id = v.device_id AND n.kind = v.kind
	               AND n.version_no > v.version_no) AS latest`

func scanStaleVersion(row pgx.Row) (StaleVersion, error) {
	var v StaleVersion
	err := row.Scan(&v.ID, &v.TenantID, &v.DeviceID, &v.Hostname, &v.Platform, &v.Kind,
		&v.VersionNo, &v.Latest)
	return v, err
}

// StaleHistory lists configurations waiting to be masked again, a device at a time and
// each device's newest first. after is the last one of the page before, nil for the
// first page.
//
// That order is the unique index on (device_id, kind, version_no) read backwards, so a
// page costs the same wherever it is; and it puts each version straight after the one it
// is compared with, so that nothing is opened and masked twice.
func (s *Store) StaleHistory(ctx context.Context, after *StaleVersion, limit int) ([]StaleVersion, error) {
	from := StaleVersion{DeviceID: math.MaxInt64}
	if after != nil {
		from = *after
	}
	rows, err := s.pool.Query(ctx, `
		SELECT `+staleVersionCols+`
		  FROM config_versions v JOIN devices d ON d.id = v.device_id
		 WHERE v.redact_rev < $1 AND (v.device_id, v.kind, v.version_no) < ($2, $3, $4)
		 ORDER BY v.device_id DESC, v.kind DESC, v.version_no DESC
		 LIMIT $5`, model.RedactRev, from.DeviceID, from.Kind, from.VersionNo, limit)
	if err != nil {
		return nil, fmt.Errorf("configurations waiting to be masked: %w", err)
	}
	defer rows.Close()
	var out []StaleVersion
	for rows.Next() {
		v, err := scanStaleVersion(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// StaleVersion returns one configuration if it is waiting, and false if it is current.
func (s *Store) StaleVersion(ctx context.Context, tenantID, id int64) (StaleVersion, bool, error) {
	v, err := scanStaleVersion(s.pool.QueryRow(ctx, `
		SELECT `+staleVersionCols+`
		  FROM config_versions v JOIN devices d ON d.id = v.device_id
		 WHERE v.tenant_id = $1 AND v.id = $2 AND v.redact_rev < $3`,
		tenantID, id, model.RedactRev))
	if errors.Is(err, pgx.ErrNoRows) {
		return v, false, nil
	}
	return v, err == nil, err
}

// StaleLatestVersions lists the newest configurations that are waiting: of every tenant
// when tenantID is zero, and of one device when deviceID is not.
func (s *Store) StaleLatestVersions(ctx context.Context, tenantID, deviceID int64) ([]StaleVersion, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT * FROM (
		    SELECT `+staleVersionCols+`
		      FROM config_versions v JOIN devices d ON d.id = v.device_id
		     WHERE ($1 = 0 OR v.tenant_id = $1) AND v.redact_rev < $2 AND ($3 = 0 OR v.device_id = $3)
		) w WHERE w.latest ORDER BY w.device_id, w.kind`, tenantID, model.RedactRev, deviceID)
	if err != nil {
		return nil, fmt.Errorf("configurations waiting to be masked: %w", err)
	}
	defer rows.Close()
	var out []StaleVersion
	for rows.Next() {
		v, err := scanStaleVersion(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// ConfigVersionSource is what a rendering is made from: the sealed original, and what is
// currently stored as the readable copy.
type ConfigVersionSource struct {
	Raw      string
	Redacted string
	Hash     string
	// Platform is what the device was when this was captured, and Known is false where
	// that was not kept and it is what the device is now.
	Platform string
	Known    bool
}

// ConfigVersionSource opens one version for re-masking. The readable copy it returns is
// the OLD one, whatever its revision; it is for comparison and never for display.
func (s *Store) ConfigVersionSource(ctx context.Context, tenantID, id int64, vlt *vault.Vault) (ConfigVersionSource, error) {
	var (
		src  ConfigVersionSource
		blob []byte
	)
	err := s.pool.QueryRow(ctx, `
		SELECT v.body_enc, v.redacted, v.content_hash, COALESCE(NULLIF(v.platform, ''), d.platform), v.platform <> ''
		  FROM config_versions v JOIN devices d ON d.id = v.device_id
		 WHERE v.tenant_id = $1 AND v.id = $2`, tenantID, id).Scan(
		&blob, &src.Redacted, &src.Hash, &src.Platform, &src.Known)
	if err != nil {
		return src, err
	}
	sec, err := vlt.Open(blob)
	if err != nil {
		return src, fmt.Errorf("%w: %v", ErrNoConfigBody, err)
	}
	src.Raw = sec.Token
	return src, nil
}

// RemaskedVersion is a rendering made again.
type RemaskedVersion struct {
	ID       int64
	TenantID int64
	DeviceID int64

	OldHash     string
	ContentHash string
	Redacted    string
	Lines       int
	Secrets     int
	Volatile    int

	// Changed holds the counts against the version before, nil where that version could
	// not be read and the stored counts are left alone.
	Changed *[2]int

	// Hostname and Exposed are whose credentials the old rendering had shown, and how
	// many. They are kept in the same transaction. See config_exposures.
	Hostname string
	Exposed  int
}

// noteExposure records, with the row that is being masked, that its text had shown
// credentials. An empty hostname is for what belongs to no one device.
func noteExposure(ctx context.Context, q execer, tenantID int64, hostname string, n int) error {
	if n == 0 {
		return nil
	}
	_, err := q.Exec(ctx, `
		INSERT INTO config_exposures AS e (tenant_id, hostname, credentials)
		SELECT id, $2, $3 FROM tenants WHERE id = $1 -- whose events may outlive it
		ON CONFLICT (tenant_id, hostname) DO UPDATE SET credentials =
		    CASE WHEN e.hostname = '' THEN e.credentials + EXCLUDED.credentials
		         ELSE GREATEST(e.credentials, EXCLUDED.credentials) END`, tenantID, hostname, n)
	if err != nil {
		return fmt.Errorf("note whose credentials had been readable: %w", err)
	}
	return nil
}

// Exposure is what noteExposure has collected for one tenant.
type Exposure struct {
	Devices     []string
	Credentials int
	Changes     int
}

// ReportExposure writes an audit entry with what has been collected, and forgets it: the
// two happen together or not at all. entry makes the entry from it, and may return nil.
func (s *Store) ReportExposure(ctx context.Context, tenantID int64, entry func(Exposure) *AuditEntry) (Exposure, error) {
	var x Exposure
	err := s.inAudited(ctx, func(tx pgx.Tx) (*AuditEntry, error) {
		rows, err := tx.Query(ctx, `
			WITH gone AS (DELETE FROM config_exposures WHERE tenant_id = $1 RETURNING hostname, credentials)
			SELECT hostname, credentials FROM gone ORDER BY hostname`, tenantID)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		for rows.Next() {
			var host string
			var n int
			if err := rows.Scan(&host, &n); err != nil {
				return nil, err
			}
			if host == "" {
				x.Changes = n
				continue
			}
			x.Devices = append(x.Devices, host)
			x.Credentials += n
		}
		if err := rows.Err(); err != nil {
			return nil, err
		}
		rows.Close()
		return entry(x), nil
	})
	return x, err
}

// ExposedTenants lists the tenants with something for ReportExposure to report.
func (s *Store) ExposedTenants(ctx context.Context) ([]int64, error) {
	rows, err := s.pool.Query(ctx, `SELECT DISTINCT tenant_id FROM config_exposures ORDER BY 1`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[int64])
}

// SaveRemaskedVersion replaces a stale rendering. It reports false, having done nothing,
// when another collector got there first: both would have written the same text, because
// the masking is keyed by the tenant and not by who does it.
//
// The hash of a configuration is the hash of its rendering, so it moves with it. A
// planned change remembers the hash of the configuration it was planned against and
// refuses to run if the device's has moved since -- and nothing on the device has moved
// here. The two are updated together, or an upgrade would quietly turn every change
// waiting for approval into "the device's configuration changed after this plan was made".
func (s *Store) SaveRemaskedVersion(ctx context.Context, v RemaskedVersion) (bool, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var added, removed *int
	if v.Changed != nil {
		added, removed = &v.Changed[0], &v.Changed[1]
	}
	tag, err := tx.Exec(ctx, `
		UPDATE config_versions
		   SET redacted = $3, content_hash = $4, lines = $5, secret_count = $6,
		       volatile_count = $7, redact_rev = $8,
		       lines_added = COALESCE($9, lines_added),
		       lines_removed = COALESCE($10, lines_removed)
		 WHERE tenant_id = $1 AND id = $2 AND redact_rev < $8
		   AND config_masking_rev($1, $8, $11, $12) = $8`,
		v.TenantID, v.ID, v.Redacted, v.ContentHash, v.Lines, v.Secrets, v.Volatile,
		model.RedactRev, added, removed, s.masking.rules, s.masking.since)
	if err != nil {
		return false, fmt.Errorf("store a configuration masked again: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return false, nil
	}
	if v.OldHash != v.ContentHash {
		if _, err := tx.Exec(ctx, `
			UPDATE config_push_tasks
			   SET plan_base_hash = $3, redact_seq = redact_seq + 1,
			       plan = CASE WHEN plan ? 'base_hash'
			                   THEN jsonb_set(plan, '{base_hash}', to_jsonb($3::text)) ELSE plan END
			 WHERE tenant_id = $1 AND device_id = $2 AND plan_base_hash = $4`,
			v.TenantID, v.DeviceID, v.ContentHash, v.OldHash); err != nil {
			return false, fmt.Errorf("carry a configuration's new hash to the changes planned on it: %w", err)
		}
	}
	if err := noteExposure(ctx, tx, v.TenantID, v.Hostname, v.Exposed); err != nil {
		return false, err
	}
	return true, tx.Commit(ctx)
}

// PushTaskBaseHash reads the hash a task was planned against as it is now. The task a
// collector is holding may have been read before SaveRemaskedVersion moved it.
func (s *Store) PushTaskBaseHash(ctx context.Context, taskID int64) (string, error) {
	var h string
	err := s.pool.QueryRow(ctx,
		`SELECT plan_base_hash FROM config_push_tasks WHERE id = $1`, taskID).Scan(&h)
	return h, err
}

// --- Templates, jobs and tasks ------------------------------------------------------

// staleTables are the tables a waiting-row query may name. Fixed here because a table
// name cannot be a query parameter.
var staleTables = map[string]string{
	"template": "config_templates",
	"job":      "config_push_jobs",
	"task":     "config_push_tasks",
}

// StaleRef names one waiting row.
type StaleRef struct {
	ID       int64
	TenantID int64
}

// StaleChangeRows lists waiting templates, jobs or tasks, newest first, from below an id.
func (s *Store) StaleChangeRows(ctx context.Context, what string, below int64, limit int) ([]StaleRef, error) {
	table, ok := staleTables[what]
	if !ok {
		return nil, fmt.Errorf("nothing called %q is masked", what)
	}
	rows, err := s.pool.Query(ctx, `SELECT id, tenant_id FROM `+table+`
		 WHERE redact_rev < $1 AND id < $2 ORDER BY id DESC LIMIT $3`,
		model.RedactRev, below, limit)
	if err != nil {
		return nil, fmt.Errorf("%ss waiting to be masked: %w", what, err)
	}
	defer rows.Close()
	var out []StaleRef
	for rows.Next() {
		var r StaleRef
		if err := rows.Scan(&r.ID, &r.TenantID); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// TemplateSource is a template as it is stored, for re-masking.
type TemplateSource struct {
	Platform string
	Raw      string
	Body     string
}

// remaskRow locks one waiting row, hands it to work, and commits. It reports false when
// the row is not waiting any more -- deleted, saved again, or done by somebody else.
//
// Locked, unlike a configuration: a template can be edited and a task can finish while
// this is happening, and overwriting either with a rendering of what it used to be would
// lose what was just written.
func (s *Store) remaskRow(ctx context.Context, work func(pgx.Tx) error) (bool, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := work(tx); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return false, nil
		}
		return false, err
	}
	return true, tx.Commit(ctx)
}

// RemaskTemplate makes a template's readable copy again.
func (s *Store) RemaskTemplate(ctx context.Context, tenantID, id int64, vlt *vault.Vault,
	mask func(TemplateSource) (body string, secrets int, shown bool, err error)) (bool, error) {

	return s.remaskRow(ctx, func(tx pgx.Tx) error {
		var (
			src  TemplateSource
			blob []byte
		)
		if err := tx.QueryRow(ctx, `
			SELECT platform, body_enc, body FROM config_templates
			 WHERE tenant_id = $1 AND id = $2 AND redact_rev < $3
			   AND config_masking_rev($1, $3, $4, $5) = $3 FOR UPDATE`,
			tenantID, id, model.RedactRev, s.masking.rules, s.masking.since).Scan(
			&src.Platform, &blob, &src.Body); err != nil {
			return err
		}
		sec, err := vlt.Open(blob)
		if err != nil {
			return fmt.Errorf("%w: %v", ErrNoConfigBody, err)
		}
		src.Raw = sec.Token
		body, secrets, shown, err := mask(src)
		if err != nil {
			return err
		}
		if err := noteExposure(ctx, tx, tenantID, "", count(shown)); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `
			UPDATE config_templates SET body = $2, secret_count = $3, redact_rev = config_masking_rev(tenant_id, $4, $5, $6),
			       redact_seq = redact_seq + 1
			 WHERE id = $1`, id, body, secrets, model.RedactRev, s.masking.rules, s.masking.since)
		return err
	})
}

// PushJobSource is a job as it is stored, for re-masking.
type PushJobSource struct {
	// Raw is the body the job sends, "" for a restore, and where the template it came
	// from has been deleted or edited since.
	Raw string
	// Own reports that the body was pasted into the job rather than taken from a
	// template, so the job row holds a readable copy of it.
	Own bool
	// Variables are the values as they were typed, and Shown is what readers have been
	// shown in their place.
	Variables map[string]string
	Shown     map[string]string
	Error     string
}

// MaskedPushJob is a job's readable fields made again.
type MaskedPushJob struct {
	Body      string
	Variables map[string]string
	Error     string
	// WasShown reports that what it replaces had shown a credential.
	WasShown bool
}

func count(b bool) int {
	if b {
		return 1
	}
	return 0
}

// RemaskPushJob makes a job's readable fields again, and seals the values it was given
// for its placeholders if they were stored before sealing them existed.
func (s *Store) RemaskPushJob(ctx context.Context, tenantID, id int64, vlt *vault.Vault,
	mask func(PushJobSource) (MaskedPushJob, error)) (bool, error) {

	return s.remaskRow(ctx, func(tx pgx.Tx) error {
		var (
			src               PushJobSource
			blob, varsEnc     []byte
			vars, shownVars   []byte
			tmpl              *int64
			varsKey, bodyText string
			asked             time.Time
		)
		if err := tx.QueryRow(ctx, `
			SELECT body_enc, template_id, body, variables, variables_shown, variables_enc,
			       variables_key_id, error, requested_at
			  FROM config_push_jobs
			 WHERE tenant_id = $1 AND id = $2 AND redact_rev < $3
			   AND config_masking_rev($1, $3, $4, $5) = $3 FOR UPDATE`,
			tenantID, id, model.RedactRev, s.masking.rules, s.masking.since).Scan(
			&blob, &tmpl, &bodyText, &vars, &shownVars, &varsEnc, &varsKey, &src.Error, &asked); err != nil {
			return err
		}
		switch {
		case len(blob) > 0:
			sec, err := vlt.Open(blob)
			if err != nil {
				return fmt.Errorf("%w: %v", ErrNoConfigBody, err)
			}
			src.Raw, src.Own = sec.Token, true
		case tmpl != nil:
			// Only the template as it was when the job was made says what its values were
			// for. One edited since says nothing, and every value is then masked.
			var tb []byte
			err := tx.QueryRow(ctx, `
				SELECT body_enc FROM config_templates WHERE id = $1 AND updated_at <= $2`,
				*tmpl, asked).Scan(&tb)
			if err != nil && !errors.Is(err, pgx.ErrNoRows) {
				return err
			}
			if err == nil {
				// One this node cannot open stops it here. Going on would seal the values
				// under a key that opens nothing else and mask the only other copy.
				sec, err := vlt.Open(tb)
				if err != nil {
					return fmt.Errorf("%w: %v", ErrNoConfigBody, err)
				}
				src.Raw = sec.Token
			}
		}
		var err error
		if len(shownVars) > 0 {
			if err := json.Unmarshal(shownVars, &src.Shown); err != nil {
				return err
			}
		}
		if src.Variables, err = openVariables(vars, shownVars, varsEnc, vlt); err != nil {
			return err
		}
		if len(varsEnc) == 0 && len(src.Variables) > 0 {
			if varsEnc, varsKey, err = SealVariables(src.Variables, vlt); err != nil {
				return err
			}
		}
		m, err := mask(src)
		if err != nil {
			return err
		}
		if err := noteExposure(ctx, tx, tenantID, "", count(m.WasShown)); err != nil {
			return err
		}
		if m.Variables == nil {
			m.Variables = map[string]string{}
		}
		shown, err := json.Marshal(m.Variables)
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `
			UPDATE config_push_jobs
			   SET body = $2, variables = '{}', variables_shown = $3, variables_enc = $4, variables_key_id = $5,
			       error = $6, redact_rev = config_masking_rev(tenant_id, $7, $8, $9), redact_seq = redact_seq + 1
			 WHERE id = $1`, id, m.Body, shown, nilIfEmpty(varsEnc), varsKey, m.Error,
			model.RedactRev, s.masking.rules, s.masking.since)
		return err
	})
}

// PushTaskSource is a task as it is stored, for re-masking.
type PushTaskSource struct {
	JobID    int64
	JobKind  model.PushKind
	Platform string

	// PlanLines and RollbackLines are the sealed originals. They are nil where the task
	// never had one, which is not an error; one that cannot be opened is.
	PlanLines     []model.PushPlanLine
	RollbackLines []model.PushPlanLine

	Plan         model.PushPlan
	Rollback     model.PushPlan
	Verification model.PushVerification
	Transcript   string
	Error        string
	Reason       string
}

// RemaskPushTask makes a task's readable fields again. mask edits the source in place.
func (s *Store) RemaskPushTask(ctx context.Context, tenantID, id int64, vlt *vault.Vault,
	mask func(*PushTaskSource) (shown bool, err error)) (bool, error) {

	return s.remaskRow(ctx, func(tx pgx.Tx) error {
		var (
			t                  PushTaskSource
			kind               string
			planEnc, backEnc   []byte
			plan, back, verify []byte
		)
		if err := tx.QueryRow(ctx, `
			SELECT t.job_id, j.kind, t.platform, t.plan_enc, t.plan, t.rollback_enc, t.rollback,
			       t.verification, t.transcript, t.error, t.reason
			  FROM config_push_tasks t JOIN config_push_jobs j ON j.id = t.job_id
			 WHERE t.tenant_id = $1 AND t.id = $2 AND t.redact_rev < $3
			   AND config_masking_rev($1, $3, $4, $5) = $3
			   FOR UPDATE OF t`, tenantID, id, model.RedactRev, s.masking.rules, s.masking.since).Scan(
			&t.JobID, &kind, &t.Platform, &planEnc, &plan, &backEnc, &back,
			&verify, &t.Transcript, &t.Error, &t.Reason); err != nil {
			return err
		}
		t.JobKind = model.PushKind(kind)
		var err error
		if t.PlanLines, err = openPlanLines(planEnc, vlt); err != nil {
			return err
		}
		if t.RollbackLines, err = openPlanLines(backEnc, vlt); err != nil {
			return err
		}
		for _, part := range []struct {
			raw []byte
			to  any
		}{{plan, &t.Plan}, {back, &t.Rollback}, {verify, &t.Verification}} {
			if len(part.raw) == 0 {
				continue
			}
			if err := json.Unmarshal(part.raw, part.to); err != nil {
				return fmt.Errorf("a stored change could not be read: %w", err)
			}
		}

		shown, err := mask(&t)
		if err != nil {
			return err
		}
		if err := noteExposure(ctx, tx, tenantID, "", count(shown)); err != nil {
			return err
		}

		if plan, err = json.Marshal(t.Plan); err != nil {
			return err
		}
		if back, err = json.Marshal(t.Rollback); err != nil {
			return err
		}
		if verify, err = json.Marshal(t.Verification); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `
			UPDATE config_push_tasks
			   SET plan = $2, rollback = $3, verification = $4, transcript = $5,
			       error = $6, reason = $7, redact_rev = config_masking_rev(tenant_id, $8, $9, $10),
			       redact_seq = redact_seq + 1
			 WHERE id = $1`, id, plan, back, verify, t.Transcript, t.Error, t.Reason,
			model.RedactRev, s.masking.rules, s.masking.since)
		return err
	})
}

func openPlanLines(blob []byte, vlt *vault.Vault) ([]model.PushPlanLine, error) {
	if len(blob) == 0 {
		return nil, nil
	}
	sec, err := vlt.Open(blob)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrNoConfigBody, err)
	}
	var lines []model.PushPlanLine
	if err := json.Unmarshal([]byte(sec.Token), &lines); err != nil {
		return nil, fmt.Errorf("the stored plan could not be read: %w", err)
	}
	return lines, nil
}

// SealVariables seals the values given for a job's placeholders.
func SealVariables(vars map[string]string, vlt *vault.Vault) ([]byte, string, error) {
	if len(vars) == 0 {
		return nil, "", nil
	}
	raw, err := json.Marshal(vars)
	if err != nil {
		return nil, "", err
	}
	return vlt.Seal(vault.Secret{Token: string(raw)})
}

// openVariables returns the values as they were typed: sealed, or in the column a job
// created before they were sealed keeps them in. shown is the rendering, and is only
// looked at to tell a job that was given no values from one whose values are lost.
func openVariables(plain, shown, sealed []byte, vlt *vault.Vault) (map[string]string, error) {
	vars := map[string]string{}
	if len(sealed) > 0 {
		sec, err := vlt.Open(sealed)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrNoConfigBody, err)
		}
		return vars, json.Unmarshal([]byte(sec.Token), &vars)
	}
	if len(plain) > 0 {
		if err := json.Unmarshal(plain, &vars); err != nil {
			return nil, err
		}
	}
	if len(vars) == 0 && len(shown) > len("{}") {
		return nil, fmt.Errorf("%w: the values given for this job's placeholders are missing", ErrNoConfigBody)
	}
	return vars, nil
}

// PushJobVariables opens the values a job was given for its placeholders.
func (s *Store) PushJobVariables(ctx context.Context, tenantID, jobID int64, vlt *vault.Vault) (map[string]string, error) {
	var (
		plain, shown, sealed []byte
	)
	if err := s.pool.QueryRow(ctx, `
		SELECT variables, variables_shown, variables_enc FROM config_push_jobs
		 WHERE tenant_id = $1 AND id = $2`, tenantID, jobID).Scan(&plain, &shown, &sealed); err != nil {
		return nil, err
	}
	return openVariables(plain, shown, sealed, vlt)
}

// --- The whole tenant ----------------------------------------------------------------

// MaskingBacklog is how much of what is stored is waiting, and so withheld.
type MaskingBacklog struct {
	Versions  int `json:"versions"`
	Devices   int `json:"devices"`
	Templates int `json:"templates"`
	Jobs      int `json:"jobs"`
	Tasks     int `json:"tasks"`
}

// Total is every waiting row.
func (b MaskingBacklog) Total() int { return b.Versions + b.Templates + b.Jobs + b.Tasks }

// MaskingBacklog counts what is waiting.
func (s *Store) MaskingBacklog(ctx context.Context, tenantID int64) (MaskingBacklog, error) {
	var b MaskingBacklog
	err := s.pool.QueryRow(ctx, `
		SELECT (SELECT count(*) FROM config_versions   WHERE tenant_id = $1 AND redact_rev < $2),
		       (SELECT count(DISTINCT device_id) FROM config_versions WHERE tenant_id = $1 AND redact_rev < $2),
		       (SELECT count(*) FROM config_templates  WHERE tenant_id = $1 AND redact_rev < $2),
		       (SELECT count(*) FROM config_push_jobs  WHERE tenant_id = $1 AND redact_rev < $2),
		       (SELECT count(*) FROM config_push_tasks WHERE tenant_id = $1 AND redact_rev < $2)`,
		tenantID, model.RedactRev).Scan(&b.Versions, &b.Devices, &b.Templates, &b.Jobs, &b.Tasks)
	return b, err
}

// QueueRemask marks everything a tenant has stored as waiting, and returns how much.
//
// For an operator who has added a masking pattern to a driver file: the revision only
// moves when the rules built into the product do, so nothing else would tell the
// product that its history is out of date. The effect is immediate in the safe direction
// -- the text stops being shown the moment this commits, before any of it is redone.
func (s *Store) QueueRemask(ctx context.Context, tenantID int64, audit *AuditEntry) (MaskingBacklog, error) {
	var b MaskingBacklog
	// First, and by itself: from here on a collector without these patterns cannot mark
	// anything current, including a row it is in the middle of while the rest runs.
	if _, err := s.pool.Exec(ctx, `
		INSERT INTO config_masking_requests (tenant_id, rules) VALUES ($1, $2)
		ON CONFLICT (tenant_id) DO UPDATE SET rules = EXCLUDED.rules, requested_at = now()`,
		tenantID, s.masking.rules); err != nil {
		return b, fmt.Errorf("record the request: %w", err)
	}
	err := s.inAudited(ctx, func(tx pgx.Tx) (*AuditEntry, error) {
		for _, t := range []struct {
			table string
			n     *int
		}{
			{"config_versions", &b.Versions}, {"config_templates", &b.Templates},
			{"config_push_jobs", &b.Jobs}, {"config_push_tasks", &b.Tasks},
		} {
			// Every row, those that are waiting already included: one that somebody is in
			// the middle of still looks as though it is, and this has to wait for it.
			tag, err := tx.Exec(ctx, `UPDATE `+t.table+` SET redact_rev = 0
				 WHERE tenant_id = $1`, tenantID)
			if err != nil {
				return nil, fmt.Errorf("queue %s for masking: %w", t.table, err)
			}
			*t.n = int(tag.RowsAffected())
		}
		// Events are not kept by tenant here, and one look goes over all of them.
		if _, err := tx.Exec(ctx, `UPDATE event_masking SET rev = 0, asked = asked + 1`); err != nil {
			return nil, fmt.Errorf("queue events for masking: %w", err)
		}
		return audit, nil
	})
	return b, err
}
