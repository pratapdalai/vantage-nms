package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/pratapdalai/vantage-nms/internal/model"
	"github.com/pratapdalai/vantage-nms/internal/vault"
)

// Persistence for configuration push.
//
// One rule runs through all of it: a row here is a record of something that was DONE to
// a network, so nothing is ever rewritten to match how things are now. A template's
// name is copied onto the job that used it; a device's hostname is copied onto the task
// that changed it; the options are frozen as JSON at planning time. The alternative --
// joining to the live tables when a job is read -- produces a change record that
// quietly rewrites itself whenever somebody renames something, and a change record that
// rewrites itself is not evidence.

// ErrPushBusy is returned when a job is already being worked on.
var ErrPushBusy = errors.New("this job is already running")

// ErrJobNotPending is returned when a job cannot be applied from the state it is in.
// Distinguished from a plain refusal because the caller has to be able to say which
// state: an operator told "cannot apply" will press the button again, and one told
// "this job has already been applied" will go and look at it.
var ErrJobNotPending = errors.New("this job is not waiting to be applied")

// --- Templates ----------------------------------------------------------------

// NewPushTemplate is a template about to be written.
type NewPushTemplate struct {
	TenantID  int64
	ID        int64 // zero to create
	Name      string
	Notes     string
	Platform  string
	BodyEnc   []byte
	KeyID     string
	Redacted  string
	Lines     int
	Secrets   int
	Risk      model.PushRisk
	Variables []string
	CreatedBy string
}

// SavePushTemplate creates or replaces a template.
func (s *Store) SavePushTemplate(ctx context.Context, t NewPushTemplate) (int64, error) {
	vars, err := json.Marshal(t.Variables)
	if err != nil {
		return 0, err
	}
	if t.Variables == nil {
		vars = []byte("[]")
	}
	if t.ID > 0 {
		var id int64
		err := s.pool.QueryRow(ctx, `
            UPDATE config_templates
               SET name = $3, notes = $4, platform = $5, body_enc = $6, body_key_id = $7,
                   body = $8, lines = $9, secret_count = $10, risk = $11,
                   variables = $12, redact_rev = config_masking_rev($1, $13, $14, $15),
                   redact_seq = redact_seq + 1, updated_at = now()
             WHERE tenant_id = $1 AND id = $2
             RETURNING id`,
			t.TenantID, t.ID, t.Name, t.Notes, t.Platform, t.BodyEnc, t.KeyID,
			t.Redacted, t.Lines, t.Secrets, string(t.Risk), vars,
			model.RedactRev, s.masking.rules, s.masking.since).Scan(&id)
		return id, err
	}
	var id int64
	err = s.pool.QueryRow(ctx, `
        INSERT INTO config_templates
            (tenant_id, name, notes, platform, body_enc, body_key_id, body,
             lines, secret_count, risk, variables, created_by, redact_rev)
        VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,
                config_masking_rev($1, $13, $14, $15))
        RETURNING id`,
		t.TenantID, t.Name, t.Notes, t.Platform, t.BodyEnc, t.KeyID, t.Redacted,
		t.Lines, t.Secrets, string(t.Risk), vars, t.CreatedBy,
		model.RedactRev, s.masking.rules, s.masking.since).Scan(&id)
	return id, err
}

const pushTemplateCols = `id, tenant_id, name, notes, platform, body, lines,
    secret_count, risk, variables, created_by, created_at, updated_at, redact_rev`

func scanPushTemplate(row pgx.Row) (model.PushTemplate, error) {
	var t model.PushTemplate
	var risk string
	var vars []byte
	var rev int
	err := row.Scan(&t.ID, &t.TenantID, &t.Name, &t.Notes, &t.Platform, &t.Body,
		&t.Lines, &t.Secrets, &risk, &vars, &t.CreatedBy, &t.CreatedAt, &t.UpdatedAt, &rev)
	if err != nil {
		return t, err
	}
	if rev < model.RedactRev {
		t.Body, t.Withheld = "", true
	}
	t.Risk = model.PushRisk(risk)
	if len(vars) > 0 {
		_ = json.Unmarshal(vars, &t.Variables)
	}
	return t, nil
}

// ListPushTemplates returns every template for a tenant.
func (s *Store) ListPushTemplates(ctx context.Context, tenantID int64) ([]model.PushTemplate, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT `+pushTemplateCols+` FROM config_templates
          WHERE tenant_id = $1 ORDER BY lower(name)`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]model.PushTemplate, 0, 16)
	for rows.Next() {
		t, err := scanPushTemplate(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// GetPushTemplate returns one template's metadata and redacted body.
func (s *Store) GetPushTemplate(ctx context.Context, tenantID, id int64) (model.PushTemplate, error) {
	return scanPushTemplate(s.pool.QueryRow(ctx,
		`SELECT `+pushTemplateCols+` FROM config_templates
          WHERE tenant_id = $1 AND id = $2`, tenantID, id))
}

// PushTemplateBody opens the sealed body.
//
// Separate from GetPushTemplate and authorised separately, exactly as a configuration
// version's raw body is: one is a rendering with the credentials masked, the other is
// the credentials.
func (s *Store) PushTemplateBody(ctx context.Context, tenantID, id int64, vlt *vault.Vault) (string, error) {
	var blob []byte
	err := s.pool.QueryRow(ctx,
		`SELECT body_enc FROM config_templates WHERE tenant_id = $1 AND id = $2`,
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

// DeletePushTemplate removes a template. Its jobs keep the snapshotted name.
func (s *Store) DeletePushTemplate(ctx context.Context, tenantID, id int64) (bool, error) {
	tag, err := s.pool.Exec(ctx,
		`DELETE FROM config_templates WHERE tenant_id = $1 AND id = $2`, tenantID, id)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() > 0, nil
}

// --- Jobs -----------------------------------------------------------------------

// NewPushJob is a job about to be created.
type NewPushJob struct {
	TenantID        int64
	Name            string
	Kind            model.PushKind
	TemplateID      *int64
	SourceVersionID *int64
	TemplateName    string
	SourceLabel     string
	BodyEnc         []byte
	BodyKeyID       string
	BodyRedacted    string
	Selector        model.Selector
	Options         model.PushOptions
	// Variables is the rendering a reader is shown, with a value that lands where a
	// credential goes masked; VariablesEnc is the values themselves.
	Variables      map[string]string
	VariablesEnc   []byte
	VariablesKeyID string
	RequestedBy    string

	// ClaimedBy is set when the caller is going to plan the job itself, which the API
	// does so that an operator sees the plan appear rather than waiting for a tick. It
	// stops the worker loop picking the same job up and planning it a second time.
	ClaimedBy string
}

// CreatePushJob writes a job in the planning state.
func (s *Store) CreatePushJob(ctx context.Context, j NewPushJob) (int64, error) {
	sel, err := json.Marshal(j.Selector)
	if err != nil {
		return 0, err
	}
	opts, err := json.Marshal(j.Options)
	if err != nil {
		return 0, err
	}
	if j.Variables == nil {
		j.Variables = map[string]string{}
	}
	vars, err := json.Marshal(j.Variables)
	if err != nil {
		return 0, err
	}
	var id int64
	err = s.pool.QueryRow(ctx, `
        INSERT INTO config_push_jobs
            (tenant_id, name, kind, state, template_id, source_version_id,
             template_name, source_label, body_enc, body_key_id, body,
             selector, options, variables_shown, requested_by, claimed_by, claimed_at,
             variables_enc, variables_key_id, redact_rev)
        VALUES ($1,$2,$3,'planning',$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,
                NULLIF($15, ''), CASE WHEN $15 <> '' THEN now() END, $16, $17,
                config_masking_rev($1, $18, $19, $20))
        RETURNING id`,
		j.TenantID, j.Name, string(j.Kind), j.TemplateID, j.SourceVersionID,
		j.TemplateName, j.SourceLabel, j.BodyEnc, j.BodyKeyID, j.BodyRedacted,
		sel, opts, vars, j.RequestedBy, j.ClaimedBy,
		nilIfEmpty(j.VariablesEnc), j.VariablesKeyID,
		model.RedactRev, s.masking.rules, s.masking.since).Scan(&id)
	return id, err
}

const pushJobCols = `id, tenant_id, name, kind, state, template_id, source_version_id,
    template_name, source_label, selector, options, variables_shown, requested_by,
    requested_at, planned_at, approved_by, approved_at, started_at, finished_at,
    risk, devices_total, devices_changed, devices_no_change, devices_failed,
    devices_blocked, devices_skipped, error, redact_rev`

// pushJobColsJ is the same list qualified for the UPDATE ... RETURNING in
// ClaimPushJobs. Written out rather than derived from the one above by replacing "id,"
// with "j.id,", which was the first attempt and which also rewrites tenant_id,
// template_id and source_version_id into nonsense. Two lists held in step by
// scanPushJob, which reads both.
const pushJobColsJ = `j.id, j.tenant_id, j.name, j.kind, j.state, j.template_id,
    j.source_version_id, j.template_name, j.source_label, j.selector, j.options,
    j.variables_shown, j.requested_by, j.requested_at, j.planned_at, j.approved_by,
    j.approved_at, j.started_at, j.finished_at, j.risk, j.devices_total,
    j.devices_changed, j.devices_no_change, j.devices_failed, j.devices_blocked,
    j.devices_skipped, j.error, j.redact_rev`

func scanPushJob(row pgx.Row) (model.PushJob, error) {
	var j model.PushJob
	var kind, state, risk string
	var sel, opts, vars []byte
	var rev int
	err := row.Scan(&j.ID, &j.TenantID, &j.Name, &kind, &state, &j.TemplateID,
		&j.SourceVersionID, &j.TemplateName, &j.SourceLabel, &sel, &opts, &vars,
		&j.RequestedBy, &j.RequestedAt, &j.PlannedAt, &j.ApprovedBy, &j.ApprovedAt,
		&j.StartedAt, &j.FinishedAt, &risk, &j.DevicesTotal, &j.DevicesChanged,
		&j.DevicesNoChange, &j.DevicesFailed, &j.DevicesBlocked, &j.DevicesSkipped,
		&j.Error, &rev)
	if err != nil {
		return j, err
	}
	j.Kind = model.PushKind(kind)
	j.State = model.PushJobState(state)
	j.Risk = model.PushRisk(risk)
	if len(sel) > 0 {
		_ = json.Unmarshal(sel, &j.Selector)
	}
	if len(opts) > 0 {
		_ = json.Unmarshal(opts, &j.Options)
	}
	if len(vars) > 0 {
		_ = json.Unmarshal(vars, &j.Variables)
	}
	if rev < model.RedactRev {
		// Everything about the job except the words in it: a collector still has to be
		// able to run it, and a reader to see that it exists.
		j.Variables, j.Error, j.Withheld = nil, "", true
	}
	return j, nil
}

// GetPushJob returns one job.
func (s *Store) GetPushJob(ctx context.Context, tenantID, id int64) (model.PushJob, error) {
	return scanPushJob(s.pool.QueryRow(ctx,
		`SELECT `+pushJobCols+` FROM config_push_jobs
          WHERE tenant_id = $1 AND id = $2`, tenantID, id))
}

// PushJobFilter narrows a listing.
type PushJobFilter struct {
	State string
	Kind  string
	Limit int
}

// ListPushJobs returns jobs newest first.
func (s *Store) ListPushJobs(ctx context.Context, tenantID int64, f PushJobFilter) ([]model.PushJob, error) {
	if f.Limit <= 0 || f.Limit > 500 {
		f.Limit = 100
	}
	q := `SELECT ` + pushJobCols + ` FROM config_push_jobs WHERE tenant_id = $1`
	args := []any{tenantID}
	if f.State != "" {
		args = append(args, f.State)
		q += fmt.Sprintf(" AND state = $%d", len(args))
	}
	if f.Kind != "" {
		args = append(args, f.Kind)
		q += fmt.Sprintf(" AND kind = $%d", len(args))
	}
	args = append(args, f.Limit)
	q += fmt.Sprintf(" ORDER BY requested_at DESC, id DESC LIMIT $%d", len(args))

	rows, err := s.pool.Query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]model.PushJob, 0, f.Limit)
	for rows.Next() {
		j, err := scanPushJob(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, j)
	}
	return out, rows.Err()
}

// PushJobBody opens the sealed body a snippet job will send, whether it came from a
// template or was pasted inline.
func (s *Store) PushJobBody(ctx context.Context, tenantID, jobID int64, vlt *vault.Vault) (string, error) {
	var own []byte
	var tmpl *int64
	err := s.pool.QueryRow(ctx,
		`SELECT body_enc, template_id FROM config_push_jobs WHERE tenant_id = $1 AND id = $2`,
		tenantID, jobID).Scan(&own, &tmpl)
	if err != nil {
		return "", err
	}
	if len(own) > 0 {
		sec, err := vlt.Open(own)
		if err != nil {
			return "", fmt.Errorf("%w: %v", ErrNoConfigBody, err)
		}
		return sec.Token, nil
	}
	if tmpl == nil {
		// A snippet job with neither is refused by a CHECK at insert, so reaching here
		// means the template was deleted between planning and applying. Reported as the
		// absence it is rather than as an empty body, because an empty body would plan
		// as "nothing to do" and the job would quietly succeed having done nothing.
		return "", fmt.Errorf("%w: the template this job was built from has been deleted", ErrNoConfigBody)
	}
	return s.PushTemplateBody(ctx, tenantID, *tmpl, vlt)
}

type planningKey struct{}

type planning struct {
	job    int64
	worker string
}

// WithPlanning marks what is written as part of planning a job. It is then only written while
// the job is still being planned by this worker, and ErrPushClaimLost is returned otherwise. A
// server that was taken for gone would else reset what another has meanwhile planned, or
// even begun to send.
func WithPlanning(ctx context.Context, job int64, worker string) context.Context {
	return context.WithValue(ctx, planningKey{}, planning{job, worker})
}

// planner is the worker that has to have the job, or nil where it does not matter.
func planner(ctx context.Context) *string {
	if p, ok := ctx.Value(planningKey{}).(planning); ok {
		return &p.worker
	}
	return nil
}

// orLost turns having changed nothing into ErrPushClaimLost for work that depends on a claim.
func orLost(ctx context.Context, tag pgconn.CommandTag, err error) error {
	if err == nil && tag.RowsAffected() == 0 && planner(ctx) != nil {
		return ErrPushClaimLost
	}
	return err
}

// SetPushJobState moves a job, optionally recording an error. The devices in scope are
// counted here because planning is what finds them, and the page asks somebody to confirm
// "send this to N devices" before anything has finished.
func (s *Store) SetPushJobState(ctx context.Context, tenantID, id int64,
	state model.PushJobState, errText string) error {

	tag, err := s.pool.Exec(ctx, `
        UPDATE config_push_jobs
           SET state = $3,
               error = CASE WHEN $4 <> '' THEN $4 ELSE error END,
               devices_total = (SELECT count(*) FROM config_push_tasks WHERE job_id = $2),
               redact_seq = redact_seq + 1,
               redact_rev = CASE WHEN $4 <> '' THEN config_masking_rev(tenant_id, LEAST(redact_rev, $5), $6, $7) ELSE redact_rev END,
               planned_at  = CASE WHEN $3 = 'planned'  THEN now() ELSE planned_at END,
               started_at  = CASE WHEN $3 = 'applying' AND started_at IS NULL
                                  THEN now() ELSE started_at END,
               finished_at = CASE WHEN $3 IN ('applied','partial','failed','cancelled')
                                  THEN now() ELSE finished_at END,
               claimed_by  = CASE WHEN $3 IN ('planned','paused','applied','partial',
                                              'failed','cancelled')
                                  THEN NULL ELSE claimed_by END,
               claimed_at  = CASE WHEN $3 IN ('planned','paused','applied','partial',
                                              'failed','cancelled')
                                  THEN NULL ELSE claimed_at END
         WHERE tenant_id = $1 AND id = $2
           AND ($8::text IS NULL OR (state = 'planning' AND claimed_by = $8))`,
		tenantID, id, string(state), truncErr(errText),
		model.RedactRev, s.masking.rules, s.masking.since, planner(ctx))
	return orLost(ctx, tag, err)
}

// SetPushJobRisk records the worst risk found across the job's tasks.
func (s *Store) SetPushJobRisk(ctx context.Context, tenantID, id int64, risk model.PushRisk) error {
	tag, err := s.pool.Exec(ctx, `
        UPDATE config_push_jobs SET risk = $3
         WHERE tenant_id = $1 AND id = $2
           AND ($4::text IS NULL OR (state = 'planning' AND claimed_by = $4))`,
		tenantID, id, string(risk), planner(ctx))
	return orLost(ctx, tag, err)
}

// ApprovePushJob records who applied a job and moves it to applying, in one statement.
//
// Conditional on the state inside the UPDATE rather than checked first and written
// after, because the gap between those two is exactly wide enough for two
// administrators pressing apply at the same moment to both be told yes.
// The claim is taken here too, by the node that is about to run the job. Without it the
// worker loop on this same node would see an unclaimed job in the applying state on its
// next tick and start applying it a second time, concurrently -- two goroutines sending
// the same commands to the same devices, interleaved. A node that dies holding the claim
// has it released by Recover. Without a worker the job is left unclaimed, for the next
// server that applies changes to take up.
func (s *Store) ApprovePushJob(ctx context.Context, tenantID, id int64, who, worker string) error {
	tag, err := s.pool.Exec(ctx, `
        UPDATE config_push_jobs
           SET state = 'applying', approved_by = $3, approved_at = now(),
               started_at = COALESCE(started_at, now()),
               canary_passed = canary_passed OR state = 'paused',
               claimed_by = NULLIF($4, ''), claimed_at = CASE WHEN $4 <> '' THEN now() END
         WHERE tenant_id = $1 AND id = $2 AND state IN ('planned', 'paused')`,
		tenantID, id, who, worker)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrJobNotPending
	}
	return nil
}

// PushJobStanding is the state of a job, and whether it is still this worker's. The state is
// empty for a job that has been deleted.
func (s *Store) PushJobStanding(ctx context.Context, id int64, worker string) (state model.PushJobState, mine bool, err error) {
	err = s.pool.QueryRow(ctx,
		`SELECT state, claimed_by IS NOT DISTINCT FROM $2 FROM config_push_jobs WHERE id = $1`, id, worker).Scan(&state, &mine)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", false, nil
	}
	return state, mine, err
}

// ownPushJob returns the state of a job that is this worker's, and ErrPushClaimLost if it is
// not. The row stays locked until the transaction ends, so what is written in it cannot be
// overtaken by a cancellation or by another server that takes the job over.
func ownPushJob(ctx context.Context, tx pgx.Tx, id int64, worker string) (state model.PushJobState, err error) {
	err = tx.QueryRow(ctx,
		`SELECT state FROM config_push_jobs WHERE id = $1 AND claimed_by = $2 FOR NO KEY UPDATE`, id, worker).Scan(&state)
	if errors.Is(err, pgx.ErrNoRows) {
		err = ErrPushClaimLost
	}
	return state, err
}

// PausePushJob has a job wait for somebody after its canary devices. It returns false if
// somebody has let it go on already, and ErrPushClaimLost if it is not this worker's to
// pause: it may have been cancelled a moment ago, and has to stay so.
func (s *Store) PausePushJob(ctx context.Context, id int64, worker string) (paused bool, err error) {
	err = s.InTx(ctx, func(tx pgx.Tx) error {
		state, err := ownPushJob(ctx, tx, id, worker)
		if errors.Is(err, ErrPushClaimLost) {
			// Perhaps because it was paused at the first attempt, and only the answer was lost.
			e := tx.QueryRow(ctx, `SELECT state FROM config_push_jobs WHERE id = $1`, id).Scan(&state)
			if e == nil && state == model.PushJobPaused {
				paused = true
				return nil
			}
			if e != nil && !errors.Is(e, pgx.ErrNoRows) {
				return e
			}
		}
		if err != nil {
			return err
		}
		if state != model.PushJobApplying {
			return ErrPushClaimLost
		}
		tag, err := tx.Exec(ctx, `
            UPDATE config_push_jobs j
               SET state = 'paused', claimed_by = NULL, claimed_at = NULL, `+setPushTally+`
              FROM `+pushTally+`
             WHERE j.id = $1 AND NOT j.canary_passed`, id)
		paused = tag.RowsAffected() > 0
		return err
	})
	return paused && err == nil, err
}

// CancelPushJob stops a job.
//
// A job that has not started becomes cancelled. One that is applying becomes cancelled
// too, but the devices already changed stay changed -- which is why the service turns
// it into "partial" when it notices, rather than letting "cancelled" imply that nothing
// happened.
func (s *Store) CancelPushJob(ctx context.Context, tenantID, id int64) (model.PushJobState, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return "", err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	// The state BEFORE the cancellation is what the caller needs: a job cancelled while
	// it was applying has already changed devices, and the service turns that into
	// "partial" rather than letting "cancelled" imply nothing happened. Read under the
	// row lock so that the answer cannot be the work of a collector finishing the job
	// in the same moment.
	var prev string
	err = tx.QueryRow(ctx,
		`SELECT state FROM config_push_jobs WHERE tenant_id = $1 AND id = $2 FOR UPDATE`,
		tenantID, id).Scan(&prev)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrJobNotPending
	}
	if err != nil {
		return "", err
	}
	if model.PushJobState(prev).Terminal() {
		return model.PushJobState(prev), ErrJobNotPending
	}

	// Of a job that has begun, somebody still has to say what became of its devices. That is
	// the server applying it, or, if that is gone or there is none, whichever takes it up:
	// one without an end is claimed by ClaimPushJobs.
	if _, err := tx.Exec(ctx, `
        UPDATE config_push_jobs
           SET state = 'cancelled',
               finished_at = CASE WHEN state NOT IN ('applying', 'paused') THEN now() END,
               claimed_by = CASE WHEN state = 'applying' THEN claimed_by END,
               claimed_at = CASE WHEN state = 'applying' THEN claimed_at END
         WHERE tenant_id = $1 AND id = $2`, tenantID, id); err != nil {
		return "", err
	}
	// Any task still waiting is cancelled with it; the ones that already ran keep what
	// they recorded, because what was done to those devices was done.
	if _, err := tx.Exec(ctx, `
        UPDATE config_push_tasks SET state = 'cancelled', finished_at = now()
         WHERE job_id = $1 AND state IN ('pending','planned','planning')`, id); err != nil {
		return "", err
	}
	return model.PushJobState(prev), tx.Commit(ctx)
}

// ClaimPushJobs takes jobs that need work, for this collector only.
func (s *Store) ClaimPushJobs(ctx context.Context, limit int, worker string) ([]model.PushJob, error) {
	if limit <= 0 {
		limit = 4
	}
	rows, err := s.pool.Query(ctx, `
        WITH due AS (
            SELECT id FROM config_push_jobs
             WHERE claimed_by IS NULL
               AND (state IN ('planning', 'applying') OR (state = 'cancelled' AND finished_at IS NULL))
             ORDER BY requested_at
             LIMIT $1
             FOR UPDATE SKIP LOCKED
        )
        UPDATE config_push_jobs j
           SET claimed_by = $2, claimed_at = now()
          FROM due
         WHERE j.id = due.id
        RETURNING `+pushJobColsJ, limit, worker)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]model.PushJob, 0, limit)
	for rows.Next() {
		j, err := scanPushJob(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, j)
	}
	return out, rows.Err()
}

// ReleaseOwnPushClaims gives up the jobs that this worker has claimed and is not working on.
// busy are those that it is. Nothing claimed in the last minute is touched: the API claims a
// job and starts on it a moment later.
//
// A job released here is NOT resumed blindly: the service re-reads every task, and any
// task that was mid-flight is left in whatever state it reached. A push that was
// interrupted halfway is the one case where doing nothing further is right, because the
// product does not know whether the device took the change.
func (s *Store) ReleaseOwnPushClaims(ctx context.Context, worker string, busy []int64) (int64, error) {
	tag, err := s.pool.Exec(ctx, `
        UPDATE config_push_jobs
           SET claimed_by = NULL, claimed_at = NULL
         WHERE claimed_by = $1 AND id <> ALL($2) AND claimed_at < now() - interval '1 minute'`,
		worker, busy)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

// pushTally counts the devices of the job in $1, and setPushTally puts that into its row j.
const (
	pushTally = `(
            SELECT
              count(*) AS total,
              count(*) FILTER (WHERE state IN ('applied','unverified','drifted','reverted')) AS changed,
              count(*) FILTER (WHERE state = 'no_change') AS no_change,
              count(*) FILTER (WHERE state IN ('failed','stale')) AS failed,
              count(*) FILTER (WHERE state = 'blocked') AS blocked,
              count(*) FILTER (WHERE state IN ('skipped','cancelled')) AS skipped
              FROM config_push_tasks WHERE job_id = $1
          ) c`
	setPushTally = `
               devices_total     = c.total,
               devices_changed   = c.changed,
               devices_no_change = c.no_change,
               devices_failed    = c.failed,
               devices_blocked   = c.blocked,
               devices_skipped   = c.skipped`
)

// FinishPushJob writes the counts and the final state together, for a job that ends while it
// is being planned. One that has begun to change devices is ended by SettlePushJob.
func (s *Store) FinishPushJob(ctx context.Context, tenantID, id int64,
	state model.PushJobState, errText string) error {

	tag, err := s.finishPushJob(ctx, s.pool, id, state, errText, `
           AND j.tenant_id = $7
           AND ($8::text IS NULL OR (j.state = 'planning' AND j.claimed_by = $8))`, tenantID, planner(ctx))
	return orLost(ctx, tag, err)
}

func (s *Store) finishPushJob(ctx context.Context, q execer, id int64, state model.PushJobState,
	errText, where string, args ...any) (pgconn.CommandTag, error) {

	return q.Exec(ctx, `
        UPDATE config_push_jobs j
           SET state = $2,
               error = CASE WHEN $3 <> '' THEN $3 ELSE j.error END,
               redact_seq = j.redact_seq + 1,
               redact_rev = CASE WHEN $3 <> '' THEN config_masking_rev(j.tenant_id, LEAST(j.redact_rev, $4), $5, $6) ELSE j.redact_rev END,
               finished_at = COALESCE(j.finished_at, now()),
               claimed_by = NULL, claimed_at = NULL, `+setPushTally+`
          FROM `+pushTally+`
         WHERE j.id = $1`+where,
		append([]any{id, string(state), truncErr(errText),
			model.RedactRev, s.masking.rules, s.masking.since}, args...)...)
}

// ErrPushUnfinished is returned for a job that cannot be ended yet, because there are devices
// left to change.
var ErrPushUnfinished = errors.New("there are devices left to change")

// PushEnding is how a job that has begun is to be ended.
type PushEnding struct {
	// Skip is why the devices that were not begun on are left out. Without it there may be none.
	Skip string
	// Error is why the job could not go on, if that is not a matter of one device.
	Error string
	// Name decides what the job is called, from what its devices did.
	Name func(map[model.PushTaskState]int) model.PushJobState
}

// PushSettlement is what a job came to.
type PushSettlement struct {
	State  model.PushJobState
	Counts map[model.PushTaskState]int
	// Lost is how many devices were still marked as being changed, their results being lost.
	Lost int64
	// Before says that it had been ended already, and has only been counted again.
	Before bool
}

// SettlePushJob ends a job that this worker was applying, all in one transaction: whatever else
// happens to the job comes entirely before or entirely after it.
//
// A job that has been ended already is counted and named anew. That is what is left to do when
// the first answer was lost, and when a server that was taken for gone comes back with the
// result of its last device after another has ended the job.
func (s *Store) SettlePushJob(ctx context.Context, id int64, worker string, e PushEnding) (PushSettlement, error) {
	var out PushSettlement
	err := s.InTx(ctx, func(tx pgx.Tx) error {
		out = PushSettlement{}
		var state model.PushJobState
		var mine bool
		err := tx.QueryRow(ctx, `
            SELECT state, claimed_by IS NOT DISTINCT FROM $2, claimed_by IS NULL AND finished_at IS NOT NULL
              FROM config_push_jobs WHERE id = $1 FOR NO KEY UPDATE`, id, worker).Scan(&state, &mine, &out.Before)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrPushClaimLost
		}
		if err != nil {
			return err
		}
		switch {
		case out.Before && state.Terminal():
		case mine && (state == model.PushJobApplying || state == model.PushJobCancelled):
			if out.Lost, err = abandonPushTasks(ctx, tx, id, model.NoteResultLost); err != nil {
				return err
			}
			if err := leaveOutPushTasks(ctx, tx, id, state, e.Skip); err != nil {
				return err
			}
		default:
			return ErrPushClaimLost
		}
		if out.Counts, err = pushTaskStateCounts(ctx, tx, id); err != nil {
			return err
		}
		if out.Counts[model.PushTaskPlanned] > 0 {
			return ErrPushUnfinished
		}
		out.State = e.Name(out.Counts)
		_, err = s.finishPushJob(ctx, tx, id, out.State, e.Error, "")
		return err
	})
	return out, err
}

// leaveOutPushTasks ends the devices of a job that nothing was sent to and nothing will be.
func leaveOutPushTasks(ctx context.Context, tx pgx.Tx, job int64, state model.PushJobState, why string) error {
	const end = `
        UPDATE config_push_tasks
           SET state = $2, finished_at = now(), reason = $3, redact_seq = redact_seq + 1
         WHERE job_id = $1 AND state = ANY($4)`
	unplanned := []string{string(model.PushTaskPending), string(model.PushTaskPlanning)}
	if state == model.PushJobCancelled {
		_, err := tx.Exec(ctx, end, job, string(model.PushTaskCancelled), "", append(unplanned, string(model.PushTaskPlanned)))
		return err
	}
	if why != "" {
		if _, err := tx.Exec(ctx, end, job, string(model.PushTaskSkipped), why, []string{string(model.PushTaskPlanned)}); err != nil {
			return err
		}
	}
	_, err := tx.Exec(ctx, end, job, string(model.PushTaskSkipped), "nothing was ever planned for this device", unplanned)
	return err
}

// notBeingWorkedOn is the condition for removing a job. One that was cancelled still has its
// claim while a server finishes the device it was changing, and the record of that device
// would be lost with the job. It is always given up in the end: by that server, or by Recover.
const notBeingWorkedOn = `state NOT IN ('planning','applying')
           AND NOT (state = 'cancelled' AND finished_at IS NULL AND claimed_by IS NOT NULL)`

// DeletePushJob removes a job and its tasks. It returns false for one that is being worked on.
func (s *Store) DeletePushJob(ctx context.Context, tenantID, id int64) (bool, error) {
	tag, err := s.pool.Exec(ctx, `
        DELETE FROM config_push_jobs
         WHERE tenant_id = $1 AND id = $2 AND `+notBeingWorkedOn,
		tenantID, id)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() > 0, nil
}

// PrunePushJobs drops old finished jobs.
//
// A running job is never pruned, whatever its age: a job that has been applying for
// three days is a collector that died, and deleting the record would take the evidence
// of what it had already done to the estate with it.
func (s *Store) PrunePushJobs(ctx context.Context, maxAge time.Duration) (int64, error) {
	if maxAge <= 0 {
		return 0, nil
	}
	tag, err := s.pool.Exec(ctx, `
        DELETE FROM config_push_jobs
         WHERE `+notBeingWorkedOn+`
           AND COALESCE(finished_at, requested_at) < now() - $1::interval`,
		maxAge.String())
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

// --- Tasks ----------------------------------------------------------------------

// NewPushTask is a task about to be created.
type NewPushTask struct {
	JobID    int64
	TenantID int64
	DeviceID int64
	Hostname string
	Platform string
	Seq      int
}

// CreatePushTasks writes the device list for a job in one statement.
func (s *Store) CreatePushTasks(ctx context.Context, tasks []NewPushTask) error {
	if len(tasks) == 0 {
		return nil
	}
	batch := &pgx.Batch{}
	for _, t := range tasks {
		batch.Queue(`
            INSERT INTO config_push_tasks
                (job_id, tenant_id, device_id, hostname, platform, seq, state, redact_rev)
            VALUES ($1,$2,$3,$4,$5,$6,'pending',config_masking_rev($2, $7, $8, $9))`,
			t.JobID, t.TenantID, t.DeviceID, t.Hostname, t.Platform, t.Seq,
			model.RedactRev, s.masking.rules, s.masking.since)
	}
	res := s.pool.SendBatch(ctx, batch)
	defer func() { _ = res.Close() }()
	for range tasks {
		if _, err := res.Exec(); err != nil {
			return err
		}
	}
	return nil
}

// StoredPlan is a plan on its way into or out of the database, in both forms.
type StoredPlan struct {
	Sealed   []byte
	KeyID    string
	Display  model.PushPlan
	BaseHash string
}

// SavePushTaskPlan records a planned task.
func (s *Store) SavePushTaskPlan(ctx context.Context, taskID int64, state model.PushTaskState,
	strategy, confirmMode string, plan, rollback StoredPlan, reason string) error {

	planJSON, err := json.Marshal(plan.Display)
	if err != nil {
		return err
	}
	backJSON, err := json.Marshal(rollback.Display)
	if err != nil {
		return err
	}
	tag, err := s.pool.Exec(ctx, `
        UPDATE config_push_tasks t
           SET state = $2, strategy = $3, confirm_mode = $4,
               plan_enc = $5, plan_key_id = $6, plan = $7, plan_base_hash = $8,
               rollback_enc = $9, rollback_key_id = $10, rollback = $11,
               reason = $12, redact_seq = redact_seq + 1,
               redact_rev = config_masking_rev(tenant_id, LEAST(redact_rev, $15), $13, $14)
         WHERE id = $1 AND `+stillPlanned("$16"),
		taskID, string(state), strategy, confirmMode,
		nilIfEmpty(plan.Sealed), plan.KeyID, planJSON, plan.BaseHash,
		nilIfEmpty(rollback.Sealed), rollback.KeyID, backJSON, reason,
		s.masking.rules, s.masking.since, model.RedactRev, planner(ctx))
	return orLost(ctx, tag, err)
}

// stillPlanned is the condition that the job of a task, called t, is being planned by the
// worker in a parameter, if there is one.
func stillPlanned(worker string) string {
	return `(` + worker + `::text IS NULL OR EXISTS (
	           SELECT 1 FROM config_push_jobs j
	            WHERE j.id = t.job_id AND j.state = 'planning' AND j.claimed_by = ` + worker + `))`
}

// PushTaskPlanBody opens the sealed, executable plan.
func (s *Store) PushTaskPlanBody(ctx context.Context, taskID int64, vlt *vault.Vault) ([]model.PushPlanLine, error) {
	var blob []byte
	err := s.pool.QueryRow(ctx,
		`SELECT plan_enc FROM config_push_tasks WHERE id = $1`, taskID).Scan(&blob)
	if err != nil {
		return nil, err
	}
	if len(blob) == 0 {
		return nil, fmt.Errorf("%w: this task has no stored plan", ErrNoConfigBody)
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

// StartPushTask marks a device as being written to.
//
// It may be asked again when it is not known whether the first answer got lost, and so it takes a
// device that is marked already. What another server had marked is ended by AbandonedPushTasks
// before this one starts.
//
// It is also the last question before a device is touched: whether the job is still this
// server's to apply. ErrPushClaimLost says that it is not, and nothing may be sent.
func (s *Store) StartPushTask(ctx context.Context, taskID int64, worker string) error {
	return s.ofOwnJob(ctx, taskID, worker, func(tx pgx.Tx, state model.PushJobState) error {
		if state != model.PushJobApplying {
			return ErrPushClaimLost
		}
		tag, err := tx.Exec(ctx, `
            UPDATE config_push_tasks
               SET started_at = CASE WHEN state = 'applying' THEN started_at ELSE now() END, state = 'applying'
             WHERE id = $1 AND state IN ('planned', 'applying')`, taskID)
		if err == nil && tag.RowsAffected() == 0 {
			err = ErrPushClaimLost
		}
		return err
	})
}

// LeavePushTask takes back that a device was marked as being written to, when nothing was done
// to it after all. It is asked where it is not known whether the mark was made.
func (s *Store) LeavePushTask(ctx context.Context, taskID int64, worker string) error {
	return s.ofOwnJob(ctx, taskID, worker, func(tx pgx.Tx, state model.PushJobState) error {
		to, finished := model.PushTaskPlanned, false
		if state == model.PushJobCancelled {
			to, finished = model.PushTaskCancelled, true
		}
		_, err := tx.Exec(ctx, `
            UPDATE config_push_tasks SET state = $2, started_at = NULL, finished_at = CASE WHEN $3 THEN now() END
             WHERE id = $1 AND state = 'applying'`, taskID, string(to), finished)
		return err
	})
}

// ofOwnJob does something to a device while its job is this worker's, see ownPushJob.
func (s *Store) ofOwnJob(ctx context.Context, taskID int64, worker string, do func(pgx.Tx, model.PushJobState) error) error {
	return s.InTx(ctx, func(tx pgx.Tx) error {
		var job int64
		err := tx.QueryRow(ctx, `SELECT job_id FROM config_push_tasks WHERE id = $1`, taskID).Scan(&job)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrPushClaimLost
		}
		if err != nil {
			return err
		}
		state, err := ownPushJob(ctx, tx, job, worker)
		if err != nil {
			return err
		}
		return do(tx, state)
	})
}

// ErrPushClaimLost is returned to a server that has been taken for gone, or whose job has been
// cancelled in the meantime.
var ErrPushClaimLost = errors.New("this server no longer has the change to apply")

// AbandonedPushTasks ends what a server that is gone had begun, and returns how many devices
// that is. What was sent to them is not known. The job has to be this worker's: what another is
// in the middle of is not abandoned.
func (s *Store) AbandonedPushTasks(ctx context.Context, jobID int64, worker, reason string) (n int64, err error) {
	err = s.InTx(ctx, func(tx pgx.Tx) error {
		if _, err := ownPushJob(ctx, tx, jobID, worker); err != nil {
			return err
		}
		n, err = abandonPushTasks(ctx, tx, jobID, reason)
		return err
	})
	return n, err
}

func abandonPushTasks(ctx context.Context, tx pgx.Tx, jobID int64, reason string) (int64, error) {
	ver, err := json.Marshal(model.PushVerification{Reason: reason})
	if err != nil {
		return 0, err
	}
	tag, err := tx.Exec(ctx, `
        UPDATE config_push_tasks SET state = 'unverified', finished_at = now(), reason = $2,
               verification = $3, redact_seq = redact_seq + 1
         WHERE job_id = $1 AND state = 'applying'`, jobID, reason, ver)
	return tag.RowsAffected(), err
}

// PushTaskResult is everything one device's attempt produced.
type PushTaskResult struct {
	TaskID        int64
	State         model.PushTaskState
	PreVersionID  *int64
	PostVersionID *int64
	Verification  model.PushVerification
	Transcript    string
	Rollback      *StoredPlan
	ArmedAt       *time.Time
	ConfirmedAt   *time.Time
	Error         string
	Reason        string
}

// FinishPushTask records the outcome.
//
// Of a change that was sent it is recorded for as long as nothing else is known about the
// device. The server that sent it may have been taken for gone in the meantime, and its device
// for one that nobody can say anything about: what it found out is better than that. It is
// never written over what another server did.
func (s *Store) FinishPushTask(ctx context.Context, r PushTaskResult) error {
	ver, err := json.Marshal(r.Verification)
	if err != nil {
		return err
	}
	tr := storable(r.Transcript, model.MaxTranscriptBytes)

	return s.InTx(ctx, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
        UPDATE config_push_tasks t
           SET state = $2, finished_at = now(),
               pre_version_id = COALESCE($3, pre_version_id),
               post_version_id = COALESCE($4, post_version_id),
               verification = $5, transcript = $6,
               confirm_armed_at = $7, confirmed_at = $8,
               error = $9, reason = $10, redact_seq = redact_seq + 1,
               redact_rev = config_masking_rev(tenant_id, LEAST(redact_rev, $13), $11, $12)
         WHERE id = $1 AND `+stillPlanned("$14")+`
           AND ($14::text IS NOT NULL OR t.state IN ('applying', 'unverified', $2))`,
			r.TaskID, string(r.State), r.PreVersionID, r.PostVersionID, ver, tr,
			r.ArmedAt, r.ConfirmedAt, truncErr(r.Error), storable(r.Reason, len(r.Reason)),
			s.masking.rules, s.masking.since, model.RedactRev, planner(ctx))
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrPushClaimLost
		}
		if r.Rollback == nil {
			return nil
		}
		// The rollback is rewritten here when the push produced an exact one -- derived
		// from the configuration captured before the change against the one captured after,
		// which is two facts rather than a prediction. Left alone when it did not.
		backJSON, err := json.Marshal(r.Rollback.Display)
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `
            UPDATE config_push_tasks
               SET rollback_enc = $2, rollback_key_id = $3, rollback = $4,
                   redact_seq = redact_seq + 1,
                   redact_rev = config_masking_rev(tenant_id, LEAST(redact_rev, $7), $5, $6)
             WHERE id = $1`,
			r.TaskID, nilIfEmpty(r.Rollback.Sealed), r.Rollback.KeyID, backJSON,
			s.masking.rules, s.masking.since, model.RedactRev)
		return err
	})
}

const pushTaskCols = `id, job_id, tenant_id, device_id, hostname, platform, seq, state,
    strategy, confirm_mode, plan, plan_base_hash, rollback, pre_version_id,
    post_version_id, verification, transcript, confirm_armed_at, confirmed_at,
    started_at, finished_at, error, reason, redact_rev`

func scanPushTask(row pgx.Row) (model.PushTask, error) {
	var t model.PushTask
	var state string
	var plan, back, ver []byte
	var devID *int64
	var rev int
	err := row.Scan(&t.ID, &t.JobID, &t.TenantID, &devID, &t.Hostname, &t.Platform,
		&t.Seq, &state, &t.Plan.Strategy, &t.ConfirmMode, &plan, &t.Plan.BaseHash,
		&back, &t.PreVersionID, &t.PostVersionID, &ver, &t.Transcript,
		&t.ConfirmArmedAt, &t.ConfirmedAt, &t.StartedAt, &t.FinishedAt,
		&t.Error, &t.Reason, &rev)
	if err != nil {
		return t, err
	}
	t.State = model.PushTaskState(state)
	if devID != nil {
		t.DeviceID = *devID
	}
	strategy, baseHash := t.Plan.Strategy, t.Plan.BaseHash
	if len(plan) > 0 {
		_ = json.Unmarshal(plan, &t.Plan)
	}
	// The columns win over whatever the JSON happens to hold: the strategy and the base
	// hash are decisions the product recorded, and the JSON is a rendering of a plan.
	// They should agree, and where they do not, the column is the one that was written
	// deliberately.
	t.Plan.Strategy, t.Plan.BaseHash = strategy, baseHash
	if len(back) > 0 {
		_ = json.Unmarshal(back, &t.Rollback)
	}
	if len(ver) > 0 {
		_ = json.Unmarshal(ver, &t.Verification)
	}
	if rev < model.RedactRev {
		withholdTask(&t)
	}
	return t, nil
}

// withholdTask takes out of a task every field that can hold a line of configuration.
//
// The counts, the risk, the strategy and the hash stay. They are what a collector needs
// to apply an approved plan, whose commands it takes from the sealed copy, and what a
// reader needs to see that the task exists and how it went.
func withholdTask(t *model.PushTask) {
	for _, p := range []*model.PushPlan{&t.Plan, &t.Rollback} {
		p.Lines, p.Refusals = nil, nil
	}
	t.Verification.Residual = nil
	t.Transcript, t.Error, t.Reason = "", "", ""
	t.Withheld = true
}

// ListPushTasks returns a job's devices in order.
func (s *Store) ListPushTasks(ctx context.Context, tenantID, jobID int64) ([]model.PushTask, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT `+pushTaskCols+` FROM config_push_tasks
          WHERE tenant_id = $1 AND job_id = $2 ORDER BY seq`, tenantID, jobID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]model.PushTask, 0, 32)
	for rows.Next() {
		t, err := scanPushTask(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// GetPushTask returns one task.
func (s *Store) GetPushTask(ctx context.Context, tenantID, id int64) (model.PushTask, error) {
	return scanPushTask(s.pool.QueryRow(ctx,
		`SELECT `+pushTaskCols+` FROM config_push_tasks
          WHERE tenant_id = $1 AND id = $2`, tenantID, id))
}

// PendingPushTasks returns the tasks of a job that still have to be sent, in order.
func (s *Store) PendingPushTasks(ctx context.Context, jobID int64) ([]model.PushTask, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT `+pushTaskCols+` FROM config_push_tasks
          WHERE job_id = $1 AND state = 'planned' ORDER BY seq`, jobID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]model.PushTask, 0, 32)
	for rows.Next() {
		t, err := scanPushTask(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// PushCanary says how many devices of a job have been changed, and whether somebody has looked
// at them and let the job go on: it does not pause again after that. A device that is still
// marked as being changed counts, for its result was lost and it may well have been.
func (s *Store) PushCanary(ctx context.Context, jobID int64) (changed int, passed bool, err error) {
	err = s.pool.QueryRow(ctx, `
        SELECT (SELECT count(*) FROM config_push_tasks t
                 WHERE t.job_id = j.id AND t.state IN ('applying','applied','unverified','drifted','reverted')),
               j.canary_passed
          FROM config_push_jobs j WHERE j.id = $1`, jobID).Scan(&changed, &passed)
	if errors.Is(err, pgx.ErrNoRows) {
		err = ErrPushClaimLost
	}
	return changed, passed, err
}

// PushTaskStateCounts is a job's tally, for deciding its final state.
func (s *Store) PushTaskStateCounts(ctx context.Context, jobID int64) (map[model.PushTaskState]int, error) {
	return pushTaskStateCounts(ctx, s.pool, jobID)
}

func pushTaskStateCounts(ctx context.Context, q interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}, jobID int64) (map[model.PushTaskState]int, error) {
	rows, err := q.Query(ctx,
		`SELECT state, count(*) FROM config_push_tasks WHERE job_id = $1 GROUP BY state`, jobID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[model.PushTaskState]int{}
	for rows.Next() {
		var st string
		var n int
		if err := rows.Scan(&st, &n); err != nil {
			return nil, err
		}
		out[model.PushTaskState(st)] = n
	}
	return out, rows.Err()
}

// ArmedPushTasks lists devices sitting with a revert timer running and no confirmation.
//
// This is the query behind the one banner in the product that reports on the product
// itself. A collector that stopped between arming a timer and confirming it has left
// devices that are about to put their own configurations back, and no other screen
// would ever mention it: the job looks like it is still applying, the devices look
// fine, and in four minutes they change underneath everybody.
// A tenant of 0 means all of them.
func (s *Store) ArmedPushTasks(ctx context.Context, tenantID int64) ([]model.PushTask, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT `+pushTaskCols+` FROM config_push_tasks
          WHERE $1::bigint IN (0, tenant_id) AND confirm_armed_at IS NOT NULL AND confirmed_at IS NULL
          ORDER BY confirm_armed_at`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]model.PushTask, 0, 8)
	for rows.Next() {
		t, err := scanPushTask(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// PushSummary is the estate-level position for the overview.
type PushSummary struct {
	Templates int `json:"templates"`
	Pending   int `json:"pending"`
	Running   int `json:"running"`
	Armed     int `json:"armed"`
	Last24h   int `json:"last_24h"`
	Failed24h int `json:"failed_24h"`
}

// PushOverview counts what matters on one round trip.
func (s *Store) PushOverview(ctx context.Context, tenantID int64) (PushSummary, error) {
	var o PushSummary
	err := s.pool.QueryRow(ctx, `
        SELECT
          (SELECT count(*) FROM config_templates WHERE tenant_id = $1),
          (SELECT count(*) FROM config_push_jobs WHERE tenant_id = $1
            AND state IN ('planned','paused')),
          (SELECT count(*) FROM config_push_jobs WHERE tenant_id = $1
            AND state IN ('planning','applying')),
          (SELECT count(*) FROM config_push_tasks WHERE tenant_id = $1
            AND confirm_armed_at IS NOT NULL AND confirmed_at IS NULL),
          (SELECT count(*) FROM config_push_jobs WHERE tenant_id = $1
            AND requested_at > now() - interval '24 hours'),
          (SELECT count(*) FROM config_push_jobs WHERE tenant_id = $1
            AND requested_at > now() - interval '24 hours'
            AND state IN ('failed','partial'))`, tenantID).
		Scan(&o.Templates, &o.Pending, &o.Running, &o.Armed, &o.Last24h, &o.Failed24h)
	return o, err
}

// --- Small helpers --------------------------------------------------------------

func nilIfEmpty(b []byte) []byte {
	if len(b) == 0 {
		return nil
	}
	return b
}

func truncErr(s string) string {
	if len(s) > model.MaxBackupErrLen {
		return storable(s, model.MaxBackupErrLen) + "…"
	}
	return storable(s, len(s))
}

// storable is what the database takes of a text from a device, up to a number of bytes. It
// refuses a whole row for one byte that is not UTF-8, which is what is left of a character
// that was cut in two, and the row is the only record of what was done to the device.
func storable(s string, most int) string {
	return strings.ToValidUTF8(strings.ReplaceAll(s[:min(most, len(s))], "\x00", ""), "")
}

// PushDeviceFacts is what a template's placeholders are filled in from.
//
// Its own query rather than ConfigTarget's, because that struct exists to open an SSH
// session and this one exists to substitute text, and widening the first to serve the
// second would have every backup read two columns it has no use for.
type PushDeviceFacts struct {
	DeviceID int64
	Hostname string
	MgmtIP   string
	Platform string
	Site     string
	Role     string
}

// PushDeviceFactsFor reads the device fields a template may refer to.
func (s *Store) PushDeviceFactsFor(ctx context.Context, tenantID, deviceID int64) (PushDeviceFacts, error) {
	var f PushDeviceFacts
	err := s.pool.QueryRow(ctx, `
        SELECT d.id, d.hostname, host(d.mgmt_ip), d.platform,
               COALESCE(s.name, ''), d.role
          FROM devices d
          LEFT JOIN sites s ON s.id = d.site_id
         WHERE d.id = $1 AND d.tenant_id = $2`, deviceID, tenantID).
		Scan(&f.DeviceID, &f.Hostname, &f.MgmtIP, &f.Platform, &f.Site, &f.Role)
	if errors.Is(err, pgx.ErrNoRows) {
		return f, ErrNotFound
	}
	return f, err
}
