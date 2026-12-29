package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/pratapdalai/vantage-nms/internal/model"
)

// Compliance policies, the verdicts reached under them, and the exceptions granted.
//
// Two properties of this file are deliberate and easy to undo by accident.
//
// A result is written WITHOUT configuration text. The engine hands back citations that
// carry the line it matched; storedFinding below keeps the line number and drops the
// line. The text is put back when a result is read, from the single stored rendering,
// by HydrateEvidence. The schema refuses anything else -- see 0018 -- so this is not a
// convention a later change can quietly stop following.
//
// A sweep's writes are IDEMPOTENT and CONDITIONAL. Results are upserted on (policy,
// device), snapshots on (policy, day), and nothing depends on a sweep having run exactly
// once. And a verdict is written only while the policy is still the one it was reached
// under: a sweep takes minutes on a large estate, a policy can be corrected or switched
// off in any of them, and a verdict on rules that no longer exist is not a late answer
// but a wrong one.
//
// On top of that, one collector at a time evaluates a policy -- see
// WithCompliancePolicyLock. That is for economy and not for correctness: it stops two of
// them doing the same work and meeting in the same rows in different orders.

// ---------------------------------------------------------------------------
// Policies
// ---------------------------------------------------------------------------

const compliancePolicyColumns = `
	p.id, p.tenant_id, p.name, p.standard, p.description, p.severity, p.kind,
	p.selector, p.rules, p.enabled, p.channel_id, COALESCE(c.name, ''),
	p.revision, p.evaluate_requested_at, p.awaiting, p.swept_at, p.created_at, p.updated_at, p.created_by`

func scanCompliancePolicy(row pgx.Row) (model.CompliancePolicy, error) {
	var (
		p          model.CompliancePolicy
		sel, rules []byte
	)
	err := row.Scan(&p.ID, &p.TenantID, &p.Name, &p.Standard, &p.Description, &p.Severity, &p.Kind,
		&sel, &rules, &p.Enabled, &p.ChannelID, &p.ChannelName,
		&p.Revision, &p.EvaluateRequestedAt, &p.Awaiting, &p.SweptAt, &p.CreatedAt, &p.UpdatedAt, &p.CreatedBy)
	if err != nil {
		return p, err
	}
	// Neither of these is allowed to fail quietly. An unreadable selector that fell
	// back to empty would widen a scoped policy to the whole estate, and unreadable
	// rules that fell back to none would report every device in scope as compliant.
	if err := json.Unmarshal(sel, &p.Selector); err != nil {
		return p, fmt.Errorf("policy %d has an unreadable selector: %w", p.ID, err)
	}
	if err := json.Unmarshal(rules, &p.Rules); err != nil {
		return p, fmt.Errorf("policy %d has unreadable rules: %w", p.ID, err)
	}
	return p, nil
}

// ListCompliancePolicies returns every policy with its current posture.
func (s *Store) ListCompliancePolicies(ctx context.Context, tenantID int64) ([]model.CompliancePolicy, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT `+compliancePolicyColumns+`
		  FROM compliance_policies p
		  LEFT JOIN notify_channels c ON c.id = p.channel_id
		 WHERE p.tenant_id = $1
		 ORDER BY lower(p.name)`, tenantID)
	if err != nil {
		return nil, fmt.Errorf("list compliance policies: %w", err)
	}
	defer rows.Close()

	var out []model.CompliancePolicy
	for rows.Next() {
		p, err := scanCompliancePolicy(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	postures, err := s.CompliancePostures(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	for i := range out {
		if ps, ok := postures[out[i].ID]; ok {
			ps := ps
			out[i].Posture = &ps
		}
	}
	return out, nil
}

// GetCompliancePolicy returns one policy with its posture.
func (s *Store) GetCompliancePolicy(ctx context.Context, tenantID, id int64) (model.CompliancePolicy, error) {
	p, err := compliancePolicyRow(ctx, s.pool, tenantID, id)
	if err != nil {
		return p, err
	}
	ps, err := s.compliancePosture(ctx, tenantID, id)
	if err != nil {
		return p, err
	}
	if ps.InScope() > 0 {
		p.Posture = &ps
	}
	return p, nil
}

func compliancePolicyRow(ctx context.Context, q rowQuerier, tenantID, id int64) (model.CompliancePolicy, error) {
	p, err := scanCompliancePolicy(q.QueryRow(ctx, `
		SELECT `+compliancePolicyColumns+`
		  FROM compliance_policies p
		  LEFT JOIN notify_channels c ON c.id = p.channel_id
		 WHERE p.tenant_id = $1 AND p.id = $2`, tenantID, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return p, ErrNotFound
	}
	if err != nil {
		return p, fmt.Errorf("get compliance policy: %w", err)
	}
	return p, nil
}

// EnabledCompliancePolicies returns the policies a sweep evaluates.
func (s *Store) EnabledCompliancePolicies(ctx context.Context, tenantID int64) ([]model.CompliancePolicy, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT `+compliancePolicyColumns+`
		  FROM compliance_policies p
		  LEFT JOIN notify_channels c ON c.id = p.channel_id
		 WHERE p.tenant_id = $1 AND p.enabled
		 ORDER BY p.id`, tenantID)
	if err != nil {
		return nil, fmt.Errorf("list enabled compliance policies: %w", err)
	}
	defer rows.Close()

	var out []model.CompliancePolicy
	for rows.Next() {
		p, err := scanCompliancePolicy(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// SaveCompliancePolicy inserts or updates a policy.
//
// On update the revision is bumped, and an evaluation requested, only when the edit
// changed what the policy CHECKS -- its rules, its scope, which configuration it reads,
// or whether it runs at all. Renaming a policy or rewording its description leaves both
// alone. That comparison is made by the database against the row as it stands, in the
// same statement as the write, because made in Go it would be a read followed by a
// write with a second editor free to land between them.
//
// p.UpdatedAt, when set, is the stamp the caller read the policy at, and the update goes
// ahead only if the row still carries it; otherwise it is ErrConflict and nothing is
// written. The caller has decided what this person may do by comparing the edit with the
// policy it read. If that policy has since been changed -- a credential withdrawn from it,
// say -- the decision was about something that no longer exists.
//
// audit describes what was saved, and is written in the same transaction. A policy that
// checks for a new credential answers a question about a secret, and must not be able to
// do that unrecorded.
func (s *Store) SaveCompliancePolicy(ctx context.Context, p model.CompliancePolicy,
	actor string, audit func(model.CompliancePolicy) *AuditEntry) (model.CompliancePolicy, error) {

	sel, err := json.Marshal(p.Selector)
	if err != nil {
		return p, fmt.Errorf("encode selector: %w", err)
	}
	// Warnings are derived on read and must never reach the row. Normalise clears them,
	// and they are cleared again here because this is the last place that can.
	rules := make([]model.ComplianceRule, len(p.Rules))
	copy(rules, p.Rules)
	for i := range rules {
		rules[i].Warnings = nil
		rules[i].Candidates = 0
	}
	rulesJSON, err := json.Marshal(rules)
	if err != nil {
		return p, fmt.Errorf("encode rules: %w", err)
	}

	var seen *time.Time
	if !p.UpdatedAt.IsZero() {
		seen = &p.UpdatedAt
	}

	var id int64
	err = s.inAudited(ctx, func(tx pgx.Tx) (*AuditEntry, error) {
		var err error
		if id, err = writeCompliancePolicy(ctx, tx, p, sel, rulesJSON, actor, seen); err != nil {
			return nil, err
		}
		saved, err := compliancePolicyRow(ctx, tx, p.TenantID, id)
		if err != nil || audit == nil {
			return nil, err
		}
		return audit(saved), nil
	})
	if err != nil {
		return p, err
	}
	return s.GetCompliancePolicy(ctx, p.TenantID, id)
}

func writeCompliancePolicy(ctx context.Context, tx pgx.Tx, p model.CompliancePolicy,
	sel, rulesJSON []byte, actor string, seen *time.Time) (int64, error) {

	var id int64
	if p.ID == 0 {
		err := tx.QueryRow(ctx, `
			INSERT INTO compliance_policies
			       (tenant_id, name, standard, description, severity, kind,
			        selector, rules, enabled, channel_id, created_by,
			        evaluate_requested_at, evaluate_reason)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11,
			        CASE WHEN $9 THEN now() END, 'policy')
			RETURNING id`,
			p.TenantID, p.Name, p.Standard, p.Description, p.Severity, p.Kind,
			sel, rulesJSON, p.Enabled, p.ChannelID, actor).Scan(&id)
		if err != nil {
			return 0, fmt.Errorf("insert compliance policy: %w", err)
		}
		return id, nil
	}

	// clock_timestamp and not now(): now() is when the transaction began, and one that
	// waited here for another editor to commit would stamp a time earlier than theirs.
	err := tx.QueryRow(ctx, `
		UPDATE compliance_policies SET
		       name = $3, standard = $4, description = $5, severity = $6, kind = $7,
		       selector = $8, rules = $9, enabled = $10, channel_id = $11,
		       updated_at = clock_timestamp(),
		       revision = revision + CASE
		           WHEN rules IS DISTINCT FROM $9::jsonb
		             OR selector IS DISTINCT FROM $8::jsonb
		             OR kind IS DISTINCT FROM $7 THEN 1 ELSE 0 END,
		       evaluate_requested_at = CASE
		           WHEN NOT $10 THEN NULL
		           WHEN rules IS DISTINCT FROM $9::jsonb
		             OR selector IS DISTINCT FROM $8::jsonb
		             OR kind IS DISTINCT FROM $7
		             OR NOT enabled THEN clock_timestamp()
		           ELSE evaluate_requested_at END,
		       evaluate_reason = CASE WHEN evaluate_requested_at IS NULL THEN 'policy'
		                              ELSE evaluate_reason END,
		       swept_revision = CASE WHEN $10 THEN swept_revision ELSE 0 END,
		       awaiting = CASE WHEN $10 THEN awaiting ELSE 0 END
		 WHERE tenant_id = $1 AND id = $2
		   AND ($12::timestamptz IS NULL OR updated_at = $12)
		RETURNING id`,
		p.TenantID, p.ID, p.Name, p.Standard, p.Description, p.Severity, p.Kind,
		sel, rulesJSON, p.Enabled, p.ChannelID, seen).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		// Gone, or changed under the caller. They want different answers.
		if _, err := compliancePolicyRow(ctx, tx, p.TenantID, p.ID); err != nil {
			return 0, err
		}
		return 0, ErrConflict
	}
	if err != nil {
		return 0, fmt.Errorf("update compliance policy: %w", err)
	}
	return id, nil
}

// DeleteCompliancePolicy removes a policy, its results, its history and its waivers.
//
// The waivers go with it, which is a loss of an exception register and is accepted for
// one reason: the audit log holds every grant, with its reason and its term, and
// outlives the policy. That is true only because a waiver cannot be granted without its
// audit row, and this deletion cannot happen without its own. Keeping orphaned waivers instead would leave exceptions to a
// control that no longer exists, visible in a list and attached to nothing.
func (s *Store) DeleteCompliancePolicy(ctx context.Context, tenantID, id int64, audit *AuditEntry) error {
	return s.inAudited(ctx, func(tx pgx.Tx) (*AuditEntry, error) {
		tag, err := tx.Exec(ctx,
			`DELETE FROM compliance_policies WHERE tenant_id = $1 AND id = $2`, tenantID, id)
		if err != nil {
			return nil, fmt.Errorf("delete compliance policy: %w", err)
		}
		if tag.RowsAffected() == 0 {
			return nil, ErrNotFound
		}
		return audit, nil
	})
}

// RequestComplianceEvaluation asks the sweep to evaluate a policy now.
func (s *Store) RequestComplianceEvaluation(ctx context.Context, tenantID, id int64) error {
	tag, err := s.pool.Exec(ctx, `
		UPDATE compliance_policies SET evaluate_requested_at = now(), evaluate_reason = 'manual'
		 WHERE tenant_id = $1 AND id = $2`, tenantID, id)
	if err != nil {
		return fmt.Errorf("request compliance evaluation: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// MarkComplianceSwept records that every device a policy covers has been gone over, and
// that a request for that has been served. It reports false, and changes nothing, if the
// policy is no longer the one that was evaluated.
//
// Only the request the sweep SAW is cleared. A policy whose evaluation was asked for
// again while the sweep was running has a newer timestamp, and clearing that would
// discard an answer somebody is waiting for.
func (s *Store) MarkComplianceSwept(ctx context.Context, p model.CompliancePolicy, at time.Time) (bool, error) {
	tag, err := s.pool.Exec(ctx, `
		UPDATE compliance_policies
		   SET swept_at = $3, swept_revision = revision, awaiting = 0,
		       evaluate_requested_at = CASE WHEN evaluate_requested_at <= $4 THEN NULL
		                                    ELSE evaluate_requested_at END
		 WHERE id = $1 AND revision = $2 AND enabled`,
		p.ID, p.Revision, at, p.EvaluateRequestedAt)
	if err != nil {
		return false, fmt.Errorf("mark compliance policy swept: %w", err)
	}
	return tag.RowsAffected() > 0, nil
}

// SetComplianceAwaiting records how many devices a policy covers and has no verdict for.
// A sweep keeps it as it goes, so that whatever stops the sweep, what is left is known.
func (s *Store) SetComplianceAwaiting(ctx context.Context, p model.CompliancePolicy, n int) error {
	_, err := s.pool.Exec(ctx, `
		UPDATE compliance_policies SET awaiting = $3
		 WHERE id = $1 AND revision = $2 AND enabled AND awaiting <> $3`, p.ID, p.Revision, n)
	if err != nil {
		return fmt.Errorf("record devices awaiting a verdict: %w", err)
	}
	return nil
}

// WithCompliancePolicyLock runs fn while holding one policy's evaluation lock, and
// reports whether it ran. With wait it queues behind whoever has the lock; without, it
// gives up at once, because whoever has it is doing the same work.
//
// An advisory lock on a connection of its own, so a collector that dies lets go of it by
// dying. Nothing about a verdict's correctness rests on it: every write it covers is
// conditional as well.
func (s *Store) WithCompliancePolicyLock(ctx context.Context, policyID int64, wait bool, fn func() error) (bool, error) {
	conn, err := s.pool.Acquire(ctx)
	if err != nil {
		return false, err
	}
	defer conn.Release()

	const key = `hashtextextended('compliance-policy:' || $1::bigint, 0)`
	got := true
	if wait {
		_, err = conn.Exec(ctx, `SELECT pg_advisory_lock(`+key+`)`, policyID)
	} else {
		err = conn.QueryRow(ctx, `SELECT pg_try_advisory_lock(`+key+`)`, policyID).Scan(&got)
	}
	if err != nil {
		return false, fmt.Errorf("lock compliance policy: %w", err)
	}
	if !got {
		return false, nil
	}
	defer func() {
		uctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if _, err := conn.Exec(uctx, `SELECT pg_advisory_unlock(`+key+`)`, policyID); err != nil {
			// The lock belongs to the session, so ending the session is the other way to
			// let go. Handed back to the pool still holding it, this connection would
			// keep the policy from being evaluated for as long as it lived.
			_ = conn.Conn().Close(uctx)
		}
	}()
	return true, fn()
}

// CompliancePolicyNow reads one policy as it stands, without its posture.
func (s *Store) CompliancePolicyNow(ctx context.Context, tenantID, id int64) (model.CompliancePolicy, error) {
	return compliancePolicyRow(ctx, s.pool, tenantID, id)
}

// ComplianceRequestsPending reports whether any policy is waiting to be evaluated, and
// why. One a person asked for outranks one an edit made necessary: one sweep serves both,
// and it is the person who will look in the log for it.
func (s *Store) ComplianceRequestsPending(ctx context.Context, tenantID int64) (bool, model.ComplianceTrigger, error) {
	var n, asked int
	err := s.pool.QueryRow(ctx, `
		SELECT count(*), count(*) FILTER (WHERE evaluate_reason = 'manual')
		  FROM compliance_policies
		 WHERE tenant_id = $1 AND enabled AND evaluate_requested_at IS NOT NULL`,
		tenantID).Scan(&n, &asked)
	if asked > 0 {
		return true, model.ComplianceManual, err
	}
	return n > 0, model.ComplianceOnSave, err
}

// ---------------------------------------------------------------------------
// Posture
// ---------------------------------------------------------------------------

// CompliancePostures counts devices by verdict for every policy in a tenant that covers
// any device.
func (s *Store) CompliancePostures(ctx context.Context, tenantID int64) (map[int64]model.CompliancePosture, error) {
	return s.compliancePostures(ctx, tenantID, nil)
}

func (s *Store) compliancePosture(ctx context.Context, tenantID, policyID int64) (model.CompliancePosture, error) {
	all, err := s.compliancePostures(ctx, tenantID, &policyID)
	return all[policyID], err
}

// It starts from the policies and not from the results. A policy whose first evaluation has
// not written anything yet has no results to be found by, and it is the one whose devices
// most need counting: left out, five thousand devices nobody has judged are no devices.
func (s *Store) compliancePostures(ctx context.Context, tenantID int64, policyID *int64) (map[int64]model.CompliancePosture, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT p.id, COALESCE(r.verdict, ''), count(r.device_id),
		       GREATEST(max(r.evaluated_at), p.swept_at), p.awaiting, p.swept_revision <> p.revision
		  FROM compliance_policies p
		  LEFT JOIN compliance_results r ON r.policy_id = p.id
		 WHERE p.tenant_id = $1 AND ($2::bigint IS NULL OR p.id = $2)
		 GROUP BY p.id, r.verdict`, tenantID, policyID)
	if err != nil {
		return nil, fmt.Errorf("compliance postures: %w", err)
	}
	defer rows.Close()

	out := map[int64]model.CompliancePosture{}
	for rows.Next() {
		var (
			id      int64
			verdict model.ComplianceVerdict
			n       int
			at      *time.Time
			pending int
			old     bool
		)
		if err := rows.Scan(&id, &verdict, &n, &at, &pending, &old); err != nil {
			return nil, err
		}
		if n == 0 && pending == 0 {
			continue // covers nothing, or has not been looked at
		}
		ps := out[id]
		ps.Pending, ps.Superseded = pending, old
		addVerdictCount(&ps, verdict, n)
		if at != nil && at.After(ps.EvaluatedAt) {
			ps.EvaluatedAt = *at
		}
		out[id] = ps
	}
	return out, rows.Err()
}

func addVerdictCount(ps *model.CompliancePosture, v model.ComplianceVerdict, n int) {
	switch v {
	case model.CompliancePass:
		ps.Pass += n
	case model.ComplianceFail:
		ps.Fail += n
	case model.ComplianceWaived:
		ps.Waived += n
	case model.ComplianceNotApplicable:
		ps.NotApplicable += n
	case model.ComplianceUnknown:
		ps.Unknown += n
	case model.ComplianceError:
		ps.Errored += n
	}
}

// ComplianceDeviceCounts answers the question a posture cannot: how many DEVICES are in
// violation of something, as opposed to how many verdicts are.
//
// A posture summed across policies counts device-policy pairs. One switch that violates
// six policies is six of those, and a figure that says "six violations" when the work is
// "fix one switch" overstates the job by the number of policies somebody happened to
// write. Both figures are served, each under its own name.
type ComplianceDeviceCounts struct {
	// Assessed is devices with at least one verdict that was actually reached.
	Assessed int `json:"assessed"`
	// Violating is devices failing at least one policy.
	Violating int `json:"violating"`
	// Unassessed is devices in the scope of at least one policy and assessed by none.
	Unassessed int `json:"unassessed"`
}

// ComplianceDeviceCounts counts devices by their worst position across every policy.
func (s *Store) ComplianceDeviceCounts(ctx context.Context, tenantID int64) (ComplianceDeviceCounts, error) {
	var c ComplianceDeviceCounts
	err := s.pool.QueryRow(ctx, `
		SELECT count(*) FILTER (WHERE assessed),
		       count(*) FILTER (WHERE violating),
		       count(*) FILTER (WHERE NOT assessed AND gap)
		  FROM (SELECT bool_or(verdict IN ('pass', 'fail', 'waived')) AS assessed,
		               bool_or(verdict = 'fail')                      AS violating,
		               bool_or(verdict IN ('unknown', 'error'))       AS gap
		          FROM compliance_results r
		         WHERE r.tenant_id = $1
		           AND EXISTS (SELECT 1 FROM compliance_policies p WHERE p.id = r.policy_id AND p.enabled)
		         GROUP BY device_id) d`, tenantID).Scan(&c.Assessed, &c.Violating, &c.Unassessed)
	if err != nil {
		return c, fmt.Errorf("compliance device counts: %w", err)
	}
	return c, nil
}

// ---------------------------------------------------------------------------
// What a sweep reads
// ---------------------------------------------------------------------------

// LatestConfig identifies the newest stored configuration of one kind for a device.
type LatestConfig struct {
	VersionID   int64
	ContentHash string
	CapturedAt  time.Time

	// ReadAt is when the device was last known to have this configuration: the last
	// capture that succeeded, which is later than CapturedAt whenever nothing had changed.
	ReadAt time.Time
	// Every is how often the device is meant to be captured, zero if nobody has said.
	Every time.Duration
}

// LatestConfigs returns the newest version of one kind for every device that has one.
//
// Metadata only, and that is the point: a sweep decides from the hash whether a verdict
// is still current, and reads the text -- which is the expensive part -- only for the
// devices where it is not.
func (s *Store) LatestConfigs(ctx context.Context, tenantID int64, kind model.ConfigKind) (map[int64]LatestConfig, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT v.device_id, v.id, v.content_hash, v.captured_at,
		       GREATEST(v.captured_at, CASE WHEN $2 = 'startup' THEN s.startup_ok_at ELSE s.last_ok_at END),
		       COALESCE(s.interval_sec, 0)
		  FROM (SELECT DISTINCT ON (device_id) device_id, id, content_hash, captured_at
		          FROM config_versions
		         WHERE tenant_id = $1 AND kind = $2
		         ORDER BY device_id, version_no DESC) v
		  LEFT JOIN config_state s ON s.device_id = v.device_id`, tenantID, kind)
	if err != nil {
		return nil, fmt.Errorf("latest configurations: %w", err)
	}
	defer rows.Close()

	out := map[int64]LatestConfig{}
	for rows.Next() {
		var (
			dev   int64
			lc    LatestConfig
			every int64
		)
		if err := rows.Scan(&dev, &lc.VersionID, &lc.ContentHash, &lc.CapturedAt, &lc.ReadAt, &every); err != nil {
			return nil, err
		}
		lc.Every = time.Duration(every) * time.Second
		out[dev] = lc
	}
	return out, rows.Err()
}

// ConfigTexts returns the redacted rendering of several versions at once. One whose
// rendering is out of date -- see ErrNotMasked -- is left out, so a caller has to notice
// the absence rather than be handed text it must not use.
func (s *Store) ConfigTexts(ctx context.Context, tenantID int64, ids []int64) (map[int64]string, error) {
	out := map[int64]string{}
	if len(ids) == 0 {
		return out, nil
	}
	rows, err := s.pool.Query(ctx, `
		SELECT id, redacted FROM config_versions
		 WHERE tenant_id = $1 AND id = ANY($2) AND redact_rev >= $3`, tenantID, ids, model.RedactRev)
	if err != nil {
		return nil, fmt.Errorf("configuration texts: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var (
			id   int64
			text string
		)
		if err := rows.Scan(&id, &text); err != nil {
			return nil, err
		}
		out[id] = text
	}
	return out, rows.Err()
}

// ComplianceResultKey is what a sweep needs to know about an existing verdict to decide
// whether it still stands.
type ComplianceResultKey struct {
	Verdict        model.ComplianceVerdict
	PolicyRevision int
	EngineRev      int
	ConfigHash     string
	// Platform is what the device was judged as, which is not always what it is now.
	Platform string
	// ConfigVersionID is the stored version the verdict cites, zero if it has been pruned.
	ConfigVersionID int64
}

// ComplianceResultIndex returns the existing verdicts for a policy, by device.
func (s *Store) ComplianceResultIndex(ctx context.Context, policyID int64) (map[int64]ComplianceResultKey, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT device_id, verdict, policy_revision, engine_rev, config_hash, platform,
		       COALESCE(config_version_id, 0)
		  FROM compliance_results WHERE policy_id = $1`, policyID)
	if err != nil {
		return nil, fmt.Errorf("compliance result index: %w", err)
	}
	defer rows.Close()

	out := map[int64]ComplianceResultKey{}
	for rows.Next() {
		var (
			dev int64
			k   ComplianceResultKey
		)
		if err := rows.Scan(&dev, &k.Verdict, &k.PolicyRevision, &k.EngineRev, &k.ConfigHash,
			&k.Platform, &k.ConfigVersionID); err != nil {
			return nil, err
		}
		out[dev] = k
	}
	return out, rows.Err()
}

// ---------------------------------------------------------------------------
// What a sweep writes
// ---------------------------------------------------------------------------

// storedFinding is a finding as the database holds it.
//
// The keys here are the closed list the schema enforces, and the absence of anything
// that could carry a line of configuration is the purpose of the type: converting
// through it is what strips the text the engine returned. Adding a field here without
// adding it to the CHECK in 0018 fails every write, which is the intended way to find
// out that the question "may this be stored" was not asked.
type storedFinding struct {
	Rule    string                   `json:"rule"`
	Kind    model.ComplianceRuleKind `json:"kind"`
	Verdict model.ComplianceVerdict  `json:"verdict"`
	Detail  string                   `json:"detail,omitempty"`
	Matches int                      `json:"matches,omitempty"`
	Lines   []int                    `json:"lines,omitempty"`
}

// encodeFindings reduces findings to what may be stored.
func encodeFindings(fs []model.ComplianceFinding) ([]byte, error) {
	out := make([]storedFinding, 0, len(fs))
	for _, f := range fs {
		sf := storedFinding{
			Rule: f.Rule, Kind: f.Kind, Verdict: f.Verdict, Detail: f.Detail, Matches: f.Matches,
		}
		for _, c := range f.Evidence {
			if c.Line > 0 {
				sf.Lines = append(sf.Lines, c.Line)
			}
		}
		out = append(out, sf)
	}
	return json.Marshal(out)
}

// decodeFindings restores findings, with citations that are line numbers and nothing
// more. HydrateEvidence fills in the rest.
func decodeFindings(raw []byte) ([]model.ComplianceFinding, error) {
	var stored []storedFinding
	if len(raw) == 0 {
		return nil, nil
	}
	if err := json.Unmarshal(raw, &stored); err != nil {
		return nil, err
	}
	out := make([]model.ComplianceFinding, 0, len(stored))
	for _, sf := range stored {
		f := model.ComplianceFinding{
			Rule: sf.Rule, Kind: sf.Kind, Verdict: sf.Verdict, Detail: sf.Detail, Matches: sf.Matches,
		}
		for _, n := range sf.Lines {
			f.Evidence = append(f.Evidence, model.ConfigCitation{Line: n})
		}
		out = append(out, f)
	}
	return out, nil
}

// UpsertComplianceResults writes the verdicts a sweep re-derived.
//
// A device or a policy deleted since the sweep began is passed over. Inserting for one
// violates a foreign key, and these go as one batch, so a single decommissioned switch
// would cost ninety-nine others their verdicts until the next pass. The device row is
// locked against deletion while the insert happens, which is what the foreign key would
// have done a moment later anyway.
//
// Nothing is written for a policy that has been edited or disabled since results were
// reached. The policy row is locked against that for the length of the batch, which is
// milliseconds, so an edit is either wholly before these verdicts or wholly after them.
//
// Whether a violation is waived is decided HERE and not by the caller, from the waivers in
// force as the row is written. The caller read them, if at all, before it started
// evaluating, and one granted since then would be overwritten by a verdict of "violation"
// -- and announced as one, moments after somebody accepted it.
//
// It returns the verdict that was stored for each device. A device missing from it was not
// written.
//
// verdict_since moves only when the verdict does. It is the difference between "failing
// since March" and "checked a minute ago", and both are true of the same row. A check that
// failed to run in between does not count as a change: see paused_verdict in the schema.
func (s *Store) UpsertComplianceResults(ctx context.Context, tenantID int64,
	engineRev int, results []model.ComplianceResult) (map[int64]model.ComplianceVerdict, error) {

	written := make(map[int64]model.ComplianceVerdict, len(results))
	if len(results) == 0 {
		return written, nil
	}
	batch := &pgx.Batch{}
	for _, r := range results {
		findings, err := encodeFindings(r.Findings)
		if err != nil {
			return nil, fmt.Errorf("encode findings: %w", err)
		}
		var (
			versionID  *int64
			capturedAt *time.Time
		)
		if r.ConfigVersionID > 0 {
			v := r.ConfigVersionID
			versionID = &v
		}
		if !r.ConfigCapturedAt.IsZero() {
			t := r.ConfigCapturedAt
			capturedAt = &t
		}
		batch.Queue(`
			INSERT INTO compliance_results
			       (policy_id, device_id, tenant_id, verdict, checked, failed, skipped,
			        findings, config_version_id, config_hash, config_captured_at,
			        policy_revision, waiver_id, error, evaluated_at, verdict_since, engine_rev, platform)
			SELECT p.id, d.id, $3::bigint,
			       CASE WHEN $4::text NOT IN ('fail', 'waived') THEN $4::text
			            WHEN w.id IS NULL THEN 'fail' ELSE 'waived' END,
			       $5::int, $6::int, $7::int,
			       $8::jsonb, (SELECT v.id FROM config_versions v WHERE v.id = $9::bigint),
			       $10::text, $11::timestamptz, p.revision,
			       CASE WHEN $4::text IN ('fail', 'waived') THEN w.id END, $13::text,
			       $14::timestamptz, $14::timestamptz, $15::int, $16::text
			  FROM compliance_policies p
			  JOIN devices d ON d.id = $2 AND d.tenant_id = p.tenant_id
			  LEFT JOIN compliance_waivers w
			         ON w.policy_id = p.id AND w.device_id = d.id
			        AND w.ended_at IS NULL AND w.expires_at > now()
			 WHERE p.id = $1 AND p.revision = $12::int AND p.enabled
			   FOR SHARE OF p FOR KEY SHARE OF d
			ON CONFLICT (policy_id, device_id) DO UPDATE SET
			       engine_rev = EXCLUDED.engine_rev,
			       platform = EXCLUDED.platform,
			       verdict = EXCLUDED.verdict,
			       checked = EXCLUDED.checked,
			       failed = EXCLUDED.failed,
			       skipped = EXCLUDED.skipped,
			       findings = EXCLUDED.findings,
			       config_version_id = EXCLUDED.config_version_id,
			       config_hash = EXCLUDED.config_hash,
			       config_captured_at = EXCLUDED.config_captured_at,
			       policy_revision = EXCLUDED.policy_revision,
			       waiver_id = EXCLUDED.waiver_id,
			       error = EXCLUDED.error,
			       evaluated_at = EXCLUDED.evaluated_at,
			       verdict_since = CASE
			           WHEN compliance_results.verdict IS DISTINCT FROM EXCLUDED.verdict
			           THEN CASE WHEN compliance_results.paused_verdict = EXCLUDED.verdict
			                     THEN compliance_results.paused_since
			                     ELSE EXCLUDED.evaluated_at END
			           ELSE compliance_results.verdict_since END,
			       paused_verdict = CASE
			           WHEN EXCLUDED.verdict <> 'error' THEN ''
			           WHEN compliance_results.verdict = 'error' THEN compliance_results.paused_verdict
			           ELSE compliance_results.verdict END,
			       paused_since = CASE
			           WHEN EXCLUDED.verdict <> 'error' THEN NULL
			           WHEN compliance_results.verdict = 'error' THEN compliance_results.paused_since
			           ELSE compliance_results.verdict_since END
			RETURNING verdict`,
			r.PolicyID, r.DeviceID, tenantID, r.Verdict, r.Checked, r.Failed, r.Skipped,
			findings, versionID, r.ConfigHash, capturedAt,
			r.PolicyRevision, r.Error, r.EvaluatedAt, engineRev, r.Platform)
	}

	res := s.pool.SendBatch(ctx, batch)
	defer res.Close()
	for _, r := range results {
		var v model.ComplianceVerdict
		err := res.QueryRow().Scan(&v)
		if errors.Is(err, pgx.ErrNoRows) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("upsert compliance result: %w", err)
		}
		written[r.DeviceID] = v
	}
	return written, nil
}

// RepointComplianceResults moves carried-forward verdicts onto the newest stored version
// of the text they were reached on.
//
// A change that is made and rolled back leaves a device with the text it had and a newer
// version of it. The verdict stands, being about the text; but the version it cites is now
// an old one, and when retention removes that the page would say the evidence is gone
// while the identical configuration sits in the next row.
func (s *Store) RepointComplianceResults(ctx context.Context, policyID int64, versionIDs []int64) error {
	if len(versionIDs) == 0 {
		return nil
	}
	_, err := s.pool.Exec(ctx, `
		UPDATE compliance_results r
		   SET config_version_id = v.id, config_captured_at = v.captured_at
		  FROM config_versions v
		 WHERE v.id = ANY($2) AND r.policy_id = $1
		   AND r.device_id = v.device_id AND r.config_hash = v.content_hash`, policyID, versionIDs)
	if err != nil {
		return fmt.Errorf("repoint compliance results: %w", err)
	}
	return nil
}

// ReconcileComplianceWaivers brings verdicts into line with the waivers in force now, for
// one device or (with deviceID nil) for every device under a policy. It returns how many
// verdicts moved.
//
// A sweep calls it for the whole policy, because a waiver reaching its expiry is the one
// thing that changes a verdict with no edit to anything. Granting or withdrawing one calls
// it for the device: the sweep would get there within minutes, and "I accepted it and it
// still says violation" should not be the first thing anybody learns about the feature.
//
// One statement, so that it cannot disagree with itself: whether a waiver is in force
// and what the verdict therefore is are read and written together. It touches only
// `fail` and `waived` rows -- a waiver never turns a pass, an error or an unassessed
// device into anything -- and leaves the findings exactly as they are.
func (s *Store) ReconcileComplianceWaivers(ctx context.Context, tenantID, policyID int64, deviceID *int64) (int, error) {
	var moved int
	err := s.pool.QueryRow(ctx, `
		WITH k AS (
		    SELECT x.device_id, w.id AS waiver_id,
		           CASE WHEN w.id IS NULL THEN 'fail' ELSE 'waived' END AS verdict
		      FROM compliance_results x
		      LEFT JOIN compliance_waivers w
		             ON w.policy_id = x.policy_id AND w.device_id = x.device_id
		            AND w.ended_at IS NULL AND w.expires_at > now()
		     WHERE x.tenant_id = $1 AND x.policy_id = $2 AND x.verdict IN ('fail', 'waived')
		       AND ($3::bigint IS NULL OR x.device_id = $3)),
		moved AS (
		    UPDATE compliance_results r
		       SET verdict = k.verdict, waiver_id = k.waiver_id,
		           verdict_since = CASE WHEN r.verdict IS DISTINCT FROM k.verdict
		                                THEN now() ELSE r.verdict_since END
		      FROM k
		     WHERE r.policy_id = $2 AND r.device_id = k.device_id
		       AND r.verdict IN ('fail', 'waived')
		       AND (r.verdict IS DISTINCT FROM k.verdict OR r.waiver_id IS DISTINCT FROM k.waiver_id)
		    -- A renewal points the row at another waiver and moves no verdict.
		    RETURNING r.verdict_since = now() AS verdict_moved)
		SELECT count(*) FILTER (WHERE verdict_moved) FROM moved`, tenantID, policyID, deviceID).Scan(&moved)
	if err != nil {
		return 0, fmt.Errorf("reconcile compliance waivers: %w", err)
	}
	return moved, nil
}

// PruneComplianceResults removes results for devices a policy no longer covers.
//
// Without this a policy narrowed from "everything" to "the cores" would go on counting
// four hundred access switches it stopped looking at, at whatever verdict they last
// had, for as long as the rows lasted.
//
// It is told which devices to drop and not which to keep. A sweep's idea of the estate is
// as old as the sweep, and "everything I did not see" would include a device added since,
// whose verdict somebody else has already reached. And it does nothing if the policy has
// been edited: the devices outside the old scope may be the ones the new scope is for.
func (s *Store) PruneComplianceResults(ctx context.Context, p model.CompliancePolicy, outside []int64) (int64, error) {
	if len(outside) == 0 {
		return 0, nil
	}
	tag, err := s.pool.Exec(ctx, `
		WITH same AS (
		    SELECT id FROM compliance_policies
		     WHERE id = $1 AND revision = $2 AND enabled FOR SHARE)
		DELETE FROM compliance_results r USING same
		 WHERE r.policy_id = same.id AND r.device_id = ANY($3)`, p.ID, p.Revision, outside)
	if err != nil {
		return 0, fmt.Errorf("prune compliance results: %w", err)
	}
	return tag.RowsAffected(), nil
}

// ClearComplianceResults removes every result for a policy. Used when a policy is
// disabled: verdicts nobody is maintaining are worse than none, because they are
// indistinguishable on the page from verdicts somebody is.
func (s *Store) ClearComplianceResults(ctx context.Context, policyID int64) error {
	_, err := s.pool.Exec(ctx, `DELETE FROM compliance_results WHERE policy_id = $1`, policyID)
	return err
}

// ClearDisabledComplianceResults removes the results of every disabled policy in a
// tenant. The API clears a policy's results at the moment it is disabled; this is the
// sweep's net under that, for a policy disabled by any other route.
func (s *Store) ClearDisabledComplianceResults(ctx context.Context, tenantID int64) (int64, error) {
	tag, err := s.pool.Exec(ctx, `
		DELETE FROM compliance_results r
		 USING compliance_policies p
		 WHERE p.id = r.policy_id AND p.tenant_id = $1 AND NOT p.enabled`, tenantID)
	if err != nil {
		return 0, fmt.Errorf("clear disabled compliance results: %w", err)
	}
	return tag.RowsAffected(), nil
}

// ---------------------------------------------------------------------------
// Announcing
// ---------------------------------------------------------------------------

// ComplianceViolation names a device whose failing verdict nobody has been told about.
type ComplianceViolation struct {
	DeviceID int64
	Hostname string
}

// AnnounceComplianceViolations claims every violation of a policy that has not been
// announced, and records the announcement, as one transaction. It returns how many
// devices the announcement covered.
//
// "Not announced" is a property of the row and not of the sweep that noticed: a failing
// result is owed an announcement while announced_since differs from verdict_since. That
// makes this level-triggered, and three things follow that an edge-triggered "tell the
// channel what changed in this sweep" could not give:
//
//   - Two collectors cannot announce the same violation. The claim is an UPDATE; the
//     second collector waits on the first one's row locks, re-reads, and finds the rows
//     already claimed. Whatever the interleaving, each violation is in exactly one
//     message.
//
//   - A collector that dies after writing verdicts and before announcing them loses
//     nothing. The rows are still unannounced, and the next sweep -- on any collector --
//     announces them.
//
//   - A policy whose channel was missing, disabled or refused when the violation began
//     catches up with ONE message when that is put right, because the caller simply does
//     not call this until there is somewhere to send to. One message per policy is the
//     ceiling by construction, so the catch-up cannot be a flood.
//
// The claim and the outbox row commit together or not at all. Claimed without the row
// is a violation nobody will ever be told about; the row without the claim is the same
// message again every sweep.
//
// Only violations of the policy AS IT STANDS are claimed. One found under a rule that has
// since been corrected, or under a policy since switched off, is not news; and neither is
// one that a waiver has accepted in the moments since the verdict was written.
//
// Nor is anything claimed if the policy no longer announces to channelID, which is the
// channel the caller has checked: the violations stay owed, to wherever it announces now.
//
// build receives the claimed devices, sorted by hostname, and returns the row to queue.
// It runs inside the transaction and so must not touch the database.
func (s *Store) AnnounceComplianceViolations(ctx context.Context, tenantID, policyID, channelID int64,
	build func([]ComplianceViolation) model.OutboxItem) (int, error) {

	n := 0
	err := s.InTx(ctx, func(tx pgx.Tx) error {
		// Held against an edit until this commits, so that what is announced and what the
		// policy says are the same thing.
		var revision int
		err := tx.QueryRow(ctx, `
			SELECT revision FROM compliance_policies
			 WHERE tenant_id = $1 AND id = $2 AND channel_id = $3 AND enabled FOR SHARE`,
			tenantID, policyID, channelID).Scan(&revision)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("claim compliance violations: %w", err)
		}
		// Rows are locked in device order, which is the order a sweep writes them in.
		rows, err := tx.Query(ctx, `
			WITH due AS (
			    SELECT r.device_id
			      FROM compliance_results r
			     WHERE r.tenant_id = $1 AND r.policy_id = $2 AND r.policy_revision = $3
			       AND r.verdict = 'fail'
			       AND r.announced_since IS DISTINCT FROM r.verdict_since
			       AND NOT EXISTS (
			           SELECT 1 FROM compliance_waivers w
			            WHERE w.policy_id = r.policy_id AND w.device_id = r.device_id
			              AND w.ended_at IS NULL AND w.expires_at > now())
			     ORDER BY r.device_id
			       FOR UPDATE OF r)
			UPDATE compliance_results r
			   SET announced_since = r.verdict_since, announced_in = NULL
			  FROM due, devices d
			 WHERE r.policy_id = $2 AND r.device_id = due.device_id AND d.id = due.device_id
			RETURNING r.device_id, d.hostname`, tenantID, policyID, revision)
		if err != nil {
			return fmt.Errorf("claim compliance violations: %w", err)
		}
		var vs []ComplianceViolation
		for rows.Next() {
			var v ComplianceViolation
			if err := rows.Scan(&v.DeviceID, &v.Hostname); err != nil {
				rows.Close()
				return err
			}
			vs = append(vs, v)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return fmt.Errorf("claim compliance violations: %w", err)
		}
		if len(vs) == 0 {
			return nil
		}
		sort.Slice(vs, func(i, j int) bool {
			if vs[i].Hostname != vs[j].Hostname {
				return vs[i].Hostname < vs[j].Hostname
			}
			return vs[i].DeviceID < vs[j].DeviceID
		})

		it := build(vs)
		it.TenantID = tenantID
		pid := policyID
		it.CompliancePolicyID = &pid
		msg, _, err := enqueueOn(ctx, tx, it)
		if err != nil {
			return fmt.Errorf("queue compliance announcement: %w", err)
		}
		// Which message it was in, so that if that message is never delivered these are
		// owed again. See unannounce.
		ids := make([]int64, len(vs))
		for i, v := range vs {
			ids[i] = v.DeviceID
		}
		if _, err := tx.Exec(ctx, `
			UPDATE compliance_results SET announced_in = $3
			 WHERE policy_id = $1 AND device_id = ANY($2)`, policyID, ids, msg); err != nil {
			return fmt.Errorf("record compliance announcement: %w", err)
		}
		n = len(vs)
		return nil
	})
	if err != nil {
		return 0, err
	}
	return n, nil
}

// ---------------------------------------------------------------------------
// Reading results
// ---------------------------------------------------------------------------

const complianceResultColumns = `
	r.policy_id, p.name, r.device_id, d.hostname, d.platform, r.verdict, p.severity,
	r.checked, r.failed, r.skipped,
	COALESCE(r.config_version_id, 0), r.config_hash, r.config_captured_at,
	r.policy_revision, r.error, GREATEST(r.evaluated_at, p.swept_at), r.verdict_since,
	COALESCE(r.waiver_id, 0), COALESCE(w.reason, ''), w.expires_at`

func scanComplianceResult(row pgx.Row, withFindings bool) (model.ComplianceResult, error) {
	var (
		r          model.ComplianceResult
		capturedAt *time.Time
		expires    *time.Time
		findings   []byte
	)
	dest := []any{
		&r.PolicyID, &r.PolicyName, &r.DeviceID, &r.Hostname, &r.Platform, &r.Verdict, &r.Severity,
		&r.Checked, &r.Failed, &r.Skipped,
		&r.ConfigVersionID, &r.ConfigHash, &capturedAt,
		&r.PolicyRevision, &r.Error, &r.EvaluatedAt, &r.VerdictSince,
		&r.WaiverID, &r.WaiverReason, &expires,
	}
	if withFindings {
		dest = append(dest, &findings)
	}
	if err := row.Scan(dest...); err != nil {
		return r, err
	}
	if capturedAt != nil {
		r.ConfigCapturedAt = *capturedAt
	}
	if expires != nil {
		r.WaiverExpires = *expires
	}
	if withFindings {
		fs, err := decodeFindings(findings)
		if err != nil {
			return r, fmt.Errorf("result for device %d has unreadable findings: %w", r.DeviceID, err)
		}
		r.Findings = fs
	}
	return r, nil
}

// ComplianceResultFilter narrows a policy's device list.
type ComplianceResultFilter struct {
	Verdict string
	Search  string
	Limit   int
	Offset  int
}

// pageSize is how many rows one page of a compliance list holds. Asking for too many is
// answered with as many as there may be, and not with the default: a list that grew as
// its reader asked for more must not suddenly shrink.
func pageSize(asked int) int {
	if asked <= 0 {
		return 200
	}
	return min(asked, 1000)
}

// ListComplianceResults returns a policy's verdicts, worst first, without findings.
//
// Without findings because this is a list of up to every device in the estate, and the
// findings are what somebody reads after choosing one row from it.
func (s *Store) ListComplianceResults(ctx context.Context, tenantID, policyID int64,
	f ComplianceResultFilter) ([]model.ComplianceResult, int, error) {

	where := []string{"r.tenant_id = $1", "r.policy_id = $2"}
	args := []any{tenantID, policyID}
	if f.Verdict != "" {
		args = append(args, f.Verdict)
		where = append(where, fmt.Sprintf("r.verdict = $%d", len(args)))
	}
	if q := strings.TrimSpace(f.Search); q != "" {
		args = append(args, "%"+q+"%")
		where = append(where, fmt.Sprintf("d.hostname ILIKE $%d", len(args)))
	}
	cond := strings.Join(where, " AND ")

	var total int
	if err := s.pool.QueryRow(ctx, `
		SELECT count(*) FROM compliance_results r
		  JOIN devices d ON d.id = r.device_id
		 WHERE `+cond, args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("count compliance results: %w", err)
	}

	args = append(args, pageSize(f.Limit), max(f.Offset, 0))
	rows, err := s.pool.Query(ctx, `
		SELECT `+complianceResultColumns+`
		  FROM compliance_results r
		  JOIN compliance_policies p ON p.id = r.policy_id
		  JOIN devices d ON d.id = r.device_id
		  LEFT JOIN compliance_waivers w ON w.id = r.waiver_id
		 WHERE `+cond+`
		 ORDER BY CASE r.verdict
		              WHEN 'fail' THEN 0 WHEN 'error' THEN 1 WHEN 'unknown' THEN 2
		              WHEN 'waived' THEN 3 WHEN 'pass' THEN 4 ELSE 5 END,
		          d.hostname, r.device_id
		 LIMIT $`+fmt.Sprint(len(args)-1)+` OFFSET $`+fmt.Sprint(len(args)), args...)
	if err != nil {
		return nil, 0, fmt.Errorf("list compliance results: %w", err)
	}
	defer rows.Close()

	var out []model.ComplianceResult
	for rows.Next() {
		r, err := scanComplianceResult(rows, false)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, r)
	}
	return out, total, rows.Err()
}

// EachComplianceResult streams every verdict of a policy, findings included, worst
// first. For an export: the whole policy, a row at a time, without holding the estate's
// findings in memory at once.
func (s *Store) EachComplianceResult(ctx context.Context, tenantID, policyID int64,
	fn func(model.ComplianceResult) error) error {

	rows, err := s.pool.Query(ctx, `
		SELECT `+complianceResultColumns+`, r.findings
		  FROM compliance_results r
		  JOIN compliance_policies p ON p.id = r.policy_id
		  JOIN devices d ON d.id = r.device_id
		  LEFT JOIN compliance_waivers w ON w.id = r.waiver_id
		 WHERE r.tenant_id = $1 AND r.policy_id = $2
		 ORDER BY CASE r.verdict
		              WHEN 'fail' THEN 0 WHEN 'error' THEN 1 WHEN 'unknown' THEN 2
		              WHEN 'waived' THEN 3 WHEN 'pass' THEN 4 ELSE 5 END,
		          d.hostname, r.device_id`, tenantID, policyID)
	if err != nil {
		return fmt.Errorf("stream compliance results: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		r, err := scanComplianceResult(rows, true)
		if err != nil {
			return err
		}
		if err := fn(r); err != nil {
			return err
		}
	}
	return rows.Err()
}

// GetComplianceResult returns one verdict with its findings.
func (s *Store) GetComplianceResult(ctx context.Context, tenantID, policyID, deviceID int64) (model.ComplianceResult, error) {
	r, err := scanComplianceResult(s.pool.QueryRow(ctx, `
		SELECT `+complianceResultColumns+`, r.findings
		  FROM compliance_results r
		  JOIN compliance_policies p ON p.id = r.policy_id
		  JOIN devices d ON d.id = r.device_id
		  LEFT JOIN compliance_waivers w ON w.id = r.waiver_id
		 WHERE r.tenant_id = $1 AND r.policy_id = $2 AND r.device_id = $3`,
		tenantID, policyID, deviceID), true)
	if errors.Is(err, pgx.ErrNoRows) {
		return r, ErrNotFound
	}
	if err != nil {
		return r, fmt.Errorf("get compliance result: %w", err)
	}
	return r, nil
}

// ListDeviceCompliance returns one device's verdict under every policy that covers it.
func (s *Store) ListDeviceCompliance(ctx context.Context, tenantID, deviceID int64) ([]model.ComplianceResult, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT `+complianceResultColumns+`, r.findings
		  FROM compliance_results r
		  JOIN compliance_policies p ON p.id = r.policy_id
		  JOIN devices d ON d.id = r.device_id
		  LEFT JOIN compliance_waivers w ON w.id = r.waiver_id
		 WHERE r.tenant_id = $1 AND r.device_id = $2
		 ORDER BY CASE p.severity
		              WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END,
		          lower(p.name)`, tenantID, deviceID)
	if err != nil {
		return nil, fmt.Errorf("list device compliance: %w", err)
	}
	defer rows.Close()

	var out []model.ComplianceResult
	for rows.Next() {
		r, err := scanComplianceResult(rows, true)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ConfigTextAndHash returns a version's redacted rendering with the hash it currently
// has, so a caller can tell whether line numbers counted earlier still describe it. It
// returns ErrNotMasked, and no text, for a rendering made under older masking rules.
func (s *Store) ConfigTextAndHash(ctx context.Context, tenantID, id int64) (text, hash string, err error) {
	var rev int
	err = s.pool.QueryRow(ctx, `
		SELECT redacted, content_hash, redact_rev FROM config_versions
		 WHERE tenant_id = $1 AND id = $2`, tenantID, id).Scan(&text, &hash, &rev)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", "", ErrNotFound
	}
	if err == nil && rev < model.RedactRev {
		return "", "", ErrNotMasked
	}
	return text, hash, err
}

// ---------------------------------------------------------------------------
// Waivers
// ---------------------------------------------------------------------------

const complianceWaiverColumns = `
	w.id, w.tenant_id, w.policy_id, w.device_id, COALESCE(p.name, ''), COALESCE(d.hostname, ''),
	w.reason, w.created_by, w.created_at, w.expires_at, w.ended_at, w.ended_by, w.ended_why`

func scanComplianceWaiver(row pgx.Row, now time.Time) (model.ComplianceWaiver, error) {
	var w model.ComplianceWaiver
	err := row.Scan(&w.ID, &w.TenantID, &w.PolicyID, &w.DeviceID, &w.PolicyName, &w.Hostname,
		&w.Reason, &w.CreatedBy, &w.CreatedAt, &w.ExpiresAt, &w.EndedAt, &w.EndedBy, &w.EndedWhy)
	if err != nil {
		return w, err
	}
	w.State = w.StateAt(now)
	return w, nil
}

// CreateComplianceWaiver grants an exception.
//
// If the device already holds a live waiver for the policy, that one is ended as
// "renewed" in the same transaction. Ending it and inserting its replacement have to be
// one act: done as two, there is a moment with no waiver in force, and a sweep landing
// in that moment announces a violation that was never unaccepted.
//
// audit describes the waiver as granted and is written in the same transaction: the audit
// row is the copy of an exception that survives its policy being deleted.
func (s *Store) CreateComplianceWaiver(ctx context.Context, w model.ComplianceWaiver,
	audit func(model.ComplianceWaiver) *AuditEntry) (model.ComplianceWaiver, error) {

	var saved model.ComplianceWaiver
	err := s.inAudited(ctx, func(tx pgx.Tx) (*AuditEntry, error) {
		id, err := insertComplianceWaiver(ctx, tx, w)
		if err != nil {
			return nil, err
		}
		if saved, err = complianceWaiverRow(ctx, tx, w.TenantID, id); err != nil || audit == nil {
			return nil, err
		}
		return audit(saved), nil
	})
	if err != nil {
		return w, err
	}
	return saved, nil
}

func insertComplianceWaiver(ctx context.Context, tx pgx.Tx, w model.ComplianceWaiver) (int64, error) {
	// The policy and device must both belong to the tenant asking. Checked here and
	// not left to the foreign keys, which would happily link one tenant's policy to
	// another tenant's device.
	var ok bool
	err := tx.QueryRow(ctx, `
		SELECT EXISTS (SELECT 1 FROM compliance_policies WHERE tenant_id = $1 AND id = $2)
		   AND EXISTS (SELECT 1 FROM devices WHERE tenant_id = $1 AND id = $3)`,
		w.TenantID, w.PolicyID, w.DeviceID).Scan(&ok)
	if err != nil {
		return 0, fmt.Errorf("check waiver subject: %w", err)
	}
	if !ok {
		return 0, ErrNotFound
	}

	if _, err := tx.Exec(ctx, `
		UPDATE compliance_waivers
		   SET ended_at = now(), ended_by = $3, ended_why = 'renewed'
		 WHERE policy_id = $1 AND device_id = $2 AND ended_at IS NULL`,
		w.PolicyID, w.DeviceID, w.CreatedBy); err != nil {
		return 0, fmt.Errorf("end previous waiver: %w", err)
	}

	var id int64
	err = tx.QueryRow(ctx, `
		INSERT INTO compliance_waivers
		       (tenant_id, policy_id, device_id, reason, created_by, expires_at)
		VALUES ($1, $2, $3, $4, $5, $6)
		RETURNING id`,
		w.TenantID, w.PolicyID, w.DeviceID, w.Reason, w.CreatedBy, w.ExpiresAt).Scan(&id)
	if err != nil {
		return 0, fmt.Errorf("insert waiver: %w", err)
	}
	return id, nil
}

// GetComplianceWaiver returns one waiver.
func (s *Store) GetComplianceWaiver(ctx context.Context, tenantID, id int64) (model.ComplianceWaiver, error) {
	return complianceWaiverRow(ctx, s.pool, tenantID, id)
}

func complianceWaiverRow(ctx context.Context, q rowQuerier, tenantID, id int64) (model.ComplianceWaiver, error) {
	w, err := scanComplianceWaiver(q.QueryRow(ctx, `
		SELECT `+complianceWaiverColumns+`
		  FROM compliance_waivers w
		  LEFT JOIN compliance_policies p ON p.id = w.policy_id
		  LEFT JOIN devices d ON d.id = w.device_id
		 WHERE w.tenant_id = $1 AND w.id = $2`, tenantID, id), time.Now())
	if errors.Is(err, pgx.ErrNoRows) {
		return w, ErrNotFound
	}
	return w, err
}

// RevokeComplianceWaiver ends a waiver early. The row stays, and the audit entry goes with
// it. ErrConflict if it has already ended: somebody else got there first, and recording
// this person as having withdrawn it would be untrue.
func (s *Store) RevokeComplianceWaiver(ctx context.Context, tenantID, id int64, by string,
	audit func(model.ComplianceWaiver) *AuditEntry) (model.ComplianceWaiver, error) {

	var saved model.ComplianceWaiver
	err := s.inAudited(ctx, func(tx pgx.Tx) (*AuditEntry, error) {
		tag, err := tx.Exec(ctx, `
			UPDATE compliance_waivers
			   SET ended_at = now(), ended_by = $3, ended_why = 'revoked'
			 WHERE tenant_id = $1 AND id = $2 AND ended_at IS NULL`, tenantID, id, by)
		if err != nil {
			return nil, fmt.Errorf("revoke waiver: %w", err)
		}
		if saved, err = complianceWaiverRow(ctx, tx, tenantID, id); err != nil {
			return nil, err
		}
		if tag.RowsAffected() == 0 {
			return nil, ErrConflict
		}
		if audit == nil {
			return nil, nil
		}
		return audit(saved), nil
	})
	return saved, err
}

// ComplianceWaiverFilter narrows a waiver list.
type ComplianceWaiverFilter struct {
	PolicyID int64
	DeviceID int64
	// LiveOnly excludes waivers that have ended or expired.
	LiveOnly bool
	Limit    int
	Offset   int
}

// ListComplianceWaivers returns a page of the exception register, newest first, and how
// many there are in all. A register that stopped at a page without saying so would be
// missing its oldest exceptions, which are the ones most in need of a second look.
func (s *Store) ListComplianceWaivers(ctx context.Context, tenantID int64,
	f ComplianceWaiverFilter) ([]model.ComplianceWaiver, int, error) {

	where := []string{"w.tenant_id = $1"}
	args := []any{tenantID}
	if f.PolicyID > 0 {
		args = append(args, f.PolicyID)
		where = append(where, fmt.Sprintf("w.policy_id = $%d", len(args)))
	}
	if f.DeviceID > 0 {
		args = append(args, f.DeviceID)
		where = append(where, fmt.Sprintf("w.device_id = $%d", len(args)))
	}
	if f.LiveOnly {
		where = append(where, "w.ended_at IS NULL AND w.expires_at > now()")
	}

	cond := strings.Join(where, " AND ")

	var total int
	if err := s.pool.QueryRow(ctx,
		`SELECT count(*) FROM compliance_waivers w WHERE `+cond, args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("count waivers: %w", err)
	}

	args = append(args, pageSize(f.Limit), max(f.Offset, 0))
	rows, err := s.pool.Query(ctx, `
		SELECT `+complianceWaiverColumns+`
		  FROM compliance_waivers w
		  LEFT JOIN compliance_policies p ON p.id = w.policy_id
		  LEFT JOIN devices d ON d.id = w.device_id
		 WHERE `+cond+`
		 ORDER BY w.created_at DESC, w.id DESC
		 LIMIT $`+fmt.Sprint(len(args)-1)+` OFFSET $`+fmt.Sprint(len(args)), args...)
	if err != nil {
		return nil, 0, fmt.Errorf("list waivers: %w", err)
	}
	defer rows.Close()

	now := time.Now()
	var out []model.ComplianceWaiver
	for rows.Next() {
		w, err := scanComplianceWaiver(rows, now)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, w)
	}
	return out, total, rows.Err()
}

// LiveComplianceWaivers returns the waivers in force for a policy at now, by device.
func (s *Store) LiveComplianceWaivers(ctx context.Context, policyID int64, now time.Time) (map[int64]model.ComplianceWaiver, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT `+complianceWaiverColumns+`
		  FROM compliance_waivers w
		  LEFT JOIN compliance_policies p ON p.id = w.policy_id
		  LEFT JOIN devices d ON d.id = w.device_id
		 WHERE w.policy_id = $1 AND w.ended_at IS NULL AND w.expires_at > $2`, policyID, now)
	if err != nil {
		return nil, fmt.Errorf("live waivers: %w", err)
	}
	defer rows.Close()

	out := map[int64]model.ComplianceWaiver{}
	for rows.Next() {
		w, err := scanComplianceWaiver(rows, now)
		if err != nil {
			return nil, err
		}
		out[w.DeviceID] = w
	}
	return out, rows.Err()
}

// ExpiringComplianceWaivers returns live waivers that lapse within d, soonest first.
func (s *Store) ExpiringComplianceWaivers(ctx context.Context, tenantID int64, within time.Duration) ([]model.ComplianceWaiver, error) {
	now := time.Now()
	rows, err := s.pool.Query(ctx, `
		SELECT `+complianceWaiverColumns+`
		  FROM compliance_waivers w
		  LEFT JOIN compliance_policies p ON p.id = w.policy_id
		  LEFT JOIN devices d ON d.id = w.device_id
		 WHERE w.tenant_id = $1 AND w.ended_at IS NULL
		   AND w.expires_at > $2 AND w.expires_at <= $3
		 ORDER BY w.expires_at
		 LIMIT 50`, tenantID, now, now.Add(within))
	if err != nil {
		return nil, fmt.Errorf("expiring waivers: %w", err)
	}
	defer rows.Close()

	var out []model.ComplianceWaiver
	for rows.Next() {
		w, err := scanComplianceWaiver(rows, now)
		if err != nil {
			return nil, err
		}
		out = append(out, w)
	}
	return out, rows.Err()
}

// ---------------------------------------------------------------------------
// Runs and history
// ---------------------------------------------------------------------------

// StartComplianceRun records that a sweep began.
func (s *Store) StartComplianceRun(ctx context.Context, tenantID int64,
	trigger model.ComplianceTrigger, at time.Time) (int64, error) {

	var id int64
	err := s.pool.QueryRow(ctx, `
		INSERT INTO compliance_runs (tenant_id, trigger, started_at)
		VALUES ($1, $2, $3) RETURNING id`, tenantID, trigger, at).Scan(&id)
	if err != nil {
		return 0, fmt.Errorf("start compliance run: %w", err)
	}
	return id, nil
}

// FinishComplianceRun records what a sweep did.
func (s *Store) FinishComplianceRun(ctx context.Context, r model.ComplianceRun) error {
	_, err := s.pool.Exec(ctx, `
		UPDATE compliance_runs SET
		       finished_at = $2, duration_ms = $3, policies = $4, devices = $5,
		       evaluated = $6, changed = $7,
		       pass = $8, fail = $9, waived = $10, not_applicable = $11,
		       unknown = $12, errored = $13, error = $14
		 WHERE id = $1`,
		r.ID, r.FinishedAt, r.DurationMS, r.Policies, r.Devices, r.Evaluated, r.Changed,
		r.Posture.Pass, r.Posture.Fail, r.Posture.Waived, r.Posture.NotApplicable,
		r.Posture.Unknown, r.Posture.Errored, r.Error)
	if err != nil {
		return fmt.Errorf("finish compliance run: %w", err)
	}
	return nil
}

// ListComplianceRuns returns recent sweeps, newest first.
func (s *Store) ListComplianceRuns(ctx context.Context, tenantID int64, limit int) ([]model.ComplianceRun, error) {
	if limit <= 0 || limit > 200 {
		limit = 20
	}
	rows, err := s.pool.Query(ctx, `
		SELECT id, tenant_id, trigger, started_at, finished_at, duration_ms,
		       policies, devices, evaluated, changed,
		       pass, fail, waived, not_applicable, unknown, errored, error
		  FROM compliance_runs
		 WHERE tenant_id = $1
		 ORDER BY started_at DESC, id DESC
		 LIMIT $2`, tenantID, limit)
	if err != nil {
		return nil, fmt.Errorf("list compliance runs: %w", err)
	}
	defer rows.Close()

	var out []model.ComplianceRun
	for rows.Next() {
		var (
			r        model.ComplianceRun
			finished *time.Time
		)
		err := rows.Scan(&r.ID, &r.TenantID, &r.Trigger, &r.StartedAt, &finished, &r.DurationMS,
			&r.Policies, &r.Devices, &r.Evaluated, &r.Changed,
			&r.Posture.Pass, &r.Posture.Fail, &r.Posture.Waived, &r.Posture.NotApplicable,
			&r.Posture.Unknown, &r.Posture.Errored, &r.Error)
		if err != nil {
			return nil, err
		}
		if finished != nil {
			r.FinishedAt = *finished
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// PruneComplianceRuns removes sweep records older than maxAge. The verdicts and the
// daily history are untouched; this is only the log of sweeps having happened.
func (s *Store) PruneComplianceRuns(ctx context.Context, maxAge time.Duration) (int64, error) {
	tag, err := s.pool.Exec(ctx,
		`DELETE FROM compliance_runs WHERE started_at < now() - $1::interval`,
		fmt.Sprintf("%d seconds", int64(maxAge.Seconds())))
	if err != nil {
		return 0, fmt.Errorf("prune compliance runs: %w", err)
	}
	return tag.RowsAffected(), nil
}

// UpsertComplianceSnapshot records a policy's posture for a day. The last sweep of the
// day is the one that stands.
func (s *Store) UpsertComplianceSnapshot(ctx context.Context, tenantID, policyID int64,
	day time.Time, ps model.CompliancePosture) error {

	_, err := s.pool.Exec(ctx, `
		INSERT INTO compliance_snapshots
		       (policy_id, tenant_id, day, pass, fail, waived, not_applicable, unknown, errored)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
		ON CONFLICT (policy_id, day) DO UPDATE SET
		       pass = EXCLUDED.pass, fail = EXCLUDED.fail, waived = EXCLUDED.waived,
		       not_applicable = EXCLUDED.not_applicable, unknown = EXCLUDED.unknown,
		       errored = EXCLUDED.errored, updated_at = now()`,
		policyID, tenantID, day.UTC().Format("2006-01-02"),
		ps.Pass, ps.Fail, ps.Waived, ps.NotApplicable, ps.Unknown, ps.Errored)
	if err != nil {
		return fmt.Errorf("upsert compliance snapshot: %w", err)
	}
	return nil
}

// ListComplianceSnapshots returns a policy's daily posture, oldest first.
func (s *Store) ListComplianceSnapshots(ctx context.Context, tenantID, policyID int64, days int) ([]model.ComplianceSnapshot, error) {
	if days <= 0 || days > 730 {
		days = 90
	}
	rows, err := s.pool.Query(ctx, `
		SELECT day, pass, fail, waived, not_applicable, unknown, errored
		  FROM compliance_snapshots
		 WHERE tenant_id = $1 AND policy_id = $2 AND day > CURRENT_DATE - $3::int
		 ORDER BY day`, tenantID, policyID, days)
	if err != nil {
		return nil, fmt.Errorf("list compliance snapshots: %w", err)
	}
	defer rows.Close()

	var out []model.ComplianceSnapshot
	for rows.Next() {
		sn := model.ComplianceSnapshot{PolicyID: policyID}
		err := rows.Scan(&sn.Day, &sn.Posture.Pass, &sn.Posture.Fail, &sn.Posture.Waived,
			&sn.Posture.NotApplicable, &sn.Posture.Unknown, &sn.Posture.Errored)
		if err != nil {
			return nil, err
		}
		out = append(out, sn)
	}
	return out, rows.Err()
}
