package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/pratapdalai/vantage-nms/internal/model"
)

// Objectives, periods and the devices that made the figures.
//
// The write path's defining property is that evaluating a period is IDEMPOTENT. An
// objective is re-evaluated on every tick of the evaluator, by whichever collector gets
// there first, and two collectors can be mid-evaluation of the same open period at the
// same moment. So the period write is an upsert keyed on (objective, period start), and
// the device rows beneath it are replaced wholesale inside the same transaction. The
// alternative -- insert-if-absent then update -- has a window in which two evaluations
// produce two rows for one month, and once two conflicting accounts of November exist
// there is no way to say which was quoted.
//
// The second property is that a CLOSED period is never rewritten. That is enforced in
// the upsert's WHERE clause rather than left to the caller, because the whole value of a
// closed period is that it still says in March what it said in December -- and the
// samples it was computed from are on a retention clock, so a well-meaning recompute
// after a pruning run produces a worse figure, not a fresher one.

// ---------------------------------------------------------------------------
// Objectives
// ---------------------------------------------------------------------------

const slaObjectiveColumns = `
	o.id, o.tenant_id, o.name, o.description, o.enabled, o.selector,
	o.window_kind, o.aggregate, o.target_pct,
	o.exclude_maintenance, o.attribute_dependencies, o.min_coverage_pct,
	o.channel_id, COALESCE(c.name, ''), o.created_at, o.updated_at, o.created_by`

func scanSLAObjective(row pgx.Row) (model.SLAObjective, error) {
	var (
		o           model.SLAObjective
		sel         []byte
		channelName string
	)
	err := row.Scan(&o.ID, &o.TenantID, &o.Name, &o.Description, &o.Enabled, &sel,
		&o.Window, &o.Aggregate, &o.TargetPct,
		&o.ExcludeMaintenance, &o.AttributeDependencies, &o.MinCoveragePct,
		&o.ChannelID, &channelName, &o.CreatedAt, &o.UpdatedAt, &o.CreatedBy)
	if err != nil {
		return o, err
	}
	o.ChannelName = channelName
	// An unreadable selector is reported rather than swallowed. An empty selector means
	// "the whole estate", so falling back silently would widen a scoped objective to
	// every device and change the figure without anybody editing anything.
	if len(sel) > 0 {
		if err := json.Unmarshal(sel, &o.Selector); err != nil {
			return o, fmt.Errorf("objective %d has an unreadable selector: %w", o.ID, err)
		}
	}
	return o, nil
}

// ListSLAObjectives returns the objectives, each with its current period.
//
// The lateral join is what makes the page useful rather than decorative. A list of
// commitment names says nothing about whether any of them are being kept, and the
// current period's attainment and remaining budget are the whole of what the reader came
// for. Newest period per objective, which for an open objective is the open one.
func (s *Store) ListSLAObjectives(ctx context.Context, tenantID int64) ([]model.SLAObjective, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT `+slaObjectiveColumns+`,
		       p.id, p.name, p.window_kind, p.aggregate, p.target_pct,
		       p.period_start, p.period_end, p.state,
		       p.attained_pct, p.coverage_pct, p.compliance,
		       p.budget_sec, p.consumed_sec, p.remaining_sec,
		       p.burn_rate, p.exhausts_at,
		       p.down_sec, p.dependency_sec, p.maintenance_sec, p.unknown_sec,
		       p.devices, p.devices_measured, p.devices_missing, p.outages,
		       p.worst_device, p.worst_pct,
		       p.breached_at, p.risk_notified_at, p.evaluated_at, p.note
		  FROM sla_objectives o
		  LEFT JOIN notify_channels c ON c.id = o.channel_id
		  LEFT JOIN LATERAL (
		       SELECT * FROM sla_periods
		        WHERE objective_id = o.id
		        ORDER BY period_start DESC
		        LIMIT 1
		  ) p ON TRUE
		 WHERE o.tenant_id = $1
		 ORDER BY o.name`, tenantID)
	if err != nil {
		return nil, fmt.Errorf("list objectives: %w", err)
	}
	defer rows.Close()

	var out []model.SLAObjective
	for rows.Next() {
		var (
			o           model.SLAObjective
			sel         []byte
			channelName string
			p           model.SLAPeriod
			periodID    *int64
		)
		err := rows.Scan(&o.ID, &o.TenantID, &o.Name, &o.Description, &o.Enabled, &sel,
			&o.Window, &o.Aggregate, &o.TargetPct,
			&o.ExcludeMaintenance, &o.AttributeDependencies, &o.MinCoveragePct,
			&o.ChannelID, &channelName, &o.CreatedAt, &o.UpdatedAt, &o.CreatedBy,
			&periodID, &p.Name, &p.Window, &p.Aggregate, &p.TargetPct,
			&p.PeriodStart, &p.PeriodEnd, &p.State,
			&p.AttainedPct, &p.CoveragePct, &p.Compliance,
			&p.BudgetSec, &p.ConsumedSec, &p.RemainingSec,
			&p.BurnRate, &p.ExhaustsAt,
			&p.DownSec, &p.DependencySec, &p.MaintenanceSec, &p.UnknownSec,
			&p.Devices, &p.DevicesMeasured, &p.DevicesMissing, &p.Outages,
			&p.WorstDevice, &p.WorstPct,
			&p.BreachedAt, &p.RiskNotifiedAt, &p.EvaluatedAt, &p.Note)
		if err != nil {
			return nil, fmt.Errorf("scan objective: %w", err)
		}
		o.ChannelName = channelName
		if len(sel) > 0 {
			if err := json.Unmarshal(sel, &o.Selector); err != nil {
				return nil, fmt.Errorf("objective %d has an unreadable selector: %w", o.ID, err)
			}
		}
		if periodID != nil {
			p.ID = *periodID
			p.TenantID = o.TenantID
			p.ObjectiveID = o.ID
			o.Current = &p
		}
		out = append(out, o)
	}
	return out, rows.Err()
}

// GetSLAObjective reads one.
func (s *Store) GetSLAObjective(ctx context.Context, tenantID, id int64) (model.SLAObjective, error) {
	return scanSLAObjective(s.pool.QueryRow(ctx, `
		SELECT `+slaObjectiveColumns+`
		  FROM sla_objectives o
		  LEFT JOIN notify_channels c ON c.id = o.channel_id
		 WHERE o.tenant_id = $1 AND o.id = $2`, tenantID, id))
}

// SaveSLAObjective inserts or updates an objective.
//
// A changed window or scope deliberately does NOT delete the periods already computed
// under the old one. Those periods snapshot the terms that produced them, so they remain
// true statements about what was measured; deleting them would destroy the evidence of
// every month before the renegotiation, which is exactly the evidence somebody will want
// when they ask why the figures changed shape.
func (s *Store) SaveSLAObjective(ctx context.Context, o model.SLAObjective) (model.SLAObjective, error) {
	if err := o.Validate(); err != nil {
		return o, err
	}
	sel, err := json.Marshal(o.Selector)
	if err != nil {
		return o, fmt.Errorf("encode selector: %w", err)
	}

	if o.ID == 0 {
		err = s.pool.QueryRow(ctx, `
			INSERT INTO sla_objectives
			    (tenant_id, name, description, enabled, selector, window_kind, aggregate,
			     target_pct, exclude_maintenance, attribute_dependencies, min_coverage_pct,
			     channel_id, created_by)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)
			RETURNING id`,
			o.TenantID, o.Name, o.Description, o.Enabled, sel, o.Window, o.Aggregate,
			o.TargetPct, o.ExcludeMaintenance, o.AttributeDependencies, o.MinCoveragePct,
			o.ChannelID, o.CreatedBy).Scan(&o.ID)
	} else {
		var found int64
		err = s.pool.QueryRow(ctx, `
			UPDATE sla_objectives
			   SET name = $3, description = $4, enabled = $5, selector = $6,
			       window_kind = $7, aggregate = $8, target_pct = $9,
			       exclude_maintenance = $10, attribute_dependencies = $11,
			       min_coverage_pct = $12, channel_id = $13, updated_at = now()
			 WHERE tenant_id = $1 AND id = $2
			RETURNING id`,
			o.TenantID, o.ID, o.Name, o.Description, o.Enabled, sel, o.Window, o.Aggregate,
			o.TargetPct, o.ExcludeMaintenance, o.AttributeDependencies, o.MinCoveragePct,
			o.ChannelID).Scan(&found)
		if errors.Is(err, pgx.ErrNoRows) {
			return o, fmt.Errorf("no such objective")
		}
	}
	if err != nil {
		// Wrapped, not translated. The API maps integrity violations to their statuses
		// centrally in writeStoreError, so a duplicate name becomes a 409 with the same
		// wording it has everywhere else in the product -- and a store that invented its
		// own message here would be the one resource that phrased it differently.
		return o, fmt.Errorf("save objective: %w", err)
	}
	return s.GetSLAObjective(ctx, o.TenantID, o.ID)
}

// DeleteSLAObjective removes an objective and, with it, its periods.
//
// The cascade is deliberate and is the one place this subsystem destroys evidence. The
// alternative -- orphaned periods for a commitment that no longer exists -- is a history
// page full of figures nobody can attribute to anything, which is worse than nothing. The
// audit row records who did it, and that row is not cascaded.
func (s *Store) DeleteSLAObjective(ctx context.Context, tenantID, id int64) error {
	tag, err := s.pool.Exec(ctx,
		`DELETE FROM sla_objectives WHERE tenant_id = $1 AND id = $2`, tenantID, id)
	if err != nil {
		return fmt.Errorf("delete objective: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("no such objective")
	}
	return nil
}

// EnabledSLAObjectives returns the objectives the evaluator should work on.
func (s *Store) EnabledSLAObjectives(ctx context.Context, tenantID int64) ([]model.SLAObjective, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT `+slaObjectiveColumns+`
		  FROM sla_objectives o
		  LEFT JOIN notify_channels c ON c.id = o.channel_id
		 WHERE o.tenant_id = $1 AND o.enabled
		 ORDER BY o.id`, tenantID)
	if err != nil {
		return nil, fmt.Errorf("list enabled objectives: %w", err)
	}
	defer rows.Close()

	var out []model.SLAObjective
	for rows.Next() {
		o, err := scanSLAObjective(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	return out, rows.Err()
}

// ---------------------------------------------------------------------------
// Periods
// ---------------------------------------------------------------------------

const slaPeriodColumns = `
	id, tenant_id, objective_id, name, window_kind, aggregate, target_pct,
	period_start, period_end, state, attained_pct, coverage_pct, compliance,
	budget_sec, consumed_sec, remaining_sec, burn_rate, exhausts_at,
	down_sec, dependency_sec, maintenance_sec, unknown_sec,
	devices, devices_measured, devices_missing, outages,
	worst_device, worst_pct, breached_at, risk_notified_at, evaluated_at, note`

func scanSLAPeriod(row pgx.Row) (model.SLAPeriod, error) {
	var p model.SLAPeriod
	err := row.Scan(&p.ID, &p.TenantID, &p.ObjectiveID, &p.Name, &p.Window, &p.Aggregate,
		&p.TargetPct, &p.PeriodStart, &p.PeriodEnd, &p.State, &p.AttainedPct,
		&p.CoveragePct, &p.Compliance, &p.BudgetSec, &p.ConsumedSec, &p.RemainingSec,
		&p.BurnRate, &p.ExhaustsAt, &p.DownSec, &p.DependencySec, &p.MaintenanceSec,
		&p.UnknownSec, &p.Devices, &p.DevicesMeasured, &p.DevicesMissing, &p.Outages,
		&p.WorstDevice, &p.WorstPct, &p.BreachedAt, &p.RiskNotifiedAt, &p.EvaluatedAt,
		&p.Note)
	return p, err
}

// SLAWriteResult says what an evaluation did, so the caller can decide whether to
// announce without re-reading the row it just wrote.
type SLAWriteResult struct {
	Period model.SLAPeriod
	// Wrote is false when the period was already closed and the upsert declined. The
	// evaluation is not an error in that case -- a scheduler that evaluates last month
	// one more time after it closed is behaving correctly -- so the caller logs nothing
	// and moves on.
	Wrote bool
	// NewlyBreached is true only on the evaluation that first found the budget gone.
	// This is what an announcement hangs off, and it is computed here, inside the
	// transaction that set breached_at, because deciding it in the caller means two
	// collectors can both decide yes.
	NewlyBreached bool
	// NewlyAtRisk likewise, for the warning.
	NewlyAtRisk bool
}

// UpsertSLAPeriod writes a period and its device rows as one act.
//
// Returns NewlyBreached/NewlyAtRisk based on what the row looked like BEFORE this write,
// read inside the same transaction with FOR UPDATE. That lock is the whole reason this
// is a transaction rather than three statements: without it, two collectors evaluating
// the same breached period both read a null breached_at, both set it, and both announce.
func (s *Store) UpsertSLAPeriod(ctx context.Context, p model.SLAPeriod,
	devices []model.SLADevicePeriod) (SLAWriteResult, error) {

	var res SLAWriteResult

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return res, fmt.Errorf("begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	// What is already there, if anything.
	var (
		existingID         *int64
		existingState      *string
		existingCompliance *string
		breachedAt         *time.Time
		riskAt             *time.Time
	)
	err = tx.QueryRow(ctx, `
		SELECT id, state, compliance, breached_at, risk_notified_at
		  FROM sla_periods
		 WHERE objective_id = $1 AND period_start = $2
		   FOR UPDATE`, p.ObjectiveID, p.PeriodStart).
		Scan(&existingID, &existingState, &existingCompliance, &breachedAt, &riskAt)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return res, fmt.Errorf("read current period: %w", err)
	}

	// A closed period is evidence and its figures are left exactly as they are. Whether
	// anybody has been TOLD about it is not one of its figures, though, so that question
	// is still asked here.
	//
	// This matters more than it looks, because of how a rolling window behaves: its
	// period ends at the most recent midnight, so it is already complete when it is
	// first evaluated and is written closed on that very first pass. Returning early
	// here without considering the announcement meant a rolling objective could never
	// announce anything at all -- the one evaluation that could have done so was also
	// the one that froze the period. A calendar month has the same hole in a narrower
	// form: a month that breaches in its final hour, with nothing evaluating it until
	// after midnight, closes and goes unannounced.
	//
	// The verdict used is the STORED one, not the freshly computed one. The stored
	// figures are the evidence; recomputing a closed period to decide what to say about
	// it would be announcing a number that is not the number on the page.
	if existingState != nil && *existingState == string(model.SLAClosed) {
		if existingCompliance != nil {
			switch model.SLACompliance(*existingCompliance) {
			case model.SLABreached:
				res.NewlyBreached = !announced(ctx, tx, *existingID, model.NotifySLABreach)
			case model.SLAAtRisk:
				res.NewlyAtRisk = !announced(ctx, tx, *existingID, model.NotifySLARisk) &&
					!announced(ctx, tx, *existingID, model.NotifySLABreach)
			}
		}
		if err := tx.Commit(ctx); err != nil {
			return res, err
		}
		got, err := s.GetSLAPeriod(ctx, p.TenantID, *existingID)
		if err != nil {
			return res, err
		}
		res.Period = got
		return res, nil
	}

	// Carry the detection marks forward, and decide whether anybody still needs telling.
	now := p.EvaluatedAt
	if now.IsZero() {
		now = time.Now().UTC()
	}
	p.BreachedAt = breachedAt
	p.RiskNotifiedAt = riskAt
	if p.Compliance == model.SLABreached && breachedAt == nil {
		p.BreachedAt = &now
	}
	if p.Compliance == model.SLAAtRisk && riskAt == nil && breachedAt == nil {
		p.RiskNotifiedAt = &now
	} else if p.Compliance == model.SLABreached && riskAt == nil {
		p.RiskNotifiedAt = &now
	}

	// Whether to announce is decided by whether a message EXISTS, not by whether these
	// timestamps were already set, and the distinction is load-bearing.
	//
	// The timestamps record when the product NOTICED. Using them as the dedup key
	// conflates that with whether it told anybody, and the two come apart in a case
	// that is not rare: an objective with no channel breaches on the 5th, somebody
	// attaches a channel on the 10th, and the team is never told about the breach at all
	// -- because the only evaluation that would have announced it happened before there
	// was anywhere to send it. The breach sits on a page nobody has open.
	//
	// So the question asked here is the one that was always meant: has a message for
	// this period and this kind actually been enqueued? The unique index on
	// (channel_id, sla_period_id, kind) guarantees at most one, this EXISTS is how the
	// product avoids relying on the index's error to find out, and both together mean a
	// breach is announced exactly once -- on the first evaluation at which there is both
	// a breach and somewhere to send it.
	//
	// A breach supersedes a warning: there is no point telling somebody their budget is
	// about to run out in the same minute as telling them it has.
	switch {
	case existingID == nil:
		// A period being inserted for the first time cannot have a message about it yet.
		res.NewlyBreached = p.Compliance == model.SLABreached
		res.NewlyAtRisk = p.Compliance == model.SLAAtRisk
	case p.Compliance == model.SLABreached:
		res.NewlyBreached = !announced(ctx, tx, *existingID, model.NotifySLABreach)
	case p.Compliance == model.SLAAtRisk:
		res.NewlyAtRisk = !announced(ctx, tx, *existingID, model.NotifySLARisk) &&
			!announced(ctx, tx, *existingID, model.NotifySLABreach)
	}

	err = tx.QueryRow(ctx, `
		INSERT INTO sla_periods
		    (tenant_id, objective_id, name, window_kind, aggregate, target_pct,
		     period_start, period_end, state, attained_pct, coverage_pct, compliance,
		     budget_sec, consumed_sec, remaining_sec, burn_rate, exhausts_at,
		     down_sec, dependency_sec, maintenance_sec, unknown_sec,
		     devices, devices_measured, devices_missing, outages,
		     worst_device, worst_pct, breached_at, risk_notified_at, evaluated_at, note)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,
		        $21,$22,$23,$24,$25,$26,$27,$28,$29,$30,$31)
		ON CONFLICT (objective_id, period_start) DO UPDATE SET
		     name = EXCLUDED.name,
		     window_kind = EXCLUDED.window_kind,
		     aggregate = EXCLUDED.aggregate,
		     target_pct = EXCLUDED.target_pct,
		     period_end = EXCLUDED.period_end,
		     state = EXCLUDED.state,
		     attained_pct = EXCLUDED.attained_pct,
		     coverage_pct = EXCLUDED.coverage_pct,
		     compliance = EXCLUDED.compliance,
		     budget_sec = EXCLUDED.budget_sec,
		     consumed_sec = EXCLUDED.consumed_sec,
		     remaining_sec = EXCLUDED.remaining_sec,
		     burn_rate = EXCLUDED.burn_rate,
		     exhausts_at = EXCLUDED.exhausts_at,
		     down_sec = EXCLUDED.down_sec,
		     dependency_sec = EXCLUDED.dependency_sec,
		     maintenance_sec = EXCLUDED.maintenance_sec,
		     unknown_sec = EXCLUDED.unknown_sec,
		     devices = EXCLUDED.devices,
		     devices_measured = EXCLUDED.devices_measured,
		     devices_missing = EXCLUDED.devices_missing,
		     outages = EXCLUDED.outages,
		     worst_device = EXCLUDED.worst_device,
		     worst_pct = EXCLUDED.worst_pct,
		     breached_at = EXCLUDED.breached_at,
		     risk_notified_at = EXCLUDED.risk_notified_at,
		     evaluated_at = EXCLUDED.evaluated_at,
		     note = EXCLUDED.note
		RETURNING id`,
		p.TenantID, p.ObjectiveID, p.Name, p.Window, p.Aggregate, p.TargetPct,
		p.PeriodStart, p.PeriodEnd, p.State, p.AttainedPct, p.CoveragePct, p.Compliance,
		p.BudgetSec, p.ConsumedSec, p.RemainingSec, p.BurnRate, p.ExhaustsAt,
		p.DownSec, p.DependencySec, p.MaintenanceSec, p.UnknownSec,
		p.Devices, p.DevicesMeasured, p.DevicesMissing, p.Outages,
		p.WorstDevice, p.WorstPct, p.BreachedAt, p.RiskNotifiedAt, now, p.Note).Scan(&p.ID)
	if err != nil {
		return res, fmt.Errorf("write period: %w", err)
	}

	// The device rows are replaced wholesale. An evaluation is a complete statement
	// about the period, and merging new rows into old ones would leave a device that has
	// since left the scope sitting in the table contributing to a figure it is no longer
	// part of.
	if _, err := tx.Exec(ctx,
		`DELETE FROM sla_device_periods WHERE period_id = $1`, p.ID); err != nil {
		return res, fmt.Errorf("clear device rows: %w", err)
	}
	for _, d := range devices {
		if _, err := tx.Exec(ctx, `
			INSERT INTO sla_device_periods
			    (tenant_id, period_id, device_id, hostname, site_name, role,
			     up_pct, coverage_pct, met, down_sec, dependency_sec, maintenance_sec,
			     unknown_sec, outages, longest_sec, mttr_sec, root_causes)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17)
			ON CONFLICT (period_id, hostname) DO NOTHING`,
			p.TenantID, p.ID, d.DeviceID, d.Hostname, d.SiteName, d.Role,
			d.UpPct, d.CoveragePct, d.Met, d.DownSec, d.DependencySec, d.MaintenanceSec,
			d.UnknownSec, d.Outages, d.LongestSec, d.MTTRSec, d.RootCauses); err != nil {
			return res, fmt.Errorf("write device row for %s: %w", d.Hostname, err)
		}
	}

	if err := tx.Commit(ctx); err != nil {
		return res, fmt.Errorf("commit: %w", err)
	}
	res.Period = p
	res.Wrote = true
	return res, nil
}

// announced reports whether a message of this kind has already been enqueued for a
// period. A read failure answers "yes", which withholds a message rather than risking a
// second copy: the page still shows the breach, and a duplicate announcement is the one
// that gets the channel muted.
func announced(ctx context.Context, tx pgx.Tx, periodID int64, kind model.NotifyKind) bool {
	if periodID == 0 {
		return false
	}
	var exists bool
	err := tx.QueryRow(ctx,
		`SELECT EXISTS (SELECT 1 FROM notify_outbox WHERE sla_period_id = $1 AND kind = $2)`,
		periodID, string(kind)).Scan(&exists)
	if err != nil {
		return true
	}
	return exists
}

// GetSLAPeriod reads one period.
func (s *Store) GetSLAPeriod(ctx context.Context, tenantID, id int64) (model.SLAPeriod, error) {
	return scanSLAPeriod(s.pool.QueryRow(ctx,
		`SELECT `+slaPeriodColumns+` FROM sla_periods WHERE tenant_id = $1 AND id = $2`,
		tenantID, id))
}

// CurrentSLAPeriod reads the open period of an objective, if there is one.
func (s *Store) CurrentSLAPeriod(ctx context.Context, tenantID, objectiveID int64) (model.SLAPeriod, error) {
	return scanSLAPeriod(s.pool.QueryRow(ctx,
		`SELECT `+slaPeriodColumns+`
		   FROM sla_periods
		  WHERE tenant_id = $1 AND objective_id = $2
		  ORDER BY period_start DESC
		  LIMIT 1`, tenantID, objectiveID))
}

// ListSLAPeriods returns an objective's history, newest first.
//
// This is the compliance record: "eleven of the last twelve months met" is a sentence a
// page can only write if the periods before this one were kept, which is the entire
// reason a closed period is frozen rather than recomputed.
func (s *Store) ListSLAPeriods(ctx context.Context, tenantID, objectiveID int64,
	limit int) ([]model.SLAPeriod, error) {

	if limit <= 0 || limit > 120 {
		limit = 24
	}
	rows, err := s.pool.Query(ctx,
		`SELECT `+slaPeriodColumns+`
		   FROM sla_periods
		  WHERE tenant_id = $1 AND objective_id = $2
		  ORDER BY period_start DESC
		  LIMIT $3`, tenantID, objectiveID, limit)
	if err != nil {
		return nil, fmt.Errorf("list periods: %w", err)
	}
	defer rows.Close()

	var out []model.SLAPeriod
	for rows.Next() {
		p, err := scanSLAPeriod(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// ListSLADevicePeriods returns the device contributions to one period, worst first.
func (s *Store) ListSLADevicePeriods(ctx context.Context, tenantID, periodID int64) ([]model.SLADevicePeriod, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id, tenant_id, period_id, device_id, hostname, site_name, role,
		       up_pct, coverage_pct, met, down_sec, dependency_sec, maintenance_sec,
		       unknown_sec, outages, longest_sec, mttr_sec, root_causes
		  FROM sla_device_periods
		 WHERE tenant_id = $1 AND period_id = $2
		 ORDER BY up_pct NULLS FIRST, hostname`, tenantID, periodID)
	if err != nil {
		return nil, fmt.Errorf("list device periods: %w", err)
	}
	defer rows.Close()

	var out []model.SLADevicePeriod
	for rows.Next() {
		var d model.SLADevicePeriod
		if err := rows.Scan(&d.ID, &d.TenantID, &d.PeriodID, &d.DeviceID, &d.Hostname,
			&d.SiteName, &d.Role, &d.UpPct, &d.CoveragePct, &d.Met, &d.DownSec,
			&d.DependencySec, &d.MaintenanceSec, &d.UnknownSec, &d.Outages,
			&d.LongestSec, &d.MTTRSec, &d.RootCauses); err != nil {
			return nil, fmt.Errorf("scan device period: %w", err)
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// SLAOverview is the headline for the whole page: how many commitments there are and how
// many are in trouble, so the nav can carry a count and the page can lead with the bad
// news rather than with an alphabetical list.
type SLAOverview struct {
	Objectives  int `json:"objectives"`
	Enabled     int `json:"enabled"`
	Meeting     int `json:"meeting"`
	AtRisk      int `json:"at_risk"`
	Breached    int `json:"breached"`
	Uncertified int `json:"uncertified"`
	NoData      int `json:"no_data"`
	// Evaluated is when the oldest current period was last recomputed, which is how a
	// page tells "everything is fine" from "nothing has run".
	Evaluated *time.Time `json:"evaluated_at,omitempty"`
}

// SLASummary counts the current state of every objective.
func (s *Store) SLASummary(ctx context.Context, tenantID int64) (SLAOverview, error) {
	var o SLAOverview
	err := s.pool.QueryRow(ctx, `
		WITH current AS (
		     SELECT o.id, o.enabled, p.compliance, p.evaluated_at
		       FROM sla_objectives o
		       LEFT JOIN LATERAL (
		            SELECT compliance, evaluated_at FROM sla_periods
		             WHERE objective_id = o.id
		             ORDER BY period_start DESC LIMIT 1
		       ) p ON TRUE
		      WHERE o.tenant_id = $1
		)
		SELECT count(*),
		       count(*) FILTER (WHERE enabled),
		       count(*) FILTER (WHERE compliance = 'meeting'),
		       count(*) FILTER (WHERE compliance = 'at_risk'),
		       count(*) FILTER (WHERE compliance = 'breached'),
		       count(*) FILTER (WHERE compliance = 'uncertified'),
		       count(*) FILTER (WHERE compliance IS NULL OR compliance = 'no_data'),
		       min(evaluated_at)
		  FROM current`, tenantID).
		Scan(&o.Objectives, &o.Enabled, &o.Meeting, &o.AtRisk, &o.Breached,
			&o.Uncertified, &o.NoData, &o.Evaluated)
	if err != nil {
		return o, fmt.Errorf("sla summary: %w", err)
	}
	return o, nil
}
