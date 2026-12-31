package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/pratapdalai/vantage-nms/internal/model"
)

// Report definitions, runs and rows.
//
// The write path here is deliberately two-phase: a run is inserted in state running
// before any measurement happens, and completed afterwards. The alternative -- compute
// everything and insert one finished row -- loses the fact that a report was attempted
// at all when the process dies in the middle of a long one, and a scheduled monthly
// report that silently never happened is worse than one that is recorded as failed. It
// also means the UI can show a report in progress rather than appearing to do nothing
// for twenty seconds.

const reportDefColumns = `
	d.id, d.tenant_id, d.name, d.kind, d.enabled, d.selector, d.period, d.options,
	d.schedule, d.schedule_hour, d.next_run_at, d.channel_id,
	COALESCE(c.name, ''), d.created_at, d.updated_at, d.created_by`

func scanReportDef(row pgx.Row) (model.ReportDef, error) {
	var (
		d           model.ReportDef
		sel, opts   []byte
		channelName string
	)
	err := row.Scan(&d.ID, &d.TenantID, &d.Name, &d.Kind, &d.Enabled, &sel, &d.Period, &opts,
		&d.Schedule, &d.ScheduleHour, &d.NextRunAt, &d.ChannelID,
		&channelName, &d.CreatedAt, &d.UpdatedAt, &d.CreatedBy)
	if err != nil {
		return d, err
	}
	d.ChannelName = channelName
	// A selector or an options blob that will not parse is reported rather than
	// swallowed. An empty selector means "the whole estate", so a silent fallback here
	// would widen a scoped report to everything and the figures would change without
	// anybody editing anything.
	if len(sel) > 0 {
		if err := json.Unmarshal(sel, &d.Selector); err != nil {
			return d, fmt.Errorf("report %d has an unreadable selector: %w", d.ID, err)
		}
	}
	if len(opts) > 0 {
		if err := json.Unmarshal(opts, &d.Options); err != nil {
			return d, fmt.Errorf("report %d has unreadable options: %w", d.ID, err)
		}
	}
	return d, nil
}

// ListReportDefs returns the saved reports, each with its most recent run.
//
// The lateral join is what makes the catalogue useful rather than decorative: a list of
// report names tells an operator nothing about whether any of them have ever produced
// anything, and "ran 3 hours ago, 412 rows" is the whole of what they came to find out.
func (s *Store) ListReportDefs(ctx context.Context, tenantID int64) ([]model.ReportDef, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT `+reportDefColumns+`,
		       r.id, r.state, r.started_at, r.finished_at, r.row_count, r.summary,
		       r.period_start, r.period_end, r.error
		FROM report_defs d
		LEFT JOIN notify_channels c ON c.id = d.channel_id
		LEFT JOIN LATERAL (
			SELECT id, state, started_at, finished_at, row_count, summary,
			       period_start, period_end, error
			FROM report_runs
			WHERE def_id = d.id
			ORDER BY started_at DESC
			LIMIT 1
		) r ON TRUE
		WHERE d.tenant_id = $1
		ORDER BY d.name`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []model.ReportDef
	for rows.Next() {
		var (
			d            model.ReportDef
			sel, opts    []byte
			channelName  string
			runID        *int64
			runState     *string
			runStarted   *time.Time
			runFinished  *time.Time
			runRows      *int
			runSummary   []byte
			runStart     *time.Time
			runEnd       *time.Time
			runErr       *string
			scanSelector = func() error {
				if len(sel) > 0 {
					if err := json.Unmarshal(sel, &d.Selector); err != nil {
						return err
					}
				}
				if len(opts) > 0 {
					return json.Unmarshal(opts, &d.Options)
				}
				return nil
			}
		)
		if err := rows.Scan(&d.ID, &d.TenantID, &d.Name, &d.Kind, &d.Enabled, &sel, &d.Period,
			&opts, &d.Schedule, &d.ScheduleHour, &d.NextRunAt, &d.ChannelID, &channelName,
			&d.CreatedAt, &d.UpdatedAt, &d.CreatedBy,
			&runID, &runState, &runStarted, &runFinished, &runRows, &runSummary,
			&runStart, &runEnd, &runErr); err != nil {
			return nil, err
		}
		if err := scanSelector(); err != nil {
			return nil, fmt.Errorf("report %d is unreadable: %w", d.ID, err)
		}
		d.ChannelName = channelName
		if runID != nil {
			run := model.ReportRun{
				ID: *runID, TenantID: tenantID, DefID: &d.ID, Name: d.Name, Kind: d.Kind,
				RowCount: derefInt(runRows), StartedAt: derefTime(runStarted),
				FinishedAt: runFinished, Error: derefStr(runErr),
				PeriodStart: derefTime(runStart), PeriodEnd: derefTime(runEnd),
			}
			if runState != nil {
				run.State = model.ReportRunState(*runState)
			}
			if len(runSummary) > 0 {
				_ = json.Unmarshal(runSummary, &run.Summary)
			}
			d.LastRun = &run
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func derefInt(p *int) int {
	if p == nil {
		return 0
	}
	return *p
}

func derefStr(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

func derefTime(p *time.Time) time.Time {
	if p == nil {
		return time.Time{}
	}
	return *p
}

// GetReportDef reads one saved report.
func (s *Store) GetReportDef(ctx context.Context, tenantID, id int64) (model.ReportDef, error) {
	return scanReportDef(s.pool.QueryRow(ctx, `
		SELECT `+reportDefColumns+`
		FROM report_defs d
		LEFT JOIN notify_channels c ON c.id = d.channel_id
		WHERE d.tenant_id = $1 AND d.id = $2`, tenantID, id))
}

// SaveReportDef inserts or updates a definition and returns it as stored.
func (s *Store) SaveReportDef(ctx context.Context, d model.ReportDef) (model.ReportDef, error) {
	sel, err := json.Marshal(d.Selector)
	if err != nil {
		return d, err
	}
	opts, err := json.Marshal(d.Options)
	if err != nil {
		return d, err
	}

	if d.ID == 0 {
		var id int64
		err = s.pool.QueryRow(ctx, `
			INSERT INTO report_defs (tenant_id, name, kind, enabled, selector, period,
				options, schedule, schedule_hour, next_run_at, channel_id, created_by)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
			RETURNING id`,
			d.TenantID, d.Name, d.Kind, d.Enabled, sel, d.Period, opts,
			d.Schedule, d.ScheduleHour, d.NextRunAt, d.ChannelID, d.CreatedBy).Scan(&id)
		if err != nil {
			return d, err
		}
		d.ID = id
	} else {
		ct, err := s.pool.Exec(ctx, `
			UPDATE report_defs
			SET name = $3, kind = $4, enabled = $5, selector = $6, period = $7,
			    options = $8, schedule = $9, schedule_hour = $10, next_run_at = $11,
			    channel_id = $12, updated_at = now()
			WHERE tenant_id = $1 AND id = $2`,
			d.TenantID, d.ID, d.Name, d.Kind, d.Enabled, sel, d.Period, opts,
			d.Schedule, d.ScheduleHour, d.NextRunAt, d.ChannelID)
		if err != nil {
			return d, err
		}
		if ct.RowsAffected() == 0 {
			return d, ErrNotFound
		}
	}
	return s.GetReportDef(ctx, d.TenantID, d.ID)
}

// DeleteReportDef removes a definition. Its runs survive: see the migration header.
func (s *Store) DeleteReportDef(ctx context.Context, tenantID, id int64) error {
	ct, err := s.pool.Exec(ctx,
		`DELETE FROM report_defs WHERE tenant_id = $1 AND id = $2`, tenantID, id)
	if err != nil {
		return err
	}
	if ct.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// StartDueReport takes the next definition whose time has come and records its run, or returns
// false if there is none. The run is nil if the previous one is still going: that report is
// left out this time.
//
// FOR UPDATE SKIP LOCKED and an immediate advance of next_run_at inside the same
// transaction, so two collectors never run the same monthly report twice. Running it
// twice is not harmless: the second run is a second piece of evidence with the same
// name and window, and whoever reads the list later has to work out which figure was
// quoted.
//
// One at a time, and the run in the same transaction, because a server that stops in between
// would otherwise leave reports that are no longer due and that nobody has begun. With a run
// there is something for Recover to find.
func (s *Store) StartDueReport(ctx context.Context, now time.Time, node string) (model.ReportDef, *model.ReportRun, bool, error) {
	var def model.ReportDef
	var run *model.ReportRun
	found := false
	err := s.InTx(ctx, func(tx pgx.Tx) error {
		def, run, found = model.ReportDef{}, nil, false
		var id int64
		err := tx.QueryRow(ctx, `
			SELECT id FROM report_defs
			 WHERE enabled AND schedule <> 'off' AND next_run_at <= $1
			 ORDER BY next_run_at, id
			 LIMIT 1
			   FOR UPDATE SKIP LOCKED`, now).Scan(&id)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if def, err = scanReportDef(tx.QueryRow(ctx, `
			SELECT `+reportDefColumns+`
			FROM report_defs d
			LEFT JOIN notify_channels c ON c.id = d.channel_id
			WHERE d.id = $1`, id)); err != nil {
			return err
		}
		var next *time.Time
		if at, ok := def.Schedule.Next(now, def.ScheduleHour); ok {
			next = &at
		}
		if _, err := tx.Exec(ctx,
			`UPDATE report_defs SET next_run_at = $2 WHERE id = $1`, id, next); err != nil {
			return err
		}
		found = true
		busy, err := reportRunning(ctx, tx, def.TenantID, id)
		if err != nil || busy {
			return err
		}
		start, end := def.Period.Resolve(now)
		r, err := startReportRun(ctx, tx, model.ReportRun{
			TenantID: def.TenantID, DefID: &id, Name: def.Name, Kind: def.Kind,
			Selector: def.Selector, Options: def.Options,
			PeriodStart: start.UTC(), PeriodEnd: end.UTC(),
			Trigger: "schedule", CreatedBy: "scheduler",
		}, node)
		run = &r
		return err
	})
	if err != nil {
		return def, nil, false, err
	}
	return def, run, found, nil
}

// ---------------------------------------------------------------------------
// Runs
// ---------------------------------------------------------------------------

const reportRunColumns = `
	id, tenant_id, def_id, name, kind, selector, options, period_start, period_end,
	state, trigger, started_at, finished_at, duration_ms, error, summary, row_count,
	created_by`

func scanReportRun(row pgx.Row) (model.ReportRun, error) {
	var (
		r               model.ReportRun
		sel, opts, summ []byte
	)
	err := row.Scan(&r.ID, &r.TenantID, &r.DefID, &r.Name, &r.Kind, &sel, &opts,
		&r.PeriodStart, &r.PeriodEnd, &r.State, &r.Trigger, &r.StartedAt, &r.FinishedAt,
		&r.DurationMs, &r.Error, &summ, &r.RowCount, &r.CreatedBy)
	if err != nil {
		return r, err
	}
	if len(sel) > 0 {
		_ = json.Unmarshal(sel, &r.Selector)
	}
	if len(opts) > 0 {
		_ = json.Unmarshal(opts, &r.Options)
	}
	if len(summ) > 0 {
		_ = json.Unmarshal(summ, &r.Summary)
	}
	return r, nil
}

// StartReportRun records that a report is being computed, before it is.
// node is the server that is going to compute it.
func (s *Store) StartReportRun(ctx context.Context, r model.ReportRun, node string) (model.ReportRun, error) {
	return startReportRun(ctx, s.pool, r, node)
}

func startReportRun(ctx context.Context, q rowQuerier, r model.ReportRun, node string) (model.ReportRun, error) {
	sel, err := json.Marshal(r.Selector)
	if err != nil {
		return r, err
	}
	opts, err := json.Marshal(r.Options)
	if err != nil {
		return r, err
	}
	var id int64
	err = q.QueryRow(ctx, `
		INSERT INTO report_runs (tenant_id, def_id, name, kind, selector, options,
			period_start, period_end, state, trigger, created_by, node)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,'running',$9,$10,$11)
		RETURNING id`,
		r.TenantID, r.DefID, r.Name, r.Kind, sel, opts,
		r.PeriodStart, r.PeriodEnd, r.Trigger, r.CreatedBy, node).Scan(&id)
	if err != nil {
		return r, err
	}
	r.ID = id
	r.State = model.RunRunning
	return r, nil
}

// FinishReportRun completes a run, successfully or otherwise. It may be asked again when it is
// not known whether the first answer got lost. ErrNotFound says that the run was ended in
// another way, or deleted.
func (s *Store) FinishReportRun(ctx context.Context, tenantID, id int64,
	summary map[string]any, rowCount int, runErr error) error {

	state := model.RunComplete
	msg := ""
	if runErr != nil {
		state = model.RunFailed
		// Bounded: a database error can carry a whole statement, and a report page is
		// not the place to print one.
		msg = truncateError(runErr.Error(), 500)
	}
	summ, err := json.Marshal(summary)
	if err != nil {
		summ = []byte(`{}`)
	}
	ct, err := s.pool.Exec(ctx, `
		UPDATE report_runs
		SET state = $3, finished_at = now(),
		    duration_ms = GREATEST(0, (EXTRACT(EPOCH FROM (now() - started_at)) * 1000)::int),
		    error = $4, summary = $5, row_count = $6
		WHERE tenant_id = $1 AND id = $2 AND state = 'running'`,
		tenantID, id, state, msg, summ, rowCount)
	if err != nil {
		return err
	}
	if ct.RowsAffected() == 0 {
		return endedAs(ctx, s.pool, tenantID, id, state)
	}
	return nil
}

// endedAs is what to answer about a run that is not running: nothing, if it has ended the way
// it was meant to.
func endedAs(ctx context.Context, q rowQuerier, tenantID, id int64, state model.ReportRunState) error {
	var is model.ReportRunState
	err := q.QueryRow(ctx, `SELECT state FROM report_runs WHERE tenant_id = $1 AND id = $2`, tenantID, id).Scan(&is)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && is != state {
		return ErrNotFound
	}
	return err
}

// InterruptReportRun ends a run that its server could not go on with, through no fault of the
// report. A scheduled one is made due again, on the terms on which Recover does that for a
// server that is gone. It may be asked again, as FinishReportRun may.
func (s *Store) InterruptReportRun(ctx context.Context, tenantID, id int64, why string) error {
	return s.InTx(ctx, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			UPDATE report_runs SET state = 'failed', finished_at = now(), abandoned = TRUE, error = $3
			 WHERE tenant_id = $1 AND id = $2 AND state = 'running'`, tenantID, id, truncateError(why, 500))
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return endedAs(ctx, tx, tenantID, id, model.RunFailed)
		}
		return repeatAbandonedReports(ctx, tx)
	})
}

// repeatAbandonedReports makes the scheduled reports due again that have been abandoned in this
// transaction. Once more, and not again after that: it may be the report that stops the server.
func repeatAbandonedReports(ctx context.Context, tx pgx.Tx) error {
	_, err := tx.Exec(ctx, `
		UPDATE report_defs d SET next_run_at = now()
		 WHERE d.enabled AND d.schedule <> 'off'
		   AND 1 = (SELECT count(*) FROM report_runs r
		             WHERE r.def_id = d.id AND r.abandoned AND r.trigger = 'schedule'
		               AND r.started_at > now() - interval '20 hours')
		   AND EXISTS (SELECT 1 FROM report_runs r
		             WHERE r.def_id = d.id AND r.abandoned AND r.trigger = 'schedule' AND r.finished_at = now())`)
	return err
}

func truncateError(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "…"
}

// ReportRunFilter narrows the run list.
type ReportRunFilter struct {
	Kind   string
	DefID  int64
	State  string
	Limit  int
	Offset int
}

// ListReportRuns returns runs newest first, with the total for pagination.
func (s *Store) ListReportRuns(ctx context.Context, tenantID int64, f ReportRunFilter) ([]model.ReportRun, int, error) {
	where := []string{"tenant_id = $1"}
	args := []any{tenantID}
	add := func(clause string, v any) {
		args = append(args, v)
		where = append(where, fmt.Sprintf(clause, len(args)))
	}
	if f.Kind != "" {
		add("kind = $%d", f.Kind)
	}
	if f.DefID != 0 {
		add("def_id = $%d", f.DefID)
	}
	if f.State != "" {
		add("state = $%d", f.State)
	}
	cond := strings.Join(where, " AND ")

	var total int
	if err := s.pool.QueryRow(ctx,
		`SELECT count(*) FROM report_runs WHERE `+cond, args...).Scan(&total); err != nil {
		return nil, 0, err
	}

	limit := f.Limit
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	args = append(args, limit, f.Offset)
	rows, err := s.pool.Query(ctx, `
		SELECT `+reportRunColumns+` FROM report_runs
		WHERE `+cond+`
		ORDER BY started_at DESC
		LIMIT $`+fmt.Sprint(len(args)-1)+` OFFSET $`+fmt.Sprint(len(args)), args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	var out []model.ReportRun
	for rows.Next() {
		r, err := scanReportRun(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, r)
	}
	return out, total, rows.Err()
}

// GetReportRun reads one run.
func (s *Store) GetReportRun(ctx context.Context, tenantID, id int64) (model.ReportRun, error) {
	return scanReportRun(s.pool.QueryRow(ctx,
		`SELECT `+reportRunColumns+` FROM report_runs WHERE tenant_id = $1 AND id = $2`,
		tenantID, id))
}

// DeleteReportRun removes a run and its rows.
func (s *Store) DeleteReportRun(ctx context.Context, tenantID, id int64) error {
	ct, err := s.pool.Exec(ctx,
		`DELETE FROM report_runs WHERE tenant_id = $1 AND id = $2`, tenantID, id)
	if err != nil {
		return err
	}
	if ct.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// ---------------------------------------------------------------------------
// Rows
// ---------------------------------------------------------------------------

// WriteReportRows bulk-inserts a run's rows via COPY.
//
// A capacity report over a large estate is tens of thousands of rows, and inserting
// them one at a time would make the report's own write slower than the measurement it
// is reporting on.
func (s *Store) WriteReportRows(ctx context.Context, tenantID int64, rows []model.ReportRow) (int64, error) {
	if len(rows) == 0 {
		return 0, nil
	}
	tuples := make([][]any, 0, len(rows))
	for _, r := range rows {
		metrics, err := json.Marshal(r.Metrics)
		if err != nil {
			return 0, err
		}
		tuples = append(tuples, []any{
			r.RunID, tenantID, r.DeviceID, r.IfID, r.Subject, r.Detail,
			r.SiteName, r.Role, r.SortKey, metrics,
		})
	}
	return s.pool.CopyFrom(ctx,
		pgx.Identifier{"report_rows"},
		[]string{"run_id", "tenant_id", "device_id", "if_id", "subject", "detail",
			"site_name", "role", "sort_key", "metrics"},
		pgx.CopyFromRows(tuples),
	)
}

// ListReportRows returns a run's rows in report order.
//
// Ascending or descending is decided by the kind, not by the caller: worst
// availability first, highest utilisation first. The sort key is written with that in
// mind by the computation, so this is one ORDER BY rather than a per-kind branch.
func (s *Store) ListReportRows(ctx context.Context, tenantID, runID int64, limit, offset int) ([]model.ReportRow, int, error) {
	var total int
	if err := s.pool.QueryRow(ctx,
		`SELECT count(*) FROM report_rows WHERE tenant_id = $1 AND run_id = $2`,
		tenantID, runID).Scan(&total); err != nil {
		return nil, 0, err
	}
	if limit <= 0 || limit > 5000 {
		limit = 200
	}
	rows, err := s.pool.Query(ctx, `
		SELECT id, run_id, device_id, if_id, subject, detail, site_name, role,
		       sort_key, metrics
		FROM report_rows
		WHERE tenant_id = $1 AND run_id = $2
		ORDER BY sort_key, subject
		LIMIT $3 OFFSET $4`, tenantID, runID, limit, offset)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	var out []model.ReportRow
	for rows.Next() {
		var (
			r       model.ReportRow
			metrics []byte
		)
		if err := rows.Scan(&r.ID, &r.RunID, &r.DeviceID, &r.IfID, &r.Subject, &r.Detail,
			&r.SiteName, &r.Role, &r.SortKey, &metrics); err != nil {
			return nil, 0, err
		}
		if len(metrics) > 0 {
			if err := json.Unmarshal(metrics, &r.Metrics); err != nil {
				return nil, 0, err
			}
		}
		out = append(out, r)
	}
	return out, total, rows.Err()
}

// EachReportRow streams every row of a run in report order.
//
// The export uses this rather than ListReportRows: a CSV of forty thousand rows should
// not be assembled in memory before the first byte is written, and the reader of an
// export has no use for pagination.
func (s *Store) EachReportRow(ctx context.Context, tenantID, runID int64,
	fn func(model.ReportRow) error) error {

	rows, err := s.pool.Query(ctx, `
		SELECT id, run_id, device_id, if_id, subject, detail, site_name, role,
		       sort_key, metrics
		FROM report_rows
		WHERE tenant_id = $1 AND run_id = $2
		ORDER BY sort_key, subject`, tenantID, runID)
	if err != nil {
		return err
	}
	defer rows.Close()

	for rows.Next() {
		var (
			r       model.ReportRow
			metrics []byte
		)
		if err := rows.Scan(&r.ID, &r.RunID, &r.DeviceID, &r.IfID, &r.Subject, &r.Detail,
			&r.SiteName, &r.Role, &r.SortKey, &metrics); err != nil {
			return err
		}
		if len(metrics) > 0 {
			if err := json.Unmarshal(metrics, &r.Metrics); err != nil {
				return err
			}
		}
		if err := fn(r); err != nil {
			return err
		}
	}
	return rows.Err()
}

// PruneReportRuns drops runs older than the retention period.
//
// A run that is still computing is never pruned, whatever its age says: a report that
// has been running for a month is a bug worth seeing rather than evidence worth
// deleting, and removing it would remove the only trace of it.
func (s *Store) PruneReportRuns(ctx context.Context, olderThan time.Duration) (int64, error) {
	if olderThan <= 0 {
		return 0, nil
	}
	ct, err := s.pool.Exec(ctx, `
		DELETE FROM report_runs
		WHERE state <> 'running' AND started_at < now() - $1::interval`,
		olderThan.String())
	if err != nil {
		return 0, err
	}
	return ct.RowsAffected(), nil
}

// ErrReportBusy is returned when a report is asked to run while its previous run is
// still going. Refusing is the right answer: two concurrent runs of the same report
// produce two pieces of evidence for the same window, and whoever reads them later has
// to work out which figure was quoted.
var ErrReportBusy = errors.New("this report is already running")

// ReportRunning reports whether a definition has a run in progress.
func (s *Store) ReportRunning(ctx context.Context, tenantID, defID int64) (bool, error) {
	return reportRunning(ctx, s.pool, tenantID, defID)
}

func reportRunning(ctx context.Context, q rowQuerier, tenantID, defID int64) (bool, error) {
	var n int
	err := q.QueryRow(ctx, `
		SELECT count(*) FROM report_runs
		WHERE tenant_id = $1 AND def_id = $2 AND state = 'running'
		  AND started_at > now() - interval '1 hour'`,
		tenantID, defID).Scan(&n)
	return n > 0, err
}
