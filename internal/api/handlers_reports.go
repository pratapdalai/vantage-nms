package api

import (
	"encoding/csv"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/pratapdalai/vantage-nms/internal/model"
	"github.com/pratapdalai/vantage-nms/internal/reporting"
	"github.com/pratapdalai/vantage-nms/internal/store"
)

// The reporting surface.
//
// Two things here are different from the rest of the API and both follow from a report
// being evidence rather than a view.
//
// RUNNING IS A WRITE. A report takes a measurable amount of database work and leaves a
// stored run behind, so it is a POST behind the writer gate even though it changes
// nothing about the network. Putting it behind a GET would also mean a browser prefetch
// or a refresh could produce a second piece of evidence for the same window.
//
// READING IS NOT. Everything a finished run contains has already passed the
// suppression, redaction and scoping rules of the subsystems it was built from -- there
// are no credentials in a utilisation percentile -- so any signed-in reader can open one
// and take a copy. A report nobody below operator can read is a report that gets
// screenshotted into an email instead, which is worse for every reason.

// handleReportCatalog publishes the vocabulary: the kinds, the windows, the schedules,
// the metrics a capacity report can be built on, and the columns each kind produces.
//
// Served rather than duplicated in the UI so that a column's label and the explanation
// under it come from the same place as the computation that fills it. The alternative
// is a page that says "Fit" with no answer to "fit of what", which is how a column
// nobody understands becomes a column nobody trusts.
func (s *Server) handleReportCatalog(w http.ResponseWriter, r *http.Request) {
	type kindInfo struct {
		Kind        model.ReportKind     `json:"kind"`
		Label       string               `json:"label"`
		SubjectNoun string               `json:"subject_noun"`
		Columns     []model.ReportColumn `json:"columns"`
		Defaults    model.ReportOptions  `json:"defaults"`
	}
	kinds := make([]kindInfo, 0, len(model.ReportKinds))
	for _, k := range model.ReportKinds {
		kinds = append(kinds, kindInfo{
			Kind: k, Label: k.Label(), SubjectNoun: k.SubjectNoun(),
			Columns: model.ReportColumns(k), Defaults: model.DefaultReportOptions(k),
		})
	}

	type periodInfo struct {
		Period model.ReportPeriod `json:"period"`
		Label  string             `json:"label"`
		Start  time.Time          `json:"start"`
		End    time.Time          `json:"end"`
	}
	now := time.Now()
	periods := make([]periodInfo, 0, len(model.ReportPeriods))
	for _, p := range model.ReportPeriods {
		start, end := p.Resolve(now)
		// The resolved dates are served with the labels so the editor can show what
		// "last calendar quarter" currently means. A period that is only a name is a
		// period somebody has to work out in their head before they trust the report.
		periods = append(periods, periodInfo{Period: p, Label: p.Label(), Start: start, End: end})
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"kinds":             kinds,
		"periods":           periods,
		"schedules":         model.ReportSchedules,
		"capacity_metrics":  model.CapacityMetrics,
		"scheduler_running": s.d.Reports != nil && s.d.Reports.Enabled(),
	})
}

// handleListReportDefs serves the saved reports, each with its most recent run.
func (s *Server) handleListReportDefs(w http.ResponseWriter, r *http.Request) {
	defs, err := s.d.Store.ListReportDefs(r.Context(), tenantOf(r))
	if err != nil {
		writeStoreError(w, err)
		return
	}
	if defs == nil {
		defs = []model.ReportDef{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"reports":           defs,
		"scheduler_running": s.d.Reports != nil && s.d.Reports.Enabled(),
	})
}

type reportDefRequest struct {
	Name         string               `json:"name"`
	Kind         model.ReportKind     `json:"kind"`
	Enabled      *bool                `json:"enabled"`
	Selector     model.Selector       `json:"selector"`
	Period       model.ReportPeriod   `json:"period"`
	Options      model.ReportOptions  `json:"options"`
	Schedule     model.ReportSchedule `json:"schedule"`
	ScheduleHour *int                 `json:"schedule_hour"`
	ChannelID    *int64               `json:"channel_id"`
}

// handleSaveReportDef creates or updates a saved report.
func (s *Server) handleSaveReportDef(w http.ResponseWriter, r *http.Request) {
	var req reportDefRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "malformed request body")
		return
	}

	def := model.ReportDef{
		TenantID: tenantOf(r),
		Name:     strings.TrimSpace(req.Name),
		Kind:     req.Kind,
		Enabled:  true,
		Selector: req.Selector,
		Period:   req.Period,
		Options:  req.Options,
		Schedule: req.Schedule,
	}
	if req.Enabled != nil {
		def.Enabled = *req.Enabled
	}
	if req.ScheduleHour != nil {
		def.ScheduleHour = *req.ScheduleHour
	} else {
		def.ScheduleHour = 6
	}
	if def.Period == "" {
		def.Period = model.PeriodLast30d
	}
	if def.Schedule == "" {
		def.Schedule = model.ScheduleOff
	}

	if idStr := chi.URLParam(r, "id"); idStr != "" {
		id, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid report id")
			return
		}
		existing, err := s.d.Store.GetReportDef(r.Context(), def.TenantID, id)
		if err != nil {
			writeStoreError(w, err)
			return
		}
		def.ID = existing.ID
		def.CreatedBy = existing.CreatedBy
	} else {
		def.CreatedBy = actorOf(r)
	}

	if msg := validateReportDef(&def); msg != "" {
		writeError(w, http.StatusBadRequest, msg)
		return
	}

	// A channel that cannot carry a report is refused here rather than at delivery
	// time. The alternative is a report that saves cleanly, runs on the first of the
	// month, and fails to announce itself with an error nobody is looking at.
	if def.ChannelID = req.ChannelID; def.ChannelID != nil {
		ch, err := s.d.Store.GetChannel(r.Context(), def.TenantID, *def.ChannelID)
		if err != nil {
			writeError(w, http.StatusBadRequest, "that notification channel does not exist")
			return
		}
		if !model.ReportDeliverable(ch.Kind) {
			writeError(w, http.StatusBadRequest, fmt.Sprintf(
				"%q is a %s channel, which pages somebody. A report is not a fault, and the "+
					"first one to arrive at six in the morning is the last thing anybody "+
					"reads from that integration before muting it — which then loses the "+
					"real page too. Send reports to a chat, webhook or email channel.",
				ch.Name, ch.Kind))
			return
		}
	}

	// Give a newly scheduled report its first run time now, rather than waiting for
	// the scheduler to notice: an operator who sets a schedule expects the page to tell
	// them when it will next run.
	if def.Schedule != model.ScheduleOff && def.Enabled {
		if next, ok := def.Schedule.Next(time.Now().UTC(), def.ScheduleHour); ok {
			def.NextRunAt = &next
		}
	}

	saved, err := s.d.Store.SaveReportDef(r.Context(), def)
	if err != nil {
		writeStoreError(w, err)
		return
	}

	detail := map[string]any{
		"name": saved.Name, "kind": string(saved.Kind), "period": string(saved.Period),
		"schedule": string(saved.Schedule), "enabled": saved.Enabled,
		"scope": describeSelector(saved.Selector),
	}
	if saved.Kind == model.ReportAvailability {
		// Recorded explicitly: these two decide whether downtime counts against a
		// device, which is the difference between a figure that meets an SLA and one
		// that does not.
		detail["exclude_maintenance"] = saved.Options.ExcludeMaintenance
		detail["attribute_dependencies"] = saved.Options.AttributeDependencies
		detail["sla_target"] = saved.Options.SLATarget
	}
	_ = s.d.Store.Audit(r.Context(), store.AuditEntry{
		TenantID: saved.TenantID, Actor: actorOf(r), Action: model.AuditReportSave,
		ObjectKind: "report", ObjectID: strconv.FormatInt(saved.ID, 10),
		Detail: detail, SourceIP: clientIP(r),
	})
	writeJSON(w, http.StatusOK, saved)
}

// validateReportDef refuses what cannot work, with the reason.
func validateReportDef(def *model.ReportDef) string {
	if def.Name == "" {
		return "a report needs a name"
	}
	if len(def.Name) > 120 {
		return "that name is too long"
	}
	if !def.Kind.Valid() {
		return fmt.Sprintf("%q is not a kind of report this product knows how to compute", def.Kind)
	}
	if !def.Period.Valid() {
		return fmt.Sprintf("%q is not a reporting period", def.Period)
	}
	if !def.Schedule.Valid() {
		return fmt.Sprintf("%q is not a schedule", def.Schedule)
	}
	if def.ScheduleHour < 0 || def.ScheduleHour > 23 {
		return "the scheduled hour must be between 0 and 23 (UTC)"
	}
	if def.Options.SLATarget < 0 || def.Options.SLATarget > 100 {
		return "an availability target has to be a percentage"
	}
	if def.Kind == model.ReportCapacity {
		if def.Options.Metric == "" {
			def.Options.Metric = model.MetricIfUtilOutPct
		}
		known := false
		for _, m := range model.CapacityMetrics {
			if m == def.Options.Metric {
				known = true
			}
		}
		if !known {
			// A capacity report on a metric with no ceiling is arithmetic with nothing
			// to aim at: "when does this counter run out" has no answer.
			return fmt.Sprintf("%q is not a metric with a capacity to run out of; "+
				"a capacity report needs a percentage of something bounded", def.Options.Metric)
		}
		if def.Options.ThresholdPct <= 0 || def.Options.ThresholdPct > 100 {
			return "the threshold has to be a percentage between 1 and 100"
		}
		if def.Options.MinFit < 0 || def.Options.MinFit > 1 {
			return "the fit floor is between 0 and 1"
		}
		if def.Options.TopN < 0 || def.Options.TopN > 5000 {
			return "keep at most 5000 rows, or 0 for all of them"
		}
	}
	return ""
}

// handleDeleteReportDef removes a definition. Its runs survive on purpose.
func (s *Server) handleDeleteReportDef(w http.ResponseWriter, r *http.Request) {
	id, err := pathInt64(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid report id")
		return
	}
	if err := s.d.Store.DeleteReportDef(r.Context(), tenantOf(r), id); err != nil {
		writeStoreError(w, err)
		return
	}
	_ = s.d.Store.Audit(r.Context(), store.AuditEntry{
		TenantID: tenantOf(r), Actor: actorOf(r), Action: model.AuditReportDelete,
		ObjectKind: "report", ObjectID: strconv.FormatInt(id, 10),
		Detail: map[string]any{
			"runs_kept": "the runs this report produced are evidence and are not deleted with it",
		},
		SourceIP: clientIP(r),
	})
	writeJSON(w, http.StatusOK, map[string]any{"deleted": id})
}

type runRequest struct {
	// Period overrides the definition's window with another preset.
	Period model.ReportPeriod `json:"period,omitempty"`
	// Start and End override it with an arbitrary one, for the incident review case.
	Start *time.Time `json:"period_start,omitempty"`
	End   *time.Time `json:"period_end,omitempty"`
}

// handleRunReport starts a run and answers immediately.
//
// 202 rather than 200: the figures are not ready, and a report over a long window takes
// seconds. Answering with the run row means the page has something to poll, which is
// what stops an operator pressing the button four more times.
func (s *Server) handleRunReport(w http.ResponseWriter, r *http.Request) {
	if s.d.Reports == nil {
		writeError(w, http.StatusServiceUnavailable, "reporting is not available on this node")
		return
	}
	id, err := pathInt64(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid report id")
		return
	}
	def, err := s.d.Store.GetReportDef(r.Context(), tenantOf(r), id)
	if err != nil {
		writeStoreError(w, err)
		return
	}

	var req runRequest
	if r.ContentLength > 0 {
		if err := decodeJSON(r, &req); err != nil {
			writeError(w, http.StatusBadRequest, "malformed request body")
			return
		}
	}
	window, msg := resolveWindow(def, req)
	if msg != "" {
		writeError(w, http.StatusBadRequest, msg)
		return
	}

	// Refused rather than queued. Two concurrent runs of one report produce two pieces
	// of evidence for the same window, and whoever is later asked which figure was
	// quoted cannot say.
	if busy, err := s.d.Store.ReportRunning(r.Context(), def.TenantID, def.ID); err == nil && busy {
		writeError(w, http.StatusConflict, "this report is already running")
		return
	}

	run, err := s.d.Reports.Start(r.Context(), reporting.RunRequest{
		TenantID: def.TenantID, Def: def, Window: window,
		Trigger: "manual", Actor: actorOf(r),
	})
	if err != nil {
		if errors.Is(err, reporting.ErrTooManyRows) {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeStoreError(w, err)
		return
	}

	_ = s.d.Store.Audit(r.Context(), store.AuditEntry{
		TenantID: def.TenantID, Actor: actorOf(r), Action: model.AuditReportRun,
		ObjectKind: "report_run", ObjectID: strconv.FormatInt(run.ID, 10),
		Detail: map[string]any{
			"report": def.Name, "kind": string(def.Kind),
			"period_start": run.PeriodStart.UTC().Format(time.RFC3339),
			"period_end":   run.PeriodEnd.UTC().Format(time.RFC3339),
		},
		SourceIP: clientIP(r),
	})
	writeJSON(w, http.StatusAccepted, run)
}

// resolveWindow turns a run request's overrides into a window, or explains why not.
func resolveWindow(def model.ReportDef, req runRequest) (*reporting.Interval, string) {
	switch {
	case req.Start != nil && req.End != nil:
		start, end := req.Start.UTC(), req.End.UTC()
		if !end.After(start) {
			return nil, "that period ends before it starts"
		}
		if end.Sub(start) > 400*24*time.Hour {
			// Bounded because the cost of a report is proportional to its window, and
			// an unbounded one is a denial of service wearing a date picker.
			return nil, "a report covers at most 400 days"
		}
		if end.After(time.Now().UTC().Add(time.Minute)) {
			// A window reaching into the future produces a denominator of time that has
			// not happened, and an availability figure that falls as the day goes on.
			return nil, "that period has not finished yet"
		}
		return &reporting.Interval{Start: start, End: end}, ""

	case req.Start != nil || req.End != nil:
		return nil, "an explicit period needs both a start and an end"

	case req.Period != "":
		if !req.Period.Valid() {
			return nil, fmt.Sprintf("%q is not a reporting period", req.Period)
		}
		start, end := req.Period.Resolve(time.Now())
		return &reporting.Interval{Start: start, End: end}, ""
	}
	_ = def
	return nil, ""
}

// handleListReportRuns serves the run history.
func (s *Server) handleListReportRuns(w http.ResponseWriter, r *http.Request) {
	f := store.ReportRunFilter{
		Kind:   r.URL.Query().Get("kind"),
		State:  r.URL.Query().Get("state"),
		DefID:  int64(queryInt(r, "def_id", 0)),
		Limit:  queryInt(r, "limit", 50),
		Offset: queryInt(r, "offset", 0),
	}
	runs, total, err := s.d.Store.ListReportRuns(r.Context(), tenantOf(r), f)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	if runs == nil {
		runs = []model.ReportRun{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"runs": runs, "total": total, "limit": f.Limit, "offset": f.Offset,
	})
}

// handleGetReportRun serves one run: its figures, its rows and the columns to read them
// under.
func (s *Server) handleGetReportRun(w http.ResponseWriter, r *http.Request) {
	id, err := pathInt64(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid run id")
		return
	}
	run, err := s.d.Store.GetReportRun(r.Context(), tenantOf(r), id)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	rows, total, err := s.d.Store.ListReportRows(r.Context(), tenantOf(r), id,
		queryInt(r, "limit", 200), queryInt(r, "offset", 0))
	if err != nil {
		writeStoreError(w, err)
		return
	}
	if rows == nil {
		rows = []model.ReportRow{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"run": run,
		// The columns travel with the run rather than being looked up by the page from
		// its own copy of the list. A run stored before a column was added still reads
		// correctly: the cell is simply empty, rather than the page rendering a figure
		// under the wrong heading.
		"columns":      model.ReportColumns(run.Kind),
		"subject_noun": run.Kind.SubjectNoun(),
		"rows":         rows,
		"total":        total,
		"period_label": run.PeriodLabel(),
	})
}

// handleDeleteReportRun removes a run and its rows.
func (s *Server) handleDeleteReportRun(w http.ResponseWriter, r *http.Request) {
	id, err := pathInt64(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid run id")
		return
	}
	run, err := s.d.Store.GetReportRun(r.Context(), tenantOf(r), id)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	if err := s.d.Store.DeleteReportRun(r.Context(), tenantOf(r), id); err != nil {
		writeStoreError(w, err)
		return
	}
	_ = s.d.Store.Audit(r.Context(), store.AuditEntry{
		TenantID: tenantOf(r), Actor: actorOf(r), Action: model.AuditReportRunDelete,
		ObjectKind: "report_run", ObjectID: strconv.FormatInt(id, 10),
		Detail: map[string]any{
			"report": run.Name, "kind": string(run.Kind),
			"period": run.PeriodLabel(), "rows": run.RowCount,
		},
		SourceIP: clientIP(r),
	})
	writeJSON(w, http.StatusOK, map[string]any{"deleted": id})
}

// handleExportReportRun writes a run as CSV.
//
// Every row carries the period and the report's name. That is redundant data in a
// spreadsheet and it is there on purpose: a figure without the window it covers is not
// a measurement, and the file is going to be opened by somebody who did not run it,
// three months later, with the filename changed. The alternative -- a preamble above
// the header -- breaks every strict CSV parser, and a companion metadata file is a file
// that gets separated from the one it describes on the first forward.
func (s *Server) handleExportReportRun(w http.ResponseWriter, r *http.Request) {
	id, err := pathInt64(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid run id")
		return
	}
	run, err := s.d.Store.GetReportRun(r.Context(), tenantOf(r), id)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	if run.State != model.RunComplete {
		writeError(w, http.StatusConflict,
			"that run has not finished; there is nothing to export yet")
		return
	}

	// Audited before a byte is written, for the same reason the raw-configuration
	// download is: the record of who took a copy must not depend on the transfer
	// succeeding.
	_ = s.d.Store.Audit(r.Context(), store.AuditEntry{
		TenantID: tenantOf(r), Actor: actorOf(r), Action: model.AuditReportExport,
		ObjectKind: "report_run", ObjectID: strconv.FormatInt(id, 10),
		Detail: map[string]any{
			"report": run.Name, "kind": string(run.Kind),
			"period": run.PeriodLabel(), "rows": run.RowCount, "format": "csv",
		},
		SourceIP: clientIP(r),
	})

	columns := model.ReportColumns(run.Kind)
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition",
		fmt.Sprintf("attachment; filename=%q", model.ReportFilename(run, "csv")))
	w.Header().Set("Cache-Control", "no-store")

	cw := csv.NewWriter(w)
	defer cw.Flush()

	// The header carries the LABELS, the same words the column is discussed under on
	// screen, rather than the internal keys. This file is opened by somebody who did not
	// run the report and has never read the API documentation; "Not measured" tells them
	// what the column is and "unknown_sec" does not. Scripts that want the stable keys
	// have them in the catalogue, where they do not change.
	header := []string{"Report", "Kind", "Period start (UTC)", "Period end (UTC)",
		strings.ToUpper(run.Kind.SubjectNoun()[:1]) + run.Kind.SubjectNoun()[1:],
		"Detail", "Site", "Role"}
	for _, c := range columns {
		header = append(header, c.Label)
	}
	_ = cw.Write(header)

	periodStart := run.PeriodStart.UTC().Format(time.RFC3339)
	periodEnd := run.PeriodEnd.UTC().Format(time.RFC3339)

	err = s.d.Store.EachReportRow(r.Context(), tenantOf(r), id, func(row model.ReportRow) error {
		rec := []string{
			csvSafe(run.Name), string(run.Kind), periodStart, periodEnd,
			csvSafe(row.Subject), csvSafe(row.Detail), csvSafe(row.SiteName), csvSafe(row.Role),
		}
		for _, c := range columns {
			rec = append(rec, csvSafe(csvCell(row, c)))
		}
		return cw.Write(rec)
	})
	if err != nil {
		// The header is already written, so there is no status left to change. Flushing
		// what there is and letting the truncated file speak is better than silently
		// serving a short file that looks complete.
		s.d.Log.Warn("report export failed part way through",
			"subsystem", "api", "run_id", id, "error", err)
	}
}

// csvCell renders one value for the export.
//
// An absent value is an empty cell, never a zero. The distinction is the whole argument
// of the availability report: no measurement and a measurement of nothing are opposite
// findings, and a spreadsheet full of zeros where the product meant "we do not know"
// is how the second becomes the first.
func csvCell(row model.ReportRow, c model.ReportColumn) string {
	v, present := row.Metrics[c.Key]
	if !present || v == nil {
		return ""
	}
	switch c.Format {
	case model.FormatBool:
		if b, ok := v.(bool); ok {
			if b {
				return "yes"
			}
			return "no"
		}
	case model.FormatText, model.FormatTime:
		if s, ok := v.(string); ok {
			return s
		}
	}
	if n, ok := row.Num(c.Key); ok {
		// Trailing zeros removed, because a column of 99.90000 reads worse than a
		// column of 99.9 and spreadsheets format numbers themselves anyway.
		return strconv.FormatFloat(n, 'f', -1, 64)
	}
	if b, ok := v.(bool); ok {
		if b {
			return "yes"
		}
		return "no"
	}
	return fmt.Sprint(v)
}
