package api

import (
	"encoding/csv"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/pratapdalai/vantage-nms/internal/model"
	"github.com/pratapdalai/vantage-nms/internal/store"
)

// The service level surface.
//
// The same two rules the reporting surface follows, for the same reasons: reading is open
// to any signed-in reader because there are no secrets in an availability percentage and
// a figure only operators can see is a figure that gets screenshotted into an email;
// writing is behind the writer gate because saving an objective decides what the product
// will in future call a breach.
//
// One rule is specific to this surface. RE-EVALUATING IS A WRITE, and not because it is
// expensive. It writes a period row, and it can be the act that first records a breach
// and sends the message announcing it -- so it is a POST, it is audited, and a browser
// prefetch cannot cause it.

// handleSLACatalog publishes the vocabulary: windows with their current boundaries,
// aggregations, and the defaults a new objective starts from.
//
// The resolved boundaries are served with the labels because "calendar quarter" is a
// phrase somebody has to work out in their head before they trust a figure attached to
// it, and the product knows the answer. The plausibility note is served too -- see
// TargetPlausible -- so that the editor can warn about a five-nines target at a
// sixty-second poll interval while the person is still typing it.
func (s *Server) handleSLACatalog(w http.ResponseWriter, r *http.Request) {
	now := time.Now().UTC()

	type windowInfo struct {
		Window   model.SLAWindow `json:"window"`
		Label    string          `json:"label"`
		Rolling  bool            `json:"rolling"`
		Start    time.Time       `json:"start"`
		End      time.Time       `json:"end"`
		Period   string          `json:"period_label"`
		BudgetAt string          `json:"budget_at_default_target"`
	}
	windows := make([]windowInfo, 0, len(model.SLAWindows))
	def := model.DefaultObjective()
	for _, wd := range model.SLAWindows {
		start, end := wd.Period(now)
		o := def
		o.Window = wd
		windows = append(windows, windowInfo{
			Window: wd, Label: wd.Label(), Rolling: wd.Rolling(),
			Start: start, End: end, Period: wd.PeriodLabel(start, end),
			// What 99.9% actually buys over this window, in minutes. A target is an
			// abstraction until somebody sees that three nines over a month is
			// forty-three minutes.
			BudgetAt: model.ShortDuration(o.BudgetFor(end.Sub(start))),
		})
	}

	type aggInfo struct {
		Aggregate model.SLAAggregate `json:"aggregate"`
		Label     string             `json:"label"`
	}
	aggs := make([]aggInfo, 0, len(model.SLAAggregates))
	for _, a := range model.SLAAggregates {
		aggs = append(aggs, aggInfo{Aggregate: a, Label: a.Label()})
	}

	type complianceInfo struct {
		State model.SLACompliance `json:"state"`
		Label string              `json:"label"`
		Bad   bool                `json:"bad"`
	}
	states := []model.SLACompliance{
		model.SLAMeeting, model.SLAAtRisk, model.SLABreached,
		model.SLAUncertified, model.SLANoData,
	}
	compliance := make([]complianceInfo, 0, len(states))
	for _, c := range states {
		compliance = append(compliance, complianceInfo{State: c, Label: c.Label(), Bad: c.Bad()})
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"windows":           windows,
		"aggregates":        aggs,
		"compliance":        compliance,
		"defaults":          def,
		"min_target":        model.SLAMinTarget,
		"max_target":        model.SLAMaxTarget,
		"default_coverage":  model.SLADefaultCoverage,
		"evaluator_running": s.d.Reports != nil && s.d.Reports.Enabled(),
	})
}

// handleSLAOverview serves the counts behind the page's headline, so a nav badge and an
// empty state can both tell "everything is fine" from "nothing has been evaluated".
func (s *Server) handleSLAOverview(w http.ResponseWriter, r *http.Request) {
	sum, err := s.d.Store.SLASummary(r.Context(), tenantOf(r))
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"overview":          sum,
		"evaluator_running": s.d.Reports != nil && s.d.Reports.Enabled(),
	})
}

// handleListSLAObjectives serves the objectives, each with its current period.
func (s *Server) handleListSLAObjectives(w http.ResponseWriter, r *http.Request) {
	objectives, err := s.d.Store.ListSLAObjectives(r.Context(), tenantOf(r))
	if err != nil {
		writeStoreError(w, err)
		return
	}
	if objectives == nil {
		objectives = []model.SLAObjective{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"objectives":        objectives,
		"evaluator_running": s.d.Reports != nil && s.d.Reports.Enabled(),
	})
}

// handleGetSLAObjective serves one objective with its period history and the device
// breakdown of the current period.
func (s *Server) handleGetSLAObjective(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r, "invalid objective id")
	if !ok {
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("periods"))
	if s.d.Reports == nil {
		writeError(w, http.StatusServiceUnavailable,
			"this node does not compute service levels")
		return
	}
	h, err := s.d.Reports.SLAHistoryFor(r.Context(), tenantOf(r), id, limit)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, h)
}

type slaObjectiveRequest struct {
	Name                  string             `json:"name"`
	Description           string             `json:"description"`
	Enabled               *bool              `json:"enabled"`
	Selector              model.Selector     `json:"selector"`
	Window                model.SLAWindow    `json:"window"`
	Aggregate             model.SLAAggregate `json:"aggregate"`
	TargetPct             float64            `json:"target_pct"`
	ExcludeMaintenance    *bool              `json:"exclude_maintenance"`
	AttributeDependencies *bool              `json:"attribute_dependencies"`
	MinCoveragePct        *float64           `json:"min_coverage_pct"`
	ChannelID             *int64             `json:"channel_id"`
}

// handleSaveSLAObjective creates or updates an objective.
func (s *Server) handleSaveSLAObjective(w http.ResponseWriter, r *http.Request) {
	var req slaObjectiveRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "malformed request body")
		return
	}

	obj := model.DefaultObjective()
	obj.TenantID = tenantOf(r)
	obj.Name = strings.TrimSpace(req.Name)
	obj.Description = strings.TrimSpace(req.Description)
	obj.Selector = req.Selector
	if req.Window != "" {
		obj.Window = req.Window
	}
	if req.Aggregate != "" {
		obj.Aggregate = req.Aggregate
	}
	if req.TargetPct != 0 {
		obj.TargetPct = req.TargetPct
	}
	if req.Enabled != nil {
		obj.Enabled = *req.Enabled
	}
	// Pointers, so that turning an exclusion OFF is distinguishable from not mentioning
	// it. These two decide whether downtime counts against a device, and a false that
	// reads as "unset" and silently becomes the default would be the quietest possible
	// way to fail to change a figure somebody meant to change.
	if req.ExcludeMaintenance != nil {
		obj.ExcludeMaintenance = *req.ExcludeMaintenance
	}
	if req.AttributeDependencies != nil {
		obj.AttributeDependencies = *req.AttributeDependencies
	}
	if req.MinCoveragePct != nil {
		obj.MinCoveragePct = *req.MinCoveragePct
	}

	if idStr := chi.URLParam(r, "id"); idStr != "" {
		id, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid objective id")
			return
		}
		existing, err := s.d.Store.GetSLAObjective(r.Context(), obj.TenantID, id)
		if err != nil {
			writeStoreError(w, err)
			return
		}
		obj.ID = existing.ID
		obj.CreatedBy = existing.CreatedBy
	} else {
		obj.CreatedBy = actorOf(r)
	}

	if err := obj.Validate(); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	// A channel that cannot carry a breach is refused here rather than at delivery time,
	// for the same reason a report's is: the alternative is an objective that saves
	// cleanly and then fails to announce its breach into an error log nobody is reading
	// on the day it matters.
	if obj.ChannelID = req.ChannelID; obj.ChannelID != nil {
		ch, err := s.d.Store.GetChannel(r.Context(), obj.TenantID, *obj.ChannelID)
		if err != nil {
			writeError(w, http.StatusBadRequest, "that notification channel does not exist")
			return
		}
		if ch.Kind.Paging() {
			writeError(w, http.StatusBadRequest, fmt.Sprintf(
				"%q is a %s channel, which pages somebody. Every outage that spends this "+
					"budget has already paged on its own, in seconds; a breach is the "+
					"arithmetic on those pages, and paging again for the total is how an "+
					"on-call engineer learns to ignore the next real one. Send service "+
					"level messages to a chat, webhook or email channel.",
				ch.Name, ch.Kind))
			return
		}
	}

	saved, err := s.d.Store.SaveSLAObjective(r.Context(), obj)
	if err != nil {
		writeStoreError(w, err)
		return
	}

	_ = s.d.Store.Audit(r.Context(), store.AuditEntry{
		TenantID: saved.TenantID, Actor: actorOf(r), Action: model.AuditSLASave,
		ObjectKind: "sla_objective", ObjectID: strconv.FormatInt(saved.ID, 10),
		Detail: map[string]any{
			"name": saved.Name, "window": string(saved.Window),
			"aggregate": string(saved.Aggregate), "target_pct": saved.TargetPct,
			"enabled": saved.Enabled, "scope": describeSelector(saved.Selector),
			// The three that can turn a missed period into a met one. Recorded by name
			// so that an investigation into why a month suddenly looked better has
			// somewhere to start.
			"exclude_maintenance":    saved.ExcludeMaintenance,
			"attribute_dependencies": saved.AttributeDependencies,
			"min_coverage_pct":       saved.MinCoveragePct,
		},
		SourceIP: clientIP(r),
	})

	// Evaluate immediately, so that the page the operator is returned to shows a figure
	// rather than an empty row waiting for the next tick. A failure here is not the
	// save's failure: the objective is stored, and the evaluator will try again.
	if saved.Enabled && s.d.Reports != nil {
		if p, err := s.d.Reports.EvaluateSLA(r.Context(), saved, time.Now().UTC()); err == nil {
			saved.Current = &p
		}
	}
	writeJSON(w, http.StatusOK, saved)
}

// handleDeleteSLAObjective removes an objective and its periods.
func (s *Server) handleDeleteSLAObjective(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r, "invalid objective id")
	if !ok {
		return
	}
	tenantID := tenantOf(r)
	// Read it first, so the audit row can name what was deleted. An audit trail that
	// says "deleted objective 14" is a trail that answers nothing a year later.
	existing, err := s.d.Store.GetSLAObjective(r.Context(), tenantID, id)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	if err := s.d.Store.DeleteSLAObjective(r.Context(), tenantID, id); err != nil {
		writeStoreError(w, err)
		return
	}
	_ = s.d.Store.Audit(r.Context(), store.AuditEntry{
		TenantID: tenantID, Actor: actorOf(r), Action: model.AuditSLADelete,
		ObjectKind: "sla_objective", ObjectID: strconv.FormatInt(id, 10),
		Detail: map[string]any{
			"name": existing.Name, "window": string(existing.Window),
			"target_pct": existing.TargetPct,
		},
		SourceIP: clientIP(r),
	})
	w.WriteHeader(http.StatusNoContent)
}

// handleEvaluateSLAObjective recomputes an objective's current period now.
func (s *Server) handleEvaluateSLAObjective(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r, "invalid objective id")
	if !ok {
		return
	}
	if s.d.Reports == nil {
		writeError(w, http.StatusServiceUnavailable,
			"this node does not compute service levels")
		return
	}
	tenantID := tenantOf(r)
	obj, err := s.d.Store.GetSLAObjective(r.Context(), tenantID, id)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	period, err := s.d.Reports.EvaluateSLA(r.Context(), obj, time.Now().UTC())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not evaluate that objective")
		s.d.Log.Warn("manual objective evaluation failed",
			"objective", obj.Name, "error", err)
		return
	}
	_ = s.d.Store.Audit(r.Context(), store.AuditEntry{
		TenantID: tenantID, Actor: actorOf(r), Action: model.AuditSLAEvaluate,
		ObjectKind: "sla_objective", ObjectID: strconv.FormatInt(id, 10),
		Detail: map[string]any{
			"name": obj.Name, "period": period.Label(),
			"compliance": string(period.Compliance),
		},
		SourceIP: clientIP(r),
	})
	writeJSON(w, http.StatusOK, period)
}

// handleExportSLAPeriod serves one period's device rows as CSV.
//
// The whole denominator is in the file, not just the percentage, because the reason
// anybody exports this is to send it to somebody who will dispute it -- and a column
// headed "Availability" with nothing beside it is a column that cannot be defended in
// the meeting it was sent to.
func (s *Server) handleExportSLAPeriod(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r, "invalid period id")
	if !ok {
		return
	}
	tenantID := tenantOf(r)
	period, err := s.d.Store.GetSLAPeriod(r.Context(), tenantID, id)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	devices, err := s.d.Store.ListSLADevicePeriods(r.Context(), tenantID, id)
	if err != nil {
		writeStoreError(w, err)
		return
	}

	_ = s.d.Store.Audit(r.Context(), store.AuditEntry{
		TenantID: tenantID, Actor: actorOf(r), Action: model.AuditSLAExport,
		ObjectKind: "sla_period", ObjectID: strconv.FormatInt(id, 10),
		Detail: map[string]any{
			"objective": period.Name, "period": period.Label(),
			"compliance": string(period.Compliance), "devices": len(devices),
		},
		SourceIP: clientIP(r),
	})

	filename := fmt.Sprintf("sla-%s-%s.csv", slug(period.Name),
		period.PeriodStart.UTC().Format("2006-01"))
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="`+filename+`"`)

	cw := csv.NewWriter(w)
	defer cw.Flush()

	// The objective's terms go at the top of the file, before the rows. A CSV that
	// opens with "Device,Availability" and no statement of what was excluded is a file
	// that will be read in six months by somebody who was not in this conversation.
	_ = cw.Write([]string{"Objective", period.Name})
	_ = cw.Write([]string{"Period", period.Label()})
	_ = cw.Write([]string{"Window", string(period.Window) + " (UTC)"})
	_ = cw.Write([]string{"Measured from", period.PeriodStart.UTC().Format(time.RFC3339)})
	_ = cw.Write([]string{"Measured to", period.PeriodEnd.UTC().Format(time.RFC3339)})
	_ = cw.Write([]string{"Aggregation", period.Aggregate.Label()})
	_ = cw.Write([]string{"Target", pctText(period.TargetPct) + "%"})
	if period.AttainedPct != nil {
		_ = cw.Write([]string{"Attained", pctText(*period.AttainedPct) + "%"})
	} else {
		_ = cw.Write([]string{"Attained", "no data"})
	}
	_ = cw.Write([]string{"Verdict", period.Compliance.Label()})
	_ = cw.Write([]string{"Period measured", pctText(period.CoveragePct) + "%"})
	_ = cw.Write([]string{"Error budget", model.ShortDuration(period.Budget())})
	_ = cw.Write([]string{"Budget spent", model.ShortDuration(period.Consumed())})
	_ = cw.Write([]string{"Budget remaining", model.ShortDuration(period.Remaining())})
	_ = cw.Write([]string{"Devices in scope", strconv.Itoa(period.Devices)})
	_ = cw.Write([]string{"Devices not measured", strconv.Itoa(period.DevicesMissing)})
	if period.Note != "" {
		_ = cw.Write([]string{"Note", period.Note})
	}
	if len(devices) < period.Devices {
		_ = cw.Write([]string{"Rows below", fmt.Sprintf(
			"the %d worst of %d devices in scope", len(devices), period.Devices)})
	}
	_ = cw.Write(nil)

	_ = cw.Write([]string{
		"Device", "Site", "Role", "Availability %", "Met", "Measured %",
		"Own downtime", "Attributed upstream", "Planned", "Not measured",
		"Outages", "Longest outage", "Mean time to recover", "Blamed on",
	})
	for _, d := range devices {
		avail, met := "no data", ""
		if d.UpPct != nil {
			avail = pctText(*d.UpPct)
		}
		if d.Met != nil {
			met = "no"
			if *d.Met {
				met = "yes"
			}
		}
		_ = cw.Write([]string{
			d.Hostname, d.SiteName, d.Role, avail, met, pctText(d.CoveragePct),
			model.ShortDuration(time.Duration(d.DownSec) * time.Second),
			model.ShortDuration(time.Duration(d.DependencySec) * time.Second),
			model.ShortDuration(time.Duration(d.MaintenanceSec) * time.Second),
			model.ShortDuration(time.Duration(d.UnknownSec) * time.Second),
			strconv.Itoa(d.Outages),
			model.ShortDuration(time.Duration(d.LongestSec) * time.Second),
			model.ShortDuration(time.Duration(d.MTTRSec) * time.Second),
			d.RootCauses,
		})
	}
}

// pctText renders a percentage without trailing zeroes. A column of 99.90000 reads
// worse than one of 99.9, and every consumer of this file formats numbers itself.
func pctText(v float64) string {
	return strconv.FormatFloat(v, 'f', -1, 64)
}

// slug reduces a name to something safe in a filename, so that a file on somebody's
// desktop in March can still be placed.
func slug(name string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(name)) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
		case r == ' ', r == '-', r == '_':
			b.WriteByte('-')
		}
	}
	s := strings.Trim(b.String(), "-")
	if s == "" {
		return "objective"
	}
	if len(s) > 60 {
		s = strings.Trim(s[:60], "-")
	}
	return s
}
