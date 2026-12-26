package api

import (
	"errors"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/pratapdalai/vantage-nms/internal/model"
	"github.com/pratapdalai/vantage-nms/internal/store"
)

func (s *Server) handleListAlerts(w http.ResponseWriter, r *http.Request) {
	f := store.AlertFilter{
		State:      r.URL.Query().Get("state"),
		Severity:   r.URL.Query().Get("severity"),
		DeviceID:   queryInt64Ptr(r, "device_id"),
		RuleID:     queryInt64Ptr(r, "rule_id"),
		Suppressed: queryBoolPtr(r, "suppressed"),
		Limit:      queryInt(r, "limit", 100),
		Offset:     queryInt(r, "offset", 0),
	}

	alerts, total, err := s.d.Store.ListAlerts(r.Context(), tenantOf(r), f)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	if alerts == nil {
		alerts = []store.AlertView{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"alerts": alerts,
		"total":  total,
		"limit":  f.Limit,
		"offset": f.Offset,
	})
}

func (s *Server) handleAckAlert(w http.ResponseWriter, r *http.Request) {
	id, err := pathInt64(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid alert id")
		return
	}
	if err := s.d.Store.AckAlert(r.Context(), tenantOf(r), id, actorOf(r)); err != nil {
		writeStoreError(w, err)
		return
	}
	_ = s.d.Store.Audit(r.Context(), store.AuditEntry{
		TenantID: tenantOf(r), Actor: actorOf(r), Action: model.AuditAlertAck,
		ObjectKind: "alert", ObjectID: strconv.FormatInt(id, 10), SourceIP: clientIP(r),
	})
	writeJSON(w, http.StatusOK, map[string]string{"status": "acknowledged"})
}

type actionedRequest struct {
	Actioned bool `json:"actioned"`
}

// handleSetActioned records whether an alert was worth acting on.
//
// This is the input to the alert-quality feedback loop: rules whose alerts are never
// actioned are noise, and the product proposes retiring them. No incumbent closes
// this loop (research/03-GAPS-AND-STRATEGY.md Gap 3).
func (s *Server) handleSetActioned(w http.ResponseWriter, r *http.Request) {
	id, err := pathInt64(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid alert id")
		return
	}
	var req actionedRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "malformed request body")
		return
	}
	if err := s.d.Store.SetAlertActioned(r.Context(), tenantOf(r), id, req.Actioned); err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"actioned": req.Actioned})
}

func (s *Server) handleNoiseStats(w http.ResponseWriter, r *http.Request) {
	window := queryDuration(r, "window", 24*time.Hour)
	stats, err := s.d.Store.NoiseStatsFor(r.Context(), tenantOf(r), window)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, stats)
}

func (s *Server) handleRuleQuality(w http.ResponseWriter, r *http.Request) {
	window := queryDuration(r, "window", 7*24*time.Hour)
	report, err := s.d.Store.RuleQualityReport(r.Context(), tenantOf(r), window)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	if report == nil {
		report = []store.RuleQuality{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"window_hours": int(window.Hours()),
		"rules":        report,
	})
}

func (s *Server) handleListRules(w http.ResponseWriter, r *http.Request) {
	rules, err := s.d.Store.ListAlertRules(r.Context(), tenantOf(r), queryBool(r, "enabled_only"))
	if err != nil {
		writeStoreError(w, err)
		return
	}
	if rules == nil {
		rules = []model.AlertRule{}
	}
	views := make([]ruleView, 0, len(rules))
	for _, r := range rules {
		views = append(views, ruleViewOf(r))
	}
	writeJSON(w, http.StatusOK, map[string]any{"rules": views})
}

// ruleView is how a rule leaves the API.
//
// It exists because model.AlertRule carries time.Duration, which marshals to
// nanoseconds, while ruleRequest reads for_duration_sec. A client that read a rule
// and wrote it back therefore sent 300000000000 in a field nothing was listening to,
// and the rule was stored with no hold-down and no clear delay at all -- the exact
// flap generator this product says it never ships. The UI's own rule table was also
// printing a five-minute hold-down as "3472d 5h".
//
// So the read shape and the write shape are now the same shape, in seconds, and the
// test below pins them to each other. A client can round-trip a rule without
// silently disarming it.
type ruleView struct {
	ID       int64 `json:"id"`
	TenantID int64 `json:"tenant_id"`

	Name        string `json:"name"`
	Description string `json:"description"`
	Enabled     bool   `json:"enabled"`

	TargetKind string  `json:"target_kind"`
	Metric     string  `json:"metric"`
	Comparison string  `json:"comparison"`
	Threshold  float64 `json:"threshold"`

	ForDurationSec   int `json:"for_duration_sec"`
	ClearDurationSec int `json:"clear_duration_sec"`

	Severity string         `json:"severity"`
	Selector model.Selector `json:"selector"`

	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

func ruleViewOf(r model.AlertRule) ruleView {
	return ruleView{
		ID:               r.ID,
		TenantID:         r.TenantID,
		Name:             r.Name,
		Description:      r.Description,
		Enabled:          r.Enabled,
		TargetKind:       string(r.TargetKind),
		Metric:           r.Metric,
		Comparison:       string(r.Comparison),
		Threshold:        r.Threshold,
		ForDurationSec:   int(r.ForDuration / time.Second),
		ClearDurationSec: int(r.ClearDuration / time.Second),
		Severity:         string(r.Severity),
		Selector:         r.Selector,
		CreatedAt:        r.CreatedAt,
		UpdatedAt:        r.UpdatedAt,
	}
}

// ruleRequest is the wire form of a rule. Durations are seconds rather than Go
// duration strings so the API is natural from any language.
type ruleRequest struct {
	Name             string         `json:"name"`
	Description      string         `json:"description"`
	Enabled          *bool          `json:"enabled"`
	TargetKind       string         `json:"target_kind"`
	Metric           string         `json:"metric"`
	Comparison       string         `json:"comparison"`
	Threshold        float64        `json:"threshold"`
	ForDurationSec   int            `json:"for_duration_sec"`
	ClearDurationSec int            `json:"clear_duration_sec"`
	Severity         string         `json:"severity"`
	Selector         model.Selector `json:"selector"`
}

// toRule validates the wire form and builds the rule.
//
// Shared with the preview endpoint deliberately. If the preview parsed a draft even
// slightly differently from the save, the editor would be showing the impact of a
// rule other than the one about to be stored -- which is worse than showing nothing,
// because it would be believed.
func (req ruleRequest) toRule(tenantID int64) (model.AlertRule, error) {
	if strings.TrimSpace(req.Name) == "" || req.Metric == "" {
		return model.AlertRule{}, errors.New("name and metric are required")
	}
	kind := model.TargetKind(req.TargetKind)
	if kind != model.TargetDevice && kind != model.TargetInterface {
		return model.AlertRule{}, errors.New(`target_kind must be "device" or "interface"`)
	}
	cmp := model.Comparison(req.Comparison)
	switch cmp {
	case model.CmpGT, model.CmpGTE, model.CmpLT, model.CmpLTE, model.CmpEQ, model.CmpNEQ:
	default:
		return model.AlertRule{}, errors.New("comparison must be one of gt, gte, lt, lte, eq, neq")
	}
	sev := model.Severity(req.Severity)
	if sev.Rank() == 0 {
		return model.AlertRule{}, errors.New(
			"severity must be one of info, warning, minor, major, critical")
	}
	if req.ForDurationSec < 0 || req.ClearDurationSec < 0 {
		return model.AlertRule{}, errors.New("durations cannot be negative")
	}
	// A day is already far past any useful hold-down, and a rule that cannot fire
	// for a week is a rule somebody mistyped.
	const maxDurationSec = 86400
	if req.ForDurationSec > maxDurationSec || req.ClearDurationSec > maxDurationSec {
		return model.AlertRule{}, errors.New("durations cannot exceed 24 hours")
	}
	if math.IsNaN(req.Threshold) || math.IsInf(req.Threshold, 0) {
		return model.AlertRule{}, errors.New("threshold must be a real number")
	}

	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	return model.AlertRule{
		TenantID:      tenantID,
		Name:          strings.TrimSpace(req.Name),
		Description:   strings.TrimSpace(req.Description),
		Enabled:       enabled,
		TargetKind:    kind,
		Metric:        req.Metric,
		Comparison:    cmp,
		Threshold:     req.Threshold,
		ForDuration:   time.Duration(req.ForDurationSec) * time.Second,
		ClearDuration: time.Duration(req.ClearDurationSec) * time.Second,
		Severity:      sev,
		Selector:      req.Selector,
	}, nil
}

func (s *Server) handleSaveRule(w http.ResponseWriter, r *http.Request) {
	var req ruleRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "malformed request body")
		return
	}
	rule, err := req.toRule(tenantOf(r))
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	// A PUT carries the id in the path; a POST creates.
	if id, err := pathInt64(r, "id"); err == nil && id > 0 {
		rule.ID = id
	}

	saved, err := s.d.Store.SaveAlertRule(r.Context(), rule)
	if err != nil {
		writeStoreError(w, err)
		return
	}

	// Editing a rule invalidates alerts raised under the previous thresholds, so
	// close them rather than leaving stale state that no longer matches any rule.
	if rule.ID > 0 {
		_ = s.d.Store.ResolveAlertsForRule(r.Context(), rule.ID)
	}

	_ = s.d.Store.Audit(r.Context(), store.AuditEntry{
		TenantID: tenantOf(r), Actor: actorOf(r), Action: model.AuditRuleSave,
		ObjectKind: "alert_rule", ObjectID: strconv.FormatInt(saved.ID, 10),
		Detail: map[string]any{"name": saved.Name}, SourceIP: clientIP(r),
	})
	writeJSON(w, http.StatusOK, map[string]any{"rule": ruleViewOf(saved)})
}

func (s *Server) handleDeleteRule(w http.ResponseWriter, r *http.Request) {
	id, err := pathInt64(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid rule id")
		return
	}
	if err := s.d.Store.DeleteAlertRule(r.Context(), tenantOf(r), id); err != nil {
		writeStoreError(w, err)
		return
	}
	_ = s.d.Store.Audit(r.Context(), store.AuditEntry{
		TenantID: tenantOf(r), Actor: actorOf(r), Action: model.AuditRuleDelete,
		ObjectKind: "alert_rule", ObjectID: strconv.FormatInt(id, 10), SourceIP: clientIP(r),
	})
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

type maintenanceRequest struct {
	Name     string         `json:"name"`
	Selector model.Selector `json:"selector"`
	StartsAt time.Time      `json:"starts_at"`
	EndsAt   time.Time      `json:"ends_at"`
	// ConfirmEstateWide must be set when the selector constrains nothing. An empty
	// selector matches every device, which for an alert rule is a sensible default and
	// for a maintenance window means "stop monitoring the network". Those are not the
	// same decision, so this one has to be said out loud.
	ConfirmEstateWide bool `json:"confirm_estate_wide,omitempty"`
}

// validate normalises the request and reports why it cannot be accepted.
func (req *maintenanceRequest) validate(now time.Time) string {
	if strings.TrimSpace(req.Name) == "" {
		return "name is required"
	}
	req.Name = strings.TrimSpace(req.Name)
	if req.StartsAt.IsZero() {
		req.StartsAt = now
	}
	if req.EndsAt.IsZero() {
		return "ends_at is required"
	}
	if !req.EndsAt.After(req.StartsAt) {
		return "ends_at must be after starts_at"
	}
	// A window with no end in practice is how monitoring gets switched off and
	// forgotten, which is the most expensive way for an NMS to fail: nobody discovers
	// it until the outage it hid. A year is past any real change freeze.
	if req.EndsAt.Sub(req.StartsAt) > 365*24*time.Hour {
		return "a maintenance window may not run for more than a year"
	}
	if req.EndsAt.Before(now) {
		return "ends_at is in the past, so this window would never suppress anything"
	}
	if req.Selector.IsEmpty() && !req.ConfirmEstateWide {
		return "this selector matches every device, which would silence the whole " +
			"estate; set confirm_estate_wide if that is intended"
	}
	return ""
}

func (s *Server) handleCreateMaintenance(w http.ResponseWriter, r *http.Request) {
	var req maintenanceRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "malformed request body")
		return
	}
	if msg := req.validate(time.Now()); msg != "" {
		writeError(w, http.StatusBadRequest, msg)
		return
	}

	mw, err := s.d.Store.CreateMaintenance(r.Context(), model.MaintenanceWindow{
		TenantID: tenantOf(r), Name: req.Name, Selector: req.Selector,
		StartsAt: req.StartsAt, EndsAt: req.EndsAt, CreatedBy: actorOf(r),
	})
	if err != nil {
		writeStoreError(w, err)
		return
	}
	s.auditMaintenance(r, model.AuditMaintCreate, mw)
	writeJSON(w, http.StatusCreated, map[string]any{"maintenance": mw})
}

// handleListMaintenance returns the tenant's windows, with how much of the estate each
// one covers.
//
// The coverage count is the reason this is not a plain list. A selector is written once
// and read many times, and "site_ids: [3]" on screen does not tell an operator whether
// it silences four switches or four hundred -- so the list answers that question
// itself rather than leaving it to be worked out from the inventory.
func (s *Server) handleListMaintenance(w http.ResponseWriter, r *http.Request) {
	state := r.URL.Query().Get("state")
	switch state {
	case "", "all", "active", "scheduled", "past":
	default:
		writeError(w, http.StatusBadRequest, "state must be active, scheduled, past or all")
		return
	}

	tenant := tenantOf(r)
	windows, total, err := s.d.Store.ListMaintenance(r.Context(), tenant,
		store.MaintenanceFilter{State: state, Limit: queryInt(r, "limit", 200)})
	if err != nil {
		writeStoreError(w, err)
		return
	}

	// One estate walk for every window, not one per window: the selectors are cheap to
	// evaluate and the inventory is not cheap to read repeatedly.
	counts := make(map[int64]int, len(windows))
	estate := 0
	if len(windows) > 0 {
		err = s.d.Store.EachDevice(r.Context(), tenant, func(d model.Device) error {
			estate++
			for _, mw := range windows {
				if mw.Selector.Matches(d) {
					counts[mw.ID]++
				}
			}
			return nil
		})
		if err != nil {
			writeStoreError(w, err)
			return
		}
	}

	type windowView struct {
		model.MaintenanceWindow
		DevicesCovered    int  `json:"devices_covered"`
		MatchesEverything bool `json:"matches_everything"`
	}
	out := make([]windowView, 0, len(windows))
	for _, mw := range windows {
		out = append(out, windowView{
			MaintenanceWindow: mw,
			DevicesCovered:    counts[mw.ID],
			MatchesEverything: mw.Selector.IsEmpty(),
		})
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"maintenance": out,
		"total":       total,
		"estate":      estate,
	})
}

// handleGetMaintenance returns one window with the devices it covers.
func (s *Server) handleGetMaintenance(w http.ResponseWriter, r *http.Request) {
	id, err := pathInt64(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid maintenance id")
		return
	}
	tenant := tenantOf(r)

	mw, err := s.d.Store.GetMaintenance(r.Context(), tenant, id)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	cover, err := s.d.Store.MaintenanceCoverage(r.Context(), tenant, mw.Selector,
		queryInt(r, "sample", 100))
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"maintenance": mw, "coverage": cover})
}

// handlePreviewMaintenance answers "what would this silence" before anything is saved.
//
// This is the endpoint that makes the feature safe to use. A maintenance window is the
// one control in the product whose whole purpose is to stop it telling you things, and
// a selector is easy to get wrong in the direction that matters: too wide, silently.
// Showing the matched devices first turns that from something discovered during the
// next outage into something seen before clicking save.
func (s *Server) handlePreviewMaintenance(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Selector model.Selector `json:"selector"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "malformed request body")
		return
	}
	cover, err := s.d.Store.MaintenanceCoverage(r.Context(), tenantOf(r), req.Selector,
		queryInt(r, "sample", 50))
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, cover)
}

func (s *Server) handleUpdateMaintenance(w http.ResponseWriter, r *http.Request) {
	id, err := pathInt64(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid maintenance id")
		return
	}
	var req maintenanceRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "malformed request body")
		return
	}
	if msg := req.validate(time.Now()); msg != "" {
		writeError(w, http.StatusBadRequest, msg)
		return
	}

	mw, err := s.d.Store.UpdateMaintenance(r.Context(), model.MaintenanceWindow{
		TenantID: tenantOf(r), ID: id, Name: req.Name, Selector: req.Selector,
		StartsAt: req.StartsAt, EndsAt: req.EndsAt,
	})
	if err != nil {
		writeStoreError(w, err)
		return
	}
	s.auditMaintenance(r, model.AuditMaintUpdate, mw)
	writeJSON(w, http.StatusOK, map[string]any{"maintenance": mw})
}

// handleEndMaintenance resumes monitoring now, keeping the record that the window ran.
func (s *Server) handleEndMaintenance(w http.ResponseWriter, r *http.Request) {
	id, err := pathInt64(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid maintenance id")
		return
	}
	mw, err := s.d.Store.EndMaintenanceNow(r.Context(), tenantOf(r), id)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	s.auditMaintenance(r, model.AuditMaintEnd, mw)
	writeJSON(w, http.StatusOK, map[string]any{"maintenance": mw})
}

func (s *Server) handleDeleteMaintenance(w http.ResponseWriter, r *http.Request) {
	id, err := pathInt64(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid maintenance id")
		return
	}
	if err := s.d.Store.DeleteMaintenance(r.Context(), tenantOf(r), id); err != nil {
		writeStoreError(w, err)
		return
	}
	_ = s.d.Store.Audit(r.Context(), store.AuditEntry{
		TenantID: tenantOf(r), Actor: actorOf(r), Action: model.AuditMaintDelete,
		ObjectKind: "maintenance", ObjectID: strconv.FormatInt(id, 10), SourceIP: clientIP(r),
	})
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

// auditMaintenance records who silenced what, and for how long. Suppression that leaves
// no trace of who authorised it is the version of this feature that gets blamed after
// an outage and cannot defend itself.
func (s *Server) auditMaintenance(r *http.Request, action string, mw model.MaintenanceWindow) {
	_ = s.d.Store.Audit(r.Context(), store.AuditEntry{
		TenantID: tenantOf(r), Actor: actorOf(r), Action: action,
		ObjectKind: "maintenance", ObjectID: strconv.FormatInt(mw.ID, 10),
		Detail: map[string]any{
			"name":      mw.Name,
			"starts_at": mw.StartsAt,
			"ends_at":   mw.EndsAt,
			"selector":  mw.Selector,
		},
		SourceIP: clientIP(r),
	})
}

// handleListIncidents returns the tenant's incidents, open ones by default.
//
// An incident is what the product raises when no single device explains a failure, so
// it is the only place an estate-wide loss of visibility is visible. That makes this
// endpoint load-bearing rather than decorative: alerts withheld as collector-scope are
// deliberately kept out of the "needs attention" list, and if nothing surfaced the
// incident they replaced them with, the product would answer an estate-wide failure
// with silence.
func (s *Server) handleListIncidents(w http.ResponseWriter, r *http.Request) {
	// Validated here rather than from the store's error, so that a caller's typo and a
	// database failure cannot come back as the same status. Mapping every store error
	// to 400 would also have published the raw error text, which is how a schema leaks.
	state := r.URL.Query().Get("state")
	switch state {
	case "", "open", "resolved", "all":
	default:
		writeError(w, http.StatusBadRequest, "state must be open, resolved or all")
		return
	}

	f := store.IncidentFilter{State: state, Limit: queryInt(r, "limit", 100)}
	incidents, total, err := s.d.Store.ListIncidents(r.Context(), tenantOf(r), f)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	if incidents == nil {
		incidents = []model.Incident{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"incidents": incidents,
		"total":     total,
	})
}

// handleGetIncident returns one incident together with the alerts filed under it.
//
// Both halves are the point. The incident carries the finding and the evidence it rests
// on; the alerts are the work it absorbed, each still naming its own device and metric.
// An operator who disbelieves the correlation needs to get from the claim to the raw
// observations in one step, without being asked to reconstruct the set themselves.
func (s *Server) handleGetIncident(w http.ResponseWriter, r *http.Request) {
	id, err := pathInt64(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid incident id")
		return
	}
	tenant := tenantOf(r)

	inc, err := s.d.Store.GetIncident(r.Context(), tenant, id)
	if err != nil {
		writeStoreError(w, err)
		return
	}

	// Every alert ever filed under it, resolved included: a closed incident still has
	// to be able to show what it stood for, which is most of its value after the fact.
	alerts, total, err := s.d.Store.ListAlerts(r.Context(), tenant, store.AlertFilter{
		State:      "all",
		IncidentID: &inc.ID,
		Limit:      500,
	})
	if err != nil {
		writeStoreError(w, err)
		return
	}
	if alerts == nil {
		alerts = []store.AlertView{}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"incident":     inc,
		"alerts":       alerts,
		"alert_total":  total,
		"alerts_shown": len(alerts),
	})
}
