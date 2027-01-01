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

	// Tell the channels that asked for acknowledgements. This matters most for a paging
	// vendor, which can stop escalating once it has one -- without it, a person who has
	// acknowledged in this product keeps being paged by PagerDuty, and the two systems
	// disagree about whether anyone is on it. Routes default to not wanting these for a
	// chat room, where the person acknowledging is usually the person reading.
	if subj, err := s.d.Store.AlertForNotify(r.Context(), tenantOf(r), id); err == nil {
		s.d.Enqueuer.NotifyAlert(r.Context(), model.NotifyAlertAck,
			subj.Alert, subj.Device, subj.Interface, subj.RuleName, actorOf(r))
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "acknowledged"})
}

// handleCloseAlert resolves an alert because an operator says it is over.
//
// It exists for the event rules that clear manually. A "configuration was written"
// alert is true forever: nothing will arrive to say the configuration is no longer
// changed, and the product must not invent an expiry for it, because an expiry would
// close the record of an unannounced change at 3am with nobody having looked.
//
// So the alert waits for a person, and the person's decision is audited as an action
// that reduced what the product reports -- which is what it is. Acknowledging is the
// other thing: it says somebody has seen an alert that is still true.
func (s *Server) handleCloseAlert(w http.ResponseWriter, r *http.Request) {
	id, err := pathInt64(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid alert id")
		return
	}

	// Read the alert before closing it, because whether its recovery is worth telling
	// anyone depends on whether its onset was told to anyone -- and that is a fact about
	// the state it is in now, which the close is about to overwrite.
	subj, subjErr := s.d.Store.AlertForNotify(r.Context(), tenantOf(r), id)
	announced := subjErr == nil &&
		(subj.Alert.State == model.AlertFiring || subj.Alert.State == model.AlertAcknowledged)

	if err := s.d.Store.CloseAlert(r.Context(), tenantOf(r), id, actorOf(r)); err != nil {
		writeStoreError(w, err)
		return
	}
	_ = s.d.Store.Audit(r.Context(), store.AuditEntry{
		TenantID: tenantOf(r), Actor: actorOf(r), Action: model.AuditAlertClose,
		ObjectKind: "alert", ObjectID: strconv.FormatInt(id, 10),
		SourceIP: clientIP(r),
	})

	// A manual close is a resolution, and the channels that were told about the onset
	// are owed it. Leaving it out is not a missing nicety: a paging vendor keyed on the
	// alert would hold its incident open for ever, because nothing else will ever close
	// an alert whose rule clears manually -- somebody pressing this button is the only
	// event there is going to be.
	if announced {
		resolved := subj.Alert
		resolved.State = model.AlertResolved
		now := time.Now().UTC()
		resolved.ResolvedAt = &now
		resolved.EndedBecause = "Closed by " + actorOf(r) + "."
		s.d.Enqueuer.NotifyAlert(r.Context(), model.NotifyAlertResolve,
			resolved, subj.Device, subj.Interface, subj.RuleName, actorOf(r))
	}
	writeJSON(w, http.StatusOK, map[string]any{"closed": id})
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

	Kind       string  `json:"kind"`
	TargetKind string  `json:"target_kind"`
	Metric     string  `json:"metric"`
	Comparison string  `json:"comparison"`
	Threshold  float64 `json:"threshold"`

	ForDurationSec   int `json:"for_duration_sec"`
	ClearDurationSec int `json:"clear_duration_sec"`

	Severity string         `json:"severity"`
	Selector model.Selector `json:"selector"`

	// The event half, present only for an event rule. Occurrences is the same number
	// as Threshold, published under the name it has in that context -- a client
	// writing an event rule should not have to know that a count of occurrences is
	// stored in a column called threshold.
	//
	// None of them is omitempty, and that is deliberate. A client that reads a rule,
	// changes one field and writes it back must send every field it was given; a
	// field that vanishes from the read when it happens to be empty is a field the
	// next write silently resets. That defect has already been shipped once here, in
	// the hold-down, and the test beside this type exists because of it.
	Occurrences int               `json:"occurrences"`
	WindowSec   int               `json:"window_sec"`
	ClearMode   string            `json:"clear_mode"`
	Match       *model.EventMatch `json:"match"`
	ClearMatch  *model.EventMatch `json:"clear_match"`
	// Explains renders the rule as the sentence the table shows, so every client
	// shows the same words for the same rule. Derived, and not writable.
	Explains string `json:"explains"`

	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

func ruleViewOf(r model.AlertRule) ruleView {
	v := ruleView{
		ID:               r.ID,
		TenantID:         r.TenantID,
		Name:             r.Name,
		Description:      r.Description,
		Enabled:          r.Enabled,
		Kind:             string(r.Kind),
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
	if v.Kind == "" {
		v.Kind = string(model.RuleMetric)
	}
	if r.Kind == model.RuleEvent && r.Event != nil {
		match := r.Event.Match
		v.Occurrences = r.Occurrences()
		v.WindowSec = int(r.Event.Window / time.Second)
		v.ClearMode = string(r.Event.Clear)
		v.Match = &match
		v.ClearMatch = r.Event.ClearMatch
		v.Explains = r.EventRuleSummary()
	}
	return v
}

// ruleRequest is the wire form of a rule. Durations are seconds rather than Go
// duration strings so the API is natural from any language.
type ruleRequest struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Enabled     *bool  `json:"enabled"`
	// Kind is "metric" or "event". Absent means metric, so every client written
	// against the previous shape keeps working unchanged.
	Kind             string         `json:"kind"`
	TargetKind       string         `json:"target_kind"`
	Metric           string         `json:"metric"`
	Comparison       string         `json:"comparison"`
	Threshold        float64        `json:"threshold"`
	ForDurationSec   int            `json:"for_duration_sec"`
	ClearDurationSec int            `json:"clear_duration_sec"`
	Severity         string         `json:"severity"`
	Selector         model.Selector `json:"selector"`

	// The event half. Metric, Comparison and Threshold are ignored for an event rule
	// and set by the server; see toEventRule for why that is a refusal and not a
	// convenience.
	Occurrences int               `json:"occurrences"`
	WindowSec   int               `json:"window_sec"`
	ClearMode   string            `json:"clear_mode"`
	Match       *model.EventMatch `json:"match"`
	ClearMatch  *model.EventMatch `json:"clear_match"`

	// Accepted and ignored, so that a client can send back exactly what it was given.
	//
	// The decoder rejects unknown fields -- deliberately, because that is what catches
	// "occurences" before it becomes a rule that silently kept its old threshold. The
	// cost is that every field the API emits must also be a field it will accept, or
	// the most ordinary thing a client ever does, read a rule and write it back with
	// one value changed, fails with "malformed request body" and no indication which
	// field was at fault. These five are the server's to set; they are read here only
	// so they can be thrown away.
	IgnoredID        int64     `json:"id"`
	IgnoredTenantID  int64     `json:"tenant_id"`
	IgnoredExplains  string    `json:"explains"`
	IgnoredCreatedAt time.Time `json:"created_at"`
	IgnoredUpdatedAt time.Time `json:"updated_at"`
}

// toRule validates the wire form and builds the rule.
//
// Shared with the preview endpoint deliberately. If the preview parsed a draft even
// slightly differently from the save, the editor would be showing the impact of a
// rule other than the one about to be stored -- which is worse than showing nothing,
// because it would be believed.
func (req ruleRequest) toRule(tenantID int64) (model.AlertRule, error) {
	kind := model.RuleKind(req.Kind)
	if req.Kind == "" {
		kind = model.RuleMetric
	}
	if !kind.Valid() {
		return model.AlertRule{}, errors.New(`kind must be "metric" or "event"`)
	}
	if kind == model.RuleEvent {
		return req.toEventRule(tenantID)
	}
	if strings.TrimSpace(req.Name) == "" || req.Metric == "" {
		return model.AlertRule{}, errors.New("name and metric are required")
	}
	target := model.TargetKind(req.TargetKind)
	if target != model.TargetDevice && target != model.TargetInterface {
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
		Kind:          model.RuleMetric,
		TargetKind:    target,
		Metric:        req.Metric,
		Comparison:    cmp,
		Threshold:     req.Threshold,
		ForDuration:   time.Duration(req.ForDurationSec) * time.Second,
		ClearDuration: time.Duration(req.ClearDurationSec) * time.Second,
		Severity:      sev,
		Selector:      req.Selector,
	}, nil
}

// toEventRule validates and builds an event rule.
//
// Three fields a metric rule carries are set here rather than read from the request,
// and refused if the client tries to set them:
//
//   - metric. An event rule's series is the count of matching events, which the
//     product derives; letting a client name one would let it write a rule against a
//     series nothing produces.
//
//   - comparison. It is >=, always. The interesting alternative -- "fewer than N in
//     the window", a dead-man's switch on an expected heartbeat -- is a different
//     feature with a different failure mode, because it fires for every device in
//     scope the moment the listener is stopped, including the devices that are
//     perfectly healthy. It is not supported rather than half-supported.
//
//   - a hold-down and a clear delay. Occurrences-within-a-window already is a
//     hold-down. A second one on top produces a rule whose timing nobody can predict,
//     and the database refuses the combination as well.
func (req ruleRequest) toEventRule(tenantID int64) (model.AlertRule, error) {
	if strings.TrimSpace(req.Name) == "" {
		return model.AlertRule{}, errors.New("name is required")
	}
	if req.Metric != "" && req.Metric != model.MetricEventCount {
		return model.AlertRule{}, errors.New(
			"an event rule has no metric: its value is how many matching events arrived")
	}
	if req.Comparison != "" && model.Comparison(req.Comparison) != model.CmpGTE {
		return model.AlertRule{}, errors.New(
			`an event rule's comparison is always "gte": it fires at or above its ` +
				"occurrence target. Alerting on the absence of expected events is a " +
				"different feature and is not supported")
	}
	if req.ForDurationSec != 0 || req.ClearDurationSec != 0 {
		return model.AlertRule{}, errors.New(
			"an event rule has no hold-down or clear delay: its window and occurrence " +
				"target are the hold-down")
	}
	if req.Threshold != 0 && int(req.Threshold) != req.Occurrences {
		return model.AlertRule{}, errors.New(
			"set occurrences rather than threshold on an event rule; they are the " +
				"same number and disagreeing about it is how a rule gets saved as " +
				"something other than what was typed")
	}

	target := model.TargetKind(req.TargetKind)
	if target != model.TargetDevice && target != model.TargetInterface {
		return model.AlertRule{}, errors.New(`target_kind must be "device" or "interface"`)
	}
	sev := model.Severity(req.Severity)
	if sev.Rank() == 0 {
		return model.AlertRule{}, errors.New(
			"severity must be one of info, warning, minor, major, critical")
	}
	if req.Match == nil {
		return model.AlertRule{}, errors.New("an event rule needs a match")
	}
	if req.WindowSec < 0 {
		return model.AlertRule{}, errors.New("window cannot be negative")
	}

	clear := model.ClearMode(req.ClearMode)
	if req.ClearMode == "" {
		clear = model.ClearWindow
	}
	spec := model.EventSpec{
		Match:      req.Match.Normalise(),
		Window:     time.Duration(req.WindowSec) * time.Second,
		Clear:      clear,
		ClearMatch: req.ClearMatch,
	}
	if clear == model.ClearMatch && req.ClearMatch != nil {
		cm := req.ClearMatch.Normalise()
		spec.ClearMatch = &cm
	} else if clear != model.ClearMatch {
		spec.ClearMatch = nil
	}

	occurrences := req.Occurrences
	if occurrences == 0 {
		occurrences = 1
	}
	if err := spec.Validate(occurrences); err != nil {
		return model.AlertRule{}, err
	}

	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	return model.AlertRule{
		TenantID:    tenantID,
		Name:        strings.TrimSpace(req.Name),
		Description: strings.TrimSpace(req.Description),
		Enabled:     enabled,
		Kind:        model.RuleEvent,
		TargetKind:  target,
		Metric:      model.MetricEventCount,
		Comparison:  model.CmpGTE,
		Threshold:   float64(occurrences),
		Severity:    sev,
		Selector:    req.Selector,
		Event:       &spec,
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

	// The pattern is checked in the engine that will evaluate it, before the rule is
	// stored. PostgreSQL's regular expressions are not Go's, and a rule saved with a
	// pattern only Go accepts is a rule that looks enabled and fails once per cycle,
	// in a log line, forever.
	if rule.Kind == model.RuleEvent && rule.Event != nil {
		if err := s.d.Store.ValidateEventPattern(r.Context(), rule.Event.Match.Pattern); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		if rule.Event.ClearMatch != nil {
			if err := s.d.Store.ValidateEventPattern(r.Context(), rule.Event.ClearMatch.Pattern); err != nil {
				writeError(w, http.StatusBadRequest, "clearing match: "+err.Error())
				return
			}
		}
	}

	// Editing a rule also closes the alerts raised under it as it was, rather than leaving
	// stale state that no longer matches any rule.
	saved, err := s.d.Store.SaveAlertRule(r.Context(), rule)
	if err != nil {
		writeStoreError(w, err)
		return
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
	last := s.d.Enqueuer.LastWord(r.Context(), tenantOf(r),
		"This alert was closed because its rule was deleted. The fault itself may still be there.", actorOf(r))
	if err := s.d.Store.DeleteAlertRule(r.Context(), tenantOf(r), id, last); err != nil {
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
