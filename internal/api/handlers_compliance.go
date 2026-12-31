package api

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/pratapdalai/vantage-nms/internal/devconf"
	"github.com/pratapdalai/vantage-nms/internal/model"
	"github.com/pratapdalai/vantage-nms/internal/store"
)

// The compliance surface.
//
// Reading is open to any signed-in reader, and that includes the lines of configuration
// a finding cites. It is the same decision the configuration viewer already makes --
// the redacted rendering is readable by everyone who can sign in -- and a finding is
// never shown anything the viewer would not show: evidence is stored as line numbers and
// turned back into text here, from the one stored rendering, at the moment it is asked
// for. A verdict only its author can see the reason for is a verdict nobody fixes.
//
// Writing is behind the writer gate, for the reason saving an alert rule or an SLA
// objective is: a policy is the product's definition of "configured correctly", and a
// waiver is a decision that a known violation does not count. Neither changes a device.
// Both change what every figure on this page means.
//
// Three things here are writes that do not look like writes, and each is one on purpose:
//
//   - EVALUATING writes verdicts and can be the act that first announces a violation.
//   - PREVIEWING writes nothing, but it reads configuration text across the estate for a
//     policy nobody has saved, which is more than a reader asks for in one request.
//   - REVOKING a waiver deletes nothing. The row stays, ended, because a waiver that was
//     withdrawn in June still excused the device in May.

// waiverWarningWindow is how far ahead the overview looks for waivers about to lapse.
// Two weeks: long enough to raise a change request, short enough that the list is not
// every waiver there is.
const waiverWarningWindow = 14 * 24 * time.Hour

// complianceSweeping says whether any server evaluates policies without being asked.
func (s *Server) complianceSweeping(r *http.Request) bool {
	return s.servers(r).do(model.WorkCompliance)
}

// compliancePolicyView is a policy as a page needs it: the stored fields, the warnings
// recomputed for this read, and its scope said in words.
type compliancePolicyView struct {
	model.CompliancePolicy
	Scope string `json:"scope"`
	// PlatformScope lists the platforms the rules name. Empty means at least one rule
	// is unscoped and so applies everywhere.
	PlatformScope []string `json:"platform_scope"`
	// WarningCount lets a list show that a policy has warnings without the reader
	// opening every rule to find them.
	WarningCount int `json:"warning_count"`
}

func (s *Server) viewPolicy(r *http.Request, p model.CompliancePolicy) compliancePolicyView {
	p = devconf.LintPolicy(p, s.d.Drivers) // returns its own copy of the rules
	// The candidate credentials go to those who may write policies. A reader is told how
	// many there are. An administrator's list is where a site puts its own old community
	// -- the one that leaked, that some devices still answer to -- and the page that
	// names the devices still using it must not also be the page that says what it is.
	writer := canWrite(r)
	for i := range p.Rules {
		p.Rules[i].Candidates = len(p.Rules[i].Wordlist)
		if !writer {
			p.Rules[i].Wordlist = nil
			// Nor one written into a pattern, which is where a site looking for its old
			// community puts it before finding out that cannot work.
			p.Rules[i] = devconf.HideRuleCredentials(p.Rules[i], s.d.Drivers)
		}
	}
	v := compliancePolicyView{
		CompliancePolicy: p,
		Scope:            describeSelector(p.Selector),
		PlatformScope:    p.PlatformScope(),
	}
	if v.PlatformScope == nil {
		v.PlatformScope = []string{}
	}
	for _, r := range p.Rules {
		v.WarningCount += len(r.Warnings)
	}
	return v
}

// ---------------------------------------------------------------------------
// Who may ask about which credentials
// ---------------------------------------------------------------------------

func canWrite(r *http.Request) bool {
	c := claimsFrom(r.Context())
	return c != nil && store.Role(c.Role).CanWrite()
}

func canAdmin(r *http.Request) bool {
	c := claimsFrom(r.Context())
	return c != nil && store.Role(c.Role).CanAdmin()
}

// ---------------------------------------------------------------------------
// Vocabulary
// ---------------------------------------------------------------------------

// handleComplianceCatalog publishes the vocabulary an editor needs, and the limits.
//
// The limits are served rather than left to be discovered by hitting them: an editor
// that knows a waiver cannot run longer than a year can say so beside the date field,
// which is a better moment than the save button.
func (s *Server) handleComplianceCatalog(w http.ResponseWriter, r *http.Request) {
	type severityInfo struct {
		Severity model.ComplianceSeverity `json:"severity"`
		Label    string                   `json:"label"`
	}
	severities := []severityInfo{}
	for _, sv := range model.AllComplianceSeverities() {
		severities = append(severities, severityInfo{sv, sv.Label()})
	}

	type verdictInfo struct {
		Verdict  model.ComplianceVerdict `json:"verdict"`
		Label    string                  `json:"label"`
		Describe string                  `json:"describe"`
		Assessed bool                    `json:"assessed"`
		Bad      bool                    `json:"bad"`
	}
	verdicts := []verdictInfo{}
	for _, v := range []model.ComplianceVerdict{
		model.ComplianceFail, model.ComplianceError, model.ComplianceUnknown,
		model.ComplianceWaived, model.CompliancePass, model.ComplianceNotApplicable,
	} {
		verdicts = append(verdicts, verdictInfo{v, v.Label(), v.Describe(), v.Assessed(), v.Bad()})
	}

	type kindInfo struct {
		Kind     model.ComplianceRuleKind `json:"kind"`
		Label    string                   `json:"label"`
		Describe string                   `json:"describe"`
		Scoped   bool                     `json:"scoped"`
		Wordlist bool                     `json:"wordlist"`
	}
	kinds := []kindInfo{}
	for _, k := range model.AllComplianceRuleKinds() {
		kinds = append(kinds, kindInfo{k, k.Label(), k.Describe(), k.Scoped(), k == model.RuleWeakSecret})
	}

	type classInfo struct {
		Class    model.SecretClass `json:"class"`
		Describe string            `json:"describe"`
	}
	classes := []classInfo{}
	for _, c := range model.AllSecretClasses() {
		classes = append(classes, classInfo{c, c.Describe()})
	}

	// Only the platforms whose configuration this build actually stores. Offering a
	// rule for a platform that is never backed up would be offering a check that can
	// only ever answer "not assessed".
	type platformInfo struct {
		Key        string `json:"key"`
		Name       string `json:"name"`
		Vendor     string `json:"vendor"`
		HasStartup bool   `json:"has_startup"`
	}
	platforms := []platformInfo{}
	if s.d.Drivers != nil {
		for _, d := range s.d.Drivers.All() {
			if !d.SupportsConfig() {
				continue
			}
			name := d.DisplayName
			if name == "" {
				name = d.Key
			}
			platforms = append(platforms, platformInfo{d.Key, name, d.Vendor, d.HasStartupConfig()})
		}
	}

	templates := devconf.ComplianceTemplates()
	for i := range templates {
		templates[i].Policy = devconf.LintPolicy(templates[i].Policy, s.d.Drivers)
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"severities":     severities,
		"verdicts":       verdicts,
		"rule_kinds":     kinds,
		"secret_classes": classes,
		"platforms":      platforms,
		"config_kinds":   []model.ConfigKind{model.ConfigRunning, model.ConfigStartup},
		"defaults":       model.DefaultCompliancePolicy(),
		"templates":      templates,
		"limits": map[string]any{
			"max_rules":           model.MaxComplianceRules,
			"max_pattern":         model.MaxCompliancePattern,
			"max_name":            model.MaxComplianceName,
			"max_text":            model.MaxComplianceText,
			"max_wordlist":        model.MaxComplianceWordlist,
			"max_evidence":        model.MaxComplianceEvidence,
			"waiver_max_days":     int(model.MaxWaiverTerm / (24 * time.Hour)),
			"waiver_min_reason":   model.MinWaiverReason,
			"preview_max_devices": devconf.CompliancePreviewLimit,
		},
		"sweep_running": s.complianceSweeping(r),
	})
}

// ---------------------------------------------------------------------------
// Overview
// ---------------------------------------------------------------------------

// handleComplianceOverview serves the estate's position.
//
// Two counts are served and they are not the same thing. `posture` counts VERDICTS --
// device and policy pairs -- which is what a percentage has to be computed over.
// `devices` counts DEVICES, which is what somebody has to go and fix: one switch that
// violates six policies is six verdicts and one afternoon.
func (s *Server) handleComplianceOverview(w http.ResponseWriter, r *http.Request) {
	ctx, tenantID := r.Context(), tenantOf(r)

	policies, err := s.d.Store.ListCompliancePolicies(ctx, tenantID)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	ov := model.ComplianceOverview{Policies: len(policies)}
	pending := false
	for _, p := range policies {
		if !p.Enabled {
			continue
		}
		ov.Enabled++
		if p.EvaluateRequestedAt != nil {
			pending = true
		}
		if p.Posture == nil {
			// Saved, and not evaluated yet: how many devices it covers is not known, so
			// neither is what share of the whole has been checked.
			ov.Posture.Superseded = ov.Posture.Superseded || p.EvaluateRequestedAt != nil
			continue
		}
		ps := *p.Posture
		ov.Posture.Pass += ps.Pass
		ov.Posture.Fail += ps.Fail
		ov.Posture.Waived += ps.Waived
		ov.Posture.NotApplicable += ps.NotApplicable
		ov.Posture.Unknown += ps.Unknown
		ov.Posture.Errored += ps.Errored
		ov.Posture.Pending += ps.Pending
		ov.Posture.Superseded = ov.Posture.Superseded || ps.Superseded
		if ps.EvaluatedAt.After(ov.Posture.EvaluatedAt) {
			ov.Posture.EvaluatedAt = ps.EvaluatedAt
		}
		if ps.Fail > 0 {
			ov.WorstPolicies = append(ov.WorstPolicies, model.CompliancePolicySummary{
				PolicyID: p.ID, Name: p.Name, Standard: p.Standard,
				Severity: p.Severity, Posture: ps,
			})
		}
	}
	model.SortPolicySummaries(ov.WorstPolicies)
	if len(ov.WorstPolicies) > 5 {
		ov.WorstPolicies = ov.WorstPolicies[:5]
	}

	if ov.ExpiringWaivers, err = s.d.Store.ExpiringComplianceWaivers(ctx, tenantID, waiverWarningWindow); err != nil {
		writeStoreError(w, err)
		return
	}
	runs, err := s.d.Store.ListComplianceRuns(ctx, tenantID, 1)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	if len(runs) > 0 {
		ov.LastRun = &runs[0]
	}
	devices, err := s.d.Store.ComplianceDeviceCounts(ctx, tenantID)
	if err != nil {
		writeStoreError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"overview":            ov,
		"devices":             devices,
		"pending":             pending,
		"waiver_warning_days": int(waiverWarningWindow / (24 * time.Hour)),
		"sweep_running":       s.complianceSweeping(r),
	})
}

// ---------------------------------------------------------------------------
// Policies
// ---------------------------------------------------------------------------

func (s *Server) handleListCompliancePolicies(w http.ResponseWriter, r *http.Request) {
	policies, err := s.d.Store.ListCompliancePolicies(r.Context(), tenantOf(r))
	if err != nil {
		writeStoreError(w, err)
		return
	}
	views := make([]compliancePolicyView, 0, len(policies))
	for _, p := range policies {
		views = append(views, s.viewPolicy(r, p))
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"policies":      views,
		"sweep_running": s.complianceSweeping(r),
	})
}

// handleGetCompliancePolicy serves one policy with its history and its live exceptions.
func (s *Server) handleGetCompliancePolicy(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r, "invalid policy id")
	if !ok {
		return
	}
	ctx, tenantID := r.Context(), tenantOf(r)
	p, err := s.d.Store.GetCompliancePolicy(ctx, tenantID, id)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	history, err := s.d.Store.ListComplianceSnapshots(ctx, tenantID, id, queryInt(r, "days", 90))
	if err != nil {
		writeStoreError(w, err)
		return
	}
	if history == nil {
		history = []model.ComplianceSnapshot{}
	}
	waivers, waiversTotal, err := s.d.Store.ListComplianceWaivers(ctx, tenantID,
		store.ComplianceWaiverFilter{PolicyID: id})
	if err != nil {
		writeStoreError(w, err)
		return
	}
	if waivers == nil {
		waivers = []model.ComplianceWaiver{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"policy":        s.viewPolicy(r, p),
		"history":       history,
		"waivers":       waivers,
		"waivers_total": waiversTotal,
		"sweep_running": s.complianceSweeping(r),
	})
}

// compliancePolicyRequest is everything about a policy a client may set. It lists the
// fields explicitly, and the decoder refuses any other: a client that sends back the
// whole object it was served -- revision, posture, warnings and all -- is told so
// rather than having most of it silently ignored.
//
// Every field may be left out, and what that means is the reason for the pointers. On a
// new policy it is the default. On an existing one it is NO CHANGE: a script that renames
// a policy by sending its name must not thereby switch it back on, widen it from three
// devices to the estate and stop it telling anybody, which is what the defaults would do.
type compliancePolicyRequest struct {
	Name        *string                   `json:"name"`
	Standard    *string                   `json:"standard"`
	Description *string                   `json:"description"`
	Severity    *model.ComplianceSeverity `json:"severity"`
	Kind        *model.ConfigKind         `json:"kind"`
	Selector    *model.Selector           `json:"selector"`
	Enabled     *bool                     `json:"enabled"`
	Rules       []model.ComplianceRule    `json:"rules"`
	ChannelID   optionalID                `json:"channel_id"`

	// UpdatedAt is the updated_at of the copy this edit was made to. Sent back, it makes
	// the save conditional on nobody else having saved in between; left out, the last
	// save wins.
	UpdatedAt *time.Time `json:"updated_at"`
}

// optionalID tells an id that was left out from one set to null, which is how a policy is
// told to stop announcing.
type optionalID struct {
	Set bool
	ID  *int64
}

func (o *optionalID) UnmarshalJSON(b []byte) error {
	o.Set = true
	return json.Unmarshal(b, &o.ID)
}

func assign[T any](dst *T, v *T) {
	if v != nil {
		*dst = *v
	}
}

// policyFrom applies a request to the stored policy it edits, or to the defaults, and
// checks everything about the result that does not need the database. The error is the
// operator's to read.
func (s *Server) policyFrom(r *http.Request, req compliancePolicyRequest, stored *model.CompliancePolicy) (model.CompliancePolicy, error) {
	p := model.DefaultCompliancePolicy()
	if stored != nil {
		p = *stored
	}
	p.TenantID = tenantOf(r)
	assign(&p.Name, req.Name)
	assign(&p.Standard, req.Standard)
	assign(&p.Description, req.Description)
	assign(&p.Selector, req.Selector)
	assign(&p.Enabled, req.Enabled)
	if req.Severity != nil && *req.Severity != "" {
		p.Severity = *req.Severity
	}
	if req.Kind != nil && *req.Kind != "" {
		p.Kind = *req.Kind
	}
	if req.Rules != nil {
		p.Rules = req.Rules
	}
	if req.ChannelID.Set {
		p.ChannelID = req.ChannelID.ID
	}
	p = p.Normalise()
	if err := p.Validate(); err != nil {
		return p, err
	}
	return p, s.checkRulePlatforms(p)
}

// nulEscape finds a NUL written in JSON. PostgreSQL's text cannot hold one, and says so
// with an error nobody at a keyboard can act on.
var nulEscape = regexp.MustCompile(`(?:^|[^\\])(?:\\\\)*\\u0000`)

// decodeCompliance reads a request body. The error says what was wrong with it, because
// "malformed" leaves a client that sent back one field too many with nothing to go on.
func decodeCompliance(r *http.Request, dst any) error {
	body, err := io.ReadAll(http.MaxBytesReader(nil, r.Body, 1<<20))
	if err != nil {
		return errors.New("the request body could not be read, or is over a megabyte")
	}
	if nulEscape.Match(body) {
		return errors.New("the request contains a NUL character, which cannot be stored")
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("malformed request body: %s", strings.TrimPrefix(err.Error(), "json: "))
	}
	return nil
}

// checkRulePlatforms refuses a rule scoped to a platform this build cannot assess.
//
// A misspelt platform key is the mistake this catches, and it is worth a refusal rather
// than a warning because of how it presents: the rule applies to nothing, every device
// is reported "not applicable", and a policy that has never examined a single
// configuration sits on the page looking like one with nothing to say.
func (s *Server) checkRulePlatforms(p model.CompliancePolicy) error {
	if s.d.Drivers == nil {
		return nil
	}
	for i, rule := range p.Rules {
		for _, key := range rule.Platforms {
			d := s.d.Drivers.Get(key)
			// Get never returns nil: an unknown key is answered with the generic driver, so
			// that an unrecognised device is still monitored. Comparing the key is the only
			// way to tell a typo from a platform that genuinely has no configuration, and
			// they want different corrections.
			if d == nil || d.Key != key {
				return fmt.Errorf("rule %d (%q) is scoped to platform %q, which this build does not know. "+
					"A rule scoped to a platform nothing matches applies to no device at all",
					i+1, rule.Name, key)
			}
			if !d.SupportsConfig() {
				return fmt.Errorf("rule %d (%q) is scoped to platform %q, whose configuration this build "+
					"never stores, so the rule could never be assessed", i+1, rule.Name, key)
			}
			if p.Kind == model.ConfigStartup && !d.HasStartupConfig() && len(rule.Platforms) == 1 {
				return fmt.Errorf("rule %d (%q) reads the startup configuration of %q, which has none: "+
					"on that platform the running configuration is what survives a reload",
					i+1, rule.Name, key)
			}
		}
	}
	return nil
}

// checkComplianceChannel refuses a channel that cannot carry a violation.
//
// At save time rather than at delivery, for the reason an SLA objective's is: the
// alternative is a policy that saves cleanly and then fails to announce its first
// violation into a log nobody is reading on the day it matters.
func (s *Server) checkComplianceChannel(r *http.Request, p model.CompliancePolicy) (string, bool) {
	if p.ChannelID == nil {
		return "", true
	}
	ch, err := s.d.Store.GetChannel(r.Context(), p.TenantID, *p.ChannelID)
	if err != nil {
		return "that notification channel does not exist", false
	}
	if ch.Kind.Paging() {
		return fmt.Sprintf(
			"%q is a %s channel, which pages somebody. A compliance violation is a device "+
				"configured in a way it should not be: nothing is down, it will be exactly "+
				"as misconfigured in the morning, and what it needs is a change request. "+
				"Send compliance messages to a chat, webhook or email channel.",
			ch.Name, ch.Kind), false
	}
	return "", true
}

// handleSaveCompliancePolicy creates or updates a policy.
func (s *Server) handleSaveCompliancePolicy(w http.ResponseWriter, r *http.Request) {
	var req compliancePolicyRequest
	if err := decodeCompliance(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	var stored *model.CompliancePolicy
	wasEnabled, previousRevision := false, 0
	if idStr := chi.URLParam(r, "id"); idStr != "" {
		id, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil || id <= 0 {
			writeError(w, http.StatusBadRequest, "invalid policy id")
			return
		}
		existing, err := s.d.Store.GetCompliancePolicy(r.Context(), tenantOf(r), id)
		if err != nil {
			writeStoreError(w, err)
			return
		}
		if req.UpdatedAt != nil && !req.UpdatedAt.Equal(existing.UpdatedAt) {
			s.writeDecisionError(w, store.ErrConflict)
			return
		}
		// The copy carries the stamp it was read at. What this person may do is about to
		// be decided by comparing the edit with it, and the save goes ahead only if the
		// policy is still that one.
		stored = &existing
		wasEnabled, previousRevision = existing.Enabled, existing.Revision
	}
	p, err := s.policyFrom(r, req, stored)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	gate := gateCredentials(p, stored)
	if why := gate.refusal(); why != "" && !canAdmin(r) {
		writeError(w, http.StatusForbidden, why)
		return
	}
	if msg, ok := s.checkComplianceChannel(r, p); !ok {
		writeError(w, http.StatusBadRequest, msg)
		return
	}

	saved, err := s.d.Store.SaveCompliancePolicy(r.Context(), p, actorOf(r), func(saved model.CompliancePolicy) *store.AuditEntry {
		detail := map[string]any{
			"name": saved.Name, "standard": saved.Standard,
			"severity": string(saved.Severity), "kind": string(saved.Kind),
			"scope": describeSelector(saved.Selector), "rules": len(saved.Rules),
			// The three facts that explain a figure that moved: whether the policy is
			// still being checked at all, whether what it checks changed, and whether
			// it was saved with warnings standing against it.
			"enabled": saved.Enabled, "was_enabled": wasEnabled,
			"revision": saved.Revision, "checks_changed": saved.Revision != previousRevision,
			"warnings": s.viewPolicy(r, saved).WarningCount,
			// How many credentials were added to the list, and never what they are. The
			// audit log is exported too.
			"candidates_added": gate.Fresh,
		}
		auditPolicyChange(detail, stored, saved, s.d.Drivers)
		return auditEntry(r, model.AuditCompliancePolicySave, "compliance_policy", saved.ID, detail)
	})
	if err != nil {
		s.writeDecisionError(w, err)
		return
	}

	// A disabled policy keeps no verdicts. Left in place they would be indistinguishable
	// on the page from verdicts somebody is maintaining, and they would go on counting
	// in the estate's figures for a control that is no longer being checked.
	if !saved.Enabled {
		if err := s.d.Store.ClearComplianceResults(r.Context(), saved.ID); err != nil {
			s.d.Log.Warn("could not clear the results of a disabled policy",
				"policy", saved.Name, "error", err)
		}
	}

	view := s.viewPolicy(r, saved)
	s.complianceKick(r, model.ComplianceOnSave)
	writeJSON(w, http.StatusOK, map[string]any{
		"policy":        view,
		"sweep_running": s.complianceSweeping(r),
	})
}

// complianceKick gets a requested evaluation performed.
//
// With the sweep loop running that is a nudge. Without it -- compliance.enabled is false
// -- there is no loop to nudge, and a request left in the database would sit there for
// ever with the page saying "evaluating". So the evaluation is run here, detached from
// the request: an operator who has turned the schedule off has declined to have policies
// evaluated on a timer, not declined to have them evaluated when asked.
func (s *Server) complianceKick(r *http.Request, trigger model.ComplianceTrigger) {
	if s.d.Compliance == nil {
		return
	}
	if s.d.Compliance.Enabled() {
		s.d.Compliance.Kick()
		return
	}
	s.d.Compliance.SweepRequested(contextWithoutCancel(r), tenantOf(r), trigger)
}

// handleDeleteCompliancePolicy removes a policy with its verdicts, history and waivers.
func (s *Server) handleDeleteCompliancePolicy(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r, "invalid policy id")
	if !ok {
		return
	}
	ctx, tenantID := r.Context(), tenantOf(r)
	// Read first, so the audit row can say what went. The waivers go with the policy,
	// and this row is then the only place their number is recorded.
	existing, err := s.d.Store.GetCompliancePolicy(ctx, tenantID, id)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	_, live, err := s.d.Store.ListComplianceWaivers(ctx, tenantID,
		store.ComplianceWaiverFilter{PolicyID: id, LiveOnly: true, Limit: 1})
	if err != nil {
		writeStoreError(w, err)
		return
	}
	detail := map[string]any{
		"name": existing.Name, "standard": existing.Standard,
		"severity": string(existing.Severity), "rules": len(existing.Rules),
		"live_waivers": live,
	}
	if existing.Posture != nil {
		detail["in_violation"] = existing.Posture.Fail
		detail["waived"] = existing.Posture.Waived
	}
	detail["selector"] = existing.Selector
	gone := make([]any, 0, len(existing.Rules))
	for _, rule := range existing.Rules {
		gone = append(gone, namedAuditRule(rule, s.d.Drivers))
	}
	detail["rules_removed"] = gone
	if err := s.d.Store.DeleteCompliancePolicy(ctx, tenantID, id,
		auditEntry(r, model.AuditCompliancePolicyDelete, "compliance_policy", id, detail)); err != nil {
		s.writeDecisionError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// handleEvaluateCompliancePolicy re-derives a policy's verdicts from configuration text,
// ignoring what is cached. A person pressed a button and is owed an answer computed
// after they pressed it.
func (s *Server) handleEvaluateCompliancePolicy(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r, "invalid policy id")
	if !ok {
		return
	}
	if s.d.Compliance == nil {
		writeError(w, http.StatusServiceUnavailable, "this node does not evaluate compliance")
		return
	}
	ctx, tenantID := r.Context(), tenantOf(r)
	p, err := s.d.Store.GetCompliancePolicy(ctx, tenantID, id)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	if !p.Enabled {
		writeError(w, http.StatusBadRequest,
			"this policy is disabled, and a disabled policy keeps no verdicts. Enable it to have it evaluated")
		return
	}
	if err := s.d.Store.RequestComplianceEvaluation(ctx, tenantID, id); err != nil {
		writeStoreError(w, err)
		return
	}
	if err := s.d.Store.Audit(ctx, *auditEntry(r, model.AuditComplianceEvaluate, "compliance_policy", id,
		map[string]any{"name": p.Name, "revision": p.Revision})); err != nil {
		// Not refused: this asks for the answer to a question the policy already asks.
		s.d.Log.Error("could not audit a compliance evaluation", "policy", p.Name, "error", err)
	}

	// Synchronously when asked to, for a caller that needs the verdicts to exist when
	// the response arrives. Safe beside the loop: a tenant is swept one sweep at a time
	// in this process, so if the loop got to the request first this waits for it and then
	// finds nothing left to do -- and either way the verdicts are current on return.
	if queryBool(r, "wait") {
		run, err := s.d.Compliance.Sweep(ctx, tenantID, model.ComplianceManual, true)
		if err != nil && ctx.Err() != nil {
			// The caller stopped waiting, or the request ran out of time. The evaluation
			// was asked for and is still owed, so it is finished without them.
			s.complianceKick(r, model.ComplianceManual)
			writeError(w, http.StatusServiceUnavailable,
				"this is taking longer than one request may. It carries on in the background, "+
					"and the page will show the result")
			return
		}
		if err != nil {
			s.d.Log.Warn("requested compliance evaluation failed", "policy", p.Name, "error", err)
			writeError(w, http.StatusInternalServerError, "could not evaluate that policy")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"policy_id": id, "ran": true, "run": run})
		return
	}
	s.complianceKick(r, model.ComplianceManual)
	writeJSON(w, http.StatusAccepted, map[string]any{"policy_id": id, "queued": true})
}

type compliancePreviewRequest struct {
	compliancePolicyRequest
	// ID names the saved policy this is an edit of, so that the waivers already granted
	// under it are applied and the preview agrees with what saving would show. Zero for
	// a policy that does not exist yet.
	ID int64 `json:"id"`
}

// handlePreviewCompliancePolicy says what a draft would report, and stores nothing.
//
// This is the difference between writing a rule and hoping. A pattern that is one
// character out matches nothing, and on a `forbidden` rule matching nothing is a pass
// on every device -- so a wrong rule and a clean estate look identical until somebody
// runs it against a device they know is at fault.
func (s *Server) handlePreviewCompliancePolicy(w http.ResponseWriter, r *http.Request) {
	var req compliancePreviewRequest
	if err := decodeCompliance(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if s.d.Compliance == nil {
		writeError(w, http.StatusServiceUnavailable, "this node does not evaluate compliance")
		return
	}
	var stored *model.CompliancePolicy
	if req.ID != 0 {
		existing, err := s.d.Store.GetCompliancePolicy(r.Context(), tenantOf(r), req.ID)
		if err != nil {
			writeStoreError(w, err)
			return
		}
		stored = &existing
	}
	p, err := s.policyFrom(r, req.compliancePolicyRequest, stored)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if gate := gateCredentials(p, stored); gate.Site > 0 {
		if why := gate.refusal(); why != "" && !canAdmin(r) {
			writeError(w, http.StatusForbidden, why)
			return
		}
		// Recorded BEFORE it is answered, and refused if it cannot be: the same bar the
		// raw configuration view is held to, because the answer is the same kind of
		// fact. A preview that asks about nothing but the built-in defaults, or about no
		// credential at all, is not recorded.
		if err := s.d.Store.Audit(r.Context(), *auditEntry(r, model.AuditComplianceProbe, "compliance_policy", p.ID,
			map[string]any{
				"candidates": gate.Site, "candidates_new": gate.Fresh,
				"scope": describeSelector(p.Selector), "selector": p.Selector, "draft": p.Name,
			})); err != nil {
			s.d.Log.Error("could not record a credential probe, so it was not run", "error", err)
			writeError(w, http.StatusInternalServerError,
				"this could not be written to the audit log, so it was not run")
			return
		}
	}

	preview, err := s.d.Compliance.Preview(r.Context(), p.TenantID, p)
	if err != nil && r.Context().Err() != nil {
		writeError(w, http.StatusServiceUnavailable,
			"this took too long to answer: either other previews are ahead of it, or its patterns are "+
				"expensive to run. Try it again, or against fewer devices")
		return
	}
	if err != nil {
		s.d.Log.Warn("compliance preview failed", "policy", p.Name, "error", err)
		writeError(w, http.StatusInternalServerError, "could not preview that policy")
		return
	}
	if preview.Results == nil {
		preview.Results = []model.ComplianceResult{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"preview": preview,
		"policy":  s.viewPolicy(r, p),
	})
}

// ---------------------------------------------------------------------------
// Results
// ---------------------------------------------------------------------------

// handleListComplianceResults serves a policy's devices, worst first, without findings.
func (s *Server) handleListComplianceResults(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r, "invalid policy id")
	if !ok {
		return
	}
	ctx, tenantID := r.Context(), tenantOf(r)
	if _, err := s.d.Store.GetCompliancePolicy(ctx, tenantID, id); err != nil {
		writeStoreError(w, err)
		return
	}
	f := store.ComplianceResultFilter{
		Verdict: r.URL.Query().Get("verdict"),
		Search:  r.URL.Query().Get("q"),
		Limit:   queryInt(r, "limit", 200),
		Offset:  queryInt(r, "offset", 0),
	}
	if f.Verdict != "" && !model.ComplianceVerdict(f.Verdict).Valid() {
		writeError(w, http.StatusBadRequest, "unknown verdict "+strconv.Quote(f.Verdict))
		return
	}
	if strings.ContainsRune(f.Search, 0) {
		writeError(w, http.StatusBadRequest, "a search may not contain a NUL character")
		return
	}
	results, total, err := s.d.Store.ListComplianceResults(ctx, tenantID, id, f)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	if results == nil {
		results = []model.ComplianceResult{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"results": results, "total": total})
}

// hydrate turns a stored result into one a person can read: the cited lines are filled
// in from the stored rendering, and each failure is given its rule's remediation.
//
// texts caches renderings by version, because one device's results under several
// policies all cite the same configuration.
func (s *Server) hydrate(r *http.Request, res *model.ComplianceResult,
	p model.CompliancePolicy, texts map[int64][2]string) {

	devconf.AttachRemediation(res, p)
	res.Outdated, res.Kind = res.PolicyRevision != p.Revision, p.Kind
	if len(res.Findings) == 0 {
		return
	}
	if res.ConfigVersionID == 0 {
		// The configuration this was judged on has since been pruned. The verdict
		// stands until the next sweep replaces it; the lines it cited cannot be
		// shown, and the page should say why rather than show bare numbers.
		if res.ConfigHash != "" {
			res.EvidenceStale = true
		}
		return
	}
	th, ok := texts[res.ConfigVersionID]
	if !ok {
		text, hash, err := s.configTextAndHash(r.Context(), tenantOf(r), res.ConfigVersionID)
		if err != nil {
			if !errors.Is(err, store.ErrNotFound) {
				s.d.Log.Warn("could not read a configuration to cite", "version", res.ConfigVersionID, "error", err)
			}
			res.EvidenceStale = true
			return
		}
		th = [2]string{text, hash}
		texts[res.ConfigVersionID] = th
	}
	devconf.HydrateEvidence(res, th[0], th[1])
}

// handleGetComplianceResult serves one device's verdict under one policy, with the
// findings and the lines they cite.
func (s *Server) handleGetComplianceResult(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r, "invalid policy id")
	if !ok {
		return
	}
	deviceID, err := pathInt64(r, "device")
	if err != nil || deviceID <= 0 {
		writeError(w, http.StatusBadRequest, "invalid device id")
		return
	}
	ctx, tenantID := r.Context(), tenantOf(r)
	p, err := s.d.Store.GetCompliancePolicy(ctx, tenantID, id)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	res, err := s.d.Store.GetComplianceResult(ctx, tenantID, id, deviceID)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	s.hydrate(r, &res, p, map[int64][2]string{})
	devconf.SortFindings(res.Findings)
	if res.Findings == nil {
		res.Findings = []model.ComplianceFinding{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"result": res,
		// True when the policy has been edited since this verdict was reached and the
		// sweep has not caught up. The findings then describe the rules as they were.
		"outdated": res.PolicyRevision != p.Revision,
	})
}

// handleDeviceCompliance serves one device's position under every policy covering it.
func (s *Server) handleDeviceCompliance(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r, "invalid device id")
	if !ok {
		return
	}
	ctx, tenantID := r.Context(), tenantOf(r)
	if _, err := s.d.Store.GetDevice(ctx, tenantID, id); err != nil {
		writeStoreError(w, err)
		return
	}
	results, err := s.d.Store.ListDeviceCompliance(ctx, tenantID, id)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	policies, err := s.d.Store.EnabledCompliancePolicies(ctx, tenantID)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	byID := make(map[int64]model.CompliancePolicy, len(policies))
	for _, p := range policies {
		byID[p.ID] = p
	}

	var posture model.CompliancePosture
	texts := map[int64][2]string{}
	out := make([]model.ComplianceResult, 0, len(results))
	for i := range results {
		res := results[i]
		p, known := byID[res.PolicyID]
		if !known {
			// Disabled between the sweep and this read. Its verdicts are about to be
			// cleared and are not shown as though they were current.
			continue
		}
		s.hydrate(r, &res, p, texts)
		devconf.SortFindings(res.Findings)
		posture.Add(res.Verdict)
		out = append(out, res)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"device_id": id,
		"results":   out,
		// Counted over policies here, not devices: how many of the policies covering
		// this one device it passes, fails, and so on.
		"posture": posture,
	})
}

// ---------------------------------------------------------------------------
// Waivers
// ---------------------------------------------------------------------------

// handleListComplianceWaivers serves the exception register.
func (s *Server) handleListComplianceWaivers(w http.ResponseWriter, r *http.Request) {
	f := store.ComplianceWaiverFilter{
		LiveOnly: queryBool(r, "live"),
		Limit:    queryInt(r, "limit", 200),
		Offset:   queryInt(r, "offset", 0),
	}
	// Refused and not ignored. A filter dropped because it could not be read answers with
	// every exception on the estate, under the heading of the one policy asked about.
	for key, dst := range map[string]*int64{"policy": &f.PolicyID, "device": &f.DeviceID} {
		v := r.URL.Query().Get(key)
		if v == "" {
			continue
		}
		id, err := strconv.ParseInt(v, 10, 64)
		if err != nil || id <= 0 {
			writeError(w, http.StatusBadRequest, "invalid "+key+" id "+strconv.Quote(v))
			return
		}
		*dst = id
	}
	waivers, total, err := s.d.Store.ListComplianceWaivers(r.Context(), tenantOf(r), f)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	if waivers == nil {
		waivers = []model.ComplianceWaiver{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"waivers": waivers, "total": total})
}

// maxWaiverDays is model.MaxWaiverTerm in the unit people ask for it in.
const maxWaiverDays = int(model.MaxWaiverTerm / (24 * time.Hour))

type complianceWaiverRequest struct {
	PolicyID int64  `json:"policy_id"`
	DeviceID int64  `json:"device_id"`
	Reason   string `json:"reason"`
	// Exactly one of these. Days is what a person means ("ninety days"); ExpiresAt is
	// what a change calendar means ("until the refresh on the 14th").
	ExpiresAt *time.Time `json:"expires_at"`
	Days      int        `json:"days"`
}

// handleGrantComplianceWaiver accepts a known violation for a time.
func (s *Server) handleGrantComplianceWaiver(w http.ResponseWriter, r *http.Request) {
	var req complianceWaiverRequest
	if err := decodeCompliance(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	ctx, tenantID := r.Context(), tenantOf(r)
	now := time.Now().UTC()

	wv := model.ComplianceWaiver{
		TenantID: tenantID, PolicyID: req.PolicyID, DeviceID: req.DeviceID,
		Reason: strings.TrimSpace(req.Reason), CreatedBy: actorOf(r),
	}
	switch {
	case req.ExpiresAt != nil && req.Days != 0:
		writeError(w, http.StatusBadRequest, "give either an expiry date or a number of days, not both")
		return
	case req.Days < 0 || req.Days > maxWaiverDays:
		// Before it is multiplied. Enough days overflow a duration, and came back as a
		// waiver granted for twenty-five minutes.
		writeError(w, http.StatusBadRequest,
			fmt.Sprintf("a waiver runs for between 1 and %d days", maxWaiverDays))
		return
	case req.ExpiresAt != nil:
		wv.ExpiresAt = req.ExpiresAt.UTC()
	case req.Days > 0:
		wv.ExpiresAt = now.Add(time.Duration(req.Days) * 24 * time.Hour)
	}
	if err := wv.Validate(now); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	// A waiver accepts a violation that EXISTS. Granted against a device that is
	// compliant, or one nobody has assessed, it is not an exception to anything: it is
	// a standing instruction to say nothing about whatever that device does next, and
	// the first anybody would hear of the violation it hid is the day it expires.
	res, err := s.d.Store.GetComplianceResult(ctx, tenantID, req.PolicyID, req.DeviceID)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusBadRequest,
			"that device has no verdict under that policy: either the policy does not cover it or it has not been evaluated yet")
		return
	}
	if err != nil {
		writeStoreError(w, err)
		return
	}
	if res.Verdict != model.ComplianceFail && res.Verdict != model.ComplianceWaived {
		writeError(w, http.StatusBadRequest, fmt.Sprintf(
			"%s is not in violation of %q (it is %q), so there is nothing to accept. A waiver "+
				"granted in advance would hide a violation that has not happened yet",
			res.Hostname, res.PolicyName, res.Verdict.Label()))
		return
	}

	saved, err := s.d.Store.CreateComplianceWaiver(ctx, wv, func(saved model.ComplianceWaiver) *store.AuditEntry {
		return auditEntry(r, model.AuditComplianceWaiverGrant, "compliance_waiver", saved.ID, map[string]any{
			"policy": saved.PolicyName, "policy_id": saved.PolicyID,
			"device": saved.Hostname, "device_id": saved.DeviceID,
			// The reason and the term are recorded here as well as on the waiver. This
			// copy survives the policy being deleted, and the waiver does not.
			"reason":     saved.Reason,
			"expires_at": saved.ExpiresAt.UTC().Format(time.RFC3339),
			"days":       int(saved.ExpiresAt.Sub(now).Hours()/24 + 0.5),
			"renewal":    res.Verdict == model.ComplianceWaived,
		})
	})
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == sqlStateUniqueViolation {
		writeError(w, http.StatusConflict,
			"somebody else accepted this violation at the same moment, so theirs stands. Reload to see their reason")
		return
	}
	if err != nil {
		s.writeDecisionError(w, err)
		return
	}
	if _, err := s.d.Store.ReconcileComplianceWaivers(ctx, tenantID, saved.PolicyID, &saved.DeviceID); err != nil {
		// The waiver is granted; the next sweep applies it. Not worth failing the
		// request over, and not silent either.
		s.d.Log.Warn("could not apply a waiver immediately", "waiver", saved.ID, "error", err)
	}
	writeJSON(w, http.StatusCreated, saved)
}

// handleRevokeComplianceWaiver withdraws an exception before it expires.
func (s *Server) handleRevokeComplianceWaiver(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r, "invalid waiver id")
	if !ok {
		return
	}
	ctx, tenantID := r.Context(), tenantOf(r)
	existing, err := s.d.Store.GetComplianceWaiver(ctx, tenantID, id)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	if existing.State != model.WaiverActive {
		writeError(w, http.StatusConflict, fmt.Sprintf(
			"that waiver is no longer in force (it is %s), so there is nothing to withdraw", existing.State))
		return
	}
	saved, err := s.d.Store.RevokeComplianceWaiver(ctx, tenantID, id, actorOf(r), func(saved model.ComplianceWaiver) *store.AuditEntry {
		return auditEntry(r, model.AuditComplianceWaiverRevoke, "compliance_waiver", id, map[string]any{
			"policy": saved.PolicyName, "policy_id": saved.PolicyID,
			"device": saved.Hostname, "device_id": saved.DeviceID,
			"granted_by": saved.CreatedBy, "reason": saved.Reason,
			"would_have_expired": saved.ExpiresAt.UTC().Format(time.RFC3339),
		})
	})
	if err != nil {
		s.writeDecisionError(w, err)
		return
	}
	if _, err := s.d.Store.ReconcileComplianceWaivers(ctx, tenantID, saved.PolicyID, &saved.DeviceID); err != nil {
		s.d.Log.Warn("could not apply a revoked waiver immediately", "waiver", saved.ID, "error", err)
	}
	// The device is in violation again as of now, and its policy's channel should hear
	// that at the next sweep rather than at the next scheduled one.
	if s.d.Compliance != nil && s.d.Compliance.Enabled() {
		s.d.Compliance.ConfigChanged()
	}
	writeJSON(w, http.StatusOK, saved)
}

// ---------------------------------------------------------------------------
// Sweeps
// ---------------------------------------------------------------------------

// handleListComplianceRuns serves recent sweeps, so that "nothing changed" is a visible
// fact and not an absence.
func (s *Server) handleListComplianceRuns(w http.ResponseWriter, r *http.Request) {
	runs, err := s.d.Store.ListComplianceRuns(r.Context(), tenantOf(r), queryInt(r, "limit", 20))
	if err != nil {
		writeStoreError(w, err)
		return
	}
	if runs == nil {
		runs = []model.ComplianceRun{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"runs":          runs,
		"sweep_running": s.complianceSweeping(r),
	})
}

// ---------------------------------------------------------------------------
// Export
// ---------------------------------------------------------------------------

// handleExportCompliancePolicy serves a policy's verdicts as CSV.
//
// What it leaves out is as deliberate as what it puts in. There is no configuration text
// in this file: not the offending line, not its number. A compliance export exists to be
// attached to an email to an assessor, and the redacted rendering it would quote from is
// the output of a list of patterns that is exactly as complete as the list. The verdict,
// the rule that failed and the engine's own sentence about it are the evidence that
// travels; the line itself stays behind the product's sign-in, one click from the row.
func (s *Server) handleExportCompliancePolicy(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r, "invalid policy id")
	if !ok {
		return
	}
	ctx, tenantID := r.Context(), tenantOf(r)
	p, err := s.d.Store.GetCompliancePolicy(ctx, tenantID, id)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	ps := model.CompliancePosture{}
	if p.Posture != nil {
		ps = *p.Posture
	}

	if err := s.d.Store.Audit(ctx, *auditEntry(r, model.AuditComplianceExport, "compliance_policy", id,
		map[string]any{
			"name": p.Name, "revision": p.Revision, "devices": ps.InScope(),
			"in_violation": ps.Fail, "waived": ps.Waived,
		})); err != nil {
		s.d.Log.Error("could not audit a compliance export", "policy", p.Name, "error", err)
	}

	now := time.Now().UTC()
	filename := fmt.Sprintf("compliance-%s-%s.csv", slug(p.Name), now.Format("2006-01-02"))
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="`+filename+`"`)

	cw := csv.NewWriter(w)
	defer cw.Flush()
	row := func(cells ...string) {
		for i := range cells {
			cells[i] = csvSafe(cells[i])
		}
		_ = cw.Write(cells)
	}

	// The policy's terms go first, before any row. A file that opens with
	// "Device,Verdict" and no statement of what was checked, against what, and how much
	// of the estate was actually read is a file that will be misread by somebody who
	// was not in the conversation it was sent from.
	row("Policy", p.Name)
	if p.Standard != "" {
		row("Standard", p.Standard)
	}
	row("Severity", p.Severity.Label())
	row("Scope", describeSelector(p.Selector))
	row("Configuration read", string(p.Kind))
	row("Policy revision", strconv.Itoa(p.Revision))
	row("Rules", strconv.Itoa(len(p.Rules)))
	row("Generated", now.Format(time.RFC3339))
	if !p.Enabled {
		row("Note", "this policy is disabled and is not being evaluated")
	}
	if p.EvaluateRequestedAt != nil {
		row("Note", "an evaluation of this policy is pending; the rows below predate it")
	}
	// No verdicts can mean no devices, or that nobody has looked. Only a policy that has
	// been gone over, and is not waiting to be again, can say which.
	unlooked := ps.InScope() == 0 && (!p.Enabled || p.SweptAt == nil || p.EvaluateRequestedAt != nil)
	if unlooked {
		row("Devices in scope", "not known: not evaluated")
	} else {
		row("Devices in scope", strconv.Itoa(ps.InScope()))
	}
	row("Assessed", strconv.Itoa(ps.Assessed()))
	row("Compliant", strconv.Itoa(ps.Pass))
	row("In violation", strconv.Itoa(ps.Fail))
	row("Waived", strconv.Itoa(ps.Waived))
	row("Not applicable", strconv.Itoa(ps.NotApplicable))
	row("Not assessed (no recent configuration)", strconv.Itoa(ps.Unknown))
	row("Not assessed (check failed)", strconv.Itoa(ps.Errored))
	row("Not assessed (not reached yet)", strconv.Itoa(ps.Pending))
	if ps.Certified() && ps.Assessed() > 0 {
		row("Compliant share of assessed", pctText(float64(int64(ps.Pass+ps.Waived)*10000/int64(ps.Assessed()))/100)+"%")
	} else if unlooked {
		row("Compliant share of assessed", "withheld: this policy has not been evaluated")
	} else if ps.InScope() == 0 {
		row("Compliant share of assessed", "none: no device is in scope")
	} else if ps.Superseded {
		row("Compliant share of assessed", "withheld: not every device has been checked against the policy as it is now")
	} else if ps.InScope() == ps.NotApplicable {
		row("Compliant share of assessed", "none: no rule applies to any device in scope")
	} else {
		// Said, not left blank. A blank cell reads as an oversight; this is a refusal.
		row("Compliant share of assessed", "withheld: too little of the scope was assessed for a percentage to mean anything")
	}
	_ = cw.Write(nil)

	row("Rule", "Check", "Applies to", "Remediation")
	for _, rule := range p.Rules {
		applies := "every platform"
		if len(rule.Platforms) > 0 {
			applies = strings.Join(rule.Platforms, " ")
		}
		row(rule.Name, rule.Kind.Label(), applies, rule.Remediation)
	}
	_ = cw.Write(nil)

	row("Device", "Platform", "Verdict", "Verdict since", "Rules checked", "Rules failed",
		"Failed rules", "What was found", "Waiver reason", "Waiver expires",
		"Configuration captured", "Evaluated", "Error")
	stamp := func(t time.Time) string {
		if t.IsZero() {
			return ""
		}
		return t.UTC().Format(time.RFC3339)
	}
	err = s.d.Store.EachComplianceResult(ctx, tenantID, id, func(res model.ComplianceResult) error {
		var failed, found []string
		for _, f := range res.Findings {
			// Not the rules that could not be run: those are in the Error column, and
			// here they would name a failure beside a count of none.
			if f.Verdict != model.ComplianceFail {
				continue
			}
			failed = append(failed, f.Rule)
			if f.Detail != "" {
				found = append(found, f.Rule+": "+f.Detail)
			}
		}
		row(res.Hostname, res.Platform, res.Verdict.Label(), stamp(res.VerdictSince),
			strconv.Itoa(res.Checked), strconv.Itoa(res.Failed),
			strings.Join(failed, "; "), strings.Join(found, "; "),
			res.WaiverReason, stamp(res.WaiverExpires),
			stamp(res.ConfigCapturedAt), stamp(res.EvaluatedAt), res.Error)
		return nil
	})
	if err != nil {
		// The status line has gone, so the file itself has to say it is incomplete. A
		// truncated export that looks whole is the worst thing this handler can produce.
		s.d.Log.Warn("compliance export failed part-way", "policy", p.Name, "error", err)
		row("EXPORT INCOMPLETE", "the rows above are not the whole policy; export it again")
	}
}
