package api

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"

	"github.com/pratapdalai/vantage-nms/internal/devconf"
	"github.com/pratapdalai/vantage-nms/internal/drivers"
	"github.com/pratapdalai/vantage-nms/internal/model"
	"github.com/pratapdalai/vantage-nms/internal/store"
	"github.com/pratapdalai/vantage-nms/internal/vault"
)

// The configuration-push surface.
//
// The authorisation here is the subsystem's main structural control, and it is not the
// same shape as anywhere else in this API:
//
//	plan   writer   an operator may prepare and review any change at all
//	apply  ADMIN    an administrator decides that it happens
//	cancel writer   stopping a change is always allowed; it is the safe direction
//
// That split is four eyes built out of the two roles the product already has, and it
// exists because preparing a change and deciding to make it are genuinely different
// acts that happen at different moments, usually by different people, and a product
// which treats them as one has thrown away the only review step in the process. With
// push.four_eyes on, the applier must additionally not be the requester.
//
// Reading follows the rule the backup subsystem set: the redacted plan is for any
// signed-in reader, because somebody has to be able to review a change without being
// made an administrator first, and a plan nobody can read is a plan that gets pasted
// into chat instead. The raw plan and the raw template body are administrator-only and
// audited before the first byte, exactly as an unredacted configuration is.

// --- Capability -----------------------------------------------------------------

// handlePushCapabilities publishes what this build can do to each platform.
//
// Served rather than assumed by the UI, because the answers differ per platform in ways
// that change what an operator should do: a Junos restore is exact and a Catalyst one is
// derived, an IOS-XE change can undo itself and a classic IOS one cannot, and FortiOS
// cannot be restored by this product at all. A product that hid those differences
// behind one "Restore" button would be lying three times.
func (s *Server) handlePushCapabilities(w http.ResponseWriter, r *http.Request) {
	type platformInfo struct {
		Platform    string `json:"platform"`
		DisplayName string `json:"display_name"`
		Push        bool   `json:"push"`
		Restore     string `json:"restore"`
		Confirm     bool   `json:"confirm"`
		NeedsSave   bool   `json:"needs_save"`
		// ErrorPatterns is how many refusal markers the driver declares. Published
		// because zero on a push-enabled platform means the product cannot tell an
		// accepted command from a refused one, and that is worth being able to see.
		ErrorPatterns int    `json:"error_patterns"`
		Note          string `json:"note,omitempty"`
	}
	all := s.d.Drivers.All()
	out := make([]platformInfo, 0, len(all))
	for _, d := range all {
		info := platformInfo{
			Platform: d.Key, DisplayName: d.DisplayName,
			Push: d.SupportsPush(), Restore: d.RestoreStrategy(),
			Confirm: d.ConfirmSupported(), NeedsSave: d.NeedsSave(),
			ErrorPatterns: d.PushErrorPatternCount(),
		}
		switch {
		case !d.SupportsPush():
			info.Note = model.NoteNoPush
		case info.Restore == drivers.RestoreNone:
			info.Note = model.NoteNoStrategy
		case info.Restore == drivers.RestoreReplace:
			info.Note = model.NoteExact
		default:
			info.Note = model.NoteDerived
		}
		if d.SupportsPush() && !d.ConfirmSupported() {
			info.Note += "; " + model.NoteNoConfirm
		}
		out = append(out, info)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].DisplayName < out[j].DisplayName })

	servers := s.servers(r)
	rules := servers.pushRules()
	writeJSON(w, http.StatusOK, map[string]any{
		"platforms":   out,
		"enabled":     servers.do(model.WorkPush),
		"four_eyes":   rules.FourEyes,
		"max_devices": rules.MaxDevices,
		"risks":       pushRiskCatalog(),
		"defaults":    model.DefaultPushOptions(),
		"variables":   model.BuiltinPushVariables,
	})
}

func pushRiskCatalog() []map[string]string {
	out := make([]map[string]string, 0, 4)
	for _, risk := range model.AllPushRisks() {
		out = append(out, map[string]string{
			"risk": string(risk), "describe": risk.Describe(),
		})
	}
	return out
}

// handlePushOverview is the estate-level position.
func (s *Server) handlePushOverview(w http.ResponseWriter, r *http.Request) {
	sum, err := s.d.Store.PushOverview(r.Context(), tenantOf(r))
	if err != nil {
		writeStoreError(w, err)
		return
	}
	// The armed list is served alongside the count, because the count on its own is a
	// number nobody can act on. These are devices sitting with a revert timer running
	// and no confirmation: in a few minutes they put their own configuration back.
	armed, err := s.d.Store.ArmedPushTasks(r.Context(), tenantOf(r))
	if err != nil {
		writeStoreError(w, err)
		return
	}
	type armedDevice struct {
		TaskID   int64  `json:"task_id"`
		JobID    int64  `json:"job_id"`
		Hostname string `json:"hostname"`
		Since    any    `json:"since"`
		Until    any    `json:"until"`
	}
	list := make([]armedDevice, 0, len(armed))
	for _, t := range armed {
		list = append(list, armedDevice{
			TaskID: t.ID, JobID: t.JobID, Hostname: t.Hostname, Since: t.ConfirmArmedAt, Until: t.ConfirmUntil,
		})
	}
	servers := s.servers(r)
	writeJSON(w, http.StatusOK, map[string]any{
		"summary":   sum,
		"armed":     list,
		"enabled":   servers.do(model.WorkPush),
		"four_eyes": servers.pushRules().FourEyes,
	})
}

// --- Templates --------------------------------------------------------------------

type templateRequest struct {
	Name     string `json:"name"`
	Notes    string `json:"notes"`
	Platform string `json:"platform"`
	Body     string `json:"body"`
}

// handleListTemplates returns the library, redacted.
func (s *Server) handleListTemplates(w http.ResponseWriter, r *http.Request) {
	list, err := s.pushTemplates(r.Context(), tenantOf(r))
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"templates": list})
}

// handleGetTemplate returns one, redacted.
func (s *Server) handleGetTemplate(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r, "invalid template id")
	if !ok {
		return
	}
	t, err := s.pushTemplate(r.Context(), tenantOf(r), id)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, t)
}

// handleSaveTemplate creates or replaces a template.
//
// The body is sealed and a redacted rendering stored beside it, exactly as a captured
// configuration is. A template that sets an SNMP community, a TACACS key or a local
// password is credential material the moment it is saved, and the alternative -- a
// plain text column -- is a second credential store with none of the first one's
// protections, built by accident.
func (s *Server) handleSaveTemplate(w http.ResponseWriter, r *http.Request) {
	var req templateRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "malformed request body")
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	req.Platform = strings.TrimSpace(req.Platform)

	if req.Name == "" {
		writeError(w, http.StatusBadRequest, "a template needs a name")
		return
	}
	if len(req.Name) > 120 {
		writeError(w, http.StatusBadRequest, "that name is too long")
		return
	}
	if strings.TrimSpace(req.Body) == "" {
		writeError(w, http.StatusBadRequest, "a template needs a body")
		return
	}
	if len(req.Body) > model.MaxTemplateBytes {
		writeError(w, http.StatusBadRequest, fmt.Sprintf(
			"that body is %d bytes; the limit is %d", len(req.Body), model.MaxTemplateBytes))
		return
	}
	if req.Platform != "" && s.d.Drivers.Get(req.Platform) == nil {
		writeError(w, http.StatusBadRequest, "this build has no driver for that platform")
		return
	}
	vars := devconf.PushVariables(req.Body)
	if len(vars) > model.MaxPushVariables {
		writeError(w, http.StatusBadRequest, fmt.Sprintf(
			"that body uses %d placeholders; the limit is %d", len(vars), model.MaxPushVariables))
		return
	}

	tenantID := tenantOf(r)
	lines := pushBodyLines(req.Body)

	// Classified on the way in, so the library can be read for the dangerous ones.
	// A template whose body is refused outright is still SAVED: refusing to store it
	// would leave an operator unable to see which line is the problem, and the refusal
	// that matters happens at plan time, against a real device, where it is recorded.
	planLines := make([]model.PushPlanLine, 0, len(lines))
	for _, l := range lines {
		planLines = append(planLines, model.PushPlanLine{Op: model.PlanAdd, Text: l})
	}
	risk, _ := devconf.ClassifyPlan(planLines)

	redacted, secrets, err := devconf.MaskBody(s.d.Drivers, req.Platform, req.Body)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	blob, keyID, err := s.d.Vault.Seal(vault.Secret{Token: req.Body})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "the template could not be sealed")
		return
	}

	nt := store.NewPushTemplate{
		TenantID: tenantID, Name: req.Name, Notes: strings.TrimSpace(req.Notes),
		Platform: req.Platform, BodyEnc: blob, KeyID: keyID, Redacted: redacted,
		Lines: len(lines), Secrets: secrets, Risk: risk, Variables: vars,
		CreatedBy: actorOf(r),
	}
	if idStr := chi.URLParam(r, "id"); idStr != "" {
		id, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid template id")
			return
		}
		if _, err := s.d.Store.GetPushTemplate(r.Context(), tenantID, id); err != nil {
			writeStoreError(w, err)
			return
		}
		nt.ID = id
	}

	id, err := s.d.Store.SavePushTemplate(r.Context(), nt)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	_ = s.d.Store.Audit(r.Context(), store.AuditEntry{
		TenantID: tenantID, Actor: actorOf(r), Action: model.AuditPushTemplateSave,
		ObjectKind: "push_template", ObjectID: strconv.FormatInt(id, 10),
		Detail: map[string]any{
			"name": nt.Name, "platform": nt.Platform, "lines": nt.Lines,
			"secrets": nt.Secrets, "risk": string(risk), "variables": vars,
		},
		SourceIP: clientIP(r),
	})
	saved, err := s.d.Store.GetPushTemplate(r.Context(), tenantID, id)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, saved)
}

// handleDeleteTemplate removes a template. Jobs that used it keep its name.
func (s *Server) handleDeleteTemplate(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r, "invalid template id")
	if !ok {
		return
	}
	t, err := s.d.Store.GetPushTemplate(r.Context(), tenantOf(r), id)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	gone, err := s.d.Store.DeletePushTemplate(r.Context(), tenantOf(r), id)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	if !gone {
		writeError(w, http.StatusNotFound, "no such template")
		return
	}
	_ = s.d.Store.Audit(r.Context(), store.AuditEntry{
		TenantID: tenantOf(r), Actor: actorOf(r), Action: model.AuditPushTemplateDelete,
		ObjectKind: "push_template", ObjectID: strconv.FormatInt(id, 10),
		Detail:   map[string]any{"name": t.Name, "platform": t.Platform},
		SourceIP: clientIP(r),
	})
	w.WriteHeader(http.StatusNoContent)
}

// handleTemplateRaw serves the unredacted body.
//
// Administrator only, and audited BEFORE the body is read, for the same reason the
// unredacted configuration route is: the audit row is the point of the endpoint, and a
// row written after a successful read is a row missing exactly when the read failed
// halfway through having already disclosed the first half.
func (s *Server) handleTemplateRaw(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r, "invalid template id")
	if !ok {
		return
	}
	tenantID := tenantOf(r)
	t, err := s.d.Store.GetPushTemplate(r.Context(), tenantID, id)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	_ = s.d.Store.Audit(r.Context(), store.AuditEntry{
		TenantID: tenantID, Actor: actorOf(r), Action: model.AuditConfigViewRaw,
		ObjectKind: "push_template", ObjectID: strconv.FormatInt(id, 10),
		Detail:   map[string]any{"name": t.Name, "secrets": t.Secrets},
		SourceIP: clientIP(r),
	})
	body, err := s.d.Store.PushTemplateBody(r.Context(), tenantID, id, s.d.Vault)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "name": t.Name, "body": body})
}

// --- Jobs ---------------------------------------------------------------------

type pushJobRequest struct {
	Name            string             `json:"name"`
	Kind            model.PushKind     `json:"kind"`
	TemplateID      *int64             `json:"template_id,omitempty"`
	Body            string             `json:"body,omitempty"`
	SourceVersionID *int64             `json:"source_version_id,omitempty"`
	Selector        model.Selector     `json:"selector"`
	Options         *model.PushOptions `json:"options,omitempty"`
	Variables       map[string]string  `json:"variables,omitempty"`
}

// handleCreatePushJob plans a change.
//
// Creating a job does not change anything: it resolves the scope, stores the intent,
// and starts the planner, which reads every device and works out what it would send.
// Applying is a separate call by a separate role. The 202 is the honest status -- the
// plan is not ready yet, and a 201 implying it was would have every client render an
// empty plan once before the real one arrives.
func (s *Server) handleCreatePushJob(w http.ResponseWriter, r *http.Request) {
	if s.d.Push == nil {
		writeError(w, http.StatusServiceUnavailable,
			"this node does not write to devices")
		return
	}
	var req pushJobRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "malformed request body")
		return
	}
	tenantID := tenantOf(r)

	if !req.Kind.Valid() {
		writeError(w, http.StatusBadRequest, `kind must be "snippet" or "restore"`)
		return
	}
	opts := model.DefaultPushOptions()
	if req.Options != nil {
		opts = *req.Options
	}
	opts.Normalise()

	// --- The scope, resolved now ---------------------------------------------
	//
	// Fixed at creation rather than at apply time. A selector evaluated later would
	// mean a job approved against twelve devices applying to the fourteen that match by
	// the time somebody presses the button, and the two extra would never have been
	// reviewed.
	scope, err := s.pushScope(r, tenantID, req.Selector)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	devices := scope.devices
	if len(devices) == 0 {
		writeError(w, http.StatusBadRequest,
			"no monitored device matches that scope")
		return
	}
	if max := s.servers(r).pushRules().MaxDevices; len(devices) > max {
		writeError(w, http.StatusBadRequest, fmt.Sprintf(
			"that scope matches %d devices and the limit is %d. Narrow the scope, "+
				"or raise push.max_devices if an estate this size really is meant to change at once.",
			len(devices), max))
		return
	}

	nj := store.NewPushJob{
		TenantID: tenantID, Kind: req.Kind, Selector: req.Selector,
		Options: opts, Variables: req.Variables, RequestedBy: actorOf(r),
		// Claimed by this node, because this handler plans the job itself below rather
		// than leaving it for a tick.
		ClaimedBy: s.d.Push.Who(),
	}

	switch req.Kind {
	case model.PushRestore:
		if req.SourceVersionID == nil {
			writeError(w, http.StatusBadRequest, "a restore needs a stored configuration to restore from")
			return
		}
		if req.TemplateID != nil || strings.TrimSpace(req.Body) != "" {
			writeError(w, http.StatusBadRequest,
				"a restore takes a stored configuration, not a template or a body")
			return
		}
		v, err := s.d.Store.GetConfigVersion(r.Context(), tenantID, *req.SourceVersionID)
		if err != nil {
			writeError(w, http.StatusBadRequest, "that stored configuration does not exist")
			return
		}
		nj.SourceVersionID = req.SourceVersionID
		nj.SourceLabel = fmt.Sprintf("%s %s v%d of %s", v.Hostname, v.Kind, v.VersionNo,
			v.CapturedAt.UTC().Format("2006-01-02 15:04 MST"))

	case model.PushSnippet:
		if req.SourceVersionID != nil {
			writeError(w, http.StatusBadRequest, "a snippet does not restore from a stored configuration")
			return
		}
		switch {
		case req.TemplateID != nil && strings.TrimSpace(req.Body) != "":
			writeError(w, http.StatusBadRequest,
				"give a template or a body, not both")
			return
		case req.TemplateID != nil:
			t, err := s.d.Store.GetPushTemplate(r.Context(), tenantID, *req.TemplateID)
			if err != nil {
				writeError(w, http.StatusBadRequest, "that template does not exist")
				return
			}
			nj.TemplateID = req.TemplateID
			nj.TemplateName = t.Name
			if msg := missingVariables(t.Variables, req.Variables); msg != "" {
				writeError(w, http.StatusBadRequest, msg)
				return
			}
		case strings.TrimSpace(req.Body) != "":
			if len(req.Body) > model.MaxTemplateBytes {
				writeError(w, http.StatusBadRequest, "that body is too long")
				return
			}
			redacted, _, err := devconf.MaskBody(s.d.Drivers, "", req.Body)
			if err != nil {
				writeStoreError(w, err)
				return
			}
			blob, keyID, err := s.d.Vault.Seal(vault.Secret{Token: req.Body})
			if err != nil {
				writeError(w, http.StatusInternalServerError, "the body could not be sealed")
				return
			}
			nj.BodyEnc, nj.BodyKeyID, nj.BodyRedacted = blob, keyID, redacted
			if msg := missingVariables(devconf.PushVariables(req.Body), req.Variables); msg != "" {
				writeError(w, http.StatusBadRequest, msg)
				return
			}
		default:
			writeError(w, http.StatusBadRequest,
				"a snippet needs either a template or a body of configuration lines")
			return
		}
	}

	nj.Name = strings.TrimSpace(req.Name)
	if nj.Name == "" {
		subject := nj.TemplateName
		if req.Kind == model.PushRestore {
			subject = "from a stored version"
		}
		nj.Name = model.PushJobLabel(req.Kind, subject, len(devices))
	}
	if len(nj.Name) > 160 {
		writeError(w, http.StatusBadRequest, "that name is too long")
		return
	}

	if len(req.Variables) > 0 {
		if err := s.sealVariables(r.Context(), tenantID, &nj, req.Body); err != nil {
			writeStoreError(w, err)
			return
		}
	}

	jobID, err := s.d.Store.CreatePushJob(r.Context(), nj)
	if err != nil {
		writeStoreError(w, err)
		return
	}

	// The device list, in hostname order, which is also the order the change is applied
	// in. Deterministic rather than arbitrary: an operator who read a plan expects the
	// third device to be the third device.
	tasks := make([]store.NewPushTask, 0, len(devices))
	for i, d := range devices {
		tasks = append(tasks, store.NewPushTask{
			JobID: jobID, TenantID: tenantID, DeviceID: d.ID,
			Hostname: d.Hostname, Platform: d.Platform, Seq: i + 1,
		})
	}
	if err := s.d.Store.CreatePushTasks(r.Context(), tasks); err != nil {
		writeStoreError(w, err)
		return
	}

	_ = s.d.Store.Audit(r.Context(), store.AuditEntry{
		TenantID: tenantID, Actor: actorOf(r), Action: model.AuditPushPlan,
		ObjectKind: "push_job", ObjectID: strconv.FormatInt(jobID, 10),
		Detail: map[string]any{
			"name": nj.Name, "kind": string(nj.Kind), "devices": len(devices),
			"scope": describeSelector(nj.Selector), "template": nj.TemplateName,
			"source": nj.SourceLabel, "confirm": opts.Confirm, "verify": opts.Verify,
		},
		SourceIP: clientIP(r),
	})

	// Planning reads every device over SSH and outlives the request that asked for it,
	// so it is detached in the same way an on-demand backup is.
	job, err := s.d.Store.GetPushJob(r.Context(), tenantID, jobID)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	go s.d.Push.Plan(contextWithoutCancel(r), job)

	writeJSON(w, http.StatusAccepted, job)
}

// handlePushScope says what a selector comes to, without making a job of it.
//
// The page that asks for a change shows this number as what will be written to. It is not left
// to count for itself: it is given the inventory a thousand devices at a time, and what is
// beyond that would be written to all the same.
func (s *Server) handlePushScope(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Selector model.Selector `json:"selector"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "malformed request body")
		return
	}
	scope, err := s.pushScope(r, tenantOf(r), req.Selector)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	names := make([]string, 0, maxLeftOutNames)
	for _, d := range scope.leftOut[:min(maxLeftOutNames, len(scope.leftOut))] {
		names = append(names, d.Hostname)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"devices":        len(scope.devices),
		"left_out":       len(scope.leftOut),
		"left_out_names": names,
		"max_devices":    s.servers(r).pushRules().MaxDevices,
		// What there is to choose from, in the whole inventory.
		"roles":     slices.Sorted(maps.Keys(scope.roles)),
		"platforms": slices.Sorted(maps.Keys(scope.platforms)),
	})
}

// maxLeftOutNames is how many devices that cannot be written to are named.
const maxLeftOutNames = 10

// sealVariables seals the values given for a job's placeholders and replaces them with
// their rendering. body is what was pasted in, "" when the job uses a template.
func (s *Server) sealVariables(ctx context.Context, tenantID int64, nj *store.NewPushJob, body string) error {
	if nj.TemplateID != nil {
		var err error
		if body, err = s.d.Store.PushTemplateBody(ctx, tenantID, *nj.TemplateID, s.d.Vault); err != nil {
			return err
		}
	}
	shown, err := devconf.MaskVariables(s.d.Drivers, body, nj.Variables)
	if err != nil {
		return err
	}
	if nj.VariablesEnc, nj.VariablesKeyID, err = store.SealVariables(nj.Variables, s.d.Vault); err != nil {
		return err
	}
	nj.Variables = shown
	return nil
}

// handleListPushJobs returns jobs newest first.
func (s *Server) handleListPushJobs(w http.ResponseWriter, r *http.Request) {
	f := store.PushJobFilter{
		State: r.URL.Query().Get("state"),
		Kind:  r.URL.Query().Get("kind"),
	}
	if n, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil {
		f.Limit = n
	}
	if f.State != "" && !model.PushJobState(f.State).Valid() {
		writeError(w, http.StatusBadRequest, "unknown job state")
		return
	}
	if f.Kind != "" && !model.PushKind(f.Kind).Valid() {
		writeError(w, http.StatusBadRequest, "unknown job kind")
		return
	}
	jobs, err := s.d.Store.ListPushJobs(r.Context(), tenantOf(r), f)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"jobs": jobs})
}

// handleGetPushJob returns a job with its devices.
func (s *Server) handleGetPushJob(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r, "invalid job id")
	if !ok {
		return
	}
	tenantID := tenantOf(r)
	job, err := s.pushJob(r.Context(), tenantID, id)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	tasks, err := s.pushTasks(r.Context(), tenantID, id)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	// The transcript is dropped from the list view. It is tens of kilobytes per device
	// and nobody reads forty of them at once; the single-task route serves it.
	for i := range tasks {
		tasks[i].Transcript = ""
	}
	// Two changes to one device are made one after the other, and the second is refused where
	// the first has changed something. Whoever decides about either wants to know that before.
	overlaps := []store.PushOverlap{}
	if job.Pending() || job.State == model.PushJobApplying {
		if overlaps, err = s.d.Store.PushOverlaps(r.Context(), tenantID, id); err != nil {
			writeStoreError(w, err)
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"job":       job,
		"tasks":     tasks,
		"overlaps":  overlaps,
		"can_apply": job.Pending(),
		"four_eyes": s.servers(r).pushRules().FourEyes,
	})
}

// handleGetPushTask returns one device's plan, rollback, verification and transcript.
func (s *Server) handleGetPushTask(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r, "invalid task id")
	if !ok {
		return
	}
	t, err := s.pushTask(r.Context(), tenantOf(r), id)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"task":     t,
		"describe": t.Describe(),
	})
}

// handleApplyPushJob is the approval: the one call in this product that changes a
// network.
func (s *Server) handleApplyPushJob(w http.ResponseWriter, r *http.Request) {
	if s.d.Push == nil {
		writeError(w, http.StatusServiceUnavailable, "this node does not write to devices")
		return
	}
	servers := s.servers(r)
	if !servers.do(model.WorkPush) {
		// A plan can be made on a node with push switched off -- it reads devices and
		// changes nothing -- but applying needs the subsystem the operator chose to
		// turn on. Said in those words rather than as a generic refusal.
		writeError(w, http.StatusServiceUnavailable,
			"configuration push is switched off on every running server: set push.enabled on at least one to apply changes")
		return
	}
	id, ok := pathID(w, r, "invalid job id")
	if !ok {
		return
	}
	tenantID := tenantOf(r)
	job, err := s.d.Store.GetPushJob(r.Context(), tenantID, id)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	// Masked again on the way, as they are for the page.
	tasks, err := s.pushTasks(r.Context(), tenantID, id)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	toSend, refused, unseen := 0, 0, 0
	for _, t := range tasks {
		switch {
		case t.State == model.PushTaskPlanned:
			toSend++
			if t.Withheld {
				unseen++
			}
		case t.State == model.PushTaskBlocked && t.Plan.Risk == model.RiskRefused:
			refused++
		}
	}
	// The refused check comes FIRST, before the state check, and the order is the
	// point. A job whose every device was blocked at plan time never reaches 'planned'
	// -- it rests at 'failed' -- so checking the state first answers "this job is
	// failed", which is true and tells the operator nothing. What they need is the
	// reason it failed, which is that somebody asked the product to reload a router.
	// One such device among others is left out, and is no reason to refuse the others.
	if toSend == 0 && refused > 0 && (job.Pending() || job.State == model.PushJobFailed) {
		writeError(w, http.StatusBadRequest,
			"every device in this job was blocked because its plan contains commands this "+
				"product will not send. Open a device to see which line.")
		return
	}
	if !job.Pending() {
		writeError(w, http.StatusConflict, fmt.Sprintf(
			"this job is %s, and only a job waiting to be applied can be applied", job.State))
		return
	}
	if unseen > 0 {
		// The commands are sealed and could be sent. But this approval is the review, and what
		// cannot be shown has not been reviewed.
		writeError(w, http.StatusConflict, fmt.Sprintf(
			"the plans of %d of the %d devices to be changed cannot be shown by this server, so nobody can have reviewed them. "+
				"They were stored under older masking rules and could not be masked again; the server log says why.",
			unseen, toSend))
		return
	}

	actor := actorOf(r)
	if servers.pushRules().FourEyes && actor != "" && actor == job.RequestedBy {
		// The strongest control in the subsystem, and the message says what to do about
		// it rather than only that it was refused.
		writeError(w, http.StatusForbidden, fmt.Sprintf(
			"%s asked for this change, and this installation requires a second person to "+
				"apply one. Ask another administrator to review and apply it.", job.RequestedBy))
		return
	}

	// Approved here and applied by a server that may. This one, if it is one of them, and
	// otherwise the next one that looks for work.
	here, worker := s.d.Push.Enabled(), ""
	if here {
		worker = s.d.Push.Who()
	}
	if err := s.d.Store.ApprovePushJob(r.Context(), tenantID, id, actor, worker); err != nil {
		if errors.Is(err, store.ErrJobNotPending) {
			writeError(w, http.StatusConflict, "somebody else applied this job a moment ago")
			return
		}
		writeStoreError(w, err)
		return
	}

	_ = s.d.Store.Audit(r.Context(), store.AuditEntry{
		TenantID: tenantID, Actor: actor, Action: model.AuditPushApply,
		ObjectKind: "push_job", ObjectID: strconv.FormatInt(id, 10),
		Detail: map[string]any{
			"name": job.Name, "kind": string(job.Kind), "risk": string(job.Risk),
			"devices": toSend, "in_scope": job.DevicesTotal, "requested_by": job.RequestedBy,
			"resumed": job.State == model.PushJobPaused,
			"confirm": job.Options.Confirm, "verify": job.Options.Verify,
			"save": job.Options.Save,
		},
		SourceIP: clientIP(r),
	})

	job.State, job.Waiting = model.PushJobApplying, !here
	job.ApprovedBy = actor
	if here {
		go s.d.Push.Apply(contextWithoutCancel(r), job)
	}

	writeJSON(w, http.StatusAccepted, job)
}

// handleCancelPushJob stops a job.
func (s *Server) handleCancelPushJob(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r, "invalid job id")
	if !ok {
		return
	}
	tenantID := tenantOf(r)
	prev, err := s.d.Store.CancelPushJob(r.Context(), tenantID, id)
	if err != nil {
		if errors.Is(err, store.ErrJobNotPending) {
			writeError(w, http.StatusConflict, "this job has already finished")
			return
		}
		writeStoreError(w, err)
		return
	}
	_ = s.d.Store.Audit(r.Context(), store.AuditEntry{
		TenantID: tenantID, Actor: actorOf(r), Action: model.AuditPushCancel,
		ObjectKind: "push_job", ObjectID: strconv.FormatInt(id, 10),
		Detail:   map[string]any{"was": string(prev)},
		SourceIP: clientIP(r),
	})
	// A job cancelled while it was applying has already changed devices. Said plainly
	// in the response, because "cancelled" on its own invites the reading that nothing
	// happened, and that reading is wrong exactly when it matters.
	msg := "cancelled before anything was sent"
	if prev == model.PushJobApplying || prev == model.PushJobPaused {
		msg = "cancelled, but devices already changed stay changed: open the job to see which"
	}
	writeJSON(w, http.StatusOK, map[string]any{"cancelled": true, "was": prev, "note": msg})
}

// handleDeletePushJob removes the record of a change.
func (s *Server) handleDeletePushJob(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r, "invalid job id")
	if !ok {
		return
	}
	tenantID := tenantOf(r)
	job, err := s.d.Store.GetPushJob(r.Context(), tenantID, id)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	gone, err := s.d.Store.DeletePushJob(r.Context(), tenantID, id)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	if !gone {
		msg := "a job that is being planned or applied cannot be deleted"
		if job.State == model.PushJobCancelled {
			msg = "this job was cancelled while a device was being changed, and what became of that device " +
				"has not been recorded yet. Try again in a few minutes."
		}
		writeError(w, http.StatusConflict, msg)
		return
	}
	_ = s.d.Store.Audit(r.Context(), store.AuditEntry{
		TenantID: tenantID, Actor: actorOf(r), Action: model.AuditPushDelete,
		ObjectKind: "push_job", ObjectID: strconv.FormatInt(id, 10),
		Detail: map[string]any{
			"name": job.Name, "kind": string(job.Kind), "state": string(job.State),
			"devices_changed": job.DevicesChanged,
		},
		SourceIP: clientIP(r),
	})
	w.WriteHeader(http.StatusNoContent)
}

// --- Helpers ----------------------------------------------------------------------

func pathID(w http.ResponseWriter, r *http.Request, msg string) (int64, bool) {
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, msg)
		return 0, false
	}
	return id, true
}

// pushTarget is what a selector comes to.
type pushTarget struct {
	devices []model.Device // in hostname order
	leftOut []model.Device // that match and that this build does not write to
	// roles and platforms are those of all devices, whatever was selected.
	roles, platforms map[string]bool
}

// pushScope resolves a selector to the devices a job will act on, keeping only the ones
// this build can write to.
//
// Filtering here rather than at plan time is what makes the device count on the
// confirmation honest: a selector matching forty devices of which six are platforms this
// product does not write to is a change to thirty-four devices, and telling somebody
// "forty" and then quietly blocking six is how a product loses an argument about what it
// did.
func (s *Server) pushScope(r *http.Request, tenantID int64, sel model.Selector) (pushTarget, error) {
	out := pushTarget{roles: map[string]bool{}, platforms: map[string]bool{}}
	err := s.d.Store.EachDevice(r.Context(), tenantID, func(d model.Device) error {
		if d.Role != "" {
			out.roles[string(d.Role)] = true
		}
		if d.Platform != "" {
			out.platforms[d.Platform] = true
		}
		if !sel.IsEmpty() && !sel.Matches(d) {
			return nil
		}
		if drv := s.d.Drivers.Get(d.Platform); drv == nil || !drv.SupportsPush() {
			out.leftOut = append(out.leftOut, d)
			return nil
		}
		out.devices = append(out.devices, d)
		return nil
	})
	if err != nil {
		return pushTarget{}, err
	}
	for _, list := range [][]model.Device{out.devices, out.leftOut} {
		sort.Slice(list, func(i, j int) bool { return list[i].Hostname < list[j].Hostname })
	}
	return out, nil
}

func pushBodyLines(body string) []string {
	body = strings.ReplaceAll(body, "\r\n", "\n")
	body = strings.ReplaceAll(body, "\r", "\n")
	var out []string
	for _, ln := range strings.Split(body, "\n") {
		if strings.TrimSpace(ln) == "" {
			continue
		}
		out = append(out, strings.TrimRight(ln, " \t"))
	}
	return out
}

// missingVariables refuses a job whose template has a placeholder nothing fills in.
//
// Refused rather than substituted empty, and this is one of the sharper edges in the
// subsystem: "snmp-server community {{community}} RO" with nothing supplied becomes
// "snmp-server community RO", which a device accepts -- creating a community called
// "RO" that is readable by anybody who guesses it.
func missingVariables(needed []string, given map[string]string) string {
	var missing []string
	for _, name := range needed {
		if model.IsBuiltinPushVariable(name) {
			continue
		}
		if v, ok := given[name]; !ok || strings.TrimSpace(v) == "" {
			missing = append(missing, name)
		}
	}
	if len(missing) == 0 {
		return ""
	}
	return fmt.Sprintf(
		"this body uses %s and no value was given. An empty placeholder would be sent as a "+
			"shorter command the device may well accept, which is how a password or a "+
			"community string ends up being the next word on the line.",
		strings.Join(quoteAll(missing), ", "))
}

func quoteAll(in []string) []string {
	out := make([]string, len(in))
	for i, s := range in {
		out[i] = "{{" + s + "}}"
	}
	return out
}
