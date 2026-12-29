package api

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/pratapdalai/vantage-nms/internal/devconf"
	"github.com/pratapdalai/vantage-nms/internal/model"
	"github.com/pratapdalai/vantage-nms/internal/store"
)

// The configuration endpoints split along one line: everything here serves the REDACTED
// rendering, in which every credential has been replaced by a keyed fingerprint, except
// handleConfigRaw, which serves the device's real bytes. That one is an administrator
// action and writes its audit row before it answers.
//
// The split is the whole security model of the subsystem. A stored configuration is
// every password, community and key on a device; the version list, the diff, the
// search and the download are read by the entire read-only audience, and none of them
// needs the material.

// configVersionView is the wire shape of a stored version.
type configVersionView struct {
	ID        int64  `json:"id"`
	DeviceID  int64  `json:"device_id"`
	Hostname  string `json:"hostname,omitempty"`
	Platform  string `json:"platform,omitempty"`
	Kind      string `json:"kind"`
	VersionNo int    `json:"version_no"`

	ContentHash string `json:"content_hash"`
	Lines       int    `json:"lines"`
	Bytes       int    `json:"bytes"`
	SecretCount int    `json:"secret_count"`

	CapturedAt string `json:"captured_at"`

	ChangedBy     string `json:"changed_by"`
	ChangedFrom   string `json:"changed_from"`
	ChangeEventID *int64 `json:"change_event_id,omitempty"`
	Attributed    bool   `json:"attributed"`

	LinesAdded   int    `json:"lines_added"`
	LinesRemoved int    `json:"lines_removed"`
	Summary      string `json:"summary"`
}

func configVersionViewOf(v model.ConfigVersion) configVersionView {
	return configVersionView{
		ID: v.ID, DeviceID: v.DeviceID, Hostname: v.Hostname, Platform: v.Platform,
		Kind: string(v.Kind), VersionNo: v.VersionNo,
		ContentHash: v.ContentHash, Lines: v.Lines, Bytes: v.Bytes,
		SecretCount: v.SecretCount,
		CapturedAt:  v.CapturedAt.UTC().Format(time.RFC3339Nano),
		ChangedBy:   v.ChangedBy, ChangedFrom: v.ChangedFrom,
		ChangeEventID: v.ChangeEventID, Attributed: v.Attributed(),
		LinesAdded: v.LinesAdded, LinesRemoved: v.LinesRemoved,
		Summary: v.Summary(),
	}
}

// configStateView is one device's standing position.
type configStateView struct {
	DeviceID string `json:"-"`

	ID       int64  `json:"device_id"`
	Hostname string `json:"hostname"`
	Platform string `json:"platform"`
	Enabled  bool   `json:"enabled"`
	Health   string `json:"health"`

	LastCheckedAt  string `json:"last_checked_at,omitempty"`
	LastChangedAt  string `json:"last_changed_at,omitempty"`
	LastOutcome    string `json:"last_outcome,omitempty"`
	LastError      string `json:"last_error,omitempty"`
	ConsecFailures int    `json:"consec_failures"`

	RunningVersions int `json:"running_versions"`
	StartupVersions int `json:"startup_versions"`

	// Unsaved is a pointer on the wire too. Null means "this platform has no separate
	// startup configuration", which is neither saved nor unsaved, and collapsing it to
	// false would report every Juniper and FortiGate in the estate as saved on no
	// evidence at all.
	Unsaved   *bool  `json:"unsaved"`
	NextDueAt string `json:"next_due_at,omitempty"`

	// Supported says whether this build knows how to read the platform's configuration.
	// A device reported as "skipped" with no reason is a dead end for an operator.
	Supported     bool `json:"supported"`
	HasStartup    bool `json:"has_startup"`
	HasCredential bool `json:"has_credential"`
}

func stamp(t *time.Time) string {
	if t == nil {
		return ""
	}
	return t.UTC().Format(time.RFC3339Nano)
}

func (s *Server) configStateViewOf(c model.ConfigState, hasCred bool) configStateView {
	v := configStateView{
		ID: c.DeviceID, Hostname: c.Hostname, Platform: c.Platform,
		Enabled: c.Enabled, Health: c.Health(),
		LastCheckedAt: stamp(c.LastCheckedAt), LastChangedAt: stamp(c.LastChangedAt),
		LastOutcome: c.LastOutcome, LastError: c.LastError,
		ConsecFailures:  c.ConsecFailures,
		RunningVersions: c.RunningVersions, StartupVersions: c.StartupVersions,
		Unsaved: c.Unsaved, NextDueAt: stamp(c.NextDueAt),
		HasCredential: hasCred,
	}
	if d := s.d.Drivers.Get(c.Platform); d != nil {
		v.Supported = d.SupportsConfig()
		v.HasStartup = d.HasStartupConfig()
	}
	return v
}

// GET /api/v1/config/summary
func (s *Server) handleConfigSummary(w http.ResponseWriter, r *http.Request) {
	sum, err := s.d.Store.ConfigBackupSummary(r.Context(), tenantOf(r))
	if err != nil {
		writeStoreError(w, err)
		return
	}
	waiting, err := s.d.Store.MaskingBacklog(r.Context(), tenantOf(r))
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"summary": sum,
		// What is stored and not shown, because it was masked under older rules.
		"masking": map[string]any{"revision": model.RedactRev, "waiting": waiting, "total": waiting.Total()},
		// The floor no driver can lower, published so an operator can see that the
		// redaction baseline exists rather than taking it on trust.
		"redaction_baseline_rules": devconf.BaselineRuleCount(),
		"secret_classes":           model.AllSecretClasses(),
		"scheduler_enabled":        s.d.Backup != nil && s.d.Backup.ScheduleEnabled(),
	})
}

// GET /api/v1/config/state
func (s *Server) handleConfigState(w http.ResponseWriter, r *http.Request) {
	f := store.ConfigStateFilter{
		Health:   strings.TrimSpace(r.URL.Query().Get("health")),
		Platform: strings.TrimSpace(r.URL.Query().Get("platform")),
		Search:   strings.TrimSpace(r.URL.Query().Get("q")),
		Limit:    queryInt(r, "limit", 200),
	}
	switch f.Health {
	case "", "ok", "never", "failing", "failed", "skipped", "off", "unsaved":
	default:
		writeError(w, http.StatusBadRequest,
			"health must be one of ok, never, failing, failed, skipped, off, unsaved")
		return
	}

	list, err := s.d.Store.ListConfigState(r.Context(), tenantOf(r), f)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	creds, err := s.d.Store.DevicesWithCredential(r.Context(), tenantOf(r))
	if err != nil {
		writeStoreError(w, err)
		return
	}
	out := make([]configStateView, 0, len(list))
	for _, c := range list {
		out = append(out, s.configStateViewOf(c, creds[c.DeviceID]))
	}
	writeJSON(w, http.StatusOK, map[string]any{"devices": out, "count": len(out)})
}

// GET /api/v1/config/changes
func (s *Server) handleConfigChanges(w http.ResponseWriter, r *http.Request) {
	var since time.Time
	if v := r.URL.Query().Get("since"); v != "" {
		t, err := time.Parse(time.RFC3339, v)
		if err != nil {
			writeError(w, http.StatusBadRequest, "since must be an RFC3339 timestamp")
			return
		}
		since = t
	}
	var deviceID int64
	if p := queryInt64Ptr(r, "device_id"); p != nil {
		deviceID = *p
	}

	list, err := s.d.Store.ListConfigChanges(r.Context(), tenantOf(r), since, deviceID,
		queryBool(r, "attributed"), queryInt(r, "limit", 100))
	if err != nil {
		writeStoreError(w, err)
		return
	}
	out := make([]configVersionView, 0, len(list))
	for _, v := range list {
		out = append(out, configVersionViewOf(v))
	}
	writeJSON(w, http.StatusOK, map[string]any{"changes": out, "count": len(out)})
}

// GET /api/v1/devices/{id}/config
func (s *Server) handleDeviceConfig(w http.ResponseWriter, r *http.Request) {
	id, err := pathInt64(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid device id")
		return
	}
	tenant := tenantOf(r)

	dev, err := s.d.Store.GetDevice(r.Context(), tenant, id)
	if err != nil {
		writeStoreError(w, err)
		return
	}

	running, err := s.d.Store.ListConfigVersions(r.Context(), tenant, id, model.ConfigRunning, 100)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	startup, err := s.d.Store.ListConfigVersions(r.Context(), tenant, id, model.ConfigStartup, 100)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	runs, err := s.d.Store.ListBackupRuns(r.Context(), tenant, id, 25)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	st, err := s.d.Store.ConfigStateFor(r.Context(), tenant, id)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	hostKey, err := s.d.Store.HostKeyFor(r.Context(), tenant, id)
	if err != nil {
		writeStoreError(w, err)
		return
	}

	views := func(in []model.ConfigVersion) []configVersionView {
		out := make([]configVersionView, 0, len(in))
		for _, v := range in {
			out = append(out, configVersionViewOf(v))
		}
		return out
	}

	body := map[string]any{
		"device_id": id,
		"hostname":  dev.Hostname,
		"platform":  dev.Platform,
		"running":   views(running),
		"startup":   views(startup),
		"runs":      runs,
		"host_key":  hostKey,
	}
	if st != nil {
		body["state"] = s.configStateViewOf(*st, dev.CredentialID != nil)
	}
	// What the platform can do at all, so the UI can explain a skip instead of
	// showing an empty page with no reason.
	if d := s.d.Drivers.Get(dev.Platform); d != nil {
		body["capability"] = map[string]any{
			"supported":       d.SupportsConfig(),
			"has_startup":     d.HasStartupConfig(),
			"running_command": d.Config.Running,
			"startup_command": d.Config.Startup,
			"volatile_rules":  d.VolatileCount(),
			"attributable":    len(d.Config.ChangeEvent.Tags) > 0,
		}
	}
	writeJSON(w, http.StatusOK, body)
}

// GET /api/v1/config/versions/{id}
//
// Serves the redacted rendering. This is the one every screen reads.
func (s *Server) handleConfigVersion(w http.ResponseWriter, r *http.Request) {
	id, err := pathInt64(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid version id")
		return
	}
	tenant := tenantOf(r)

	// The text first. Reading it may mask it again, and that changes the hash and the
	// counts that go beside it.
	text, err := s.configText(r.Context(), tenant, id)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	v, err := s.d.Store.GetConfigVersion(r.Context(), tenant, id)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"version":  configVersionViewOf(v),
		"text":     text,
		"redacted": true,
		// Stated on the response rather than left for the reader to notice: a
		// configuration that looks complete but has had its credentials replaced is
		// exactly the thing somebody will otherwise paste into a device.
		"note": "Secrets are replaced by a keyed fingerprint. This copy is not restorable.",
	})
}

// GET /api/v1/config/versions/{id}/raw
//
// The break-glass read: the device's real bytes, credentials included.
func (s *Server) handleConfigRaw(w http.ResponseWriter, r *http.Request) {
	id, err := pathInt64(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid version id")
		return
	}
	tenant := tenantOf(r)

	v, err := s.d.Store.GetConfigVersion(r.Context(), tenant, id)
	if err != nil {
		writeStoreError(w, err)
		return
	}

	// The audit row is written BEFORE the body is read, not after. A trail written
	// afterwards is a trail that a cancelled request, a crash or a decryption failure
	// can omit -- and this is the row that answers "who took a copy of the estate's
	// credentials", which is the question it exists for.
	if err := s.d.Store.Audit(r.Context(), store.AuditEntry{
		TenantID: tenant, Actor: actorOf(r), Action: model.AuditConfigViewRaw,
		ObjectKind: "config_version", ObjectID: strconv.FormatInt(id, 10),
		SourceIP: clientIP(r),
		Detail: map[string]any{
			"device_id": v.DeviceID, "hostname": v.Hostname,
			"kind": string(v.Kind), "version_no": v.VersionNo,
			"secret_count": v.SecretCount,
		},
	}); err != nil {
		// Refuse the read rather than serve it untrailed. Everywhere else in the
		// product a failed audit write is logged and the action proceeds; here the
		// trail is the only control over the most sensitive read there is.
		writeError(w, http.StatusServiceUnavailable,
			"the audit trail could not be written, so the unredacted configuration was not served")
		return
	}

	body, err := s.d.Store.ConfigBody(r.Context(), tenant, id, s.d.Vault)
	if err != nil {
		writeStoreError(w, err)
		return
	}

	filename := strings.ReplaceAll(v.Hostname, "/", "_")
	if filename == "" {
		filename = "device-" + strconv.FormatInt(v.DeviceID, 10)
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Disposition",
		"attachment; filename=\""+filename+"-"+string(v.Kind)+"-v"+
			strconv.Itoa(v.VersionNo)+".cfg\"")
	// Never cached: an intermediary holding a copy of this would put the estate's
	// credentials somewhere nobody is auditing.
	w.Header().Set("Cache-Control", "no-store, max-age=0")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(body))
}

// GET /api/v1/config/diff?from=&to=
func (s *Server) handleConfigDiff(w http.ResponseWriter, r *http.Request) {
	fromP := queryInt64Ptr(r, "from")
	toP := queryInt64Ptr(r, "to")
	if toP == nil {
		writeError(w, http.StatusBadRequest, "to is required")
		return
	}
	tenant := tenantOf(r)

	// Texts before the rows they belong to; see handleConfigVersion.
	toText, err := s.configText(r.Context(), tenant, *toP)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	to, err := s.d.Store.GetConfigVersion(r.Context(), tenant, *toP)
	if err != nil {
		writeStoreError(w, err)
		return
	}

	// With no "from", compare against the version before it. That is what somebody
	// clicking a row in the change list means, and making them find the previous id
	// themselves is work the server already has.
	var from model.ConfigVersion
	var fromText string
	if fromP != nil {
		fromText, err = s.configText(r.Context(), tenant, *fromP)
		if err != nil {
			writeStoreError(w, err)
			return
		}
		from, err = s.d.Store.GetConfigVersion(r.Context(), tenant, *fromP)
		if err != nil {
			writeStoreError(w, err)
			return
		}
	} else if to.VersionNo > 1 {
		prev, err := s.d.Store.ConfigVersionAt(r.Context(), tenant, to.DeviceID, to.Kind, to.VersionNo-1)
		if err != nil {
			writeStoreError(w, err)
			return
		}
		if prev != nil {
			if fromText, err = s.configText(r.Context(), tenant, prev.ID); err != nil {
				writeStoreError(w, err)
				return
			}
			if from, err = s.d.Store.GetConfigVersion(r.Context(), tenant, prev.ID); err != nil {
				writeStoreError(w, err)
				return
			}
		}
	}

	if from.Kind != "" && from.Kind != to.Kind {
		writeError(w, http.StatusBadRequest,
			"a running configuration and a startup configuration are different objects; compare like with like")
		return
	}
	if from.ID != 0 && from.DeviceID != to.DeviceID {
		writeError(w, http.StatusBadRequest,
			"the two versions belong to different devices")
		return
	}

	oldLines := []string{}
	if fromText != "" {
		oldLines = strings.Split(fromText, "\n")
	}
	newLines := strings.Split(toText, "\n")

	lines, truncated := devconf.Diff(oldLines, newLines)
	hunks, clipped := devconf.Hunks(lines, oldLines)
	added, removed := devconf.CountChanges(lines)

	diff := model.ConfigDiff{
		FromVersion: from.VersionNo, ToVersion: to.VersionNo,
		FromID: from.ID, ToID: to.ID,
		FromCapturedAt: from.CapturedAt, ToCapturedAt: to.CapturedAt,
		Added: added, Removed: removed,
		Hunks:          hunks,
		Truncated:      truncated || clipped,
		SecretsChanged: devconf.SecretsChanged(lines),
		Identical:      added == 0 && removed == 0,
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"diff":   diff,
		"device": map[string]any{"id": to.DeviceID, "hostname": to.Hostname},
		"kind":   string(to.Kind),
	})
}

// GET /api/v1/config/search?pattern=
//
// The question that justifies keeping configurations at all: which devices still have
// this line. Answered over the redacted copy, so a search for a credential finds
// nothing -- which is the point, since this endpoint is open to the whole read-only
// audience.
func (s *Server) handleConfigSearch(w http.ResponseWriter, r *http.Request) {
	pattern := strings.TrimSpace(r.URL.Query().Get("pattern"))
	if pattern == "" {
		writeError(w, http.StatusBadRequest, "pattern is required")
		return
	}
	if len(pattern) > 500 {
		writeError(w, http.StatusBadRequest, "pattern is too long")
		return
	}
	kind := model.ConfigKind(r.URL.Query().Get("kind"))
	if kind == "" {
		kind = model.ConfigRunning
	}
	if !kind.Valid() {
		writeError(w, http.StatusBadRequest, "kind must be running or startup")
		return
	}

	if s.d.Masks != nil {
		// A configuration whose masking is behind is not searched, so they are brought up
		// to date first. What still could not be is counted in the answer, because a
		// search that quietly leaves a device out is read as that device being clean.
		//
		// For as long as somebody will wait and no longer: just after an upgrade this can
		// be the whole estate, and the re-masker is working through it anyway.
		within, cancel := context.WithTimeout(r.Context(), searchCatchUp)
		err := s.d.Masks.Latest(within, tenantOf(r), 0)
		cancel()
		if err != nil && !errors.Is(err, context.DeadlineExceeded) {
			s.d.Log.Warn("some configurations could not be masked again and are not searched", "error", err)
		}
	}
	unsearched, err := s.d.Store.UnsearchableConfigs(r.Context(), tenantOf(r), kind)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	matches, err := s.d.Store.SearchConfigs(r.Context(), tenantOf(r), pattern, kind,
		queryInt(r, "limit", 200))
	if err != nil {
		// A bad regular expression is the user's typo, not a server fault, and the
		// store has already turned the database's message into one that names the
		// pattern rather than a byte offset in it.
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	devices := map[int64]bool{}
	for _, m := range matches {
		devices[m.DeviceID] = true
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"matches": matches,
		"count":   len(matches),
		"devices": len(devices),
		// Devices whose newest configuration is withheld and was not looked at.
		"not_searched": unsearched,
		"note":         "Searched the redacted copy, so secrets cannot be found through this.",
	})
}

// POST /api/v1/devices/{id}/config/backup
func (s *Server) handleBackupNow(w http.ResponseWriter, r *http.Request) {
	id, err := pathInt64(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid device id")
		return
	}
	tenant := tenantOf(r)

	dev, err := s.d.Store.GetDevice(r.Context(), tenant, id)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	// Refuse with a reason rather than queueing work that will be skipped. A button
	// that reports success and then does nothing is worse than one that explains.
	d := s.d.Drivers.Get(dev.Platform)
	if d == nil || !d.SupportsConfig() {
		writeError(w, http.StatusBadRequest,
			"this build has no configuration commands for platform "+dev.Platform)
		return
	}
	if dev.CredentialID == nil {
		writeError(w, http.StatusBadRequest,
			"attach an SSH credential to this device first; a configuration backup needs to log in")
		return
	}

	if err := s.d.Store.RequestBackup(r.Context(), tenant, id, 0); err != nil {
		writeStoreError(w, err)
		return
	}
	_ = s.d.Store.Audit(r.Context(), store.AuditEntry{
		TenantID: tenant, Actor: actorOf(r), Action: model.AuditConfigBackup,
		ObjectKind: "device", ObjectID: strconv.FormatInt(id, 10),
		SourceIP: clientIP(r),
		Detail:   map[string]any{"hostname": dev.Hostname},
	})

	// Run it now when asked to, rather than waiting for the scheduler's next tick --
	// including on an install where the schedule is off, which is how most operators
	// will try this for the first time.
	if s.d.Backup != nil && queryBool(r, "wait") {
		outcome := s.d.Backup.CaptureNow(r.Context(), tenant, id, model.TriggerManual)
		writeJSON(w, http.StatusOK, map[string]any{
			"device_id": id, "outcome": string(outcome), "ran": true,
		})
		return
	}
	if s.d.Backup != nil {
		go s.d.Backup.CaptureNow(contextWithoutCancel(r), tenant, id, model.TriggerManual)
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"device_id": id, "queued": true})
}

// POST /api/v1/devices/{id}/config/enabled
func (s *Server) handleSetBackupEnabled(w http.ResponseWriter, r *http.Request) {
	id, err := pathInt64(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid device id")
		return
	}
	var req struct {
		Enabled bool `json:"enabled"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "malformed request body")
		return
	}
	tenant := tenantOf(r)
	if err := s.d.Store.SetConfigBackupEnabled(r.Context(), tenant, id, req.Enabled); err != nil {
		writeStoreError(w, err)
		return
	}
	_ = s.d.Store.Audit(r.Context(), store.AuditEntry{
		TenantID: tenant, Actor: actorOf(r), Action: model.AuditConfigToggle,
		ObjectKind: "device", ObjectID: strconv.FormatInt(id, 10),
		SourceIP: clientIP(r),
		Detail:   map[string]any{"enabled": req.Enabled},
	})
	writeJSON(w, http.StatusOK, map[string]any{"device_id": id, "enabled": req.Enabled})
}

// DELETE /api/v1/devices/{id}/config/host-key
//
// Returns a device to trust-on-first-use after a legitimate replacement.
func (s *Server) handleForgetHostKey(w http.ResponseWriter, r *http.Request) {
	id, err := pathInt64(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid device id")
		return
	}
	tenant := tenantOf(r)

	// Record what is being discarded, because this row is the only evidence left
	// afterwards. Clearing a host key is precisely what somebody interposing
	// themselves between the collector and a device would need done, so the trail has
	// to name the fingerprint that was being refused as well as the person who
	// stopped refusing it.
	prev, err := s.d.Store.HostKeyFor(r.Context(), tenant, id)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	if prev == nil {
		writeError(w, http.StatusNotFound, "no host key is recorded for this device")
		return
	}
	if err := s.d.Store.HostKeyForget(r.Context(), tenant, id); err != nil {
		writeStoreError(w, err)
		return
	}
	_ = s.d.Store.Audit(r.Context(), store.AuditEntry{
		TenantID: tenant, Actor: actorOf(r), Action: model.AuditConfigHostKeyNew,
		ObjectKind: "device", ObjectID: strconv.FormatInt(id, 10),
		SourceIP: clientIP(r),
		Detail: map[string]any{
			"forgotten_fingerprint": prev.Fingerprint,
			"rejected_fingerprint":  prev.Rejected,
			"key_type":              prev.KeyType,
		},
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"device_id": id,
		"forgotten": prev.Fingerprint,
		"note":      "The next connection will trust whatever this device presents, and record it.",
	})
}
