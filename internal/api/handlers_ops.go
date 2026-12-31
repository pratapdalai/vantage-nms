package api

import (
	"context"
	"net/http"
	"strconv"
	"time"

	"github.com/pratapdalai/vantage-nms/internal/discovery"
	"github.com/pratapdalai/vantage-nms/internal/model"
	"github.com/pratapdalai/vantage-nms/internal/store"
	"github.com/pratapdalai/vantage-nms/internal/vault"
)

// ---------------------------------------------------------------------------
// Discovery
// ---------------------------------------------------------------------------

type discoveryRequest struct {
	Name          string   `json:"name"`
	Seeds         []string `json:"seeds"`
	CredentialIDs []int64  `json:"credential_ids"`
	SiteID        *int64   `json:"site_id"`
	MaxDepth      int      `json:"max_depth"`
}

func (s *Server) handleCreateDiscoveryJob(w http.ResponseWriter, r *http.Request) {
	var req discoveryRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "malformed request body")
		return
	}
	if len(req.Seeds) == 0 {
		writeError(w, http.StatusBadRequest,
			"at least one seed is required (an address, a CIDR, or a range)")
		return
	}
	if req.MaxDepth < 0 || req.MaxDepth > 10 {
		writeError(w, http.StatusBadRequest, "max_depth must be between 0 and 10")
		return
	}

	// Expand the seeds now, and reject the job if they will not expand.
	//
	// The engine checks this too — the cap is configuration, so it can change between
	// submission and execution, and jobs can be created by other paths. But a caller
	// who mistypes a /8 or an octet deserves to be told while they are still looking
	// at the form, not to be handed a 201 and left to discover a failed job later.
	targets, err := discovery.ExpandSeeds(req.Seeds, discovery.ExpandOptions{
		Max: s.d.MaxDiscoveryTargets, AllowLoopback: s.d.AllowLoopbackDiscovery,
	})
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if len(targets) == 0 {
		writeError(w, http.StatusBadRequest,
			"those seeds expand to no probeable addresses")
		return
	}

	if req.Name == "" {
		req.Name = "Discovery " + time.Now().Format("2006-01-02 15:04")
	}

	job, err := s.d.Store.CreateDiscoveryJob(r.Context(), store.DiscoveryJob{
		TenantID:      tenantOf(r),
		Name:          req.Name,
		Seeds:         req.Seeds,
		CredentialIDs: req.CredentialIDs,
		SiteID:        req.SiteID,
		MaxDepth:      req.MaxDepth,
		CreatedBy:     actorOf(r),
	})
	if err != nil {
		writeStoreError(w, err)
		return
	}
	_ = s.d.Store.Audit(r.Context(), store.AuditEntry{
		TenantID: tenantOf(r), Actor: actorOf(r), Action: model.AuditDiscoveryStart,
		ObjectKind: "discovery_job", ObjectID: strconv.FormatInt(job.ID, 10),
		Detail: map[string]any{
			"seeds": req.Seeds, "max_depth": req.MaxDepth, "targets": len(targets),
		},
		SourceIP: clientIP(r),
	})
	writeJSON(w, http.StatusCreated, map[string]any{"job": job})
}

func (s *Server) handleListDiscoveryJobs(w http.ResponseWriter, r *http.Request) {
	jobs, err := s.d.Store.ListDiscoveryJobs(r.Context(), tenantOf(r), queryInt(r, "limit", 50))
	if err != nil {
		writeStoreError(w, err)
		return
	}
	if jobs == nil {
		jobs = []store.DiscoveryJob{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"jobs": jobs})
}

func (s *Server) handleGetDiscoveryJob(w http.ResponseWriter, r *http.Request) {
	id, err := pathInt64(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid job id")
		return
	}
	job, err := s.d.Store.GetDiscoveryJob(r.Context(), tenantOf(r), id)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"job": job})
}

// ---------------------------------------------------------------------------
// Credentials
// ---------------------------------------------------------------------------

type credentialRequest struct {
	Name     string `json:"name"`
	Kind     string `json:"kind"`
	Username string `json:"username"`

	Community string `json:"community"`
	AuthProto string `json:"auth_proto"`
	AuthPass  string `json:"auth_pass"`
	PrivProto string `json:"priv_proto"`
	PrivPass  string `json:"priv_pass"`
	Password  string `json:"password"`

	// SSH. PrivateKey is a PEM body; Password doubles as its passphrase when one is
	// set, which is how every SSH client behaves and therefore what an operator
	// expects. EnablePassword is separate because on IOS it is a different secret from
	// the login password and a device will refuse to show a configuration without it.
	PrivateKey     string `json:"private_key"`
	EnablePassword string `json:"enable_password"`
}

func (s *Server) handleListCredentials(w http.ResponseWriter, r *http.Request) {
	creds, err := s.d.Store.ListCredentials(r.Context(), tenantOf(r))
	if err != nil {
		writeStoreError(w, err)
		return
	}
	if creds == nil {
		creds = []model.Credential{}
	}
	// model.Credential carries no secret fields, so this response cannot leak
	// material even by accident.
	writeJSON(w, http.StatusOK, map[string]any{"credentials": creds})
}

func (s *Server) handleCreateCredential(w http.ResponseWriter, r *http.Request) {
	var req credentialRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "malformed request body")
		return
	}
	if req.Name == "" {
		writeError(w, http.StatusBadRequest, "name is required")
		return
	}

	kind := model.CredentialKind(req.Kind)
	secret := vault.Secret{
		Community:      req.Community,
		Password:       req.Password,
		AuthProto:      req.AuthProto,
		AuthPass:       req.AuthPass,
		PrivProto:      req.PrivProto,
		PrivPass:       req.PrivPass,
		PrivateKey:     req.PrivateKey,
		EnablePassword: req.EnablePassword,
	}

	switch kind {
	case model.CredSNMPv2c:
		if req.Community == "" {
			writeError(w, http.StatusBadRequest, "community is required for snmp_v2c")
			return
		}
	case model.CredSNMPv3:
		if req.Username == "" {
			writeError(w, http.StatusBadRequest, "username is required for snmp_v3")
			return
		}
		if req.PrivPass != "" && req.AuthPass == "" {
			writeError(w, http.StatusBadRequest,
				"SNMPv3 privacy requires authentication: set auth_pass as well")
			return
		}
	case model.CredSSH:
		// Used by configuration backup. A username is required because an SSH session
		// has to log in as somebody, and a credential with neither a password nor a
		// key cannot authenticate at all -- stored, it would present as a device that
		// fails every night for a reason nobody can see from the page.
		if req.Username == "" {
			writeError(w, http.StatusBadRequest, "username is required for ssh")
			return
		}
		if req.Password == "" && req.PrivateKey == "" {
			writeError(w, http.StatusBadRequest,
				"an ssh credential needs a password or a private key")
			return
		}
	case model.CredAPIKey:
		// Accepted for storage; nothing uses it yet.
	default:
		writeError(w, http.StatusBadRequest,
			"kind must be one of snmp_v2c, snmp_v3, ssh, api_key")
		return
	}

	sealed, keyID, err := s.d.Vault.Seal(secret)
	secret.Zero()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "cannot seal credential: "+err.Error())
		return
	}

	saved, err := s.d.Store.SaveCredential(r.Context(), model.Credential{
		TenantID: tenantOf(r), Name: req.Name, Kind: kind, Username: req.Username,
	}, sealed, keyID)
	if err != nil {
		writeStoreError(w, err)
		return
	}

	// The audit entry records that a credential was created and which key sealed it,
	// and deliberately nothing about its contents.
	_ = s.d.Store.Audit(r.Context(), store.AuditEntry{
		TenantID: tenantOf(r), Actor: actorOf(r), Action: model.AuditCredCreate,
		ObjectKind: "credential", ObjectID: strconv.FormatInt(saved.ID, 10),
		Detail:   map[string]any{"name": saved.Name, "kind": string(saved.Kind), "key_id": keyID},
		SourceIP: clientIP(r),
	})
	writeJSON(w, http.StatusCreated, map[string]any{"credential": saved})
}

func (s *Server) handleDeleteCredential(w http.ResponseWriter, r *http.Request) {
	id, err := pathInt64(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid credential id")
		return
	}
	if err := s.d.Store.DeleteCredential(r.Context(), tenantOf(r), id); err != nil {
		writeStoreError(w, err)
		return
	}
	_ = s.d.Store.Audit(r.Context(), store.AuditEntry{
		TenantID: tenantOf(r), Actor: actorOf(r), Action: model.AuditCredDelete,
		ObjectKind: "credential", ObjectID: strconv.FormatInt(id, 10), SourceIP: clientIP(r),
	})
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

// ---------------------------------------------------------------------------
// Dashboard, health and self-monitoring
// ---------------------------------------------------------------------------

func (s *Server) handleDashboardSummary(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	tenantID := tenantOf(r)

	devices, err := s.d.Store.CountDevicesByStatus(ctx, tenantID)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	ifaces, err := s.d.Store.CountInterfaces(ctx, tenantID)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	noise, err := s.d.Store.NoiseStatsFor(ctx, tenantID, 24*time.Hour)
	if err != nil {
		writeStoreError(w, err)
		return
	}

	// "Open alerts" on the dashboard counts what reached a human. The suppressed
	// total is reported beside it by NoiseStats, where it reads as a saving rather
	// than as a backlog.
	alerts, totalOpen, err := s.d.Store.ListAlerts(ctx, tenantID, store.AlertFilter{
		State: "open", Suppressed: boolPtr(false), Limit: 10,
	})
	if err != nil {
		writeStoreError(w, err)
		return
	}
	if alerts == nil {
		alerts = []store.AlertView{}
	}

	bySeverity := map[string]int{}
	if all, _, err := s.d.Store.ListAlerts(ctx, tenantID, store.AlertFilter{
		State: "open", Suppressed: boolPtr(false), Limit: 500,
	}); err == nil {
		for _, a := range all {
			bySeverity[string(a.Severity)]++
		}
	}

	links, _ := s.d.Store.ListLinks(ctx, tenantID)

	writeJSON(w, http.StatusOK, map[string]any{
		"devices":            devices,
		"interfaces":         ifaces,
		"links":              len(links),
		"open_alerts":        totalOpen,
		"alerts_by_severity": bySeverity,
		"recent_alerts":      alerts,
		"noise":              noise,
	})
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	status := "ok"
	checks := map[string]any{}

	// A health endpoint that does not touch the database is useless for a load
	// balancer, since the process can be up while the store is unreachable.
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	if _, err := s.d.Store.DefaultTenantID(ctx); err != nil {
		status = "degraded"
		// The reason names hosts and users, and anybody at all can ask this. Whoever asked and
		// did not wait for the answer says nothing about the database.
		if r.Context().Err() == nil {
			s.d.Log.Warn("the database does not answer", "error", err)
		}
		checks["database"] = map[string]any{"ok": false, "error": "the database does not answer; the server log has the reason"}
	} else {
		checks["database"] = map[string]any{"ok": true, "timescale": s.d.Store.HasTimescale()}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"status":         status,
		"version":        s.d.Version,
		"uptime_seconds": time.Since(s.d.StartedAt).Seconds(),
		"checks":         checks,
	})
}

// handleSystemStats exposes collection health.
//
// Buyers explicitly ask whether polling is keeping up and rarely get an answer from
// incumbents (research/03-GAPS-AND-STRATEGY.md §9.12). Making the platform's own
// health a first-class, queryable surface is cheap here and a differentiator.
func (s *Server) handleSystemStats(w http.ResponseWriter, r *http.Request) {
	resp := map[string]any{
		"version":        s.d.Version,
		"uptime_seconds": time.Since(s.d.StartedAt).Seconds(),
		"drivers_loaded": s.d.Drivers.Len(),
	}
	if s.d.Poller != nil {
		resp["poller"] = s.d.Poller.Stats()
	}
	if s.d.Alerting != nil {
		resp["alerting"] = s.d.Alerting.LastReport()
	}
	s.statsOfAll(r, resp)
	if mh, err := s.d.Store.MetricsHealth(r.Context(), tenantOf(r)); err == nil {
		resp["metrics"] = mh
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleListDrivers(w http.ResponseWriter, r *http.Request) {
	type driverView struct {
		Key               string   `json:"key"`
		Vendor            string   `json:"vendor"`
		DisplayName       string   `json:"display_name"`
		Priority          int      `json:"priority"`
		NeighborProtocols []string `json:"neighbor_protocols"`
		RouteTable        bool     `json:"route_table"`
		MetricCount       int      `json:"metric_count"`
		Source            string   `json:"source"`
	}

	all := s.d.Drivers.All()
	out := make([]driverView, 0, len(all))
	for _, d := range all {
		out = append(out, driverView{
			Key: d.Key, Vendor: d.Vendor, DisplayName: d.DisplayName,
			Priority: d.Match.Priority, NeighborProtocols: d.Discovery.NeighborProtocols,
			RouteTable: d.Discovery.RouteTable, MetricCount: len(d.Metrics),
			Source: d.Source,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"drivers": out})
}

// The audit trail lives in handlers_audit.go.
