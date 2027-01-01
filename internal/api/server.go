// Package api serves the REST API and the web UI.
//
// Everything the UI can do is available through this API, because the UI is simply
// its first client. That is an architectural commitment (research/03-GAPS-AND-STRATEGY.md
// §3 rule 5): incumbents that bolted an API onto a UI leave customers unable to
// automate the parts the UI happens to own.
package api

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/pratapdalai/vantage-nms/internal/alerting"
	"github.com/pratapdalai/vantage-nms/internal/auth"
	"github.com/pratapdalai/vantage-nms/internal/clientip"
	"github.com/pratapdalai/vantage-nms/internal/cluster"
	"github.com/pratapdalai/vantage-nms/internal/devconf"
	"github.com/pratapdalai/vantage-nms/internal/drivers"
	"github.com/pratapdalai/vantage-nms/internal/flow"
	"github.com/pratapdalai/vantage-nms/internal/ingest"
	"github.com/pratapdalai/vantage-nms/internal/notify"
	"github.com/pratapdalai/vantage-nms/internal/pathtrace"
	"github.com/pratapdalai/vantage-nms/internal/poller"
	"github.com/pratapdalai/vantage-nms/internal/reporting"
	"github.com/pratapdalai/vantage-nms/internal/sso"
	"github.com/pratapdalai/vantage-nms/internal/store"
	"github.com/pratapdalai/vantage-nms/internal/topology"
	"github.com/pratapdalai/vantage-nms/internal/vault"
)

// Deps are the collaborators the API needs.
type Deps struct {
	Store    *store.Store
	Vault    *vault.Vault
	Drivers  *drivers.Registry
	Topology *topology.Builder
	Tracer   *pathtrace.Tracer
	Poller   *poller.Poller
	Alerting *alerting.Engine
	// Ingest is the event pipeline. Nil when both push listeners are disabled, which
	// is the default; the health endpoint reports that rather than pretending to be
	// receiving.
	Ingest *ingest.Pipeline
	// Flows is the flow collector, nil when it is off. FlowDays and FlowHourDays are how
	// long its two tables are kept, 0 for ever.
	Flows        *flow.Collector
	FlowDays     int
	FlowHourDays int
	// Backup captures device configurations. Present even when the scheduler is off,
	// so that "back up now" works on an install that has not turned the schedule on --
	// which is how most operators will try it for the first time.
	Backup *devconf.Service
	// Notify delivers notifications. Nil when delivery is off, which is the default;
	// the summary endpoint reports that rather than showing an empty queue that looks
	// like a quiet night.
	Notify *notify.Dispatcher
	// Enqueuer records what is to be delivered, by whichever server delivers. Never nil: on a
	// server that sends nothing itself, an alert can be acknowledged or closed all the same,
	// and whoever was paged about it is to hear of that.
	Enqueuer *notify.Enqueuer
	// Reports computes and stores report runs. Present whether or not the scheduler is
	// enabled, because a report has always been something an operator can ask for by
	// hand; the flag only decides whether reports also run themselves. Nil is therefore
	// a node that declines to compute reports at all, and the run endpoint says so
	// rather than accepting a request nothing will ever act on.
	Reports *reporting.Service
	// Push plans and applies configuration changes. Present whether or not push is
	// enabled, because PLANNING changes nothing -- it reads devices and works out what
	// would be sent -- and an operator evaluating this subsystem should be able to see
	// a plan before granting anything the power to apply one. Applying is refused with
	// that explanation when the flag is off. Nil is a node that declines to plan at all.
	Push *devconf.PushService
	// Compliance evaluates policies against stored configurations. Present whether or
	// not its sweep loop is enabled: with the loop off nothing is evaluated on a timer,
	// but saving a policy, asking for an evaluation and previewing a draft all still
	// work, for the reason an on-demand backup does. Nil is a node that declines to
	// evaluate compliance at all; the pages still read whatever verdicts are stored.
	Compliance *devconf.ComplianceService
	// Masks brings stored renderings up to date with the masking rules. Nil is a node that
	// does not, on which anything behind stays withheld.
	Masks  *devconf.Remasker
	Signer *auth.Signer
	// SSO talks to identity providers. Nil is a server that offers passwords only.
	SSO *sso.Client
	// Node is this server among those on the same database. Nil in tests.
	Node *cluster.Node
	// TrustedProxies are those whose word about who sent a request is taken. The zero value
	// is nobody's.
	TrustedProxies clientip.Proxies
	Log            *slog.Logger

	// WebFS serves the UI. When nil, only the API is served.
	WebFS http.Handler

	// MaxDiscoveryTargets mirrors discovery.max_targets so seed expansion can be
	// validated when a job is submitted rather than when it runs. Zero means the
	// expander's own default.
	MaxDiscoveryTargets int
	// AllowLoopbackDiscovery mirrors discovery.allow_loopback so submission-time
	// validation agrees with what the engine will actually do.
	AllowLoopbackDiscovery bool

	Version   string
	StartedAt time.Time
}

// Server wires the HTTP surface.
type Server struct {
	d      Deps
	router chi.Router
	told   strangers
}

// NewServer builds the HTTP handler.
func NewServer(d Deps) *Server {
	s := &Server{d: d}
	s.router = s.routes()
	return s
}

// ServeHTTP implements http.Handler.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.router.ServeHTTP(w, r)
}

func (s *Server) routes() chi.Router {
	r := chi.NewRouter()

	r.Use(middleware.RequestID)
	r.Use(s.findClient)
	r.Use(s.logRequests)
	r.Use(middleware.Recoverer)
	r.Use(middleware.Timeout(60 * time.Second))
	r.Use(securityHeaders)

	r.Route("/api/v1", func(api chi.Router) {
		// Unauthenticated.
		api.Get("/health", s.handleHealth)
		api.Get("/ready", s.handleReady)
		api.Post("/auth/login", s.handleLogin)
		api.Get("/auth/methods", s.handleAuthMethods)
		api.Get("/auth/sso/{key}/start", s.handleSSOStart)
		api.Get("/auth/sso/{key}/callback", s.handleSSOCallback)

		// Authenticated.
		api.Group(func(priv chi.Router) {
			priv.Use(s.requireSession)

			priv.Get("/auth/me", s.handleMe)
			priv.Post("/auth/logout", s.handleLogout)
			// Changing your own password is the one account route every role may
			// reach: a viewer who cannot change their password has to ask an
			// administrator, who then knows it.
			priv.Post("/auth/password", s.handleChangeOwnPassword)

			priv.Get("/dashboard/summary", s.handleDashboardSummary)
			priv.Get("/system/stats", s.handleSystemStats)
			priv.Get("/system/nodes", s.handleNodes)
			priv.Get("/drivers", s.handleListDrivers)

			priv.Get("/devices", s.handleListDevices)
			priv.Get("/devices/{id}", s.handleGetDevice)
			priv.Get("/devices/{id}/interfaces", s.handleDeviceInterfaces)
			priv.Get("/devices/{id}/metrics", s.handleDeviceMetrics)
			priv.Get("/devices/{id}/dependency", s.handleDeviceDependency)

			priv.Get("/interfaces/{id}/metrics", s.handleInterfaceMetrics)

			priv.Get("/topology", s.handleTopology)

			priv.Get("/alerts", s.handleListAlerts)
			priv.Get("/alerts/noise-stats", s.handleNoiseStats)
			priv.Get("/alerts/rule-quality", s.handleRuleQuality)
			priv.Get("/maintenance", s.handleListMaintenance)
			priv.Get("/maintenance/{id}", s.handleGetMaintenance)
			priv.Get("/incidents", s.handleListIncidents)
			priv.Get("/incidents/{id}", s.handleGetIncident)
			priv.Get("/alert-rules", s.handleListRules)
			priv.Get("/metrics/catalog", s.handleMetricCatalog)

			priv.Get("/events", s.handleListEvents)
			priv.Get("/events/histogram", s.handleEventHistogram)
			priv.Get("/events/sources", s.handleListEventSources)
			priv.Get("/events/health", s.handleIngestHealth)
			priv.Get("/events/catalog", s.handleTrapCatalog)

			// Traffic. Open to any signed-in reader, as the topology and the events are.
			priv.Get("/flow/status", s.handleFlowStatus)
			priv.Get("/flow/breakdown", s.handleFlowBreakdown)
			priv.Get("/flow/records", s.handleFlowRecords)
			priv.Get("/flow/interfaces", s.handleFlowInterfaces)

			// Configuration backup. Everything readable here serves the REDACTED
			// rendering, in which every credential is a keyed fingerprint; the real
			// bytes are an administrator action below.
			priv.Get("/config/summary", s.handleConfigSummary)
			priv.Get("/config/state", s.handleConfigState)
			priv.Get("/config/changes", s.handleConfigChanges)
			priv.Get("/config/search", s.handleConfigSearch)
			priv.Get("/config/diff", s.handleConfigDiff)
			priv.Get("/config/versions/{id}", s.handleConfigVersion)
			priv.Get("/devices/{id}/config", s.handleDeviceConfig)

			// Configuration push. Reading a plan is deliberately open to any signed-in
			// reader: somebody has to be able to review a change without first being
			// made an administrator, and a plan nobody can read is a plan that gets
			// pasted into chat for review instead. Everything served here is the
			// redacted rendering; the executable copy never leaves the collector.
			priv.Get("/push/overview", s.handlePushOverview)
			priv.Get("/push/capabilities", s.handlePushCapabilities)
			priv.Get("/push/templates", s.handleListTemplates)
			priv.Get("/push/templates/{id}", s.handleGetTemplate)
			priv.Get("/push/jobs", s.handleListPushJobs)
			priv.Get("/push/jobs/{id}", s.handleGetPushJob)
			priv.Get("/push/tasks/{id}", s.handleGetPushTask)

			// Notification channels and routes. Nothing readable here returns a
			// credential: a channel is served as its display endpoint and the keyed
			// fingerprint of its secret, and there is no reveal.
			priv.Get("/notify/summary", s.handleNotifySummary)
			priv.Get("/notify/channels", s.handleListChannels)
			priv.Get("/notify/routes", s.handleListNotifyRoutes)
			priv.Get("/notify/deliveries", s.handleListDeliveries)
			priv.Get("/notify/outbox", s.handleListOutbox)

			// Reporting. Readable by any signed-in reader: everything a finished run
			// contains has already been through the scoping and redaction rules of the
			// subsystems it was built from, and a report that only operators can open
			// is a report that gets screenshotted into an email instead.
			priv.Get("/reports/catalog", s.handleReportCatalog)
			priv.Get("/reports/defs", s.handleListReportDefs)
			priv.Get("/reports/runs", s.handleListReportRuns)
			priv.Get("/reports/runs/{id}", s.handleGetReportRun)
			priv.Get("/reports/runs/{id}/export.csv", s.handleExportReportRun)

			// Service levels. Open to any signed-in reader for the same reason reports
			// are: there are no secrets in an availability percentage, and a commitment
			// only operators can see is one that gets screenshotted into an email. The
			// export is a read because the figures are already readable; who took a
			// copy is recorded, because an SLA export is the one that ends up attached
			// to an invoice dispute.
			priv.Get("/sla/catalog", s.handleSLACatalog)
			priv.Get("/sla/overview", s.handleSLAOverview)
			priv.Get("/sla/objectives", s.handleListSLAObjectives)
			priv.Get("/sla/objectives/{id}", s.handleGetSLAObjective)
			priv.Get("/sla/periods/{id}/export.csv", s.handleExportSLAPeriod)

			// Compliance. Open to any signed-in reader, including the lines of
			// configuration a finding cites: those come from the same redacted
			// rendering the configuration routes above already serve at this tier, are
			// read from it at the moment of asking, and are never held anywhere else.
			// The export is a read for the reason the SLA export is, and carries no
			// configuration text at all.
			priv.Get("/compliance/catalog", s.handleComplianceCatalog)
			priv.Get("/compliance/overview", s.handleComplianceOverview)
			priv.Get("/compliance/policies", s.handleListCompliancePolicies)
			priv.Get("/compliance/policies/{id}", s.handleGetCompliancePolicy)
			priv.Get("/compliance/policies/{id}/results", s.handleListComplianceResults)
			priv.Get("/compliance/policies/{id}/results/{device}", s.handleGetComplianceResult)
			priv.Get("/compliance/policies/{id}/export.csv", s.handleExportCompliancePolicy)
			priv.Get("/compliance/waivers", s.handleListComplianceWaivers)
			priv.Get("/compliance/runs", s.handleListComplianceRuns)
			priv.Get("/devices/{id}/compliance", s.handleDeviceCompliance)

			priv.Get("/discovery/jobs", s.handleListDiscoveryJobs)
			priv.Get("/discovery/jobs/{id}", s.handleGetDiscoveryJob)

			priv.Get("/credentials", s.handleListCredentials)
			priv.Get("/path-trace", s.handlePathTrace)

			// Mutating routes require operator or admin.
			priv.Group(func(wr chi.Router) {
				wr.Use(s.requireWrite)

				wr.Patch("/devices/{id}", s.handleUpdateDevice)
				wr.Delete("/devices/{id}", s.handleDeleteDevice)

				wr.Post("/topology/rebuild", s.handleRebuildTopology)
				wr.Put("/topology/roots", s.handleSetRoots)

				wr.Post("/alerts/{id}/ack", s.handleAckAlert)
				wr.Post("/alerts/{id}/close", s.handleCloseAlert)
				wr.Post("/alerts/{id}/actioned", s.handleSetActioned)
				// A preview writes nothing, but it is sat behind the writer gate with
				// the save it belongs to: it is a drafting tool, and it reports the
				// current value of every target in scope, which is more of the estate
				// than a read-only viewer asks for in one request.
				wr.Post("/alert-rules/preview", s.handlePreviewRule)
				wr.Post("/alert-rules", s.handleSaveRule)
				wr.Put("/alert-rules/{id}", s.handleSaveRule)
				wr.Delete("/alert-rules/{id}", s.handleDeleteRule)
				wr.Post("/maintenance", s.handleCreateMaintenance)
				wr.Post("/maintenance/preview", s.handlePreviewMaintenance)
				wr.Put("/maintenance/{id}", s.handleUpdateMaintenance)
				wr.Post("/maintenance/{id}/end", s.handleEndMaintenance)
				wr.Delete("/maintenance/{id}", s.handleDeleteMaintenance)

				wr.Post("/discovery/jobs", s.handleCreateDiscoveryJob)

				// Adopting or ignoring a sender changes what the product will store
				// in future, so it is a write even though it stores nothing itself.
				wr.Post("/events/sources/decide", s.handleDecideEventSource)
				wr.Post("/flow/exporters/decide", s.handleDecideFlowExporter)

				// Asking for a backup logs in to a device, so it is a write even
				// though it only reads the device.
				wr.Post("/devices/{id}/config/backup", s.handleBackupNow)
				wr.Post("/devices/{id}/config/enabled", s.handleSetBackupEnabled)

				// A route decides which of the already-approved destinations hears
				// about which faults. That is the same judgement as writing an alert
				// rule, and an on-call team re-tunes it far more often than anybody
				// edits a webhook URL -- so it sits with the rules, not with the
				// credentials below.
				wr.Post("/notify/routes", s.handleSaveNotifyRoute)
				wr.Put("/notify/routes/{id}", s.handleSaveNotifyRoute)
				wr.Delete("/notify/routes/{id}", s.handleDeleteNotifyRoute)
				// Sending a test posts into a room, which is an operational
				// diagnostic against a destination an administrator already approved.
				wr.Post("/notify/channels/{id}/test", s.handleTestChannel)

				// Saving a report decides what a future figure will say -- its scope,
				// its window, and whether maintenance and upstream failures count
				// against a device. That is the same kind of judgement as writing an
				// alert rule, so it sits at the same tier.
				wr.Post("/reports/defs", s.handleSaveReportDef)
				wr.Put("/reports/defs/{id}", s.handleSaveReportDef)
				wr.Delete("/reports/defs/{id}", s.handleDeleteReportDef)
				// Running one changes nothing about the network, but it is a
				// measurable amount of database work and it leaves a stored run
				// behind -- so it is a write, and a browser prefetch or a refresh
				// cannot produce a second piece of evidence for the same window.
				wr.Post("/reports/defs/{id}/run", s.handleRunReport)
				// Deleting a run deletes evidence somebody may have quoted.
				wr.Delete("/reports/runs/{id}", s.handleDeleteReportRun)

				// Saving an objective decides what this product will call a breach --
				// the target, the scope, and which downtime counts. That is the same
				// judgement as saving a report, only with a contract behind it, so it
				// sits at the same tier.
				wr.Post("/sla/objectives", s.handleSaveSLAObjective)
				wr.Put("/sla/objectives/{id}", s.handleSaveSLAObjective)
				wr.Delete("/sla/objectives/{id}", s.handleDeleteSLAObjective)
				// Re-evaluating is a write not because it is expensive but because it
				// writes a period, and it can be the act that first records a breach and
				// sends the message announcing it. A browser prefetch must not do that.
				wr.Post("/sla/objectives/{id}/evaluate", s.handleEvaluateSLAObjective)

				// A policy is the product's definition of "configured correctly", so
				// saving one is the same judgement as saving an alert rule and sits at
				// the same tier. So does a waiver, and that placement is deliberate
				// rather than convenient: anybody who may edit a policy can already
				// make a violation disappear by narrowing its scope, so putting waivers
				// a tier higher would only push people towards the edit that leaves no
				// reason and no expiry behind.
				wr.Post("/compliance/policies", s.handleSaveCompliancePolicy)
				wr.Put("/compliance/policies/{id}", s.handleSaveCompliancePolicy)
				wr.Delete("/compliance/policies/{id}", s.handleDeleteCompliancePolicy)
				// Evaluating writes verdicts and can be the act that first announces a
				// violation, so a browser prefetch must not be able to cause it.
				wr.Post("/compliance/policies/{id}/evaluate", s.handleEvaluateCompliancePolicy)
				// A preview stores nothing, but it reads configuration text across the
				// scope of a policy nobody has saved -- more of the estate than a
				// reader asks for in one request -- and it is a drafting tool. It sits
				// with the save it belongs to, as the rule and maintenance previews do.
				wr.Post("/compliance/preview", s.handlePreviewCompliancePolicy)
				wr.Post("/compliance/waivers", s.handleGrantComplianceWaiver)
				wr.Post("/compliance/waivers/{id}/revoke", s.handleRevokeComplianceWaiver)

				// PLANNING a configuration change, not applying one. It logs in to
				// every device in scope and reads the configuration, so it is a write
				// for the same reason an on-demand backup is -- and it changes nothing
				// else. Applying is an administrator action below, and the split is the
				// only review step in the process: an operator prepares the change, an
				// administrator decides it happens.
				wr.Post("/push/templates", s.handleSaveTemplate)
				wr.Put("/push/templates/{id}", s.handleSaveTemplate)
				wr.Delete("/push/templates/{id}", s.handleDeleteTemplate)
				wr.Post("/push/scope", s.handlePushScope)
				wr.Post("/push/jobs", s.handleCreatePushJob)
				// Stopping a change is always allowed at this tier. It is the safe
				// direction, and a product that needs an administrator to be found
				// before a bad change can be halted has the gate on the wrong side.
				wr.Post("/push/jobs/{id}/cancel", s.handleCancelPushJob)
			})

			// Credential and user management require admin.
			priv.Group(func(ad chi.Router) {
				ad.Use(s.requireAdmin)
				ad.Post("/credentials", s.handleCreateCredential)
				ad.Delete("/credentials/{id}", s.handleDeleteCredential)
				ad.Get("/users", s.handleListUsers)
				ad.Post("/users", s.handleCreateUser)
				ad.Patch("/users/{id}", s.handleUpdateUser)
				ad.Delete("/users/{id}", s.handleDeleteUser)
				ad.Post("/users/{id}/password", s.handleResetPassword)

				// Who decides who may sign in, and as what. There is no shorter way to every
				// other account than changing this.
				ad.Get("/sso", s.handleListSSO)
				ad.Put("/sso/settings", s.handleSaveAuthSettings)
				ad.Post("/sso/providers", s.handleSaveSSO)
				ad.Post("/sso/providers/check", s.handleCheckSSO)
				ad.Put("/sso/providers/{id}", s.handleSaveSSO)
				ad.Delete("/sso/providers/{id}", s.handleDeleteSSO)

				// The unredacted configuration is every password, community and key on
				// the device. It is the most sensitive read in the product, which is
				// why it sits here beside credential management rather than with the
				// other configuration routes, and why it writes its audit row before
				// it answers.
				ad.Get("/config/versions/{id}/raw", s.handleConfigRaw)
				ad.Post("/config/remask", s.handleRemaskConfigs)
				// Clearing a recorded host key is what somebody interposing themselves
				// between the collector and a device would need done.
				ad.Delete("/devices/{id}/config/host-key", s.handleForgetHostKey)

				// APPLYING a configuration change. The one call in this product that
				// changes a network, and the only reason it is not in a tier of its own
				// is that there is no higher one. With push.four_eyes on, the applier
				// must also not be whoever asked for the change.
				ad.Post("/push/jobs/{id}/apply", s.handleApplyPushJob)
				// Deleting a job deletes the record of what was done to a network.
				ad.Delete("/push/jobs/{id}", s.handleDeletePushJob)
				// A template's unredacted body, for the same reason an unredacted
				// configuration sits here: it is the credentials, not a rendering of
				// them, and the audit row is written before the first byte.
				ad.Get("/push/templates/{id}/raw", s.handleTemplateRaw)

				// A notification channel stores a credential that can post as this
				// product indefinitely, and names an address this server will then
				// connect to -- from a position that reaches every device's management
				// plane. That is the same class of decision as adding a device
				// credential, so it sits beside it rather than with the routes.
				ad.Post("/notify/channels", s.handleSaveChannel)
				ad.Put("/notify/channels/{id}", s.handleSaveChannel)
				ad.Delete("/notify/channels/{id}", s.handleDeleteChannel)

				// The audit trail is admin-only. It was previously readable by any
				// authenticated session while the UI hid it from non-admins, which is
				// authorisation enforced in the browser: a viewer could read the whole
				// trail -- including the actor names on failed sign-ins, which is an
				// account list -- with one request. The trail also records who silenced
				// what, so read access to it is read access to the estate's weak points.
				ad.Get("/audit", s.handleAudit)
				ad.Get("/audit/catalog", s.handleAuditCatalog)
				ad.Get("/audit/activity", s.handleAuditActivity)
				ad.Get("/audit/object", s.handleAuditObject)
				ad.Get("/audit/export.csv", s.handleAuditExport)
			})
		})
	})

	// The UI is a single-page app: unknown paths fall through to index.html so
	// client-side routing works on a hard refresh.
	if s.d.WebFS != nil {
		r.NotFound(s.d.WebFS.ServeHTTP)
	} else {
		r.NotFound(func(w http.ResponseWriter, r *http.Request) {
			writeError(w, http.StatusNotFound, "not found")
		})
	}

	return r
}

// ---------------------------------------------------------------------------
// Middleware
// ---------------------------------------------------------------------------

type ctxKey string

const claimsKey ctxKey = "claims"

func (s *Server) logRequests(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		ww := middleware.NewWrapResponseWriter(w, r.ProtoMajor)
		next.ServeHTTP(ww, r)

		// Health checks every few seconds would drown the log.
		if r.URL.Path == "/api/v1/health" || r.URL.Path == "/api/v1/ready" {
			return
		}
		level := slog.LevelInfo
		if ww.Status() >= 500 {
			level = slog.LevelError
		} else if ww.Status() >= 400 {
			level = slog.LevelWarn
		}
		s.d.Log.Log(r.Context(), level, "http",
			"client", clientIP(r),
			"method", r.Method,
			"path", r.URL.Path,
			"status", ww.Status(),
			"bytes", ww.BytesWritten(),
			"duration", time.Since(start).Round(time.Millisecond).String(),
			"request_id", middleware.GetReqID(r.Context()))
	})
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		// The UI is self-contained, so a strict policy costs nothing and removes a
		// whole class of injection risk.
		h.Set("Content-Security-Policy",
			"default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "+
				"script-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'")
		next.ServeHTTP(w, r)
	})
}

// requireSession authenticates a request from its session cookie or bearer token.
func (s *Server) requireSession(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token := ""
		if c, err := r.Cookie(secureSessionCookie); err == nil {
			token = c.Value
		} else if c, err := r.Cookie(sessionCookie); err == nil {
			token = c.Value
		}
		if token == "" {
			if h := r.Header.Get("Authorization"); strings.HasPrefix(h, "Bearer ") {
				token = strings.TrimPrefix(h, "Bearer ")
			}
		}
		if token == "" {
			writeError(w, http.StatusUnauthorized, "authentication required")
			return
		}

		claims, err := s.d.Signer.Verify(token)
		if err != nil {
			writeError(w, http.StatusUnauthorized, "session is invalid or has expired")
			return
		}

		// The token proves who signed in. It does not prove what they may still do.
		//
		// Role and account state are re-read here on every request, because both can
		// change during a session's twelve hours and the three changes that matter --
		// disable, demote, delete -- are the ones taken when someone has left or an
		// account is believed compromised. Trusting the token's copy meant those
		// actions did nothing until it expired on its own, which is not a delay, it is
		// the entire exposure. The cost is one primary-key lookup per request; there
		// is deliberately no cache, because a cache here is a window in which a
		// revoked session still works, which is the bug being fixed.
		user, err := s.d.Store.GetSessionUser(r.Context(), claims.TenantID, claims.UserID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				writeError(w, http.StatusUnauthorized, "this account no longer exists")
				return
			}
			writeError(w, http.StatusServiceUnavailable, "cannot verify this session")
			return
		}
		if user.Disabled {
			writeError(w, http.StatusUnauthorized, "this account has been disabled")
			return
		}
		// Exact, with no clock in it: the token carries the account's sessions_version
		// as it stood when the token was minted, and anything but the current value is
		// a token from before a disable or a password reset.
		if claims.SessionVersion != user.SessionsVersion {
			writeError(w, http.StatusUnauthorized, "this session has been ended")
			return
		}
		// A session from before single sign-on was required is one that nobody would be
		// given now.
		if user.RequireSSO && claims.Method != auth.MethodSSO && !user.BreakGlass {
			writeError(w, http.StatusUnauthorized, "sign in through the identity provider")
			return
		}

		claims.Role = string(user.Role)
		claims.Email = user.Email
		if claims.Repair != nil && !s.limitRepair(w, r, claims) {
			return
		}

		ctx := context.WithValue(r.Context(), claimsKey, claims)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func (s *Server) requireWrite(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c := claimsFrom(r.Context())
		if c == nil || !store.Role(c.Role).CanWrite() {
			writeError(w, http.StatusForbidden, "this action requires operator or admin")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) requireAdmin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c := claimsFrom(r.Context())
		if c == nil || !store.Role(c.Role).CanAdmin() {
			writeError(w, http.StatusForbidden, "this action requires admin")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func claimsFrom(ctx context.Context) *auth.Claims {
	c, _ := ctx.Value(claimsKey).(*auth.Claims)
	return c
}

// tenantOf returns the caller's tenant.
func tenantOf(r *http.Request) int64 {
	if c := claimsFrom(r.Context()); c != nil {
		return c.TenantID
	}
	return 0
}

func actorOf(r *http.Request) string {
	if c := claimsFrom(r.Context()); c != nil {
		return c.Email
	}
	return "anonymous"
}

// ---------------------------------------------------------------------------
// Response helpers
// ---------------------------------------------------------------------------

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	if v == nil {
		return
	}
	if err := json.NewEncoder(w).Encode(v); err != nil {
		// The status is already written, so the only thing left is to stop.
		return
	}
}

// errorBody is the single error shape every endpoint returns, so clients need one
// code path for failures.
type errorBody struct {
	Error string `json:"error"`
	// Code is for the few that the UI answers with more than the words.
	Code string `json:"code,omitempty"`
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, errorBody{Error: msg})
}

// writeStoreError maps repository errors onto status codes.
// PostgreSQL SQLSTATE codes, spelled out rather than pulled from a module: the
// integrity-violation class is fixed by the standard and three constants are not worth
// a dependency in a build that has to work air-gapped.
const (
	sqlStateNotNullViolation    = "23502"
	sqlStateForeignKeyViolation = "23503"
	sqlStateUniqueViolation     = "23505"
	sqlStateCheckViolation      = "23514"
)

// writeStoreError turns a store error into a response.
//
// It used to return err.Error() with a 500 for everything that was not ErrNotFound,
// which was wrong twice over. A duplicate name is the caller's mistake, not the
// server's, and answering a conflict with a 500 gives the UI nothing it can say to the
// user; creating a credential whose name was already taken failed with an opaque
// server error. And returning the raw text published the schema -- constraint names,
// column names and SQLSTATE -- to anyone who could provoke an error, in a product that
// is otherwise careful never to hand back what it stores.
//
// So: integrity violations map to the status that describes them, and anything else
// is logged in full and reported as an internal error without its details.
func writeStoreError(w http.ResponseWriter, err error) {
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not found")
		return
	}
	if errors.Is(err, store.ErrNotMasked) {
		writeError(w, http.StatusServiceUnavailable,
			"this text was stored under older masking rules and could not be masked again, so it is not shown; "+
				"the server log says why")
		return
	}

	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.Code {
		case sqlStateUniqueViolation:
			writeError(w, http.StatusConflict, "that name is already in use")
			return
		case sqlStateForeignKeyViolation:
			writeError(w, http.StatusBadRequest,
				"that request refers to something that does not exist")
			return
		case sqlStateCheckViolation, sqlStateNotNullViolation:
			writeError(w, http.StatusBadRequest, "a required value is missing or invalid")
			return
		}
	}

	slog.Default().Error("store error", "error", err)
	writeError(w, http.StatusInternalServerError, "internal error")
}

func decodeJSON(r *http.Request, dst any) error {
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 1<<20))
	dec.DisallowUnknownFields()
	return dec.Decode(dst)
}

func pathInt64(r *http.Request, key string) (int64, error) {
	return strconv.ParseInt(chi.URLParam(r, key), 10, 64)
}

func queryInt(r *http.Request, key string, def int) int {
	if v := r.URL.Query().Get(key); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return def
}

func queryInt64Ptr(r *http.Request, key string) *int64 {
	if v := r.URL.Query().Get(key); v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil {
			return &n
		}
	}
	return nil
}

// boolPtr is for filter fields where absent, true and false are three answers.
func boolPtr(b bool) *bool { return &b }

// queryBoolPtr distinguishes "false" from "not asked", which a filter needs when
// absent means "both" rather than "no".
func queryBoolPtr(r *http.Request, key string) *bool {
	raw := r.URL.Query().Get(key)
	if raw == "" {
		return nil
	}
	v, err := strconv.ParseBool(raw)
	if err != nil {
		return nil
	}
	return &v
}

func queryBool(r *http.Request, key string) bool {
	v := strings.ToLower(r.URL.Query().Get(key))
	return v == "1" || v == "true" || v == "yes"
}

// queryDuration parses a duration query parameter such as "24h".
func queryDuration(r *http.Request, key string, def time.Duration) time.Duration {
	if v := r.URL.Query().Get(key); v != "" {
		if d, err := time.ParseDuration(v); err == nil && d > 0 {
			return d
		}
	}
	return def
}

// contextWithoutCancel detaches a background action from the request that asked for it.
//
// An on-demand configuration backup outlives its HTTP request: the browser gets an
// accepted response straight away, and cancelling it -- by navigating away, or by a
// proxy timing out -- must not abandon a capture halfway through. The tenant and actor
// have already been read off the request by the time this is called.
func contextWithoutCancel(r *http.Request) context.Context {
	return context.WithoutCancel(r.Context())
}
