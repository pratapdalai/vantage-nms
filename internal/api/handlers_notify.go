package api

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/pratapdalai/vantage-nms/internal/model"
	"github.com/pratapdalai/vantage-nms/internal/notify"
	"github.com/pratapdalai/vantage-nms/internal/store"
)

// Notification channels and routes.
//
// The division of privilege here follows what each call can actually do, not how it
// feels:
//
// A channel is admin-only. It stores a credential that can post as this product for
// ever, and it names an address this server will then connect to -- and this server
// reaches the management plane of every device in the estate, which is the whole point
// of guard.go. That is the same class of decision as adding a device credential, so it
// sits beside it.
//
// A route is an operator call. It decides which of the already-approved destinations
// hears about which faults, which is the same kind of judgement as writing an alert
// rule, and an on-call team re-tunes it far more often than anybody edits a webhook URL.
//
// No read anywhere returns a secret. The endpoint rendering and the keyed fingerprint
// are what a screen gets; there is no "reveal" and no round-trip of the stored value,
// because the stored value's only legitimate reader is the dispatcher.

// ---------------------------------------------------------------------------
// Reads
// ---------------------------------------------------------------------------

func (s *Server) handleNotifySummary(w http.ResponseWriter, r *http.Request) {
	sum, err := s.d.Store.NotifySummaryFor(r.Context(), tenantOf(r))
	if err != nil {
		writeStoreError(w, err)
		return
	}
	servers := s.servers(r)
	resp := map[string]any{
		"summary": sum,
		// Whether a dispatcher is actually running, on any server. Without it the page cannot tell
		// "nothing to send" from "nothing is being sent", and those look identical: an
		// empty queue and a stopped worker both show zero pending.
		"dispatcher_running": servers.do(model.WorkNotify),
	}
	if last := servers.lastDispatch(); last != nil {
		resp["last_cycle"] = last
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleListChannels(w http.ResponseWriter, r *http.Request) {
	chans, err := s.d.Store.ListChannels(r.Context(), tenantOf(r))
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"channels": chans,
		"kinds":    model.ChannelKinds,
	})
}

func (s *Server) handleListNotifyRoutes(w http.ResponseWriter, r *http.Request) {
	routes, err := s.d.Store.ListRoutes(r.Context(), tenantOf(r), false)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"routes": routes})
}

func (s *Server) handleListDeliveries(w http.ResponseWriter, r *http.Request) {
	f := store.DeliveryFilter{
		ChannelID: int64(queryInt(r, "channel_id", 0)),
		Outcome:   r.URL.Query().Get("outcome"),
		Limit:     queryInt(r, "limit", 100),
		Offset:    queryInt(r, "offset", 0),
	}
	if f.Outcome != "" && !validDeliveryOutcome(f.Outcome) {
		writeError(w, http.StatusBadRequest, "unknown outcome")
		return
	}
	items, total, err := s.d.Store.ListDeliveries(r.Context(), tenantOf(r), f)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deliveries": items, "total": total})
}

func validDeliveryOutcome(s string) bool {
	switch model.DeliveryOutcome(s) {
	case model.DeliverySent, model.DeliveryRetrying, model.DeliveryFailed,
		model.DeliveryDropped, model.DeliveryBlocked:
		return true
	}
	return false
}

func (s *Server) handleListOutbox(w http.ResponseWriter, r *http.Request) {
	state := r.URL.Query().Get("state")
	switch model.OutboxState(state) {
	case "", model.OutboxPending, model.OutboxSent, model.OutboxFailed, model.OutboxDropped:
	default:
		writeError(w, http.StatusBadRequest, "unknown state")
		return
	}
	items, err := s.d.Store.ListOutbox(r.Context(), tenantOf(r), state, queryInt(r, "limit", 100))
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"outbox": items})
}

// ---------------------------------------------------------------------------
// Channels
// ---------------------------------------------------------------------------

type channelRequest struct {
	Name    string              `json:"name"`
	Kind    string              `json:"kind"`
	Enabled *bool               `json:"enabled"`
	Config  model.ChannelConfig `json:"config"`
	// Secret is write-only. An empty string means "keep what is stored", which is what
	// lets an operator edit a recipient list without re-typing a webhook URL they
	// cannot read back.
	Secret string `json:"secret"`
}

func (s *Server) handleSaveChannel(w http.ResponseWriter, r *http.Request) {
	var req channelRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "malformed request: "+err.Error())
		return
	}

	var id int64
	if idStr := chi.URLParam(r, "id"); idStr != "" {
		parsed, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid channel id")
			return
		}
		id = parsed
	}

	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" {
		writeError(w, http.StatusBadRequest, "a channel needs a name")
		return
	}
	kind := model.ChannelKind(strings.TrimSpace(req.Kind))
	if !kind.Valid() {
		writeError(w, http.StatusBadRequest,
			fmt.Sprintf("%q is not a channel kind this build can deliver to", req.Kind))
		return
	}

	ch := model.Channel{
		ID: id, TenantID: tenantOf(r), Name: req.Name, Kind: kind,
		Enabled: true, Config: normaliseChannelConfig(kind, req.Config),
		CreatedBy: actorOf(r),
	}
	if req.Enabled != nil {
		ch.Enabled = *req.Enabled
	}

	// The secret in play is the new one if given, otherwise the stored one. Validation
	// has to see a real secret or it would pass a Slack channel with no URL, and the
	// first anybody would know is a delivery that never arrived.
	secret := req.Secret
	if secret == "" && id != 0 {
		existing, err := s.d.Store.OpenChannelSecret(r.Context(), tenantOf(r), id, s.d.Vault)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusBadGateway,
				"the stored credential for this channel could not be opened: "+err.Error())
			return
		}
		secret = existing
	}

	ch.Endpoint = describeEndpoint(kind, ch.Config, secret)

	// Validated with the same sender that will later deliver. A form that accepts a
	// configuration the dispatcher then refuses is worse than no validation, because
	// the refusal arrives during an incident instead of during setup.
	target := notify.Target{
		ID: id, Name: ch.Name, Kind: kind, Config: ch.Config, Secret: secret,
	}
	var err error
	if s.d.Notify != nil {
		if sender, ok := s.d.Notify.SenderFor(kind); ok {
			err = sender.Validate(r.Context(), target)
		}
	} else {
		// Which addresses are allowed is known to the servers that deliver, and a test
		// message says it. Everything else is as wrong here as it is there.
		err = notify.CheckChannel(r.Context(), target)
	}
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	saved, err := s.d.Store.SaveChannel(r.Context(), ch, req.Secret, s.d.Vault)
	if err != nil {
		// writeStoreError already maps a unique violation to a conflict, so a duplicate
		// name is reported as one without this handler needing to know the SQLSTATE.
		writeStoreError(w, err)
		return
	}

	detail := map[string]any{
		"name": saved.Name, "kind": string(saved.Kind),
		"enabled": saved.Enabled, "endpoint": saved.Endpoint,
	}
	if req.Secret != "" {
		// The fingerprint, never the value. It is here so that the trail can later
		// answer "was the key rotated that night", which a boolean could not.
		detail["secret_rotated"] = true
		detail["secret_fingerprint"] = saved.SecretFP
		if saved.Kind == model.ChannelPagerDuty {
			// Worth its own line in the trail, because of the contract: PagerDuty drops
			// a resolve whose routing key differs from the trigger's, so a rotation
			// while incidents are open leaves those open for ever.
			detail["warning"] = "rotating a PagerDuty routing key strands any incident " +
				"opened with the previous key, because a resolve must carry the key that triggered it"
		}
	}
	_ = s.d.Store.Audit(r.Context(), store.AuditEntry{
		TenantID: tenantOf(r), Actor: actorOf(r), Action: model.AuditNotifyChannelSave,
		ObjectKind: "notify_channel", ObjectID: strconv.FormatInt(saved.ID, 10),
		SourceIP: clientIP(r), Detail: detail,
	})
	writeJSON(w, http.StatusOK, saved)
}

// normaliseChannelConfig drops the fields that do not belong to the chosen kind.
//
// Not cosmetic. Without it, a channel switched from email to webhook keeps a recipient
// list that the page then shows beside a URL, and the operator reading it cannot tell
// which of the two the product will actually use. Storing only what the kind uses means
// the stored row and the screen agree.
func normaliseChannelConfig(kind model.ChannelKind, c model.ChannelConfig) model.ChannelConfig {
	out := model.ChannelConfig{}
	switch kind {
	case model.ChannelWebhook:
		out.URL = strings.TrimSpace(c.URL)
		out.Method = strings.ToUpper(strings.TrimSpace(c.Method))
		out.Headers = c.Headers
		out.AuthHeader = strings.TrimSpace(c.AuthHeader)
	case model.ChannelSlack:
		out.SlackChannel = strings.TrimSpace(c.SlackChannel)
		out.Username = strings.TrimSpace(c.Username)
		out.IconEmoji = strings.TrimSpace(c.IconEmoji)
	case model.ChannelEmail:
		out.SMTPHost = strings.TrimSpace(c.SMTPHost)
		out.SMTPPort = c.SMTPPort
		if out.SMTPPort == 0 {
			out.SMTPPort = 587
		}
		out.SMTPUser = strings.TrimSpace(c.SMTPUser)
		out.From = strings.TrimSpace(c.From)
		for _, to := range c.To {
			if t := strings.TrimSpace(to); t != "" {
				out.To = append(out.To, t)
			}
		}
		out.TLSMode = strings.TrimSpace(c.TLSMode)
		if out.TLSMode == "" {
			out.TLSMode = "starttls"
		}
	case model.ChannelPagerDuty:
		out.PagerDutyURL = strings.TrimSpace(c.PagerDutyURL)
	}
	return out
}

// describeEndpoint renders the display string shown on every screen.
//
// It names where a notification goes without disclosing what authorises it. For Slack
// and PagerDuty the secret IS the address, so the host is shown with the credential's
// high-entropy tail replaced -- enough to tell two channels apart, not enough to post.
func describeEndpoint(kind model.ChannelKind, c model.ChannelConfig, secret string) string {
	switch kind {
	case model.ChannelWebhook:
		return c.URL
	case model.ChannelSlack:
		if secret == "" {
			return "no webhook URL configured"
		}
		return summariseSecretURL(secret)
	case model.ChannelEmail:
		if c.SMTPHost == "" {
			return ""
		}
		to := strings.Join(c.To, ", ")
		if len(to) > 60 {
			to = fmt.Sprintf("%d recipients", len(c.To))
		}
		return fmt.Sprintf("%s:%d → %s", c.SMTPHost, c.SMTPPort, to)
	case model.ChannelPagerDuty:
		u := c.PagerDutyURL
		if u == "" {
			u = "events.pagerduty.com"
		}
		return u
	}
	return ""
}

// summariseSecretURL renders a credential-bearing URL as its host plus an elided path.
func summariseSecretURL(raw string) string {
	raw = strings.TrimPrefix(strings.TrimPrefix(raw, "https://"), "http://")
	host, path, found := strings.Cut(raw, "/")
	if !found {
		return host
	}
	parts := strings.Split(path, "/")
	if len(parts) <= 1 {
		return host + "/…"
	}
	// Keep the first path element, which is structural ("services"), and elide the
	// rest, which is the credential.
	return host + "/" + parts[0] + "/…"
}

func (s *Server) handleDeleteChannel(w http.ResponseWriter, r *http.Request) {
	id, err := pathInt64(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid channel id")
		return
	}
	ch, err := s.d.Store.GetChannel(r.Context(), tenantOf(r), id)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	if err := s.d.Store.DeleteChannel(r.Context(), tenantOf(r), id); err != nil {
		writeStoreError(w, err)
		return
	}
	_ = s.d.Store.Audit(r.Context(), store.AuditEntry{
		TenantID: tenantOf(r), Actor: actorOf(r), Action: model.AuditNotifyChannelDelete,
		ObjectKind: "notify_channel", ObjectID: strconv.FormatInt(id, 10),
		SourceIP: clientIP(r),
		Detail: map[string]any{
			"name": ch.Name, "kind": string(ch.Kind), "endpoint": ch.Endpoint,
			// Said plainly in the trail because the cascade is not obvious from the
			// gesture: deleting a channel deletes the routes that fed it.
			"also_removed": "every route that delivered to this channel, and anything still queued for it",
		},
	})
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

// ---------------------------------------------------------------------------
// Test
// ---------------------------------------------------------------------------

// handleTestChannel queues a clearly-labelled test message.
//
// It goes through the outbox rather than sending inline. A test that took a shortcut
// would prove the endpoint reachable and nothing else: not that the dispatcher can
// claim the row, not that the stored credential opens, not that the guard permits the
// address. The point of the button is to find all of that out before an incident.
func (s *Server) handleTestChannel(w http.ResponseWriter, r *http.Request) {
	id, err := pathInt64(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid channel id")
		return
	}
	if s.d.Enqueuer == nil || !s.servers(r).do(model.WorkNotify) {
		writeError(w, http.StatusServiceUnavailable,
			"no running server delivers notifications, so a test would be queued and not sent. "+
				"Set notify.enabled on at least one")
		return
	}
	ch, err := s.d.Store.GetChannel(r.Context(), tenantOf(r), id)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	if !ch.Enabled {
		writeError(w, http.StatusConflict,
			"this channel is disabled, so a test would be queued and then dropped")
		return
	}

	// A plain rate limit on a button that posts into somebody's chat room. Without it,
	// a held-down key is a flood in a room this product does not own, and the room's
	// owner cannot tell it from an incident.
	recent, err := s.d.Store.RecentTestFor(r.Context(), tenantOf(r), id, 30*time.Second)
	if err == nil && recent {
		writeError(w, http.StatusTooManyRequests,
			"a test was sent to this channel in the last 30 seconds; wait before sending another")
		return
	}

	outboxID, err := s.d.Enqueuer.EnqueueTest(r.Context(), tenantOf(r), id, actorOf(r))
	if err != nil {
		writeStoreError(w, err)
		return
	}
	_ = s.d.Store.Audit(r.Context(), store.AuditEntry{
		TenantID: tenantOf(r), Actor: actorOf(r), Action: model.AuditNotifyTest,
		ObjectKind: "notify_channel", ObjectID: strconv.FormatInt(id, 10),
		SourceIP: clientIP(r),
		Detail:   map[string]any{"channel": ch.Name, "kind": string(ch.Kind)},
	})
	writeJSON(w, http.StatusAccepted, map[string]any{
		"status":    "queued",
		"outbox_id": outboxID,
		// Said rather than implied: the operator is about to watch the delivery log,
		// and needs to know roughly how long before absence means failure.
		"note": "queued for delivery; the result appears in this channel's recent attempts within a few seconds",
	})
}

// ---------------------------------------------------------------------------
// Routes
// ---------------------------------------------------------------------------

type routeRequest struct {
	ChannelID         int64          `json:"channel_id"`
	Name              string         `json:"name"`
	Enabled           *bool          `json:"enabled"`
	MinSeverity       string         `json:"min_severity"`
	Selector          model.Selector `json:"selector"`
	OnFire            *bool          `json:"on_fire"`
	OnResolve         *bool          `json:"on_resolve"`
	OnAck             *bool          `json:"on_ack"`
	OnIncident        *bool          `json:"on_incident"`
	IncludeSuppressed *bool          `json:"include_suppressed"`
	GroupWindowSec    *int           `json:"group_window_sec"`
	MaxPerMessage     *int           `json:"max_per_message"`
}

func (s *Server) handleSaveNotifyRoute(w http.ResponseWriter, r *http.Request) {
	var req routeRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "malformed request: "+err.Error())
		return
	}

	var id int64
	if idStr := chi.URLParam(r, "id"); idStr != "" {
		parsed, err := strconv.ParseInt(idStr, 10, 64)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid route id")
			return
		}
		id = parsed
	}

	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" {
		writeError(w, http.StatusBadRequest, "a route needs a name")
		return
	}
	if req.ChannelID == 0 {
		writeError(w, http.StatusBadRequest, "a route needs a channel to deliver to")
		return
	}
	ch, err := s.d.Store.GetChannel(r.Context(), tenantOf(r), req.ChannelID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusBadRequest, "that channel does not exist")
			return
		}
		writeStoreError(w, err)
		return
	}

	sev := model.Severity(strings.TrimSpace(req.MinSeverity))
	if sev == "" {
		sev = model.SevWarning
	}
	if sev.Rank() == 0 {
		writeError(w, http.StatusBadRequest,
			fmt.Sprintf("%q is not a severity", req.MinSeverity))
		return
	}

	route := model.NotifyRoute{
		ID: id, TenantID: tenantOf(r), ChannelID: req.ChannelID, Name: req.Name,
		Enabled: true, MinSeverity: sev, Selector: req.Selector,
		OnFire: true, OnResolve: true, OnAck: false, OnIncident: true,
		GroupWindow: 60 * time.Second, MaxPerMessage: 20,
		CreatedBy: actorOf(r),
	}
	// A paging channel's defaults differ because the medium does. See
	// model.ChannelKind.Paging.
	if ch.Kind.Paging() {
		route.GroupWindow = 0
		route.MaxPerMessage = 1
		route.OnAck = true
	}

	applyBool(&route.Enabled, req.Enabled)
	applyBool(&route.OnFire, req.OnFire)
	applyBool(&route.OnResolve, req.OnResolve)
	applyBool(&route.OnAck, req.OnAck)
	applyBool(&route.OnIncident, req.OnIncident)
	applyBool(&route.IncludeSuppressed, req.IncludeSuppressed)
	if req.GroupWindowSec != nil {
		if *req.GroupWindowSec < 0 || *req.GroupWindowSec > 3600 {
			writeError(w, http.StatusBadRequest,
				"the grouping window must be between 0 and 3600 seconds")
			return
		}
		route.GroupWindow = time.Duration(*req.GroupWindowSec) * time.Second
	}
	if req.MaxPerMessage != nil {
		if *req.MaxPerMessage < 1 || *req.MaxPerMessage > 200 {
			writeError(w, http.StatusBadRequest,
				"the per-message ceiling must be between 1 and 200")
			return
		}
		route.MaxPerMessage = *req.MaxPerMessage
	}

	if !route.OnFire && !route.OnResolve && !route.OnAck && !route.OnIncident {
		// A route that asks for nothing is almost always a mistake, and it is one the
		// page cannot show: it looks enabled and delivers silence. Refusing it names
		// the problem at the only moment the operator is looking.
		writeError(w, http.StatusBadRequest,
			"this route would deliver nothing: choose at least one of fires, resolves, "+
				"acknowledgements or incidents, or disable the route instead")
		return
	}

	saved, err := s.d.Store.SaveRoute(r.Context(), route)
	if err != nil {
		writeStoreError(w, err)
		return
	}

	detail := map[string]any{
		"name": saved.Name, "channel": ch.Name, "enabled": saved.Enabled,
		"min_severity": string(saved.MinSeverity),
		"on_fire":      saved.OnFire, "on_resolve": saved.OnResolve,
		"on_incident": saved.OnIncident,
		"scope":       describeSelector(saved.Selector),
	}
	if saved.IncludeSuppressed {
		// Recorded loudly. This is the one setting that can restore the whole volume
		// the suppression engine removed, and the trail should be able to explain a
		// night that got noisy.
		detail["include_suppressed"] = true
	}
	_ = s.d.Store.Audit(r.Context(), store.AuditEntry{
		TenantID: tenantOf(r), Actor: actorOf(r), Action: model.AuditNotifyRouteSave,
		ObjectKind: "notify_route", ObjectID: strconv.FormatInt(saved.ID, 10),
		SourceIP: clientIP(r), Detail: detail,
	})
	writeJSON(w, http.StatusOK, saved)
}

func applyBool(dst *bool, src *bool) {
	if src != nil {
		*dst = *src
	}
}

// describeSelector renders a route's scope for the audit trail in words.
func describeSelector(sel model.Selector) string {
	if sel.IsEmpty() {
		return "the whole estate"
	}
	var parts []string
	if n := len(sel.DeviceIDs); n > 0 {
		parts = append(parts, countOf(n, "named device"))
	}
	if n := len(sel.SiteIDs); n > 0 {
		parts = append(parts, countOf(n, "site"))
	}
	if n := len(sel.Platforms); n > 0 {
		parts = append(parts, "platforms "+strings.Join(sel.Platforms, ", "))
	}
	if n := len(sel.Roles); n > 0 {
		roles := make([]string, 0, n)
		for _, role := range sel.Roles {
			roles = append(roles, string(role))
		}
		parts = append(parts, "roles "+strings.Join(roles, ", "))
	}
	if n := len(sel.Labels); n > 0 {
		parts = append(parts, countOf(n, "label"))
	}
	return strings.Join(parts, "; ")
}

func countOf(n int, what string) string {
	if n != 1 {
		what += "s"
	}
	return fmt.Sprintf("%d %s", n, what)
}

func (s *Server) handleDeleteNotifyRoute(w http.ResponseWriter, r *http.Request) {
	id, err := pathInt64(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid route id")
		return
	}
	route, err := s.d.Store.GetRoute(r.Context(), tenantOf(r), id)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	if err := s.d.Store.DeleteRoute(r.Context(), tenantOf(r), id); err != nil {
		writeStoreError(w, err)
		return
	}
	_ = s.d.Store.Audit(r.Context(), store.AuditEntry{
		TenantID: tenantOf(r), Actor: actorOf(r), Action: model.AuditNotifyRouteDelete,
		ObjectKind: "notify_route", ObjectID: strconv.FormatInt(id, 10),
		SourceIP: clientIP(r),
		Detail: map[string]any{
			"name": route.Name, "channel": route.ChannelName,
			"min_severity": string(route.MinSeverity),
			"scope":        describeSelector(route.Selector),
		},
	})
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}
