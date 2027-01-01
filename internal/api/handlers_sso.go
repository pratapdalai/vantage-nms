package api

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/pratapdalai/vantage-nms/internal/auth"
	"github.com/pratapdalai/vantage-nms/internal/model"
	"github.com/pratapdalai/vantage-nms/internal/sso"
	"github.com/pratapdalai/vantage-nms/internal/store"
)

// Signing in through an identity provider.
//
// The two routes under /auth/sso are the only ones that a browser goes to and not the UI, so
// they answer with redirects. Somebody who is not let in lands on the sign-in page with a
// code for why. The page has the words for it, and nothing the provider said is shown there:
// an address with any text in it would otherwise put that text on this product's own
// sign-in page. What exactly happened is in the audit trail and the log.

const ssoCookiePrefix = "vantage_sso_"

// ssoCookie is the name and the path of the cookie that ties the way back from the provider to
// the browser that set out. Over HTTPS a browser takes the first name only from this host
// itself. Somebody who has another name under the same domain could otherwise plant the cookie
// of a sign-in of their own, and have somebody work in the wrong account without noticing.
// Browsers insist on that path with it.
func ssoCookie(state string, secure bool) (name, path string) {
	if secure {
		return "__Host-" + ssoCookiePrefix + state[:8], "/"
	}
	return ssoCookiePrefix + state[:8], "/api/v1/auth/sso/"
}

func ssoCallbackPath(key string) string { return "/api/v1/auth/sso/" + key + "/callback" }

// setSession signs a browser in. Forcing Secure unconditionally would break the
// http://localhost:8080 first-run experience, so it depends on how the browser came.
func (s *Server) setSession(w http.ResponseWriter, r *http.Request, publicURL, token string, expires time.Time) {
	name, other := sessionCookie, secureSessionCookie
	secure := isHTTPS(r, publicURL)
	if secure {
		name, other = other, name
	}
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    token,
		Path:     "/",
		Expires:  expires,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   secure,
	})
	// Or a session from before could still be the one that is read.
	clearCookie(w, other, !secure)
}

// handleAuthMethods tells the sign-in page what to offer. Anybody can read it, so it has the
// providers' names and nothing about how they are set up.
func (s *Server) handleAuthMethods(w http.ResponseWriter, r *http.Request) {
	tenantID, err := s.d.Store.DefaultTenantID(r.Context())
	if err != nil {
		writeStoreError(w, err)
		return
	}
	set, err := s.d.Store.GetAuthSettings(r.Context(), tenantID)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	type button struct {
		Key  string `json:"key"`
		Name string `json:"name"`
	}
	buttons := []button{}
	if s.d.SSO != nil && set.PublicURL != "" {
		ps, err := s.d.Store.ListSSOProviders(r.Context(), tenantID)
		if err != nil {
			writeStoreError(w, err)
			return
		}
		for _, p := range ps {
			if p.Enabled {
				buttons = append(buttons, button{p.Key, p.Name})
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"providers": buttons, "require_sso": set.RequireSSO,
	})
}

func ssoFailed(w http.ResponseWriter, r *http.Request, code string) {
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, "/?sso_error="+code, http.StatusFound)
}

// ssoContext finds the provider that a request is about, and the settings.
func (s *Server) ssoContext(r *http.Request) (int64, model.SSOProvider, model.AuthSettings, error) {
	var p model.SSOProvider
	var set model.AuthSettings
	tenantID, err := s.d.Store.DefaultTenantID(r.Context())
	if err != nil {
		return 0, p, set, err
	}
	if set, err = s.d.Store.GetAuthSettings(r.Context(), tenantID); err != nil {
		return tenantID, p, set, err
	}
	p, err = s.d.Store.GetSSOProviderByKey(r.Context(), tenantID, chi.URLParam(r, "key"))
	if err == nil && (!p.Enabled || set.PublicURL == "" || s.d.SSO == nil) {
		err = store.ErrNotFound
	}
	return tenantID, p, set, err
}

func (s *Server) handleSSOStart(w http.ResponseWriter, r *http.Request) {
	_, p, set, err := s.ssoContext(r)
	if err != nil {
		if !errors.Is(err, store.ErrNotFound) {
			s.d.Log.Error("cannot start a sign-in", "error", err)
		}
		ssoFailed(w, r, "unavailable")
		return
	}

	// The provider sends people back to the public address, and only the cookies of that
	// address come along. Somebody who began on another one, a node's own for example, goes
	// there first. Once only: a proxy that passes on another name than it was asked for would
	// otherwise send them round for ever.
	//
	// So does somebody of whom it is not known that they came over HTTPS where the public
	// address is one of that. At http:// on the same host a browser would not keep the cookie
	// below, and they would come back from the provider to be told that they had taken too long.
	if (!atPublicURL(r, set.PublicURL) || (strings.HasPrefix(set.PublicURL, "https://") && !saidHTTPS(r))) && r.URL.Query().Get("moved") == "" {
		q := url.Values{"moved": {"1"}, "return": {sso.SafeReturn(r.URL.Query().Get("return"))}}
		w.Header().Set("Cache-Control", "no-store")
		http.Redirect(w, r, set.PublicURL+"/api/v1/auth/sso/"+p.Key+"/start?"+q.Encode(), http.StatusFound)
		return
	}

	f := sso.NewFlow(p.ID, r.URL.Query().Get("return"))
	to, err := s.d.SSO.AuthURL(r.Context(), p, set.PublicURL+ssoCallbackPath(p.Key), f)
	if err != nil {
		s.d.Log.Warn("cannot send somebody to the identity provider", "provider", p.Name, "error", err)
		ssoFailed(w, r, "unavailable")
		return
	}
	secure := isHTTPS(r, set.PublicURL)
	// One for each sign-in, so that beginning a second in another tab does not spoil the first.
	name, path := ssoCookie(f.State, secure)
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    f.Seal(s.d.Signer.Derive("single sign-on flow")),
		Path:     path,
		MaxAge:   int(sso.FlowTTL.Seconds()),
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   secure,
	})
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, to, http.StatusFound)
}

func (s *Server) handleSSOCallback(w http.ResponseWriter, r *http.Request) {
	tenantID, p, set, err := s.ssoContext(r)
	if err != nil {
		if !errors.Is(err, store.ErrNotFound) {
			s.d.Log.Error("cannot finish a sign-in", "error", err)
		}
		ssoFailed(w, r, "unavailable")
		return
	}
	q := r.URL.Query()
	state := q.Get("state")
	if len(state) < 8 {
		ssoFailed(w, r, "expired")
		return
	}
	secure := isHTTPS(r, set.PublicURL)
	name, path := ssoCookie(state, secure)
	var sealed string
	if c, err := r.Cookie(name); err == nil {
		sealed = c.Value
	}
	f, err := sso.OpenFlow(s.d.Signer.Derive("single sign-on flow"), sealed, state)
	if err != nil || f.ProviderID != p.ID {
		// Nothing is recorded: anybody can send a browser here with a made-up state.
		ssoFailed(w, r, "expired")
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name: name, Path: path, MaxAge: -1, HttpOnly: true, Secure: secure,
	})

	refuse := func(code, actor, why string, more map[string]any) {
		detail := map[string]any{"method": auth.MethodSSO, "provider": p.Name, "reason": why}
		for k, v := range more {
			detail[k] = v
		}
		if actor == "" {
			actor = "unknown"
		}
		s.d.Log.Warn("single sign-on refused", "provider", p.Name, "who", actor, "reason", why)
		// Anybody can get as far as this, as often as they like.
		ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 10*time.Second)
		defer cancel()
		if err := s.d.Store.SSOFailed(ctx, tenantID, clientOf(r).Addr, store.AuditEntry{
			TenantID: tenantID, Actor: actor, Action: model.AuditLoginFailed,
			SourceIP: clientIP(r), Detail: detail,
		}); err != nil {
			s.d.Log.Error("cannot record a refused sign-in", "who", actor, "error", err)
		}
		ssoFailed(w, r, code)
	}

	// Where the provider names itself, it has to be the one the person was sent to. One that
	// does not is accepted even if its description says that it will: Keycloak can be told not
	// to and goes on saying so. The callback address belongs to one provider as it is.
	if iss := q.Get("iss"); iss != "" && iss != p.Issuer {
		refuse("failed", "", "the answer came from another provider: "+sso.Printable(iss, 200), nil)
		return
	}
	if e := q.Get("error"); e != "" {
		why := "the provider said " + sso.Printable(e, 80)
		if d := q.Get("error_description"); d != "" {
			why += ": " + sso.Printable(d, 300)
		}
		refuse("refused", "", why, nil)
		return
	}

	secret, err := s.d.Store.SSOProviderSecret(r.Context(), tenantID, p.ID, s.d.Vault)
	if err != nil {
		refuse("failed", "", "the client secret cannot be read: "+err.Error(), nil)
		return
	}
	who, err := s.d.SSO.SignIn(r.Context(), p, secret, set.PublicURL+ssoCallbackPath(p.Key), q.Get("code"), f)
	if err != nil {
		refuse("failed", "", err.Error(), nil)
		return
	}
	// The groups are what an administrator needs in order to put right what became of somebody
	// here, and what they cannot see anywhere else.
	groups := []string{}
	for _, g := range who.Groups[:min(30, len(who.Groups))] {
		groups = append(groups, sso.Printable(g, 100))
	}

	res, err := s.d.Store.SignInSSO(r.Context(), p, who)
	if err != nil {
		codes := []struct {
			err  error
			code string
		}{
			{store.ErrSSODisabledAccount, "disabled"}, {store.ErrSSONoRole, "no_role"},
			{store.ErrSSONoAddress, "address"}, {store.ErrSSOAddressUnproven, "address"},
			{store.ErrSSODomain, "domain"}, {store.ErrSSOBreakGlass, "taken"},
			{store.ErrSSOTaken, "taken"}, {store.ErrSSONoAccount, "no_account"},
			{store.ErrNotFound, "unavailable"}, {store.ErrSSOChanged, "expired"},
			{store.ErrSSOOnlyAdmin, "only_admin"},
		}
		code := "failed"
		if who.GroupsErr != nil && errors.Is(err, who.GroupsErr) {
			code = "groups"
		}
		if errors.Is(err, store.ErrSSOUndecided) {
			codes, code = nil, "undecided"
		}
		for _, c := range codes {
			if errors.Is(err, c.err) {
				code = c.code
				break
			}
		}
		refuse(code, sso.Printable(who.Email, 320), err.Error(), map[string]any{
			"groups": groups, "groups_total": len(who.Groups), "groups_claim": p.GroupsClaim,
		})
		return
	}

	u := res.User
	var token string
	var expires time.Time
	if res.Repair != nil {
		token, expires, err = s.d.Signer.IssueRepair(auth.Repair{
			ProviderID: p.ID, Why: sso.Printable(res.Repair.Error(), 300), Groups: forACookie(groups),
		}, u.ID, u.TenantID, u.Email, string(u.Role), u.SessionsVersion)
	} else {
		token, expires, err = s.d.Signer.IssueUntil(time.Now().Add(time.Duration(p.SessionHours)*time.Hour),
			auth.MethodSSO, u.ID, u.TenantID, u.Email, string(u.Role), u.SessionsVersion)
	}
	if err != nil {
		refuse("failed", u.Email, "a session could not be issued", nil)
		return
	}

	record := func(action string, detail map[string]any) {
		detail["provider"] = p.Name
		s.auditSignIn(r, store.AuditEntry{
			TenantID: tenantID, Actor: u.Email, Action: action, ObjectKind: "user",
			ObjectID: strconv.FormatInt(u.ID, 10), SourceIP: clientIP(r), Detail: detail,
		})
	}
	switch {
	case res.Created:
		record(model.AuditUserCreate, map[string]any{"email": u.Email, "role": string(u.Role)})
	case res.Linked:
		record(model.AuditUserSSOLink, map[string]any{"email": u.Email})
	}
	if res.PreviousRole != "" {
		record(model.AuditUserUpdate, map[string]any{
			"email": u.Email, "role": string(u.Role), "previous_role": string(res.PreviousRole),
			"reason": "the groups at the identity provider",
		})
	}
	detail := map[string]any{"method": auth.MethodSSO}
	if res.Repair != nil {
		why := res.Repair.Error()
		detail["repair_only"] = "by the settings of the identity provider this person would not be an administrator " +
			"here. There is no other one who can surely sign in, so they were let in, but only to correct those settings"
		detail["reason"], detail["groups_claim"] = why, p.GroupsClaim
		detail["groups"], detail["groups_total"] = groups, len(who.Groups)
		s.d.Log.Warn("an administrator whom the settings of the identity provider shut out was let in to correct them, and for nothing else",
			"who", u.Email, "provider", p.Name, "reason", why, "groups_claim", p.GroupsClaim,
			"fix", "check the claim with the groups, which groups are mapped to the administrator role, and the allowed "+
				"mail domains; if this person was removed on purpose, disable their account under Accounts, and look in the "+
				"audit log for what they have changed about the provider")
	}
	record(model.AuditLogin, detail)

	s.setSession(w, r, set.PublicURL, token, expires)
	w.Header().Set("Cache-Control", "no-store")
	to := f.Return
	if res.Repair != nil {
		to = "/sign-on" // The only page there is for them.
	}
	http.Redirect(w, r, to, http.StatusFound)
}

// forACookie is as many groups as fit into one beside everything else.
func forACookie(groups []string) []string {
	size := 0
	for i, g := range groups {
		if size += len(g) + 3; size > 1000 {
			return groups[:i]
		}
	}
	return groups
}

// --- Correcting it ------------------------------------------------------------

// repairMay is everything that somebody may do who was let in only to correct the settings of a
// provider, because by them they would not be an administrator. See store.SignInSSO. What is not
// in this list is refused, so a new route is, until somebody puts it here.
//
// It may well be somebody whom the provider has rightly removed. So there is nothing here about
// accounts, passwords and other providers, and nothing about the network.
var repairMay = map[string]bool{
	"GET /api/v1/auth/me":            true,
	"POST /api/v1/auth/logout":       true,
	"GET /api/v1/sso":                true, // of that provider only: handleListSSO
	"PUT /api/v1/sso/providers/{id}": true, // that one, and not all of it: handleSaveSSO
}

const onlyRepair = "You were let in only to correct the settings of the identity provider, because by them you would " +
	"not be an administrator here. Correct them on the page Single sign-on, then sign out and sign in again."

// limitRepair refuses what a session may not do that was only given to correct a provider. It
// ends such a session once another administrator can do that.
func (s *Server) limitRepair(w http.ResponseWriter, r *http.Request, c *auth.Claims) (goOn bool) {
	needed, err := s.d.Store.RepairNeeded(r.Context(), c.Repair.ProviderID, c.UserID)
	switch route := chi.RouteContext(r.Context()).RoutePattern(); {
	case err != nil:
		s.d.Log.Error("cannot check a session that is only for correcting a provider", "who", c.Email, "error", err)
		writeError(w, http.StatusServiceUnavailable, "cannot verify this session")
	case !needed:
		writeError(w, http.StatusUnauthorized,
			"this session was only for correcting the identity provider, and it has ended: there is an administrator again who can sign in")
	case !repairMay[r.Method+" "+route]:
		writeJSON(w, http.StatusForbidden, errorBody{Error: onlyRepair, Code: "repair_only"})
	default:
		return true
	}
	return false
}

// repairOf is what a request's session may correct, nil for one that is not limited to that.
func repairOf(r *http.Request) *auth.Repair {
	if c := claimsFrom(r.Context()); c != nil {
		return c.Repair
	}
	return nil
}

// --- Setting it up ------------------------------------------------------------

type ssoProviderRequest struct {
	Key            string            `json:"key"`
	Name           string            `json:"name"`
	Issuer         string            `json:"issuer"`
	ClientID       string            `json:"client_id"`
	ClientSecret   *string           `json:"client_secret"`
	Enabled        bool              `json:"enabled"`
	Scopes         []string          `json:"scopes"`
	EmailClaim     string            `json:"email_claim"`
	GroupsClaim    string            `json:"groups_claim"`
	RoleMap        []model.RoleGrant `json:"role_map"`
	DefaultRole    string            `json:"default_role"`
	AllowedDomains []string          `json:"allowed_domains"`
	TrustEmail     bool              `json:"trust_email"`
	CreateAccounts bool              `json:"create_accounts"`
	SessionHours   int               `json:"session_hours"`
}

func (req ssoProviderRequest) provider(r *http.Request) model.SSOProvider {
	p := model.SSOProvider{
		TenantID: tenantOf(r), Key: req.Key, Name: req.Name, Issuer: req.Issuer, ClientID: req.ClientID,
		Enabled: req.Enabled, Scopes: req.Scopes, EmailClaim: req.EmailClaim, GroupsClaim: req.GroupsClaim,
		RoleMap: req.RoleMap, DefaultRole: req.DefaultRole, AllowedDomains: req.AllowedDomains,
		TrustEmail: req.TrustEmail, CreateAccounts: req.CreateAccounts, SessionHours: req.SessionHours,
		UpdatedBy: actorOf(r),
	}
	p.Normalise()
	return p
}

func (s *Server) handleListSSO(w http.ResponseWriter, r *http.Request) {
	ps, err := s.d.Store.ListSSOProviders(r.Context(), tenantOf(r))
	if err != nil {
		writeStoreError(w, err)
		return
	}
	set, err := s.d.Store.GetAuthSettings(r.Context(), tenantOf(r))
	if err != nil {
		writeStoreError(w, err)
		return
	}
	if only := repairOf(r); only != nil {
		ps = slices.DeleteFunc(ps, func(p model.SSOProvider) bool { return p.ID != only.ProviderID })
	}
	shown, err := s.ssoShown(r)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"providers": ps, "settings": set, "available": s.d.SSO != nil,
		// Whether this session shows that single sign-on works, which is what it takes to
		// require it. See handleSaveAuthSettings.
		"signed_in_by_sso": shown,
	})
}

func (s *Server) ssoShown(r *http.Request) (bool, error) {
	c := claimsFrom(r.Context())
	if c == nil || c.Method != auth.MethodSSO {
		return false, nil
	}
	return s.d.Store.SSOShown(r.Context(), c.TenantID, c.UserID)
}

func (s *Server) handleSaveSSO(w http.ResponseWriter, r *http.Request) {
	var req ssoProviderRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "malformed request body")
		return
	}
	p := req.provider(r)
	if req.ClientSecret != nil {
		t := strings.TrimSpace(*req.ClientSecret)
		req.ClientSecret = &t
	}
	var before model.SSOProvider
	if raw := chi.URLParam(r, "id"); raw != "" {
		id, err := strconv.ParseInt(raw, 10, 64)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid provider id")
			return
		}
		if before, err = s.d.Store.GetSSOProvider(r.Context(), tenantOf(r), id); err != nil {
			writeStoreError(w, err)
			return
		}
		p.ID, p.Key = id, before.Key
		// The stored secret is sent to wherever the issuer says. Somebody who may change the
		// one but was never told the other could otherwise have it sent to themselves.
		if before.HasSecret && req.ClientSecret == nil && before.Issuer != p.Issuer {
			writeError(w, http.StatusBadRequest,
				"enter the client secret again: the stored one belongs to the issuer it was saved with")
			return
		}
	}
	only := repairOf(r)
	if only != nil && (before.ID != only.ProviderID || req.ClientSecret != nil || !p.OnlyCorrects(before)) {
		writeJSON(w, http.StatusForbidden, errorBody{Code: "repair_only", Error: "You were let in only to correct the " +
			"groups and roles, the claims, the scopes and the mail domains of the provider you came through. Nothing was saved."})
		return
	}
	if err := p.Validate(); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	saved, err := s.d.Store.SaveSSOProvider(r.Context(), p, req.ClientSecret, s.d.Vault)
	if err != nil {
		writeSSOError(w, err)
		return
	}
	detail := map[string]any{
		"name": saved.Name, "issuer": saved.Issuer, "client_id": saved.ClientID, "enabled": saved.Enabled,
		"role_map": saved.RoleMap, "default_role": saved.DefaultRole, "trust_email": saved.TrustEmail,
		"create_accounts": saved.CreateAccounts, "allowed_domains": saved.AllowedDomains,
		"secret_changed": req.ClientSecret != nil, "groups_claim": saved.GroupsClaim, "email_claim": saved.EmailClaim,
		"scopes": saved.Scopes,
	}
	if only != nil {
		detail["repair_only"] = "changed by somebody whom the settings before would not have let in as an administrator"
		detail["reason"] = only.Why
		s.d.Log.Warn("the settings of an identity provider were changed by somebody who was let in only to correct them",
			"who", actorOf(r), "provider", saved.Name, "role_map", saved.RoleMap, "default_role", saved.DefaultRole)
	}
	if before.Enabled && !saved.Enabled {
		detail["sessions_ended"] = before.People
	}
	_ = s.d.Store.Audit(r.Context(), store.AuditEntry{
		TenantID: tenantOf(r), Actor: actorOf(r), Action: model.AuditSSOProviderSave,
		ObjectKind: "sso_provider", ObjectID: strconv.FormatInt(saved.ID, 10),
		SourceIP: clientIP(r), Detail: detail,
	})
	writeJSON(w, http.StatusOK, map[string]any{"provider": saved})
}

func (s *Server) handleDeleteSSO(w http.ResponseWriter, r *http.Request) {
	id, err := pathInt64(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid provider id")
		return
	}
	p, err := s.d.Store.GetSSOProvider(r.Context(), tenantOf(r), id)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	if err := s.d.Store.DeleteSSOProvider(r.Context(), tenantOf(r), id); err != nil {
		writeSSOError(w, err)
		return
	}
	_ = s.d.Store.Audit(r.Context(), store.AuditEntry{
		TenantID: tenantOf(r), Actor: actorOf(r), Action: model.AuditSSOProviderDelete,
		ObjectKind: "sso_provider", ObjectID: strconv.FormatInt(id, 10), SourceIP: clientIP(r),
		Detail: map[string]any{"name": p.Name, "issuer": p.Issuer, "people": p.People},
	})
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

// handleCheckSSO asks a provider about itself without saving anything.
func (s *Server) handleCheckSSO(w http.ResponseWriter, r *http.Request) {
	var req ssoProviderRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "malformed request body")
		return
	}
	if s.d.SSO == nil {
		writeError(w, http.StatusServiceUnavailable, "single sign-on is not available on this server")
		return
	}
	p := req.provider(r)
	if err := p.Validate(); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	m, notes, err := s.d.SSO.Check(r.Context(), p)
	if err != nil {
		writeError(w, http.StatusBadGateway, sso.Printable(err.Error(), 600))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"issuer": m.Issuer, "authorization_endpoint": m.AuthorizationEndpoint,
		"token_endpoint": m.TokenEndpoint, "notes": notes,
	})
}

func (s *Server) handleSaveAuthSettings(w http.ResponseWriter, r *http.Request) {
	var req struct {
		RequireSSO bool   `json:"require_sso"`
		PublicURL  string `json:"public_url"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "malformed request body")
		return
	}
	addr, err := model.NormalisePublicURL(req.PublicURL)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	before, err := s.d.Store.GetAuthSettings(r.Context(), tenantOf(r))
	if err != nil {
		writeStoreError(w, err)
		return
	}
	// Turning passwords off is only for somebody who has just shown that there is another
	// way in. Everybody else would learn whether it works by being unable to sign in.
	if c := claimsFrom(r.Context()); req.RequireSSO && !before.RequireSSO && (c == nil || c.Method != auth.MethodSSO) {
		writeError(w, http.StatusConflict,
			"sign in through the identity provider first, as an administrator, and turn this on from there: "+
				"that shows it works before passwords stop working")
		return
	}
	set := model.AuthSettings{RequireSSO: req.RequireSSO, PublicURL: addr, UpdatedBy: actorOf(r)}
	if err := s.d.Store.SaveAuthSettings(r.Context(), tenantOf(r), callerID(r), set); err != nil {
		writeSSOError(w, err)
		return
	}
	_ = s.d.Store.Audit(r.Context(), store.AuditEntry{
		TenantID: tenantOf(r), Actor: actorOf(r), Action: model.AuditSSOSettings, SourceIP: clientIP(r),
		Detail: map[string]any{
			"require_sso": set.RequireSSO, "was_required": before.RequireSSO,
			"public_url": set.PublicURL, "previous_url": before.PublicURL,
		},
	})
	writeJSON(w, http.StatusOK, map[string]any{"settings": set})
}

// writeSSOError gives the refusals that are rules their own words.
func writeSSOError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrNoBreakGlass):
		writeError(w, http.StatusConflict,
			"single sign-on needs one administrator with a password who is marked as break-glass, "+
				"for when the provider cannot be reached")
	case errors.Is(err, store.ErrNoProvider):
		writeError(w, http.StatusConflict,
			"single sign-on is required, and that needs at least one provider that is turned on")
	case errors.Is(err, store.ErrNoPublicURL):
		writeError(w, http.StatusConflict,
			"set the address people reach this product at first; the provider sends them back to it")
	case errors.Is(err, store.ErrSSOUnshown):
		writeError(w, http.StatusConflict,
			"sign in through the identity provider once more before turning this on: its settings were changed since you "+
				"did, or would not make you an administrator")
	case errors.Is(err, store.ErrSSOInUse):
		writeError(w, http.StatusConflict,
			"people have signed in through this provider, and it knows them only under its present issuer "+
				"and client ID; add the other one as a new provider")
	case errors.Is(err, store.ErrLastAdmin):
		writeError(w, http.StatusConflict,
			"no administrator could sign in any more after that; give one a password first")
	default:
		writeStoreError(w, err)
	}
}
