package api

import (
	"net/http"
	"strings"
	"time"

	"github.com/pratapdalai/vantage-nms/internal/auth"
	"github.com/pratapdalai/vantage-nms/internal/model"
	"github.com/pratapdalai/vantage-nms/internal/store"
)

const sessionCookie = "vantage_session"

type loginRequest struct {
	Email    string `json:"email"`
	Password string `json:"password"`
}

type loginResponse struct {
	Token     string    `json:"token"`
	ExpiresAt time.Time `json:"expires_at"`
	User      userView  `json:"user"`
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req loginRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "malformed request body")
		return
	}
	req.Email = strings.TrimSpace(req.Email)
	if req.Email == "" || req.Password == "" {
		writeError(w, http.StatusBadRequest, "email and password are required")
		return
	}

	tenantID, err := s.d.Store.DefaultTenantID(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "no tenant configured")
		return
	}

	user, err := s.d.Store.GetUserByEmail(r.Context(), tenantID, req.Email)
	if err != nil || user.Disabled || user.PasswordHash() == "" ||
		!auth.VerifyPassword(req.Password, user.PasswordHash()) {
		// One message and one status for every failure mode, so the endpoint cannot
		// be used to discover which accounts exist.
		_ = s.d.Store.Audit(r.Context(), store.AuditEntry{
			TenantID: tenantID,
			Actor:    req.Email,
			Action:   model.AuditLoginFailed,
			SourceIP: clientIP(r),
		})
		writeError(w, http.StatusUnauthorized, auth.ErrInvalidCredentials.Error())
		return
	}

	token, expires, err := s.d.Signer.Issue(user.ID, user.TenantID, user.Email, string(user.Role), user.SessionsVersion)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "cannot issue session")
		return
	}
	_ = s.d.Store.TouchLogin(r.Context(), user.ID)
	_ = s.d.Store.Audit(r.Context(), store.AuditEntry{
		TenantID: tenantID,
		Actor:    user.Email,
		Action:   model.AuditLogin,
		SourceIP: clientIP(r),
	})

	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookie,
		Value:    token,
		Path:     "/",
		Expires:  expires,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		// Secure is set when the request arrived over TLS. Forcing it unconditionally
		// would break the http://localhost:8080 first-run experience.
		Secure: r.TLS != nil,
	})

	writeJSON(w, http.StatusOK, loginResponse{
		Token:     token,
		ExpiresAt: expires,
		User:      viewOf(user),
	})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookie, Value: "", Path: "/",
		Expires: time.Unix(0, 0), MaxAge: -1, HttpOnly: true,
	})
	writeJSON(w, http.StatusOK, map[string]string{"status": "signed out"})
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	c := claimsFrom(r.Context())
	if c == nil {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	// Read from the account, not from the token. The role there can be twelve hours
	// stale, and the display name was never in it -- so the UI greeted everyone by
	// their email address and had no way to show a demotion until the next sign-in.
	me, err := s.d.Store.GetTenantUser(r.Context(), c.TenantID, c.UserID)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, viewOf(me))
}

func clientIP(r *http.Request) string {
	if ip := r.Header.Get("X-Real-IP"); ip != "" {
		return ip
	}
	host, _, found := strings.Cut(r.RemoteAddr, ":")
	if !found {
		return r.RemoteAddr
	}
	return host
}
