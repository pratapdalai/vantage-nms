package api

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/pratapdalai/vantage-nms/internal/auth"
	"github.com/pratapdalai/vantage-nms/internal/clientip"
	"github.com/pratapdalai/vantage-nms/internal/model"
	"github.com/pratapdalai/vantage-nms/internal/store"
)

const (
	sessionCookie = "vantage_session"
	// secureSessionCookie is the same for a browser that came over HTTPS. A name of its own,
	// because cookies do not know about ports: with one name, somebody who has signed in at
	// https://host could not sign in at http://host:8080 as well, since a browser does not let
	// a plain connection replace a Secure cookie. The prefix makes browsers refuse one of that
	// name that anybody but this host set.
	secureSessionCookie = "__Host-vantage_session"
)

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
	// No account can have one like that, and what was tried is written down.
	if len(req.Email) > maxEmailLength || strings.ContainsRune(req.Email, 0) {
		writeError(w, http.StatusBadRequest, "that is not an email address")
		return
	}

	tenantID, err := s.d.Store.DefaultTenantID(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "no tenant configured")
		return
	}

	settings, err := s.d.Store.GetAuthSettings(r.Context(), tenantID)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "cannot sign anybody in at the moment")
		return
	}

	try := store.SignInTry{TenantID: tenantID, Account: req.Email, From: clientOf(r).Addr}
	user, err := s.d.Store.GetUserByEmail(r.Context(), tenantID, req.Email)
	switch {
	case err == nil:
		try.Account = user.Email
	case !errors.Is(err, store.ErrNotFound):
		s.d.Log.Error("cannot look up an account to sign in", "error", err)
		writeError(w, http.StatusServiceUnavailable, "cannot sign anybody in at the moment")
		return
	}
	allowed := err == nil && !user.Disabled && (!settings.RequireSSO || user.BreakGlass)

	// One message and one status for every failure mode, and the same work before it, so
	// that the endpoint cannot be used to discover which accounts exist. For one that does
	// not, the user is empty, and so is the hash.
	p, err := s.checkPassword(r, try, req.Password, user.PasswordHash(), allowed, nil)
	if err != nil {
		s.writePasswordError(w, err)
		return
	}
	p.turn.Done()
	if !p.right {
		msg := auth.ErrInvalidCredentials.Error()
		if settings.RequireSSO {
			// Said to everybody alike, or it would say whose password was right.
			msg += "; people sign in through the identity provider here"
		}
		writeError(w, http.StatusUnauthorized, msg)
		return
	}

	token, expires, err := s.d.Signer.Issue(user.ID, user.TenantID, user.Email, string(user.Role), user.SessionsVersion)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "cannot issue session")
		return
	}
	_ = s.d.Store.TouchLogin(r.Context(), user.ID)
	action := model.AuditLogin
	if settings.RequireSSO {
		// The account that is there for emergencies was used. Either there is one, or
		// somebody has its password who should not.
		action = model.AuditLoginBreakGlass
		s.d.Log.Warn("a break-glass account signed in", "who", user.Email, "from", clientIP(r))
	}
	var detail map[string]any
	if p.failedBefore > 0 {
		// The difference between somebody who mistyped and somebody who guessed it.
		detail = map[string]any{"failed_before": p.failedBefore}
	}
	s.auditSignIn(r, store.AuditEntry{
		TenantID: tenantID,
		Actor:    user.Email,
		Action:   action,
		SourceIP: clientIP(r),
		Detail:   detail,
	})
	s.setSession(w, r, settings.PublicURL, token, expires)

	writeJSON(w, http.StatusOK, loginResponse{
		Token:     token,
		ExpiresAt: expires,
		User:      viewOf(user),
	})
}

// auditSignIn records that somebody got in, whether or not they still wait for the answer: half
// a connection closed at the right moment would otherwise be a way in without a trace.
func (s *Server) auditSignIn(r *http.Request, e store.AuditEntry) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 10*time.Second)
	defer cancel()
	if err := s.d.Store.Audit(ctx, e); err != nil {
		s.d.Log.Error("cannot record a sign-in", "who", e.Actor, "action", e.Action, "error", err)
	}
}

// checkedPassword is the outcome of a try. The turn is still held, so that whoever goes on to
// hash another password does not have to wait again, and has to be given back.
type checkedPassword struct {
	turn         *auth.Turn
	right        bool
	failedBefore int
}

// checkPassword is the only way in which a password that somebody sends is compared with a
// stored one. It counts the try, limits how many there can be, and records a wrong one.
//
// A password can be right and still not be allowed, and that is a failure like any other. An
// error means that it was not looked at, and is for writePasswordError.
func (s *Server) checkPassword(r *http.Request, try store.SignInTry, password, hash string,
	allowed bool, detail map[string]any) (p checkedPassword, err error) {

	// Before taking a turn: those who are refused must not keep others waiting.
	if err := s.d.Store.SignInRefused(r.Context(), try); err != nil {
		return p, err
	}
	if p.turn, err = s.passwordTurn(r); err != nil {
		return p, err
	}
	// With a turn and not before it: whoever does not get one has not tried anything.
	count, err := s.d.Store.BeginSignIn(r.Context(), try)
	if err != nil {
		p.turn.Done()
		return p, err
	}
	p.right = p.turn.Verify(password, hash) && allowed

	// The rest does not depend on whether somebody still waits for the answer. Hanging up
	// would otherwise be the way to guess without leaving a trace.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 10*time.Second)
	defer cancel()
	if p.right {
		if p.failedBefore, err = s.d.Store.SignInSucceeded(ctx, try); err != nil {
			s.d.Log.Error("cannot clear the count of failed sign-ins", "who", try.Account, "error", err)
		}
		return p, nil
	}
	if err := s.d.Store.SignInFailed(ctx, try, count, store.AuditEntry{
		TenantID: try.TenantID,
		Actor:    try.Account,
		Action:   model.AuditLoginFailed,
		SourceIP: clientIP(r),
		Detail:   detail,
	}); err != nil {
		s.d.Log.Error("cannot record a failed sign-in", "who", try.Account, "from", clientIP(r), "error", err)
	}
	return p, nil
}

// passwordTurn waits for the right to hash or check a password. See auth.TakeTurn.
func (s *Server) passwordTurn(r *http.Request) (*auth.Turn, error) {
	return auth.TakeTurn(r.Context(), clientip.Site(clientOf(r).Addr))
}

// writePasswordError answers a request whose password was not looked at.
func (s *Server) writePasswordError(w http.ResponseWriter, err error) {
	var early *store.SignInLimited
	switch {
	case errors.As(err, &early):
		w.Header().Set("Retry-After", strconv.Itoa(int(early.RetryAfter/time.Second)))
		writeError(w, http.StatusTooManyRequests,
			"There have been too many wrong passwords for this account from your address. Try again in "+inWords(early.RetryAfter)+".")
	case errors.Is(err, auth.ErrBusy):
		w.Header().Set("Retry-After", "5")
		writeError(w, http.StatusServiceUnavailable,
			"The server is checking too many passwords at the moment. Try again in a few seconds.")
	case errors.Is(err, context.Canceled):
		// Nobody is there any more to read an answer.
		writeError(w, http.StatusServiceUnavailable, "the request was cancelled")
	default:
		s.d.Log.Error("cannot check a password", "error", err)
		writeError(w, http.StatusServiceUnavailable, "passwords cannot be checked at the moment")
	}
}

func inWords(d time.Duration) string {
	n, unit := int(d/time.Second), "second"
	if n > 90 {
		n, unit = (n+59)/60, "minute"
	}
	if n != 1 {
		unit += "s"
	}
	return strconv.Itoa(n) + " " + unit
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	clearCookie(w, sessionCookie, false)
	clearCookie(w, secureSessionCookie, true)
	_ = s.d.Store.Audit(r.Context(), store.AuditEntry{
		TenantID: tenantOf(r), Actor: actorOf(r), Action: model.AuditLogout, SourceIP: clientIP(r),
	})
	writeJSON(w, http.StatusOK, map[string]string{"status": "signed out"})
}

func clearCookie(w http.ResponseWriter, name string, secure bool) {
	http.SetCookie(w, &http.Cookie{
		Name: name, Value: "", Path: "/",
		Expires: time.Unix(0, 0), MaxAge: -1, HttpOnly: true, Secure: secure,
	})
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
	v := viewOf(me)
	v.Repair = c.Repair
	writeJSON(w, http.StatusOK, v)
}
