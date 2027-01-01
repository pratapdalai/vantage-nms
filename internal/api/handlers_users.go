package api

import (
	"errors"
	"net/http"
	"net/mail"
	"strconv"
	"strings"
	"time"

	"github.com/pratapdalai/vantage-nms/internal/auth"
	"github.com/pratapdalai/vantage-nms/internal/model"
	"github.com/pratapdalai/vantage-nms/internal/store"
)

// Account management is the part of this product with the shortest path to total
// compromise: an account is a key to every device credential the platform holds, and
// to the controls that stop it reporting. So the rules here are not conveniences.
//
// Two of them are worth stating outright, because both are refusals an administrator
// will run into and neither is obvious:
//
//   - The tenant must always keep one administrator who can sign in. Demoting,
//     disabling or deleting the last one is refused, in the statement rather than in a
//     prior check, so two administrators doing it at once cannot both succeed.
//   - Nobody may disable or delete their own account. There is no legitimate use --
//     another administrator can always do it -- and the illegitimate ones are an
//     accident that needs database access to undo, or an intruder tidying up after
//     themselves.

// userView is what the API says about an account. It never carries the password hash,
// and there is no endpoint that returns one.
type userView struct {
	ID          int64  `json:"id"`
	Email       string `json:"email"`
	DisplayName string `json:"display_name"`
	Role        string `json:"role"`
	TenantID    int64  `json:"tenant_id"`
	Disabled    bool   `json:"disabled"`
	BreakGlass  bool   `json:"break_glass"`
	// Not omitempty: that does nothing on a time.Time, since a zero time is not an
	// empty value to encoding/json. The field is always present, and saying so is
	// better than a tag that reads as a condition and is not one.
	CreatedAt   time.Time  `json:"created_at"`
	LastLoginAt *time.Time `json:"last_login_at,omitempty"`
	// HasPassword is false for an account that can never sign in locally. Showing it
	// matters because such an account looks identical to a working one in a list, and
	// an administrator who created it expects somebody to be able to use it.
	HasPassword bool `json:"has_password"`
	// Identities are the providers the account has signed in through.
	Identities []store.UserIdentity `json:"identities,omitempty"`
	// Repair is only in the answer about oneself, for a session that is limited to it.
	Repair *auth.Repair `json:"repair,omitempty"`
}

func viewOf(u store.User) userView {
	return userView{
		ID: u.ID, Email: u.Email, DisplayName: u.DisplayName,
		Role: string(u.Role), TenantID: u.TenantID,
		Disabled: u.Disabled, BreakGlass: u.BreakGlass,
		CreatedAt: u.CreatedAt, LastLoginAt: u.LastLoginAt,
		HasPassword: u.PasswordHash() != "",
	}
}

func (s *Server) handleListUsers(w http.ResponseWriter, r *http.Request) {
	users, err := s.d.Store.ListUsers(r.Context(), tenantOf(r))
	if err != nil {
		writeStoreError(w, err)
		return
	}
	identities, err := s.d.Store.ListIdentities(r.Context(), tenantOf(r))
	if err != nil {
		writeStoreError(w, err)
		return
	}
	admins, err := s.d.Store.CountEnabledAdmins(r.Context(), tenantOf(r))
	if err != nil {
		writeStoreError(w, err)
		return
	}
	set, err := s.d.Store.GetAuthSettings(r.Context(), tenantOf(r))
	if err != nil {
		writeStoreError(w, err)
		return
	}
	out := make([]userView, 0, len(users))
	for _, u := range users {
		v := viewOf(u)
		v.Identities = identities[u.ID]
		out = append(out, v)
	}
	// enabled_admins lets the UI explain why a control is unavailable before it is
	// pressed. A button that is present, enabled, and always fails is worse than one
	// that is greyed out with a reason.
	writeJSON(w, http.StatusOK, map[string]any{
		"users":          out,
		"enabled_admins": admins,
		"require_sso":    set.RequireSSO,
	})
}

// ---------------------------------------------------------------------------
// Validation
// ---------------------------------------------------------------------------

// MinPasswordLength is enforced by auth.HashPassword. It is repeated here only so the
// API can refuse a short password with a clear message before spending the Argon2id
// work on it.
const MinPasswordLength = 12

const maxEmailLength = 320

func validEmail(addr string) bool {
	if addr == "" || len(addr) > maxEmailLength || strings.ContainsAny(addr, " \t\r\n") {
		return false
	}
	parsed, err := mail.ParseAddress(addr)
	// ParseAddress accepts "Name <a@b>"; an account address must be the bare form.
	return err == nil && parsed.Address == addr
}

type createUserRequest struct {
	Email       string `json:"email"`
	DisplayName string `json:"display_name"`
	Role        string `json:"role"`
	Password    string `json:"password"`
	// SSO makes an account without a password, for somebody who will sign in through a
	// provider. It is claimed by whoever first does so with this address.
	SSO bool `json:"sso"`
}

func (req *createUserRequest) validate() error {
	req.Email = store.NormaliseEmail(req.Email)
	req.DisplayName = strings.TrimSpace(req.DisplayName)
	req.Role = strings.TrimSpace(strings.ToLower(req.Role))

	if !validEmail(req.Email) {
		return errors.New("a valid email address is required")
	}
	if !store.Role(req.Role).Valid() {
		return errors.New("role must be admin, operator or viewer")
	}
	if len([]rune(req.DisplayName)) > 120 {
		return errors.New("display name is too long")
	}
	// A password is required at creation. The alternative -- an account with no
	// password -- is an account that silently cannot sign in, and the administrator
	// who made it finds out when the person does. Unless they say that it is meant.
	if req.SSO {
		if req.Password != "" {
			return errors.New("an account for single sign-on has no password")
		}
		return nil
	}
	if len(req.Password) < MinPasswordLength {
		return errors.New("password must be at least 12 characters")
	}
	return nil
}

type updateUserRequest struct {
	DisplayName *string `json:"display_name"`
	Role        *string `json:"role"`
	Disabled    *bool   `json:"disabled"`
	BreakGlass  *bool   `json:"break_glass"`
}

type passwordRequest struct {
	CurrentPassword string `json:"current_password"`
	NewPassword     string `json:"new_password"`
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

func (s *Server) handleCreateUser(w http.ResponseWriter, r *http.Request) {
	var req createUserRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "malformed request body")
		return
	}
	if err := req.validate(); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	hash := ""
	if !req.SSO {
		turn, err := s.passwordTurn(r)
		if err != nil {
			s.writePasswordError(w, err)
			return
		}
		hash, err = turn.Hash(req.Password)
		turn.Done()
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}

	name := req.DisplayName
	if name == "" {
		name = req.Email
	}
	created, err := s.d.Store.CreateUser(r.Context(), store.User{
		TenantID: tenantOf(r), Email: req.Email, DisplayName: name,
		Role: store.Role(req.Role),
	}, hash)
	if err != nil {
		writeStoreError(w, err)
		return
	}

	s.auditUser(r, model.AuditUserCreate, created, map[string]any{
		"email": created.Email, "role": string(created.Role), "sso": req.SSO,
	})
	writeJSON(w, http.StatusCreated, map[string]any{"user": viewOf(created)})
}

func (s *Server) handleUpdateUser(w http.ResponseWriter, r *http.Request) {
	id, err := pathInt64(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid user id")
		return
	}
	var req updateUserRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "malformed request body")
		return
	}

	up := store.UserUpdate{Disabled: req.Disabled, BreakGlass: req.BreakGlass}
	if req.DisplayName != nil {
		name := strings.TrimSpace(*req.DisplayName)
		if name == "" {
			writeError(w, http.StatusBadRequest, "display name cannot be empty")
			return
		}
		if len([]rune(name)) > 120 {
			writeError(w, http.StatusBadRequest, "display name is too long")
			return
		}
		up.DisplayName = &name
	}
	if req.Role != nil {
		role := store.Role(strings.TrimSpace(strings.ToLower(*req.Role)))
		if !role.Valid() {
			writeError(w, http.StatusBadRequest, "role must be admin, operator or viewer")
			return
		}
		up.Role = &role
	}
	if up.DisplayName == nil && up.Role == nil && up.Disabled == nil && up.BreakGlass == nil {
		writeError(w, http.StatusBadRequest, "nothing to change")
		return
	}

	// Disabling yourself needs no second administrator to go wrong: it takes effect
	// immediately, on the session making the request.
	if up.Disabled != nil && *up.Disabled && id == callerID(r) {
		writeError(w, http.StatusBadRequest,
			"you cannot disable your own account — ask another administrator")
		return
	}

	before, err := s.d.Store.GetTenantUser(r.Context(), tenantOf(r), id)
	if err != nil {
		writeStoreError(w, err)
		return
	}

	updated, err := s.d.Store.UpdateUser(r.Context(), tenantOf(r), id, up)
	if err != nil {
		writeUserError(w, err)
		return
	}

	// One action per thing that happened, so the audit trail reads as events rather
	// than as diffs an investigator has to reconstruct. Enabling and disabling get
	// their own codes for the same reason: "user.update" filtered by nothing tells
	// you an account changed, not that somebody switched it back on.
	switch {
	case before.Disabled && !updated.Disabled:
		s.auditUser(r, model.AuditUserEnable, updated, map[string]any{"email": updated.Email})
	case !before.Disabled && updated.Disabled:
		s.auditUser(r, model.AuditUserDisable, updated, map[string]any{"email": updated.Email})
	}
	if before.Role != updated.Role || before.DisplayName != updated.DisplayName ||
		before.BreakGlass != updated.BreakGlass {
		s.auditUser(r, model.AuditUserUpdate, updated, map[string]any{
			"break_glass":   updated.BreakGlass,
			"email":         updated.Email,
			"role":          string(updated.Role),
			"previous_role": string(before.Role),
			"display_name":  updated.DisplayName,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"user": viewOf(updated)})
}

func (s *Server) handleDeleteUser(w http.ResponseWriter, r *http.Request) {
	id, err := pathInt64(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid user id")
		return
	}
	if id == callerID(r) {
		writeError(w, http.StatusBadRequest,
			"you cannot delete your own account — ask another administrator")
		return
	}

	// Read it first so the audit row can name the account. After the delete there is
	// nothing left to name, and "deleted user 7" is not a record anyone can use.
	victim, err := s.d.Store.GetTenantUser(r.Context(), tenantOf(r), id)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	if err := s.d.Store.DeleteUser(r.Context(), tenantOf(r), id); err != nil {
		writeUserError(w, err)
		return
	}
	s.auditUser(r, model.AuditUserDelete, victim, map[string]any{
		"email": victim.Email, "role": string(victim.Role),
	})
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

// handleResetPassword lets an administrator set someone else's password.
func (s *Server) handleResetPassword(w http.ResponseWriter, r *http.Request) {
	id, err := pathInt64(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid user id")
		return
	}
	var req passwordRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "malformed request body")
		return
	}
	if len(req.NewPassword) < MinPasswordLength {
		writeError(w, http.StatusBadRequest, "password must be at least 12 characters")
		return
	}

	target, err := s.d.Store.GetTenantUser(r.Context(), tenantOf(r), id)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	turn, err := s.passwordTurn(r)
	if err != nil {
		s.writePasswordError(w, err)
		return
	}
	hash, err := turn.Hash(req.NewPassword)
	turn.Done()
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if _, err := s.d.Store.SetUserPassword(r.Context(), tenantOf(r), id, hash); err != nil {
		writeStoreError(w, err)
		return
	}
	if err := s.d.Store.ForgetSignIns(r.Context(), tenantOf(r), target.Email); err != nil {
		s.d.Log.Error("cannot clear the count of failed sign-ins", "who", target.Email, "error", err)
	}

	s.auditUser(r, model.AuditUserPwReset, target, map[string]any{
		"email":          target.Email,
		"sessions_ended": true,
		"self":           id == callerID(r),
	})
	// Resetting your own password through this route would end your own session,
	// which is correct but surprising; the UI uses /auth/password for that, which
	// re-issues the cookie.
	writeJSON(w, http.StatusOK, map[string]any{
		"status":         "password set",
		"sessions_ended": true,
	})
}

// handleChangeOwnPassword is the one account route open to every signed-in user.
//
// It requires the current password even though the session already proves identity,
// because a session is not always in the hands of its owner: an unlocked laptop is the
// ordinary case, and without this check it is enough to take the account permanently.
func (s *Server) handleChangeOwnPassword(w http.ResponseWriter, r *http.Request) {
	c := claimsFrom(r.Context())
	if c == nil {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	var req passwordRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "malformed request body")
		return
	}
	if len(req.NewPassword) < MinPasswordLength {
		writeError(w, http.StatusBadRequest, "new password must be at least 12 characters")
		return
	}
	if req.NewPassword == req.CurrentPassword {
		writeError(w, http.StatusBadRequest, "the new password must differ from the current one")
		return
	}

	me, err := s.d.Store.GetTenantUser(r.Context(), c.TenantID, c.UserID)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	// Read before anything is changed, since the new session needs it.
	settings, err := s.d.Store.GetAuthSettings(r.Context(), c.TenantID)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	// Counted with the failed sign-ins: a session that somebody left open is no better place
	// to guess the password from.
	p, err := s.checkPassword(r, store.SignInTry{TenantID: c.TenantID, Account: me.Email, From: clientOf(r).Addr},
		req.CurrentPassword, me.PasswordHash(), true, map[string]any{"while": "changing the password"})
	if err != nil {
		s.writePasswordError(w, err)
		return
	}
	defer p.turn.Done()
	if !p.right {
		writeError(w, http.StatusForbidden, "the current password is not correct")
		return
	}

	hash, err := p.turn.Hash(req.NewPassword)
	p.turn.Done()
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	version, err := s.d.Store.SetUserPassword(r.Context(), c.TenantID, c.UserID, hash)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	if err := s.d.Store.ForgetSignIns(r.Context(), c.TenantID, me.Email); err != nil {
		s.d.Log.Error("cannot clear the count of failed sign-ins", "who", me.Email, "error", err)
	}

	// Every session is now stale, including this one. Minting a replacement under the
	// new version keeps the person who just changed their own password signed in,
	// while every other session on the old password is ended -- which is what someone
	// changing a password they think is known to somebody else is asking for.
	//
	// It is the same session in every other respect: begun in the same way, and ending when
	// it would have ended. A provider's limit on it would otherwise be a password change long.
	ends := time.Now().Add(auth.SessionTTL)
	if c.Method == auth.MethodSSO && c.ExpiresAt != nil {
		ends = c.ExpiresAt.Time
	}
	token, expires, err := s.d.Signer.IssueUntil(ends, c.Method, me.ID, me.TenantID, me.Email, string(me.Role), version)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "password changed, but the session could not be renewed")
		return
	}
	s.setSession(w, r, settings.PublicURL, token, expires)

	s.auditUser(r, model.AuditUserPwChange, me, map[string]any{
		"email": me.Email, "other_sessions_ended": true,
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"status":               "password changed",
		"expires_at":           expires,
		"other_sessions_ended": true,
	})
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

func callerID(r *http.Request) int64 {
	if c := claimsFrom(r.Context()); c != nil {
		return c.UserID
	}
	return 0
}

// writeUserError adds the one store error that is a rule rather than a fault.
func writeUserError(w http.ResponseWriter, err error) {
	if errors.Is(err, store.ErrLastAdmin) {
		writeError(w, http.StatusConflict,
			"this is the only administrator who can sign in — promote another account first. If the list "+
				"shows others, the groups or mail domains set for the identity provider turn them away")
		return
	}
	if errors.Is(err, store.ErrNoBreakGlass) {
		writeError(w, http.StatusConflict,
			"single sign-on is required, and this is the only administrator who could still get in "+
				"without the provider — mark another one as break-glass first")
		return
	}
	if errors.Is(err, store.ErrNotBreakGlass) {
		writeError(w, http.StatusConflict, err.Error())
		return
	}
	writeStoreError(w, err)
}

func (s *Server) auditUser(r *http.Request, action string, u store.User, detail map[string]any) {
	_ = s.d.Store.Audit(r.Context(), store.AuditEntry{
		TenantID: tenantOf(r), Actor: actorOf(r), Action: action,
		ObjectKind: "user", ObjectID: strconv.FormatInt(u.ID, 10),
		Detail: detail, SourceIP: clientIP(r),
	})
}
