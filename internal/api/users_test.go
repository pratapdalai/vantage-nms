package api

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/pratapdalai/vantage-nms/internal/store"
)

func TestCreateUserValidation(t *testing.T) {
	long := strings.Repeat("n", 121)

	cases := []struct {
		name string
		req  createUserRequest
		want string
	}{
		{"no email", createUserRequest{Role: "viewer", Password: "correct-horse-battery"}, "valid email"},
		{"email without a domain", createUserRequest{Email: "ops", Role: "viewer", Password: "correct-horse-battery"}, "valid email"},
		{"email with a space", createUserRequest{Email: "a b@example.net", Role: "viewer", Password: "correct-horse-battery"}, "valid email"},
		// mail.ParseAddress accepts a display-name form; an account address must not
		// be one, or "Admin <ops@example.net>" becomes an account nobody can sign into.
		{"display-name form", createUserRequest{Email: "Admin <ops@example.net>", Role: "viewer", Password: "correct-horse-battery"}, "valid email"},
		{"no role", createUserRequest{Email: "a@example.net", Password: "correct-horse-battery"}, "role must be"},
		{"invented role", createUserRequest{Email: "a@example.net", Role: "superuser", Password: "correct-horse-battery"}, "role must be"},
		{"no password", createUserRequest{Email: "a@example.net", Role: "viewer"}, "at least 12"},
		{"short password", createUserRequest{Email: "a@example.net", Role: "viewer", Password: "hunter2"}, "at least 12"},
		{"overlong display name", createUserRequest{Email: "a@example.net", Role: "viewer", Password: "correct-horse-battery", DisplayName: long}, "too long"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := tc.req
			err := req.validate()
			if err == nil {
				t.Fatalf("accepted %+v", tc.req)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error = %q, want it to mention %q", err, tc.want)
			}
		})
	}
}

func TestCreateUserNormalises(t *testing.T) {
	req := createUserRequest{
		Email: "  OPS@Example.NET ", Role: " Admin ", DisplayName: "  Ops  ",
		Password: "correct-horse-battery",
	}
	if err := req.validate(); err != nil {
		t.Fatalf("rejected a valid request: %v", err)
	}
	// Login matches addresses case-insensitively, so storing the typed casing would
	// let "OPS@" and "ops@" become two rows that one sign-in reaches arbitrarily.
	if req.Email != "ops@example.net" {
		t.Errorf("email = %q, want it lowercased and trimmed", req.Email)
	}
	if req.Role != "admin" {
		t.Errorf("role = %q, want it lowercased and trimmed", req.Role)
	}
	if req.DisplayName != "Ops" {
		t.Errorf("display name = %q, want it trimmed", req.DisplayName)
	}
}

func TestValidEmail(t *testing.T) {
	good := []string{
		"ops@example.net", "first.last@example.co.uk", "a+tag@example.org",
	}
	for _, e := range good {
		if !validEmail(e) {
			t.Errorf("validEmail(%q) = false, want true", e)
		}
	}
	bad := []string{
		"", "ops", "ops@", "@example.net", "ops @example.net",
		"ops@example.net\n", "Ops <ops@example.net>",
		strings.Repeat("a", 315) + "@example.net",
	}
	for _, e := range bad {
		if validEmail(e) {
			t.Errorf("validEmail(%q) = true, want false", e)
		}
	}
}

// The three roles are a closed set. A role the product does not know would pass
// straight through the middleware's CanWrite/CanAdmin checks as "not permitted",
// which looks like a working account that can do nothing.
func TestRoleValid(t *testing.T) {
	for _, r := range []store.Role{store.RoleAdmin, store.RoleOperator, store.RoleViewer} {
		if !r.Valid() {
			t.Errorf("%q should be valid", r)
		}
	}
	for _, r := range []store.Role{"", "Admin", "superuser", "root", "ADMIN"} {
		if store.Role(r).Valid() {
			t.Errorf("%q should not be valid", r)
		}
	}
}

func TestRolePermissions(t *testing.T) {
	cases := []struct {
		role              store.Role
		canWrite, canAdmn bool
	}{
		{store.RoleAdmin, true, true},
		{store.RoleOperator, true, false},
		{store.RoleViewer, false, false},
		{"nonsense", false, false},
	}
	for _, tc := range cases {
		if got := tc.role.CanWrite(); got != tc.canWrite {
			t.Errorf("%q.CanWrite() = %v, want %v", tc.role, got, tc.canWrite)
		}
		if got := tc.role.CanAdmin(); got != tc.canAdmn {
			t.Errorf("%q.CanAdmin() = %v, want %v", tc.role, got, tc.canAdmn)
		}
	}
}

func TestNormaliseEmail(t *testing.T) {
	for in, want := range map[string]string{
		"  OPS@Example.NET  ": "ops@example.net",
		"ops@example.net":     "ops@example.net",
		"":                    "",
	} {
		if got := store.NormaliseEmail(in); got != want {
			t.Errorf("NormaliseEmail(%q) = %q, want %q", in, got, want)
		}
	}
}

// viewOf is the only thing that turns an account into JSON, so it is the only place a
// password hash could escape. Pinning the key set is what keeps that true as fields
// are added: a hash reaching the browser would be invisible in review and permanent
// in every cached response.
func TestUserViewKeySet(t *testing.T) {
	blob, err := json.Marshal(viewOf(store.User{ID: 1, Email: "ops@example.net"}))
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var keys map[string]any
	if err := json.Unmarshal(blob, &keys); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}

	want := map[string]bool{
		"id": true, "email": true, "display_name": true, "role": true,
		"tenant_id": true, "disabled": true, "break_glass": true,
		"has_password": true, "created_at": true,
		// last_login_at is a *time.Time, so omitempty drops it for an account that
		// has never signed in.
	}
	for k := range keys {
		if !want[k] {
			t.Errorf("userView serialises an unexpected field %q — is it safe to publish?", k)
		}
	}
	for _, forbidden := range []string{"password", "password_hash", "hash", "sessions_valid_from"} {
		if _, found := keys[forbidden]; found {
			t.Errorf("userView serialises %q", forbidden)
		}
	}
	if string(blob) == "" || strings.Contains(string(blob), "argon2") {
		t.Errorf("serialised user looks wrong: %s", blob)
	}
}

// An account with no stored hash cannot sign in locally, and in a list it looks
// identical to one that can.
func TestUserViewReportsMissingPassword(t *testing.T) {
	if viewOf(store.User{Email: "nobody@example.net"}).HasPassword {
		t.Error("an account with no hash reports has_password true")
	}
}
