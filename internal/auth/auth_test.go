package auth

import (
	"strings"
	"testing"
)

func TestPasswordRoundTrip(t *testing.T) {
	const pw = "correct-horse-battery-staple"
	hash, err := HashPassword(pw)
	if err != nil {
		t.Fatalf("hash: %v", err)
	}
	if !strings.HasPrefix(hash, "$argon2id$") {
		t.Fatalf("unexpected hash format: %s", hash)
	}
	// The password must not be recoverable from the hash.
	if strings.Contains(hash, pw) {
		t.Fatal("hash contains the plaintext password")
	}
	if !verifyPassword(pw, hash) {
		t.Fatal("correct password rejected")
	}
	if verifyPassword("wrong-horse-battery-staple", hash) {
		t.Fatal("wrong password accepted")
	}
}

func TestHashesAreSalted(t *testing.T) {
	a, _ := HashPassword("correct-horse-battery-staple")
	b, _ := HashPassword("correct-horse-battery-staple")
	if a == b {
		t.Fatal("identical passwords produced identical hashes; salt is not being applied")
	}
}

func TestShortPasswordRejected(t *testing.T) {
	if _, err := HashPassword("short"); err == nil {
		t.Fatal("expected a short password to be rejected")
	}
}

func TestVerifyRejectsMalformedHash(t *testing.T) {
	for _, bad := range []string{
		"", "notahash", "$argon2id$", "$bcrypt$v=19$m=65536,t=1,p=4$abc$def",
		"$argon2id$v=19$m=0,t=0,p=0$abc$def",
		// No key at all, which every password would match if it were compared as it stands.
		"$argon2id$v=19$m=65536,t=1,p=4$AAAAAAAAAAAAAAAAAAAAAA$",
	} {
		if verifyPassword("correct-horse-battery-staple", bad) {
			t.Errorf("malformed hash %q was accepted", bad)
		}
	}
}

func TestSessionRoundTrip(t *testing.T) {
	secret, err := GenerateSecret()
	if err != nil {
		t.Fatalf("generate secret: %v", err)
	}
	s, err := NewSigner([]byte(secret))
	if err != nil {
		t.Fatalf("new signer: %v", err)
	}

	token, expires, err := s.Issue(7, 1, "ops@example.com", "admin", 3)
	if err != nil {
		t.Fatalf("issue: %v", err)
	}
	if expires.IsZero() {
		t.Fatal("expiry not set")
	}

	claims, err := s.Verify(token)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if claims.UserID != 7 || claims.TenantID != 1 ||
		claims.Email != "ops@example.com" || claims.Role != "admin" {
		t.Fatalf("claims round-trip mismatch: %+v", claims)
	}
	// The session version has to survive the round trip, or every token would read as
	// version 0 and the server would refuse every session it had just issued.
	if claims.SessionVersion != 3 {
		t.Fatalf("session version = %d, want 3", claims.SessionVersion)
	}
}

// A token signed with a different key must never validate.
func TestTokenFromOtherSignerRejected(t *testing.T) {
	s1, _ := NewSigner([]byte("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"))
	s2, _ := NewSigner([]byte("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"))

	token, _, err := s1.Issue(1, 1, "a@example.com", "viewer", 1)
	if err != nil {
		t.Fatalf("issue: %v", err)
	}
	if _, err := s2.Verify(token); err == nil {
		t.Fatal("a token signed with another key was accepted")
	}
}

// The classic JWT attack: strip the signature and claim alg=none.
func TestUnsignedTokenRejected(t *testing.T) {
	s, _ := NewSigner([]byte("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"))
	// {"alg":"none","typ":"JWT"} with an admin payload and no signature.
	const forged = "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0." +
		"eyJ1aWQiOjEsInRpZCI6MSwiZW1haWwiOiJhdHRhY2tlckBldmlsLmNvbSIsInJvbGUiOiJhZG1pbiJ9."
	if _, err := s.Verify(forged); err == nil {
		t.Fatal("an unsigned alg=none token was accepted")
	}
}

func TestShortSecretRejected(t *testing.T) {
	if _, err := NewSigner([]byte("too-short")); err == nil {
		t.Fatal("expected a short session secret to be rejected")
	}
}
