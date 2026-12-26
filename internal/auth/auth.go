// Package auth handles password hashing and session tokens.
//
// A monitoring platform holds privileged credentials to the entire estate, so its own
// authentication is part of the product's security posture, not an afterthought
// (research/03-GAPS-AND-STRATEGY.md Gap 6). Passwords are hashed with Argon2id —
// memory-hard, and the current password-hashing competition winner — and sessions are
// signed tokens carrying the minimum claims needed for authorisation.
package auth

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/argon2"
)

// Argon2id parameters. These follow OWASP's current guidance: 64 MiB of memory, one
// iteration, four lanes. Memory cost is the parameter that matters against GPU
// attack, so it is deliberately high rather than tuned for speed.
const (
	argonTime    = 1
	argonMemory  = 64 * 1024
	argonThreads = 4
	argonKeyLen  = 32
	saltLen      = 16
)

// ErrInvalidCredentials is returned for any authentication failure.
//
// It is deliberately identical for an unknown account and a wrong password, so the
// API cannot be used to enumerate which accounts exist.
var ErrInvalidCredentials = errors.New("invalid email or password")

// HashPassword derives an Argon2id hash in the standard encoded form.
func HashPassword(password string) (string, error) {
	if len(password) < 12 {
		return "", errors.New("password must be at least 12 characters")
	}
	salt := make([]byte, saltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key := argon2.IDKey([]byte(password), salt, argonTime, argonMemory, argonThreads, argonKeyLen)

	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, argonMemory, argonTime, argonThreads,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(key)), nil
}

// VerifyPassword checks a password against an encoded hash in constant time.
func VerifyPassword(password, encoded string) bool {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false
	}

	var memory uint32
	var timeCost uint32
	var threads uint8
	for _, kv := range strings.Split(parts[3], ",") {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			return false
		}
		n, err := strconv.ParseUint(v, 10, 32)
		if err != nil {
			return false
		}
		switch k {
		case "m":
			memory = uint32(n)
		case "t":
			timeCost = uint32(n)
		case "p":
			threads = uint8(n)
		}
	}
	if memory == 0 || timeCost == 0 || threads == 0 {
		return false
	}

	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return false
	}
	want, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil {
		return false
	}

	got := argon2.IDKey([]byte(password), salt, timeCost, memory, threads, uint32(len(want)))
	return subtle.ConstantTimeCompare(got, want) == 1
}

// Claims is the session payload.
type Claims struct {
	UserID   int64  `json:"uid"`
	TenantID int64  `json:"tid"`
	Email    string `json:"email"`
	Role     string `json:"role"`
	// SessionVersion is the account's sessions_version at the moment this token was
	// issued. The server compares it with the account's current value and refuses a
	// token carrying a stale one, which is how disabling an account or resetting a
	// password ends sessions that are already open.
	//
	// A counter rather than an issue-time comparison: a JWT's iat has one-second
	// resolution, so any timestamp cut-off has a one-second window in which a token
	// cannot be told apart from the event that was supposed to invalidate it.
	SessionVersion int `json:"sv"`
	jwt.RegisteredClaims
}

// SessionTTL is how long a session lasts before re-authentication is required.
const SessionTTL = 12 * time.Hour

// Signer issues and verifies session tokens.
type Signer struct {
	secret []byte
}

// NewSigner returns a Signer. The secret must be at least 32 bytes.
func NewSigner(secret []byte) (*Signer, error) {
	if len(secret) < 32 {
		return nil, errors.New("session secret must be at least 32 bytes")
	}
	return &Signer{secret: secret}, nil
}

// Issue mints a session token. sessionVersion must be the account's current value;
// a token is refused once the account moves past it.
func (s *Signer) Issue(userID, tenantID int64, email, role string, sessionVersion int) (string, time.Time, error) {
	expires := time.Now().Add(SessionTTL)
	claims := Claims{
		UserID:         userID,
		TenantID:       tenantID,
		Email:          email,
		Role:           role,
		SessionVersion: sessionVersion,
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    "vantage",
			Subject:   strconv.FormatInt(userID, 10),
			IssuedAt:  jwt.NewNumericDate(time.Now()),
			ExpiresAt: jwt.NewNumericDate(expires),
			NotBefore: jwt.NewNumericDate(time.Now().Add(-time.Minute)),
		},
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	signed, err := tok.SignedString(s.secret)
	return signed, expires, err
}

// Verify parses and validates a session token.
func (s *Signer) Verify(token string) (*Claims, error) {
	parsed, err := jwt.ParseWithClaims(token, &Claims{}, func(t *jwt.Token) (any, error) {
		// Pinning the algorithm is what prevents the "alg: none" and
		// HMAC-vs-RSA confusion attacks.
		if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, fmt.Errorf("unexpected signing method %v", t.Header["alg"])
		}
		return s.secret, nil
	}, jwt.WithValidMethods([]string{jwt.SigningMethodHS256.Alg()}))
	if err != nil {
		return nil, err
	}
	claims, ok := parsed.Claims.(*Claims)
	if !ok || !parsed.Valid {
		return nil, errors.New("invalid session token")
	}
	return claims, nil
}

// GenerateSecret produces a new random session secret, hex-encoded.
func GenerateSecret() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(b), nil
}
