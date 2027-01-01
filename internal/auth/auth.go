// Package auth handles password hashing and session tokens.
//
// A monitoring platform holds privileged credentials to the entire estate, so its own
// authentication is part of the product's security posture, not an afterthought
// (research/03-GAPS-AND-STRATEGY.md Gap 6). Passwords are hashed with Argon2id —
// memory-hard, and the current password-hashing competition winner — and sessions are
// signed tokens carrying the minimum claims needed for authorisation.
package auth

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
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

// HashPassword is Turn.Hash for whoever is not answering a request.
func HashPassword(password string) (string, error) {
	t, err := TakeTurn(context.Background(), "")
	if err != nil {
		return "", err
	}
	defer t.Done()
	return t.Hash(password)
}

func hashPassword(password string) (string, error) {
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

// noHash is what a password is checked against where there is nothing to check it against. Its
// key is empty, so nothing matches it.
var noHash = parsedHash{salt: make([]byte, saltLen), memory: argonMemory, time: argonTime, threads: argonThreads}

type parsedHash struct {
	salt, key    []byte
	memory, time uint32
	threads      uint8
}

func verifyPassword(password, encoded string) bool {
	h, ok := parseHash(encoded)
	if !ok {
		h = noHash
	}
	got := argon2.IDKey([]byte(password), h.salt, h.time, h.memory, h.threads, argonKeyLen)
	return subtle.ConstantTimeCompare(got, h.key) == 1
}

func parseHash(encoded string) (parsedHash, bool) {
	var h parsedHash
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return h, false
	}
	for _, kv := range strings.Split(parts[3], ",") {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			return h, false
		}
		n, err := strconv.ParseUint(v, 10, 32)
		if err != nil {
			return h, false
		}
		switch k {
		case "m":
			h.memory = uint32(n)
		case "t":
			h.time = uint32(n)
		case "p":
			h.threads = uint8(n)
		}
	}
	if h.memory == 0 || h.time == 0 || h.threads == 0 {
		return h, false
	}
	var err error
	if h.salt, err = base64.RawStdEncoding.DecodeString(parts[4]); err != nil {
		return h, false
	}
	if h.key, err = base64.RawStdEncoding.DecodeString(parts[5]); err != nil || len(h.key) != argonKeyLen {
		return h, false
	}
	return h, true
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
	// Method is how the person signed in: MethodSSO, or empty for a password.
	Method string `json:"m,omitempty"`
	// Repair is set for somebody who may do nothing but correct the settings of a provider.
	Repair *Repair `json:"repair,omitempty"`
	jwt.RegisteredClaims
}

// Repair is what an administrator was let in for whom the settings of an identity provider
// would have shut out: which provider, and what they need to know to put it right.
type Repair struct {
	ProviderID int64    `json:"provider_id"`
	Why        string   `json:"why"`
	Groups     []string `json:"groups"` // what the provider said, or the first of it
}

// RepairTTL is how long such a session lasts.
const RepairTTL = time.Hour

// SessionTTL is how long a session lasts before re-authentication is required.
const SessionTTL = 12 * time.Hour

// MethodSSO marks a session that an identity provider vouched for.
const MethodSSO = "sso"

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
	return s.IssueUntil(time.Now().Add(SessionTTL), "", userID, tenantID, email, role, sessionVersion)
}

// IssueUntil mints a session token that ends at a given time, for somebody who signed in by
// the given method.
func (s *Signer) IssueUntil(expires time.Time, method string, userID, tenantID int64, email, role string,
	sessionVersion int) (string, time.Time, error) {

	return s.issue(expires, method, nil, userID, tenantID, email, role, sessionVersion)
}

// IssueRepair mints a token for somebody who came through a provider and may only correct its
// settings.
func (s *Signer) IssueRepair(what Repair, userID, tenantID int64, email, role string, sessionVersion int) (string, time.Time, error) {
	return s.issue(time.Now().Add(RepairTTL), MethodSSO, &what, userID, tenantID, email, role, sessionVersion)
}

func (s *Signer) issue(expires time.Time, method string, repair *Repair, userID, tenantID int64, email, role string,
	sessionVersion int) (string, time.Time, error) {

	claims := Claims{
		UserID:         userID,
		TenantID:       tenantID,
		Email:          email,
		Role:           role,
		SessionVersion: sessionVersion,
		Method:         method,
		Repair:         repair,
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

// Derive returns a key of its own for one purpose, so that nothing signed for that purpose
// can be passed off as a session, or the other way round.
func (s *Signer) Derive(purpose string) []byte {
	m := hmac.New(sha256.New, s.secret)
	m.Write([]byte(purpose))
	return m.Sum(nil)
}

// Fingerprint tells one signing secret from another without giving any of it away.
func (s *Signer) Fingerprint() string {
	return hex.EncodeToString(s.Derive("fingerprint")[:6])
}

// GenerateSecret produces a new random session secret, hex-encoded.
func GenerateSecret() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(b), nil
}
