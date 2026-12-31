package sso

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

// FlowTTL is how long somebody has to sign in at the provider.
const FlowTTL = 10 * time.Minute

// Flow is a sign-in that has begun and is not finished. The browser keeps it, in a cookie
// signed by this product: the node that finishes a sign-in need not be the one that began it,
// and there is nothing to store for the many that are never finished.
type Flow struct {
	ProviderID int64  `json:"p"`
	State      string `json:"s"`
	Nonce      string `json:"n"`
	Verifier   string `json:"v"`
	// Return is the page the person was on their way to.
	Return  string `json:"r"`
	Expires int64  `json:"x"`
}

func random() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b) // never fails; the program ends if it would
	return base64.RawURLEncoding.EncodeToString(b)
}

// NewFlow begins a sign-in.
func NewFlow(providerID int64, back string) Flow {
	return Flow{
		ProviderID: providerID, State: random(), Nonce: random(), Verifier: random(),
		Return: SafeReturn(back), Expires: time.Now().Add(FlowTTL).Unix(),
	}
}

// Seal signs a flow for the cookie.
func (f Flow) Seal(key []byte) string {
	b, _ := json.Marshal(f)
	body := base64.RawURLEncoding.EncodeToString(b)
	return body + "." + base64.RawURLEncoding.EncodeToString(mac(key, body))
}

func mac(key []byte, body string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(body))
	return m.Sum(nil)
}

// ErrFlow is a sign-in that did not begin in this browser, or did so too long ago.
var ErrFlow = errors.New("this sign-in did not start in this browser, or took too long")

// OpenFlow reads back a flow for the state that somebody came back with.
func OpenFlow(key []byte, sealed, state string) (Flow, error) {
	var f Flow
	body, sig, ok := strings.Cut(sealed, ".")
	if !ok {
		return f, ErrFlow
	}
	got, err := base64.RawURLEncoding.DecodeString(sig)
	if err != nil || !hmac.Equal(got, mac(key, body)) {
		return f, ErrFlow
	}
	b, err := base64.RawURLEncoding.DecodeString(body)
	if err != nil || json.Unmarshal(b, &f) != nil {
		return Flow{}, ErrFlow
	}
	if state == "" || !hmac.Equal([]byte(f.State), []byte(state)) || time.Now().Unix() > f.Expires {
		return Flow{}, ErrFlow
	}
	return f, nil
}

// SafeReturn is a path on this product to go to after signing in, or the start page. Anything
// a browser could take for another site is not one: "//host" and "/\host" both are.
func SafeReturn(s string) string {
	if len(s) > 1000 || !strings.HasPrefix(s, "/") || strings.HasPrefix(s, "//") ||
		strings.HasPrefix(s, "/api/") || strings.ContainsAny(s, "\\\r\n\t\x00") {
		return "/"
	}
	return s
}
