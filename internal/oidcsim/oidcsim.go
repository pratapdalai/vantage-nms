// Package oidcsim is an OpenID Connect identity provider to test signing in against.
//
// It is here for the reason the other simulators are. Most of what can go wrong with single
// sign-on is what a provider says and not what this product asks, and a provider that can be
// told to say it is the only way to see that a token with somebody else's audience, or the
// right key's signature on the wrong nonce, is refused.
//
// It holds the client to its side as well. The redirect address has to be the registered one,
// a code works once, and the verifier has to match the challenge. Nobody types a password:
// whoever arrives is the person it was last told about.
package oidcsim

import (
	"crypto"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Misbehaviour is one way to be a bad provider.
type Misbehaviour string

// What it can be told to do.
const (
	Good          Misbehaviour = ""
	BadSignature  Misbehaviour = "bad-signature"
	WrongIssuer   Misbehaviour = "wrong-issuer"
	WrongAudience Misbehaviour = "wrong-audience"
	WrongNonce    Misbehaviour = "wrong-nonce"
	NoNonce       Misbehaviour = "no-nonce"
	OtherClient   Misbehaviour = "other-client" // azp names somebody else
	Expired       Misbehaviour = "expired"
	NoExpiry      Misbehaviour = "no-expiry"
	Unsigned      Misbehaviour = "alg-none"
	HMACPublicKey Misbehaviour = "hmac-public-key" // HS256 with the public key for a secret
	HMACSecret    Misbehaviour = "hmac-client-secret"
	UnknownKey    Misbehaviour = "unknown-key"
	Critical      Misbehaviour = "critical-extension"
	NoSubject     Misbehaviour = "no-subject"
	NoIDToken     Misbehaviour = "no-id-token"
	Denied        Misbehaviour = "access-denied"
	TokenError    Misbehaviour = "token-error"
	TokenRedirect Misbehaviour = "token-redirect"
	TokenHuge     Misbehaviour = "token-huge"
	UserinfoOnly  Misbehaviour = "userinfo-only" // claims are only at the user information endpoint
	UserinfoOther Misbehaviour = "userinfo-other-subject"
	UserinfoNo    Misbehaviour = "userinfo-refused" // the access token is for something else
	UserinfoJWT   Misbehaviour = "userinfo-jwt"     // signed, as nobody here has asked for
	WrongState    Misbehaviour = "wrong-state"
	WrongIssParam Misbehaviour = "wrong-iss-parameter"
	Down          Misbehaviour = "down"
)

type grant struct {
	challenge, nonce, redirect string
	claims                     map[string]any
	at                         time.Time
}

// Provider is the simulated identity provider.
type Provider struct {
	ClientID     string
	ClientSecret string
	// Redirects are the registered addresses. Empty accepts any.
	Redirects []string

	srv    *http.Server
	ln     net.Listener
	issuer string

	mu      sync.Mutex
	key     *rsa.PrivateKey
	kid     int
	person  map[string]any
	bad     Misbehaviour
	codes   map[string]grant
	access  map[string]map[string]any
	seen    []string
	jwksHit int
	tokens  int
}

// Start runs a provider on an address, such as 127.0.0.1:0.
func Start(addr, clientID, clientSecret string) (*Provider, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	p := &Provider{
		ClientID: clientID, ClientSecret: clientSecret, ln: ln,
		issuer: "http://" + ln.Addr().String() + "/realms/sim",
		codes:  map[string]grant{}, access: map[string]map[string]any{},
		person: map[string]any{"sub": "sub-1", "email": "someone@example.invalid", "email_verified": true},
	}
	if err := p.Rotate(); err != nil {
		return nil, err
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /realms/sim/.well-known/openid-configuration", p.discovery)
	mux.HandleFunc("GET /realms/sim/auth", p.authorize)
	mux.HandleFunc("POST /realms/sim/token", p.token)
	mux.HandleFunc("GET /realms/sim/keys", p.jwks)
	mux.HandleFunc("GET /realms/sim/userinfo", p.userinfo)
	// For a script to drive: who is signing in, and how to misbehave.
	mux.HandleFunc("POST /sim/person", func(w http.ResponseWriter, r *http.Request) {
		m := map[string]any{}
		if err := json.NewDecoder(r.Body).Decode(&m); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		p.SetPerson(m)
	})
	mux.HandleFunc("POST /sim/behave", func(_ http.ResponseWriter, r *http.Request) {
		p.Behave(Misbehaviour(r.URL.Query().Get("as")))
	})
	mux.HandleFunc("POST /sim/rotate", func(w http.ResponseWriter, _ *http.Request) {
		if err := p.Rotate(); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
		}
	})
	mux.HandleFunc("GET /sim/seen", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(p.Seen())
	})
	p.srv = &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = p.srv.Serve(ln) }()
	return p, nil
}

// Issuer is the provider's name for itself.
func (p *Provider) Issuer() string { return p.issuer }

// URL is where the provider listens, for the paths under /sim.
func (p *Provider) URL() string { return "http://" + p.ln.Addr().String() }

// Close stops it.
func (p *Provider) Close() error { return p.srv.Close() }

// SetPerson says who signs in from now on, as the claims about them.
func (p *Provider) SetPerson(claims map[string]any) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.person = claims
}

// Behave says how to misbehave from now on.
func (p *Provider) Behave(m Misbehaviour) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.bad = m
}

// Rotate replaces the signing key, as providers do without notice.
func (p *Provider) Rotate() error {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.key = k
	p.kid++
	return nil
}

// Seen lists what the client got wrong, and how often each endpoint was used.
func (p *Provider) Seen() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string{fmt.Sprintf("tokens=%d", p.tokens), fmt.Sprintf("keys=%d", p.jwksHit)}, p.seen...)
}

func (p *Provider) complain(w http.ResponseWriter, status int, code, why string) {
	p.mu.Lock()
	p.seen = append(p.seen, code+": "+why)
	p.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": code, "error_description": why})
}

func (p *Provider) mode() Misbehaviour {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.bad
}

func answer(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func (p *Provider) discovery(w http.ResponseWriter, _ *http.Request) {
	if p.mode() == Down {
		http.Error(w, "down", http.StatusServiceUnavailable)
		return
	}
	answer(w, map[string]any{
		"issuer":                                p.issuer,
		"authorization_endpoint":                p.issuer + "/auth",
		"token_endpoint":                        p.issuer + "/token",
		"jwks_uri":                              p.issuer + "/keys",
		"userinfo_endpoint":                     p.issuer + "/userinfo",
		"token_endpoint_auth_methods_supported": []string{"client_secret_basic", "client_secret_post"},
		"code_challenge_methods_supported":      []string{"S256"},
		"scopes_supported":                      []string{"openid", "email", "profile", "groups"},
		"claims_supported":                      []string{"sub", "email", "email_verified", "name", "groups"},
		"authorization_response_iss_parameter_supported": true,
	})
}

func (p *Provider) authorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	back, err := url.Parse(q.Get("redirect_uri"))
	registered := len(p.Redirects) == 0
	for _, u := range p.Redirects {
		registered = registered || u == q.Get("redirect_uri")
	}
	switch {
	case err != nil || !registered:
		p.complain(w, http.StatusBadRequest, "invalid_request", "the redirect address is not registered: "+q.Get("redirect_uri"))
		return
	case q.Get("client_id") != p.ClientID:
		p.complain(w, http.StatusBadRequest, "invalid_client", "unknown client")
		return
	case q.Get("response_type") != "code" || !strings.Contains(" "+q.Get("scope")+" ", " openid "):
		p.complain(w, http.StatusBadRequest, "invalid_request", "not an OpenID Connect code request")
		return
	case q.Get("code_challenge") == "" || q.Get("code_challenge_method") != "S256":
		p.complain(w, http.StatusBadRequest, "invalid_request", "no PKCE")
		return
	case q.Get("state") == "" || q.Get("nonce") == "":
		p.complain(w, http.StatusBadRequest, "invalid_request", "no state or nonce")
		return
	}
	out := url.Values{"state": {q.Get("state")}, "iss": {p.issuer}}
	p.mu.Lock()
	switch p.bad {
	case WrongState:
		out.Set("state", "somebody-elses")
	case WrongIssParam:
		out.Set("iss", "https://another.example.invalid")
	}
	if p.bad == Denied {
		out.Set("error", "access_denied")
		out.Set("error_description", "the person is not assigned to this application")
	} else {
		code := random()
		p.codes[code] = grant{
			challenge: q.Get("code_challenge"), nonce: q.Get("nonce"),
			redirect: q.Get("redirect_uri"), claims: p.person, at: time.Now(),
		}
		out.Set("code", code)
	}
	p.mu.Unlock()
	back.RawQuery = out.Encode()
	http.Redirect(w, r, back.String(), http.StatusFound)
}

func (p *Provider) token(w http.ResponseWriter, r *http.Request) {
	mode := p.mode()
	switch mode {
	case TokenRedirect:
		http.Redirect(w, r, p.issuer+"/elsewhere", http.StatusTemporaryRedirect)
		return
	case TokenHuge:
		_, _ = w.Write([]byte(`{"id_token":"` + strings.Repeat("x", 2<<20) + `"}`))
		return
	case TokenError:
		p.complain(w, http.StatusBadRequest, "invalid_grant", "the code is no good\nhere is a second line")
		return
	}
	_ = r.ParseForm()
	id, secret, ok := r.BasicAuth()
	if ok {
		id, _ = url.QueryUnescape(id)
		secret, _ = url.QueryUnescape(secret)
	} else {
		id, secret = r.PostForm.Get("client_id"), r.PostForm.Get("client_secret")
	}
	if id != p.ClientID || secret != p.ClientSecret {
		p.complain(w, http.StatusUnauthorized, "invalid_client", "wrong client credentials")
		return
	}
	p.mu.Lock()
	g, known := p.codes[r.PostForm.Get("code")]
	delete(p.codes, r.PostForm.Get("code"))
	p.mu.Unlock()
	sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
	switch {
	case !known || time.Since(g.at) > time.Minute:
		p.complain(w, http.StatusBadRequest, "invalid_grant", "the code is unknown or was used before")
		return
	case r.PostForm.Get("redirect_uri") != g.redirect:
		p.complain(w, http.StatusBadRequest, "invalid_grant", "another redirect address than before")
		return
	case b64(sum[:]) != g.challenge:
		p.complain(w, http.StatusBadRequest, "invalid_grant", "the verifier does not match the challenge")
		return
	}

	access := random()
	p.mu.Lock()
	p.access[access] = g.claims
	p.tokens++
	p.mu.Unlock()
	out := map[string]any{"access_token": access, "token_type": "Bearer", "expires_in": 300}
	if mode != NoIDToken {
		out["id_token"] = p.idToken(mode, g)
	}
	answer(w, out)
}

func (p *Provider) idToken(mode Misbehaviour, g grant) string {
	now := time.Now()
	claims := map[string]any{
		"iss": p.issuer, "aud": p.ClientID, "azp": p.ClientID, "nonce": g.nonce,
		"iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(),
	}
	if mode == UserinfoOnly || mode == UserinfoOther {
		claims["sub"] = g.claims["sub"]
	} else {
		for k, v := range g.claims {
			claims[k] = v
		}
	}
	p.mu.Lock()
	signer, kid := p.key, fmt.Sprintf("key-%d", p.kid)
	p.mu.Unlock()
	header := map[string]any{"alg": "RS256", "typ": "JWT", "kid": kid}
	switch mode {
	case WrongIssuer:
		claims["iss"] = "https://another.example.invalid"
	case WrongAudience:
		claims["aud"] = "another-client"
	case WrongNonce:
		claims["nonce"] = "another-nonce"
	case NoNonce:
		delete(claims, "nonce")
	case OtherClient:
		claims["aud"] = []string{p.ClientID, "another-client"}
		claims["azp"] = "another-client"
	case Expired:
		claims["iat"], claims["exp"] = now.Add(-2*time.Hour).Unix(), now.Add(-time.Hour).Unix()
	case NoExpiry:
		delete(claims, "exp")
	case NoSubject:
		delete(claims, "sub")
	case Critical:
		header["crit"], header["b64x"] = []string{"b64x"}, true
	case UnknownKey, BadSignature:
		signer, _ = rsa.GenerateKey(rand.Reader, 2048)
		if mode == UnknownKey {
			header["kid"] = "nobody-knows"
		}
	case Unsigned:
		header["alg"] = "none"
	case HMACPublicKey, HMACSecret:
		header["alg"] = "HS256"
	}
	h, _ := json.Marshal(header)
	c, _ := json.Marshal(claims)
	body := b64(h) + "." + b64(c)
	switch mode {
	case Unsigned:
		return body + "."
	case HMACPublicKey, HMACSecret:
		secret := []byte(p.ClientSecret)
		if mode == HMACPublicKey {
			secret = signer.N.Bytes()
		}
		m := hmac.New(sha256.New, secret)
		m.Write([]byte(body))
		return body + "." + b64(m.Sum(nil))
	}
	sum := sha256.Sum256([]byte(body))
	sig, _ := rsa.SignPKCS1v15(rand.Reader, signer, crypto.SHA256, sum[:])
	return body + "." + b64(sig)
}

func (p *Provider) jwks(w http.ResponseWriter, _ *http.Request) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.jwksHit++
	answer(w, map[string]any{"keys": []map[string]any{
		// One for another purpose and one of a kind nobody knows, as real providers have.
		{"kty": "RSA", "use": "enc", "kid": "enc-1", "n": b64(p.key.N.Bytes()), "e": "AQAB"},
		{"kty": "quantum", "kid": "q-1"},
		{"kty": "RSA", "use": "sig", "alg": "RS256", "kid": fmt.Sprintf("key-%d", p.kid),
			"n": b64(p.key.N.Bytes()), "e": b64(big.NewInt(int64(p.key.E)).Bytes())},
	}})
}

func (p *Provider) userinfo(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	claims, ok := p.access[strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")]
	mode := p.bad
	p.mu.Unlock()
	if !ok {
		p.complain(w, http.StatusUnauthorized, "invalid_token", "unknown access token")
		return
	}
	out := map[string]any{}
	for k, v := range claims {
		out[k] = v
	}
	switch mode {
	case UserinfoNo:
		p.complain(w, http.StatusUnauthorized, "invalid_token", "the token is for another audience")
		return
	case UserinfoJWT:
		w.Header().Set("Content-Type", "application/jwt")
		_, _ = w.Write([]byte(p.idToken(Good, grant{claims: claims})))
		return
	case UserinfoOther:
		out["sub"] = "somebody-else"
	}
	answer(w, out)
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func random() string {
	b := make([]byte, 24)
	_, _ = rand.Read(b)
	return b64(b)
}
