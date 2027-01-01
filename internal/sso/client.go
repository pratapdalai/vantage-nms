package sso

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/pratapdalai/vantage-nms/internal/model"
	"github.com/pratapdalai/vantage-nms/internal/notify"
)

const (
	callTimeout = 10 * time.Second
	// maxAnswer bounds what is read from a provider. Somebody in a thousand groups has an ID
	// token of some 50 kB.
	maxAnswer = 1 << 20
	// metadataTTL is how long a provider's own description and its keys are kept.
	metadataTTL = time.Hour
	// keysAgain is the least time between two readings of the keys because of a token signed
	// with one that is not known. Providers change keys without notice, so it has to be done,
	// and anybody can make up a token, so it must not be done for each.
	keysAgain = 10 * time.Second
)

// ErrProvider is an answer from the provider that cannot be used, or no answer at all.
var ErrProvider = errors.New("identity provider")

// Metadata is the part of a provider's description of itself that is used here.
type Metadata struct {
	Issuer                string   `json:"issuer"`
	AuthorizationEndpoint string   `json:"authorization_endpoint"`
	TokenEndpoint         string   `json:"token_endpoint"`
	JWKSURI               string   `json:"jwks_uri"`
	UserinfoEndpoint      string   `json:"userinfo_endpoint"`
	TokenAuthMethods      []string `json:"token_endpoint_auth_methods_supported"`
	ScopesSupported       []string `json:"scopes_supported"`
	ClaimsSupported       []string `json:"claims_supported"`
	PKCEMethods           []string `json:"code_challenge_methods_supported"`
}

type cached struct {
	meta   Metadata
	keys   []key
	metaAt time.Time
	keysAt time.Time
}

// failAgain is how long a provider that did not answer is not asked again. Anybody can press
// the sign-in button, and each time would otherwise wait on it.
const failAgain = 3 * time.Second

type failure struct {
	err error
	at  time.Time
}

// Client talks to identity providers.
type Client struct {
	cfg   Config
	guard notify.Guard
	roots *x509.CertPool

	mu    sync.Mutex
	known map[string]*cached // by issuer
	down  map[string]failure
	saved map[int64]time.Time // when a provider was last changed, as far as this client knows
	now   func() time.Time
}

// New returns a Client.
func New(cfg Config) (*Client, error) {
	c := &Client{
		cfg: cfg,
		// A provider on a private address is the ordinary case on premises. The addresses
		// that are never one, this host's own and the cloud metadata service among them, stay
		// refused.
		guard: notify.Guard{AllowPrivate: true, AllowHosts: cfg.AllowHosts},
		known: map[string]*cached{},
		down:  map[string]failure{},
		saved: map[int64]time.Time{},
		now:   time.Now,
	}
	if cfg.CAFile != "" {
		pem, err := os.ReadFile(cfg.CAFile)
		if err != nil {
			return nil, fmt.Errorf("sso.ca_file: %w", err)
		}
		if c.roots, err = x509.SystemCertPool(); err != nil {
			c.roots = x509.NewCertPool()
		}
		if !c.roots.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("sso.ca_file: there is no certificate in %s", cfg.CAFile)
		}
	}
	return c, nil
}

func (c *Client) hostAllowed(host string) bool {
	return slices.ContainsFunc(c.cfg.AllowHosts, func(h string) bool {
		return strings.EqualFold(strings.TrimSpace(h), host)
	})
}

// checkURL reports what is wrong with an address of a provider's.
func (c *Client) checkURL(what, raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" {
		return nil, fmt.Errorf("%w: its %s is not an address: %.200q", ErrProvider, what, raw)
	}
	if u.Scheme != "https" && (u.Scheme != "http" || !c.hostAllowed(u.Hostname())) {
		return nil, fmt.Errorf("%w: its %s must use https, or the host must be named in sso.allow_hosts: %.200q",
			ErrProvider, what, raw)
	}
	return u, nil
}

// call makes a request and decodes the JSON it answers with.
//
// No redirect is followed. The client secret goes with one of these requests and an access
// token with another, and neither is for anybody but the address it was meant for.
func (c *Client) call(ctx context.Context, what string, req *http.Request, into any) error {
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	hc := c.guard.HTTPClient(callTimeout, req.URL.Hostname())
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	if t, ok := hc.Transport.(*http.Transport); ok {
		t.TLSClientConfig = &tls.Config{RootCAs: c.roots, MinVersion: tls.VersionTLS12}
		// A client is made per call, so a connection kept open would never be used again.
		t.DisableKeepAlives = true
	}
	req.Header.Set("Accept", "application/json")
	resp, err := hc.Do(req.WithContext(ctx))
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err // without the address, which can have a query
		}
		return fmt.Errorf("%w: %s: %w", ErrProvider, what, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxAnswer+1))
	if err != nil {
		return fmt.Errorf("%w: %s: %w", ErrProvider, what, err)
	}
	if len(body) > maxAnswer {
		return fmt.Errorf("%w: %s: the answer is longer than %d bytes", ErrProvider, what, maxAnswer)
	}
	if resp.StatusCode != http.StatusOK {
		// The two fields the standard has for this, and nothing else of the body: it goes to
		// the log and the audit trail.
		var e struct {
			Error       string `json:"error"`
			Description string `json:"error_description"`
		}
		_ = json.Unmarshal(body, &e)
		msg := fmt.Sprintf("HTTP %d", resp.StatusCode)
		if e.Error != "" {
			msg += " " + Printable(e.Error, 80)
		}
		if e.Description != "" {
			msg += ": " + Printable(e.Description, 300)
		}
		return fmt.Errorf("%w: %s: %s", ErrProvider, what, msg)
	}
	if err := json.Unmarshal(body, into); err != nil {
		return fmt.Errorf("%w: %s: the answer is not the JSON it should be", ErrProvider, what)
	}
	return nil
}

func (c *Client) get(ctx context.Context, what, addr string, into any) error {
	if _, err := c.checkURL(what, addr); err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodGet, addr, nil)
	if err != nil {
		return err
	}
	return c.call(ctx, what, req, into)
}

// Discover reads a provider's description of itself, or returns the one it has.
func (c *Client) Discover(ctx context.Context, issuer string) (Metadata, error) {
	c.mu.Lock()
	if k := c.known[issuer]; k != nil && c.now().Sub(k.metaAt) < metadataTTL {
		defer c.mu.Unlock()
		return k.meta, nil
	}
	if f, ok := c.down[issuer]; ok && c.now().Sub(f.at) < failAgain {
		defer c.mu.Unlock()
		return Metadata{}, f.err
	}
	c.mu.Unlock()

	m, err := c.discover(ctx, issuer)
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.down, issuer)
	// Not one that the person asking gave up on, which says nothing about the provider.
	if err != nil && ctx.Err() == nil {
		c.down[issuer] = failure{err, c.now()}
	}
	return m, err
}

func (c *Client) discover(ctx context.Context, issuer string) (Metadata, error) {
	var m Metadata
	addr := strings.TrimSuffix(issuer, "/") + "/.well-known/openid-configuration"
	if err := c.get(ctx, "configuration", addr, &m); err != nil {
		return m, err
	}
	// Exactly, as the standard has it. A provider that calls itself something else signs its
	// tokens with that name as well, and each would be refused later and less clearly.
	if m.Issuer != issuer {
		return m, fmt.Errorf("%w: it calls itself %.200q and not %.200q; use its own name as the issuer",
			ErrProvider, m.Issuer, issuer)
	}
	for _, e := range []struct{ what, addr string }{
		{"authorization endpoint", m.AuthorizationEndpoint},
		{"token endpoint", m.TokenEndpoint},
		{"keys", m.JWKSURI},
	} {
		if _, err := c.checkURL(e.what, e.addr); err != nil {
			return m, err
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	k := c.known[issuer]
	if k == nil || k.meta.JWKSURI != m.JWKSURI {
		k = &cached{}
		c.known[issuer] = k
	}
	k.meta, k.metaAt = m, c.now()
	return m, nil
}

// Forget drops what is known about a provider, so that it is asked again.
func (c *Client) Forget(issuer string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.known, issuer)
	delete(c.down, issuer)
}

// of is Discover for a provider that somebody is about to sign in through. What is known is
// dropped if the provider has been saved since: saving it again is how an administrator has a
// change at the provider noticed. That may have been done at another server, and is not
// something this one is told, so it goes by when it was.
func (c *Client) of(ctx context.Context, p model.SSOProvider) (Metadata, error) {
	c.mu.Lock()
	changed := p.UpdatedAt.After(c.saved[p.ID])
	if changed {
		c.saved[p.ID] = p.UpdatedAt
	}
	c.mu.Unlock()
	if changed {
		c.Forget(p.Issuer)
	}
	return c.Discover(ctx, p.Issuer)
}

// Challenge is the S256 code challenge for a verifier.
func Challenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// AuthURL is where to send somebody to sign in.
func (c *Client) AuthURL(ctx context.Context, p model.SSOProvider, redirectURI string, f Flow) (string, error) {
	m, err := c.of(ctx, p)
	if err != nil {
		return "", err
	}
	u, err := c.checkURL("authorization endpoint", m.AuthorizationEndpoint)
	if err != nil {
		return "", err
	}
	q := u.Query()
	q.Set("response_type", "code")
	q.Set("client_id", p.ClientID)
	q.Set("redirect_uri", redirectURI)
	q.Set("scope", strings.Join(p.Scopes, " "))
	q.Set("state", f.State)
	q.Set("nonce", f.Nonce)
	q.Set("code_challenge", Challenge(f.Verifier))
	q.Set("code_challenge_method", "S256")
	u.RawQuery = q.Encode()
	return u.String(), nil
}

type tokens struct {
	IDToken     string `json:"id_token"`
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
}

func (c *Client) exchange(ctx context.Context, m Metadata, p model.SSOProvider, secret, redirectURI, code, verifier string) (tokens, error) {
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {redirectURI},
		"code_verifier": {verifier},
	}
	// The standard's default is the header. Some providers only take the form.
	basic := secret != "" && (len(m.TokenAuthMethods) == 0 || slices.Contains(m.TokenAuthMethods, "client_secret_basic"))
	if !basic {
		form.Set("client_id", p.ClientID)
		if secret != "" {
			form.Set("client_secret", secret)
		}
	}
	var t tokens
	if _, err := c.checkURL("token endpoint", m.TokenEndpoint); err != nil {
		return t, err
	}
	req, err := http.NewRequest(http.MethodPost, m.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return t, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if basic {
		// Both are form-encoded first (RFC 6749, 2.3.1), which matters for a secret with a
		// colon or a percent sign in it.
		req.SetBasicAuth(url.QueryEscape(p.ClientID), url.QueryEscape(secret))
	}
	if err := c.call(ctx, "token endpoint", req, &t); err != nil {
		return t, err
	}
	if t.IDToken == "" {
		return t, fmt.Errorf("%w: it sent no ID token; is the openid scope allowed for this client?", ErrProvider)
	}
	return t, nil
}

// SignIn turns the code somebody came back with into who they are.
func (c *Client) SignIn(ctx context.Context, p model.SSOProvider, secret, redirectURI, code string, f Flow) (model.SSOPerson, error) {
	var who model.SSOPerson
	m, err := c.of(ctx, p)
	if err != nil {
		return who, err
	}
	t, err := c.exchange(ctx, m, p, secret, redirectURI, code, f.Verifier)
	if err != nil {
		return who, err
	}
	claims, err := c.verify(ctx, m, p, t, f.Nonce)
	if err != nil {
		return who, err
	}

	// Many providers keep the ID token small and have the address or the groups only at the
	// user information endpoint.
	_, said := claims["email_verified"]
	missing := lookup(claims, p.EmailClaim) == nil ||
		(p.EmailClaim == "email" && !p.TrustEmail && !said) ||
		(p.DecidesRoles() && lookup(claims, p.GroupsClaim) == nil)
	if missing && m.UserinfoEndpoint != "" && t.AccessToken != "" {
		more, err := c.userinfo(ctx, m, t.AccessToken)
		if err != nil {
			// Who the person is, the token has shown. Whether they can be let in without the
			// rest is for the store to say, and for an administrator the answer can be yes: it
			// may be a claim whose name was mistyped that is missing.
			who = personFrom(p, claims)
			who.InfoErr = fmt.Errorf("the token does not have everything that is needed (check the names of the claims, "+
				"and the scopes), and the user information could not be read: %w", err)
			if p.DecidesRoles() && who.GroupsErr == nil && lookup(claims, p.GroupsClaim) == nil {
				who.GroupsErr = who.InfoErr
			}
			return who, nil
		}
		// It is not signed, so it counts only for the person the token is about.
		if more["sub"] != claims["sub"] {
			return who, fmt.Errorf("%w: its user information is about somebody else than its token", ErrProvider)
		}
		// What it says it verified is the address it gives, which need not be the token's.
		if mail, have := claims["email"]; have && mail != more["email"] {
			delete(more, "email_verified")
		}
		for k, v := range more {
			if _, have := claims[k]; !have {
				claims[k] = v
			}
		}
	}
	return personFrom(p, claims), nil
}

func (c *Client) userinfo(ctx context.Context, m Metadata, access string) (map[string]any, error) {
	if _, err := c.checkURL("user information endpoint", m.UserinfoEndpoint); err != nil {
		return nil, err
	}
	req, err := http.NewRequest(http.MethodGet, m.UserinfoEndpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+access)
	out := map[string]any{}
	return out, c.call(ctx, "user information endpoint", req, &out)
}

// Printable makes text from a provider fit for a log line: one line, no control characters,
// and not too long.
func Printable(s string, max int) string {
	s = strings.Map(func(r rune) rune {
		if r < ' ' || r == 0x7f || (r >= 0x80 && r < 0xa0) || r == 0x2028 || r == 0x2029 || r == 0xfffd {
			return ' '
		}
		return r
	}, s)
	if r := []rune(s); len(r) > max {
		return string(r[:max]) + "..."
	}
	return s
}
