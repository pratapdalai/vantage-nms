package sso

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/pratapdalai/vantage-nms/internal/model"
	"github.com/pratapdalai/vantage-nms/internal/oidcsim"
)

const back = "https://vantage.example.invalid/api/v1/auth/sso/sim/callback"

type rig struct {
	idp *oidcsim.Provider
	c   *Client
	p   model.SSOProvider
}

func newRig(t *testing.T) *rig {
	t.Helper()
	// A secret with the characters that only survive when it is encoded first.
	idp, err := oidcsim.Start("127.0.0.1:0", "vantage client", "s3cret:%/+ &")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = idp.Close() })
	idp.Redirects = []string{back}
	c, err := New(Config{AllowHosts: []string{"127.0.0.1"}})
	if err != nil {
		t.Fatal(err)
	}
	p := model.SSOProvider{Key: "sim", Name: "Sim", Issuer: idp.Issuer(), ClientID: "vantage client",
		RoleMap: []model.RoleGrant{{Group: "net-admins", Role: "admin"}}}
	p.Normalise()
	return &rig{idp, c, p}
}

// signIn plays the browser: to the provider, and back with what it was given.
func (r *rig) signIn(t *testing.T, edit func(*Flow)) (model.SSOPerson, url.Values, error) {
	t.Helper()
	f := NewFlow(1, "/")
	to, err := r.c.AuthURL(context.Background(), r.p, back, f)
	if err != nil {
		return model.SSOPerson{}, nil, err
	}
	hc := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := hc.Get(to)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	at, err := resp.Location()
	if err != nil {
		t.Fatalf("the provider did not send the browser back: HTTP %d, %v", resp.StatusCode, r.idp.Seen())
	}
	if edit != nil {
		edit(&f)
	}
	who, err := r.c.SignIn(context.Background(), r.p, r.idp.ClientSecret, back, at.Query().Get("code"), f)
	return who, at.Query(), err
}

func TestSignIn(t *testing.T) {
	r := newRig(t)
	r.idp.SetPerson(map[string]any{
		"sub": "u-7", "email": "asha@example.invalid", "email_verified": true, "name": "Asha",
		"groups": []string{"net-admins", "staff"},
	})
	who, _, err := r.signIn(t, nil)
	if err != nil {
		t.Fatal(err)
	}
	if who.Subject != "u-7" || who.Email != "asha@example.invalid" || !who.EmailTrusted ||
		who.Name != "Asha" || r.p.RoleFor(who.Groups) != "admin" {
		t.Fatalf("got %+v", who)
	}
}

// A token that is wrong in any one way is refused, whatever else about it is right.
func TestBadProviders(t *testing.T) {
	r := newRig(t)
	for _, m := range []oidcsim.Misbehaviour{
		oidcsim.BadSignature, oidcsim.WrongIssuer, oidcsim.WrongAudience, oidcsim.WrongNonce,
		oidcsim.NoNonce, oidcsim.OtherClient, oidcsim.Expired, oidcsim.NoExpiry, oidcsim.Unsigned,
		oidcsim.HMACPublicKey, oidcsim.HMACSecret, oidcsim.UnknownKey, oidcsim.Critical,
		oidcsim.NoSubject, oidcsim.NoIDToken, oidcsim.TokenError, oidcsim.TokenRedirect,
		oidcsim.TokenHuge, oidcsim.UserinfoOther,
	} {
		t.Run(string(m), func(t *testing.T) {
			r.idp.Behave(m)
			who, _, err := r.signIn(t, nil)
			if err == nil {
				t.Fatalf("let in %+v", who)
			}
			if !errors.Is(err, ErrProvider) {
				t.Errorf("not reported as the provider's: %v", err)
			}
			if strings.ContainsAny(err.Error(), "\r\n") {
				t.Errorf("the provider put a line of its own into the log: %q", err)
			}
		})
	}
	r.idp.Behave(oidcsim.Good)
	if _, _, err := r.signIn(t, nil); err != nil {
		t.Fatalf("a good token is refused after the bad ones: %v", err)
	}
}

func TestVerifierIsNeeded(t *testing.T) {
	r := newRig(t)
	if _, _, err := r.signIn(t, func(f *Flow) { f.Verifier = "guessed" }); err == nil {
		t.Fatal("a code was exchanged without the verifier")
	}
}

func TestCodeWorksOnce(t *testing.T) {
	r := newRig(t)
	f := NewFlow(1, "/")
	_, q, err := r.signIn(t, func(g *Flow) { f = *g })
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.c.SignIn(context.Background(), r.p, r.idp.ClientSecret, back, q.Get("code"), f); err == nil {
		t.Fatal("the same code worked twice")
	}
}

// Providers change their keys without saying so, and the first token with the new one must
// not be refused. Tokens with made-up keys must not have the keys read each time.
func TestKeyRotation(t *testing.T) {
	r := newRig(t)
	now := time.Now()
	r.c.now = func() time.Time { return now }
	if _, _, err := r.signIn(t, nil); err != nil {
		t.Fatal(err)
	}
	if err := r.idp.Rotate(); err != nil {
		t.Fatal(err)
	}
	now = now.Add(keysAgain + time.Second)
	if _, _, err := r.signIn(t, nil); err != nil {
		t.Fatalf("after the key changed: %v", err)
	}
	before := r.idp.Seen()[1]
	r.idp.Behave(oidcsim.UnknownKey)
	for range 5 {
		if _, _, err := r.signIn(t, nil); err == nil {
			t.Fatal("a token with an unknown key was accepted")
		}
	}
	if after := r.idp.Seen()[1]; after != before {
		t.Errorf("the keys were read again for made-up tokens: %s, then %s", before, after)
	}
}

func TestClaimsFromUserinfo(t *testing.T) {
	r := newRig(t)
	r.idp.Behave(oidcsim.UserinfoOnly)
	r.idp.SetPerson(map[string]any{"sub": "u-1", "email": "a@example.invalid", "email_verified": true,
		"groups": []string{"net-admins"}})
	who, _, err := r.signIn(t, nil)
	if err != nil {
		t.Fatal(err)
	}
	if who.Email != "a@example.invalid" || !who.EmailTrusted || len(who.Groups) != 1 {
		t.Fatalf("got %+v", who)
	}
}

// The user information cannot be had, because the token for it is for something else or the
// answer is signed. Who the person is, the token has shown, so that is not lost with it.
func TestWithoutTheUserinfo(t *testing.T) {
	for _, how := range []oidcsim.Misbehaviour{oidcsim.UserinfoNo, oidcsim.UserinfoJWT} {
		t.Run(string(how), func(t *testing.T) {
			r := newRig(t)
			r.idp.Behave(how)
			who := func() model.SSOPerson {
				t.Helper()
				who, _, err := r.signIn(t, nil)
				if err != nil || who.Subject != "u-1" {
					t.Fatalf("got %+v, %v", who, err)
				}
				return who
			}
			all := map[string]any{"sub": "u-1", "email": "a@example.invalid", "email_verified": true, "groups": []string{"net-admins"}}
			r.idp.SetPerson(all)
			if got := who(); got.InfoErr != nil || got.GroupsErr != nil || len(got.Groups) != 1 {
				t.Errorf("nothing was missing: %+v", got)
			}

			r.p.GroupsClaim = "gruops"
			if got := who(); got.GroupsErr == nil || !errors.Is(got.GroupsErr, ErrProvider) || !got.EmailTrusted {
				t.Errorf("without the groups: %+v", got)
			}
			r.p.RoleMap = nil
			if got := who(); got.GroupsErr != nil {
				t.Errorf("the groups decide nothing: %+v", got)
			}

			r.p.RoleMap, r.p.GroupsClaim, r.p.EmailClaim = []model.RoleGrant{{Group: "net-admins", Role: "admin"}}, "groups", "maill"
			if got := who(); got.InfoErr == nil || got.Email != "" || got.GroupsErr != nil || len(got.Groups) != 1 {
				t.Errorf("without the address: %+v", got)
			}
		})
	}
}

func TestIssuerMustNameItself(t *testing.T) {
	r := newRig(t)
	r.p.Issuer += "/"
	if _, err := r.c.Discover(context.Background(), r.p.Issuer); err == nil || !strings.Contains(err.Error(), "calls itself") {
		t.Fatalf("got %v", err)
	}
}

// A provider on this host, or without TLS, is only for whoever runs the server to allow.
func TestAddressesRefused(t *testing.T) {
	r := newRig(t)
	strict, err := New(Config{})
	if err != nil {
		t.Fatal(err)
	}
	for _, issuer := range []string{
		r.p.Issuer, "http://login.example.invalid", "https://127.0.0.1:9", "https://169.254.169.254/latest",
	} {
		if _, err := strict.Discover(context.Background(), issuer); err == nil {
			t.Errorf("%s was asked", issuer)
		}
	}
}

func TestPersonFromClaims(t *testing.T) {
	base := func() map[string]any {
		return map[string]any{"sub": "1", "email": "a@example.invalid", "email_verified": true}
	}
	p := model.SSOProvider{RoleMap: []model.RoleGrant{{Group: "g", Role: "viewer"}}}
	p.Normalise()

	t.Run("not verified", func(t *testing.T) {
		for _, v := range []any{false, "false", nil, 1.0, "TRUE "} {
			c := base()
			c["email_verified"] = v
			if personFrom(p, c).EmailTrusted {
				t.Errorf("email_verified %v: trusted", v)
			}
		}
	})
	t.Run("another claim than email", func(t *testing.T) {
		// What the provider verified is "email". It says nothing about this one.
		q := p
		q.EmailClaim = "upn"
		c := base()
		c["upn"] = "admin@example.invalid"
		if who := personFrom(q, c); who.EmailTrusted || who.Email != "admin@example.invalid" {
			t.Errorf("got %+v", who)
		}
	})
	t.Run("nested groups", func(t *testing.T) {
		q := p
		q.GroupsClaim = "realm_access.roles"
		c := base()
		c["realm_access"] = map[string]any{"roles": []any{"g", 7.0, ""}}
		if who := personFrom(q, c); who.GroupsErr != nil || len(who.Groups) != 1 {
			t.Errorf("got %+v", who)
		}
	})
	t.Run("a name with dots", func(t *testing.T) {
		q := p
		q.GroupsClaim = "https://example.invalid/groups"
		c := base()
		c["https://example.invalid/groups"] = "g"
		if who := personFrom(q, c); who.GroupsErr != nil || len(who.Groups) != 1 {
			t.Errorf("got %+v", who)
		}
	})
	t.Run("too many groups", func(t *testing.T) {
		c := base()
		c["_claim_names"] = map[string]any{"groups": "src1"}
		if who := personFrom(p, c); !errors.Is(who.GroupsErr, ErrGroupsLeftOut) || who.Subject != "1" {
			t.Errorf("got %+v", who)
		}
	})
	t.Run("not a list", func(t *testing.T) {
		for _, v := range []any{map[string]any{"g": true}, 7.0, true, []any{map[string]any{"name": "g"}}} {
			c := base()
			c["groups"] = v
			who := personFrom(p, c)
			if !errors.Is(who.GroupsErr, ErrProvider) || len(who.Groups) != 0 || who.Email != "a@example.invalid" {
				t.Errorf("%v: got %+v", v, who)
			}
			// Where roles are managed here, nothing depends on them.
			free := p
			free.RoleMap = nil
			if who := personFrom(free, c); who.GroupsErr != nil {
				t.Errorf("%v: got %v although groups decide nothing", v, who.GroupsErr)
			}
		}
	})
	t.Run("no groups", func(t *testing.T) {
		for _, v := range []any{nil, "", []any{}, []any{""}} {
			c := base()
			c["groups"] = v
			if who := personFrom(p, c); who.GroupsErr != nil || len(who.Groups) != 0 {
				t.Errorf("%v: got %+v", v, who)
			}
		}
	})
}

func TestFlow(t *testing.T) {
	k := []byte("a key")
	f := NewFlow(3, "/devices?x=1")
	sealed := f.Seal(k)
	got, err := OpenFlow(k, sealed, f.State)
	if err != nil || got != f {
		t.Fatalf("got %+v, %v", got, err)
	}
	old := f
	old.Expires = time.Now().Add(-time.Second).Unix()
	for name, try := range map[string][2]string{
		"another state": {sealed, "x"},
		"no state":      {sealed, ""},
		"no cookie":     {"", f.State},
		"changed":       {"A" + sealed[1:], f.State},
		"unsigned":      {strings.SplitN(sealed, ".", 2)[0] + ".", f.State},
		"too old":       {old.Seal(k), f.State},
		"another key":   {f.Seal([]byte("other")), f.State},
	} {
		if _, err := OpenFlow(k, try[0], try[1]); !errors.Is(err, ErrFlow) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestSafeReturn(t *testing.T) {
	for in, want := range map[string]string{
		"/devices": "/devices", "/alerts?state=open": "/alerts?state=open",
		"": "/", "devices": "/", "//evil.invalid": "/", `/\evil.invalid`: "/", "https://evil.invalid": "/",
		"/\t/evil.invalid": "/", "/api/v1/auth/logout": "/", "javascript:alert(1)": "/",
	} {
		if got := SafeReturn(in); got != want {
			t.Errorf("SafeReturn(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestCheck(t *testing.T) {
	r := newRig(t)
	r.p.Scopes = []string{"openid", "roles"}
	r.p.GroupsClaim = "roles"
	m, notes, err := r.c.Check(context.Background(), r.p)
	if err != nil || m.TokenEndpoint == "" {
		t.Fatalf("got %+v, %v", m, err)
	}
	if len(notes) != 2 {
		t.Errorf("notes: %q", notes)
	}
	r.idp.Behave(oidcsim.Down)
	if _, _, err := r.c.Check(context.Background(), r.p); err == nil {
		t.Error("a provider that is down passed")
	}
}
