package sso

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/pratapdalai/vantage-nms/internal/model"
)

// clockSkew is how far apart the provider's clock and this one's may be.
const clockSkew = time.Minute

// signingMethods are those whose key the provider keeps to itself. The HMAC ones are left
// out: their key is the client secret, and with them accepted, a provider's public key can be
// passed off as one.
var signingMethods = []string{
	"RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "EdDSA",
}

type key struct {
	id, alg string
	pub     crypto.PublicKey
}

type jwk struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Use string `json:"use"`
	Alg string `json:"alg"`
	N   string `json:"n"`
	E   string `json:"e"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

func (j jwk) public() (crypto.PublicKey, error) {
	part := func(s string) ([]byte, error) { return base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "=")) }
	switch j.Kty {
	case "RSA":
		n, err1 := part(j.N)
		e, err2 := part(j.E)
		if err := errors.Join(err1, err2); err != nil {
			return nil, err
		}
		k := &rsa.PublicKey{N: new(big.Int).SetBytes(n)}
		if len(e) == 0 || len(e) > 4 {
			return nil, errors.New("unusual exponent")
		}
		for _, b := range e {
			k.E = k.E<<8 | int(b)
		}
		if k.N.BitLen() < 2048 || k.N.BitLen() > 8192 || k.E < 3 || k.E%2 == 0 {
			return nil, errors.New("weak or unusual RSA key")
		}
		return k, nil
	case "EC":
		curve := map[string]elliptic.Curve{
			"P-256": elliptic.P256(), "P-384": elliptic.P384(), "P-521": elliptic.P521(),
		}[j.Crv]
		if curve == nil {
			return nil, fmt.Errorf("unknown curve %.20q", j.Crv)
		}
		x, err1 := part(j.X)
		y, err2 := part(j.Y)
		if err := errors.Join(err1, err2); err != nil {
			return nil, err
		}
		size := (curve.Params().BitSize + 7) / 8
		if len(x) != size || len(y) != size {
			return nil, errors.New("coordinates of the wrong length")
		}
		// Refuses a point that is not on the curve.
		return ecdsa.ParseUncompressedPublicKey(curve, slices.Concat([]byte{4}, x, y))
	case "OKP":
		x, err := part(j.X)
		if err != nil {
			return nil, err
		}
		if j.Crv != "Ed25519" || len(x) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("unknown curve %.20q", j.Crv)
		}
		return ed25519.PublicKey(x), nil
	}
	return nil, fmt.Errorf("unknown kind of key %.20q", j.Kty)
}

// loadKeys reads the provider's keys. One that cannot be used is left out: a provider may
// publish kinds of key that are not known here, beside the one it signs with.
func (c *Client) loadKeys(ctx context.Context, m Metadata) ([]key, error) {
	var set struct {
		Keys []jwk `json:"keys"`
	}
	if err := c.get(ctx, "keys", m.JWKSURI, &set); err != nil {
		return nil, err
	}
	var out []key
	var why error
	for _, j := range set.Keys {
		if j.Use != "" && j.Use != "sig" {
			continue
		}
		pub, err := j.public()
		if err != nil {
			why = err
			continue
		}
		out = append(out, key{id: j.Kid, alg: j.Alg, pub: pub})
	}
	if len(out) == 0 {
		if why == nil {
			why = errors.New("there are none")
		}
		return nil, fmt.Errorf("%w: it has no key to check a signature with: %w", ErrProvider, why)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if k := c.known[m.Issuer]; k != nil {
		k.keys, k.keysAt = out, c.now()
	}
	return out, nil
}

// keysFor returns the keys that can have signed a token.
func (c *Client) keysFor(ctx context.Context, m Metadata, kid, alg string) ([]crypto.PublicKey, error) {
	c.mu.Lock()
	var have []key
	age := time.Duration(1 << 62)
	if k := c.known[m.Issuer]; k != nil && k.keys != nil {
		have, age = k.keys, c.now().Sub(k.keysAt)
	}
	c.mu.Unlock()

	pick := func(ks []key) (out []crypto.PublicKey) {
		for _, k := range ks {
			// A key says what it is for, where it says anything, and is used for that only.
			if (kid == "" || k.id == "" || k.id == kid) && (k.alg == "" || k.alg == alg) {
				out = append(out, k.pub)
			}
		}
		return out
	}
	if found := pick(have); len(found) > 0 && age < metadataTTL {
		return found, nil
	}
	if age > keysAgain {
		fresh, err := c.loadKeys(ctx, m)
		if err != nil {
			return nil, err
		}
		have = fresh
	}
	if found := pick(have); len(found) > 0 {
		return found, nil
	}
	return nil, fmt.Errorf("%w: its token is signed with a key it does not publish", ErrProvider)
}

// verify checks an ID token and returns its claims.
func (c *Client) verify(ctx context.Context, m Metadata, p model.SSOProvider, t tokens, nonce string) (map[string]any, error) {
	claims := jwt.MapClaims{}
	parser := jwt.NewParser(
		jwt.WithValidMethods(signingMethods),
		jwt.WithIssuer(m.Issuer),
		jwt.WithAudience(p.ClientID),
		jwt.WithExpirationRequired(),
		jwt.WithIssuedAt(),
		jwt.WithLeeway(clockSkew),
		jwt.WithTimeFunc(c.now),
	)
	_, err := parser.ParseWithClaims(t.IDToken, claims, func(tok *jwt.Token) (any, error) {
		// An extension the token says must be understood, and is not.
		if _, ok := tok.Header["crit"]; ok {
			return nil, errors.New("the token has an extension that is not known here")
		}
		kid, _ := tok.Header["kid"].(string)
		found, err := c.keysFor(ctx, m, kid, tok.Method.Alg())
		if err != nil {
			return nil, err
		}
		set := jwt.VerificationKeySet{}
		for _, k := range found {
			// The kind has to be right for the method, or the whole set is refused for one key
			// that happens to be of another kind.
			if fits(tok.Method, k) {
				set.Keys = append(set.Keys, k)
			}
		}
		if len(set.Keys) == 0 {
			return nil, errors.New("no key of the kind the token is signed with")
		}
		return set, nil
	})
	if err != nil {
		if errors.Is(err, jwt.ErrTokenExpired) || errors.Is(err, jwt.ErrTokenUsedBeforeIssued) || errors.Is(err, jwt.ErrTokenNotValidYet) {
			err = fmt.Errorf("%w (is this server's clock right?)", err)
		}
		return nil, fmt.Errorf("%w: its token was refused: %w", ErrProvider, err)
	}

	// The nonce ties the token to the browser that asked, so that a token meant for one
	// person cannot be put into another's session.
	got, _ := claims["nonce"].(string)
	if nonce == "" || subtle.ConstantTimeCompare([]byte(got), []byte(nonce)) != 1 {
		return nil, fmt.Errorf("%w: its token does not belong to this sign-in", ErrProvider)
	}
	// Who the token was made for, where that is not the same as who may read it.
	azp, hasAzp := claims["azp"].(string)
	aud, _ := claims.GetAudience()
	if (hasAzp && azp != p.ClientID) || (!hasAzp && len(aud) > 1) {
		return nil, fmt.Errorf("%w: its token was made for another client", ErrProvider)
	}
	if sub, _ := claims["sub"].(string); sub == "" || len(sub) > 255 {
		return nil, fmt.Errorf("%w: its token does not say who it is about", ErrProvider)
	}
	return claims, nil
}

func fits(m jwt.SigningMethod, k crypto.PublicKey) bool {
	switch m.(type) {
	case *jwt.SigningMethodRSA, *jwt.SigningMethodRSAPSS:
		_, ok := k.(*rsa.PublicKey)
		return ok
	case *jwt.SigningMethodECDSA:
		_, ok := k.(*ecdsa.PublicKey)
		return ok
	case *jwt.SigningMethodEd25519:
		_, ok := k.(ed25519.PublicKey)
		return ok
	}
	return false
}

// --- What the claims say -------------------------------------------------------

// ErrGroupsLeftOut is a provider that had too many groups to list and sent a note instead.
// Read as no groups at all, it would take the role away from exactly the people with the most.
var ErrGroupsLeftOut = errors.New("the person is in too many groups for the provider to list; " +
	"have it send only the groups assigned to this application")

// lookup finds a claim. The name can lead into nested ones, as in realm_access.roles, but one
// that has the dots in its own name comes first: some providers use addresses for names.
func lookup(claims map[string]any, name string) any {
	if v, ok := claims[name]; ok {
		return v
	}
	var at any = claims
	for _, part := range strings.Split(name, ".") {
		m, ok := at.(map[string]any)
		if !ok {
			return nil
		}
		if at, ok = m[part]; !ok {
			return nil
		}
	}
	return at
}

// personFrom reads the claims of a token that has been verified. Groups that cannot be read
// are not an error of the sign-in: who the person is, is known, and what follows from it for an
// administrator is for the store to say. See model.SSOPerson.GroupsErr.
func personFrom(p model.SSOProvider, claims map[string]any) model.SSOPerson {
	who := model.SSOPerson{}
	who.Subject, _ = claims["sub"].(string)
	who.Email, _ = lookup(claims, p.EmailClaim).(string)
	who.Email = strings.TrimSpace(who.Email)
	who.EmailTrusted = p.TrustEmail
	if p.EmailClaim == "email" {
		// The provider's word is about this claim and no other. Some send it as text.
		switch v := claims["email_verified"].(type) {
		case bool:
			who.EmailTrusted = who.EmailTrusted || v
		case string:
			who.EmailTrusted = who.EmailTrusted || v == "true"
		}
	}
	for _, c := range []string{"name", "preferred_username"} {
		if s, _ := claims[c].(string); who.Name == "" {
			who.Name = strings.TrimSpace(Printable(s, 200))
		}
	}

	unreadable := fmt.Errorf("%w: its claim %.80q is not a list of groups; if the list is inside of it, "+
		"name both, as in realm_access.roles", ErrProvider, p.GroupsClaim)
	switch v := lookup(claims, p.GroupsClaim).(type) {
	case nil:
		if names, ok := claims["_claim_names"].(map[string]any); ok {
			if _, left := names[p.GroupsClaim]; left {
				who.GroupsErr = ErrGroupsLeftOut
			}
		}
	case string:
		// One group, or none.
		if v != "" {
			who.Groups = []string{v}
		}
	case []any:
		names := 0
		for _, g := range v {
			if s, ok := g.(string); ok {
				names++
				if s != "" {
					who.Groups = append(who.Groups, s)
				}
			}
		}
		if len(v) > 0 && names == 0 {
			who.GroupsErr = unreadable // Of objects, for example.
		}
	default:
		who.GroupsErr = unreadable
	}
	if !p.DecidesRoles() {
		who.GroupsErr = nil // Nothing depends on them.
	}
	return who
}

// Check asks a provider for everything that can be asked without anybody signing in, for the
// form where it is set up. The notes are about what will not work, or not as expected.
func (c *Client) Check(ctx context.Context, p model.SSOProvider) (Metadata, []string, error) {
	c.Forget(p.Issuer)
	m, err := c.Discover(ctx, p.Issuer)
	if err != nil {
		return m, nil, err
	}
	if _, err := c.loadKeys(ctx, m); err != nil {
		return m, nil, err
	}
	notes := []string{}
	if len(m.PKCEMethods) > 0 && !slices.Contains(m.PKCEMethods, "S256") {
		notes = append(notes, "The provider does not say that it supports PKCE with S256, which every sign-in here uses.")
	}
	if len(m.ScopesSupported) > 0 {
		for _, s := range p.Scopes {
			if !slices.Contains(m.ScopesSupported, s) {
				notes = append(notes, fmt.Sprintf("The provider does not list the scope %q. It may refuse everybody because of it.", s))
			}
		}
	}
	if len(m.ClaimsSupported) > 0 {
		if p.DecidesRoles() && !slices.Contains(m.ClaimsSupported, p.GroupsClaim) {
			notes = append(notes, fmt.Sprintf("The provider does not list the claim %q. Some that send it do not, but it usually has to be turned on there.", p.GroupsClaim))
		}
		if !p.TrustEmail && !slices.Contains(m.ClaimsSupported, "email_verified") {
			notes = append(notes, "The provider does not list email_verified. If it does not send that, nobody new can get in unless its addresses are trusted.")
		}
	}
	return m, notes, nil
}
