package model

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
)

// SSOProvider is an OpenID Connect identity provider people may sign in through.
//
// There is no field for the client secret, here or in anything the API returns. HasSecret
// says whether one is stored.
type SSOProvider struct {
	ID       int64  `json:"id"`
	TenantID int64  `json:"-"`
	Key      string `json:"key"`
	Name     string `json:"name"`
	Issuer   string `json:"issuer"`
	ClientID string `json:"client_id"`

	HasSecret bool     `json:"has_secret"`
	Enabled   bool     `json:"enabled"`
	Scopes    []string `json:"scopes"`

	EmailClaim  string `json:"email_claim"`
	GroupsClaim string `json:"groups_claim"`
	// RoleMap decides roles by group. While it is empty, roles are managed here and the
	// provider has no say in them.
	RoleMap []RoleGrant `json:"role_map"`
	// DefaultRole is for somebody no group matches. Empty refuses them.
	DefaultRole string `json:"default_role"`

	AllowedDomains []string `json:"allowed_domains"`
	// TrustEmail accepts an address the provider does not say it has verified.
	TrustEmail     bool `json:"trust_email"`
	CreateAccounts bool `json:"create_accounts"`
	SessionHours   int  `json:"session_hours"`

	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
	UpdatedBy string    `json:"updated_by"`

	// People is how many accounts have signed in through it, and LastLoginAt when one
	// last did. A provider nobody has ever got through is one that does not work yet.
	People      int        `json:"people"`
	LastLoginAt *time.Time `json:"last_login_at,omitempty"`
}

// RoleGrant gives a role to the members of a group.
type RoleGrant struct {
	Group string `json:"group"`
	Role  string `json:"role"`
}

// AuthSettings are the choices about signing in that hold for everybody.
type AuthSettings struct {
	RequireSSO bool      `json:"require_sso"`
	PublicURL  string    `json:"public_url"`
	UpdatedAt  time.Time `json:"updated_at,omitzero"`
	UpdatedBy  string    `json:"updated_by,omitempty"`
}

var ssoKeyRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,39}$`)

// roleRank orders the roles, so that the highest of several can be found.
var roleRank = map[string]int{"viewer": 1, "operator": 2, "admin": 3}

// Normalise tidies what was typed and fills in what was left out.
func (p *SSOProvider) Normalise() {
	p.Key = strings.ToLower(strings.TrimSpace(p.Key))
	p.Name = strings.TrimSpace(p.Name)
	// Not its trailing slash: an issuer is compared exactly, and Auth0's ends in one.
	p.Issuer = strings.TrimSpace(p.Issuer)
	p.ClientID = strings.TrimSpace(p.ClientID)
	p.EmailClaim = strings.TrimSpace(p.EmailClaim)
	if p.EmailClaim == "" {
		p.EmailClaim = "email"
	}
	p.GroupsClaim = strings.TrimSpace(p.GroupsClaim)
	if p.GroupsClaim == "" {
		p.GroupsClaim = "groups"
	}
	p.DefaultRole = strings.ToLower(strings.TrimSpace(p.DefaultRole))
	if p.SessionHours == 0 {
		p.SessionHours = 8
	}

	scopes := []string{"openid"}
	if len(p.Scopes) == 0 {
		scopes = append(scopes, "email", "profile")
	}
	seen := map[string]bool{"openid": true, "": true}
	for _, s := range p.Scopes {
		if s = strings.TrimSpace(s); !seen[s] {
			seen[s] = true
			scopes = append(scopes, s)
		}
	}
	p.Scopes = scopes

	domains := []string{}
	for _, d := range p.AllowedDomains {
		if d = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(d), "@")); d != "" {
			domains = append(domains, d)
		}
	}
	p.AllowedDomains = domains

	grants := []RoleGrant{}
	for _, g := range p.RoleMap {
		g.Group = strings.TrimSpace(g.Group)
		g.Role = strings.ToLower(strings.TrimSpace(g.Role))
		if g.Group != "" || g.Role != "" {
			grants = append(grants, g)
		}
	}
	p.RoleMap = grants
}

// Validate says what is wrong with a provider, in words for whoever filled in the form.
func (p SSOProvider) Validate() error {
	if !ssoKeyRe.MatchString(p.Key) {
		return errors.New("the short name may have lower-case letters, digits and hyphens, and at most 40 of them")
	}
	if p.Name == "" || len([]rune(p.Name)) > 60 {
		return errors.New("a name of at most 60 characters is required; it is what the sign-in button says")
	}
	if p.ClientID == "" || len(p.ClientID) > 500 {
		return errors.New("the client ID is required")
	}
	u, err := url.Parse(p.Issuer)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return errors.New("the issuer must be a full address, such as https://login.example.com/realms/main")
	}
	if u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return errors.New("the issuer cannot have a query, a fragment or a user name in it")
	}
	if strings.HasSuffix(u.Path, "/.well-known/openid-configuration") {
		return errors.New("give the issuer alone, without /.well-known/openid-configuration")
	}
	if strings.ContainsAny(p.Issuer, "{}") {
		return errors.New("the issuer still has a placeholder in it")
	}
	for _, s := range p.Scopes {
		if strings.ContainsAny(s, " \t\r\n\"\\") || len(s) > 200 {
			return fmt.Errorf("%q is not a scope", s)
		}
	}
	if len(p.Scopes) > 30 || len(p.RoleMap) > 200 || len(p.AllowedDomains) > 100 {
		return errors.New("there are too many scopes, groups or domains")
	}
	if p.DefaultRole != "" && roleRank[p.DefaultRole] == 0 {
		return errors.New("the role for everybody else must be admin, operator, viewer or none")
	}
	for _, g := range p.RoleMap {
		if g.Group == "" || len(g.Group) > 500 {
			return errors.New("each role needs the group that gets it")
		}
		if roleRank[g.Role] == 0 {
			return fmt.Errorf("the role of the group %q must be admin, operator or viewer", g.Group)
		}
	}
	for _, d := range p.AllowedDomains {
		if strings.ContainsAny(d, "@ /*") || !strings.Contains(d, ".") {
			return fmt.Errorf("%q is not a mail domain", d)
		}
	}
	if p.SessionHours < 1 || p.SessionHours > 12 {
		return errors.New("a session can last from 1 to 12 hours")
	}
	if len(p.RoleMap) == 0 && p.DefaultRole == "" && p.CreateAccounts {
		return errors.New("nobody could get in for the first time: map a group to a role, or give a role to everybody else")
	}
	return nil
}

// DecidesRoles reports whether the provider and not this product manages roles.
func (p SSOProvider) DecidesRoles() bool { return len(p.RoleMap) > 0 }

// MayShutOutAdmins reports whether with p, somebody can be turned away or lose the
// administrator role whom the settings before let in with it. The other way round it says
// whether p may let in an administrator whom those turned away.
//
// It is about what could happen to anybody and not to the people there are, since what the
// provider would say about them now is not known. A new name or secret, one more group or one
// more domain take nothing from anybody.
func (p SSOProvider) MayShutOutAdmins(before SSOProvider) bool {
	lost := func(old, now []string) bool {
		return slices.ContainsFunc(old, func(s string) bool { return !slices.Contains(now, s) })
	}
	if !p.DecidesRoles() && len(p.AllowedDomains) == 0 {
		return false // Nothing is asked of anybody who is known.
	}
	// What the provider sends depends on the scopes, and one more can change it as well.
	if lost(before.Scopes, p.Scopes) || lost(p.Scopes, before.Scopes) {
		return true
	}
	if p.DecidesRoles() {
		if !before.DecidesRoles() || p.GroupsClaim != before.GroupsClaim ||
			(before.DefaultRole == "admin" && p.DefaultRole != "admin") ||
			lost(before.adminGroups(), p.adminGroups()) {
			return true
		}
	}
	return len(p.AllowedDomains) > 0 && (len(before.AllowedDomains) == 0 ||
		lost(before.AllowedDomains, p.AllowedDomains) ||
		p.EmailClaim != before.EmailClaim || (before.TrustEmail && !p.TrustEmail))
}

// OnlyCorrects reports whether p differs from before in nothing but what decides who is let in
// and as what. That is all that somebody may change who was let in only to correct it: not where
// the provider is, whether it is on, or who gets an account.
func (p SSOProvider) OnlyCorrects(before SSOProvider) bool {
	return p.ID == before.ID && p.Key == before.Key && p.Name == before.Name && p.Issuer == before.Issuer &&
		p.ClientID == before.ClientID && p.Enabled == before.Enabled &&
		p.CreateAccounts == before.CreateAccounts && p.SessionHours == before.SessionHours
}

func (p SSOProvider) adminGroups() (out []string) {
	for _, g := range p.RoleMap {
		if g.Role == "admin" {
			out = append(out, g.Group)
		}
	}
	return out
}

// RoleFor is the highest role any of the groups has, else the default. It is empty for
// somebody who has none and is therefore not to be let in.
//
// Groups are compared exactly. Some providers have two that differ in case only, and to
// guess that they are the same is to give a role to people nobody gave it to.
func (p SSOProvider) RoleFor(groups []string) string {
	in := make(map[string]bool, len(groups))
	for _, g := range groups {
		in[g] = true
	}
	best := p.DefaultRole
	for _, g := range p.RoleMap {
		if in[g.Group] && roleRank[g.Role] > roleRank[best] {
			best = g.Role
		}
	}
	return best
}

// DomainAllowed reports whether an address is in one of the allowed domains, of which
// having none is no limit. A subdomain is not its parent.
func (p SSOProvider) DomainAllowed(email string) bool {
	if len(p.AllowedDomains) == 0 {
		return true
	}
	at := strings.LastIndexByte(email, '@')
	if at < 0 {
		return false
	}
	domain := strings.ToLower(email[at+1:])
	for _, d := range p.AllowedDomains {
		if d == domain {
			return true
		}
	}
	return false
}

// SSOPerson is somebody a provider has vouched for.
type SSOPerson struct {
	Subject string
	Email   string
	// EmailTrusted is whether the address may be relied on: the provider says that it
	// verified it, or an administrator said to take its word.
	EmailTrusted bool
	Name         string
	Groups       []string
	// GroupsErr is why the groups are not known, where the provider decides roles by them and
	// sent something that cannot be read as a list. That is not the same as having none, which
	// would take the role away from everybody.
	GroupsErr error
	// InfoErr is why the provider's user information could not be read, where something that is
	// needed was not in the token.
	InfoErr error
}

// NormalisePublicURL checks and tidies the address people reach this product at.
func NormalisePublicURL(raw string) (string, error) {
	raw = strings.TrimRight(strings.TrimSpace(raw), "/")
	if raw == "" {
		return "", nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return "", errors.New("the address must be a full one, such as https://vantage.example.com")
	}
	if u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return "", errors.New("the address is only the scheme, the host and the port, with nothing after them")
	}
	return strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host), nil
}
