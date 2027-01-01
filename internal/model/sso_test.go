package model

import "testing"

func TestRoleFor(t *testing.T) {
	p := SSOProvider{RoleMap: []RoleGrant{{"viewers", "viewer"}, {"admins", "admin"}, {"noc", "operator"}}}
	for _, c := range []struct {
		groups []string
		def    string
		want   string
	}{
		{[]string{"noc", "viewers"}, "", "operator"},
		{[]string{"viewers", "admins"}, "", "admin"},
		{[]string{"Admins"}, "", ""},
		{nil, "", ""},
		{nil, "viewer", "viewer"},
		{[]string{"viewers"}, "operator", "operator"},
	} {
		p.DefaultRole = c.def
		if got := p.RoleFor(c.groups); got != c.want {
			t.Errorf("RoleFor(%v) with default %q = %q, want %q", c.groups, c.def, got, c.want)
		}
	}
}

func TestDomainAllowed(t *testing.T) {
	p := SSOProvider{AllowedDomains: []string{"example.com"}}
	for addr, want := range map[string]bool{
		"a@example.com": true, "a@EXAMPLE.com": true, "a@sub.example.com": false,
		"a@example.com.evil.net": false, "example.com": false, "a@evil.net@example.com": true, "": false,
	} {
		if got := p.DomainAllowed(addr); got != want {
			t.Errorf("DomainAllowed(%q) = %v", addr, got)
		}
	}
}

func TestSSOProviderValidate(t *testing.T) {
	good := func() SSOProvider {
		p := SSOProvider{Key: "entra", Name: "Work", Issuer: "https://login.example.com/x", ClientID: "c",
			DefaultRole: "viewer", CreateAccounts: true}
		p.Normalise()
		return p
	}
	if err := good().Validate(); err != nil {
		t.Fatal(err)
	}
	for name, edit := range map[string]func(*SSOProvider){
		"key":           func(p *SSOProvider) { p.Key = "a/b" },
		"no name":       func(p *SSOProvider) { p.Name = "" },
		"issuer":        func(p *SSOProvider) { p.Issuer = "login.example.com" },
		"whole address": func(p *SSOProvider) { p.Issuer += "/.well-known/openid-configuration" },
		"placeholder":   func(p *SSOProvider) { p.Issuer = "https://login.example.com/{tenantid}/v2.0" },
		"role":          func(p *SSOProvider) { p.DefaultRole = "root" },
		"group role":    func(p *SSOProvider) { p.RoleMap = []RoleGrant{{"g", "root"}} },
		"no group":      func(p *SSOProvider) { p.RoleMap = []RoleGrant{{"", "admin"}} },
		"hours":         func(p *SSOProvider) { p.SessionHours = 13 },
		"domain":        func(p *SSOProvider) { p.AllowedDomains = []string{"*.example.com"} },
		"nobody":        func(p *SSOProvider) { p.DefaultRole = "" },
	} {
		p := good()
		edit(&p)
		if p.Validate() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestNormalisePublicURL(t *testing.T) {
	if got, err := NormalisePublicURL(" https://Vantage.Example.com:8443/ "); err != nil || got != "https://vantage.example.com:8443" {
		t.Errorf("got %q, %v", got, err)
	}
	for _, bad := range []string{"vantage.example.com", "https://a/b", "https://u@a", "ftp://a", "https://a?x=1"} {
		if _, err := NormalisePublicURL(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestMayShutOutAdmins(t *testing.T) {
	base := func() SSOProvider {
		p := SSOProvider{Name: "Work", RoleMap: []RoleGrant{{"admins", "admin"}, {"noc", "operator"}},
			AllowedDomains: []string{"example.com"}, TrustEmail: true}
		p.Normalise()
		return p
	}
	// there: whether the change can shut an administrator out. back: whether undoing it can.
	for name, c := range map[string]struct {
		edit        func(*SSOProvider)
		there, back bool
	}{
		"nothing":             {func(p *SSOProvider) {}, false, false},
		"name and hours":      {func(p *SSOProvider) { p.Name, p.SessionHours, p.CreateAccounts = "Other", 2, true }, false, false},
		"off":                 {func(p *SSOProvider) { p.Enabled = true }, false, false},
		"another group":       {func(p *SSOProvider) { p.RoleMap[0].Group = "admisn" }, true, true},
		"one more group":      {func(p *SSOProvider) { p.RoleMap = append(p.RoleMap, RoleGrant{"more", "admin"}) }, false, true},
		"a lower role for it": {func(p *SSOProvider) { p.RoleMap[0].Role = "viewer" }, true, false},
		"another viewer":      {func(p *SSOProvider) { p.RoleMap[1].Group = "helpdesk" }, false, false},
		"viewer by default":   {func(p *SSOProvider) { p.DefaultRole = "viewer" }, false, false},
		"admin by default":    {func(p *SSOProvider) { p.DefaultRole = "admin" }, false, true},
		"roles managed here":  {func(p *SSOProvider) { p.RoleMap = nil }, false, true},
		"another claim":       {func(p *SSOProvider) { p.GroupsClaim = "realm_access" }, true, true},
		"scopes":              {func(p *SSOProvider) { p.Scopes = append([]string{}, "openid", "groups") }, true, true},
		"scopes in order":     {func(p *SSOProvider) { p.Scopes = []string{"profile", "openid", "email"} }, false, false},
		"no domains":          {func(p *SSOProvider) { p.AllowedDomains = nil }, false, true},
		"one more domain":     {func(p *SSOProvider) { p.AllowedDomains = append(p.AllowedDomains, "example.net") }, false, true},
		"another domain":      {func(p *SSOProvider) { p.AllowedDomains = []string{"exmaple.com"} }, true, true},
		"another address":     {func(p *SSOProvider) { p.EmailClaim = "upn" }, true, true},
		"less trust":          {func(p *SSOProvider) { p.TrustEmail = false }, true, false},
		"nothing asked": {func(p *SSOProvider) {
			p.RoleMap, p.AllowedDomains, p.GroupsClaim, p.EmailClaim, p.TrustEmail = nil, nil, "x", "y", false
		}, false, true},
	} {
		before, p := base(), base()
		c.edit(&p)
		if got := p.MayShutOutAdmins(before); got != c.there {
			t.Errorf("%s: got %v, want %v", name, got, c.there)
		}
		if got := before.MayShutOutAdmins(p); got != c.back {
			t.Errorf("%s, undone: got %v, want %v", name, got, c.back)
		}
	}
}

func TestOnlyCorrects(t *testing.T) {
	base := func() SSOProvider {
		p := SSOProvider{ID: 3, Key: "work", Name: "Work", Issuer: "https://a", ClientID: "c", Enabled: true, CreateAccounts: true,
			RoleMap: []RoleGrant{{"admins", "admin"}}, AllowedDomains: []string{"example.com"}}
		p.Normalise()
		return p
	}
	for name, c := range map[string]struct {
		edit func(*SSOProvider)
		want bool
	}{
		"nothing":        {func(p *SSOProvider) {}, true},
		"the groups":     {func(p *SSOProvider) { p.RoleMap = nil }, true},
		"everybody else": {func(p *SSOProvider) { p.DefaultRole = "viewer" }, true},
		"the claims":     {func(p *SSOProvider) { p.GroupsClaim, p.EmailClaim, p.TrustEmail = "roles", "upn", true }, true},
		"the scopes":     {func(p *SSOProvider) { p.Scopes = []string{"openid"} }, true},
		"the domains":    {func(p *SSOProvider) { p.AllowedDomains = nil }, true},
		"another one":    {func(p *SSOProvider) { p.ID = 4 }, false},
		"the key":        {func(p *SSOProvider) { p.Key = "other" }, false},
		"the name":       {func(p *SSOProvider) { p.Name = "Other" }, false},
		"the issuer":     {func(p *SSOProvider) { p.Issuer = "https://b" }, false},
		"the client":     {func(p *SSOProvider) { p.ClientID = "d" }, false},
		"off":            {func(p *SSOProvider) { p.Enabled = false }, false},
		"accounts":       {func(p *SSOProvider) { p.CreateAccounts = false }, false},
		"the hours":      {func(p *SSOProvider) { p.SessionHours = 12 }, false},
	} {
		p := base()
		if c.edit(&p); p.OnlyCorrects(base()) != c.want {
			t.Errorf("%s: want %v", name, c.want)
		}
	}
}
