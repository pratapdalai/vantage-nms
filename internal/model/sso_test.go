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
