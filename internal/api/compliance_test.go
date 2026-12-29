package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/pratapdalai/vantage-nms/internal/auth"
	"github.com/pratapdalai/vantage-nms/internal/devconf"
	"github.com/pratapdalai/vantage-nms/internal/drivers"
	"github.com/pratapdalai/vantage-nms/internal/model"
	"github.com/pratapdalai/vantage-nms/internal/store"
)

func weakSecret(name string, words ...string) model.ComplianceRule {
	return model.ComplianceRule{Name: name, Kind: model.RuleWeakSecret, Wordlist: words}
}

func policyOf(rules ...model.ComplianceRule) model.CompliancePolicy {
	return model.CompliancePolicy{
		Name: "p", Severity: model.ComplianceHigh, Kind: model.ConfigRunning,
		Enabled: true, Rules: rules,
	}
}

func requestAs(role store.Role) *http.Request {
	r := httptest.NewRequest("GET", "/", nil)
	return r.WithContext(context.WithValue(r.Context(), claimsKey,
		&auth.Claims{TenantID: 1, Email: "someone@example.test", Role: string(role)}))
}

// A credential check answers "does this device use X" for an X the author chose. These
// pin who may choose a new X.
func TestAnyoneWhoMayWriteCanUseTheBuiltInDefaults(t *testing.T) {
	g := gateCredentials(policyOf(weakSecret("defaults", "public", "private", "cisco")), nil)
	if g != (credentialGate{}) || g.refusal() != "" {
		t.Errorf("the built-in defaults were gated: %+v %q", g, g.refusal())
	}
}

func TestANewCandidateIsCountedOnceHoweverOftenItAppears(t *testing.T) {
	g := gateCredentials(policyOf(
		weakSecret("a", "public", "Zebra-Quartz-77"),
		weakSecret("b", "Zebra-Quartz-77", "Heron-Basalt-12"),
	), nil)
	if g.Fresh != 2 || g.Site != 2 {
		t.Errorf("counted %+v, want 2 new of 2", g)
	}
}

func TestAPolicyWithASiteCredentialCanStillBeMaintained(t *testing.T) {
	// Without this an operator could not edit any other rule of a policy to which an
	// administrator had once added a credential.
	stored := policyOf(weakSecret("site", "public", "Zebra-Quartz-77", "Heron-Basalt-12"))
	stored.Selector = model.Selector{DeviceIDs: []int64{4, 9}}

	edited := policyOf(
		weakSecret("site, renamed", "Heron-Basalt-12", "public", "Zebra-Quartz-77"), // reordered too
		model.ComplianceRule{Name: "x", Kind: model.RuleForbidden, Pattern: "x"},
		weakSecret("defaults", "public"),
	)
	edited.Rules[0].Remediation = "rotate it"
	edited.Selector = model.Selector{DeviceIDs: []int64{9, 4}}
	edited.Enabled, edited.Severity, edited.Name = false, model.ComplianceLow, "another name"
	if g := gateCredentials(edited, &stored); g.refusal() != "" || g.Site != 2 {
		t.Errorf("an ordinary edit was refused: %+v %q", g, g.refusal())
	}
	// Dropping the rule asks nothing, so it leaves the scope free to change as well.
	edited.Rules = edited.Rules[1:]
	edited.Selector = model.Selector{}
	if g := gateCredentials(edited, &stored); g.refusal() != "" {
		t.Errorf("removing the rule was refused: %q", g.refusal())
	}
	// But approval belongs to that policy. It is not a way to carry a word into a new
	// one, whose scope an administrator has never looked at.
	if g := gateCredentials(stored, nil); g.Fresh != 2 {
		t.Errorf("counted %+v against no stored policy, want 2 new", g)
	}
}

// A stored rule comes back from JSON without the lists it had nothing in, and a draft has
// been normalised into having empty ones. An operator correcting a typo is not regrouping
// anybody's credentials.
func TestAListLeftOutAndOneGivenEmptyAreTheSameQuestion(t *testing.T) {
	stored := policyOf(weakSecret("site", "public", "Zebra-Quartz-77"))
	b, err := json.Marshal(stored)
	if err != nil {
		t.Fatal(err)
	}
	var fromDB model.CompliancePolicy
	if err := json.Unmarshal(b, &fromDB); err != nil {
		t.Fatal(err)
	}
	draft := fromDB
	draft.Rules = append([]model.ComplianceRule(nil), fromDB.Rules...)
	draft.Description = "typo fixed"
	draft.Rules[0].Platforms, draft.Rules[0].Classes = []string{}, []model.SecretClass{}
	draft.Selector = model.Selector{Platforms: []string{}, DeviceIDs: []int64{}}
	if g := gateCredentials(draft, &fromDB); g.refusal() != "" {
		t.Errorf("an edit that changed nothing about the question was refused: %+v", g)
	}
}

// What an administrator approved is a question, not a list of words. Each of these uses
// only approved words and asks something else with them.
func TestApprovedWordsCannotBeAskedADifferentQuestion(t *testing.T) {
	stored := policyOf(weakSecret("site", "public", "Zebra-Quartz-77", "Heron-Basalt-12"))
	stored.Rules[0].Classes = []model.SecretClass{model.SecretCommunity}
	stored.Rules[0].Platforms = []string{"iosxe"}
	stored.Selector = model.Selector{DeviceIDs: []int64{4}}

	for name, change := range map[string]func(p *model.CompliancePolicy){
		"one word to a rule, which names each device's credential": func(p *model.CompliancePolicy) {
			a, b := p.Rules[0], p.Rules[0]
			a.Wordlist, b.Name, b.Wordlist = []string{"Zebra-Quartz-77"}, "b", []string{"Heron-Basalt-12"}
			p.Rules = []model.ComplianceRule{a, b}
		},
		"a second rule beside the approved one": func(p *model.CompliancePolicy) {
			extra := p.Rules[0]
			extra.Name, extra.Wordlist = "extra", []string{"public", "Zebra-Quartz-77"}
			p.Rules = append(p.Rules, extra)
		},
		"another device":     func(p *model.CompliancePolicy) { p.Selector.DeviceIDs = []int64{5} },
		"the whole estate":   func(p *model.CompliancePolicy) { p.Selector = model.Selector{} },
		"another platform":   func(p *model.CompliancePolicy) { p.Rules[0].Platforms = nil },
		"another class":      func(p *model.CompliancePolicy) { p.Rules[0].Classes = nil },
		"the startup config": func(p *model.CompliancePolicy) { p.Kind = model.ConfigStartup },
	} {
		draft := stored
		draft.Rules = append([]model.ComplianceRule(nil), stored.Rules...)
		change(&draft)
		g := gateCredentials(draft, &stored)
		if g.Fresh != 0 || !g.Regrouped {
			t.Errorf("%s: %+v, want regrouped with nothing new", name, g)
		}
		if !strings.Contains(g.refusal(), "administrator") {
			t.Errorf("%s: refusal is %q", name, g.refusal())
		}
	}
}

func TestApprovalIsExactAboutCase(t *testing.T) {
	// "Public" and "public" are different credentials to a device and different
	// fingerprints here, so approving one does not approve the other -- or a dictionary
	// could be walked in case variations of the built-in list.
	if g := gateCredentials(policyOf(weakSecret("a", "PUBLIC")), nil); g.Fresh != 1 {
		t.Errorf("counted %+v, want 1 new", g)
	}
}

func TestTheRefusalNeverRepeatsTheCredential(t *testing.T) {
	g := gateCredentials(policyOf(weakSecret("a", "Zebra-Quartz-77")), nil)
	if why := g.refusal(); !strings.Contains(why, "administrator") || strings.Contains(why, "Zebra") {
		t.Errorf("refusal is %q", why)
	}
	if why := (credentialGate{Fresh: 7}).refusal(); !strings.Contains(why, "7 credentials") {
		t.Errorf("the count is missing: %q", why)
	}
}

// The audit row is the only control on a policy being edited until it stops complaining,
// so it has to show the edit.
func TestTheAuditRowShowsHowAPolicyWasWeakened(t *testing.T) {
	was := policyOf(
		model.ComplianceRule{Name: "No telnet", Kind: model.RuleForbidden, Pattern: `^\s+transport input telnet`},
		model.ComplianceRule{Name: "Unchanged", Kind: model.RuleRequired, Pattern: "^ntp server"},
		model.ComplianceRule{Name: "Dropped", Kind: model.RuleRequired, Pattern: "^aaa new-model"},
		weakSecret("Site", "public", "Zebra-Quartz-77"),
	)
	was.Selector = model.Selector{DeviceIDs: []int64{4}}
	now := policyOf(
		model.ComplianceRule{Name: "no telnet", Kind: model.RuleForbidden, Pattern: `^never$`},
		was.Rules[1],
		weakSecret("Site", "public", "Heron-Basalt-12"),
		model.ComplianceRule{Name: "Added", Kind: model.RuleRequired, Pattern: "^banner"},
	)
	now.Selector = model.Selector{DeviceIDs: []int64{5}} // still "1 named device"

	detail := map[string]any{}
	auditPolicyChange(detail, &was, now, nil)
	raw := marshalled(detail)
	for _, want := range []string{
		`"was_selector":{"device_ids":[4]}`, `"selector":{"device_ids":[5]}`,
		`transport input telnet`, `^never$`, `^aaa new-model`, `^banner`, `"credentials_changed":true`,
	} {
		if !strings.Contains(raw, want) {
			t.Errorf("the audit detail does not contain %s: %s", want, raw)
		}
	}
	for _, not := range []string{"Unchanged", "Zebra", "Heron"} {
		if strings.Contains(raw, not) {
			t.Errorf("the audit detail contains %s: %s", not, raw)
		}
	}

	same := map[string]any{}
	auditPolicyChange(same, &was, was, nil)
	if len(same) != 1 {
		t.Errorf("a save that changed nothing is recorded as a change: %v", same)
	}
	fresh := map[string]any{}
	auditPolicyChange(fresh, nil, was, nil)
	if n := len(fresh["rules_added"].([]any)); n != 4 {
		t.Errorf("creating a policy recorded %d of its 4 rules, so a later edit has nothing to be compared with", n)
	}
}

// The other way to ask "does this device use X": have the product mask your own text
// under the devices' key, and compare tokens.
func TestAPushBodyIsNotMaskedUnderTheConfigurationKey(t *testing.T) {
	reg, err := drivers.Load("")
	if err != nil {
		t.Fatal(err)
	}
	body := "snmp-server community Heron-Basalt-12 RO\nsnmp-server community Heron-Basalt-12 RW"
	one, n, err := devconf.MaskBody(reg, "iosxe", body)
	if err != nil || n != 2 || strings.Contains(one, "Heron") {
		t.Fatalf("masked %d: %q %v", n, one, err)
	}
	toks := model.SecretTokensIn(one)
	if len(toks) != 2 || toks[0].Fingerprint != toks[1].Fingerprint {
		t.Errorf("one secret used twice in a body should still read as one: %v", toks)
	}
	two, _, _ := devconf.MaskBody(reg, "iosxe", body)
	if one == two {
		t.Error("two bodies were masked under one key, so either can be used to guess at the other")
	}
}

func TestAReaderIsToldHowManyCandidatesAndNotWhich(t *testing.T) {
	reg, err := drivers.Load("")
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{d: Deps{Drivers: reg}}
	p := policyOf(weakSecret("site", "public", "Zebra-Quartz-77"))

	view := s.viewPolicy(requestAs(store.RoleViewer), p)
	raw, err := json.Marshal(view)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "Zebra-Quartz-77") || strings.Contains(string(raw), `"public"`) {
		t.Errorf("a read-only viewer was served the candidate list: %s", raw)
	}
	if got := view.Rules[0].Candidates; got != 2 {
		t.Errorf("candidates = %d, want 2: the reader should know the size of the check", got)
	}

	for _, role := range []store.Role{store.RoleOperator, store.RoleAdmin} {
		if got := s.viewPolicy(requestAs(role), p).Rules[0].Wordlist; len(got) != 2 {
			t.Errorf("%s was served %v; somebody who may edit the list has to be able to see it", role, got)
		}
	}
	// The policy itself is untouched: the view must not write through to the caller's
	// copy, which may be about to be compared, hashed or saved.
	if len(p.Rules[0].Wordlist) != 2 || p.Rules[0].Candidates != 0 {
		t.Errorf("building a view changed the policy it was built from: %+v", p.Rules[0])
	}
}

func TestACredentialInAPatternStaysWithWhoMayWriteOne(t *testing.T) {
	reg, err := drivers.Load("")
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{d: Deps{Drivers: reg}}
	rule := func(pattern string) model.ComplianceRule {
		return model.ComplianceRule{Name: "Old community", Kind: model.RuleForbidden, Pattern: pattern}
	}
	p := policyOf(rule(`^snmp-server community ZebraQuartz77`))

	view := s.viewPolicy(requestAs(store.RoleViewer), p)
	if raw := marshalled(view); strings.Contains(raw, "Zebra") || !strings.Contains(raw, "community [masked]") || view.WarningCount != 1 {
		t.Errorf("a viewer was served %s", raw)
	}
	if raw := marshalled(s.viewPolicy(requestAs(store.RoleOperator), p)); !strings.Contains(raw, "ZebraQuartz77") {
		t.Errorf("somebody who may edit the pattern has to be able to see it: %s", raw)
	}

	detail := map[string]any{}
	auditPolicyChange(detail, &p, policyOf(rule(`^snmp-server community HeronBasalt12`)), reg)
	raw := marshalled(detail)
	if strings.Contains(raw, "Zebra") || strings.Contains(raw, "Heron") {
		t.Errorf("the audit log holds it: %s", raw)
	}
	if !strings.Contains(raw, `"credentials_changed":true`) {
		t.Errorf("one was changed for another and the audit log does not say so: %s", raw)
	}
}

func TestARequestWithNoSessionIsNotAWriter(t *testing.T) {
	r := httptest.NewRequest("GET", "/", nil)
	if canWrite(r) || canAdmin(r) {
		t.Error("a request with no claims was treated as privileged")
	}
}

func TestARuleScopedToAPlatformNobodyHasIsRefused(t *testing.T) {
	reg, err := drivers.Load("")
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{d: Deps{Drivers: reg}}
	rule := func(platforms ...string) model.CompliancePolicy {
		return policyOf(model.ComplianceRule{
			Name: "r", Kind: model.RuleForbidden, Pattern: "x", Platforms: platforms,
		})
	}

	if err := s.checkRulePlatforms(rule("cisco_iosxe", "arista_eos")); err != nil {
		t.Errorf("two real platforms were refused: %v", err)
	}
	// The mistake: applies to nothing, so every device reads "not applicable" and the
	// policy looks like one with nothing to say.
	if err := s.checkRulePlatforms(rule("cisco_iosex")); err == nil {
		t.Error("a misspelt platform was accepted")
	} else if !strings.Contains(err.Error(), "does not know") {
		// The registry answers an unknown key with the generic driver, so checking for
		// nil never fired and a typo was explained as a platform without backups --
		// sending its author to look at the backup settings.
		t.Errorf("a typo was explained as something else: %v", err)
	}
	// A real driver whose configuration is never stored.
	if err := s.checkRulePlatforms(rule("generic")); err == nil {
		t.Error("a platform this build never backs up was accepted")
	}

	// Junos has no startup configuration, so a startup rule for it alone can never be
	// assessed; one that names it beside a platform that does have one still can.
	p := rule("juniper_junos")
	p.Kind = model.ConfigStartup
	if err := s.checkRulePlatforms(p); err == nil {
		t.Error("a startup-configuration rule for a platform with none was accepted")
	}
	p = rule("cisco_iosxe", "juniper_junos")
	p.Kind = model.ConfigStartup
	if err := s.checkRulePlatforms(p); err != nil {
		t.Errorf("refused a rule that can be assessed on one of its platforms: %v", err)
	}
}

// ---------------------------------------------------------------------------
// Reading a request
// ---------------------------------------------------------------------------

func decodePolicy(t *testing.T, body string) (compliancePolicyRequest, error) {
	t.Helper()
	var req compliancePolicyRequest
	err := decodeCompliance(httptest.NewRequest("PUT", "/", strings.NewReader(body)), &req)
	return req, err
}

func TestAFieldLeftOutOfAnUpdateIsNotChanged(t *testing.T) {
	// Taking the defaults instead would switch a disabled policy back on, widen it from
	// one device to the estate and stop it telling anybody, all for sending a new name.
	ch := int64(3)
	stored := policyOf(model.ComplianceRule{Name: "r", Kind: model.RuleForbidden, Pattern: "x"})
	stored.ID, stored.Severity, stored.Kind = 9, model.ComplianceCritical, model.ConfigStartup
	stored.Enabled, stored.ChannelID = false, &ch
	stored.Standard, stored.Description = "CIS", "why"
	stored.Selector = model.Selector{DeviceIDs: []int64{4}}

	apply := func(body string, onto *model.CompliancePolicy) model.CompliancePolicy {
		t.Helper()
		req, err := decodePolicy(t, body)
		if err != nil {
			t.Fatal(err)
		}
		p, err := (&Server{}).policyFrom(requestAs(store.RoleOperator), req, onto)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}

	got := apply(`{"name":"renamed"}`, &stored)
	if got.Name != "renamed" || got.ID != 9 || got.Enabled || got.Severity != model.ComplianceCritical ||
		got.Kind != model.ConfigStartup || got.ChannelID == nil || *got.ChannelID != 3 || got.Standard != "CIS" ||
		got.Description != "why" || len(got.Selector.DeviceIDs) != 1 || len(got.Rules) != 1 {
		t.Errorf("renaming it also changed something else: %+v", got)
	}

	// Saying so still clears each of them.
	got = apply(`{"channel_id":null,"selector":{},"standard":"","enabled":true}`, &stored)
	if got.ChannelID != nil || !got.Selector.IsEmpty() || got.Standard != "" || !got.Enabled {
		t.Errorf("a field set to nothing was kept: %+v", got)
	}

	// A new policy takes the defaults for what is not said.
	got = apply(`{"name":"new","rules":[{"name":"r","kind":"forbidden","pattern":"x"}]}`, nil)
	def := model.DefaultCompliancePolicy()
	if got.Enabled != def.Enabled || got.Severity != def.Severity || got.Kind != def.Kind || got.ID != 0 {
		t.Errorf("a new policy did not start from the defaults: %+v", got)
	}
}

func TestARefusedRequestSaysWhatWasWrongWithIt(t *testing.T) {
	for body, fragment := range map[string]string{
		`{"name":"p","revision":4}`:          `unknown field "revision"`,
		`{"name":`:                           "unexpected EOF",
		`{"name":"a\u0000b"}`:                "NUL",
		`{"name":"\u0000"}`:                  "NUL",
		`{"rules":[{"pattern":"\\\u0000"}]}`: "NUL",
	} {
		if _, err := decodePolicy(t, body); err == nil || !strings.Contains(err.Error(), fragment) {
			t.Errorf("%s: %v, want it to mention %q", body, err, fragment)
		}
	}
	// An escaped backslash before the letters is text about a NUL and not one.
	if _, err := decodePolicy(t, `{"name":"a\\u0000b"}`); err != nil {
		t.Errorf("a literal backslash was taken for a NUL: %v", err)
	}
}

func TestAScopeOfOneIsSingular(t *testing.T) {
	got := describeSelector(model.Selector{DeviceIDs: []int64{1}, SiteIDs: []int64{1, 2}})
	if got != "1 named device; 2 sites" {
		t.Errorf("scope reads %q", got)
	}
}
