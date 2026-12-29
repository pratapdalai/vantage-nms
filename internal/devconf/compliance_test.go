package devconf

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/pratapdalai/vantage-nms/internal/model"
)

// The tests in this file are organised around the ways a compliance engine lies.
//
// Almost every one of them checks that the product declines to report compliance it
// did not establish: an unassessed device is not a passing device, a rule that does
// not apply to a platform is not a rule that passed, a credential check that could not
// run has not approved the credentials. Those are the findings an auditor disputes, and
// they are all cases where the convenient answer and the true one differ.

var evalTime = time.Date(2026, 3, 14, 9, 0, 0, 0, time.UTC)

// key is a fixed fingerprint key, so a test can compute the token a credential would
// have been redacted to.
var key = []byte("test-redaction-key")

func policy(rules ...model.ComplianceRule) model.CompliancePolicy {
	return model.CompliancePolicy{
		ID:       1,
		Name:     "Test policy",
		Severity: model.ComplianceHigh,
		Kind:     model.ConfigRunning,
		Enabled:  true,
		Rules:    rules,
	}
}

func input(platform, cfg string) ComplianceInput {
	return ComplianceInput{
		DeviceID:       7,
		Hostname:       "core-1",
		Platform:       platform,
		VersionID:      42,
		CapturedAt:     evalTime.Add(-time.Hour),
		Redacted:       cfg,
		FingerprintKey: key,
	}
}

// masked renders a credential as the redactor would have stored it, so a test can
// build a configuration that carries a given secret without that secret appearing in
// the stored text.
func masked(class model.SecretClass, secret string) string {
	return model.SecretTokenFor(class, model.SecretFingerprint(key, secret))
}

func run(t *testing.T, p model.CompliancePolicy, in ComplianceInput) model.ComplianceResult {
	t.Helper()
	return CompilePolicy(p).Evaluate(in, evalTime)
}

// ---------------------------------------------------------------------------
// The three honesty properties
// ---------------------------------------------------------------------------

func TestADeviceWithNoConfigurationIsNotCompliant(t *testing.T) {
	// The whole point. A `forbidden` rule against an empty string matches nothing and
	// would pass, so an estate whose backups have been failing for a month would
	// report as clean -- the product's best numbers on its worst day.
	p := policy(model.ComplianceRule{
		Name: "No telnet", Kind: model.RuleForbidden, Pattern: `transport input telnet`,
	})
	got := run(t, p, input("cisco_iosxe", ""))

	if got.Verdict != model.ComplianceUnknown {
		t.Fatalf("verdict = %q, want unknown", got.Verdict)
	}
	if got.Verdict.Assessed() {
		t.Error("an unassessed device must not count towards a compliance percentage")
	}
	if got.Checked != 0 {
		t.Errorf("checked = %d, want 0: nothing was read", got.Checked)
	}
}

func TestWhitespaceOnlyConfigurationCountsAsNoConfiguration(t *testing.T) {
	// A capture that produced only blank lines is a failed capture, not a device with
	// an empty configuration.
	p := policy(model.ComplianceRule{
		Name: "No telnet", Kind: model.RuleForbidden, Pattern: `telnet`,
	})
	if got := run(t, p, input("cisco_iosxe", "\n   \n\t\n")); got.Verdict != model.ComplianceUnknown {
		t.Fatalf("verdict = %q, want unknown", got.Verdict)
	}
}

func TestARuleThatDoesNotApplyToThePlatformIsNotAPass(t *testing.T) {
	// "no ip http server" means nothing on Junos. Counting every Juniper device as
	// passing a Cisco rule inflates the headline figure with devices the rule never
	// looked at, which is the first arithmetic an auditor checks.
	p := policy(model.ComplianceRule{
		Name:      "HTTP server disabled",
		Kind:      model.RuleForbidden,
		Pattern:   `^ip http server`,
		Platforms: []string{"cisco_iosxe"},
	})
	got := run(t, p, input("juniper_junos", "system {\n    host-name edge-1;\n}\n"))

	if got.Verdict != model.ComplianceNotApplicable {
		t.Fatalf("verdict = %q, want not_applicable", got.Verdict)
	}
	if got.Verdict.Assessed() {
		t.Error("a device no rule applied to must not count towards a compliance percentage")
	}
	if got.Skipped != 1 || got.Checked != 0 {
		t.Errorf("skipped = %d, checked = %d, want 1 and 0", got.Skipped, got.Checked)
	}
}

func TestNotApplicableIsDecidedBeforeWhetherThereIsAConfiguration(t *testing.T) {
	// A Juniper device under a Cisco-only policy is out of the policy's scope whether
	// or not it has ever been backed up. Answering "not assessed" would count it as a
	// hole in the policy's coverage, and on a mixed estate there are enough of those
	// to withhold the figure for a policy that looked at everything it was written for.
	p := policy(model.ComplianceRule{
		Name: "HTTP server disabled", Kind: model.RuleForbidden,
		Pattern: `^ip http server`, Platforms: []string{"cisco_iosxe"},
	})
	got := run(t, p, input("juniper_junos", ""))

	if got.Verdict != model.ComplianceNotApplicable {
		t.Fatalf("verdict = %q, want not_applicable", got.Verdict)
	}

	// And the posture arithmetic agrees: nothing here is a coverage gap.
	var ps model.CompliancePosture
	ps.Add(got.Verdict)
	ps.Pass = 9
	if !ps.Certified() {
		t.Error("an out-of-scope device with no configuration made the policy uncertified")
	}
}

func TestADeviceThePolicyDoesApplyToIsStillUnknownWithNoConfiguration(t *testing.T) {
	// The other side of the same line. Where the policy WOULD apply and there is
	// nothing to read, the answer is "not assessed" and it does count as a gap.
	p := policy(model.ComplianceRule{
		Name: "HTTP server disabled", Kind: model.RuleForbidden,
		Pattern: `^ip http server`, Platforms: []string{"cisco_iosxe"},
	})
	if got := run(t, p, input("cisco_iosxe", "")); got.Verdict != model.ComplianceUnknown {
		t.Fatalf("verdict = %q, want unknown", got.Verdict)
	}
}

func TestAPolicyAppliesWhenAnyRuleAppliesToThePlatform(t *testing.T) {
	// A mixed policy -- one cross-vendor rule, one Cisco-only -- is assessed on
	// Junos against the rule that applies, and the Cisco rule is skipped rather than
	// counted either way.
	p := policy(
		model.ComplianceRule{Name: "Cisco only", Kind: model.RuleForbidden,
			Pattern: `^ip http server`, Platforms: []string{"cisco_iosxe"}},
		model.ComplianceRule{Name: "Everyone", Kind: model.RuleRequired, Pattern: `host-name`},
	)
	got := run(t, p, input("juniper_junos", "system {\n    host-name edge-1;\n}\n"))

	if got.Verdict != model.CompliancePass {
		t.Fatalf("verdict = %q, want pass", got.Verdict)
	}
	if got.Checked != 1 || got.Skipped != 1 {
		t.Errorf("checked = %d, skipped = %d, want 1 and 1", got.Checked, got.Skipped)
	}
}

// ---------------------------------------------------------------------------
// Line rules
// ---------------------------------------------------------------------------

func TestForbiddenRuleCitesTheOffendingLine(t *testing.T) {
	cfg := strings.Join([]string{
		"hostname core-1",
		"ip http server",
		"line vty 0 4",
		" transport input ssh",
	}, "\n")
	p := policy(model.ComplianceRule{
		Name: "HTTP server disabled", Kind: model.RuleForbidden, Pattern: `^ip http server`,
		Remediation: "no ip http server",
	})
	got := run(t, p, input("cisco_iosxe", cfg))

	if got.Verdict != model.ComplianceFail {
		t.Fatalf("verdict = %q, want fail", got.Verdict)
	}
	if len(got.Findings) != 1 {
		t.Fatalf("findings = %d, want 1", len(got.Findings))
	}
	f := got.Findings[0]
	if len(f.Evidence) != 1 {
		t.Fatalf("evidence = %d, want 1", len(f.Evidence))
	}
	// A report that says FAIL without showing the line is not usable in an audit.
	if f.Evidence[0].Line != 2 || f.Evidence[0].Text != "ip http server" {
		t.Errorf("citation = line %d %q, want line 2 \"ip http server\"",
			f.Evidence[0].Line, f.Evidence[0].Text)
	}
	if f.Remediation != "no ip http server" {
		t.Errorf("remediation = %q, want the fix to travel with the finding", f.Remediation)
	}
}

func TestRequiredRuleFailsOnAbsenceAndHasNothingToCite(t *testing.T) {
	// The finding IS the absence, so the rule's name and remediation carry its whole
	// meaning. This is why Validate insists on a name.
	p := policy(model.ComplianceRule{
		Name:        "Password encryption enabled",
		Kind:        model.RuleRequired,
		Pattern:     `^service password-encryption`,
		Remediation: "service password-encryption",
	})
	got := run(t, p, input("cisco_iosxe", "hostname core-1\nip http server\n"))

	if got.Verdict != model.ComplianceFail {
		t.Fatalf("verdict = %q, want fail", got.Verdict)
	}
	f := got.Findings[0]
	if len(f.Evidence) != 0 {
		t.Errorf("evidence = %d, want none: there is no line to cite", len(f.Evidence))
	}
	if f.Detail == "" {
		t.Error("a finding with no evidence must at least say what was looked for")
	}
}

func TestPassingChecksAreRecordedNotOnlyFailures(t *testing.T) {
	// "We check for telnet and this device does not have it" is the evidence an audit
	// asks for. A product that stores only failures cannot produce it.
	p := policy(
		model.ComplianceRule{Name: "No telnet", Kind: model.RuleForbidden, Pattern: `telnet`},
		model.ComplianceRule{Name: "Has hostname", Kind: model.RuleRequired, Pattern: `^hostname`},
	)
	got := run(t, p, input("cisco_iosxe", "hostname core-1\n"))

	if got.Verdict != model.CompliancePass {
		t.Fatalf("verdict = %q, want pass", got.Verdict)
	}
	if len(got.Findings) != 2 {
		t.Fatalf("findings = %d, want 2: a satisfied check is evidence too", len(got.Findings))
	}
	for _, f := range got.Findings {
		if f.Verdict != model.CompliancePass {
			t.Errorf("%s = %q, want pass", f.Rule, f.Verdict)
		}
	}
}

func TestEvidenceIsCappedButTheCountIsNot(t *testing.T) {
	// An operator told "20 lines" who fixes 20 and finds 80 left has been misled by
	// the product, so the cap applies to citations only.
	var b strings.Builder
	for i := 0; i < 100; i++ {
		b.WriteString("snmp-server community " + masked(model.SecretCommunity, "c") + " RO\n")
	}
	p := policy(model.ComplianceRule{
		Name: "No SNMP", Kind: model.RuleForbidden, Pattern: `^snmp-server community`,
	})
	f := run(t, p, input("cisco_iosxe", b.String())).Findings[0]

	if len(f.Evidence) != model.MaxComplianceEvidence {
		t.Errorf("evidence = %d, want the cap of %d", len(f.Evidence), model.MaxComplianceEvidence)
	}
	if f.Matches != 100 {
		t.Errorf("matches = %d, want 100: the count must not be capped", f.Matches)
	}
}

func TestACitationNamesTheBlockItSitsIn(t *testing.T) {
	// Without this an operator is handed a bare "transport input telnet" and has to
	// find which vty it was on.
	cfg := "line vty 0 4\n transport input telnet\n"
	p := policy(model.ComplianceRule{
		Name: "No telnet", Kind: model.RuleForbidden, Pattern: `transport input telnet`,
	})
	f := run(t, p, input("cisco_iosxe", cfg)).Findings[0]

	if len(f.Evidence) != 1 {
		t.Fatalf("evidence = %d, want 1", len(f.Evidence))
	}
	if f.Evidence[0].Section != "line vty 0 4" {
		t.Errorf("section = %q, want \"line vty 0 4\"", f.Evidence[0].Section)
	}
}

// ---------------------------------------------------------------------------
// Block rules -- what separates this from a grep
// ---------------------------------------------------------------------------

func TestAWholeFileSearchPassesWhatABlockRuleCatches(t *testing.T) {
	// Two vty blocks, one with a timeout. "There is an exec-timeout somewhere in the
	// file" is true and is not the control.
	cfg := strings.Join([]string{
		"line con 0",
		" exec-timeout 5 0",
		"line vty 0 4",
		" exec-timeout 10 0",
		" transport input ssh",
		"line vty 5 15",
		" transport input ssh",
	}, "\n")

	whole := policy(model.ComplianceRule{
		Name: "Timeout somewhere", Kind: model.RuleRequired, Pattern: `exec-timeout`,
	})
	if got := run(t, whole, input("cisco_iosxe", cfg)); got.Verdict != model.CompliancePass {
		t.Fatalf("whole-file rule = %q, want pass -- the premise of this test", got.Verdict)
	}

	scoped := policy(model.ComplianceRule{
		Name:    "Every vty has a timeout",
		Kind:    model.RuleBlockRequired,
		Within:  `^line vty`,
		Pattern: `exec-timeout`,
	})
	got := run(t, scoped, input("cisco_iosxe", cfg))

	if got.Verdict != model.ComplianceFail {
		t.Fatalf("block rule = %q, want fail: 'line vty 5 15' has no timeout", got.Verdict)
	}
	f := got.Findings[0]
	if f.Matches != 1 {
		t.Errorf("matches = %d, want 1 offending block of 2", f.Matches)
	}
	// The citation has to name WHICH vty, since there is no line inside it to point at.
	if len(f.Evidence) != 1 || f.Evidence[0].Section != "line vty 5 15" {
		t.Fatalf("evidence = %+v, want the header of the offending block", f.Evidence)
	}
}

// The detail is the one sentence most people read, in the drill-down and in the export.
func TestABlockRuleSaysHowManyBlocksAreAtFault(t *testing.T) {
	const good = "line vty %d\n transport input ssh\n"
	const bad = "line vty %d\n transport input telnet\n"
	config := func(shapes ...string) string {
		var b strings.Builder
		for i, s := range shapes {
			fmt.Fprintf(&b, s, i)
		}
		return b.String()
	}
	for _, c := range []struct {
		kind model.ComplianceRuleKind
		text string
		want string
	}{
		{model.RuleBlockRequired, config(bad), "the one matching block does not contain it"},
		{model.RuleBlockRequired, config(good), "the one matching block satisfies it"},
		{model.RuleBlockRequired, config(good, bad, good), "1 of 3 matching blocks does not contain it"},
		{model.RuleBlockRequired, config(bad, bad, good), "2 of 3 matching blocks do not contain it"},
		{model.RuleBlockRequired, config(good, good), "all 2 matching blocks satisfy it"},
		{model.RuleBlockForbidden, config(good), "the one matching block contains it"},
		{model.RuleBlockForbidden, config(good, bad), "1 of 2 matching blocks contains it"},
		{model.RuleBlockForbidden, config(good, good, bad), "2 of 3 matching blocks contain it"},
	} {
		got := run(t, policy(model.ComplianceRule{
			Name: "r", Kind: c.kind, Within: `^line vty\b`, Pattern: `^\s+transport input ssh$`,
		}), input("cisco_iosxe", c.text))
		if got.Findings[0].Detail != c.want {
			t.Errorf("%s: detail = %q, want %q", c.kind, got.Findings[0].Detail, c.want)
		}
	}
}

func TestABlockRuleWithNoMatchingBlockPasses(t *testing.T) {
	// A switch with no BGP stanza has not violated a rule about BGP neighbours, and
	// failing it would bury the devices that do run BGP under every device that does
	// not. The detail says the pass was vacuous.
	p := policy(model.ComplianceRule{
		Name: "BGP neighbours authenticated", Kind: model.RuleBlockRequired,
		Within: `^router bgp`, Pattern: `password`,
	})
	got := run(t, p, input("cisco_iosxe", "hostname access-7\ninterface Gi1/0/1\n description uplink\n"))

	if got.Verdict != model.CompliancePass {
		t.Fatalf("verdict = %q, want pass", got.Verdict)
	}
	if !strings.Contains(got.Findings[0].Detail, "no matching block") {
		t.Errorf("detail = %q, want it to say the pass was vacuous", got.Findings[0].Detail)
	}
}

func TestBlockForbiddenCitesTheLineInsideTheBlock(t *testing.T) {
	cfg := strings.Join([]string{
		"line vty 0 4",
		" transport input ssh",
		"line vty 5 15",
		" transport input telnet ssh",
	}, "\n")
	p := policy(model.ComplianceRule{
		Name: "No telnet on any vty", Kind: model.RuleBlockForbidden,
		Within: `^line vty`, Pattern: `transport input.*telnet`,
	})
	got := run(t, p, input("cisco_iosxe", cfg))

	if got.Verdict != model.ComplianceFail {
		t.Fatalf("verdict = %q, want fail", got.Verdict)
	}
	f := got.Findings[0]
	if len(f.Evidence) != 1 || f.Evidence[0].Line != 4 {
		t.Fatalf("evidence = %+v, want the offending line 4", f.Evidence)
	}
	if f.Evidence[0].Section != "line vty 5 15" {
		t.Errorf("section = %q, want the block it was found in", f.Evidence[0].Section)
	}
}

func TestEveryMatchingBlockMustSatisfyABlockRequiredRule(t *testing.T) {
	// Three interfaces, two described. The rule is about all of them.
	cfg := strings.Join([]string{
		"interface Gi1/0/1",
		" description uplink",
		"interface Gi1/0/2",
		" switchport mode access",
		"interface Gi1/0/3",
		" switchport mode access",
	}, "\n")
	p := policy(model.ComplianceRule{
		Name: "Interfaces described", Kind: model.RuleBlockRequired,
		Within: `^interface `, Pattern: `^\s+description`,
	})
	got := run(t, p, input("cisco_iosxe", cfg))

	if got.Verdict != model.ComplianceFail {
		t.Fatalf("verdict = %q, want fail", got.Verdict)
	}
	if got.Findings[0].Matches != 2 {
		t.Errorf("matches = %d, want 2 of 3 interfaces undescribed", got.Findings[0].Matches)
	}
}

func TestABlockEndsWhereTheNextHeaderBegins(t *testing.T) {
	// The bug this guards: if a block ran to end-of-file, the first vty would absorb
	// the second's timeout and the rule would pass.
	cfg := strings.Join([]string{
		"line vty 0 4",
		" transport input ssh",
		"line vty 5 15",
		" exec-timeout 10 0",
	}, "\n")
	p := policy(model.ComplianceRule{
		Name: "Every vty has a timeout", Kind: model.RuleBlockRequired,
		Within: `^line vty`, Pattern: `exec-timeout`,
	})
	got := run(t, p, input("cisco_iosxe", cfg))

	if got.Verdict != model.ComplianceFail {
		t.Fatalf("verdict = %q, want fail: the first vty has no timeout of its own", got.Verdict)
	}
	if got.Findings[0].Evidence[0].Section != "line vty 0 4" {
		t.Errorf("section = %q, want the first block", got.Findings[0].Evidence[0].Section)
	}
}

func TestBlocksSplitsAConfigurationByIndentation(t *testing.T) {
	lines := strings.Split(strings.Join([]string{
		"hostname core-1",
		"!",
		"interface Gi0/1",
		" description uplink",
		" no shutdown",
		"interface Gi0/2",
		" shutdown",
	}, "\n"), "\n")

	bs := Blocks(lines)
	if len(bs) != 4 {
		t.Fatalf("blocks = %d, want 4", len(bs))
	}
	gi1 := bs[2]
	if gi1.Header != "interface Gi0/1" {
		t.Fatalf("header = %q", gi1.Header)
	}
	if gi1.Start != 2 || gi1.End != 4 {
		t.Errorf("Gi0/1 spans %d..%d, want 2..4", gi1.Start, gi1.End)
	}
}

func TestABraceClosingLineDoesNotBecomeABlockHeader(t *testing.T) {
	// On a brace platform every stanza ends with "}" in column zero, and treating
	// that as a header would produce a "}" block between every real one.
	lines := strings.Split("system {\n    host-name edge-1;\n}\nprotocols {\n    bgp;\n}\n", "\n")
	for _, b := range Blocks(lines) {
		if b.Header == "}" {
			t.Fatalf("a closing brace became a block header: %+v", Blocks(lines))
		}
	}
}

// ---------------------------------------------------------------------------
// Weak credentials -- matching fingerprints, never plaintext
// ---------------------------------------------------------------------------

func TestAPatternCannotSeeASecretValueWhichIsWhyWeakSecretExists(t *testing.T) {
	// The limit, stated as a test so nobody rediscovers it as a bug: the community
	// reaches the evaluator already masked, so a pattern hunting for "public" matches
	// nothing -- on every device, for ever.
	cfg := "snmp-server community " + masked(model.SecretCommunity, "public") + " RO\n"
	if strings.Contains(cfg, "public") {
		t.Fatal("the fixture is wrong: a redacted configuration must not carry the credential")
	}

	grep := policy(model.ComplianceRule{
		Name: "No default community", Kind: model.RuleForbidden, Pattern: `community public`,
	})
	if got := run(t, grep, input("cisco_iosxe", cfg)); got.Verdict != model.CompliancePass {
		t.Fatalf("pattern rule = %q; the premise of weak_secret is that this passes", got.Verdict)
	}

	fp := policy(model.ComplianceRule{
		Name: "No default community", Kind: model.RuleWeakSecret,
		Wordlist: []string{"public", "private"}, Classes: []model.SecretClass{model.SecretCommunity},
	})
	got := run(t, fp, input("cisco_iosxe", cfg))

	if got.Verdict != model.ComplianceFail {
		t.Fatalf("credential rule = %q, want fail", got.Verdict)
	}
	// It finds it, and says where. It does not say which candidate matched: see
	// TestWeakSecretNeverSaysWhichCredentialMatched.
	if ev := got.Findings[0].Evidence; len(ev) != 1 || ev[0].Line != 1 {
		t.Errorf("evidence = %+v, want line 1", ev)
	}
}

func TestWeakSecretNeverSaysWhichCredentialMatched(t *testing.T) {
	// "This device uses a listed default" is a finding. "This device's community is
	// `private`" is the device's community, and the sentence is stored, shown to every
	// signed-in reader and exported to a file that gets mailed. The word came from the
	// policy, which made naming it look safe; that THIS DEVICE matched it did not.
	words := []string{"public", "private", "Zebra-Quartz-77"}
	for _, used := range words {
		cfg := "snmp-server community " + masked(model.SecretCommunity, used) + " RW\n"
		p := policy(model.ComplianceRule{
			Name: "No default community", Kind: model.RuleWeakSecret, Wordlist: words,
			Remediation: "Replace it",
		})
		got := run(t, p, input("cisco_iosxe", cfg))
		if got.Verdict != model.ComplianceFail {
			t.Fatalf("%s: verdict = %q, want fail", used, got.Verdict)
		}
		raw, err := json.Marshal(got)
		if err != nil {
			t.Fatal(err)
		}
		for _, w := range words {
			if strings.Contains(string(raw), w) {
				t.Errorf("a device using %q produced a result naming %q: %s", used, w, raw)
			}
		}
		if d := got.Findings[0].Detail; !strings.Contains(d, "1 of 1 stored value matches a listed credential") {
			t.Errorf("detail = %q, want it to say that a listed credential was found and how many were compared", d)
		}
	}
}

func TestWeakSecretCountsMatchesAgainstWhatWasCompared(t *testing.T) {
	cfg := strings.Join([]string{
		"snmp-server community " + masked(model.SecretCommunity, "public") + " RO",
		"snmp-server community " + masked(model.SecretCommunity, "Zq7vTnR4mKp2") + " RO",
		"snmp-server community " + masked(model.SecretCommunity, "private") + " RW",
	}, "\n")
	p := policy(model.ComplianceRule{
		Name: "No default community", Kind: model.RuleWeakSecret, Wordlist: []string{"public", "private"},
	})
	f := run(t, p, input("cisco_iosxe", cfg)).Findings[0]
	if !strings.Contains(f.Detail, "2 of 3 stored values match a listed credential") {
		t.Errorf("detail = %q", f.Detail)
	}
	if len(f.Evidence) != 2 || f.Evidence[0].Line != 1 || f.Evidence[1].Line != 3 {
		t.Errorf("evidence = %+v, want lines 1 and 3 and not the sound one between them", f.Evidence)
	}
}

func TestWeakSecretEvidenceStaysMasked(t *testing.T) {
	// The cited line goes into reports and tickets. It must be the stored rendering,
	// not the credential.
	cfg := "snmp-server community " + masked(model.SecretCommunity, "public") + " RW\n"
	p := policy(model.ComplianceRule{
		Name: "No default community", Kind: model.RuleWeakSecret, Wordlist: []string{"public"},
	})
	f := run(t, p, input("cisco_iosxe", cfg)).Findings[0]

	if len(f.Evidence) != 1 {
		t.Fatalf("evidence = %d, want 1", len(f.Evidence))
	}
	if !strings.Contains(f.Evidence[0].Text, "[secret:community:") {
		t.Errorf("citation = %q, want the masked rendering", f.Evidence[0].Text)
	}
	if strings.Contains(f.Evidence[0].Text, "public") {
		t.Error("the citation disclosed the credential")
	}
}

func TestWeakSecretIgnoresASecretOfAnotherClass(t *testing.T) {
	// A rule about communities must not fire on an enable secret that happens to be
	// the same string, or "no default community" reports violations nobody can act on.
	cfg := "enable secret 9 " + masked(model.SecretHash, "public") + "\n"
	p := policy(model.ComplianceRule{
		Name: "No default community", Kind: model.RuleWeakSecret,
		Wordlist: []string{"public"}, Classes: []model.SecretClass{model.SecretCommunity},
	})
	if got := run(t, p, input("cisco_iosxe", cfg)); got.Verdict != model.CompliancePass {
		t.Fatalf("verdict = %q, want pass: the secret is a hash, not a community", got.Verdict)
	}
}

func TestWeakSecretWithNoClassesChecksEveryClass(t *testing.T) {
	cfg := "enable secret 9 " + masked(model.SecretHash, "cisco") + "\n"
	p := policy(model.ComplianceRule{
		Name: "No default credentials", Kind: model.RuleWeakSecret, Wordlist: []string{"cisco"},
	})
	if got := run(t, p, input("cisco_iosxe", cfg)); got.Verdict != model.ComplianceFail {
		t.Fatalf("verdict = %q, want fail", got.Verdict)
	}
}

func TestWeakSecretIsCaseSensitive(t *testing.T) {
	// "Public" and "public" are different strings to a device and must fingerprint
	// differently here. A rule listing one does not cover the other, and Normalise
	// must not fold the case into agreement.
	cfg := "snmp-server community " + masked(model.SecretCommunity, "Public") + " RO\n"
	p := policy(model.ComplianceRule{
		Name: "No default community", Kind: model.RuleWeakSecret, Wordlist: []string{"public"},
	})
	if got := run(t, p, input("cisco_iosxe", cfg)); got.Verdict != model.CompliancePass {
		t.Fatalf("verdict = %q, want pass: only %q was listed", got.Verdict, "public")
	}
}

func TestWeakSecretWithoutAKeyIsAnErrorNotAPass(t *testing.T) {
	// A credential check that could not run has established nothing. Reporting
	// "compliant" would be the product asserting something it did not look at.
	in := input("cisco_iosxe", "snmp-server community "+masked(model.SecretCommunity, "public")+" RO\n")
	in.FingerprintKey = nil

	p := policy(model.ComplianceRule{
		Name: "No default community", Kind: model.RuleWeakSecret, Wordlist: []string{"public"},
	})
	got := CompilePolicy(p).Evaluate(in, evalTime)

	if got.Verdict != model.ComplianceError {
		t.Fatalf("verdict = %q, want error", got.Verdict)
	}
	if got.Verdict.Assessed() {
		t.Error("an errored check must not count towards a compliance percentage")
	}
}

func TestWeakSecretPassesWhenNoCandidateMatches(t *testing.T) {
	cfg := "snmp-server community " + masked(model.SecretCommunity, "A7x!long-and-unguessable") + " RO\n"
	p := policy(model.ComplianceRule{
		Name: "No default community", Kind: model.RuleWeakSecret,
		Wordlist: []string{"public", "private", "cisco"},
	})
	got := run(t, p, input("cisco_iosxe", cfg))

	if got.Verdict != model.CompliancePass {
		t.Fatalf("verdict = %q, want pass", got.Verdict)
	}
	if !strings.Contains(got.Findings[0].Detail, "3 listed credentials") {
		t.Errorf("detail = %q, want it to say how many candidates were checked", got.Findings[0].Detail)
	}
	if !strings.Contains(got.Findings[0].Detail, "1 stored value") {
		t.Errorf("detail = %q, want it to say how many values were compared", got.Findings[0].Detail)
	}
}

func TestWeakSecretSaysSoWhenThereWasNothingToCompare(t *testing.T) {
	// A configuration with no masked value of the selected kind passes -- there is no
	// default credential the product can see -- but it must not read as "every
	// credential was checked". On a platform whose credentials the redactor does not
	// recognise, this sentence is all that stops the rule being taken for assurance.
	p := policy(model.ComplianceRule{
		Name: "No default community", Kind: model.RuleWeakSecret,
		Wordlist: []string{"public"}, Classes: []model.SecretClass{model.SecretCommunity},
	})
	got := run(t, p, input("juniper_junos", "snmp {\n    community public {\n        authorization read-only;\n    }\n}\n"))

	if got.Verdict != model.CompliancePass {
		t.Fatalf("verdict = %q, want pass", got.Verdict)
	}
	if !strings.Contains(got.Findings[0].Detail, "nothing to compare") {
		t.Errorf("detail = %q, want it to say the pass was over nothing", got.Findings[0].Detail)
	}
}

func TestWeakSecretCannotSeeThroughAHash(t *testing.T) {
	// The limit, written down as a test. The configuration stores the HASH of the
	// password, so the fingerprint is of the hash and the word "cisco" never matches
	// it, however weak the password behind it is. The check passes -- and the detail
	// counts one stored value compared, which is the honest description of what it did.
	hash := "$9$nhEmQVczB7dqsO$X.HsgL6x1il0RxkOSSvyQYwucySCt7qFm4v7pqCxkKM"
	cfg := "enable secret 9 " + masked(model.SecretPassword, hash) + "\n"
	p := policy(model.ComplianceRule{
		Name: "No default enable secret", Kind: model.RuleWeakSecret, Wordlist: []string{"cisco"},
	})
	got := run(t, p, input("cisco_iosxe", cfg))

	if got.Verdict != model.CompliancePass {
		t.Fatalf("verdict = %q; if this fails, the engine has learned to see through a hash and this test is out of date", got.Verdict)
	}
	if !strings.Contains(got.Findings[0].Detail, "1 stored value") {
		t.Errorf("detail = %q, want it to count what was compared", got.Findings[0].Detail)
	}
}

func TestTheSameWeakCredentialOnManyDevicesFingerprintsIdentically(t *testing.T) {
	// The property the keyed MAC buys: one community reused estate-wide is one
	// fingerprint, so the finding is the same finding everywhere and a rotation is
	// visible as a change.
	a := masked(model.SecretCommunity, "public")
	b := masked(model.SecretCommunity, "public")
	if a != b {
		t.Fatalf("%s != %s: the same credential must render identically", a, b)
	}
	if masked(model.SecretCommunity, "public") == masked(model.SecretCommunity, "private") {
		t.Fatal("different credentials must render differently")
	}
}

// ---------------------------------------------------------------------------
// Compilation faults
// ---------------------------------------------------------------------------

func TestAPatternThatDoesNotCompileErrorsRatherThanSkips(t *testing.T) {
	// Skipping would mean a policy quietly doing less than it says. Validate refuses
	// these at save time, so the only way to reach this is a hand-edited row -- which
	// is worth shouting about.
	p := policy(model.ComplianceRule{
		Name: "Broken", Kind: model.RuleForbidden, Pattern: `[unclosed`,
	})
	got := run(t, p, input("cisco_iosxe", "hostname core-1\n"))

	if got.Verdict != model.ComplianceError {
		t.Fatalf("verdict = %q, want error", got.Verdict)
	}
	if got.Error == "" {
		t.Error("an errored result must say what went wrong")
	}
	if got.Verdict.Assessed() {
		t.Error("an errored device must not count towards a compliance percentage")
	}
}

func TestOneBrokenRuleDoesNotHideAnotherRulesFinding(t *testing.T) {
	// The finding is still recorded even though the overall verdict is error, so the
	// operator fixing the policy can see what was already known.
	p := policy(
		model.ComplianceRule{Name: "Broken", Kind: model.RuleForbidden, Pattern: `[unclosed`},
		model.ComplianceRule{Name: "No telnet", Kind: model.RuleForbidden, Pattern: `telnet`},
	)
	got := run(t, p, input("cisco_iosxe", "line vty 0 4\n transport input telnet\n"))

	if got.Verdict != model.ComplianceError {
		t.Fatalf("verdict = %q, want error", got.Verdict)
	}
	if got.Failed != 1 {
		t.Errorf("failed = %d, want the telnet finding to survive", got.Failed)
	}
}

// ---------------------------------------------------------------------------
// Waivers
// ---------------------------------------------------------------------------

func TestAWaiverChangesTheCountNotTheRecord(t *testing.T) {
	p := policy(model.ComplianceRule{
		Name: "No telnet", Kind: model.RuleForbidden, Pattern: `transport input telnet`,
	})
	got := run(t, p, input("cisco_iosxe", "line vty 0 4\n transport input telnet\n"))
	before := len(got.Findings[0].Evidence)

	w := model.ComplianceWaiver{
		ID: 3, Reason: "terminal server on an isolated OOB segment, replacement in Q3",
		ExpiresAt: evalTime.Add(30 * 24 * time.Hour),
	}
	if !ApplyWaiver(&got, w, evalTime) {
		t.Fatal("the waiver did not apply")
	}

	if got.Verdict != model.ComplianceWaived {
		t.Fatalf("verdict = %q, want waived", got.Verdict)
	}
	// An exception register whose entries hide the thing being excepted cannot be
	// reviewed, and reviewing them is the only reason to make waivers expire.
	if len(got.Findings[0].Evidence) != before || got.Failed != 1 {
		t.Error("the waiver erased the finding it was supposed to accept")
	}
	if got.WaiverReason == "" || got.WaiverExpires.IsZero() {
		t.Error("a waived result must carry why and until when")
	}
}

func TestAnExpiredWaiverDoesNotApply(t *testing.T) {
	p := policy(model.ComplianceRule{
		Name: "No telnet", Kind: model.RuleForbidden, Pattern: `telnet`,
	})
	got := run(t, p, input("cisco_iosxe", "transport input telnet\n"))

	w := model.ComplianceWaiver{ID: 3, ExpiresAt: evalTime.Add(-time.Second)}
	if ApplyWaiver(&got, w, evalTime) {
		t.Fatal("an expired waiver applied")
	}
	if got.Verdict != model.ComplianceFail {
		t.Errorf("verdict = %q, want fail", got.Verdict)
	}
}

func TestARevokedWaiverDoesNotApply(t *testing.T) {
	// Withdrawn early, with its expiry still in the future. The date alone says it is
	// in force; the fact that somebody ended it has to win.
	p := policy(model.ComplianceRule{Name: "No telnet", Kind: model.RuleForbidden, Pattern: `telnet`})
	got := run(t, p, input("cisco_iosxe", "transport input telnet\n"))

	ended := evalTime.Add(-time.Hour)
	w := model.ComplianceWaiver{
		ID: 3, ExpiresAt: evalTime.Add(30 * 24 * time.Hour),
		EndedAt: &ended, EndedWhy: model.WaiverRevoked,
	}
	if ApplyWaiver(&got, w, evalTime) {
		t.Fatal("a revoked waiver applied")
	}
	if w.StateAt(evalTime) != model.WaiverRevoked {
		t.Errorf("state = %q, want revoked", w.StateAt(evalTime))
	}
}

func TestWaiverStatesAreDistinguished(t *testing.T) {
	ended := evalTime.Add(-time.Hour)
	for _, tc := range []struct {
		name string
		w    model.ComplianceWaiver
		want string
	}{
		{"in force", model.ComplianceWaiver{ExpiresAt: evalTime.Add(time.Hour)}, model.WaiverActive},
		{"lapsed", model.ComplianceWaiver{ExpiresAt: evalTime.Add(-time.Hour)}, model.WaiverExpired},
		{"withdrawn", model.ComplianceWaiver{ExpiresAt: evalTime.Add(time.Hour),
			EndedAt: &ended, EndedWhy: model.WaiverRevoked}, model.WaiverRevoked},
		// Renewed and revoked mean opposite things about the exception: one says it is
		// still acceptable, the other that it stopped being.
		{"replaced", model.ComplianceWaiver{ExpiresAt: evalTime.Add(time.Hour),
			EndedAt: &ended, EndedWhy: model.WaiverRenewed}, model.WaiverRenewed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.w.StateAt(evalTime); got != tc.want {
				t.Errorf("state = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestAWaiverDoesNotManufactureAPass(t *testing.T) {
	// A waiver on a device with no configuration must not turn "not assessed" into
	// "accepted": there is no finding to accept.
	p := policy(model.ComplianceRule{Name: "No telnet", Kind: model.RuleForbidden, Pattern: `telnet`})
	got := run(t, p, input("cisco_iosxe", ""))

	w := model.ComplianceWaiver{ID: 3, ExpiresAt: evalTime.Add(time.Hour)}
	if ApplyWaiver(&got, w, evalTime) {
		t.Fatal("a waiver applied to an unassessed device")
	}
	if got.Verdict != model.ComplianceUnknown {
		t.Errorf("verdict = %q, want unknown", got.Verdict)
	}
}

func TestWaiverValidationRequiresAReasonAndAnExpiry(t *testing.T) {
	base := model.ComplianceWaiver{PolicyID: 1, DeviceID: 2,
		Reason: "compensating control documented in CHG-4417", ExpiresAt: evalTime.Add(time.Hour)}
	if err := base.Validate(evalTime); err != nil {
		t.Fatalf("a well-formed waiver was refused: %v", err)
	}

	for _, tc := range []struct {
		name  string
		mutor func(w *model.ComplianceWaiver)
	}{
		{"no expiry", func(w *model.ComplianceWaiver) { w.ExpiresAt = time.Time{} }},
		{"already expired", func(w *model.ComplianceWaiver) { w.ExpiresAt = evalTime.Add(-time.Hour) }},
		{"longer than a year", func(w *model.ComplianceWaiver) { w.ExpiresAt = evalTime.Add(400 * 24 * time.Hour) }},
		{"token reason", func(w *model.ComplianceWaiver) { w.Reason = "ok" }},
		{"no policy", func(w *model.ComplianceWaiver) { w.PolicyID = 0 }},
		{"no device", func(w *model.ComplianceWaiver) { w.DeviceID = 0 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := base
			tc.mutor(&w)
			if err := w.Validate(evalTime); err == nil {
				t.Error("accepted")
			}
		})
	}
}

func TestAWaiverIsExpiringBeforeItLapses(t *testing.T) {
	// A waiver that expires on Saturday turns into a violation on Saturday, and
	// somebody should hear about it before then.
	w := model.ComplianceWaiver{ExpiresAt: evalTime.Add(3 * 24 * time.Hour)}
	if !w.Expiring(evalTime, 7*24*time.Hour) {
		t.Error("a waiver lapsing in three days is not reported as expiring within a week")
	}
	if w.Expiring(evalTime, time.Hour) {
		t.Error("a waiver lapsing in three days is reported as expiring within the hour")
	}
	expired := model.ComplianceWaiver{ExpiresAt: evalTime.Add(-time.Hour)}
	if expired.Expiring(evalTime, 7*24*time.Hour) {
		t.Error("an already-expired waiver is reported as expiring")
	}
}

// ---------------------------------------------------------------------------
// Posture arithmetic -- the figure an auditor checks
// ---------------------------------------------------------------------------

func TestUnassessedDevicesAreExcludedFromThePercentageNotCountedEitherWay(t *testing.T) {
	// Folding them into the numerator reports an estate nobody has looked at as fully
	// compliant; into the denominator, a backup outage as a compliance collapse.
	p := model.CompliancePosture{Pass: 9, Fail: 1, Unknown: 90}

	if got := p.CompliantPct(); got != 90 {
		t.Errorf("CompliantPct = %v, want 90 (9 of 10 assessed)", got)
	}
	if p.Assessed() != 10 {
		t.Errorf("Assessed = %d, want 10", p.Assessed())
	}
	if p.InScope() != 100 {
		t.Errorf("InScope = %d, want 100", p.InScope())
	}
	// And the figure is withheld, because 10 of 100 is not a basis for a number.
	if p.Certified() {
		t.Error("a posture with 90 of 100 devices unassessed reported itself certified")
	}
}

func TestNotApplicableCountsAsCoveredForCertification(t *testing.T) {
	// Excluding them would make a Cisco-only policy on a mixed estate permanently
	// uncertified, which is not a fact about the estate.
	p := model.CompliancePosture{Pass: 10, NotApplicable: 90}
	if !p.Certified() {
		t.Error("a fully-evaluated policy was not certified because most devices were out of its scope")
	}
	if p.CompliantPct() != 100 {
		t.Errorf("CompliantPct = %v, want 100", p.CompliantPct())
	}
}

func TestAWaivedDeviceCountsAsCompliant(t *testing.T) {
	p := model.CompliancePosture{Pass: 8, Waived: 2}
	if got := p.CompliantPct(); got != 100 {
		t.Errorf("CompliantPct = %v, want 100: a waiver is an accepted exception", got)
	}
	if p.Verdict() != model.ComplianceWaived {
		t.Errorf("Verdict = %q, want waived so the badge says exceptions exist", p.Verdict())
	}
}

func TestAnEmptyPostureHasNoPercentage(t *testing.T) {
	var p model.CompliancePosture
	if got := p.CompliantPct(); got != 0 {
		t.Errorf("CompliantPct = %v, want 0", got)
	}
	if p.Certified() {
		t.Error("an empty posture reported itself certified")
	}
}

func TestPostureVerdictReportsTheWorstThingTrueOfIt(t *testing.T) {
	for _, tc := range []struct {
		name string
		p    model.CompliancePosture
		want model.ComplianceVerdict
	}{
		{"any failure dominates", model.CompliancePosture{Pass: 99, Fail: 1, Waived: 5}, model.ComplianceFail},
		{"errors next", model.CompliancePosture{Pass: 99, Errored: 1}, model.ComplianceError},
		{"nothing assessed", model.CompliancePosture{Unknown: 10}, model.ComplianceUnknown},
		{"nothing applicable", model.CompliancePosture{NotApplicable: 10}, model.ComplianceNotApplicable},
		{"waivers visible", model.CompliancePosture{Pass: 9, Waived: 1}, model.ComplianceWaived},
		{"clean", model.CompliancePosture{Pass: 10}, model.CompliancePass},
		// The badge may not say what the withheld percentage would have said.
		{"mostly unread", model.CompliancePosture{Pass: 1, Unknown: 9}, model.ComplianceUnknown},
		{"just short of enough", model.CompliancePosture{Pass: 89, Unknown: 11}, model.ComplianceUnknown},
		{"mostly unread, one accepted", model.CompliancePosture{Waived: 1, Unknown: 9}, model.ComplianceUnknown},
		{"mostly unread, one failing", model.CompliancePosture{Fail: 1, Unknown: 9}, model.ComplianceFail},
		{"exactly enough", model.CompliancePosture{Pass: 90, Unknown: 10}, model.CompliancePass},
		{"rest not applicable, one unread", model.CompliancePosture{NotApplicable: 99, Unknown: 1}, model.ComplianceUnknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.p.Verdict(); got != tc.want {
				t.Errorf("Verdict = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestPolicyLeagueTableRanksBySeverityThenShareNotCount(t *testing.T) {
	// An estate has far more access switches than cores. Ranking by count puts "nine
	// of four hundred access switches" above "both cores", and the second is the one
	// to read first.
	xs := []model.CompliancePolicySummary{
		{Name: "Access", Severity: model.ComplianceHigh, Posture: model.CompliancePosture{Pass: 391, Fail: 9}},
		{Name: "Cores", Severity: model.ComplianceHigh, Posture: model.CompliancePosture{Fail: 2}},
		{Name: "Critical thing", Severity: model.ComplianceCritical, Posture: model.CompliancePosture{Pass: 100}},
	}
	model.SortPolicySummaries(xs)

	if xs[0].Name != "Critical thing" {
		t.Errorf("first = %q, want severity to lead", xs[0].Name)
	}
	if xs[1].Name != "Cores" {
		t.Errorf("second = %q, want the policy failing 100%% of its scope", xs[1].Name)
	}
}

// ---------------------------------------------------------------------------
// Validation
// ---------------------------------------------------------------------------

func TestAPolicyWithNoRulesIsRefused(t *testing.T) {
	// It would report every device in scope as compliant without checking anything.
	p := policy()
	if err := p.Validate(); err == nil {
		t.Fatal("a policy with no rules was accepted")
	}
}

func TestRuleValidationRefusesTheShapesThatSilentlyDoNothing(t *testing.T) {
	for _, tc := range []struct {
		name string
		rule model.ComplianceRule
	}{
		{"no name", model.ComplianceRule{Kind: model.RuleForbidden, Pattern: `x`}},
		{"no pattern", model.ComplianceRule{Name: "n", Kind: model.RuleForbidden}},
		{"bad regexp", model.ComplianceRule{Name: "n", Kind: model.RuleForbidden, Pattern: `[`}},
		{"unknown kind", model.ComplianceRule{Name: "n", Kind: "whatever", Pattern: `x`}},
		{"block rule with no block pattern", model.ComplianceRule{
			Name: "n", Kind: model.RuleBlockRequired, Pattern: `x`}},
		{"block pattern on a line rule", model.ComplianceRule{
			Name: "n", Kind: model.RuleForbidden, Pattern: `x`, Within: `y`}},
		{"credential rule with no candidates", model.ComplianceRule{
			Name: "n", Kind: model.RuleWeakSecret}},
		{"credential rule with a pattern", model.ComplianceRule{
			Name: "n", Kind: model.RuleWeakSecret, Pattern: `x`, Wordlist: []string{"public"}}},
		{"pattern rule with a candidate list", model.ComplianceRule{
			Name: "n", Kind: model.RuleForbidden, Pattern: `x`, Wordlist: []string{"public"}}},
		{"unknown secret class", model.ComplianceRule{
			Name: "n", Kind: model.RuleWeakSecret, Wordlist: []string{"p"},
			Classes: []model.SecretClass{"nonsense"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.rule.Validate(0); err == nil {
				t.Error("accepted")
			}
		})
	}
}

func TestTwoRulesCannotShareAName(t *testing.T) {
	// A finding is reported by its rule's name, so two rules with one name produce two
	// findings nobody can tell apart, and the remediation beside each is whichever was
	// read last. Compared without regard to case or surrounding space, because that is
	// how a person reading the report compares them.
	p := policy(
		model.ComplianceRule{Name: "No telnet", Kind: model.RuleForbidden, Pattern: `telnet`},
		model.ComplianceRule{Name: " no TELNET ", Kind: model.RuleForbidden, Pattern: `transport input telnet`},
	)
	err := p.Validate()
	if err == nil {
		t.Fatal("a policy with two rules of the same name was accepted")
	}
	if !strings.Contains(err.Error(), "rules 1 and 2") {
		t.Errorf("error = %q, want it to say which two rules", err)
	}

	p.Rules[1].Name = "No telnet on the vty lines"
	if err := p.Validate(); err != nil {
		t.Errorf("distinct names were refused: %v", err)
	}
}

func TestOversizedTextIsRefused(t *testing.T) {
	long := strings.Repeat("x", model.MaxComplianceText+1)
	base := func() model.CompliancePolicy {
		return policy(model.ComplianceRule{Name: "r", Kind: model.RuleForbidden, Pattern: `x`})
	}

	p := base()
	p.Description = long
	if p.Validate() == nil {
		t.Error("an oversized description was accepted")
	}
	p = base()
	p.Standard = strings.Repeat("s", model.MaxComplianceName+1)
	if p.Validate() == nil {
		t.Error("an oversized standard citation was accepted")
	}
	p = base()
	p.Rules[0].Remediation = long
	if p.Validate() == nil {
		t.Error("an oversized remediation was accepted")
	}
	p = policy(model.ComplianceRule{
		Name: "w", Kind: model.RuleWeakSecret,
		Wordlist: []string{strings.Repeat("c", model.MaxComplianceCandidate+1)},
	})
	if p.Validate() == nil {
		t.Error("an oversized candidate credential was accepted")
	}

	// At the limit, not over it.
	p = base()
	p.Description = strings.Repeat("x", model.MaxComplianceText)
	p.Rules[0].Remediation = strings.Repeat("x", model.MaxComplianceText)
	if err := p.Validate(); err != nil {
		t.Errorf("text exactly at the limit was refused: %v", err)
	}
}

func TestNormaliseDoesNotTrimPatternWhitespace(t *testing.T) {
	// Leading whitespace in a pattern is often the whole point: `^\s+transport input`
	// matches an indented line and `^transport input` matches nothing at all. A
	// Normalise that trimmed it would silently break rules that were correct when
	// typed.
	r := model.ComplianceRule{
		Name: "  Indented  ", Kind: model.RuleForbidden, Pattern: `^\s+transport input telnet`,
	}.Normalise()

	if r.Name != "Indented" {
		t.Errorf("name = %q, want it trimmed", r.Name)
	}
	if r.Pattern != `^\s+transport input telnet` {
		t.Errorf("pattern = %q, want it untouched", r.Pattern)
	}
}

func TestNormaliseDeduplicatesCandidatesWithoutFoldingCase(t *testing.T) {
	r := model.ComplianceRule{
		Name: "n", Kind: model.RuleWeakSecret,
		Wordlist: []string{" public ", "public", "Public", ""},
	}.Normalise()

	if len(r.Wordlist) != 2 {
		t.Fatalf("wordlist = %v, want public and Public", r.Wordlist)
	}
	if r.Wordlist[0] != "public" || r.Wordlist[1] != "Public" {
		t.Errorf("wordlist = %v, want the case preserved", r.Wordlist)
	}
}

func TestAValidPolicySurvivesValidation(t *testing.T) {
	p := policy(
		model.ComplianceRule{Name: "No telnet", Kind: model.RuleForbidden,
			Pattern: `transport input.*telnet`, Platforms: []string{"cisco_iosxe"}},
		model.ComplianceRule{Name: "Every vty has a timeout", Kind: model.RuleBlockRequired,
			Within: `^line vty`, Pattern: `exec-timeout`},
		model.ComplianceRule{Name: "No default community", Kind: model.RuleWeakSecret,
			Wordlist: []string{"public", "private"}},
	)
	if err := p.Normalise().Validate(); err != nil {
		t.Fatalf("a realistic policy was refused: %v", err)
	}
}

// ---------------------------------------------------------------------------
// Result provenance
// ---------------------------------------------------------------------------

func TestAResultCarriesTheConfigurationItWasReachedOn(t *testing.T) {
	// "Compliant" with no indication that the evidence is eleven months old is the
	// kind of assurance that fails an audit.
	p := policy(model.ComplianceRule{Name: "No telnet", Kind: model.RuleForbidden, Pattern: `telnet`})
	got := run(t, p, input("cisco_iosxe", "hostname core-1\n"))

	if got.ConfigVersionID != 42 {
		t.Errorf("ConfigVersionID = %d, want 42", got.ConfigVersionID)
	}
	if got.ConfigCapturedAt.IsZero() {
		t.Error("a verdict must say which configuration it read")
	}
	if !got.Stale(evalTime.Add(48*time.Hour), 24*time.Hour) {
		t.Error("a two-day-old verdict against a 24h threshold is not reported as stale")
	}
	if got.Stale(evalTime, 24*time.Hour) {
		t.Error("an hour-old verdict is reported as stale")
	}
}

func TestFindingsAreOrderedFailuresFirst(t *testing.T) {
	fs := []model.ComplianceFinding{
		{Rule: "b-pass", Verdict: model.CompliancePass},
		{Rule: "z-fail", Verdict: model.ComplianceFail},
		{Rule: "a-error", Verdict: model.ComplianceError},
		{Rule: "a-fail", Verdict: model.ComplianceFail},
	}
	SortFindings(fs)

	want := []string{"a-fail", "z-fail", "a-error", "b-pass"}
	for i, w := range want {
		if fs[i].Rule != w {
			t.Fatalf("order = %q, want %q", []string{fs[0].Rule, fs[1].Rule, fs[2].Rule, fs[3].Rule}, want)
		}
		_ = i
	}
}

func TestAConfigurationIsReadWholeOrNotAtAll(t *testing.T) {
	// Reading the first part of one and judging on that reports a `required` line further
	// down as missing. Everything short enough to be stored is read to its last line.
	required := policy(model.ComplianceRule{Name: "NTP", Kind: model.RuleRequired, Pattern: `^ntp server`})
	filler := strings.Repeat("a\n", model.MaxConfigLines-1)

	if got := run(t, required, input("cisco_iosxe", filler+"ntp server 10.0.0.1")); got.Verdict != model.CompliancePass {
		t.Errorf("the last line of the longest storable configuration was not read: %q (%s)", got.Verdict, got.Error)
	}

	got := run(t, required, input("cisco_iosxe", filler+"a\nntp server 10.0.0.1"))
	if got.Verdict != model.ComplianceError || len(got.Findings) != 0 {
		t.Errorf("verdict = %q with %d findings; too long to read is an error, with nothing claimed", got.Verdict, len(got.Findings))
	}
	if !strings.Contains(got.Error, "more than the 400000") {
		t.Errorf("error = %q, want it to say what the limit is", got.Error)
	}
}

// ---------------------------------------------------------------------------
// Reading a stored result back
// ---------------------------------------------------------------------------

// storedResult is a result as it comes out of the database: citations are line numbers
// and nothing else.
func storedResult(hash string, lines ...int) model.ComplianceResult {
	f := model.ComplianceFinding{Rule: "No telnet", Kind: model.RuleForbidden, Verdict: model.ComplianceFail}
	for _, n := range lines {
		f.Evidence = append(f.Evidence, model.ConfigCitation{Line: n})
	}
	return model.ComplianceResult{
		ConfigVersionID: 42, ConfigHash: hash, Verdict: model.ComplianceFail,
		Findings: []model.ComplianceFinding{f},
	}
}

func TestHydrateEvidenceFillsTextFromTheStoredRendering(t *testing.T) {
	text := "hostname core-1\nline vty 0 4\n transport input telnet\n"
	r := storedResult("abc", 3)

	HydrateEvidence(&r, text, "abc")

	c := r.Findings[0].Evidence[0]
	if c.Text != " transport input telnet" {
		t.Errorf("text = %q, want the stored line", c.Text)
	}
	if c.Section != "line vty 0 4" {
		t.Errorf("section = %q, want the block the line sits in", c.Section)
	}
	if r.EvidenceStale {
		t.Error("a result whose hash matches was marked stale")
	}
}

func TestHydrateEvidenceRefusesToQuoteATextThatHasChanged(t *testing.T) {
	// Line 3 of a text that has been rewritten since is something else now. Quoting it
	// against a finding reached on the old text would be manufacturing evidence, so the
	// numbers are left bare and the result says why.
	text := "hostname core-1\nline vty 0 4\n transport input ssh\n"
	r := storedResult("the-hash-it-was-judged-on", 3)

	HydrateEvidence(&r, text, "a-different-hash")

	if !r.EvidenceStale {
		t.Fatal("the result was not marked stale")
	}
	c := r.Findings[0].Evidence[0]
	if c.Text != "" || c.Section != "" {
		t.Errorf("a stale citation was given text: %+v", c)
	}
	if c.Line != 3 {
		t.Errorf("line = %d, want the number preserved", c.Line)
	}
}

func TestHydrateEvidenceIgnoresALineNumberOutsideTheText(t *testing.T) {
	r := storedResult("abc", 0, 99, 1)
	HydrateEvidence(&r, "only line\n", "abc")

	ev := r.Findings[0].Evidence
	if ev[0].Text != "" || ev[1].Text != "" {
		t.Errorf("an out-of-range citation was given text: %+v", ev)
	}
	if ev[2].Text != "only line" {
		t.Errorf("the in-range citation was not hydrated: %+v", ev[2])
	}
}

func TestHydrateEvidenceDoesNothingForAResultWithNoConfiguration(t *testing.T) {
	r := model.ComplianceResult{Verdict: model.ComplianceUnknown}
	HydrateEvidence(&r, "", "")
	if r.EvidenceStale {
		t.Error("a result that never had a configuration was marked stale")
	}
}

func TestEngineOutputSurvivesStorageAndHydration(t *testing.T) {
	// The whole path, minus the database: what the engine cited is what a reader sees
	// after the text has been dropped and put back.
	cfg := "hostname core-1\nline vty 0 4\n transport input telnet\nline vty 5 15\n transport input telnet ssh\n"
	p := policy(model.ComplianceRule{
		Name: "No telnet", Kind: model.RuleForbidden, Pattern: `transport input.*telnet`,
		Remediation: "transport input ssh",
	})
	in := input("cisco_iosxe", cfg)
	in.ContentHash = "h1"
	want := CompilePolicy(p).Evaluate(in, evalTime)

	// What storage keeps: the line numbers.
	got := want
	got.Findings = []model.ComplianceFinding{{
		Rule: want.Findings[0].Rule, Kind: want.Findings[0].Kind, Verdict: want.Findings[0].Verdict,
		Matches: want.Findings[0].Matches,
	}}
	for _, c := range want.Findings[0].Evidence {
		got.Findings[0].Evidence = append(got.Findings[0].Evidence, model.ConfigCitation{Line: c.Line})
	}

	HydrateEvidence(&got, cfg, "h1")
	AttachRemediation(&got, p)

	if len(got.Findings[0].Evidence) != 2 {
		t.Fatalf("evidence = %d, want 2", len(got.Findings[0].Evidence))
	}
	for i, c := range got.Findings[0].Evidence {
		if c != want.Findings[0].Evidence[i] {
			t.Errorf("citation %d = %+v, want %+v", i, c, want.Findings[0].Evidence[i])
		}
	}
	if got.Findings[0].Remediation != "transport input ssh" {
		t.Errorf("remediation = %q, want it attached from the policy", got.Findings[0].Remediation)
	}
}

func TestRemediationIsAttachedOnlyToFailures(t *testing.T) {
	// A fix shown beside a check that passed reads as an instruction to change
	// something that is already right.
	p := policy(model.ComplianceRule{Name: "No telnet", Kind: model.RuleForbidden,
		Pattern: `telnet`, Remediation: "transport input ssh"})
	r := model.ComplianceResult{Findings: []model.ComplianceFinding{
		{Rule: "No telnet", Verdict: model.CompliancePass},
	}}
	AttachRemediation(&r, p)
	if r.Findings[0].Remediation != "" {
		t.Errorf("remediation = %q on a passing finding", r.Findings[0].Remediation)
	}
}

func TestComplianceConfigDefaultsAndClamps(t *testing.T) {
	got := ComplianceConfig{}.withDefaults()
	if got.SweepInterval != 10*time.Minute || got.Workers != 2 || got.BatchSize != 100 {
		t.Errorf("defaults = %+v", got)
	}
	// A sweep interval of a few seconds would turn a cheap reconcile into a busy loop
	// against the database the collectors are writing samples into.
	clamped := ComplianceConfig{SweepInterval: time.Second, Workers: 500, BatchSize: 1 << 20}.withDefaults()
	if clamped.SweepInterval != 30*time.Second {
		t.Errorf("sweep interval = %v, want the 30s floor", clamped.SweepInterval)
	}
	if clamped.Workers != 16 || clamped.BatchSize != 1000 {
		t.Errorf("workers = %d, batch = %d, want both capped", clamped.Workers, clamped.BatchSize)
	}
}

// ---------------------------------------------------------------------------
// Edges the first round of tests did not reach
// ---------------------------------------------------------------------------

func TestNinetyPercentIsWhereAFigureStartsToMeanSomething(t *testing.T) {
	for _, tc := range []struct {
		p    model.CompliancePosture
		want bool
	}{
		{model.CompliancePosture{Pass: 89, Unknown: 11}, false},
		{model.CompliancePosture{Pass: 90, Unknown: 10}, true},
		{model.CompliancePosture{Pass: 91, Unknown: 9}, true},
		// A device the check broke on was not assessed either.
		{model.CompliancePosture{Pass: 89, Errored: 11}, false},
		{model.CompliancePosture{Pass: 90, Errored: 10}, true},
		{model.CompliancePosture{Pass: 45, NotApplicable: 45, Unknown: 5, Errored: 5}, true},
	} {
		if got := tc.p.Certified(); got != tc.want {
			t.Errorf("%+v: certified = %v, want %v", tc.p, got, tc.want)
		}
	}
}

func TestABlockPatternThatDoesNotCompileIsAnError(t *testing.T) {
	p := policy(model.ComplianceRule{Name: "Broken", Kind: model.RuleBlockForbidden, Within: `line (`, Pattern: `telnet`})
	got := run(t, p, input("cisco_iosxe", "line vty 0 4\n transport input telnet"))
	if got.Verdict != model.ComplianceError || !strings.Contains(got.Error, "block pattern") {
		t.Errorf("verdict = %q, error = %q; want an error naming the block pattern", got.Verdict, got.Error)
	}
}

func TestEvidenceIsCappedForBlocksAndCredentialsToo(t *testing.T) {
	n := model.MaxComplianceEvidence + 7
	blocks := strings.Repeat("line vty 0 4\n transport input telnet\n", n)
	for name, tc := range map[string]struct {
		rule model.ComplianceRule
		cfg  string
	}{
		"block forbidden": {model.ComplianceRule{Name: "r", Kind: model.RuleBlockForbidden, Within: `^line vty`, Pattern: `telnet`}, blocks},
		"block required":  {model.ComplianceRule{Name: "r", Kind: model.RuleBlockRequired, Within: `^line vty`, Pattern: `access-class`}, blocks},
		"credential": {model.ComplianceRule{Name: "r", Kind: model.RuleWeakSecret, Wordlist: []string{"public"}},
			strings.Repeat("snmp-server community "+masked(model.SecretCommunity, "public")+" RO\n", n)},
	} {
		f := run(t, policy(tc.rule), input("cisco_iosxe", tc.cfg)).Findings[0]
		if f.Matches != n || len(f.Evidence) != model.MaxComplianceEvidence {
			t.Errorf("%s: %d matches and %d citations, want %d and %d", name, f.Matches, len(f.Evidence), n, model.MaxComplianceEvidence)
		}
	}
}

func TestTwoCredentialsOnOneLineAreBothCompared(t *testing.T) {
	line := "snmp-server user u g v3 auth sha " + masked(model.SecretKey, "strongvalue") + " priv aes " + masked(model.SecretKey, "cisco")
	p := policy(model.ComplianceRule{Name: "r", Kind: model.RuleWeakSecret, Wordlist: []string{"cisco"}})
	f := run(t, p, input("cisco_nxos", line)).Findings[0]
	if f.Verdict != model.ComplianceFail || f.Matches != 1 || !strings.Contains(f.Detail, "1 of 2 stored values") {
		t.Errorf("finding = %+v, want the second credential on the line found", f)
	}
	// The same credential twice on a line is two uses of it and one line to show.
	line = "x " + masked(model.SecretKey, "cisco") + " y " + masked(model.SecretKey, "cisco")
	f = run(t, p, input("cisco_nxos", line)).Findings[0]
	if f.Matches != 2 || len(f.Evidence) != 1 {
		t.Errorf("%d matches and %d citations, want 2 and 1", f.Matches, len(f.Evidence))
	}
}

func TestAWaiverDoesNotCoverACheckThatCouldNotRun(t *testing.T) {
	res := model.ComplianceResult{Verdict: model.ComplianceError}
	w := model.ComplianceWaiver{ID: 1, Reason: "accepted for the migration", CreatedAt: evalTime, ExpiresAt: evalTime.AddDate(0, 1, 0)}
	if ApplyWaiver(&res, w, evalTime) || res.Verdict != model.ComplianceError {
		t.Errorf("an errored result became %q", res.Verdict)
	}
}

func TestABlankLineDoesNotEndABlock(t *testing.T) {
	p := policy(model.ComplianceRule{Name: "r", Kind: model.RuleBlockForbidden, Within: `^line vty`, Pattern: `telnet`})
	if got := run(t, p, input("cisco_iosxe", "line vty 0 4\n login\n\n transport input telnet")); got.Verdict != model.ComplianceFail {
		t.Errorf("verdict = %q; the line after the blank was not read as part of the block", got.Verdict)
	}
}

func TestAPlatformIsMatchedWhateverItsCase(t *testing.T) {
	p := policy(model.ComplianceRule{Name: "r", Kind: model.RuleForbidden, Pattern: `telnet`, Platforms: []string{"Cisco_IOSXE"}})
	if got := run(t, p, input("cisco_iosxe", "telnet")); got.Verdict != model.ComplianceFail {
		t.Errorf("verdict = %q, want the rule to apply", got.Verdict)
	}
}
