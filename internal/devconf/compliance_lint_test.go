package devconf

import (
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/pratapdalai/vantage-nms/internal/drivers"
	"github.com/pratapdalai/vantage-nms/internal/model"
)

func lintOf(kind model.ComplianceRuleKind, pattern string) []string {
	return LintRule(model.ComplianceRule{Name: "n", Kind: kind, Pattern: pattern}, nil)
}

func hasWarning(ws []string, fragment string) bool {
	for _, w := range ws {
		if strings.Contains(w, fragment) {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------------------
// A word in a masked position
// ---------------------------------------------------------------------------

func TestLintWarnsWhenAPatternHuntsForAMaskedValue(t *testing.T) {
	// Every one of these is a rule somebody would write to forbid a default
	// credential, and every one passes on every device for ever, because the stored
	// configuration holds a fingerprint where the pattern expects the word.
	for _, tc := range []struct{ pattern, word string }{
		{`snmp-server community public`, "public"},
		{`^snmp-server community public RO`, "public"},
		{`^snmp-server\s+community\s+public`, "public"},
		{`(?i)^snmp-server community (public|private)`, "public"},
		{`^snmp-server host \S+ version 2c public`, "public"},
		{`username admin password cisco`, "cisco"},
		{`^enable password cisco`, "cisco"},
		{`enable secret 5 abcdef`, "abcdef"},
		{`tacacs-server key MyKey`, "MyKey"},
		{`neighbor \S+ password cisco`, "cisco"},
		// The credential is itself the word "password" or "secret" -- which are real
		// passwords on real devices, and are also words the masking token contains.
		// Counting the token's own text would make these look as if nothing was lost.
		{`^enable password password`, "password"},
		{`^enable secret secret`, "secret"},
		{`^snmp-server community community RO`, "community"},
	} {
		t.Run(tc.pattern, func(t *testing.T) {
			ws := lintOf(model.RuleForbidden, tc.pattern)
			if !hasWarning(ws, `"`+tc.word+`"`) {
				t.Fatalf("no warning naming %q; got %q", tc.word, ws)
			}
		})
	}
}

func TestLintWarnsWhenAPatternChecksAHashPrefixThatIsMasked(t *testing.T) {
	// "No MD5-hashed passwords" is a real control, and on a platform that announces
	// the scheme only inside the hash it cannot be checked by pattern: the prefix is
	// masked with the rest. The word that goes missing is one character long, which is
	// exactly what an earlier version of the lint declined to report.
	for _, pattern := range []string{
		`encrypted-password "\$1\$`,
		`^username \S+ secret 5 \$1\$`,
	} {
		ws := lintOf(model.RuleForbidden, pattern)
		if !hasWarning(ws, `"1"`) {
			t.Errorf("%s: no warning naming the masked prefix; got %q", pattern, ws)
		}
	}

	// The same control written against the type digit, which sits outside the mask,
	// works -- and must not be warned about.
	if ws := lintOf(model.RuleForbidden, `^username \S+ secret 5 `); len(ws) != 0 {
		t.Errorf("a type-digit check was warned about: %q", ws)
	}
}

func TestLintIsSilentWhenThePatternCanMatch(t *testing.T) {
	// The other half, and the half that decides whether anybody keeps reading the
	// warnings. Each of these is a correct, ordinary compliance rule.
	for _, pattern := range []string{
		`^enable secret`,
		`^enable secret 5 `, // a prefix: the hash follows it on the device
		`^enable password`,
		`^service password-encryption`,
		`^no service password-encryption`,
		`password encryption aes`,
		`security passwords min-length`,
		`password 7 `,
		`key 7`,
		// A prefix that ends in an encoding keyword. With nothing after it the redactor
		// would take "ENC" for the credential, which on a device it never is.
		`set password ENC`,
		`^\s*set password ENC `,
		`secret ENC`,
		`^username \S+ privilege 15 secret 9`,
		`transport input telnet`,
		`^ip http server`,
		`^ntp server 10\.0\.0\.1`,
		`^logging host`,
		`^ip ssh version 2`,
		// A wildcard in the masked position matches the fingerprint that is there.
		`^snmp-server community \S+ RW`,
		`^snmp-server community .* RW$`,
		`^snmp-server community [^ ]+ RW`,
		`^snmp-server community \S{1,40} RW`,
	} {
		t.Run(pattern, func(t *testing.T) {
			if ws := lintOf(model.RuleForbidden, pattern); len(ws) != 0 {
				t.Fatalf("unexpected warning: %q", ws)
			}
		})
	}
}

func TestLintAllowsPinningASpecificFingerprint(t *testing.T) {
	// "The community we rotated away from must not reappear" is a legitimate rule, and
	// the fingerprint is not a secret. This is why referencing a token is not refused.
	pattern := `^snmp-server community \[secret:community:3f9a1c\]`
	if ws := lintOf(model.RuleForbidden, pattern); len(ws) != 0 {
		t.Fatalf("a pattern pinning a fingerprint was warned about: %q", ws)
	}
	// And it does match what is stored.
	stored := "snmp-server community [secret:community:3f9a1c] RO"
	if !regexp.MustCompile(pattern).MatchString(stored) {
		t.Fatal("the premise is wrong: the pattern does not match the stored rendering")
	}
}

func TestLintAgreesWithTheRedactor(t *testing.T) {
	// The property the lint exists to have. For a real configuration line, write the
	// pattern that matches that line exactly; the lint must warn precisely when that
	// pattern cannot match the line's own stored rendering.
	//
	// The lines that the redactor is known NOT to mask are included on purpose. The
	// lint is silent on them, correctly: a pattern for such a line does match what is
	// stored. If the redactor is later taught one of those shapes, this test still
	// passes without being touched, because both sides of it move together -- which is
	// the reason the lint calls the redactor rather than keeping a list of its own.
	const S = "S3cretValue99"
	r := NewRedactor([]byte("any-key"), nil)

	for _, line := range []string{
		"snmp-server community " + S + " RO",
		"snmp-server host 10.0.0.9 version 2c " + S,
		"snmp-server host 10.0.0.9 " + S,
		"enable secret 9 " + S,
		"enable password 7 " + S,
		"username ops privilege 15 secret 9 " + S,
		"ntp authentication-key 5 md5 " + S + " 7",
		" key-string 7 " + S,
		" key 7 " + S,
		" key 1",
		"tacacs-server key 7 " + S,
		" neighbor 10.0.0.1 password 7 " + S,
		" ip ospf message-digest-key 1 md5 7 " + S,
		"crypto isakmp key " + S + " address 0.0.0.0",
		" standby 10 authentication " + S,
		"service password-encryption",
		"password encryption aes",
		"ip http server",
		"line vty 0 4",
		" transport input telnet ssh",
	} {
		t.Run(line, func(t *testing.T) {
			stored, _ := r.redactLine(line)
			pattern := "^" + regexp.QuoteMeta(line) + "$"
			canMatch := regexp.MustCompile(pattern).MatchString(stored)

			warned := lintMasked(pattern, "", nil, nil) != ""
			if warned == canMatch {
				t.Fatalf("stored as %q: the exact pattern can match = %v, but the lint warned = %v",
					stored, canMatch, warned)
			}
		})
	}
}

func TestLintConsultsADriversOwnRedaction(t *testing.T) {
	// A driver may mask positions the baseline does not, and a rule scoped to that
	// platform has to be told. The platform here is an operator's own, in a driver file
	// of theirs, because the point of a driver pattern is to cover what nothing built in
	// knows about.
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "acme.yaml"), []byte(`key: acme_os
vendor: Acme
display_name: Acme OS
config:
  running: "show config"
  redact:
    - pattern: '^widget unlock (\S+)'
      class: password
`), 0o600); err != nil {
		t.Fatal(err)
	}
	reg, err := drivers.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	const pattern = `^widget unlock abcdef12`

	if w := lintMasked(pattern, "", nil, nil); w != "" {
		t.Fatalf("the premise is wrong: the baseline alone already masks this (%s)", w)
	}

	scoped := model.ComplianceRule{
		Name: "No shared key", Kind: model.RuleForbidden, Pattern: pattern,
		Platforms: []string{"acme_os"},
	}
	ws := LintRule(scoped, reg)
	if !hasWarning(ws, `"abcdef12"`) {
		t.Fatalf("no warning naming the masked word; got %q", ws)
	}
	if !hasWarning(ws, "acme_os") {
		t.Errorf("the warning does not say which platform masks it: %q", ws)
	}

	// Unscoped, the rule still reaches that platform, so it still cannot match there.
	unscoped := model.ComplianceRule{Name: "n", Kind: model.RuleForbidden, Pattern: pattern}
	if ws := LintRule(unscoped, reg); !hasWarning(ws, `"abcdef12"`) {
		t.Errorf("an unscoped rule was not warned about a platform it applies to: %q", ws)
	}

	// Scoped away from it, that platform's masking is none of its business.
	elsewhere := model.ComplianceRule{
		Name: "n", Kind: model.RuleForbidden, Pattern: pattern, Platforms: []string{"cisco_iosxe"},
	}
	if ws := LintRule(elsewhere, reg); len(ws) != 0 {
		t.Errorf("a rule scoped to another platform was warned: %q", ws)
	}
}

func TestLintProbesKeepLiteralsAndBlankOutWildcards(t *testing.T) {
	for _, tc := range []struct {
		pattern string
		want    []string
	}{
		{`^snmp-server community public$`, []string{"snmp-server community public"}},
		{`(?i)^snmp-server\s+community\s+\S+\s+RW`, []string{"snmp-server community " + lintBlob + " RW"}},
		{`^(?:ip http server|ip http secure-server)`, []string{"ip http server", "ip http secure-server"}},
		{`^ntp server 10\.0\.0\.1`, []string{"ntp server 10.0.0.1"}},
		{`^username (?P<who>\S+) secret`, []string{"username " + lintBlob + " secret"}},
		{`^line vty [0-9]+ [0-9]+`, []string{"line vty 1 1"}},
		{`^exec-timeout \d{1,2} \d+`, []string{"exec-timeout 1 1"}},
		{`transport[ \t]+input`, []string{"transport input"}},
	} {
		t.Run(tc.pattern, func(t *testing.T) {
			got := lintProbes(tc.pattern)
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("probes = %q, want %q", got, tc.want)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// Block rules
// ---------------------------------------------------------------------------

func TestLintWarnsWhenABlockPatternIsAnchoredToColumnOne(t *testing.T) {
	// Every line inside a block is indented, so this can match none of them, and on a
	// block_forbidden rule that means every vty in the estate reports as free of
	// telnet on the strength of a pattern that was never able to match.
	for _, pattern := range []string{`^transport input telnet`, `(?i)^exec-timeout`} {
		rule := model.ComplianceRule{
			Name: "n", Kind: model.RuleBlockForbidden, Within: `^line vty`, Pattern: pattern,
		}
		if ws := LintRule(rule, nil); !hasWarning(ws, "indented") {
			t.Errorf("%s: no warning about indentation; got %q", pattern, ws)
		}
	}
}

func TestTheAnchoredBlockPatternReallyCannotMatch(t *testing.T) {
	// The lint's claim, checked against the engine rather than asserted: the anchored
	// rule passes a configuration that visibly violates the control.
	cfg := "line vty 0 4\n transport input telnet\n"
	anchored := policy(model.ComplianceRule{
		Name: "No telnet", Kind: model.RuleBlockForbidden,
		Within: `^line vty`, Pattern: `^transport input telnet`,
	})
	if got := run(t, anchored, input("cisco_iosxe", cfg)); got.Verdict != model.CompliancePass {
		t.Fatalf("verdict = %q; the premise of the warning is that this wrongly passes", got.Verdict)
	}

	fixed := policy(model.ComplianceRule{
		Name: "No telnet", Kind: model.RuleBlockForbidden,
		Within: `^line vty`, Pattern: `^\s+transport input telnet`,
	})
	if got := run(t, fixed, input("cisco_iosxe", cfg)); got.Verdict != model.ComplianceFail {
		t.Fatalf("verdict = %q, want fail once the pattern follows the warning's advice", got.Verdict)
	}
}

func TestLintIsSilentOnAWellFormedBlockRule(t *testing.T) {
	for _, pattern := range []string{`^\s+transport input telnet`, `transport input telnet`, `^ exec-timeout`} {
		rule := model.ComplianceRule{
			Name: "n", Kind: model.RuleBlockForbidden, Within: `^line vty`, Pattern: pattern,
		}
		if ws := LintRule(rule, nil); len(ws) != 0 {
			t.Errorf("%s: unexpected warning %q", pattern, ws)
		}
	}
}

func TestTheColumnOneWarningIsOnlyForBlockRules(t *testing.T) {
	// On a whole-configuration rule ^ is ordinary and usually right: `^ip http server`
	// is a top-level command.
	if ws := lintOf(model.RuleForbidden, `^ip http server`); len(ws) != 0 {
		t.Fatalf("unexpected warning: %q", ws)
	}
}

func TestLintWarnsWhenABlockHeaderPatternRequiresIndentation(t *testing.T) {
	for _, within := range []string{`^\s+line vty`, `^ line vty`} {
		rule := model.ComplianceRule{
			Name: "n", Kind: model.RuleBlockRequired, Within: within, Pattern: `exec-timeout`,
		}
		if ws := LintRule(rule, nil); !hasWarning(ws, "column one") {
			t.Errorf("%s: no warning; got %q", within, ws)
		}
	}
	ok := model.ComplianceRule{
		Name: "n", Kind: model.RuleBlockRequired, Within: `^line vty`, Pattern: `exec-timeout`,
	}
	if ws := LintRule(ok, nil); len(ws) != 0 {
		t.Errorf("unexpected warning on a correct header pattern: %q", ws)
	}
}

// ---------------------------------------------------------------------------
// Patterns that match everything
// ---------------------------------------------------------------------------

func TestLintWarnsWhenARequiredPatternIsSatisfiedByAnything(t *testing.T) {
	// Usually a * that was meant to be a +. On a required rule it is the silent case.
	ws := lintOf(model.RuleRequired, `(logging host)*`)
	if !hasWarning(ws, "can never fail") {
		t.Fatalf("no warning; got %q", ws)
	}
}

func TestLintWarnsWhenAForbiddenPatternMatchesEveryLine(t *testing.T) {
	ws := lintOf(model.RuleForbidden, `.*`)
	if !hasWarning(ws, "fail everywhere") {
		t.Fatalf("no warning; got %q", ws)
	}
}

// ---------------------------------------------------------------------------
// Plumbing
// ---------------------------------------------------------------------------

func TestCredentialRulesAreNotLinted(t *testing.T) {
	// They take no pattern; there is nothing to be wrong about.
	rule := model.ComplianceRule{Name: "n", Kind: model.RuleWeakSecret, Wordlist: []string{"public"}}
	if ws := LintRule(rule, nil); len(ws) != 0 {
		t.Fatalf("unexpected warning: %q", ws)
	}
}

func TestLintPolicyAnnotatesEachRuleAndLeavesTheOriginalAlone(t *testing.T) {
	p := policy(
		model.ComplianceRule{Name: "Bad", Kind: model.RuleForbidden, Pattern: `snmp-server community public`},
		model.ComplianceRule{Name: "Good", Kind: model.RuleForbidden, Pattern: `^ip http server`},
	)
	got := LintPolicy(p, nil)

	if len(got.Rules[0].Warnings) == 0 {
		t.Error("the masked-value rule was not annotated")
	}
	if len(got.Rules[1].Warnings) != 0 {
		t.Errorf("the correct rule was annotated: %q", got.Rules[1].Warnings)
	}
	if len(p.Rules[0].Warnings) != 0 {
		t.Error("LintPolicy wrote through to the caller's rules")
	}
}

func TestAWarningCannotBeStoredOrSuppressedByAClient(t *testing.T) {
	// Warnings are derived on read. Whatever arrives in that field from outside is not
	// a warning the product issued.
	r := model.ComplianceRule{
		Name: "n", Kind: model.RuleForbidden, Pattern: `x`, Warnings: []string{"forged"},
	}.Normalise()
	if len(r.Warnings) != 0 {
		t.Fatalf("a client-supplied warning survived Normalise: %q", r.Warnings)
	}
}

// ---------------------------------------------------------------------------
// Shapes, not prefixes
// ---------------------------------------------------------------------------

// Every claim the shape checks make is about what can match, so each is checked against
// real lines as well: a pattern warned about must match none of a set of lines chosen to
// give it every chance, and one that is not must match at least one.
func TestLintJudgesTheShapeOfAPatternAndNotItsFirstCharacters(t *testing.T) {
	inside := []string{" transport input telnet", "\ttransport input telnet", "    telnet;", " exec-timeout 0 0", " x telnet"}
	for _, tc := range []struct {
		pattern string
		warned  bool
	}{
		{`^(transport|exec-timeout) `, true},
		{`(^telnet)`, true},
		{`(?:^)transport`, true},
		{`(?i:^TRANSPORT)`, true},
		{`^[a-z]+ input`, true},
		{`^\S+ input telnet`, true},
		{`^\btransport`, true},
		{`\Atransport`, true},
		{`^\s*transport input telnet`, false},
		{`^( |\t)+transport`, false},
		{`^.transport input telnet`, false},
		{`^[^a-z]+transport`, false},
		{`(^|\s)telnet`, false},
		{`^(?: {4})telnet`, false},
	} {
		r := model.ComplianceRule{Name: "n", Kind: model.RuleBlockForbidden, Within: `^line vty`, Pattern: tc.pattern}
		ws := LintRule(r, nil)
		if got := hasWarning(ws, "cannot match any of them"); got != tc.warned {
			t.Errorf("%s: warned = %v, want %v (%q)", tc.pattern, got, tc.warned, ws)
		}
		matches := false
		re := regexp.MustCompile(tc.pattern)
		for _, l := range inside {
			matches = matches || re.MatchString(l)
		}
		if matches == tc.warned {
			t.Errorf("%s: matches a line inside a block = %v, so the case itself is wrong", tc.pattern, matches)
		}
	}
}

func TestLintNamesTheOneAlternativeThatCannotMatch(t *testing.T) {
	r := model.ComplianceRule{Name: "n", Kind: model.RuleBlockForbidden, Within: `^line vty`,
		Pattern: `^\s+transport input telnet|^transport input all`}
	ws := LintRule(r, nil)
	if !hasWarning(ws, "one of the alternatives") || hasWarning(ws, "any of them") {
		t.Errorf("warnings = %q, want one about a single alternative", ws)
	}
	r.Pattern = `^\s+transport input telnet|^\s+transport input all`
	if ws := LintRule(r, nil); len(ws) != 0 {
		t.Errorf("unexpected warning when both alternatives can match: %q", ws)
	}
	r.Within, r.Pattern = `^line vty|^\s+line con`, `telnet`
	if ws := LintRule(r, nil); !hasWarning(ws, "alternatives in the block pattern") {
		t.Errorf("no warning about the indented alternative of the block pattern: %q", ws)
	}
}

func TestLintKnowsWhatIsStrippedFromAStoredLine(t *testing.T) {
	for _, tc := range []struct {
		pattern, fragment string
	}{
		{`^enable password $`, "trailing blanks"},
		{`^no ip http server\s+$`, "trailing blanks"},
		{`telnet[ \t]$`, "trailing blanks"},
		{`telnet $|ssh$`, "One of the alternatives"},
		{`line vty 0 4\n transport input telnet`, "line break"},
		{`^enable password `, ""},
		{`^ip http server\s*$`, ""},
		{`telnet( |$)`, ""},
		{`foo[^x]$`, ""},
	} {
		ws := lintOf(model.RuleForbidden, tc.pattern)
		if tc.fragment == "" {
			if len(ws) != 0 {
				t.Errorf("%s: unexpected warning %q", tc.pattern, ws)
			}
		} else if !hasWarning(ws, tc.fragment) {
			t.Errorf("%s: no warning about %q; got %q", tc.pattern, tc.fragment, ws)
		}
	}
}

func TestLintWarnsWhenARequiredPatternNeedsOnlyACharacter(t *testing.T) {
	for _, p := range []string{`.`, `\S`, `^.+$`, `\w+`, `[a-z]`} {
		if ws := lintOf(model.RuleRequired, p); !hasWarning(ws, "can never fail") {
			t.Errorf("%s: no warning; got %q", p, ws)
		}
	}
	for _, p := range []string{`^hostname \S+`, `^logging host .+`, `^ntp`} {
		if ws := lintOf(model.RuleRequired, p); len(ws) != 0 {
			t.Errorf("%s: unexpected warning %q", p, ws)
		}
	}
	// "Every BGP stanza has something in it" is a fair rule.
	r := model.ComplianceRule{Name: "n", Kind: model.RuleBlockRequired, Within: `^router bgp`, Pattern: `\S`}
	if ws := LintRule(r, nil); len(ws) != 0 {
		t.Errorf("unexpected warning on a block rule: %q", ws)
	}
}

func TestLintAllowsAnAnchoredPatternInsideABanner(t *testing.T) {
	// Banner text is printed in column one and is in the block all the same.
	r := model.ComplianceRule{Name: "n", Kind: model.RuleBlockRequired, Within: `^banner motd`, Pattern: `^Authori[sz]ed`}
	if ws := LintRule(r, nil); len(ws) != 0 {
		t.Errorf("unexpected warning: %q", ws)
	}
}

func TestAPatternThatIsAllAlternativesDoesNotStallTheLint(t *testing.T) {
	p := "^" + strings.Repeat("(|a?|b*)", 40) + "c"
	done := make(chan struct{})
	go func() { edge(p, false, isBlank); edge(p, true, notBlank); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the lint did not finish")
	}
}
