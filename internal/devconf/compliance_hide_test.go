package devconf

import (
	"strings"
	"testing"
	"time"

	"github.com/pratapdalai/vantage-nms/internal/drivers"
	"github.com/pratapdalai/vantage-nms/internal/model"
)

func TestACredentialWrittenIntoARuleIsNotShown(t *testing.T) {
	reg, err := drivers.Load("")
	if err != nil {
		t.Fatal(err)
	}
	rule := func(pattern, within string) model.ComplianceRule {
		r := model.ComplianceRule{Name: "n", Kind: model.RuleForbidden, Pattern: pattern, Within: within}
		if within != "" {
			r.Kind = model.RuleBlockForbidden
		}
		r.Warnings = LintRule(r, reg)
		return r
	}
	for _, tc := range []struct{ pattern, within, want string }{
		{`^snmp-server community FooBarBaz9`, "", `^snmp-server community [masked]`},
		{`(?i)^snmp-server\s+community\s+FooBarBaz9\b`, "", `(?i)^snmp-server\s+community\s+[masked]\b`},
		{`^snmp-server community \bFooBarBaz9$`, "", `^snmp-server community \b[masked]$`},
		{`^snmp-server community FooBarBaz9-Quux\.7 RW`, "", `^snmp-server community [masked] RW`},
		{`^snmp-server community (?:public|FooBarBaz9)`, "", `^snmp-server community (?:public|[masked])`},
		{`^snmp-server community (?:Foo|Bar)BarBaz9`, "", `[masked]`},
		{`(?i)^snmp-server community (?:public|private|FooBarBaz9) R[OW]`, "", `(?i)^snmp-server community (?:public|private|[masked]) R[OW]`},
		{`^snmp-server community (?i:FooBarBaz9)`, "", `^snmp-server community (?i:[masked])`},
		{`^snmp-server community Foo[Bb]arBaz9`, "", ``},
		{`^enable secret (ab|cd|ef|gh)(ab|cd|ef|gh)(ab|cd|ef|gh)(ab|cd|ef|gh)FooBarBaz9`, "", `[masked]`},
		{`^enable secret 5 \$1\$FooBarBaz9`, "", ""},
		{`password 7 FooBarBaz9`, `^router bgp`, `password 7 [masked]`},
		// What the line is about, its block says.
		{`^\s+community FooBarBaz9`, `^snmp`, `^\s+community [masked]`},
		{`^\s+community FooBarBaz9`, `^snmp \{`, `^\s+community [masked]`},
		{`^\s+community FooBarBaz9`, "", `^\s+community [masked]`},
		{`^\s+set name FooBarBaz9`, `^config system snmp community`, `^\s+set name [masked]`},
		{`^\s+authentication FooBarBaz9`, `^interface `, `^\s+authentication [masked]`},
		{`^\s+key FooBarBaz9`, `^radius server`, `^\s+key [masked]`},
		// A wildcard can be the blank in front of it.
		{`^snmp-server community.*FooBarBaz9`, "", `^snmp-server community.*[masked]`},
		{`^snmp-server community\W+FooBarBaz9`, "", `^snmp-server community\W+[masked]`},
		{`^snmp-server community[^x]FooBarBaz9`, "", `^snmp-server community[^x][masked]`},
		{`^enable.*FooBarBaz9`, "", `^enable.*[masked]`},
		{`^username ops.*FooBarBaz9`, "", `^username ops.*[masked]`},
		{`password.*FooBarBaz9`, "", `password.*[masked]`},
		{`^snmp-server community Foo\s?BarBaz9`, "", `[masked]`},
		{`^snmp-server community (?:ro )?FooBarBaz9`, "", ""},
		// Written with a common beginning, or in pieces.
		{`^snmp-server community (?:BarBaz91|BarBaz92)$`, "", ""},
		{`^snmp-server community (?:BarBaz91|BarBaz92|BarBaz93|public)\b`, "", ""},
		{`^snmp-server community (?:BarBaz91|BarBaz9\d)`, "", ""},
		{`^enable secret (?:FooBarBaz91|FooBarBaz92) `, "", ""},
		{`^enable password K9!p2#Quux\$4z`, "", ""},
		{`^enable password K9!p2#Lx\$4z`, "", `^enable password [masked]`},
		{`^snmp-server community x9`, "", `^snmp-server community [masked]`},
		{`^enable password ключFooBarBaz9`, "", `^enable password [masked]`},
		{`^enable password ключ`, "", `^enable password [masked]`},
		{`^\s+password (?:7 )?FooBarBaz9`, `^`, `^\s+password (?:7 )?[masked]`},
		{`^\s+password (?:7 )?FooBarBaz9`, `()`, `^\s+password (?:7 )?[masked]`},
		{`^snmp-server \S+ FooBarBaz9`, "", `^snmp-server \S+ [masked]`},
		{`^enable \S+ FooBarBaz9`, "", `^enable \S+ [masked]`},
		{`^set.*community lanternfish`, "", `^set.*community [masked]`},
		{`^\S+ community FooBarBaz9`, "", `^\S+ community [masked]`},
		{`^\s+set name "FooBarBaz9"`, `system snmp community`, ""},
		{`^enable password \QFooBarBaz9[`, "", ""},
		{`^ntp authentication-key \d+ md5 FooBarBaz9`, "", `^ntp authentication-key \d+ md5 [masked]`},
	} {
		r := rule(tc.pattern, tc.within)
		got := HideRuleCredentials(r, reg)
		all := got.Pattern + got.Within + strings.Join(got.Warnings, " ")
		if strings.Contains(strings.ToLower(all), "arbaz9") || strings.Contains(all, "Quux") || strings.Contains(strings.ToLower(all), "arbaz9") || strings.Contains(all, "BarBaz9") || strings.Contains(all, "ключ") {
			t.Errorf("%s is shown as %s", tc.pattern, all)
		}
		if tc.want != "" && got.Pattern != tc.want {
			t.Errorf("%s is shown as %s, want %s", tc.pattern, got.Pattern, tc.want)
		}
		if len(got.Warnings) != len(r.Warnings) || r.Pattern != tc.pattern {
			t.Errorf("%s: warnings %d of %d; the rule itself is now %s", tc.pattern, len(got.Warnings), len(r.Warnings), r.Pattern)
		}
	}

	if got := HideRuleCredentials(rule(`^snmp-server community (?:4471|4472)$`, ""), reg); strings.Contains(got.Pattern, "447") {
		t.Errorf("a community that is a number is shown: %s", got.Pattern)
	}

	// A rule that gives nothing away is shown as it is, every built-in one included.
	plain := []model.ComplianceRule{
		rule(`^snmp-server community public$`, ""),
		rule(`^snmp-server community \S+ RW`, ""),
		rule(`^enable secret 5 \$1\$`, ""),
		rule(`^snmp-server community (?:public|private)\b`, ""),
		rule(`^(?:ip http server|ip http secure-server|service (?:finger|pad|config))$`, ""),
		rule(`^ntp server 10\.0\.0\.(?:1|2)( prefer)?$`, ""),
		rule(`^transport input telnet`, `^line vty`),
		rule(`^ntp authentication-key \d+ md5 `, ""),
		rule(`^ntp authentication-key [0-9]+ (?:hmac-sha2-256|cmac-aes-128) `, ""),
		rule(`message-digest-key \d+ md5`, `^interface `),
		rule(`^\s+authentication host-mode multi-auth`, `^interface `),
		rule(`^\s+authentication mode hmac-sha-256`, `^router `),
		rule(`^username .*privilege 15`, ""),
		rule(`^username.*secret 9`, ""),
		rule(`^snmp-server.*version 3 priv`, ""),
		rule(`^enable.*(?:md5|sha256|scrypt)`, ""),
		rule(`^aaa authentication login.*group tacacs\+ local`, ""),
		rule(`^ip access-list (?:standard|extended) MGMT-IN`, ""),
		rule(`^\s*description.*UPLINK-Core1`, `^interface `),
		rule(`^\s+set admintimeout \d+`, `^config system global`),
		rule(`^snmp-server host \S+ .*version 2c`, ""),
		rule(`^snmp-server community .*network-operator`, ""),
		rule(`^snmp-server community .*view`, ""),
		rule(`^set snmp community .*authorization read-write`, ""),
		rule(`^crypto isakmp key .*address 0\.0\.0\.0`, ""),
		rule(`^username \S+ password .*role network-admin`, ""),
		rule(`^ntp source.*Loopback0`, ""),
		rule(`^ntp .*Loopback0`, ""),
		rule(`^snmp-server trap-source.*Loopback0`, ""),
		rule(`^tacacs server.*Tac01`, ""),
		rule(`^crypto pki trustpoint.*DigiCertG2`, ""),
		rule(`^ntp server.*ntp1\.example\.net`, ""),
		rule(`^snmp-server location.*DC1-Row4`, ""),
		rule(`^\s+authentication order mab dot1x`, `^interface`),
		rule(`^\s+authentication order (?:mab|dot1x)`, `^interface`),
		rule(`^ntp server (?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$`, ""),
		rule(`^interface \Q[`, ""),
	}
	for _, r := range plain[7:] {
		if len(r.Warnings) > 0 && strings.Contains(strings.Join(r.Warnings, " "), "masks a credential") {
			t.Errorf("%s is said not to work: %q", r.Pattern, r.Warnings)
		}
	}
	for _, tpl := range ComplianceTemplates() {
		plain = append(plain, tpl.Policy.Rules...)
	}
	for _, r := range plain {
		if got := HideRuleCredentials(r, reg); got.Pattern != r.Pattern || got.Within != r.Within {
			t.Errorf("%s / %s is shown as %s / %s", r.Pattern, r.Within, got.Pattern, got.Within)
		}
	}
}

// The rule that is looked at is the one that a stored line would have been masked by.
func TestTheLintKnowsTheBlockOfARule(t *testing.T) {
	r := model.ComplianceRule{Name: "n", Kind: model.RuleBlockForbidden, Pattern: `^\s+community FooBarBaz9`, Within: `^snmp \{`}
	if w := strings.Join(LintRule(r, nil), " "); !strings.Contains(w, "FooBarBaz9") {
		t.Errorf("its author is not told that it cannot match: %q", w)
	}
	r.Within = `^policy-options`
	if w := strings.Join(LintRule(r, nil), " "); strings.Contains(w, "FooBarBaz9") {
		t.Errorf("a BGP community is not a credential: %q", w)
	}
}

// Every signed-in user loads the policies, and an operator writes them.
func TestHidingIsNotAWayToKeepAServerBusy(t *testing.T) {
	reg, err := drivers.Load("")
	if err != nil {
		t.Fatal(err)
	}
	long := `^(?:aa|bb)(?:aa|bb)(?:aa|bb)(?:aa|bb)(?:aa|bb)(?:aa|bb)(?:aa|bb)` + strings.Repeat(` username FooBarBaz9 password`, 15)
	start := time.Now()
	for i := range 50 {
		r := model.ComplianceRule{Kind: model.RuleBlockForbidden, Pattern: long + strings.Repeat("x", i), Within: long}
		if got := HideRuleCredentials(r, reg); strings.Contains(got.Pattern+got.Within, "FooBarBaz9") {
			t.Fatal("shown: " + got.Pattern)
		}
	}
	first := time.Since(start)
	huge := model.ComplianceRule{Pattern: `^(?:aa|bb)(?:aa|bb)(?:aa|bb)(?:aa|bb)(?:aa|bb)(?:aa|bb)(?:aa|bb)` + strings.Repeat(" password", 100)}
	if got := HideRuleCredentials(huge, reg).Pattern; got != hiddenWord {
		t.Errorf("a pattern too long to be read is shown: %.60s", got)
	}
	start = time.Now()
	for i := range 50 {
		HideRuleCredentials(model.ComplianceRule{Kind: model.RuleBlockForbidden, Pattern: long + strings.Repeat("x", i), Within: long}, reg)
	}
	again := time.Since(start)
	t.Logf("the first time %v, and again %v", first, again)
	// Generous, because the computer may have other things to do meanwhile.
	if first > 2*time.Minute || again > first/20 {
		t.Errorf("the first time %v, and again %v", first, again)
	}
}
