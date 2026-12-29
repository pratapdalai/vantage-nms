package devconf

import (
	"strings"
	"testing"

	"github.com/pratapdalai/vantage-nms/internal/model"
)

func join(lines ...string) string { return strings.Join(lines, "\n") }

func TestBannerTextIsNotConfiguration(t *testing.T) {
	for platform, banner := range map[string]string{
		"cisco_ios":   join("banner motd ^C", "%s", "^C"),
		"cisco_iosxe": join("banner login ^CWelcome", "%s", "Goodbye ^C"),
		"cisco_nxos":  join("banner motd #", "%s", "#"),
		"arista_eos":  join("banner login", "%s", "EOF"),
	} {
		with := func(text string, rest ...string) string {
			return join(strings.Replace(banner, "%s", text, 1), join(rest...))
		}

		// Words in a banner do not satisfy a rule that requires the command.
		required := policy(model.ComplianceRule{Name: "AAA", Kind: model.RuleRequired, Pattern: `^aaa new-model\s*$`})
		got := run(t, required, input(platform, with("aaa new-model", "hostname a")))
		if got.Verdict != model.ComplianceFail {
			t.Errorf("%s: a banner satisfied a required command (%q)", platform, got.Verdict)
		} else if !strings.Contains(got.Findings[0].Detail, "banner") {
			t.Errorf("%s: detail = %q; the reader can see the words and must be told why they do not count", platform, got.Findings[0].Detail)
		}
		// The command itself, after the banner, still does.
		if got := run(t, required, input(platform, with("Welcome", "aaa new-model"))); got.Verdict != model.CompliancePass {
			t.Errorf("%s: a command after the banner was not read (%q)", platform, got.Verdict)
		}

		// Nor do they open a block of their own.
		block := policy(model.ComplianceRule{Name: "ACL", Kind: model.RuleBlockRequired, Within: `^line vty`, Pattern: `access-class`})
		cfg := with("line vty 0 4 are for operations staff", "line vty 0 4", " access-class 10 in")
		if got := run(t, block, input(platform, cfg)); got.Verdict != model.CompliancePass {
			t.Errorf("%s: a banner line was read as a vty block: %+v", platform, got.Findings)
		}

		// What a banner says can still be checked, as the block it is.
		says := policy(model.ComplianceRule{Name: "Warning", Kind: model.RuleBlockRequired, Within: `^banner `, Pattern: `^Authorised use only`})
		if got := run(t, says, input(platform, with("Authorised use only", "hostname a"))); got.Verdict != model.CompliancePass {
			t.Errorf("%s: a block rule could not read its own banner (%q)", platform, got.Verdict)
		}
		// IOS prints a short banner whole on the line that opens it, and may start a
		// longer one there.
		if platform != "arista_eos" {
			delim := "^C"
			if platform == "cisco_nxos" {
				delim = "#"
			}
			for _, b := range []string{"banner motd " + delim + "Authorised use only" + delim,
				join("banner motd "+delim+"Authorised use only", "Goodbye", delim)} {
				if got := run(t, says, input(platform, join(b, "hostname a"))); got.Verdict != model.CompliancePass {
					t.Errorf("%s: %q was not read as the banner's text (%q)", platform, b, got.Verdict)
				}
			}
		}
		if got := run(t, says, input(platform, with("Hello", "Authorised use only"))); got.Verdict != model.ComplianceFail {
			t.Errorf("%s: the line after the banner was taken for its text (%q)", platform, got.Verdict)
		}
	}
}

func TestABannerWhoseEndCannotBeFoundHidesNothing(t *testing.T) {
	// Setting aside everything after it would make the rest of the device invisible, and
	// an invisible violation reads as a pass.
	telnet := policy(model.ComplianceRule{Name: "No HTTP", Kind: model.RuleForbidden, Pattern: `^ip http server`})
	for name, cfg := range map[string]string{
		"never closed":         join("banner motd ^C", "Hello", "ip http server"),
		"closed on its line":   join("banner motd ^CHello^C", "ip http server", "x ^C"),
		"delimiter lost":       join("banner motd Authorised", "ip http server", "username A"),
		"end is far too far":   join("banner motd ^C", strings.Repeat("x\n", maxProseLines), "ip http server", "^C"),
		"not a banner command": join("banner", "ip http server", "EOF"),
	} {
		if got := run(t, telnet, input("cisco_iosxe", cfg)); got.Verdict != model.ComplianceFail {
			t.Errorf("%s: judged %q, want the command after it to be seen", name, got.Verdict)
		}
	}
}

func TestAQuotedValueOverSeveralLinesDoesNotEndItsBlock(t *testing.T) {
	rule := policy(model.ComplianceRule{
		Name: "No telnet service", Kind: model.RuleBlockForbidden,
		Within: `^config firewall policy$`, Pattern: `^\s+set service .*"TELNET"`,
	})
	cfg := func(comment string) string {
		return join("config firewall policy", "    edit 1", `        set service "HTTPS"`,
			`        set comments "`+comment+`"`, "    next", "    edit 2", `        set service "TELNET"`,
			"    next", "end")
	}
	for name, comment := range map[string]string{
		"one line":           "ticket 41",
		"two lines":          "ticket 41\nsee also 42",
		"an escaped quote":   `the 19\" rack` + "\nsee 42",
		"ends in a keyword":  "ticket 41\nend",
		"structure in quote": "ticket 41\nend\nsee 42",
	} {
		got := run(t, rule, input("fortinet_fortios", cfg(comment)))
		want := model.ComplianceFail
		if name == "structure in quote" {
			// Indistinguishable from a quote that was never closed, so it is read as
			// written, and the block ends there. A known limit; this pins it.
			want = model.CompliancePass
		}
		if got.Verdict != want {
			t.Errorf("%s: judged %q, want %q", name, got.Verdict, want)
		}
	}

	// And the text itself is not a setting, though the same line outside a comment is.
	accept := policy(model.ComplianceRule{Name: "Nothing is accepted", Kind: model.RuleBlockForbidden,
		Within: `^config firewall policy$`, Pattern: `^\s*set action accept$`})
	in := func(opens, closes string) ComplianceInput {
		return input("fortinet_fortios", join("config firewall policy", "    edit 1",
			"        set comments "+opens, " set action accept", " more"+closes, "    next", "end"))
	}
	if got := run(t, accept, in(`"was`, `"`)); got.Verdict != model.CompliancePass {
		t.Errorf("text inside a comment was read as a setting (%q)", got.Verdict)
	}
	if got := run(t, accept, in(`"was"`, ``)); got.Verdict != model.ComplianceFail {
		t.Errorf("a setting after a comment was not read (%q)", got.Verdict)
	}

	// Said for what it is, and without advice that only works for a banner.
	line := policy(model.ComplianceRule{Name: "Nothing is accepted", Kind: model.RuleForbidden,
		Pattern: `^\s*set action accept$`})
	if d := run(t, line, in(`"was`, `"`)).Findings[0].Detail; !strings.Contains(d, "quoted value") || strings.Contains(d, "banner") {
		t.Errorf("detail = %q", d)
	}
}

func TestAMaskedPrivateKeyDoesNotUnbalanceTheQuotes(t *testing.T) {
	// The redactor replaces the body of a key and keeps the lines around it. If it kept
	// only one of the two quotes, everything after the key would be taken for text.
	reg := realDrivers(t)
	cfg := storedRendering(t, reg, "fortinet_fortios", join(
		"config vpn certificate local", `    edit "web"`,
		`        set private-key "-----BEGIN ENCRYPTED PRIVATE KEY-----`, "MIIFHDBOBgkqhkiG9w0BBQ0w", "AAAA",
		`-----END ENCRYPTED PRIVATE KEY-----"`, "    next", "end",
		"config system global", "    set admin-telnet enable", "end"))
	p := policy(model.ComplianceRule{Name: "No telnet", Kind: model.RuleForbidden, Pattern: `^\s+set admin-telnet enable`})
	if got := run(t, p, input("fortinet_fortios", cfg)); got.Verdict != model.ComplianceFail {
		t.Fatalf("judged %q; the setting after the key was not seen\n%s", got.Verdict, cfg)
	}
}

func TestACitationInTextNamesTheBlockThatHoldsIt(t *testing.T) {
	lines := strings.Split(join("banner motd ^C", "line vty 0 4", " indented", "^C", "interface Gi1", " shutdown"), "\n")
	c := newConfigText("cisco_ios", lines)
	for i, want := range []string{"banner motd ^C", "banner motd ^C", "banner motd ^C", "banner motd ^C", "interface Gi1", "interface Gi1"} {
		if got := c.section(i); got != want {
			t.Errorf("line %d is in %q, want %q", i+1, got, want)
		}
	}
}

func TestABlockPatternMayIncludeTheBraceItSees(t *testing.T) {
	cfg := join("system {", "    services {", "        telnet;", "    }", "}")
	for _, within := range []string{`^system$`, `^system \{`, `^system \{$`, `system {`, `^system`} {
		p := policy(model.ComplianceRule{Name: "No telnet", Kind: model.RuleBlockForbidden, Within: within, Pattern: `telnet;`})
		if got := run(t, p, input("juniper_junos", cfg)); got.Verdict != model.ComplianceFail {
			t.Errorf("within %s: judged %q, want fail", within, got.Verdict)
		}
	}
}
