package devconf

import (
	"strings"
	"testing"

	"github.com/pratapdalai/vantage-nms/internal/drivers"
	"github.com/pratapdalai/vantage-nms/internal/model"
)

// A starter policy is copied into an estate by somebody who has not yet learned to
// distrust it, so each one is held to what it says: on every platform it claims, a
// configuration with the fault must fail and a configuration without it must pass --
// after the REAL redactor for that platform has been over the text, because a rule
// that is right against a hand-written fixture and wrong against the stored rendering
// is wrong.

// templateCase is one platform's bad and good configuration for one template. want
// names the rules the bad configuration must fail; every other rule must pass on it.
type templateCase struct {
	platform string
	bad      string
	want     []string
	good     string
}

var templateCases = map[string][]templateCase{
	"ios-management-access": {
		{
			platform: "cisco_iosxe",
			bad: strings.Join([]string{
				"hostname sw1",
				"enable password 7 0822455D0A16",
				"ip http server",
				"line con 0",
				" exec-timeout 0 0",
				"line vty 0 4",
				" transport input telnet ssh",
				"line vty 5 15",
				" access-class 10 in",
				" transport input ssh",
				"end",
			}, "\n"),
			want: []string{
				"Remote sessions use SSH only",
				"Remote access is restricted by an access list",
				"Idle sessions are disconnected",
				"The HTTP server is off",
				"Stored passwords are at least obfuscated",
				"No `enable password`",
				"AAA is enabled",
			},
			good: strings.Join([]string{
				"service password-encryption",
				"hostname sw1",
				"enable secret 9 $9$nhEmQVczB7dqsO$X.HsgL6x1il0RxkOSSvyQYwucySCt7qFm4v7pqCxkKM",
				"aaa new-model",
				"no ip http server",
				"ip http secure-server",
				"line con 0",
				" exec-timeout 5 0",
				"line vty 0 4",
				" access-class MGMT in vrf-also",
				" exec-timeout 10 0",
				" transport input ssh",
				"line vty 5 15",
				" access-class MGMT in",
				" transport input ssh",
				"end",
			}, "\n"),
		},
		{
			platform: "cisco_ios",
			bad: strings.Join([]string{
				"hostname r1",
				"line vty 0 4",
				" no exec-timeout",
				" transport input all",
			}, "\n"),
			want: []string{
				"Remote sessions use SSH only",
				"Remote access is restricted by an access list",
				"Idle sessions are disconnected",
				"Stored passwords are at least obfuscated",
				"AAA is enabled",
			},
			good: strings.Join([]string{
				"service password-encryption",
				"aaa new-model",
				"line vty 0 4",
				" access-class 23 in",
				" transport input ssh",
			}, "\n"),
		},
	},
	"default-snmp-communities": {
		{
			platform: "cisco_iosxe",
			bad:      "snmp-server community public RO\nsnmp-server community Zq7vTnR4mKp2 RW 10\n",
			want:     []string{"No well-known community string"},
			good:     "snmp-server community Zq7vTnR4mKp2 RO 10\n",
		},
		{
			platform: "cisco_ios",
			bad:      "snmp-server community private RW\n",
			want:     []string{"No well-known community string"},
			good:     "snmp-server community Zq7vTnR4mKp2 RO\n",
		},
		{
			platform: "cisco_nxos",
			bad:      "snmp-server community public group network-operator\n",
			want:     []string{"No well-known community string"},
			good:     "snmp-server community Zq7vTnR4mKp2 group network-operator\n",
		},
		{
			platform: "arista_eos",
			bad:      "snmp-server community public ro\n",
			want:     []string{"No well-known community string"},
			good:     "snmp-server community Zq7vTnR4mKp2 ro\n",
		},
		{
			platform: "juniper_junos",
			bad:      "snmp {\n    location public;\n    community public {\n        authorization read-only;\n    }\n}\n",
			want:     []string{"No well-known community string"},
			good:     "snmp {\n    location public;\n    community Zq7vTnR4mKp2 {\n        authorization read-only;\n    }\n}\n",
		},
		{
			platform: "fortinet_fortios",
			bad:      "config system snmp community\n    edit 1\n        set name \"public\"\n    next\nend\n",
			want:     []string{"No well-known community string"},
			good:     "config system interface\n    edit \"public\"\n    next\nend\nconfig system snmp community\n    edit 1\n        set name \"Zq7vTnR4mKp2\"\n    next\nend\n",
		},
	},
	"logging-and-time": {
		{
			platform: "cisco_iosxe",
			bad:      "logging buffered 16384\nlogging console critical\nlogging trap informational\nlogging source-interface Loopback0\nntp source Loopback0\n",
			want:     []string{"Syslog is sent to a remote host (IOS, IOS-XE)", "An NTP server is configured"},
			good:     "logging buffered 16384\nlogging host 10.0.0.9\nntp server vrf Mgmt 10.0.0.1\n",
		},
		{
			platform: "cisco_ios",
			bad:      "logging buffered 4096\n",
			want:     []string{"Syslog is sent to a remote host (IOS, IOS-XE)", "An NTP server is configured"},
			// The older form, with no `host` keyword.
			good: "logging 10.0.0.9\nntp server 10.0.0.1 prefer\n",
		},
		{
			platform: "cisco_nxos",
			bad:      "logging logfile messages 6\nntp source-interface mgmt0\n",
			want:     []string{"Syslog is sent to a remote host (NX-OS)", "An NTP server is configured"},
			good:     "logging server 10.0.0.9 6 use-vrf management\nntp server 10.0.0.1 use-vrf management\n",
		},
		{
			platform: "arista_eos",
			bad:      "logging buffered 10000\nlogging console informational\n",
			want:     []string{"Syslog is sent to a remote host (EOS)", "An NTP server is configured"},
			good:     "logging vrf MGMT host 10.0.0.9\nntp server vrf MGMT 10.0.0.1\n",
		},
	},
	"junos-management-access": {
		{
			platform: "juniper_junos",
			bad: strings.Join([]string{
				"system {",
				"    host-name r1;",
				"    services {",
				"        ssh {",
				// Present and wrong, which is the fault: a rule that only asked for
				// the statement to exist would be satisfied by this.
				"            root-login allow;",
				"        }",
				"        telnet;",
				"    }",
				"}",
				"firewall {",
				"    filter mgmt {",
				"        term t1 {",
				"            from {",
				"                destination-port telnet;",
				"            }",
				"        }",
				"    }",
				"}",
			}, "\n"),
			want: []string{"The telnet service is off", "Root sign-in over SSH is denied", "Nothing lets root sign in over SSH"},
			good: strings.Join([]string{
				"system {",
				"    host-name r1;",
				"    services {",
				"        ssh {",
				"            root-login deny;",
				"        }",
				"    }",
				"}",
				"firewall {",
				"    filter mgmt {",
				"        term t1 {",
				"            from {",
				"                destination-port telnet;",
				"            }",
				"        }",
				"    }",
				"}",
			}, "\n"),
		},
	},
}

func realDrivers(t *testing.T) *drivers.Registry {
	t.Helper()
	reg, err := drivers.Load("")
	if err != nil {
		t.Fatalf("load drivers: %v", err)
	}
	return reg
}

// storedRendering is a configuration as the product would hold it: normalised line
// endings, then the platform's own redaction on top of the baseline.
func storedRendering(t *testing.T, reg *drivers.Registry, platform, cfg string) string {
	t.Helper()
	d := reg.Get(platform)
	if d == nil {
		t.Fatalf("no driver for %q", platform)
	}
	lines := strings.Split(strings.TrimRight(cfg, "\n"), "\n")
	out, _ := NewRedactor(key, d.Config.Redact).Redact(lines)
	return strings.Join(out, "\n")
}

func failedRules(res model.ComplianceResult) []string {
	var out []string
	for _, f := range res.Findings {
		if f.Verdict == model.ComplianceFail {
			out = append(out, f.Rule)
		}
	}
	return out
}

func TestTemplatesDoWhatTheySay(t *testing.T) {
	reg := realDrivers(t)
	for _, tpl := range ComplianceTemplates() {
		cases := templateCases[tpl.Key]
		if len(cases) == 0 {
			t.Errorf("template %q has no test configurations, so nothing shows it can fail", tpl.Key)
			continue
		}
		cp := CompilePolicy(tpl.Policy)

		for _, tc := range cases {
			t.Run(tpl.Key+"/"+tc.platform, func(t *testing.T) {
				in := ComplianceInput{
					DeviceID: 1, Hostname: "dev", Platform: tc.platform,
					VersionID: 1, ContentHash: "h", FingerprintKey: key,
				}

				in.Redacted = storedRendering(t, reg, tc.platform, tc.bad)
				bad := cp.Evaluate(in, evalTime)
				if bad.Verdict != model.ComplianceFail {
					t.Fatalf("the faulty configuration was judged %q, want fail\n%s", bad.Verdict, in.Redacted)
				}
				got := strings.Join(failedRules(bad), " | ")
				want := strings.Join(tc.want, " | ")
				if got != want {
					t.Errorf("rules failed on the faulty configuration:\n got: %s\nwant: %s", got, want)
				}

				in.Redacted = storedRendering(t, reg, tc.platform, tc.good)
				good := cp.Evaluate(in, evalTime)
				if good.Verdict != model.CompliancePass {
					t.Errorf("the sound configuration was judged %q (failed: %s), want pass\n%s",
						good.Verdict, strings.Join(failedRules(good), " | "), in.Redacted)
				}
				if good.Checked == 0 {
					t.Errorf("no rule applied to %s, so the pass is a pass over nothing", tc.platform)
				}
			})
		}
	}
}

// Every platform a template names must have a test configuration. Without this a rule
// could be offered for a platform on which nobody ever saw it fail.
func TestEveryPlatformATemplateClaimsIsTested(t *testing.T) {
	for _, tpl := range ComplianceTemplates() {
		tested := map[string]bool{}
		for _, tc := range templateCases[tpl.Key] {
			tested[tc.platform] = true
		}
		for _, r := range tpl.Policy.Rules {
			if len(r.Platforms) == 0 {
				t.Errorf("template %q, rule %q: a starter rule must name its platforms; unscoped, it reports violations on every device whose syntax differs", tpl.Key, r.Name)
			}
			for _, pl := range r.Platforms {
				if !tested[pl] {
					t.Errorf("template %q, rule %q claims %s, and no test configuration for %s exists", tpl.Key, r.Name, pl, pl)
				}
			}
		}
	}
}

func TestTemplatesAreValidAndLintClean(t *testing.T) {
	reg := realDrivers(t)
	keys := map[string]bool{}
	names := map[string]bool{}
	for _, tpl := range ComplianceTemplates() {
		if tpl.Key == "" || keys[tpl.Key] {
			t.Errorf("template key %q is empty or repeated", tpl.Key)
		}
		keys[tpl.Key] = true
		if names[strings.ToLower(tpl.Policy.Name)] {
			t.Errorf("two templates share the policy name %q; the second could not be saved beside the first", tpl.Policy.Name)
		}
		names[strings.ToLower(tpl.Policy.Name)] = true
		if tpl.Title == "" || tpl.Summary == "" || tpl.Caveat == "" {
			t.Errorf("template %q is missing its title, summary or caveat", tpl.Key)
		}

		if err := tpl.Policy.Validate(); err != nil {
			t.Errorf("template %q does not validate: %v", tpl.Key, err)
		}
		// Saving must not change it: what the editor shows is what gets stored.
		n := tpl.Policy.Normalise()
		if err := n.Validate(); err != nil {
			t.Errorf("template %q does not validate once normalised: %v", tpl.Key, err)
		}
		if len(n.Rules) != len(tpl.Policy.Rules) {
			t.Errorf("template %q lost rules when normalised", tpl.Key)
		}

		for _, r := range LintPolicy(tpl.Policy, reg).Rules {
			for _, w := range r.Warnings {
				t.Errorf("template %q, rule %q is offered with a warning: %s", tpl.Key, r.Name, w)
			}
			for _, pl := range r.Platforms {
				d := reg.Get(pl)
				if d == nil {
					t.Errorf("template %q, rule %q names platform %q, which no driver provides", tpl.Key, r.Name, pl)
				} else if !d.SupportsConfig() {
					t.Errorf("template %q, rule %q names %q, whose configuration this build never stores", tpl.Key, r.Name, pl)
				}
			}
			if r.Remediation == "" {
				t.Errorf("template %q, rule %q has no remediation", tpl.Key, r.Name)
			}
		}
	}
}

// The rule compares masked communities. On a platform whose communities were not masked it
// would compare nothing and pass, so the platforms it claims and the ones whose
// communities are masked have to be the same ones.
func TestSNMPTemplateClaimsThePlatformsWhoseCommunitiesAreMasked(t *testing.T) {
	reg := realDrivers(t)
	cases := map[string]string{
		"cisco_ios":        "snmp-server community public RO",
		"cisco_iosxe":      "snmp-server community public RO",
		"cisco_nxos":       "snmp-server community public group network-operator",
		"arista_eos":       "snmp-server community public ro",
		"juniper_junos":    "snmp {\n    community public {\n        authorization read-only;\n    }\n}",
		"fortinet_fortios": "config system snmp community\n    edit 1\n        set name \"public\"\n    next\nend",
	}
	var tpl ComplianceTemplate
	for _, x := range ComplianceTemplates() {
		if x.Key == "default-snmp-communities" {
			tpl = x
		}
	}
	if tpl.Key == "" {
		t.Fatal("the SNMP template is missing")
	}
	for platform, cfg := range cases {
		stored := storedRendering(t, reg, platform, cfg)
		masked := len(model.SecretTokensIn(stored)) > 0
		claimed := false
		for _, r := range tpl.Policy.Rules {
			if r.AppliesTo(platform) {
				claimed = true
			}
		}
		switch {
		case !masked && claimed:
			t.Errorf("the template claims %s, but this build leaves its community in clear, so the rule would compare nothing and pass", platform)
		case masked && !claimed:
			t.Errorf("%s communities are now masked: the template can cover it, and its caveat is out of date", platform)
		}
	}
}

// Single settings that decide one template rule, each on an otherwise sound device.
//
// The cases above show that a rule can fail. These show where its edge is: the settings
// that look like the control and are not, and the ones that are the control written
// another way.
func TestTemplateRulesAtTheirEdges(t *testing.T) {
	reg := realDrivers(t)
	rules := map[string]model.ComplianceRule{}
	for _, tpl := range ComplianceTemplates() {
		for _, r := range tpl.Policy.Rules {
			rules[r.Name] = r
		}
	}
	const (
		sshOnly = "Remote sessions use SSH only"
		acl     = "Remote access is restricted by an access list"
		idle    = "Idle sessions are disconnected"
		telnet  = "The telnet service is off"
		root    = "Root sign-in over SSH is denied"
		noRoot  = "Nothing lets root sign in over SSH"
	)
	junos := func(body string) string { return "system {\n    services {\n        " + body + "\n    }\n}\n" }
	group := func(body string) string {
		return "groups {\n    mgmt {\n        system {\n            services {\n                " + body +
			"\n            }\n        }\n    }\n}\napply-groups mgmt;\nsystem {\n    host-name r1;\n}\n"
	}
	for _, tc := range []struct {
		rule, platform, cfg string
		want                model.ComplianceVerdict
	}{
		{sshOnly, "cisco_ios", "line vty 0 4\n transport input ssh telnet\n", model.ComplianceFail},
		{sshOnly, "cisco_ios", "line vty 0 4\n transport input all\n", model.ComplianceFail},
		{sshOnly, "cisco_ios", "line vty 0 4\n login local\n", model.ComplianceFail},
		{sshOnly, "cisco_ios", "line vty 0 4\n transport input ssh\nline vty 5 15\n transport input none\n", model.CompliancePass},
		{acl, "cisco_ios", "line vty 0 4\n access-class 10 out\n", model.ComplianceFail},
		{acl, "cisco_ios", "line vty 0 4\n access-class 10 in\nline vty 5 15\n transport input none\n", model.CompliancePass},
		{acl, "cisco_ios", "line vty 0 4\n access-class 10 in\nline vty 5 15\n transport input ssh\n", model.ComplianceFail},
		{idle, "cisco_ios", "line con 0\n exec-timeout 0 30\n", model.CompliancePass},
		{telnet, "juniper_junos", junos("telnet;"), model.ComplianceFail},
		{telnet, "juniper_junos", junos("telnet {\n            connection-limit 5;\n        }"), model.ComplianceFail},
		{telnet, "juniper_junos", group("telnet;"), model.ComplianceFail},
		{telnet, "juniper_junos", junos("ssh;"), model.CompliancePass},
		// Guarding the control plane against a protocol is not offering it.
		{telnet, "juniper_junos", "system {\n    ddos-protection {\n        protocols {\n            telnet {\n" +
			"                aggregate {\n                    bandwidth 100;\n                }\n            }\n        }\n    }\n}\n", model.CompliancePass},
		{root, "juniper_junos", junos("ssh {\n            root-login deny;\n        }"), model.CompliancePass},
		{root, "juniper_junos", junos("ssh {\n            root-login deny-password;\n        }"), model.ComplianceFail},
		{root, "juniper_junos", group("ssh {\n                    root-login deny;\n                }"), model.CompliancePass},
		// No system stanza at all: nothing says root is denied, so it does not pass.
		{root, "juniper_junos", "interfaces {\n    ge-0/0/0 {\n        unit 0;\n    }\n}\n", model.ComplianceFail},
		{noRoot, "juniper_junos", junos("ssh {\n            root-login deny-password;\n        }"), model.ComplianceFail},
		{noRoot, "juniper_junos", junos("ssh {\n            root-login deny;\n        }"), model.CompliancePass},
	} {
		r, ok := rules[tc.rule]
		if !ok {
			t.Fatalf("no template has a rule called %q", tc.rule)
		}
		in := input(tc.platform, storedRendering(t, reg, tc.platform, tc.cfg))
		if got := run(t, policy(r), in); got.Verdict != tc.want {
			t.Errorf("%s: judged %q, want %q\n%s", tc.rule, got.Verdict, tc.want, tc.cfg)
		}
	}
}
