package devconf

import "github.com/pratapdalai/vantage-nms/internal/model"

// Starter policies.
//
// These are offered in the editor as a place to begin, and that is all they are. None is
// created for anybody: a product that installs "the baseline" on first run has decided
// what its customer's standard is, and the first report it produces is a list of
// violations of a policy nobody at the customer wrote, agreed to or can defend. A
// template is copied into the editor, read, changed and saved by a person, and from then
// on it is theirs.
//
// Each one is deliberately narrow about the platforms it claims. A rule is listed for a
// platform only where the stored rendering of that platform's configuration has been
// checked to carry what the rule looks for -- see TestTemplatesDoWhatTheySay, which runs
// every template through the real redactor against a configuration that should fail it
// and one that should pass. A template that silently could not fail on some platform
// would be worse than no template, because it would be believed.

// ComplianceTemplate is a starter policy and what it does not establish.
type ComplianceTemplate struct {
	Key     string `json:"key"`
	Title   string `json:"title"`
	Summary string `json:"summary"`
	// Caveat is the limit a reader most needs before trusting a pass. Shown with the
	// template, because the moment somebody adopts a control is the moment to tell them
	// what it does not control.
	Caveat string                 `json:"caveat,omitempty"`
	Policy model.CompliancePolicy `json:"policy"`
}

var (
	iosFamily   = []string{"cisco_ios", "cisco_iosxe"}
	cliFamily   = []string{"cisco_ios", "cisco_iosxe", "cisco_nxos", "arista_eos"}
	snmpFamily  = []string{"cisco_ios", "cisco_iosxe", "cisco_nxos", "arista_eos", "juniper_junos", "fortinet_fortios"}
	snmpClasses = []model.SecretClass{model.SecretCommunity}
)

// DefaultCandidates is the built-in list of well-known default credentials: every string
// a starter policy checks for.
//
// It is a set with a job beyond the templates. Anybody who may write a policy may check
// for a string on it, because everybody already knows these; checking for one that is
// NOT on it is asking whether a device uses a particular credential, and the API holds
// that to a higher bar.
func DefaultCandidates() map[string]bool {
	out := map[string]bool{}
	for _, t := range ComplianceTemplates() {
		for _, r := range t.Policy.Rules {
			for _, w := range r.Wordlist {
				out[w] = true
			}
		}
	}
	return out
}

// ComplianceTemplates returns the starter policies, in the order the editor lists them.
func ComplianceTemplates() []ComplianceTemplate {
	return []ComplianceTemplate{
		{
			Key:     "ios-management-access",
			Title:   "Cisco IOS and IOS-XE management access",
			Summary: "Remote access is SSH only, restricted by an IPv4 access list, and times out; the unencrypted web server is off; passwords are not stored in clear.",
			Caveat:  "It does not cover the HTTPS server (ip http secure-server) or IPv6 access to the vty lines (ipv6 access-class). It reads what the configuration says, not how the device behaves: a control that is on by default and absent from the configuration is not seen. Check each rule against the software versions you run before relying on it.",
			Policy: model.CompliancePolicy{
				Name:        "Cisco IOS management access",
				Description: "Baseline for how people and tools reach Cisco IOS and IOS-XE devices.",
				Severity:    model.ComplianceHigh,
				Kind:        model.ConfigRunning,
				Enabled:     true,
				Rules: []model.ComplianceRule{
					{
						Name: "Remote sessions use SSH only", Kind: model.RuleBlockRequired,
						Within: `^line vty\b`, Pattern: `^\s+transport input (ssh|none)\s*$`,
						Platforms:   iosFamily,
						Remediation: "Under every `line vty` range: transport input ssh, or transport input none where the range is not used",
					},
					{
						Name: "Remote access is restricted by an access list", Kind: model.RuleBlockRequired,
						// A range that accepts no sessions needs nobody kept out of it.
						Within: `^line vty\b`, Pattern: `^\s+(access-class \S+ in\b|transport input none\s*$)`,
						Platforms:   iosFamily,
						Remediation: "Under every `line vty` range: access-class <acl> in",
					},
					{
						Name: "Idle sessions are disconnected", Kind: model.RuleBlockForbidden,
						Within: `^line (con|vty|aux)\b`, Pattern: `^\s+(no exec-timeout|exec-timeout 0 0)\s*$`,
						Platforms:   iosFamily,
						Remediation: "Remove `no exec-timeout` / `exec-timeout 0 0` so the line falls back to a finite timeout, or set one: exec-timeout 10 0",
					},
					{
						Name: "The HTTP server is off", Kind: model.RuleForbidden,
						Pattern:     `^ip http server\s*$`,
						Platforms:   iosFamily,
						Remediation: "no ip http server",
					},
					{
						Name: "Stored passwords are at least obfuscated", Kind: model.RuleRequired,
						Pattern:     `^service password-encryption\s*$`,
						Platforms:   iosFamily,
						Remediation: "service password-encryption",
					},
					{
						Name: "No `enable password`", Kind: model.RuleForbidden,
						Pattern:     `^enable password `,
						Platforms:   iosFamily,
						Remediation: "Configure `enable secret` and remove `enable password`, which is stored reversibly.",
					},
					{
						Name: "AAA is enabled", Kind: model.RuleRequired,
						Pattern:     `^aaa new-model\s*$`,
						Platforms:   iosFamily,
						Remediation: "aaa new-model",
					},
				},
			},
		},
		{
			Key:     "default-snmp-communities",
			Title:   "No default SNMP communities",
			Summary: "No device still answers to a community string everybody knows.",
			Caveat:  "Finds only the strings listed. Any other community passes, however easily guessed, and so does a device that restricts nothing about who may use one.",
			Policy: model.CompliancePolicy{
				Name:        "No default SNMP communities",
				Description: "SNMP v1/v2c communities are passwords sent in clear. A device that still accepts a default one can be read, and with a default write community reconfigured, by anything that can reach it.",
				Severity:    model.ComplianceCritical,
				Kind:        model.ConfigRunning,
				Enabled:     true,
				Rules: []model.ComplianceRule{
					{
						Name: "No well-known community string", Kind: model.RuleWeakSecret,
						Wordlist: []string{
							"public", "private", "cisco", "community", "default",
							"monitor", "manager", "read", "write", "snmp", "admin",
						},
						Classes:     snmpClasses,
						Platforms:   snmpFamily,
						Remediation: "Replace the community with a long random string restricted by an access list, or move to SNMPv3.",
					},
				},
			},
		},
		{
			Key:     "logging-and-time",
			Title:   "Logs leave the device and clocks agree",
			Summary: "Cisco and Arista devices send syslog to a remote host and take their time from an NTP server.",
			Caveat:  "Checks that a destination is configured, not that it is the right one or that it is reachable. Covers Cisco IOS, IOS-XE, NX-OS and Arista EOS only: a Junos or FortiOS device is reported as not applicable.",
			Policy: model.CompliancePolicy{
				Name:        "Remote logging and time",
				Description: "Logs that exist only on the device are lost with it, and logs from devices whose clocks disagree cannot be put in order.",
				Severity:    model.ComplianceMedium,
				Kind:        model.ConfigRunning,
				Enabled:     true,
				Rules: []model.ComplianceRule{
					{
						Name: "Syslog is sent to a remote host (IOS, IOS-XE)", Kind: model.RuleRequired,
						Pattern:     `^logging host \S+|^logging (\d{1,3}\.){3}\d{1,3}\b`,
						Platforms:   iosFamily,
						Remediation: "logging host <address>",
					},
					{
						Name: "Syslog is sent to a remote host (NX-OS)", Kind: model.RuleRequired,
						Pattern:     `^logging server \S+`,
						Platforms:   []string{"cisco_nxos"},
						Remediation: "logging server <address>",
					},
					{
						Name: "Syslog is sent to a remote host (EOS)", Kind: model.RuleRequired,
						Pattern:     `^logging (vrf \S+ )?host \S+`,
						Platforms:   []string{"arista_eos"},
						Remediation: "logging host <address>",
					},
					{
						Name: "An NTP server is configured", Kind: model.RuleRequired,
						Pattern:     `^ntp server \S+`,
						Platforms:   cliFamily,
						Remediation: "ntp server <address>",
					},
				},
			},
		},
		{
			Key:     "junos-management-access",
			Title:   "Junos management access",
			Summary: "Telnet is off and root cannot sign in over SSH.",
			Caveat:  "Settings that come from configuration groups are read where the group is written, not where it is applied: a group counts here whether or not `apply-groups` uses it. Blocks are read one level deep, so a rule you add is scoped to the whole `system` stanza rather than to `system services`. A device that does not run SSH at all is reported in violation until it says `root-login deny`.",
			Policy: model.CompliancePolicy{
				Name:        "Junos management access",
				Description: "Baseline for how people reach Junos devices.",
				Severity:    model.ComplianceHigh,
				Kind:        model.ConfigRunning,
				Enabled:     true,
				Rules: []model.ComplianceRule{
					{
						// The depth is the point: `system services telnet` is two levels
						// down, four inside a group. The word also names a protocol that
						// `system ddos-protection` guards against, one level deeper, and
						// protecting the box from telnet is not running it.
						Name: "The telnet service is off", Kind: model.RuleBlockForbidden,
						Within: `^(system|groups)$`, Pattern: `^( {8}| {16})telnet(;| \{)`,
						Platforms:   []string{"juniper_junos"},
						Remediation: "delete system services telnet, in the configuration group if that is where it is set",
					},
					{
						// Over the whole configuration and not within `system`, so that a
						// device with no `system` stanza fails rather than passing over
						// nothing, and one that sets this in a group is not in violation.
						Name: "Root sign-in over SSH is denied", Kind: model.RuleRequired,
						Pattern:     `^\s+root-login deny;`,
						Platforms:   []string{"juniper_junos"},
						Remediation: "set system services ssh root-login deny",
					},
					{
						// deny-password is not denial: it refuses the password and still
						// accepts a key.
						Name: "Nothing lets root sign in over SSH", Kind: model.RuleForbidden,
						Pattern:     `^\s+root-login (allow|deny-password);`,
						Platforms:   []string{"juniper_junos"},
						Remediation: "set system services ssh root-login deny. `deny-password` still accepts a key.",
					},
				},
			},
		},
	}
}
