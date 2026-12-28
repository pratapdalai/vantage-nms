package devconf

import (
	"regexp"
	"strings"

	"github.com/pratapdalai/vantage-nms/internal/model"
)

// Classifying what a configuration line can do to a device.
//
// These rules are in Go, compiled into the binary, for exactly the reason the redaction
// baseline is: a driver file is data, data gets edited, and no edit to a YAML file
// should be able to stop the product telling somebody that the plan in front of them
// shuts an interface. A driver can add platform knowledge; it cannot take this away.
//
// Two things this is NOT, because both are tempting and both would be worse than
// nothing:
//
//   - It is not a safety guarantee. It recognises the shapes that take devices off
//     networks; it cannot recognise that "ip address 10.0.0.1 255.255.255.0" is the
//     wrong address. The product says what it noticed, never that a plan is safe.
//
//   - It is not a policy engine. There is no allow-list, no per-rule override, no way
//     to mark a pattern as approved. A product with those grows an installation where
//     everything is approved and the warnings have been off for two years. The only
//     thing a classification changes is how loudly the plan is presented -- apart from
//     one category, which is refused outright.
//
// The refused category is the line this subsystem will not cross. A command that
// reboots, erases, reformats or repoints the boot image is not configuration: it cannot
// be diffed, cannot be verified by reading the configuration back, and cannot be rolled
// back by a revert timer. A configuration tool that sends them has become a remote
// execution tool that happens to keep an audit log, and the operator who typed "reload"
// into a template meant to be applied to four hundred devices would find that out at
// the worst possible moment.

type riskRule struct {
	re   *regexp.Regexp
	risk model.PushRisk
	why  string
}

// Rules are tried in order and the first match wins, so the refusals come first and
// the broad patterns last. Order within a risk level does not matter.
var riskRules []riskRule

func rr(pattern string, risk model.PushRisk, why string) riskRule {
	return riskRule{re: regexp.MustCompile(pattern), risk: risk, why: why}
}

func init() {
	riskRules = []riskRule{
		// --- Refused: not configuration ---------------------------------------
		//
		// Every pattern below describes an act whose effect cannot be read back out of
		// a configuration. That is the test, and it is why "reload in 5" is refused
		// while "shutdown" -- which can take the same device off the network -- is
		// merely dangerous: one of them leaves evidence in the configuration and can be
		// undone by a revert timer, and the other does not and cannot.
		rr(`(?i)^\s*reload\b`, model.RiskRefused,
			"reloads the device"),
		rr(`(?i)^\s*(request\s+system\s+(reboot|halt|power-off|zeroize)|execute\s+(reboot|shutdown|factoryreset))\b`,
			model.RiskRefused, "reboots or factory-resets the device"),
		rr(`(?i)^\s*(write\s+erase|erase\s+(startup-config|nvram|flash|all)|system\s+reset)\b`,
			model.RiskRefused, "erases the stored configuration"),
		rr(`(?i)^\s*(format|squeeze|execute\s+format\w*)\b`, model.RiskRefused,
			"reformats a filesystem on the device"),
		rr(`(?i)^\s*(no\s+)?boot\s+(system|config)\b`, model.RiskRefused,
			"changes which image or configuration the device boots"),
		rr(`(?i)^\s*(install|upgrade|request\s+system\s+software)\b`, model.RiskRefused,
			"installs or upgrades software"),
		// A copy INTO the running or startup configuration from somewhere else replaces
		// it with a file this product has never seen -- which bypasses the plan, the
		// diff, the approval and the verification in one line.
		rr(`(?i)^\s*copy\s+\S+\s+(running-config|startup-config|running|startup)\b`,
			model.RiskRefused, "replaces the configuration from a file, bypassing the plan"),
		rr(`(?i)^\s*(delete|rm)\s+(/force|/recursive|flash:|bootflash:|disk\d)`,
			model.RiskRefused, "deletes files from the device"),
		rr(`(?i)^\s*(configure\s+replace|rollback\s+\d|load\s+(override|factory-default))\b`,
			model.RiskRefused, "replaces the whole configuration outside the planned change"),

		// --- Dangerous: can take the device off the network --------------------
		//
		// The test here is narrower than it looks, and narrow on purpose: a product
		// that marks half of every plan dangerous has taught its operators to scroll
		// past the word. These are the shapes that actually strand equipment.
		rr(`(?i)^\s*shutdown\s*$`, model.RiskDangerous,
			"takes an interface down"),
		// Only the removal. Entering "interface GigabitEthernet1/0/3" to change a
		// description is the most ordinary act in this product, and a classifier that
		// marked every interface change dangerous would be teaching operators to
		// scroll past the word by the end of the first week.
		rr(`(?i)^\s*no\s+interface\s`, model.RiskDangerous,
			"removes an interface"),
		rr(`(?i)^\s*(no\s+)?ip(v6)?\s+address\b`, model.RiskDangerous,
			"changes an address the device is reached on"),
		rr(`(?i)^\s*(no\s+)?(ip\s+)?access-(list|group|class)\b`, model.RiskDangerous,
			"changes a filter that can block management access"),
		rr(`(?i)^\s*(no\s+)?line\s+(vty|con|console|aux)\b`, model.RiskDangerous,
			"changes a management line"),
		rr(`(?i)^\s*(no\s+)?transport\s+(input|output)\b`, model.RiskDangerous,
			"changes which protocols may connect to the device"),
		rr(`(?i)^\s*(no\s+)?(username|aaa|tacacs|radius|enable\s+(secret|password))\b`,
			model.RiskDangerous, "changes who can sign in to the device"),
		rr(`(?i)^\s*(delete|set)\s+system\s+(root-authentication|login|services\s+ssh)\b`,
			model.RiskDangerous, "changes who can sign in to the device"),
		rr(`(?i)^\s*no\s+(router|ip\s+routing|ipv6\s+unicast-routing)\b`, model.RiskDangerous,
			"removes routing from the device"),
		rr(`(?i)^\s*(no\s+)?ip\s+route\s+0\.0\.0\.0\s+0\.0\.0\.0\b`, model.RiskDangerous,
			"changes the default route"),
		rr(`(?i)^\s*(no\s+)?ipv6\s+route\s+::/0\b`, model.RiskDangerous,
			"changes the default route"),
		rr(`(?i)^\s*(no\s+)?(vrf|ip\s+vrf)\b`, model.RiskDangerous,
			"changes a VRF, which can move the management address out of reach"),
		rr(`(?i)^\s*(no\s+)?spanning-tree\s+(mode|portfast\s+default|bpduguard)\b`,
			model.RiskDangerous, "changes spanning tree, which can bridge a loop"),
		rr(`(?i)^\s*(no\s+)?channel-group\b`, model.RiskDangerous,
			"changes link aggregation, which can drop a bundle"),
		rr(`(?i)^\s*no\s+vlan\b`, model.RiskDangerous,
			"removes a VLAN"),
		rr(`(?i)^\s*no\s+snmp-server\s+(community|user|host)\b`, model.RiskDangerous,
			"removes the credential or target this product monitors the device with"),
		rr(`(?i)^\s*delete\s+(interfaces|routing-options|protocols|security)\b`,
			model.RiskDangerous, "removes a whole configuration branch"),
		rr(`(?i)^\s*set\s+status\s+down\b`, model.RiskDangerous,
			"takes an interface down"),
		rr(`(?i)^\s*(set|unset)\s+allowaccess\b`, model.RiskDangerous,
			"changes which protocols may connect to the device"),

		// --- Sensitive: breaks something this product depends on ---------------
		//
		// None of these strand a device. All of them make the product blind to it,
		// which is its own kind of outage and the kind nobody notices for a week.
		rr(`(?i)^\s*no\s+(logging|lldp|cdp)\b`, model.RiskSensitive,
			"removes the events or neighbour information this product collects"),
		rr(`(?i)^\s*(no\s+)?snmp-server\b`, model.RiskSensitive,
			"changes SNMP, which is how this product polls the device"),
		rr(`(?i)^\s*(no\s+)?(logging|ntp|clock\s+timezone)\b`, model.RiskSensitive,
			"changes logging or time, which every timestamp in this product depends on"),
		rr(`(?i)^\s*(no\s+)?(hostname|ip\s+domain|ip\s+name-server|set\s+hostname)\b`,
			model.RiskSensitive, "changes the device's name or resolution"),
		rr(`(?i)^\s*(no\s+)?(router|ip\s+route|ipv6\s+route|network\s|neighbor\s)`,
			model.RiskSensitive, "changes routing"),
		// Creating or renaming a VLAN, not configuring a port into one. "switchport
		// mode access" is on every access port of every access switch, so a rule that
		// matched it would mark several hundred lines of an ordinary restore as
		// sensitive -- and a plan that is mostly warnings is a plan read as none. The
		// switching change that strands equipment is "no vlan", which is dangerous
		// above.
		rr(`(?i)^\s*(no\s+)?vlan\s`, model.RiskSensitive,
			"creates or removes a VLAN"),
		rr(`(?i)^\s*(no\s+)?(crypto|certificate|pki)\b`, model.RiskSensitive,
			"changes cryptographic material"),
	}
}

// ClassifyLine returns a line's risk and, where it is not safe, the rule that said so
// in words an operator can act on.
func ClassifyLine(text string) (model.PushRisk, string) {
	t := strings.TrimRight(text, " \t")
	if t == "" || isComment(t) {
		return model.RiskSafe, ""
	}
	for _, r := range riskRules {
		if r.re.MatchString(t) {
			return r.risk, r.why
		}
	}
	return model.RiskSafe, ""
}

// isComment recognises the comment forms the platforms use, so a banner that happens to
// contain the word "reload" is not treated as a reload.
//
// This matters more than it sounds. A Cisco configuration's banner is free text written
// by whoever installed the device, and on a surprising number of them it says something
// like "! do not reload without change control" -- which, classified as a command,
// would refuse every plan that carried the banner along.
func isComment(s string) bool {
	t := strings.TrimLeft(s, " \t")
	switch {
	case strings.HasPrefix(t, "!"), strings.HasPrefix(t, "#"):
		return true
	case strings.HasPrefix(t, "##"):
		return true
	default:
		return false
	}
}

// ClassifyPlan classifies every line of a plan in place, and returns the worst risk
// found together with the full text of anything refused.
//
// The refusals are returned in full rather than counted because a refusal is only
// actionable if the operator can see which line caused it. "This plan was refused"
// sends somebody to read four hundred lines; "this plan was refused: line 112 is
// 'reload in 5'" sends them to fix it.
func ClassifyPlan(lines []model.PushPlanLine) (model.PushRisk, []string) {
	worst := model.RiskSafe
	var refused []string
	for i := range lines {
		if lines[i].Op == model.PlanControl {
			// The product's own scaffolding -- "configure terminal", "write memory" --
			// is not classified. It is shown so that a plan accounts for every byte
			// that will be sent, but classifying it would mark every plan on a platform
			// that saves with "write memory" as touching the startup configuration.
			continue
		}
		risk, why := ClassifyLine(lines[i].Text)
		lines[i].Risk = risk
		lines[i].Why = why
		if risk == model.RiskRefused && len(refused) < 20 {
			refused = append(refused, strings.TrimSpace(lines[i].Text))
		}
		worst = worst.Worse(risk)
	}
	return worst, refused
}

// mgmtSectionRe finds the address on a configuration line, in the forms the platforms
// write it: "ip address 10.0.0.1 255.255.255.0", "ip address 10.0.0.1/24",
// "address 10.0.0.1/24", "set ip 10.0.0.1 255.255.255.0".
var mgmtAddrRe = regexp.MustCompile(
	`(?i)\b(?:ip\s+address|address|set\s+ip|ip)\s+(\d{1,3}(?:\.\d{1,3}){3})`)

// ManagementSections finds the configuration blocks that carry a given address.
//
// This is the check that stops the outage nobody plans for. An operator restoring a
// switch, or pushing an address change across a site, is reasoning about the change
// they meant to make; they are not reasoning about the fact that one of the forty
// devices reaches the collector through the very interface the plan reconfigures. The
// product knows that device's management address, it can see which block holds it, and
// it can say so before anybody presses apply.
//
// Returns the section names, which the planner matches its own plan lines against.
func ManagementSections(lines []string, mgmtIP string) []string {
	mgmtIP = strings.TrimSpace(mgmtIP)
	if mgmtIP == "" {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for i, ln := range lines {
		m := mgmtAddrRe.FindStringSubmatch(ln)
		if m == nil || m[1] != mgmtIP {
			continue
		}
		sec := model.SectionOf(lines, i)
		if sec == "" || seen[sec] {
			continue
		}
		seen[sec] = true
		out = append(out, sec)
	}
	return out
}
