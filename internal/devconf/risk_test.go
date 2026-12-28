package devconf

import (
	"strings"
	"testing"

	"github.com/pratapdalai/vantage-nms/internal/model"
)

// The classifier has two failure modes and they pull in opposite directions. Under-flag
// and somebody shuts an interface they are reached through; over-flag and everybody
// learns to scroll past the word "dangerous". Both are tested here, the second of them
// by asserting that ordinary configuration comes back safe.

func TestRefusedCommandsAreNotConfiguration(t *testing.T) {
	// Every one of these does something that cannot be read back out of a
	// configuration, which is the test for the refused category. They are refused
	// whatever an operator typed, because a configuration tool that will send them has
	// become a remote-wipe tool with an audit log.
	refused := []string{
		"reload",
		"reload in 5",
		"write erase",
		"erase startup-config",
		"erase nvram:",
		"format flash:",
		"boot system flash:newimage.bin",
		"no boot system",
		"request system reboot",
		"request system zeroize",
		"execute factoryreset",
		"copy tftp://10.0.0.1/cfg running-config",
		"delete /force flash:config.txt",
		"install add file bootflash:image.bin",
		"configure replace flash:backup.cfg",
		"rollback 3",
	}
	for _, line := range refused {
		risk, why := ClassifyLine(line)
		if risk != model.RiskRefused {
			t.Errorf("%q classified %s, expected refused", line, risk)
		}
		if why == "" {
			t.Errorf("%q was refused with no reason given", line)
		}
	}
}

func TestDangerousCommandsAreFlagged(t *testing.T) {
	dangerous := []string{
		" shutdown",
		"shutdown",
		"no interface GigabitEthernet1/0/5",
		" ip address 10.0.0.1 255.255.255.0",
		" no ip address",
		"ip access-list extended MGMT",
		" ip access-group MGMT in",
		"line vty 0 4",
		" transport input none",
		"username admin privilege 15 secret 9 $9$abc",
		"no username ops",
		"aaa new-model",
		"enable secret 9 $9$abc",
		"no router bgp 65001",
		"no ip routing",
		"ip route 0.0.0.0 0.0.0.0 10.0.0.254",
		" vrf member management",
		"spanning-tree mode rapid-pvst",
		" channel-group 1 mode active",
		"no vlan 10",
		"no snmp-server community public",
		"delete interfaces ge-0/0/0",
		" set status down",
		" set allowaccess ping",
	}
	for _, line := range dangerous {
		risk, why := ClassifyLine(line)
		if risk != model.RiskDangerous {
			t.Errorf("%q classified %s, expected dangerous", line, risk)
		}
		if why == "" {
			t.Errorf("%q was flagged dangerous with no reason given", line)
		}
	}
}

// Ordinary configuration must come back safe. This is the test that keeps the
// classifier useful: a product that marks half of every plan dangerous has taught its
// operators that the word means nothing.
func TestOrdinaryConfigurationIsSafe(t *testing.T) {
	safe := []string{
		" description uplink to core",
		" switchport mode access",
		" spanning-tree portfast",
		" speed 1000",
		" duplex full",
		" mtu 9216",
		"banner motd ^C Authorized access only ^C",
		" load-interval 30",
		" no shutdown",
	}
	for _, line := range safe {
		if risk, why := ClassifyLine(line); risk != model.RiskSafe {
			t.Errorf("%q classified %s (%s), expected safe", line, risk, why)
		}
	}
}

// " no shutdown" brings an interface UP. It must not be classified as the thing that
// takes one down, which an unanchored match on "shutdown" would do -- and that mistake
// would flag the single most common remedial command in networking as dangerous.
func TestNoShutdownIsNotShutdown(t *testing.T) {
	if risk, _ := ClassifyLine(" no shutdown"); risk != model.RiskSafe {
		t.Errorf("'no shutdown' classified %s; it brings an interface up", risk)
	}
	if risk, _ := ClassifyLine(" shutdown"); risk != model.RiskDangerous {
		t.Errorf("'shutdown' classified %s, expected dangerous", risk)
	}
}

// Entering an interface block to change a description is the most ordinary act in this
// product. Only the REMOVAL of an interface is dangerous.
func TestEnteringAnInterfaceIsNotDangerous(t *testing.T) {
	if risk, _ := ClassifyLine("interface GigabitEthernet1/0/3"); risk != model.RiskSafe {
		t.Errorf("entering an interface classified %s, expected safe", risk)
	}
	if risk, _ := ClassifyLine("no interface GigabitEthernet1/0/3"); risk != model.RiskDangerous {
		t.Errorf("removing an interface classified %s, expected dangerous", risk)
	}
}

// A banner is free text written by whoever installed the device, and on a surprising
// number of them it says something about not reloading without change control. Read as
// a command, that would refuse every plan carrying the banner along.
func TestCommentsAreNotCommands(t *testing.T) {
	comments := []string{
		"! do not reload without change control",
		"# erase startup-config is forbidden here",
		"## Last commit: by admin",
		"! boot system is managed by the platform team",
	}
	for _, line := range comments {
		if risk, _ := ClassifyLine(line); risk != model.RiskSafe {
			t.Errorf("%q classified %s; it is a comment", line, risk)
		}
	}
}

// A plan is classified by its worst line, and the refused lines come back in full so
// that the operator can see which one is the problem.
func TestClassifyPlanReportsTheWorstAndNamesRefusals(t *testing.T) {
	plan := []model.PushPlanLine{
		{Op: model.PlanSection, Text: "interface Vlan10"},
		{Op: model.PlanAdd, Text: " description management"},
		{Op: model.PlanAdd, Text: " ip address 10.0.0.9 255.255.255.0"},
		{Op: model.PlanAdd, Text: "reload in 10"},
	}
	risk, refused := ClassifyPlan(plan)
	if risk != model.RiskRefused {
		t.Errorf("plan classified %s, expected refused", risk)
	}
	if len(refused) != 1 || refused[0] != "reload in 10" {
		t.Errorf("refusals are %v, expected the reload line named", refused)
	}
	// Every line keeps its own classification, so the UI can show the two that matter
	// rather than four hundred.
	if plan[1].Risk != model.RiskSafe {
		t.Errorf("a description was classified %s", plan[1].Risk)
	}
	if plan[2].Risk != model.RiskDangerous {
		t.Errorf("an address change was classified %s", plan[2].Risk)
	}
}

// The product's own scaffolding is not classified. "write memory" appears in every plan
// on a platform that saves, and classifying it would mark them all as touching the
// startup configuration.
func TestScaffoldingIsNotClassified(t *testing.T) {
	plan := []model.PushPlanLine{
		{Op: model.PlanControl, Text: "configure terminal"},
		{Op: model.PlanControl, Text: "write memory"},
		{Op: model.PlanAdd, Text: " description x"},
	}
	risk, refused := ClassifyPlan(plan)
	if risk != model.RiskSafe {
		t.Errorf("a plan of scaffolding and a description classified %s", risk)
	}
	if len(refused) != 0 {
		t.Errorf("scaffolding produced refusals: %v", refused)
	}
}

// The check that stops the outage nobody plans for: finding the block that carries the
// address the collector reaches the device on.
func TestManagementSectionIsFound(t *testing.T) {
	cfg := lines(`
hostname sw1
interface GigabitEthernet1/0/1
 description uplink
 ip address 10.1.1.1 255.255.255.0
interface Vlan10
 description management
 ip address 10.50.0.2 255.255.255.0
`)
	got := ManagementSections(cfg, "10.50.0.2")
	if len(got) != 1 || got[0] != "interface Vlan10" {
		t.Fatalf("management sections are %v, expected [interface Vlan10]", got)
	}
	// A different address must not match the management block.
	if got := ManagementSections(cfg, "10.1.1.1"); len(got) != 1 || got[0] != "interface GigabitEthernet1/0/1" {
		t.Errorf("sections for the uplink address are %v", got)
	}
	// An address nothing holds finds nothing, rather than guessing.
	if got := ManagementSections(cfg, "192.168.1.1"); len(got) != 0 {
		t.Errorf("an absent address matched %v", got)
	}
	// No address means no claim.
	if got := ManagementSections(cfg, ""); len(got) != 0 {
		t.Errorf("an empty address matched %v", got)
	}
}

// A partial address must not match. 10.50.0.2 and 10.50.0.20 are different devices, and
// a prefix match would warn about the wrong one -- or worse, fail to warn about the
// right one.
func TestManagementAddressMatchIsExact(t *testing.T) {
	cfg := lines(`
interface Vlan10
 ip address 10.50.0.20 255.255.255.0
`)
	if got := ManagementSections(cfg, "10.50.0.2"); len(got) != 0 {
		t.Errorf("10.50.0.2 matched a device addressed 10.50.0.20: %v", got)
	}
}

// Nothing in a driver file can reduce a classification. The rules are compiled in for
// exactly this reason, and the test asserts the property rather than the mechanism.
func TestClassificationDoesNotDependOnADriver(t *testing.T) {
	// ClassifyLine takes no driver at all, which is the property. If a future change
	// gave it one, this test would stop compiling -- which is the intent.
	var classify func(string) (model.PushRisk, string) = ClassifyLine
	if risk, _ := classify("reload"); risk != model.RiskRefused {
		t.Errorf("reload classified %s", risk)
	}
}

// The risk vocabulary must be complete and ordered, because the UI's legend and the
// API's catalogue are both built from it.
func TestRiskVocabulary(t *testing.T) {
	all := model.AllPushRisks()
	if len(all) != 4 {
		t.Fatalf("there are %d risk levels, expected 4", len(all))
	}
	for i, r := range all {
		if !r.Valid() {
			t.Errorf("%s is in the list but not valid", r)
		}
		if r.Describe() == "" || strings.Contains(r.Describe(), "unclassified") {
			t.Errorf("%s has no description", r)
		}
		if i > 0 && !r.AtLeast(all[i-1]) {
			t.Errorf("%s does not rank above %s", r, all[i-1])
		}
	}
	if got := model.RiskSafe.Worse(model.RiskDangerous); got != model.RiskDangerous {
		t.Errorf("Worse(safe, dangerous) is %s", got)
	}
	if got := model.RiskRefused.Worse(model.RiskSafe); got != model.RiskRefused {
		t.Errorf("Worse(refused, safe) is %s", got)
	}
}
