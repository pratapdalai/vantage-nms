package devconf

import (
	"errors"
	"strings"
	"testing"

	"github.com/pratapdalai/vantage-nms/internal/drivers"
	"github.com/pratapdalai/vantage-nms/internal/model"
)

// The planner's tests are about one claim: that a restore removes what the target does
// not have. Everything else in this subsystem is scaffolding around that, and it is the
// claim every careless implementation gets wrong by pasting the file back.

func planDriver(t *testing.T, key string) *drivers.Driver {
	t.Helper()
	reg, err := drivers.Load("")
	if err != nil {
		t.Fatalf("load drivers: %v", err)
	}
	d := reg.Get(key)
	if d == nil {
		t.Fatalf("the %s driver is missing", key)
	}
	return d
}

func lines(s string) []string {
	return strings.Split(strings.TrimPrefix(s, "\n"), "\n")
}

// texts pulls the command text out of a plan, for comparing against an expectation.
func texts(p []model.PushPlanLine) []string {
	out := make([]string, 0, len(p))
	for _, l := range p {
		out = append(out, l.Text)
	}
	return out
}

func mustContain(t *testing.T, got []string, want string) {
	t.Helper()
	for _, g := range got {
		if g == want {
			return
		}
	}
	t.Errorf("plan does not contain %q\nplan:\n  %s", want, strings.Join(got, "\n  "))
}

func mustNotContain(t *testing.T, got []string, want string) {
	t.Helper()
	for _, g := range got {
		if g == want {
			t.Errorf("plan contains %q and should not\nplan:\n  %s", want, strings.Join(got, "\n  "))
			return
		}
	}
}

// A restore has to UNDO additions, not merely re-apply the old lines. This is the whole
// subsystem in one test: the device has a line the target does not, and a plan that
// does not negate it leaves the device holding it.
func TestRestoreRemovesWhatTheTargetDoesNotHave(t *testing.T) {
	d := planDriver(t, "cisco_iosxe")

	current := lines(`
hostname sw1
snmp-server community public RO
snmp-server community s3cr3tRW RW
ip routing
`)
	target := lines(`
hostname sw1
snmp-server community public RO
ip routing
`)

	plan, err := PlanBetween(current, target, d)
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	got := texts(plan)
	mustContain(t, got, "no snmp-server community s3cr3tRW RW")
	if len(got) != 1 {
		t.Errorf("expected exactly one command, got %d: %v", len(got), got)
	}
}

// A block the target does not have is removed as a BLOCK. Negating its children one at
// a time inside something about to cease existing is both wrong and, on several
// platforms, refused.
func TestRestoreRemovesAWholeBlockWithOneCommand(t *testing.T) {
	d := planDriver(t, "cisco_iosxe")

	current := lines(`
hostname sw1
interface GigabitEthernet1/0/1
 description uplink
 switchport mode trunk
interface GigabitEthernet1/0/25
 description added last week
 switchport mode access
 switchport access vlan 99
`)
	target := lines(`
hostname sw1
interface GigabitEthernet1/0/1
 description uplink
 switchport mode trunk
`)

	plan, err := PlanBetween(current, target, d)
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	got := texts(plan)
	mustContain(t, got, "no interface GigabitEthernet1/0/25")
	mustNotContain(t, got, "no  description added last week")
	mustNotContain(t, got, "no  switchport access vlan 99")
	if len(got) != 1 {
		t.Errorf("removing one block should be one command, got %d: %v", len(got), got)
	}
}

// Within a block, removals come before additions. The other order gives an interface
// two addresses, or an error, depending on the platform -- and on the platforms where
// it is an error, that is the lucky outcome.
func TestRemovalsPrecedeAdditionsWithinABlock(t *testing.T) {
	d := planDriver(t, "cisco_iosxe")

	current := lines(`
interface Vlan10
 ip address 10.50.0.2 255.255.255.0
`)
	target := lines(`
interface Vlan10
 ip address 10.60.0.2 255.255.255.0
`)

	plan, err := PlanBetween(current, target, d)
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	got := texts(plan)
	if len(got) != 3 {
		t.Fatalf("expected section, removal, addition; got %d: %v", len(got), got)
	}
	if got[0] != "interface Vlan10" {
		t.Errorf("first command should enter the block, got %q", got[0])
	}
	if !strings.HasPrefix(strings.TrimSpace(got[1]), "no ip address 10.50.0.2") {
		t.Errorf("second command should remove the old address, got %q", got[1])
	}
	if !strings.Contains(got[2], "10.60.0.2") {
		t.Errorf("third command should add the new address, got %q", got[2])
	}
}

// A change inside a block is made inside that block. A plan that sends " description x"
// without first sending "interface GigabitEthernet1/0/3" edits the wrong thing.
func TestChangesAreMadeInsideTheirBlock(t *testing.T) {
	d := planDriver(t, "cisco_iosxe")

	current := lines(`
hostname sw1
interface GigabitEthernet1/0/3
 description old
`)
	target := lines(`
hostname sw1
interface GigabitEthernet1/0/3
 description new
`)

	plan, err := PlanBetween(current, target, d)
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	if len(plan) == 0 || plan[0].Op != model.PlanSection {
		t.Fatalf("the plan must enter the block first, got %v", texts(plan))
	}
	if plan[0].Text != "interface GigabitEthernet1/0/3" {
		t.Errorf("entered %q, expected the interface block", plan[0].Text)
	}
}

// A block the target has and the device does not is created, and its children land
// inside it rather than being negated into existence.
func TestRestoreCreatesAMissingBlock(t *testing.T) {
	d := planDriver(t, "cisco_iosxe")

	current := lines(`
hostname sw1
`)
	target := lines(`
hostname sw1
interface Loopback0
 ip address 10.255.0.1 255.255.255.255
`)

	plan, err := PlanBetween(current, target, d)
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	got := texts(plan)
	mustContain(t, got, "interface Loopback0")
	mustContain(t, got, " ip address 10.255.0.1 255.255.255.255")
	for _, l := range plan {
		if l.Op == model.PlanRemove {
			t.Errorf("creating a block should remove nothing, got %q", l.Text)
		}
	}
}

// A bare top-level command is negated on its own, not treated as a block header. "no ip
// routing" is the whole change; "no hostname sw1" must not take the next four lines
// with it.
func TestABareCommandIsNotTreatedAsABlock(t *testing.T) {
	d := planDriver(t, "cisco_iosxe")

	current := lines(`
hostname sw1
ip routing
interface Vlan1
 shutdown
`)
	target := lines(`
hostname sw1
interface Vlan1
 shutdown
`)

	plan, err := PlanBetween(current, target, d)
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	got := texts(plan)
	mustContain(t, got, "no ip routing")
	if len(got) != 1 {
		t.Errorf("expected one command, got %d: %v", len(got), got)
	}
}

// The scaffolding shown in a plan and the commands the executor sends must agree. They
// are built from the same driver fields by two different functions, and this is the
// test that keeps them in step -- without it, a plan could promise "write memory" and
// an executor could not send it, or the reverse.
func TestPlanScaffoldingMatchesWhatTheExecutorWouldSend(t *testing.T) {
	for _, key := range []string{"cisco_iosxe", "cisco_ios", "cisco_nxos", "arista_eos", "juniper_junos"} {
		t.Run(key, func(t *testing.T) {
			d := planDriver(t, key)
			opts := model.DefaultPushOptions()
			pre, post := scaffolding(d, opts)

			confirming := d.ConfirmSupported() && opts.Confirm
			wantEnter := d.Config.Push.Enter
			if confirming && len(d.Config.Push.ConfirmEnter) > 0 {
				wantEnter = d.Config.Push.ConfirmEnter
			}
			if len(pre) != len(wantEnter) {
				t.Fatalf("plan shows %d entry commands, the executor would send %d",
					len(pre), len(wantEnter))
			}
			for i, c := range wantEnter {
				if pre[i].Text != substitute(c, opts, "") {
					t.Errorf("entry %d: plan shows %q, executor sends %q",
						i, pre[i].Text, substitute(c, opts, ""))
				}
			}

			// Every control line a plan shows must be one the executor has a command
			// for. The reverse direction -- a command the executor sends that the plan
			// does not show -- is the dangerous one, and it is covered by the counts.
			var wantPost []string
			if confirming && d.Config.Push.ConfirmBegin != "" {
				wantPost = append(wantPost, substitute(d.Config.Push.ConfirmBegin, opts, ""))
			}
			if d.Config.Push.Commit != "" && !confirming {
				wantPost = append(wantPost, d.Config.Push.Commit)
			}
			wantPost = append(wantPost, d.Config.Push.Exit...)
			if confirming {
				wantPost = append(wantPost, substitute(d.Config.Push.ConfirmCommit, opts, ""))
			}
			if d.Config.Push.Save != "" && opts.Save {
				wantPost = append(wantPost, d.Config.Push.Save)
			}
			if len(post) != len(wantPost) {
				t.Fatalf("plan shows %d closing commands (%v), the executor would send %d (%v)",
					len(post), texts(post), len(wantPost), wantPost)
			}
			for i, c := range wantPost {
				if post[i].Text != c {
					t.Errorf("closing %d: plan shows %q, executor sends %q", i, post[i].Text, c)
				}
			}
		})
	}
}

// Commands() must skip the control lines, or the executor would send its own
// scaffolding twice.
func TestCommandsExcludesScaffolding(t *testing.T) {
	p := Plan{Body: []model.PushPlanLine{
		{Op: model.PlanControl, Text: "configure terminal"},
		{Op: model.PlanSection, Text: "interface Vlan10"},
		{Op: model.PlanAdd, Text: " description x"},
		{Op: model.PlanControl, Text: "end"},
	}}
	got := p.Commands()
	if len(got) != 2 {
		t.Fatalf("expected 2 commands, got %d: %v", len(got), got)
	}
	for _, c := range got {
		if c == "configure terminal" || c == "end" {
			t.Errorf("scaffolding leaked into the command list: %q", c)
		}
	}
}

// Junos restores by replacing the whole configuration, so the strategy must be
// "replace" -- and the Cisco platforms must not be, because on them it would be a
// paste, which is the thing that is not a restore.
func TestRestoreStrategyPerPlatform(t *testing.T) {
	want := map[string]string{
		"cisco_ios":        drivers.RestoreDiff,
		"cisco_iosxe":      drivers.RestoreDiff,
		"cisco_nxos":       drivers.RestoreDiff,
		"arista_eos":       drivers.RestoreDiff,
		"juniper_junos":    drivers.RestoreReplace,
		"fortinet_fortios": drivers.RestoreNone,
		"generic":          drivers.RestoreNone,
	}
	for key, strategy := range want {
		d := planDriver(t, key)
		if got := d.RestoreStrategy(); got != strategy {
			t.Errorf("%s: restore strategy is %q, expected %q", key, got, strategy)
		}
	}
}

// A platform that cannot undo a change by itself must say so, and one that can must not
// claim a timer it has no command for.
func TestConfirmSupportIsDeclaredNotGuessed(t *testing.T) {
	want := map[string]bool{
		"cisco_iosxe":      true,
		"arista_eos":       true,
		"juniper_junos":    true,
		"cisco_ios":        false, // classic IOS has no revert timer
		"cisco_nxos":       false, // checkpoints, but nothing on a clock
		"fortinet_fortios": false,
		"generic":          false,
	}
	for key, confirm := range want {
		d := planDriver(t, key)
		if got := d.ConfirmSupported(); got != confirm {
			t.Errorf("%s: confirm support is %v, expected %v", key, got, confirm)
		}
	}
}

// Every platform this build writes to must declare how to recognise a refusal. Without
// those patterns a push reports success on a device that rejected every line.
func TestEveryPushablePlatformDeclaresItsRefusals(t *testing.T) {
	reg, err := drivers.Load("")
	if err != nil {
		t.Fatalf("load drivers: %v", err)
	}
	for _, d := range reg.All() {
		if !d.SupportsPush() {
			continue
		}
		if d.PushErrorPatternCount() == 0 {
			t.Errorf("%s can be pushed to but declares no error patterns, so the "+
				"product could not tell an accepted command from a refused one", d.Key)
		}
	}
}

// The refusal markers must actually match what the equipment says.
func TestRefusalsAreRecognised(t *testing.T) {
	cases := []struct {
		platform string
		reply    string
		refused  bool
	}{
		{"cisco_iosxe", "% Invalid input detected at '^' marker.", true},
		{"cisco_iosxe", "% Incomplete command.", true},
		{"cisco_iosxe", "sw1(config)#", false},
		{"cisco_iosxe", "", false},
		{"cisco_nxos", "ERROR: Invalid command", true},
		{"arista_eos", "% Invalid input", true},
		{"juniper_junos", "error: syntax error", true},
		{"juniper_junos", "commit complete", false},
		{"fortinet_fortios", "Command fail. Return code -1", true},
		// A banner that mentions a refusal word is not a refusal. Equipment echoes its
		// banner on connect, and a product that read one as an error would fail every
		// push against a device whose login banner says the wrong thing.
		{"cisco_iosxe", "Authorized access only", false},
	}
	for _, c := range cases {
		d := planDriver(t, c.platform)
		if got := d.IsCommandError(c.reply); got != c.refused {
			t.Errorf("%s: %q read as refused=%v, expected %v", c.platform, c.reply, got, c.refused)
		}
	}
}

// --- Variables ------------------------------------------------------------------

func TestVariablesAreDiscoveredAndSubstituted(t *testing.T) {
	body := "snmp-server location {{site}}\nsnmp-server community {{community}} RO"
	got := PushVariables(body)
	if len(got) != 2 || got[0] != "community" || got[1] != "site" {
		t.Fatalf("variables are %v, expected [community site]", got)
	}

	dev := DeviceContext{Hostname: "sw1", Site: "Dublin", MgmtIP: "10.0.0.1"}
	out, err := Substitute(body, dev, map[string]string{"community": "s3cr3t"})
	if err != nil {
		t.Fatalf("substitute: %v", err)
	}
	if !strings.Contains(out, "location Dublin") {
		t.Errorf("the built-in site was not substituted: %q", out)
	}
	if !strings.Contains(out, "community s3cr3t RO") {
		t.Errorf("the supplied value was not substituted: %q", out)
	}
}

// An unresolved placeholder is refused, not emptied. "snmp-server community {{x}} RO"
// with nothing supplied becomes "snmp-server community RO" -- a community called "RO",
// readable by anybody who guesses it.
func TestAnUnresolvedVariableIsRefused(t *testing.T) {
	_, err := Substitute("snmp-server community {{community}} RO", DeviceContext{}, nil)
	if err == nil {
		t.Fatal("an unresolved placeholder was substituted away rather than refused")
	}
	var unresolved ErrUnresolved
	if !asUnresolved(err, &unresolved) {
		t.Fatalf("error is %v, expected an ErrUnresolved naming the placeholder", err)
	}
	if unresolved.Name != "community" {
		t.Errorf("the error names %q, expected %q", unresolved.Name, "community")
	}
}

func asUnresolved(err error, dst *ErrUnresolved) bool {
	if e, ok := err.(ErrUnresolved); ok {
		*dst = e
		return true
	}
	return false
}

// A plan larger than the cap is refused rather than shortened. A plan missing its last
// four hundred commands is a different change from the one somebody approved.
func TestAnOversizedPlanIsRefusedNotTruncated(t *testing.T) {
	d := planDriver(t, "cisco_iosxe")

	current := make([]string, 0, model.MaxPlanLines+200)
	current = append(current, "hostname sw1")
	for i := 0; i < model.MaxPlanLines+100; i++ {
		current = append(current, "ip route 10."+itoa(i/256)+"."+itoa(i%256)+".0 255.255.255.0 10.0.0.1")
	}
	target := []string{"hostname sw1"}

	if _, err := PlanBetween(current, target, d); err == nil {
		t.Fatal("an oversized plan was accepted")
	} else if !strings.Contains(err.Error(), "larger than") {
		t.Errorf("error is %v, expected it to say the plan is too large", err)
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}

// A line that exists in ANOTHER block is not this block's line.
//
// This is a regression test for a defect the push harness caught, and the symptom was
// the worst kind: the product declined to make a change and reported that the device
// already matched.
//
// Nearly every IOS-XE switch in existence has "interface Vlan1" with " shutdown" under
// it. The presence check was a flat set of configuration lines, so a snippet shutting
// down GigabitEthernet1/0/2 found " shutdown" already present, planned to nothing, and
// came back as "already correct" -- with the interface still up. Every short
// configuration command has this shape: shutdown, no ip address, switchport mode
// access, description. None of them mean anything without the line above them.
func TestALineInAnotherBlockIsNotThisBlocksLine(t *testing.T) {
	d := planDriver(t, "cisco_iosxe")

	current, err := Prepare(`hostname sw1
interface GigabitEthernet1/0/2
 description access port 2
 switchport mode access
!
interface Vlan1
 no ip address
 shutdown
!
end`, d, nil)
	if err != nil {
		t.Fatalf("prepare: %v", err)
	}

	plan, err := PlanSnippet("interface GigabitEthernet1/0/2\n shutdown",
		d, DeviceContext{Hostname: "sw1", Platform: "cisco_iosxe"},
		current, nil, model.DefaultPushOptions())
	if err != nil {
		t.Fatalf("the planner refused a change that genuinely changes something: %v", err)
	}

	got := texts(plan.Body)
	mustContain(t, got, " shutdown")
	mustContain(t, got, "interface GigabitEthernet1/0/2")

	// And the risk must survive to the display, because an operator approving this is
	// approving an interface going down.
	if plan.Display.Risk != model.RiskDangerous {
		t.Errorf("a plan that shuts an interface is %s, want dangerous", plan.Display.Risk)
	}

	// The other direction: a line that IS already in this block is still no-op, so the
	// section key has not simply been made to match nothing.
	if _, err := PlanSnippet("interface GigabitEthernet1/0/2\n switchport mode access",
		d, DeviceContext{Hostname: "sw1", Platform: "cisco_iosxe"},
		current, nil, model.DefaultPushOptions()); !errors.Is(err, ErrNothingToDo) {
		t.Errorf("a line already present in its own block should be nothing to do, got %v", err)
	}
}

// A negated line is redacted too.
//
// Every redaction rule is anchored at the start of the line, so
// "no snmp-server community s3cr3tRW RO" matches none of them. That mattered because
// the rollback for a snippet is built by negating what it added: a change that set a
// community produced a rollback plan carrying that community in clear, and the rollback
// is rendered to every reader of the job. The plan is the thing people read before
// approving, and it must not be the thing that publishes the credential.
func TestANegatedSecretIsStillMasked(t *testing.T) {
	d := planDriver(t, "cisco_iosxe")
	red := NewRedactor([]byte("test-redaction-key-not-a-real-one"), d.Config.Redact)

	in := []model.PushPlanLine{
		{Op: model.PlanRemove, Text: "no snmp-server community s3cr3tRW RO"},
		{Op: model.PlanAdd, Text: "snmp-server community s3cr3tRW RO"},
		{Op: model.PlanRemove, Text: " no description harmless"},
	}
	got := texts(redactLines(in, red, d.Config.Push.Negate))

	for i, g := range got[:2] {
		if strings.Contains(g, "s3cr3tRW") {
			t.Errorf("line %d publishes the community: %q", i, g)
		}
		if !strings.Contains(g, "[secret:") {
			t.Errorf("line %d was not masked at all: %q", i, g)
		}
	}
	// The negation must survive the round trip, or the rollback would ADD what it was
	// meant to remove -- a far worse bug than the one this fixed.
	if !strings.HasPrefix(got[0], "no snmp-server community ") {
		t.Errorf("the negation was lost: %q", got[0])
	}
	// And a negated line with nothing secret in it is left exactly as it was, indent
	// and all: a plan is read as commands, and re-indenting one moves it to another
	// block.
	if got[2] != " no description harmless" {
		t.Errorf("an ordinary negation was altered: %q", got[2])
	}
}

// A command outside any block has to be looked for outside any block, both when the plan
// is made and when the device is read back. For a long time it was looked for in a block
// named after itself, and was never found: a change that landed was reported as missing
// and reverted, and a removal that did not happen was reported as verified.
func TestTopLevelCommandsAreFoundOnTheDevice(t *testing.T) {
	d := planDriver(t, "cisco_iosxe")
	const site, host = "snmp-server location rack-14", "ntp server 10.0.0.9"
	prepare := func(extra ...string) Prepared {
		t.Helper()
		p, err := Prepare(strings.Join(append([]string{"version 17.9", "hostname sw1", "ip routing", "interface Vlan1", " no ip address", " shutdown", "line vty 0 4", " transport input ssh"}, extra...), "\n")+"\nend", d, nil)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	plan := func(body string, cur Prepared) (Plan, error) {
		return PlanSnippet(body, d, DeviceContext{Platform: d.Key}, cur, nil, model.PushOptions{})
	}

	add, err := plan(site+"\n"+host, prepare())
	if err != nil {
		t.Fatal(err)
	}
	if v := Verify(add, nil, nil, prepare(site, host), d); !v.Matches {
		t.Errorf("both lines landed: %+v", v)
	}
	if v := Verify(add, nil, nil, prepare(site), d); v.Matches || v.ResidualAdds != 1 {
		t.Errorf("one of two landed: %+v", v)
	}
	if _, err := plan(site+"\n"+host, prepare(site, host)); err != ErrNothingToDo {
		t.Errorf("the device already has both: %v", err)
	}

	remove, err := plan("no "+site, prepare(site))
	if err != nil {
		t.Fatal(err)
	}
	if v := Verify(remove, nil, nil, prepare(site), d); v.Matches || v.ResidualRemoves != 1 {
		t.Errorf("the line is still there: %+v", v)
	}
	if v := Verify(remove, nil, nil, prepare(), d); !v.Matches {
		t.Errorf("the line is gone: %+v", v)
	}

	// And a command that is only in some block is not in none.
	outside, err := plan("shutdown", prepare())
	if err != nil {
		t.Errorf("a line inside an interface was taken for one outside it: %v", err)
	}
	if v := Verify(outside, nil, nil, prepare(), d); v.Matches {
		t.Errorf("and again when it was read back: %+v", v)
	}
}
