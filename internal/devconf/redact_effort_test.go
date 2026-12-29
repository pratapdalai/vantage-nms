package devconf

import (
	"strings"
	"testing"
	"time"

	"github.com/pratapdalai/vantage-nms/internal/drivers"
)

// Anybody who can reach the listener can send it one of these. Before the empty quotes
// were allowed for, one packet took the collector down.
func TestNoTextStopsTheMasker(t *testing.T) {
	m := testMessageMasker(t)
	reg, err := drivers.Load("")
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range []string{
		`login failed: password "" for user bob`, `user=admin token "" expired`, `secret "" x`,
		`password ""`, `password "`, `key ""`, `community "" x`, `password '' x`, `""`, `: ""`, `=`, `password =`,
		"password \xff\xfe \x00", `set password ENC`, `username`, `username ""`,
	} {
		if got := m.Mask(line); got == withheldMessage {
			t.Errorf("withheld: %s", line)
		}
		for _, drv := range reg.All() {
			text := "hostname r1\nbanner motd ^C\n" + line + "\n^C\n" + line + "\n"
			if got, err := Prepare(text, drv, corpusRedactor(t, drv.Key)); err != nil || !strings.Contains(got.Text, "r1") {
				t.Errorf("%s: %q came out as %q (%v)", drv.Key, line, got.Text, err)
			}
		}
	}
}

// prepared is a configuration as it would be stored.
func prepared(t *testing.T, platform, text string) string {
	t.Helper()
	out, _ := corpusRedactor(t, platform).Redact(strings.Split(text, "\n"))
	return strings.Join(out, "\n")
}

// slowest is far more than any of these takes, and far less than the worst used to.
const slowest = 3 * time.Second

// fastest is how long f takes, given two more chances if that is over the limit: another
// program can keep a machine busy once, and a slow function is slow every time.
func fastest(limit time.Duration, f func()) time.Duration {
	best := time.Duration(1<<63 - 1)
	for range 3 {
		began := time.Now()
		f()
		if best = min(best, time.Since(began)); best <= limit {
			break
		}
	}
	return best
}

func TestNoMessageKeepsTheMaskerBusy(t *testing.T) {
	m := testMessageMasker(t)
	for _, unit := range []string{"; set a ", ": snmp ", "do ", "command:do ", "{ ", "a { b; } ", "r1# ", "key 7 ", "password ",
		`password "`, "secret 0 x ", "community x ", "a=b&", "x:y@z ", "'set a' ", "[ ", "; password x "} {
		msg := "snmp-server community Lantern88x RO; " + strings.Repeat(unit, 8192/len(unit))
		var got string
		if d := fastest(slowest/10, func() { got = m.Mask(msg) }); d > slowest/10 {
			t.Errorf("%q took %s", unit, d)
		}
		if strings.Contains(got, "Lantern88x") {
			t.Errorf("%q: too long to read, and shown anyway", unit)
		}
	}
}

func TestNoConfigurationKeepsTheMaskerBusy(t *testing.T) {
	const size = 100 << 10
	for _, unit := range []string{"do ", "{ ", "a { b; } ", "r1# ", "key 7 ", "password ", "secret 0 x ", "[ ", `password "" `, "; ", "username x "} {
		line := "snmp-server community Lantern88x RO " + strings.Repeat(unit, size/len(unit))
		var got []string
		if d := fastest(slowest, func() { got, _ = newTestRedactor().Redact([]string{line}) }); d > slowest {
			t.Errorf("one line of %q took %s", unit, d)
		}
		if strings.Contains(strings.Join(got, "\n"), "Lantern88x") {
			t.Errorf("one line of %q: too long to read, and shown anyway", unit)
		}
	}
	for _, unit := range []string{"a {", "config x", `set buffer "x`, "banner motd ^C", "-----BEGIN RSA PRIVATE KEY-----", "certificate ca 01", "edit x", "[edit x]"} {
		text := "snmp-server community Lantern88x RO\n" + strings.Repeat(unit+"\n", 20000)
		var got string
		if d := fastest(slowest, func() { got = prepared(t, "cisco_ios", text) }); d > slowest {
			t.Errorf("20,000 lines of %q took %s", unit, d)
		}
		if strings.Contains(got, "Lantern88x") {
			t.Errorf("lines of %q: shown", unit)
		}
	}
}

// What was not reached was not checked, and so is not shown.
func TestWhatIsBeyondTheLimitIsNotShown(t *testing.T) {
	line := strings.Repeat("do ", 30<<10) + "snmp-server community Lantern88x RO"
	if got := prepared(t, "cisco_ios", line); strings.Contains(got, "Lantern88x") {
		t.Errorf("a configuration: ...%s", got[len(got)-80:])
	}
	if got := testMessageMasker(t).Mask("logged command:" + line); got != withheldMessage {
		t.Errorf("a message: ...%s", got[len(got)-80:])
	}
}

// The limits are for lines nobody writes. Every documented one is well inside them.
func TestNoRealLineIsWithheldForItsLength(t *testing.T) {
	lines, _ := corpusLines(t)
	lines = append(lines, "switchport trunk allowed vlan "+strings.Repeat("100-200,", 500),
		"set policy-options prefix-list P [ "+strings.Repeat("10.0.0.0/24 ", 2000)+"]",
		`set member `+strings.Repeat(`"host-10.0.0.1" `, 3000))
	for _, ln := range lines {
		ctx := lineContext{work: effortFor(len(ln))}
		all := ctx.work.left
		if scanLine(ln, ctx); ctx.work.left < all/2 {
			t.Errorf("spent %d of %d on %.80s", all-ctx.work.left, all, ln)
		}
	}
}

func TestAMaskedBlockStaysAsItIs(t *testing.T) {
	m := testMessageMasker(t)
	once := m.Mask("upload:\n-----BEGIN RSA PRIVATE KEY-----\nMIIEexampleexample0123\n-----END RSA PRIVATE KEY-----")
	if strings.Contains(once, "MIIE") {
		t.Fatal("shown")
	}
	if twice := m.Mask(once); twice != once {
		t.Errorf("masked again:\n%s\n%s", once, twice)
	}
}

// FortiOS encrypts what it prints with a new salt each time. Two captures of a device
// nobody has touched have to come out the same.
func TestAValueEncryptedAfreshEachTimeIsNotAChange(t *testing.T) {
	text := func(v string) string {
		return prepared(t, "fortinet_fortios", "config system admin\n    edit \"ops\"\n        set password ENC "+v+"\n    next\nend\n"+
			"config vpn certificate local\n    edit \"c\"\n        set private-key \"-----BEGIN ENCRYPTED PRIVATE KEY-----\n"+v+"\n-----END ENCRYPTED PRIVATE KEY-----\"\n    next\nend\n")
	}
	a, b := text("SH2exampleAAAAbbbbCCCC="), text("SH2exampleDDDDeeeeFFFF=")
	if a != b {
		t.Errorf("an untouched device looks changed:\n%s\n%s", a, b)
	}
	if strings.Contains(a, "SH2example") {
		t.Errorf("shown:\n%s", a)
	}
}

// The next mistake of that kind costs the line it is in and nothing else. Here one of the
// expressions has no group for the value it is supposed to have found.
func TestAMistakeInTheRulesCostsOneLine(t *testing.T) {
	was := positional
	defer func() { positional = was }()
	positional = append(was[:len(was):len(was)], was[0])
	positional[len(was)].re = mustPattern(`crash-here`)

	got := prepared(t, "cisco_ios", "hostname r1\ncrash-here Lantern88x\nend")
	if strings.Contains(got, "Lantern88x") || !strings.HasPrefix(got, "hostname r1\n[secret:") || !strings.HasSuffix(got, "\nend") {
		t.Errorf("a configuration: %s", got)
	}
	m := testMessageMasker(t)
	if got := m.Mask("crash-here Lantern88x"); got != withheldMessage {
		t.Errorf("a message: %s", got)
	}
	if got := m.Mask("Interface Vlan1, changed state to down"); got != "Interface Vlan1, changed state to down" {
		t.Errorf("the next one: %s", got)
	}
}
