package devconf

import (
	"fmt"
	"strings"
	"testing"

	"github.com/pratapdalai/vantage-nms/internal/drivers"
	"github.com/pratapdalai/vantage-nms/internal/model"
)

func iosDriver(t *testing.T) *drivers.Driver {
	t.Helper()
	reg, err := drivers.Load("")
	if err != nil {
		t.Fatalf("load drivers: %v", err)
	}
	d := reg.Get("cisco_iosxe")
	if d == nil {
		t.Fatal("the cisco_iosxe driver is missing")
	}
	return d
}

// iosConfig builds a plausible IOS running config with a changeable interface
// description, so a test can change one line in nine hundred.
func iosConfig(desc string, ports int) string {
	var b strings.Builder
	b.WriteString("Building configuration...\n\n")
	b.WriteString("Current configuration : 14823 bytes\n!\n")
	b.WriteString("! Last configuration change at 09:14:33 UTC Sat Dec 27 2026 by admin\n!\n")
	b.WriteString("version 17.9\n")
	b.WriteString("hostname core-sw-1\n!\n")
	b.WriteString("enable secret 9 $9$abcdefghijklmnop\n!\n")
	for i := 1; i <= ports; i++ {
		fmt.Fprintf(&b, "interface GigabitEthernet1/0/%d\n", i)
		if i == 3 {
			fmt.Fprintf(&b, " description %s\n", desc)
		} else {
			fmt.Fprintf(&b, " description access port %d\n", i)
		}
		b.WriteString(" switchport mode access\n")
		b.WriteString(" spanning-tree portfast\n")
		b.WriteString("!\n")
	}
	b.WriteString("ntp clock-period 36029411\n")
	b.WriteString("ntp server 10.0.0.1\n")
	b.WriteString("end\n")
	return b.String()
}

func TestAConfigurationThatDidNotChangeProducesNoChange(t *testing.T) {
	// The most important test in this package. Cisco rewrites the "Last configuration
	// change at" stamp and the NTP drift figure continuously, so a product that
	// compares raw text reports a change on every device on every cycle -- and within a
	// week the change log is something nobody opens.
	d := iosDriver(t)
	r := newTestRedactor()

	first, err := Prepare(iosConfig("uplink to dist-1", 40), d, r)
	if err != nil {
		t.Fatalf("prepare: %v", err)
	}
	// The same configuration, captured a minute later: a different timestamp, a
	// different drift figure, a different byte count.
	later := strings.NewReplacer(
		"09:14:33 UTC Sat Dec 27 2026", "09:15:41 UTC Sat Dec 27 2026",
		"36029411", "36029408",
		"14823 bytes", "14825 bytes",
	).Replace(iosConfig("uplink to dist-1", 40))

	second, err := Prepare(later, d, r)
	if err != nil {
		t.Fatalf("prepare: %v", err)
	}

	if first.Hash != second.Hash {
		lines, _ := Diff(first.Lines, second.Lines)
		add, rem := CountChanges(lines)
		t.Errorf("two captures of an unchanged device differ (%d added, %d removed)", add, rem)
		for _, l := range lines {
			if l.Op != model.DiffEqual {
				t.Logf("  %s %s", l.Op, l.Text)
			}
		}
	}
	if first.Volatile == 0 {
		t.Error("no volatile lines were stripped, so the driver patterns are not being applied")
	}
}

func TestTheHashAndTheDiffAgree(t *testing.T) {
	// The invariant that makes a change list trustworthy: a stored version means a
	// non-empty diff, always. Hashing the raw bytes instead would produce versions
	// whose diff is empty, and an operator who opens two of those stops opening them.
	d := iosDriver(t)
	r := newTestRedactor()

	cases := []struct {
		name string
		a, b string
	}{
		{"identical", iosConfig("x", 10), iosConfig("x", 10)},
		{"one line", iosConfig("x", 10), iosConfig("y", 10)},
		{"only volatile", iosConfig("x", 10),
			strings.Replace(iosConfig("x", 10), "36029411", "36029499", 1)},
		{"a port added", iosConfig("x", 10), iosConfig("x", 11)},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			pa, err := Prepare(c.a, d, r)
			if err != nil {
				t.Fatalf("prepare a: %v", err)
			}
			pb, err := Prepare(c.b, d, r)
			if err != nil {
				t.Fatalf("prepare b: %v", err)
			}
			lines, _ := Diff(pa.Lines, pb.Lines)
			add, rem := CountChanges(lines)
			empty := add == 0 && rem == 0
			same := pa.Hash == pb.Hash
			if same != empty {
				t.Errorf("hash-equal=%v but diff-empty=%v (%d added, %d removed)",
					same, empty, add, rem)
			}
		})
	}
}

func TestOneChangedLineIsOneHunk(t *testing.T) {
	d := iosDriver(t)
	r := newTestRedactor()
	a, _ := Prepare(iosConfig("uplink to dist-1", 48), d, r)
	b, _ := Prepare(iosConfig("uplink to dist-2", 48), d, r)

	lines, truncated := Diff(a.Lines, b.Lines)
	if truncated {
		t.Error("a one-line change was reported as truncated")
	}
	add, rem := CountChanges(lines)
	if add != 1 || rem != 1 {
		t.Errorf("expected one line replaced, got %d added and %d removed", add, rem)
	}

	hunks, _ := Hunks(lines, a.Lines)
	if len(hunks) != 1 {
		t.Fatalf("expected one hunk, got %d", len(hunks))
	}
	// And it must say where it was. "interface GigabitEthernet1/0/3" is how an operator
	// finds the change on the device in front of them.
	if hunks[0].Section != "interface GigabitEthernet1/0/3" {
		t.Errorf("hunk section = %q, want the enclosing interface", hunks[0].Section)
	}
}

func TestTheDiffAnchorsOnBlockHeadersNotOnIdenticalBodyLines(t *testing.T) {
	// Every interface in the fixture has an identical " switchport mode access" line.
	// A diff that aligns on those reports a change in the wrong interface, which sends
	// somebody to the wrong port at three in the morning. Patience anchors on the lines
	// that occur exactly once -- the interface headers -- so it cannot.
	d := iosDriver(t)
	r := newTestRedactor()
	a, _ := Prepare(iosConfig("port 3", 30), d, r)

	// Shut port 3 only.
	modified := strings.Replace(iosConfig("port 3", 30),
		"interface GigabitEthernet1/0/3\n description port 3\n switchport mode access\n",
		"interface GigabitEthernet1/0/3\n description port 3\n switchport mode access\n shutdown\n", 1)
	b, _ := Prepare(modified, d, r)

	lines, _ := Diff(a.Lines, b.Lines)
	add, rem := CountChanges(lines)
	if add != 1 || rem != 0 {
		t.Errorf("expected exactly one added line, got %d added / %d removed", add, rem)
	}
	hunks, _ := Hunks(lines, a.Lines)
	if len(hunks) != 1 || hunks[0].Section != "interface GigabitEthernet1/0/3" {
		t.Errorf("the change was attributed to %q", sectionsOf(hunks))
	}
}

func sectionsOf(hs []model.DiffHunk) string {
	out := make([]string, 0, len(hs))
	for _, h := range hs {
		out = append(out, h.Section)
	}
	return strings.Join(out, ", ")
}

func TestARotatedSecretCountsOnceAndIsStillHidden(t *testing.T) {
	d := iosDriver(t)
	r := newTestRedactor()
	a, _ := Prepare(iosConfig("x", 4), d, r)
	b, _ := Prepare(strings.Replace(iosConfig("x", 4),
		"enable secret 9 $9$abcdefghijklmnop",
		"enable secret 9 $9$zyxwvutsrqponmlk", 1), d, r)

	lines, _ := Diff(a.Lines, b.Lines)
	if got := SecretsChanged(lines); got != 1 {
		t.Errorf("a single rotation counted as %d changed secrets", got)
	}
	for _, l := range lines {
		if strings.Contains(l.Text, "$9$abcdefghijklmnop") || strings.Contains(l.Text, "$9$zyxwvutsrqponmlk") {
			t.Errorf("the diff printed the secret: %q", l.Text)
		}
	}
	// And the changed lines are marked, so the UI can explain why it is showing a
	// change it will not render.
	marked := 0
	for _, l := range lines {
		if l.Secret {
			marked++
		}
	}
	if marked != 2 {
		t.Errorf("%d changed lines were marked as carrying a secret, want 2", marked)
	}
}

func TestADeviceErrorIsNeverStoredAsAConfiguration(t *testing.T) {
	// A device whose account lacks privilege answers with an error. Storing that as a
	// version produces a diff claiming the whole configuration was deleted -- a lie an
	// operator may act on, and worse than having no backup at all.
	d := iosDriver(t)
	for _, answer := range []string{
		"show running-config\n% Invalid input detected at '^' marker.\n\ncore-sw-1>",
		"show running-config\nCommand authorization failed.\n\ncore-sw-1#",
		"show running-config\n% Permission denied\ncore-sw-1#",
	} {
		if _, err := Prepare(answer, d, newTestRedactor()); err == nil {
			t.Errorf("accepted a device error as a configuration: %q", answer)
		}
	}
}

func TestATruncatedAnswerIsRefused(t *testing.T) {
	d := iosDriver(t)
	if _, err := Prepare("hostname core-sw-1\n!\nend\n", d, newTestRedactor()); err == nil {
		t.Error("a three-line answer was accepted as a configuration")
	}
}

func TestABannerMentioningDeniedAccessIsStillAConfiguration(t *testing.T) {
	// The refusal check only reads the first and last few lines, because an operator
	// who writes "permission denied" into a login banner must not thereby make their
	// device impossible to back up.
	d := iosDriver(t)
	cfg := strings.Replace(iosConfig("x", 20), "hostname core-sw-1\n",
		"hostname core-sw-1\nbanner motd ^C Unauthorised access: permission denied and prosecuted ^C\n", 1)
	if _, err := Prepare(cfg, d, newTestRedactor()); err != nil {
		t.Errorf("a banner made the configuration unreadable: %v", err)
	}
}

func TestTransportArtefactsDoNotReachTheStoredConfiguration(t *testing.T) {
	d := iosDriver(t)
	noisy := strings.Replace(iosConfig("x", 20), "version 17.9\n",
		"version 17.9   \r\n\x1b[0m --More-- \x08\x08\x08\x08\x08\x08\x08\x08        \x08\x08\x08\x08\x08\x08\x08\x08", 1)
	p, err := Prepare(noisy, d, newTestRedactor())
	if err != nil {
		t.Fatalf("prepare: %v", err)
	}
	for _, bad := range []string{"\x1b[", "--More--", "\x08", "\r"} {
		if strings.Contains(p.Text, bad) {
			t.Errorf("%q survived into the stored configuration", bad)
		}
	}
	// And trailing padding must not make the next capture look like a change.
	clean, _ := Prepare(iosConfig("x", 20), d, newTestRedactor())
	if p.Hash != clean.Hash {
		t.Error("terminal padding changed the hash, so every pager quirk is a false change")
	}
}

func TestAWholesaleReplacementIsBoundedRatherThanEnormous(t *testing.T) {
	// A replaced configuration has no anchors at all. The diff must degrade to "this
	// was replaced" in bounded time rather than trying to align 20,000 unrelated lines.
	const n = 12_000
	a := make([]string, n)
	b := make([]string, n)
	for i := range a {
		a[i] = fmt.Sprintf(" permit ip host 10.1.%d.%d any", i/256, i%256)
		b[i] = fmt.Sprintf(" permit ip host 172.16.%d.%d any", i/256, i%256)
	}
	lines, _ := Diff(a, b)
	add, rem := CountChanges(lines)
	if add != n || rem != n {
		t.Errorf("replaced block: %d added, %d removed", add, rem)
	}

	hunks, truncated := Hunks(lines, a)
	if !truncated {
		t.Errorf("a %d-line diff was not reported as truncated", 2*n)
	}
	// Clipped, not dropped. Returning no hunks while reporting 24,000 changed lines
	// reads as a broken page rather than as a diff too large to draw.
	if len(hunks) == 0 {
		t.Fatal("the whole diff was dropped instead of clipped")
	}
	shown := 0
	for _, h := range hunks {
		shown += len(h.Lines)
	}
	if shown > model.MaxDiffLines {
		t.Errorf("%d lines returned, cap is %d", shown, model.MaxDiffLines)
	}
	if len(hunks) > model.MaxDiffHunks {
		t.Errorf("%d hunks returned, cap is %d", len(hunks), model.MaxDiffHunks)
	}
}

func TestAnEmptyDiffHasNoHunks(t *testing.T) {
	lines, _ := Diff([]string{"a", "b", "c"}, []string{"a", "b", "c"})
	if _, _ = CountChanges(lines); len(lines) != 3 {
		t.Errorf("expected three equal lines, got %d", len(lines))
	}
	hunks, truncated := Hunks(lines, []string{"a", "b", "c"})
	if len(hunks) != 0 || truncated {
		t.Errorf("an identical pair produced %d hunks", len(hunks))
	}
}

func TestLineNumbersSurviveTheDiff(t *testing.T) {
	// "line 4,312" is how an operator finds a change on the device. A diff that loses
	// the numbers is a diff they have to re-find by hand.
	a := []string{"one", "two", "three", "four", "five"}
	b := []string{"one", "two", "CHANGED", "four", "five"}
	lines, _ := Diff(a, b)
	for _, l := range lines {
		switch l.Op {
		case model.DiffRemove:
			if l.Text == "three" && l.OldNo != 3 {
				t.Errorf("removed line numbered %d, want 3", l.OldNo)
			}
			if l.NewNo != 0 {
				t.Errorf("a removed line has a new-side number %d", l.NewNo)
			}
		case model.DiffAdd:
			if l.Text == "CHANGED" && l.NewNo != 3 {
				t.Errorf("added line numbered %d, want 3", l.NewNo)
			}
			if l.OldNo != 0 {
				t.Errorf("an added line has an old-side number %d", l.OldNo)
			}
		}
	}
}

func TestSectionNamingHandlesBracesAsWellAsIndentation(t *testing.T) {
	junos := []string{
		"system {",
		"    host-name edge-rtr-1;",
		"    services {",
		"        ssh;",
		"    }",
		"}",
	}
	if got := model.SectionOf(junos, 3); got != "system" {
		t.Errorf("SectionOf inside a Junos block = %q, want the outer block", got)
	}
	ios := []string{
		"interface Vlan100",
		" ip address 10.0.0.1 255.255.255.0",
		" no shutdown",
	}
	if got := model.SectionOf(ios, 2); got != "interface Vlan100" {
		t.Errorf("SectionOf = %q", got)
	}
	if got := model.SectionOf(ios, 0); got != "interface Vlan100" {
		t.Errorf("a header should name its own block, got %q", got)
	}
}

func TestSafeErrorNeverCarriesTheCredential(t *testing.T) {
	err := fmt.Errorf("ssh: handshake failed for user admin with password hunter2-very-secret")
	got := SafeError(err, "hunter2-very-secret")
	if strings.Contains(got, "hunter2-very-secret") {
		t.Errorf("the password survived into a stored error: %q", got)
	}
	if !strings.Contains(got, "[redacted]") {
		t.Errorf("nothing was redacted: %q", got)
	}
	long := SafeError(fmt.Errorf("%s", strings.Repeat("x", 2000)))
	if len([]rune(long)) > model.MaxBackupErrLen+1 {
		t.Errorf("error of %d runes exceeds the cap", len([]rune(long)))
	}
	if SafeError(nil) != "" {
		t.Error("a nil error rendered as text")
	}
}

func TestAStartupConfigIsRecognisedAsAbsentRatherThanEmpty(t *testing.T) {
	reg, err := drivers.Load("")
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	// Junos and FortiOS have no separate startup configuration. Reporting those devices
	// as "saved" or as "unsaved" would both be inventions.
	for _, key := range []string{"juniper_junos", "fortinet_fortios"} {
		d := reg.Get(key)
		if d == nil {
			t.Fatalf("%s is missing", key)
		}
		if !d.SupportsConfig() {
			t.Errorf("%s cannot be backed up at all", key)
		}
		if d.HasStartupConfig() {
			t.Errorf("%s claims a startup configuration it does not have", key)
		}
	}
	for _, key := range []string{"cisco_ios", "cisco_iosxe", "cisco_nxos", "arista_eos"} {
		d := reg.Get(key)
		if !d.HasStartupConfig() {
			t.Errorf("%s should have a startup configuration", key)
		}
	}
	// A platform this build cannot identify is not guessed at.
	if g := reg.Get("generic"); g != nil && g.SupportsConfig() {
		t.Error("the generic driver claims to know how to read a configuration")
	}
}
