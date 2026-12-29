package devconf

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"sort"
	"strings"
	"testing"

	"github.com/pratapdalai/vantage-nms/internal/model"
	"github.com/pratapdalai/vantage-nms/internal/store"
)

// What is stored was masked by the rules of its day, and model.RedactRev is the only
// thing that says a better set exists. A change to the rules without a change to it is
// the original defect again: the next capture is safe and the history is not.
func TestMaskingRulesArePinnedToTheirRevision(t *testing.T) {
	const pinned = "testdata/masking-rules.sha256"
	h := sha256.New()
	corpus := loadCorpus(t)
	platforms := make([]string, 0, len(corpus))
	for p := range corpus {
		platforms = append(platforms, p)
	}
	sort.Strings(platforms)
	for _, p := range platforms {
		red := corpusRedactor(t, p)
		for _, e := range corpus[p] {
			out, n := e.as(red).Redact(e.Lines)
			fmt.Fprintf(h, "%s\x00%d\x00%s\x00", p, n, strings.Join(out, "\n"))
		}
	}
	got := fmt.Sprintf("%d %s", model.RedactRev, hex.EncodeToString(h.Sum(nil)))
	want, err := os.ReadFile(pinned)
	if err != nil || strings.TrimSpace(string(want)) != got {
		t.Errorf("the same configurations are not masked as they were when %s was written.\n"+
			"If the rules changed, raise model.RedactRev, or everything already stored keeps its old rendering. "+
			"If only the corpus grew, do not. Then record:\n%s", pinned, got)
	}
}

func scrubFor(t *testing.T, cmds ...string) *scrubber {
	t.Helper()
	d := planDriver(t, "cisco_iosxe")
	raw := snippet(cmds...).Body
	shown, values := redactPlanLines(raw, newTestRedactor(), d.Config.Push.Negate)
	s, err := newScrubber(raw, shown, values, d.Config.Redact)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// The command went into the transcript as it was typed, and so did the device's complaint
// about it. Every reader of the change saw both.
func TestTheRecordOfASessionDoesNotCarryWhatWasSent(t *testing.T) {
	s := scrubFor(t, "snmp-server community Heron-Basalt-12 RO", "username ops secret Quartz-Lantern-9")
	old := "> configure terminal\n  Enter configuration commands, one per line.\n" +
		"> snmp-server community Heron-Basalt-12 RO\n  % Invalid input: Heron-Basalt-12 RO\n" +
		"> username ops secret Quartz-Lantern-9\n  sw1(config)#username ops secret Quartz-Lantern-9"
	got := s.transcript(old)
	for _, secret := range []string{"Heron-Basalt-12", "Quartz-Lantern-9"} {
		if strings.Contains(got, secret) {
			t.Errorf("%q is in the transcript:\n%s", secret, got)
		}
	}
	for _, keep := range []string{"> configure terminal", "> snmp-server community [secret:community:", "  % Invalid input: [secret:", "> username ops secret ["} {
		if !strings.Contains(got, keep) {
			t.Errorf("%q was lost:\n%s", keep, got)
		}
	}
	if again := s.transcript(got); again != got {
		t.Errorf("masking it twice changes it:\n%s\n%s", got, again)
	}

	msg := s.message("the device refused a configuration command: snmp-server community Heron-Basalt-12 RO -> % Incomplete command")
	if strings.Contains(msg, "Heron") || !strings.Contains(msg, "-> % Incomplete command") {
		t.Errorf("message: %s", msg)
	}
	// A reply can hold what nobody sent.
	if got := s.text("snmp-server community Never-Sent-44 RW"); strings.Contains(got, "Never-Sent") {
		t.Errorf("text: %s", got)
	}
}

// One key for both would let whoever typed the value find it in the device's own output.
func TestWhatADeviceVolunteersIsNotMaskedUnderTheTenantsKey(t *testing.T) {
	const line = "snmp-server community Never-Sent-44 RW"
	stored, _ := newTestRedactor().redactLine(line)
	if got := scrubFor(t, "hostname x").text(line); got == stored {
		t.Errorf("%s reads the same as the stored configuration", got)
	}
}

func TestAShortOrdinaryValueDoesNotTakeWordsApart(t *testing.T) {
	s := scrubFor(t, "snmp-server community core RO", "snmp-server community r RO")
	got := s.text("% core: score of 3, router ready")
	if strings.Contains(got, "% core") || !strings.Contains(got, "score of 3, router ready") {
		t.Errorf("%s", got)
	}
}

func TestReplaceWhole(t *testing.T) {
	for _, c := range []struct{ in, old, want string }{
		{"a core b", "core", "a # b"},
		{"score", "core", "score"},
		{"core core", "core", "# #"},
		{"x[secret:key:core01] core", "core", "x[secret:key:core01] #"},
		{"[secret:community:core] core", "core", "[secret:community:core] #"},
		{"scorecore core", "core", "scorecore #"},
		{"p@ss!p@ss!", "p@ss!", "##"},
		{"nothing", "", "nothing"},
	} {
		if got := replaceWhole(c.in, c.old, "#"); got != c.want {
			t.Errorf("replaceWhole(%q, %q) = %q, want %q", c.in, c.old, got, c.want)
		}
	}
}

func TestPlaceholderValuesAreShownOnlyWhereNoCredentialGoes(t *testing.T) {
	reg := realDrivers(t)
	body := "vlan {{id}}\n name {{name}}\nsnmp-server community {{ro}} RO\nntp server {{ntp}}\n" +
		"radius server r1\n key {{shared}}\ndescription {{both}}\nsnmp-server community {{both}} RW"
	vars := map[string]string{
		"id": "120", "name": "voice", "ro": "Heron-Basalt-12", "ntp": "10.0.0.9",
		"shared": "4471", "both": "Osprey-31", "unused": "Kestrel-80", "blank": "",
	}
	got, err := MaskVariables(reg, body, vars)
	if err != nil {
		t.Fatal(err)
	}
	for name, v := range vars {
		masked := got[name] != v
		want := name == "ro" || name == "shared" || name == "both" || name == "unused"
		if masked != want {
			t.Errorf("%s=%q shown as %q", name, v, got[name])
		}
	}
	// The body is gone: nothing says what any of them was for.
	got, _ = MaskVariables(reg, "", vars)
	for name, v := range got {
		if v != "" && !strings.HasPrefix(v, maskPrefix) {
			t.Errorf("without its body, %s is shown as %q", name, v)
		}
	}
}

func TestAPlanMasksWhatItsLineIsInside(t *testing.T) {
	in := []model.PushPlanLine{
		{Op: model.PlanAdd, Text: " key 4471", Section: "radius server r1"},
		{Op: model.PlanAdd, Text: " key 1", Section: "key chain OSPF"},
		{Op: model.PlanRemove, Text: "no snmp-server community Heron-Basalt-12 RO"},
		{Op: model.PlanAdd, Text: "    authorization read-only;", Section: "community Osprey-31 {"},
	}
	out, _ := redactPlanLines(in, newTestRedactor(), "no ")
	if strings.Contains(out[0].Text, "4471") {
		t.Errorf("a RADIUS key is shown: %s", out[0].Text)
	}
	if out[1].Text != " key 1" {
		t.Errorf("the number of a key was masked: %s", out[1].Text)
	}
	if strings.Contains(out[2].Text, "Heron") || !strings.HasPrefix(out[2].Text, "no snmp-server community [") {
		t.Errorf("negated: %s", out[2].Text)
	}
	if strings.Contains(out[3].Section, "Osprey") {
		t.Errorf("the section is named by its community: %s", out[3].Section)
	}
}

func TestAPrivateKeyOnOneLineIsMaskedAndTheRestOfTheFileIsNot(t *testing.T) {
	out, n := newTestRedactor().Redact([]string{
		`set security pki local "-----BEGIN RSA PRIVATE KEY-----\nMIIBOgIBAAJBAKj34\nGkxFhD90\n-----END RSA PRIVATE KEY-----\n"`,
		"set system host-name r1",
	})
	if n != 1 || strings.Contains(out[0], "MIIBO") || strings.Contains(out[0], "GkxF") || out[1] != "set system host-name r1" {
		t.Errorf("%d: %q", n, out)
	}
}

// A task stored by the old build: the plan was masked by rules that missed a line, and
// the transcript not at all.
func TestATaskStoredUnderOldRulesIsMaskedAgain(t *testing.T) {
	reg := realDrivers(t)
	sent := snippet("snmp-server host 10.0.0.9 version 2c Falcon62trap", "vlan 120", "enable secret level 5 0 Quartz-Lantern-9").Body
	src := func() *store.PushTaskSource {
		return &store.PushTaskSource{
			JobID: 7, JobKind: model.PushSnippet, Platform: "cisco_iosxe", PlanLines: sent,
			Plan: model.PushPlan{
				Lines: append([]model.PushPlanLine{{Op: model.PlanControl, Text: "configure terminal"}}, sent...),
				Notes: []string{"kept"}, Refusals: []string{},
			},
			Verification: model.PushVerification{Checked: true, Residual: []model.PushPlanLine{sent[2]}},
			Transcript:   "> enable secret level 5 0 Quartz-Lantern-9\n  % Bad secret",
			Error:        "the device refused a configuration command: enable secret level 5 0 Quartz-Lantern-9 -> % Bad secret",
		}
	}
	key := []byte("verify-key-not-a-real-one")
	task := src()
	shown, err := remaskTask(task, key, reg)
	if err != nil || !shown {
		t.Fatalf("exposure noticed: %v, %v", shown, err)
	}
	all := fmt.Sprintf("%+v %+v %s %s", task.Plan, task.Verification, task.Transcript, task.Error)
	for _, secret := range []string{"Falcon62trap", "Quartz-Lantern-9"} {
		if strings.Contains(all, secret) {
			t.Errorf("%q survives:\n%s", secret, all)
		}
	}
	if task.Plan.Lines[0].Text != "configure terminal" || task.Plan.Lines[2].Text != "vlan 120" ||
		task.Plan.Secrets != 2 || len(task.Plan.Notes) != 1 {
		t.Errorf("the rest of the plan moved: %+v", task.Plan)
	}

	// The caller chose these values, so they are not masked under the key the device's
	// configuration is.
	tenant, _ := NewRedactor(key, nil).redactLine(sent[0].Text)
	if task.Plan.Lines[1].Text == tenant {
		t.Error("a pushed credential reads the same as the device's own, so either can be used to guess the other")
	}

	// Twice, or on two collectors: the plan is keyed, so it comes out the same.
	twin := src()
	if _, err := remaskTask(twin, key, reg); err != nil || fmt.Sprintf("%+v", twin.Plan) != fmt.Sprintf("%+v", task.Plan) {
		t.Errorf("two collectors disagree: %v\n%+v\n%+v", err, twin.Plan, task.Plan)
	}

	// Its sealed original is gone, so what is shown is what there is to work from.
	lost := src()
	lost.PlanLines = nil
	if _, err := remaskTask(lost, key, reg); err != nil || strings.Contains(fmt.Sprintf("%+v %s %s", lost.Plan, lost.Transcript, lost.Error), "Quartz") {
		t.Errorf("without its original: %v %+v %s", err, lost.Plan, lost.Transcript)
	}
}

// What a "show" prints is not written as the configuration is.
func TestWhatAShowCommandPrintsIsMasked(t *testing.T) {
	s := scrubFor(t, "snmp-server community Quuxzed77 RO")
	for _, reply := range []string{
		"Community name: %s\nCommunity Index: cisco0\nCommunity SecurityName: %s\nstorage-type: nonvolatile\t active",
		"RADIUS shared secret:%s\nretransmission count:1",
		"Key-chain OSPF:\n    key 1 -- text \"%s\"\n        accept lifetime (always valid) - (always valid) [valid now]",
		"  Authentication text, string \"%s\"",
		"%%Community %s is not configured",
		"error: community '%s' already defined",
		"Community            Group / Access      context    acl_filter\n---------            --------------      -------    ----------\n%s            network-operator\n",
		"Keyring      Hostname/Address                            Preshared Key\n\nx",
		"username x secret 5 %s",
	} {
		reply = strings.ReplaceAll(reply, "%%", "%")
		sent := s.text(strings.ReplaceAll(reply, "%s", "Quuxzed77"))
		other := s.text(strings.ReplaceAll(reply, "%s", "Vornkip88"))
		if sent != other || strings.Contains(other, "Vornkip88") {
			t.Errorf("%q\nis shown as %q\nand, holding what was sent, %q", reply, other, sent)
		}
	}
	if got := s.text("Community            Group / Access\n---------            --------------\nVornkip88            network-operator"); !strings.Contains(got, "network-operator") || !strings.Contains(got, "Group / Access") {
		t.Errorf("the rest of the table is gone: %q", got)
	}
	// Hashes too, and phrases.
	const h1, h2 = "$1$abcd$0123456789012345678901", "$1$efgh$abcdefghijklmnopqrstuv"
	s = scrubFor(t, "username bob secret 5 "+h1, `snmp-server community "quux zed fish" RO`)
	for _, reply := range []string{"Warning: %s is a weak password", "password='%s'", "username bob secret 5 %s"} {
		if a, b := s.text(strings.ReplaceAll(reply, "%s", h1)), s.text(strings.ReplaceAll(reply, "%s", h2)); a != b {
			t.Errorf("%q and %q", a, b)
		}
	}
	if a, b := s.text("key-string quux zed fish"), s.text("key-string vorn kip fish"); a != b {
		t.Errorf("%q and %q", a, b)
	}
}

// Why a device refused is what the record is for.
func TestADevicesReasonIsReadable(t *testing.T) {
	s := scrubFor(t, "username bob secret Quuxzed77")
	for _, reply := range []string{
		"% Password too short - must be at least 8 characters. Password configuration failed",
		"%Error: secret must be at least 8 characters",
		"% Key already exists",
		"The key modulus size is 2048 bits",
		"% Token expired",
		"% AAA: secret rejected",
		"% Invalid input detected at '^' marker.",
		"Building configuration...\n[OK]",
		"Name    Status    Password policy\nx       up        none",
		"interface Ethernet1\n description secret garden wing",
	} {
		if got := s.text(reply); strings.Contains(got, "[secret:") && !strings.Contains(reply, "garden") {
			t.Errorf("%q is recorded as %q", reply, got)
		}
	}
	for _, m := range []string{"dial 10.0.0.1:22: password rejected for user admin", "the device could not be reached: attempted methods [none password keyboard-interactive], no supported methods remain"} {
		if got := s.message(m); got != m {
			t.Errorf("%q is recorded as %q", m, got)
		}
	}
}
