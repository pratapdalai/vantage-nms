package devconf

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/pratapdalai/vantage-nms/internal/drivers"
	"github.com/pratapdalai/vantage-nms/internal/model"
	"github.com/pratapdalai/vantage-nms/internal/sshsim"
	"github.com/pratapdalai/vantage-nms/internal/vault"
)

// These run against a real SSH server that implements a real configuration mode, for
// the same reason the capture tests do: the behaviours that defeat a configuration push
// are behaviours of equipment, and a mock behaves the way whoever wrote the pusher
// expected. Two of them in particular cannot be tested any other way -- a device that
// accepts a command and does not apply it, and a device that stops accepting new
// connections once the change is in.

// dialSim opens a privileged session to a simulated device.
func dialSim(t *testing.T, host string, port int, dev *sshsim.Device,
	d *drivers.Driver) (*Session, context.Context, func()) {

	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	sec := vault.Secret{Password: dev.Password, EnablePassword: dev.EnablePassword}
	sess, err := Dial(ctx, host, dev.Username, sec, 1, newMemKeys(), testOpts(port))
	if err != nil {
		cancel()
		t.Fatalf("dial: %v", err)
	}
	for _, c := range d.Config.Setup {
		sess.RunSetup(ctx, c)
	}
	if err := sess.Enable(ctx, sec.EnablePassword); err != nil {
		sess.Close()
		cancel()
		t.Fatalf("enable: %v", err)
	}
	return sess, ctx, func() { sess.Close(); cancel() }
}

// readBack captures the configuration over a NEW connection, which is what the service
// does and what the third test below is about.
func readBack(t *testing.T, host string, port int, dev *sshsim.Device, d *drivers.Driver) Prepared {
	t.Helper()
	p, err := capture(t, host, port, dev, newMemKeys(), d)
	if err != nil {
		t.Fatalf("read the configuration back: %v", err)
	}
	return p
}

// snippet builds a plan the way PlanSnippet does, INCLUDING the section each line
// belongs to.
//
// The section is not decoration in a fixture. Verification looks a line up by the block
// it was meant for, because " shutdown" found under "interface Vlan1" is not evidence
// that GigabitEthernet1/0/2 was shut. A fixture that left Section empty would verify
// against a lookup no real plan ever performs, and would go green on a build that had
// stopped checking blocks at all.
func snippet(cmds ...string) Plan {
	body := make([]model.PushPlanLine, 0, len(cmds))
	for i, c := range cmds {
		op := model.PlanAdd
		switch {
		case strings.HasPrefix(strings.TrimSpace(c), "no "):
			op = model.PlanRemove
		case !strings.HasPrefix(c, " ") && strings.HasPrefix(c, "interface "):
			op = model.PlanSection
		}
		sec := model.SectionOf(cmds, i)
		if !strings.HasPrefix(c, " ") {
			sec = ""
		}
		body = append(body, model.PushPlanLine{Op: op, Text: c, Section: sec})
	}
	return Plan{Body: body, Display: model.PushPlan{Strategy: "snippet"}}
}

// The happy path, end to end on a real socket: the commands are sent, the device holds
// them, and reading it back over a fresh connection proves it.
func TestAPushIsAppliedAndVerifies(t *testing.T) {
	d := planDriver(t, "cisco_iosxe")
	dev := iosSim("sim-push-1", sshsim.Behaviour{RequireEnable: true})
	_, host, port := startSim(t, dev, nil)

	opts := model.DefaultPushOptions()
	opts.Confirm = false // the confirmed-commit path has its own test below

	sess, ctx, done := dialSim(t, host, port, dev, d)
	ap := newTestApplier(t, sess, d, "vantage-1-1", opts)
	plan := snippet("interface GigabitEthernet1/0/3", " description pushed by a test")
	if err := ap.Apply(ctx, plan); err != nil {
		t.Fatalf("apply: %v", err)
	}
	res := ap.Result()
	done()

	if res.Sent == 0 {
		t.Error("nothing was recorded as sent")
	}
	if res.Dirty {
		t.Error("a successful push reported the device as holding part of a change")
	}
	if !strings.Contains(res.Transcript, "description pushed by a test") {
		t.Errorf("the transcript does not show the command:\n%s", res.Transcript)
	}

	after := readBack(t, host, port, dev, d)
	ver := Verify(plan, nil, nil, after, d)
	if !ver.Checked || !ver.Matches {
		t.Errorf("verification says %q; the device should hold the change", ver.Verdict())
	}
	if !strings.Contains(after.Text, "description pushed by a test") {
		t.Error("the configuration read back does not contain the pushed line")
	}
}

// THE test. A device that accepts a command and silently does not apply it.
//
// Nothing in the exchange reports a problem: no error, no complaint, the prompt comes
// back. A push that trusts the device's silence calls this a success and the operator
// goes home. Only reading the configuration back catches it, which is why the design
// insists on doing so and why verification is not an option that defaults off.
func TestADeviceThatAcceptsACommandAndIgnoresItIsCaught(t *testing.T) {
	d := planDriver(t, "cisco_iosxe")
	dev := iosSim("sim-push-2", sshsim.Behaviour{
		RequireEnable: true,
		IgnoreConfig:  "description pushed",
	})
	_, host, port := startSim(t, dev, nil)

	opts := model.DefaultPushOptions()
	opts.Confirm = false

	sess, ctx, done := dialSim(t, host, port, dev, d)
	ap := newTestApplier(t, sess, d, "vantage-1-2", opts)
	plan := snippet("interface GigabitEthernet1/0/3", " description pushed by a test")
	err := ap.Apply(ctx, plan)
	done()

	// The device said nothing was wrong, so the apply itself must succeed. That is the
	// point: the failure is invisible at this layer.
	if err != nil {
		t.Fatalf("the device accepted the command, so apply should not fail: %v", err)
	}

	after := readBack(t, host, port, dev, d)
	ver := Verify(plan, nil, nil, after, d)
	if ver.Matches {
		t.Fatal("verification passed on a device that did not apply the change: " +
			"this is the failure the whole read-back design exists to catch")
	}
	if ver.ResidualAdds != 1 {
		t.Errorf("verification reports %d missing lines, expected 1", ver.ResidualAdds)
	}
	if !strings.Contains(ver.Verdict(), "missing") {
		t.Errorf("verdict is %q; it should say a line is missing", ver.Verdict())
	}
}

// A refused command stops the batch. A device that rejects the third of forty lines and
// carries on accepting the rest must not end up reported as a success.
func TestARefusedCommandStopsTheBatch(t *testing.T) {
	d := planDriver(t, "cisco_iosxe")
	dev := iosSim("sim-push-3", sshsim.Behaviour{
		RequireEnable: true,
		RefuseConfig:  "mtu 9216",
	})
	_, host, port := startSim(t, dev, nil)

	opts := model.DefaultPushOptions()
	opts.Confirm = false

	sess, ctx, done := dialSim(t, host, port, dev, d)
	ap := newTestApplier(t, sess, d, "vantage-1-3", opts)
	plan := snippet(
		"interface GigabitEthernet1/0/3",
		" description first",
		" mtu 9216",
		" load-interval 30",
	)
	err := ap.Apply(ctx, plan)
	res := ap.Result()
	done()

	if err == nil {
		t.Fatal("a refused command was not reported")
	}
	if !strings.Contains(err.Error(), "refused") {
		t.Errorf("error is %v; it should say the device refused a command", err)
	}
	// IOS applies a line the moment it is accepted, so this device IS holding part of a
	// change nobody approved -- and the product has to say so, because that is the
	// difference between a problem for tomorrow and a visit tonight.
	if !res.Dirty {
		t.Error("on a platform with no commit, a refusal partway through leaves the " +
			"device holding part of the change, and the result should say so")
	}

	// And the command after the refusal was never sent.
	after := readBack(t, host, port, dev, d)
	if strings.Contains(after.Text, "load-interval 30") {
		t.Error("a command after the refusal was sent; the batch did not stop")
	}
}

// On a platform that stages its changes, a refusal leaves the device untouched. The
// same failure, a different consequence, and the product must not describe them alike.
func TestARefusalOnAStagingPlatformLeavesNothingBehind(t *testing.T) {
	d := planDriver(t, "juniper_junos")
	dev := &sshsim.Device{
		Hostname: "sim-push-junos", Platform: "juniper_junos",
		Username: "svc-vantage", Password: "a-long-enough-password",
		Behaviour: sshsim.Behaviour{RefuseConfig: "ge-0/0/9"},
	}
	_, host, port := startSim(t, dev, nil)

	opts := model.DefaultPushOptions()
	opts.Confirm = false

	sess, ctx, done := dialSim(t, host, port, dev, d)
	ap := newTestApplier(t, sess, d, "vantage-1-4", opts)
	err := ap.Apply(ctx, snippet("set interfaces ge-0/0/9 description test"))
	res := ap.Result()
	done()

	if err == nil {
		t.Fatal("a refused command was not reported")
	}
	if res.Dirty {
		t.Error("Junos commits nothing until the commit, so a refusal must not be " +
			"reported as having left part of a change on the device")
	}
}

// A session that ends as the change is being committed says nothing about whether it was.
func TestACommitWithoutAnAnswerMayHaveHappened(t *testing.T) {
	for _, confirm := range []bool{false, true} {
		for hang, unknown := range map[string]bool{"commit": true, "ge-0/0/9": false} {
			d := planDriver(t, "juniper_junos")
			dev := &sshsim.Device{Hostname: "sim-push-junos", Platform: "juniper_junos",
				Username: "svc-vantage", Password: "a-long-enough-password", Behaviour: sshsim.Behaviour{HangUp: hang}}
			_, host, port := startSim(t, dev, nil)
			opts := model.DefaultPushOptions()
			opts.Confirm = confirm
			sess, ctx, done := dialSim(t, host, port, dev, d)
			ap := newTestApplier(t, sess, d, "vantage-1-4", opts)
			err := ap.Apply(ctx, snippet("set interfaces ge-0/0/9 description test"))
			res := ap.Result()
			done()
			if err == nil || res.Dirty != unknown || res.Unanswered != unknown || res.Armed {
				t.Errorf("confirm %v, cut off at %s: %v, dirty %v, unanswered %v, armed %v", confirm, hang, err, res.Dirty, res.Unanswered, res.Armed)
			}
		}
	}
}

// The confirmed-commit path: a revert timer is armed on the way in, and confirming it
// keeps the change.
func TestAConfirmedChangeIsKept(t *testing.T) {
	d := planDriver(t, "cisco_iosxe")
	dev := iosSim("sim-push-5", sshsim.Behaviour{
		RequireEnable: true,
		RevertAfter:   2 * time.Second,
	})
	_, host, port := startSim(t, dev, nil)

	opts := model.DefaultPushOptions()
	opts.Confirm = true
	opts.ConfirmMinutes = 5

	sess, ctx, done := dialSim(t, host, port, dev, d)
	ap := newTestApplier(t, sess, d, "vantage-1-5", opts)
	if !ap.Confirming() {
		t.Fatal("IOS-XE supports a revert timer and the applier is not arming one")
	}
	if err := ap.Apply(ctx, snippet("snmp-server location confirmed-by-a-test")); err != nil {
		t.Fatalf("apply: %v", err)
	}
	if !ap.Result().Armed {
		t.Fatal("the result does not report a revert timer as armed")
	}
	if !dev.Armed() {
		t.Fatal("the device does not have a revert timer running")
	}
	if err := ap.Confirm(ctx); err != nil {
		t.Fatalf("confirm: %v", err)
	}
	done()

	if dev.Armed() {
		t.Error("the device still has a timer running after being confirmed")
	}
	// Well past the revert window, the change is still there.
	time.Sleep(2500 * time.Millisecond)
	if !strings.Contains(dev.RunningConfig(), "confirmed-by-a-test") {
		t.Error("a confirmed change was reverted anyway")
	}
}

// The property the whole subsystem is arranged around: a change that is NOT confirmed
// is undone by the device itself, without anybody having to reach it.
//
// This is what makes it safe to change an access list on a device you reach through
// that access list, and it is the one guarantee this product can offer that does not
// depend on the product still being able to talk to the equipment.
func TestAnUnconfirmedChangeIsRevertedByTheDevice(t *testing.T) {
	d := planDriver(t, "cisco_iosxe")
	dev := iosSim("sim-push-6", sshsim.Behaviour{
		RequireEnable: true,
		RevertAfter:   1500 * time.Millisecond,
	})
	_, host, port := startSim(t, dev, nil)

	opts := model.DefaultPushOptions()
	opts.Confirm = true
	opts.ConfirmMinutes = 5

	sess, ctx, done := dialSim(t, host, port, dev, d)
	ap := newTestApplier(t, sess, d, "vantage-1-6", opts)
	if err := ap.Apply(ctx, snippet("snmp-server location never-confirmed")); err != nil {
		t.Fatalf("apply: %v", err)
	}
	if !strings.Contains(dev.RunningConfig(), "never-confirmed") {
		t.Fatal("the change was not applied in the first place")
	}
	// Deliberately no Confirm. The collector has, in effect, died here.
	done()

	deadline := time.Now().Add(6 * time.Second)
	for time.Now().Before(deadline) {
		if !strings.Contains(dev.RunningConfig(), "never-confirmed") {
			return // the device put its own configuration back
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("an unconfirmed change was never reverted: the revert timer is the only " +
		"guarantee that survives the collector losing the device, and it did not fire")
}

// Verification over a NEW connection, against a device that stops accepting new
// connections once the change is in.
//
// This is the one that justifies three connections per device. The session that made
// the change still works -- it was established before the change -- so a product that
// reads the configuration back down it sees a perfectly healthy device and reports
// success on equipment nobody can reach again.
func TestVerificationUsesAFreshConnection(t *testing.T) {
	d := planDriver(t, "cisco_iosxe")
	dev := iosSim("sim-push-7", sshsim.Behaviour{
		RequireEnable:   true,
		DropAfterConfig: true,
	})
	_, host, port := startSim(t, dev, nil)

	opts := model.DefaultPushOptions()
	opts.Confirm = false

	sess, ctx, done := dialSim(t, host, port, dev, d)
	ap := newTestApplier(t, sess, d, "vantage-1-7", opts)
	if err := ap.Apply(ctx, snippet("snmp-server location locked-me-out")); err != nil {
		t.Fatalf("apply: %v", err)
	}

	// The old session is still perfectly usable. A product that verified here would
	// report success.
	if reply, err := sess.Run(ctx, d.Config.Running); err != nil || reply == "" {
		t.Fatalf("the session that made the change should still work: %v", err)
	}
	done()

	// A new connection does not get in, which is the truth about this device.
	if _, err := capture(t, host, port, dev, newMemKeys(), d); err == nil {
		t.Fatal("a new connection succeeded against a device that locked itself out; " +
			"the simulator is not reproducing the failure this test is about")
	}
}

// A whole-configuration load, which is what makes a Junos restore exact rather than
// derived: the device ends up holding the text, not the product's reading of it.
func TestAWholeConfigurationLoadReplacesEverything(t *testing.T) {
	d := planDriver(t, "juniper_junos")
	dev := &sshsim.Device{
		Hostname: "sim-push-load", Platform: "juniper_junos",
		Username: "svc-vantage", Password: "a-long-enough-password",
	}
	_, host, port := startSim(t, dev, nil)

	target := strings.Join([]string{
		"version 21.4R3.15;",
		"system {",
		"    host-name sim-push-load;",
		"}",
		"interfaces {",
		"    ge-0/0/0 {",
		"        description \"restored by a test\";",
		"    }",
		"}",
	}, "\n")

	opts := model.DefaultPushOptions()
	opts.Confirm = false

	sess, ctx, done := dialSim(t, host, port, dev, d)
	ap := newTestApplier(t, sess, d, "vantage-1-8", opts)
	plan := Plan{
		Payload: target,
		Display: model.PushPlan{Strategy: drivers.RestoreReplace},
	}
	if err := ap.Apply(ctx, plan); err != nil {
		t.Fatalf("apply: %v", err)
	}
	done()

	got := dev.RunningConfig()
	if !strings.Contains(got, "restored by a test") {
		t.Errorf("the loaded configuration is not on the device:\n%s", got)
	}
	// The point of a replace: what was there before is GONE, not merged with.
	if strings.Contains(got, "uplink to core") {
		t.Error("the previous configuration survived a whole-configuration load, " +
			"which means it merged rather than replaced")
	}
}

// A removal really removes. The negation half of a restore is the half every careless
// implementation leaves out, so it is proved against a real device rather than only in
// the planner's unit tests.
func TestANegationRemovesTheLineFromTheDevice(t *testing.T) {
	d := planDriver(t, "cisco_iosxe")
	dev := iosSim("sim-push-9", sshsim.Behaviour{RequireEnable: true})
	_, host, port := startSim(t, dev, nil)

	before := readBack(t, host, port, dev, d)
	if !strings.Contains(before.Text, "snmp-server community") {
		t.Fatal("the simulated device has no community to remove")
	}

	opts := model.DefaultPushOptions()
	opts.Confirm = false

	sess, ctx, done := dialSim(t, host, port, dev, d)
	ap := newTestApplier(t, sess, d, "vantage-1-9", opts)
	plan := snippet("no snmp-server community public")
	if err := ap.Apply(ctx, plan); err != nil {
		t.Fatalf("apply: %v", err)
	}
	done()

	after := readBack(t, host, port, dev, d)
	if strings.Contains(after.Text, "snmp-server community public") {
		t.Errorf("the community is still there after being negated:\n%s", after.Text)
	}
	ver := Verify(plan, nil, nil, after, d)
	if !ver.Matches {
		t.Errorf("verification of a removal says %q", ver.Verdict())
	}
}

// A transcript must not carry the credentials the session authenticated with. Several
// platforms echo an enable password back, and a transcript is stored in a column people
// read.
func TestTheTranscriptDoesNotCarryTheCredential(t *testing.T) {
	d := planDriver(t, "cisco_iosxe")
	dev := iosSim("sim-push-10", sshsim.Behaviour{RequireEnable: true})
	_, host, port := startSim(t, dev, nil)

	opts := model.DefaultPushOptions()
	opts.Confirm = false

	sess, ctx, done := dialSim(t, host, port, dev, d)
	ap := newTestApplier(t, sess, d, "vantage-1-10", opts)
	// A command carrying the enable password, which the device will echo back.
	if err := ap.Apply(ctx, snippet("snmp-server location "+dev.EnablePassword)); err != nil {
		t.Fatalf("apply: %v", err)
	}
	res := ap.Result()
	done()

	if strings.Contains(res.Transcript, dev.EnablePassword) {
		t.Errorf("the transcript carries the session's enable password:\n%s", res.Transcript)
	}
	if !strings.Contains(res.Transcript, "[redacted]") {
		t.Errorf("the credential was neither carried nor marked as removed:\n%s", res.Transcript)
	}
}

// An unverified result and a verified-clean one must never render alike. "We did not
// look" and "we looked and found nothing" are the two answers a change record must keep
// apart.
func TestUnverifiedIsNotTheSameAsClean(t *testing.T) {
	clean := model.PushVerification{Checked: true, Matches: true}
	never := Unverified("verification was turned off for this job")

	if never.Checked {
		t.Error("an unverified result reports itself as checked")
	}
	if never.Matches {
		t.Error("an unverified result claims a match")
	}
	if clean.Verdict() == never.Verdict() {
		t.Errorf("both render as %q", clean.Verdict())
	}
	if !strings.Contains(never.Verdict(), "turned off") {
		t.Errorf("an unverified result does not say why: %q", never.Verdict())
	}
}

func newTestApplier(t *testing.T, sess *Session, d *drivers.Driver, name string, opts model.PushOptions) *Applier {
	t.Helper()
	ap, err := NewApplier(sess, d, name, opts, nil)
	if err != nil {
		t.Fatal(err)
	}
	return ap
}
