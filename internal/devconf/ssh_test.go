package devconf

import (
	"context"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/pratapdalai/vantage-nms/internal/drivers"
	"github.com/pratapdalai/vantage-nms/internal/sshsim"
	"github.com/pratapdalai/vantage-nms/internal/vault"
)

// These run against a real SSH server on a real socket. The configuration-backup path
// is almost entirely about equipment behaving badly -- paging, echoing, refusing an
// unprivileged read, rewriting a timestamp on every capture -- and a mock behaves the
// way whoever wrote the collector expected it to, which is the one way it will never
// fail in production.

type memKeys struct {
	mu   sync.Mutex
	keys map[int64]string
}

func newMemKeys() *memKeys { return &memKeys{keys: map[int64]string{}} }

func (m *memKeys) Lookup(_ context.Context, id int64) (string, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	fp, ok := m.keys[id]
	return fp, ok, nil
}

func (m *memKeys) Record(_ context.Context, id int64, fp, _ string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.keys[id] = fp
	return nil
}

func startSim(t *testing.T, dev *sshsim.Device, key ssh.Signer) (*sshsim.Server, string, int) {
	t.Helper()
	srv, err := sshsim.Listen("127.0.0.1:0", dev, key)
	if err != nil {
		t.Fatalf("start the simulated device: %v", err)
	}
	t.Cleanup(srv.Close)
	host, portS, _ := net.SplitHostPort(srv.Addr().String())
	port, _ := strconv.Atoi(portS)
	return srv, host, port
}

func testOpts(port int) SSHOptions {
	o := DefaultSSHOptions()
	o.Port = port
	o.ConnectTimeout = 10 * time.Second
	o.CommandTimeout = 30 * time.Second
	o.IdleTimeout = 400 * time.Millisecond
	return o
}

func iosSim(hostname string, b sshsim.Behaviour) *sshsim.Device {
	return &sshsim.Device{
		Hostname: hostname, Platform: "cisco_iosxe",
		Username: "svc-vantage", Password: "a-long-enough-password",
		EnablePassword: "an-enable-password",
		Behaviour:      b,
	}
}

func capture(t *testing.T, host string, port int, dev *sshsim.Device,
	keys HostKeys, d *drivers.Driver) (Prepared, error) {

	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	sec := vault.Secret{Password: dev.Password, EnablePassword: dev.EnablePassword}
	sess, err := Dial(ctx, host, dev.Username, sec, 1, keys, testOpts(port))
	if err != nil {
		return Prepared{}, err
	}
	defer sess.Close()

	for _, c := range d.Config.Setup {
		sess.RunSetup(ctx, c)
	}
	if err := sess.Enable(ctx, sec.EnablePassword); err != nil {
		return Prepared{}, err
	}
	raw, err := sess.Run(ctx, d.Config.Running)
	if err != nil {
		return Prepared{}, err
	}
	return Prepare(raw, d, newTestRedactor())
}

func TestAConfigurationIsCapturedOverRealSSH(t *testing.T) {
	d := iosDriver(t)
	dev := iosSim("sim-sw-1", sshsim.Behaviour{RequireEnable: true})
	_, host, port := startSim(t, dev, nil)

	p, err := capture(t, host, port, dev, newMemKeys(), d)
	if err != nil {
		t.Fatalf("capture: %v", err)
	}

	for _, want := range []string{"hostname sim-sw-1", "interface GigabitEthernet1/0/1", "end"} {
		if !strings.Contains(p.Text, want) {
			t.Errorf("the captured configuration has no %q", want)
		}
	}
	// The command the collector typed and the prompt the device printed are session
	// artefacts. Stored, they become the first and last lines of the configuration, and
	// the prompt would make a hostname change look like a configuration change on a
	// device whose configuration had not changed.
	if strings.Contains(p.Text, "show running-config") {
		t.Error("the echoed command was stored as configuration")
	}
	if strings.Contains(p.Text, "sim-sw-1#") {
		t.Error("the prompt was stored as configuration")
	}
	if p.Secrets == 0 {
		t.Error("nothing was masked in a configuration that carries an enable secret")
	}
	for _, leaked := range []string{"$9$aBcDeFgHiJkLmNoPqRsTuV", "02050D480809", "s3cr3tRW"} {
		if strings.Contains(p.Text, leaked) {
			t.Errorf("%q reached the stored configuration", leaked)
		}
	}
}

func TestTwoCapturesOfAnUnchangedDeviceAgreeOverTheWire(t *testing.T) {
	// The simulator advances its byte count, its change stamp and its NTP drift on
	// every read, exactly as the real platform does. Without normalisation this device
	// reports a configuration change every time it is looked at.
	d := iosDriver(t)
	dev := iosSim("sim-sw-2", sshsim.Behaviour{RequireEnable: true})
	_, host, port := startSim(t, dev, nil)
	keys := newMemKeys()

	first, err := capture(t, host, port, dev, keys, d)
	if err != nil {
		t.Fatalf("first capture: %v", err)
	}
	second, err := capture(t, host, port, dev, keys, d)
	if err != nil {
		t.Fatalf("second capture: %v", err)
	}

	if first.Hash != second.Hash {
		lines, _ := Diff(first.Lines, second.Lines)
		for _, l := range lines {
			if l.Op != "=" {
				t.Logf("  %s %s", l.Op, l.Text)
			}
		}
		t.Fatal("an unchanged device reported a change between two captures")
	}
	if first.Volatile < 3 {
		t.Errorf("only %d volatile lines were stripped; the device writes more than that",
			first.Volatile)
	}
}

func TestARealChangeIsSeenOverTheWire(t *testing.T) {
	d := iosDriver(t)
	dev := iosSim("sim-sw-3", sshsim.Behaviour{RequireEnable: true})
	_, host, port := startSim(t, dev, nil)
	keys := newMemKeys()

	before, err := capture(t, host, port, dev, keys, d)
	if err != nil {
		t.Fatalf("capture: %v", err)
	}
	dev.EditLine(" description access port 7", " description uplink to dist-2")

	after, err := capture(t, host, port, dev, keys, d)
	if err != nil {
		t.Fatalf("capture: %v", err)
	}
	if before.Hash == after.Hash {
		t.Fatal("a changed description was not detected")
	}

	lines, _ := Diff(before.Lines, after.Lines)
	add, rem := CountChanges(lines)
	if add != 1 || rem != 1 {
		t.Errorf("one edited line produced %d added and %d removed", add, rem)
	}
	hunks, _ := Hunks(lines, before.Lines)
	if len(hunks) != 1 {
		t.Fatalf("expected one hunk, got %d", len(hunks))
	}
	if hunks[0].Section != "interface GigabitEthernet1/0/7" {
		t.Errorf("the change was reported against %q", hunks[0].Section)
	}
}

func TestADevicePagingItsOutputStillYieldsACleanConfiguration(t *testing.T) {
	// "terminal length 0" is sent first, and this device ignores it -- which some do,
	// and which every terminal server in front of one does.
	d := iosDriver(t)
	plain := iosSim("sim-sw-4", sshsim.Behaviour{RequireEnable: true})
	paged := iosSim("sim-sw-4", sshsim.Behaviour{RequireEnable: true, Pager: true})

	_, h1, p1 := startSim(t, plain, nil)
	_, h2, p2 := startSim(t, paged, nil)

	a, err := capture(t, h1, p1, plain, newMemKeys(), d)
	if err != nil {
		t.Fatalf("plain: %v", err)
	}
	b, err := capture(t, h2, p2, paged, newMemKeys(), d)
	if err != nil {
		t.Fatalf("paged: %v", err)
	}

	if strings.Contains(b.Text, "More") || strings.Contains(b.Text, "\x08") {
		t.Error("pager artefacts reached the stored configuration")
	}
	if a.Hash != b.Hash {
		lines, _ := Diff(a.Lines, b.Lines)
		for _, l := range lines {
			if l.Op != "=" {
				t.Logf("  %s %q", l.Op, l.Text)
			}
		}
		t.Error("the same configuration read through a pager hashed differently, so every pager quirk is a false change")
	}
}

func TestADeviceThatGoesSilentDoesNotHoldTheWorker(t *testing.T) {
	// It completes the TCP connection, completes the handshake, and then says nothing.
	// Without a per-phase deadline the worker waits for a prompt that is never coming,
	// and a handful of these stop the whole estate being backed up.
	dev := iosSim("sim-sw-silent", sshsim.Behaviour{Silent: true})
	_, host, port := startSim(t, dev, nil)

	opts := testOpts(port)
	opts.IdleTimeout = 200 * time.Millisecond

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	started := time.Now()
	_, err := Dial(ctx, host, dev.Username,
		vault.Secret{Password: dev.Password}, 1, newMemKeys(), opts)
	elapsed := time.Since(started)

	if err == nil {
		t.Fatal("a silent device produced a usable session")
	}
	if elapsed > 25*time.Second {
		t.Errorf("gave up after %s; the deadline is not bounding the read", elapsed)
	}
}

func TestAnUnprivilegedReadIsReportedAsARefusalNotAsAnEmptyConfiguration(t *testing.T) {
	// A device whose account lacks privilege answers with an error. Stored as a
	// version, that becomes a diff claiming the entire configuration was deleted.
	d := iosDriver(t)
	dev := iosSim("sim-sw-5", sshsim.Behaviour{RefuseRunning: true})
	_, host, port := startSim(t, dev, nil)

	_, err := capture(t, host, port, dev, newMemKeys(), d)
	if err == nil {
		t.Fatal("a device error was accepted as a configuration")
	}
	if !strings.Contains(err.Error(), "refused") {
		t.Errorf("error = %v, want it to name the refusal", err)
	}
}

func TestAChangedHostKeyIsRefusedRatherThanTrusted(t *testing.T) {
	// A changed host key is either a device that was replaced or something sitting
	// between the collector and it, collecting the credential to every device in the
	// estate. The product cannot tell those apart, and only one of them is safe to
	// assume -- so it refuses and says so.
	d := iosDriver(t)
	dev := iosSim("sim-sw-6", sshsim.Behaviour{RequireEnable: true})
	keys := newMemKeys()

	key1, err := sshsim.NewHostKey()
	if err != nil {
		t.Fatal(err)
	}
	srv, host, port := startSim(t, dev, key1)
	if _, err := capture(t, host, port, dev, keys, d); err != nil {
		t.Fatalf("first capture: %v", err)
	}
	recorded, known, _ := keys.Lookup(context.Background(), 1)
	if !known || recorded != srv.Fingerprint() {
		t.Fatalf("the host key was not recorded on first contact")
	}
	srv.Close()

	// The device comes back with a different key, on the same address.
	key2, err := sshsim.NewHostKey()
	if err != nil {
		t.Fatal(err)
	}
	replaced := &sshsim.Device{
		Hostname: dev.Hostname, Platform: dev.Platform,
		Username: dev.Username, Password: dev.Password,
		EnablePassword: dev.EnablePassword,
	}
	srv2, err := sshsim.Listen(net.JoinHostPort(host, strconv.Itoa(port)), replaced, key2)
	if err != nil {
		t.Skipf("could not rebind %s:%d: %v", host, port, err)
	}
	defer srv2.Close()

	_, err = capture(t, host, port, replaced, keys, d)
	if err == nil {
		t.Fatal("a device presenting a different host key was trusted")
	}
	if !strings.Contains(err.Error(), "host key has changed") {
		t.Errorf("error = %v, want it to name the host key", err)
	}
	// And the recorded key is untouched: refusing must not overwrite the evidence.
	if after, _, _ := keys.Lookup(context.Background(), 1); after != recorded {
		t.Error("the refused key replaced the recorded one")
	}
}

func TestAFirstContactIsRefusedUnderAStrictPolicy(t *testing.T) {
	d := iosDriver(t)
	dev := iosSim("sim-sw-7", sshsim.Behaviour{})
	_, host, port := startSim(t, dev, nil)

	opts := testOpts(port)
	opts.HostKeyPolicy = HostKeyStrict

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	_, err := Dial(ctx, host, dev.Username,
		vault.Secret{Password: dev.Password}, 1, newMemKeys(), opts)
	if err == nil {
		t.Fatal("strict policy accepted an unknown host key")
	}
	_ = d
}

func TestABadCredentialFailsWithoutPrintingIt(t *testing.T) {
	dev := iosSim("sim-sw-8", sshsim.Behaviour{})
	_, host, port := startSim(t, dev, nil)

	const wrong = "this-is-the-wrong-password"
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	_, err := Dial(ctx, host, dev.Username, vault.Secret{Password: wrong}, 1, newMemKeys(), testOpts(port))
	if err == nil {
		t.Fatal("the wrong password authenticated")
	}
	// Everything in this subsystem touches a credential, so no error leaves it without
	// passing through SafeError. An SSH library that names the password it tried would
	// otherwise write it into a column the whole read-only audience can read.
	if got := SafeError(err, wrong); strings.Contains(got, wrong) {
		t.Errorf("the password survived into the stored error: %q", got)
	}
}

func TestADeviceWithNoCredentialIsSkippedNotFailed(t *testing.T) {
	// Two hundred devices with no SSH credential is a setup problem. Reported as two
	// hundred failures it buries the three devices that are actually broken.
	_, err := Dial(context.Background(), "127.0.0.1", "admin", vault.Secret{}, 1, newMemKeys(), testOpts(22))
	if err != ErrNoCredential {
		t.Errorf("error = %v, want ErrNoCredential", err)
	}
}

func TestEveryPlatformCanBeCapturedAndCleanedTwice(t *testing.T) {
	// Each dialect writes its own volatile headers. A driver whose patterns do not
	// match them turns every device of that make into a device that changes constantly,
	// and this is the only place that is checked against the platform's real output.
	reg, err := drivers.Load("")
	if err != nil {
		t.Fatal(err)
	}
	for _, platform := range []string{
		"cisco_iosxe", "cisco_ios", "cisco_nxos", "arista_eos",
		"juniper_junos", "fortinet_fortios",
	} {
		t.Run(platform, func(t *testing.T) {
			d := reg.Get(platform)
			if d == nil {
				t.Fatalf("%s is missing", platform)
			}
			dev := &sshsim.Device{
				Hostname: "sim-" + platform, Platform: platform,
				Username: "svc", Password: "a-long-enough-password",
			}
			_, host, port := startSim(t, dev, nil)
			keys := newMemKeys()

			a, err := capture(t, host, port, dev, keys, d)
			if err != nil {
				t.Fatalf("first capture: %v", err)
			}
			b, err := capture(t, host, port, dev, keys, d)
			if err != nil {
				t.Fatalf("second capture: %v", err)
			}
			if a.Hash != b.Hash {
				lines, _ := Diff(a.Lines, b.Lines)
				for _, l := range lines {
					if l.Op != "=" {
						t.Logf("  %s %q", l.Op, l.Text)
					}
				}
				t.Error("two captures of an unchanged device differ")
			}
			if a.Secrets == 0 {
				t.Error("nothing was masked in a configuration that carries credentials")
			}
		})
	}
}
