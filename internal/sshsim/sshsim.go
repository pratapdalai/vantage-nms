// Package sshsim runs simulated network-device CLIs over real SSH.
//
// It exists for the same reason internal/snmpsim does: the configuration-backup path
// is almost entirely about how real equipment behaves badly -- it pages its output, it
// echoes the command back, it answers an unprivileged "show running-config" with an
// error, it rewrites a timestamp into the configuration every time you read it -- and
// none of that can be verified against a mock, because a mock behaves the way the
// person who wrote the collector expected.
//
// So these are real SSH servers on real sockets, with real host keys, speaking the
// quirks on purpose. The collector does not know the difference.
package sshsim

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

// Behaviour makes a device misbehave in a specific, named way, so a harness can prove
// the collector copes rather than hoping it does.
type Behaviour struct {
	// Pager leaves the pager on even after "terminal length 0", so the output arrives
	// interrupted by "--More--" and the erase sequence that follows it.
	Pager bool
	// Silent accepts the connection and then never answers anything. The failure a
	// per-phase deadline exists for: without one, a worker waits for a prompt that is
	// never coming.
	Silent bool
	// RefuseRunning answers the running-config command with an authorisation error, as
	// a device does when the account is not privileged enough.
	RefuseRunning bool
	// NoStartup answers the startup-config command with an error, as a device that has
	// never been saved does.
	NoStartup bool
	// RequireEnable starts in unprivileged mode and refuses to show a configuration
	// until "enable" succeeds.
	RequireEnable bool
	// SlowBytes throttles output, to exercise a capture that takes a while.
	SlowBytes time.Duration

	// --- Writing to the device ------------------------------------------------

	// RefuseConfig makes the device reject any configuration line containing this
	// text, in the way a real one does: an error on the same stream, and then it
	// carries on accepting the next command. A pusher that is not reading those
	// replies will send the rest of the batch and report success.
	RefuseConfig string

	// IgnoreConfig makes the device ACCEPT a configuration line containing this text
	// and then not apply it. No error, no complaint, and the configuration afterwards
	// simply does not have it in.
	//
	// This is the most important behaviour in the file. It is what real equipment does
	// when a line is accepted by the parser and dropped by the subsystem behind it, and
	// it is the exact failure that a push which trusts the device's silence reports as
	// a success. Nothing but reading the configuration back catches it.
	IgnoreConfig string

	// DropAfterConfig stops accepting NEW connections once a configuration change has
	// been made, while leaving the session that made it working. That is precisely
	// what an access list applied to the VTY lines does, and a product that verifies
	// down the connection it already has will report such a device as a success.
	DropAfterConfig bool

	// RevertAfter is how long an armed change survives without a confirmation before
	// the device puts its own configuration back. Standing in for the revert timer,
	// at a length a test can wait for; zero means the device does not revert at all.
	RevertAfter time.Duration

	// NoSave makes "write memory" fail, so that a verified change which cannot be
	// persisted is distinguishable from one that applied cleanly.
	NoSave bool
}

// Device is one simulated CLI.
type Device struct {
	Hostname string
	// Platform selects the dialect: cisco_iosxe, cisco_nxos, arista_eos,
	// juniper_junos, fortinet_fortios.
	Platform string

	Username       string
	Password       string
	EnablePassword string

	Behaviour Behaviour

	// Running and Startup override the generated configurations. Left empty, a
	// plausible one is generated for the platform, including the volatile lines the
	// real platform writes.
	Running string
	Startup string

	mu      sync.Mutex
	running string
	startup string
	// reads counts how many times the running configuration has been read, which is
	// what drives the volatile fields: a device that returns a byte-identical
	// configuration on every read would make the whole normalisation layer look
	// correct when it is not being exercised at all.
	reads int

	// --- Write state ------------------------------------------------------------

	// armed holds the configuration to go back to if nothing confirms in time, and the
	// timer that will do it. A real revert timer lives on the device, so this one does
	// too: the harness proves the behaviour by waiting rather than by being told.
	armed      string
	armedTimer *time.Timer
	// changed records that a configuration change has been made, which is what
	// DropAfterConfig keys off.
	changed bool
	// applied counts configuration lines the device accepted AND applied, so a test
	// can tell "it took the command" from "it did the thing".
	applied int
}

// Server serves one device on one address.
type Server struct {
	dev      *Device
	cfg      *ssh.ServerConfig
	ln       net.Listener
	hostKey  ssh.Signer
	closed   chan struct{}
	closeOne sync.Once
}

// NewHostKey generates a fresh ed25519 host key.
func NewHostKey() (ssh.Signer, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return ssh.NewSignerFromKey(priv)
}

// Listen starts a server for dev on addr. Passing a host key lets a harness restart a
// device with a DIFFERENT key, which is how the host-key-change refusal is proved.
func Listen(addr string, dev *Device, hostKey ssh.Signer) (*Server, error) {
	if hostKey == nil {
		var err error
		if hostKey, err = NewHostKey(); err != nil {
			return nil, err
		}
	}
	if dev.Username == "" {
		dev.Username = "admin"
	}
	dev.render()

	cfg := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if c.User() == dev.Username && string(pass) == dev.Password {
				return nil, nil
			}
			return nil, fmt.Errorf("authentication failed")
		},
		KeyboardInteractiveCallback: func(c ssh.ConnMetadata, chal ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
			answers, err := chal("", "", []string{"Password: "}, []bool{false})
			if err != nil {
				return nil, err
			}
			if c.User() == dev.Username && len(answers) == 1 && answers[0] == dev.Password {
				return nil, nil
			}
			return nil, fmt.Errorf("authentication failed")
		},
		ServerVersion: "SSH-2.0-VantageSim",
	}
	cfg.AddHostKey(hostKey)

	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	s := &Server{dev: dev, cfg: cfg, ln: ln, hostKey: hostKey, closed: make(chan struct{})}
	go s.accept()
	return s, nil
}

// Addr is the address being served.
func (s *Server) Addr() net.Addr { return s.ln.Addr() }

// HostKey is the signer in use, so a harness can restart a device with the same key or
// deliberately with a different one.
func (s *Server) HostKey() ssh.Signer { return s.hostKey }

// Fingerprint is the SHA256 fingerprint the collector will record.
func (s *Server) Fingerprint() string { return ssh.FingerprintSHA256(s.hostKey.PublicKey()) }

// Close stops the server.
func (s *Server) Close() {
	s.closeOne.Do(func() {
		close(s.closed)
		_ = s.ln.Close()
	})
}

func (s *Server) accept() {
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			select {
			case <-s.closed:
				return
			default:
			}
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		go s.serve(conn)
	}
}

func (s *Server) serve(nc net.Conn) {
	defer func() { _ = nc.Close() }()
	_ = nc.SetDeadline(time.Now().Add(10 * time.Minute))

	// The device that locked everybody out. The session that made the change still
	// works -- it was established before the change -- and every NEW connection is
	// refused, which is exactly what an access list on the VTY lines does. A product
	// that verifies down the connection it already has sees nothing wrong here.
	if s.dev.Behaviour.DropAfterConfig && s.dev.hasChanged() {
		return
	}

	sc, chans, reqs, err := ssh.NewServerConn(nc, s.cfg)
	if err != nil {
		return
	}
	defer func() { _ = sc.Close() }()
	go ssh.DiscardRequests(reqs)

	for nch := range chans {
		if nch.ChannelType() != "session" {
			_ = nch.Reject(ssh.UnknownChannelType, "only session channels")
			continue
		}
		ch, chReqs, err := nch.Accept()
		if err != nil {
			return
		}
		go func() {
			for r := range chReqs {
				switch r.Type {
				case "pty-req", "shell", "env", "window-change":
					if r.WantReply {
						_ = r.Reply(true, nil)
					}
				default:
					if r.WantReply {
						_ = r.Reply(false, nil)
					}
				}
			}
		}()
		s.session(ch)
	}
}

// session is the CLI loop.
func (s *Server) session(ch ssh.Channel) {
	defer func() { _ = ch.Close() }()

	if s.dev.Behaviour.Silent {
		// Accept everything and say nothing, until the collector gives up. This is the
		// device that wedges a worker on every tool that has no per-phase deadline.
		<-s.closed
		return
	}

	d := s.dev
	priv := !d.Behaviour.RequireEnable
	prompt := func() string {
		if priv {
			return d.promptBase() + "#"
		}
		return d.promptBase() + ">"
	}

	s.write(ch, d.banner()+"\r\n"+prompt())

	buf := make([]byte, 4096)
	var line strings.Builder
	awaitingEnablePw := false

	// Configuration mode. inConfig is the mode itself; section is the block subsequent
	// lines land in -- "interface GigabitEthernet1/0/3" -- because a device applies
	// " description x" to whatever block it is currently in and not to the top level,
	// and a pusher that forgets to enter the block would otherwise appear to work.
	inConfig, loading := false, false
	section := ""
	sessionName := ""
	var loaded strings.Builder

	cfgPrompt := func() string {
		if loading {
			return ""
		}
		if inConfig {
			if section != "" {
				return d.promptBase() + "(config-if)#"
			}
			return d.promptBase() + "(config)#"
		}
		return prompt()
	}

	for {
		n, err := ch.Read(buf)
		if err != nil {
			return
		}
		for _, b := range buf[:n] {
			// Ctrl-D ends a terminal load on Junos, and it arrives with no newline
			// after it -- which is why it cannot be handled as just another command.
			if b == 0x04 && loading {
				loading = false
				applied, bad := d.loadOverride(loaded.String())
				loaded.Reset()
				if bad != "" {
					s.write(ch, bad+"\r\n")
				} else {
					s.write(ch, fmt.Sprintf("load complete (%d lines)\r\n", applied))
				}
				s.write(ch, cfgPrompt())
				continue
			}
			if b != '\n' && b != '\r' {
				line.WriteByte(b)
				continue
			}
			cmd := strings.TrimSpace(line.String())
			line.Reset()

			if loading {
				// Inside "load override terminal": every line is configuration, not a
				// command, and the device says nothing back.
				loaded.WriteString(cmd + "\n")
				continue
			}

			if inConfig {
				s.write(ch, cmd+"\r\n")
				done, newSection, reply := s.configLine(ch, cmd, section, sessionName)
				section = newSection
				if reply != "" {
					s.write(ch, reply+"\r\n")
				}
				if done {
					inConfig, section = false, ""
					// Leaving configuration mode with no timer running discards the
					// snapshot taken on the way in: there is nothing pending to go back
					// to, and a device that kept one would answer a later "rollback"
					// by undoing a change nobody armed.
					d.dropSnapshot()
					s.write(ch, prompt())
					continue
				}
				if strings.EqualFold(cmd, "load override terminal") {
					loading = true
					s.write(ch, "[Type ^D at a new line to end input]\r\n")
					continue
				}
				s.write(ch, cfgPrompt())
				continue
			}

			// Real equipment echoes the command back. The collector has to strip it, and
			// it cannot be verified doing so against a simulator that does not.
			s.write(ch, cmd+"\r\n")

			if awaitingEnablePw {
				awaitingEnablePw = false
				if cmd == d.EnablePassword {
					priv = true
				} else {
					s.write(ch, "% Access denied\r\n")
				}
				s.write(ch, prompt())
				continue
			}

			switch {
			case cmd == "":
				s.write(ch, prompt())
			case cmd == "exit" || cmd == "quit" || cmd == "logout":
				return
			case cmd == "enable":
				if d.EnablePassword == "" {
					priv = true
					s.write(ch, prompt())
					continue
				}
				awaitingEnablePw = true
				s.write(ch, "Password: ")
			case d.isPagerCommand(cmd):
				s.write(ch, prompt())
			case d.isRunningCommand(cmd):
				if !priv {
					s.write(ch, "% Authorization failed\r\n"+prompt())
					continue
				}
				if d.Behaviour.RefuseRunning {
					s.write(ch, "% Invalid input detected at '^' marker.\r\n"+prompt())
					continue
				}
				s.writeConfig(ch, d.readRunning())
				s.write(ch, prompt())
			case d.isStartupCommand(cmd):
				if d.Behaviour.NoStartup {
					s.write(ch, "% No such file or directory\r\n"+prompt())
					continue
				}
				if !priv {
					s.write(ch, "% Authorization failed\r\n"+prompt())
					continue
				}
				s.writeConfig(ch, d.readStartup())
				s.write(ch, prompt())
			case d.isConfigEnter(cmd):
				if !priv {
					s.write(ch, "% Authorization failed\r\n"+prompt())
					continue
				}
				inConfig, section = true, ""
				sessionName = sessionOf(cmd)
				// The snapshot of what the device goes back to is taken on the way IN,
				// before a single line has been applied, and that is the whole point of
				// taking it here.
				//
				// IOS-XE arms as it enters ("configure terminal revert timer 5"), so
				// for it the snapshot and the clock start together. EOS opens a named
				// session first and starts the clock later with "commit timer", by
				// which time the lines have already been typed -- so a snapshot taken
				// at that moment is a snapshot of the CHANGED configuration, and the
				// device "reverts" to the change. Taking it at entry either way makes
				// the simulator revert to what a real device reverts to.
				d.snapshot()
				if mins := revertMinutes(cmd); mins > 0 {
					d.arm(s.dev.Behaviour.RevertAfter, mins)
					s.write(ch, fmt.Sprintf(
						"Rollback Confirmed Change: backup configuration saved, timer %d minutes\r\n", mins))
				}
				s.write(ch, "Enter configuration commands, one per line.\r\n")
				s.write(ch, cfgPrompt())
			case d.isConfirm(cmd):
				if !d.confirm() {
					s.write(ch, "% No rollback confirmed change pending\r\n")
				}
				s.write(ch, prompt())
			case d.isRevertNow(cmd):
				d.revertNow()
				s.write(ch, prompt())
			case d.isSaveCommand(cmd):
				if d.Behaviour.NoSave {
					s.write(ch, "%% Error opening nvram:/startup-config (Device or resource busy)\r\n")
					s.write(ch, prompt())
					continue
				}
				d.Save()
				s.write(ch, "Building configuration...\r\n[OK]\r\n"+prompt())
			default:
				s.write(ch, "% Invalid input detected at '^' marker.\r\n"+prompt())
			}
		}
	}
}

// configLine handles one line typed in configuration mode.
//
// Returns whether configuration mode has been left, the block subsequent lines belong
// to, and anything the device wants to say -- which for a refusal is an error on the
// same stream it says everything else on, because that is what the equipment does and
// coping with it is the thing being tested.
func (s *Server) configLine(ch ssh.Channel, cmd, section, sessionName string) (done bool, newSection, reply string) {
	d := s.dev
	lower := strings.ToLower(cmd)

	switch {
	case cmd == "":
		return false, section, ""
	case lower == "end":
		return true, "", ""
	case lower == "exit" || lower == "quit":
		if section != "" {
			return false, "", "" // leaving the block, not configuration mode
		}
		return true, "", ""
	case lower == "load override terminal":
		return false, section, ""
	case strings.HasPrefix(lower, "commit"):
		// Junos: the change does nothing until this, and "commit confirmed N" both
		// applies it and starts the clock.
		if mins := revertMinutes(cmd); mins > 0 || strings.Contains(lower, "confirmed") {
			if mins == 0 {
				mins = 10
			}
			d.arm(d.Behaviour.RevertAfter, mins)
			return false, section, fmt.Sprintf("commit confirmed will be automatically rolled back in %d minutes unless confirmed", mins)
		}
		if strings.HasPrefix(lower, "commit timer") {
			d.arm(d.Behaviour.RevertAfter, 5)
			return false, section, "commit timer started"
		}
		// A plain commit confirms whatever was armed.
		d.confirm()
		return false, section, "commit complete"
	case strings.HasPrefix(lower, "rollback"):
		d.revertNow()
		return false, section, "load complete"
	}

	// A refusal. Said on the same stream and followed by the device carrying on, which
	// is the behaviour a pusher has to notice rather than the behaviour it would like.
	if d.Behaviour.RefuseConfig != "" && strings.Contains(cmd, d.Behaviour.RefuseConfig) {
		return false, section, d.errorText()
	}
	// Accepted and silently not applied. The failure nothing but a read-back catches.
	if d.Behaviour.IgnoreConfig != "" && strings.Contains(cmd, d.Behaviour.IgnoreConfig) {
		return false, sectionAfter(cmd, section), ""
	}

	d.applyConfigLine(cmd, section)
	return false, sectionAfter(cmd, section), ""
}

// errorText is how THIS platform says no.
//
// Not one wording for all of them, which is what this returned at first and which made
// a Junos device refuse a command in Cisco's words -- so the collector, matching
// Junos's declared markers, saw a refusal it had no pattern for and read the push as a
// success. The simulator has to be wrong in the platform's own idiom or it is testing
// nothing.
func (d *Device) errorText() string {
	switch d.Platform {
	case "juniper_junos":
		return "error: syntax error"
	case "fortinet_fortios":
		return "Command fail. Return code -1"
	case "cisco_nxos":
		return "ERROR: Invalid command"
	default:
		return "% Invalid input detected at '^' marker."
	}
}

// sectionAfter works out which block the NEXT line belongs to.
func sectionAfter(cmd, section string) string {
	if isIndented(cmd) {
		return section
	}
	if isSectionOpener(cmd) {
		return strings.TrimSpace(cmd)
	}
	if strings.HasPrefix(strings.ToLower(cmd), "no ") {
		return section
	}
	return ""
}

func isSectionOpener(cmd string) bool {
	l := strings.ToLower(strings.TrimSpace(cmd))
	for _, p := range []string{"interface ", "router ", "line ", "vlan ", "class-map ",
		"policy-map ", "vrf ", "ip access-list ", "tacacs server ", "crypto "} {
		if strings.HasPrefix(l, p) {
			return true
		}
	}
	return false
}

func isIndented(s string) bool { return s != "" && (s[0] == ' ' || s[0] == '\t') }

// addTopLevel adds lines at the end of a configuration, which on the platforms that close
// one with "end" is the line before it. Nothing after that line is configuration.
func addTopLevel(lines []string, add ...string) []string {
	at := len(lines)
	for at > 0 && strings.TrimSpace(lines[at-1]) == "" {
		at--
	}
	if at == 0 || strings.TrimSpace(lines[at-1]) != "end" {
		return append(lines, add...)
	}
	at--
	out := append([]string{}, lines[:at]...)
	out = append(out, add...)
	return append(out, lines[at:]...)
}

// applyConfigLine edits the running configuration the way a device would.
func (d *Device) applyConfigLine(cmd, section string) {
	d.mu.Lock()
	defer d.mu.Unlock()

	lines := strings.Split(d.running, "\n")
	trimmed := strings.TrimSpace(cmd)

	if strings.HasPrefix(strings.ToLower(trimmed), "no ") {
		subject := strings.TrimSpace(trimmed[3:])
		lines = removeFrom(lines, subject, section)
		d.running = strings.Join(lines, "\n")
		d.Running = d.running
		d.changed = true
		d.applied++
		return
	}

	if section == "" && isSectionOpener(trimmed) {
		// Opening a block that may not exist yet. A device creates it; so does this.
		if indexOfLine(lines, trimmed) < 0 {
			lines = addTopLevel(lines, trimmed)
			d.running = strings.Join(lines, "\n")
			d.Running = d.running
			d.changed = true
		}
		return
	}

	want := trimmed
	if section != "" {
		want = " " + trimmed
	}
	if section == "" {
		if indexOfLine(lines, want) < 0 {
			lines = addTopLevel(lines, want)
		}
	} else {
		at := indexOfLine(lines, section)
		if at < 0 {
			lines = addTopLevel(lines, section, want)
		} else {
			end := blockEnd(lines, at)
			if indexWithin(lines, at+1, end, want) < 0 {
				lines = append(lines[:end], append([]string{want}, lines[end:]...)...)
			}
		}
	}
	d.running = strings.Join(lines, "\n")
	d.Running = d.running
	d.changed = true
	d.applied++
}

// loadOverride replaces the whole configuration, which is what the platforms that have
// a real whole-configuration load actually do -- and the reason a restore on them is
// exact rather than derived.
func (d *Device) loadOverride(body string) (int, string) {
	if d.Behaviour.RefuseConfig != "" && strings.Contains(body, d.Behaviour.RefuseConfig) {
		return 0, "error: syntax error"
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	body = strings.TrimRight(body, "\n")
	d.running = body
	d.Running = body
	d.changed = true
	n := len(strings.Split(body, "\n"))
	d.applied += n
	return n, ""
}

// snapshot records what the device would go back to, taken when configuration mode is
// entered. Kept separate from arm because the two happen at different moments on
// different platforms; see the call site.
func (d *Device) snapshot() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.armedTimer == nil {
		d.armed = d.running
	}
}

// dropSnapshot forgets the entry snapshot, unless a timer is relying on it.
func (d *Device) dropSnapshot() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.armedTimer == nil {
		d.armed = ""
	}
}

// arm starts the revert clock over the snapshot already taken. It does not take one
// itself: by the time a platform like EOS or Junos arms, the lines have been typed, and
// snapshotting then would make the device revert to the change.
func (d *Device) arm(after time.Duration, minutes int) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.armedTimer != nil {
		d.armedTimer.Stop()
	}
	if d.armed == "" {
		d.armed = d.running
	}
	if after <= 0 {
		// No timer: the snapshot is kept so that a confirmation has something to
		// discard, but the device never reverts on its own.
		d.armedTimer = nil
		return
	}
	d.armedTimer = time.AfterFunc(after, func() { d.revertNow() })
}

// confirm keeps an armed change. Reports whether there was one.
func (d *Device) confirm() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.armed == "" && d.armedTimer == nil {
		return false
	}
	if d.armedTimer != nil {
		d.armedTimer.Stop()
		d.armedTimer = nil
	}
	d.armed = ""
	return true
}

// revertNow puts the snapshot back, which is what the timer expiring does.
func (d *Device) revertNow() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.armedTimer != nil {
		d.armedTimer.Stop()
		d.armedTimer = nil
	}
	if d.armed == "" {
		return
	}
	d.running = d.armed
	d.Running = d.armed
	d.armed = ""
}

// Armed reports whether a revert timer is running, for a test to assert on.
func (d *Device) Armed() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.armedTimer != nil
}

// Applied is how many configuration lines the device accepted and applied.
func (d *Device) Applied() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.applied
}

// RunningConfig is what the device currently holds, for a test to assert on.
func (d *Device) RunningConfig() string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.running
}

func (d *Device) hasChanged() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.changed
}

// --- Command recognition ------------------------------------------------------

func (d *Device) isConfigEnter(cmd string) bool {
	l := strings.ToLower(strings.TrimSpace(cmd))
	switch {
	case l == "configure terminal", l == "config terminal", l == "conf t":
		return true
	case l == "configure", l == "configure exclusive", l == "configure private":
		return true
	case strings.HasPrefix(l, "configure terminal revert timer "):
		return true
	case strings.HasPrefix(l, "configure session ") &&
		!strings.HasSuffix(l, " commit") && !strings.HasSuffix(l, " abort"):
		return true
	}
	return false
}

func (d *Device) isConfirm(cmd string) bool {
	l := strings.ToLower(strings.TrimSpace(cmd))
	return l == "configure confirm" ||
		(strings.HasPrefix(l, "configure session ") && strings.HasSuffix(l, " commit"))
}

func (d *Device) isRevertNow(cmd string) bool {
	l := strings.ToLower(strings.TrimSpace(cmd))
	return l == "configure revert now" ||
		(strings.HasPrefix(l, "configure session ") && strings.HasSuffix(l, " abort"))
}

func (d *Device) isSaveCommand(cmd string) bool {
	l := strings.ToLower(strings.TrimSpace(cmd))
	switch l {
	case "write memory", "write", "wr", "copy running-config startup-config",
		"copy run start", "save":
		return true
	}
	return false
}

// revertMinutes reads the timer out of whichever form the platform spells it in:
// "revert timer 5", "commit confirmed 5", "commit timer 00:05:00".
func revertMinutes(cmd string) int {
	l := strings.ToLower(cmd)
	if i := strings.Index(l, "revert timer "); i >= 0 {
		return atoiSafe(strings.TrimSpace(l[i+len("revert timer "):]))
	}
	if i := strings.Index(l, "commit confirmed "); i >= 0 {
		return atoiSafe(strings.TrimSpace(l[i+len("commit confirmed "):]))
	}
	if i := strings.Index(l, "commit timer "); i >= 0 {
		parts := strings.Split(strings.TrimSpace(l[i+len("commit timer "):]), ":")
		if len(parts) >= 2 {
			return atoiSafe(parts[0])*60 + atoiSafe(parts[1])
		}
	}
	return 0
}

func atoiSafe(s string) int {
	n := 0
	for _, r := range s {
		if r < '0' || r > '9' {
			break
		}
		n = n*10 + int(r-'0')
	}
	return n
}

func sessionOf(cmd string) string {
	l := strings.ToLower(strings.TrimSpace(cmd))
	if !strings.HasPrefix(l, "configure session ") {
		return ""
	}
	return strings.TrimSpace(cmd[len("configure session "):])
}

// --- Line surgery ---------------------------------------------------------------

func indexOfLine(lines []string, want string) int {
	for i, l := range lines {
		if strings.TrimRight(l, " \t") == strings.TrimRight(want, " \t") {
			return i
		}
	}
	return -1
}

func indexWithin(lines []string, from, to int, want string) int {
	for i := from; i < to && i < len(lines); i++ {
		if strings.TrimSpace(lines[i]) == strings.TrimSpace(want) {
			return i
		}
	}
	return -1
}

// blockEnd is the index just past the last indented line of the block opened at `at`.
func blockEnd(lines []string, at int) int {
	for i := at + 1; i < len(lines); i++ {
		if strings.TrimSpace(lines[i]) == "" || isIndented(lines[i]) {
			continue
		}
		return i
	}
	return len(lines)
}

// removeFrom deletes a line, and where the line is a block header deletes the block
// with it -- which is what a device does and what makes "no interface X" one command
// rather than a dozen.
func removeFrom(lines []string, subject, section string) []string {
	if section != "" {
		at := indexOfLine(lines, section)
		if at < 0 {
			return lines
		}
		end := blockEnd(lines, at)
		if i := indexWithin(lines, at+1, end, subject); i >= 0 {
			return append(lines[:i], lines[i+1:]...)
		}
		return lines
	}
	at := indexOfLine(lines, subject)
	if at < 0 {
		// A top-level line may differ only by its trailing arguments; match on prefix
		// so that "no snmp-server community public" removes "snmp-server community
		// public RO" the way a device does.
		for i, l := range lines {
			if !isIndented(l) && strings.HasPrefix(strings.TrimSpace(l), subject) {
				at = i
				break
			}
		}
	}
	if at < 0 {
		return lines
	}
	end := at + 1
	if isSectionOpener(lines[at]) {
		end = blockEnd(lines, at)
	}
	return append(lines[:at], lines[end:]...)
}

// writeConfig sends a configuration, with a pager interruption where the device is
// configured to be awkward about it.
func (s *Server) writeConfig(ch ssh.Channel, cfg string) {
	lines := strings.Split(cfg, "\n")
	for i, ln := range lines {
		s.write(ch, ln+"\r\n")
		if s.dev.Behaviour.Pager && i > 0 && i%24 == 0 {
			// What a real pager leaves in the stream: the prompt, then backspaces and
			// spaces erasing it, then the output continuing.
			s.write(ch, " --More-- ")
			s.write(ch, strings.Repeat("\x08", 9)+strings.Repeat(" ", 9)+strings.Repeat("\x08", 9))
		}
		if s.dev.Behaviour.SlowBytes > 0 {
			time.Sleep(s.dev.Behaviour.SlowBytes)
		}
	}
}

func (s *Server) write(ch io.Writer, text string) { _, _ = io.WriteString(ch, text) }

// --- Device dialects ----------------------------------------------------------

func (d *Device) promptBase() string { return d.Hostname }

func (d *Device) banner() string {
	switch d.Platform {
	case "juniper_junos":
		return "--- JUNOS 21.4R3.15 Kernel 64-bit"
	case "fortinet_fortios":
		return ""
	default:
		return ""
	}
}

func (d *Device) isPagerCommand(cmd string) bool {
	switch strings.ToLower(cmd) {
	case "terminal length 0", "set cli screen-length 0",
		"config system console", "set output standard", "end":
		return true
	}
	return false
}

func (d *Device) isRunningCommand(cmd string) bool {
	switch strings.ToLower(strings.TrimSpace(cmd)) {
	case "show running-config", "show configuration", "show":
		return true
	}
	return false
}

func (d *Device) isStartupCommand(cmd string) bool {
	return strings.EqualFold(strings.TrimSpace(cmd), "show startup-config")
}

// SetRunning replaces the running configuration, which is how a harness makes a change
// happen between two captures.
func (d *Device) SetRunning(cfg string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.Running = cfg
	d.running = cfg
}

// Save copies running over startup, as "write memory" does.
func (d *Device) Save() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.startup = d.running
	d.Startup = d.running
}

// EditLine replaces the first line matching old with replacement, which is the shape of
// almost every real configuration change.
func (d *Device) EditLine(old, replacement string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	lines := strings.Split(d.running, "\n")
	for i, ln := range lines {
		if strings.Contains(ln, old) {
			lines[i] = replacement
			break
		}
	}
	d.running = strings.Join(lines, "\n")
	d.Running = d.running
}

func (d *Device) render() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.Running == "" {
		d.Running = generate(d.Platform, d.Hostname)
	}
	d.running = d.Running
	if d.Startup == "" {
		d.Startup = d.Running
	}
	d.startup = d.Startup
}

// readRunning returns the configuration with its volatile fields advanced, the way the
// device does on every read.
func (d *Device) readRunning() string {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.reads++
	return withVolatile(d.Platform, d.running, d.reads, false)
}

func (d *Device) readStartup() string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return withVolatile(d.Platform, d.startup, d.reads, true)
}

// withVolatile prepends the headers the platform rewrites on every read and advances
// the drift counter. A simulator that returned identical bytes twice would let a
// product with no normalisation at all pass the test this exists for.
func withVolatile(platform, cfg string, reads int, startup bool) string {
	now := time.Now().UTC()
	stamp := now.Format("15:04:05 MST Mon Jan 2 2006")

	switch platform {
	case "cisco_nxos":
		head := fmt.Sprintf("!Command: show %s-config\n!Running configuration last done at: %s\n!Time: %s\n",
			map[bool]string{true: "startup", false: "running"}[startup], stamp, stamp)
		return head + cfg
	case "arista_eos":
		head := fmt.Sprintf("! Command: show %s-config\n! device: sim (DCS-7050SX-64, EOS-4.27.3F)\n! Time: %s\n",
			map[bool]string{true: "startup", false: "running"}[startup], stamp)
		return head + cfg
	case "juniper_junos":
		return fmt.Sprintf("## Last commit: %s by admin\n%s",
			now.Format("2006-01-02 15:04:05 MST"), cfg)
	case "fortinet_fortios":
		return "#config-version=FGT60E-7.0.5-FW-build0304-220330:opmode=0:vdom=1\n" +
			"#conf_file_ver=" + fmt.Sprint(1000000+reads) + "\n#buildno=0304\n" + cfg
	default:
		// IOS and IOS-XE. The byte count and the NTP drift both move; a product that
		// compares raw text reports a change here on every single capture.
		head := "Building configuration...\n\n"
		if startup {
			head += fmt.Sprintf("Using %d out of 524288 bytes\n", 14800+reads)
			head += fmt.Sprintf("! NVRAM config last updated at %s by admin\n", stamp)
		} else {
			head += fmt.Sprintf("Current configuration : %d bytes\n", 14800+reads)
			head += fmt.Sprintf("! Last configuration change at %s by admin\n", stamp)
		}
		head += "!\n"
		tail := fmt.Sprintf("\nntp clock-period %d\n", 36029400+reads)
		return head + cfg + tail
	}
}

// generate builds a plausible configuration for a platform, including the credentials a
// real one carries -- which is the point: a redaction test against a configuration with
// no secrets in it proves nothing.
func generate(platform, hostname string) string {
	switch platform {
	case "juniper_junos":
		return strings.Join([]string{
			"version 21.4R3.15;",
			"system {",
			"    host-name " + hostname + ";",
			`    root-authentication {`,
			`        encrypted-password "$6$abcdefgh$IjKlMnOpQrStUvWxYz0123456789";`,
			`    }`,
			"    services {",
			"        ssh {",
			"            root-login deny;",
			"        }",
			"    }",
			"    syslog {",
			"        host 10.0.0.9 {",
			"            any notice;",
			"        }",
			"    }",
			"}",
			"interfaces {",
			"    ge-0/0/0 {",
			"        description \"uplink to core\";",
			"        unit 0 {",
			"            family inet {",
			"                address 10.10.0.2/30;",
			"            }",
			"        }",
			"    }",
			"}",
			"snmp {",
			"    community public {",
			"        authorization read-only;",
			"    }",
			"}",
			"protocols {",
			"    lldp {",
			"        interface all;",
			"    }",
			"}",
		}, "\n")

	case "fortinet_fortios":
		return strings.Join([]string{
			"config system global",
			"    set hostname \"" + hostname + "\"",
			"    set timezone 04",
			"end",
			"config system admin",
			"    edit \"admin\"",
			"        set accprofile \"super_admin\"",
			"        set vdom \"root\"",
			"        set passwd ENC SH2eNcRyPtEdPaSsWoRdVaLuE0123456789abcdef",
			"    next",
			"end",
			"config system interface",
			"    edit \"port1\"",
			"        set vdom \"root\"",
			"        set ip 10.20.0.1 255.255.255.0",
			"        set allowaccess ping https ssh",
			"    next",
			"end",
			"config system snmp community",
			"    edit 1",
			"        set name \"public\"",
			"    next",
			"end",
		}, "\n")

	case "cisco_nxos":
		return strings.Join([]string{
			"version 9.3(10) Bios:version",
			"hostname " + hostname,
			"vdc " + hostname + " id 1",
			"feature lldp",
			"feature bgp",
			"username admin password 5 $5$abcdefgh$IjKlMnOpQrStUvWxYz01 role network-admin",
			"snmp-server user svc network-admin auth md5 0x1a2b3c4d5e6f priv aes-128 0x9f8e7d6c5b4a localizedkey",
			"snmp-server community public group network-operator",
			"ip domain-lookup",
			"interface Ethernet1/1",
			"  description uplink to core",
			"  switchport mode trunk",
			"  no shutdown",
			"interface mgmt0",
			"  vrf member management",
			"  ip address 10.30.0.2/24",
			"line console",
			"line vty",
			"boot nxos bootflash:/nxos.9.3.10.bin",
		}, "\n")

	case "arista_eos":
		return strings.Join([]string{
			"transceiver qsfp default-mode 4x10G",
			"hostname " + hostname,
			"spanning-tree mode mstp",
			"no aaa root",
			"username admin privilege 15 role network-admin secret sha512 $6$abcdefgh$IjKlMnOpQrStUvWxYz0123456789",
			"enable secret sha512 $6$zyxwvuts$RqPoNmLkJiHgFeDcBa9876543210",
			"snmp-server community public ro",
			"interface Ethernet1",
			"   description uplink to core",
			"   switchport mode trunk",
			"interface Management1",
			"   ip address 10.40.0.2/24",
			"ip routing",
			"router bgp 65001",
			"   neighbor 10.0.0.1 remote-as 65000",
			"   neighbor 10.0.0.1 password 7 121A0C041104",
		}, "\n")

	default:
		// IOS / IOS-XE.
		lines := []string{
			"version 17.9",
			"service timestamps debug datetime msec",
			"service timestamps log datetime msec",
			"service password-encryption",
			"!",
			"hostname " + hostname,
			"!",
			"boot-start-marker",
			"boot-end-marker",
			"!",
			"enable secret 9 $9$aBcDeFgHiJkLmNoPqRsTuV",
			"!",
			"username admin privilege 15 secret 9 $9$ZyXwVuTsRqPoNmLkJiHgFe",
			"username ops password 7 110A1016141D",
			"!",
			"aaa new-model",
			"aaa authentication login default group tacacs+ local",
			"!",
			"ip domain name sim.local",
			"ip name-server 10.0.0.53",
			"!",
			"crypto pki trustpoint TP-self-signed-1234",
			" enrollment selfsigned",
			" revocation-check none",
			"!",
			"tacacs server TAC1",
			" address ipv4 10.0.0.49",
			" key 7 02050D480809",
			"!",
			"snmp-server community public RO",
			"snmp-server community s3cr3tRW RW",
			"snmp-server host 10.0.0.9 version 2c trapcomm",
			"snmp-server enable traps snmp linkdown linkup",
			"!",
			"logging host 10.0.0.9",
			"!",
		}
		for i := 1; i <= 24; i++ {
			lines = append(lines,
				fmt.Sprintf("interface GigabitEthernet1/0/%d", i),
				fmt.Sprintf(" description access port %d", i),
				" switchport mode access",
				" switchport access vlan 10",
				" spanning-tree portfast",
				"!")
		}
		lines = append(lines,
			"interface Vlan1",
			" no ip address",
			" shutdown",
			"!",
			"interface Vlan10",
			" ip address 10.50.0.2 255.255.255.0",
			"!",
			"ip route 0.0.0.0 0.0.0.0 10.50.0.1",
			"!",
			"line con 0",
			" password 7 02050D480809",
			" login",
			"line vty 0 4",
			" transport input ssh",
			"!",
			"ntp server 10.0.0.1",
			"!",
			"end")
		return strings.Join(lines, "\n")
	}
}
