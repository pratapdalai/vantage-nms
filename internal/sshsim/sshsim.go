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

	for {
		n, err := ch.Read(buf)
		if err != nil {
			return
		}
		for _, b := range buf[:n] {
			if b != '\n' && b != '\r' {
				line.WriteByte(b)
				continue
			}
			cmd := strings.TrimSpace(line.String())
			line.Reset()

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
			default:
				s.write(ch, "% Invalid input detected at '^' marker.\r\n"+prompt())
			}
		}
	}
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
