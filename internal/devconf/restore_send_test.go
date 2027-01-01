package devconf

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pratapdalai/vantage-nms/internal/model"
)

// console is a device at the other end of a session, for what a simulator that behaves
// does not do: say something nobody asked for, or say it late.
type console struct {
	name string
	// says is what it prints for a command, piece by piece, in place of the usual. PROMPT
	// is its prompt, in the block it is in once it has taken the command.
	says  func(line, mode string) []string
	mute  bool // does not repeat what is typed
	modes map[string]string

	mu   sync.Mutex
	path []string
	got  []string // every line, after the mode it arrived in
}

const pause = 60 * time.Millisecond

func (c *console) prompt() string {
	if len(c.path) == 0 {
		return c.name + "#"
	}
	return c.name + "(" + c.path[len(c.path)-1] + ")#"
}

// take is what the device does with a line.
func (c *console) take(line string) {
	cmd := strings.TrimSpace(line)
	switch {
	case cmd == "configure terminal", strings.HasPrefix(cmd, "configure session "):
		c.path = []string{"config"}
	case cmd == "end":
		c.path = nil
	case cmd == "exit":
		c.path = c.path[:max(len(c.path)-1, 0)]
	default:
		for begin, mode := range c.modes {
			if strings.HasPrefix(cmd, begin) && len(c.path) > 0 {
				keep := 1
				if strings.HasPrefix(mode, c.path[len(c.path)-1]+"-") {
					keep = len(c.path) // a block of the one it is in
				}
				c.path = append(c.path[:keep:keep], mode)
			}
		}
	}
}

// open starts a session with it.
func (c *console) open(t *testing.T) *Session {
	t.Helper()
	fromUs, toDevice := io.Pipe()
	toUs, fromDevice := io.Pipe()
	s := &Session{stdin: toDevice, stdout: toUs, notify: make(chan struct{}, 1), prompt: promptPattern(c.name + "#"), promptS: c.name + "#"}
	s.opts.CommandTimeout, s.opts.IdleTimeout = 2*time.Second, 200*time.Millisecond
	go s.pump()
	go func() {
		var line []byte
		buf := make([]byte, 1)
		for {
			if _, err := fromUs.Read(buf); err != nil {
				_ = fromDevice.Close()
				return
			}
			if buf[0] != '\n' {
				line = append(line, buf[0])
				continue
			}
			text := string(line)
			line = nil
			c.mu.Lock()
			mode := ""
			if len(c.path) > 0 {
				mode = c.path[len(c.path)-1]
			}
			c.got = append(c.got, mode+"> "+text)
			before := c.prompt()
			c.take(text)
			said := []string{"ECHOPROMPT"}
			if c.says != nil {
				if own := c.says(strings.TrimSpace(text), mode); own != nil {
					said = own
				}
			}
			echo := text + "\r\n"
			if c.mute {
				echo = ""
			}
			swap := strings.NewReplacer("ECHO", echo, "BEFORE", before, "PROMPT", c.prompt())
			c.mu.Unlock()
			for i, piece := range said {
				if i > 0 {
					time.Sleep(pause)
				}
				if _, err := io.WriteString(fromDevice, swap.Replace(piece)); err != nil {
					return
				}
			}
		}
	}()
	t.Cleanup(func() { _ = toDevice.Close(); _ = toUs.Close() })
	return s
}

var iosModes = map[string]string{
	"interface ": "config-if", "vrf definition ": "config-vrf", "vlan ": "config-vlan",
	"router bgp ": "config-router", "address-family ": "config-router-af",
}

// restore applies the commands between two configurations, or a snippet if there is only
// one, and returns what arrived in configuration mode.
func (c *console) restore(t *testing.T, platform, from, to string, confirm bool) (string, ApplyResult, error) {
	t.Helper()
	d := planDriver(t, platform)
	if c.name == "" {
		c.name = "r1"
	}
	if c.modes == nil {
		c.modes = iosModes
	}
	opts := model.DefaultPushOptions()
	opts.Confirm = confirm
	var p Plan
	var err error
	if from == "" {
		p, err = PlanSnippet(to, d, DeviceContext{}, padded(t, "ip routing", platform), nil, opts)
	} else {
		p, err = PlanRestore(padded(t, to, platform).Raw, d, DeviceContext{}, padded(t, from, platform), nil, opts)
	}
	if err != nil {
		t.Fatal(err)
	}
	scrub, err := newScrubber(p.Body, redactLines(p.Body, NewRedactor([]byte("k"), d.Config.Redact), "no "), nil, d.Config.Redact)
	if err != nil {
		t.Fatal(err)
	}
	ap, err := NewApplier(c.open(t), d, "vantage-1-1", opts, scrub)
	if err != nil {
		t.Fatal(err)
	}
	err = ap.Apply(context.Background(), p)
	c.mu.Lock()
	defer c.mu.Unlock()
	return strings.Join(c.got, "\n"), ap.Result(), err
}

const linkUp = "\r\n*Dec 29 10:00:00.000: %LINK-3-UPDOWN: Interface Vlan10, changed state to up\r\n"

// A route after a change in a block has to be typed outside it, and in configuration mode,
// whatever the device has to say in the meantime.
func TestACommandIsTypedWhereItBelongsWhateverTheDeviceSays(t *testing.T) {
	const (
		from  = "vrf definition A\n rd 1:1"
		to    = "vrf definition A\n rd 1:2\nip route 1.1.1.1 255.255.255.255 Null0"
		typed = "> configure terminal\nconfig> vrf definition A\nconfig-vrf>  no rd 1:1\nconfig-vrf>  rd 1:2\nconfig-vrf> exit\nconfig> ip route 1.1.1.1 255.255.255.255 Null0\nconfig> end"
	)
	at := func(cmd string, pieces ...string) func(string, string) []string {
		return func(line, _ string) []string {
			if line == cmd {
				return pieces
			}
			return nil
		}
	}
	for name, c := range map[string]*console{
		"nothing": {},
		"a message, and the prompt again, before the command is repeated": {says: at("rd 1:2", linkUp+"BEFORE", "ECHOPROMPT")},
		"the same, on the way out":                         {says: at("exit", linkUp+"BEFORE", "ECHOPROMPT")},
		"the same, from a device that repeats nothing":     {mute: true, says: at("rd 1:2", linkUp+"BEFORE", "PROMPT")},
		"a message after the prompt":                       {says: at("rd 1:2", "ECHOPROMPT"+linkUp)},
		"a message after the prompt, and the prompt again": {says: at("rd 1:2", "ECHOPROMPT"+linkUp+"PROMPT")},
		"a message on entering configuration mode":         {says: at("configure terminal", "ECHOPROMPT"+linkUp)},
		"an answer that comes in parts":                    {says: at("exit", "ECHO", "r1(con", "fig)#")},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, res, err := c.restore(t, "cisco_iosxe", from, to, false)
			if err != nil || got != typed {
				t.Errorf("%v\n%s\nwant\n%s\n%s", err, got, typed, res.Transcript)
			}
		})
	}
}

// If the device is not where the plan takes it to be, nothing more is sent to it.
func TestNothingIsTypedOutsideConfigurationMode(t *testing.T) {
	from := "interface Vlan10\n mtu 1\nvrf definition A\n rd 1:1"
	to := "interface Vlan10\n mtu 2\n bandwidth 5\nvrf definition A\n rd 1:2\nip route 1.1.1.1 255.255.255.255 Null0"
	for _, c := range []struct {
		name string
		con  *console
		last string // the last line it may get
		sent int
		is   error
		live bool
	}{
		{"it never got there", &console{modes: iosModes, says: func(line, _ string) []string {
			if line == "configure terminal" {
				return []string{"ECHO" + "r1#"}
			}
			return nil
		}}, "> configure terminal", 1, ErrNoMode, false},
		{"it left", &console{modes: map[string]string{"interface ": "config-if", "mtu 2": ""}, says: func(line, _ string) []string {
			if line == "mtu 2" {
				return []string{"ECHO" + "r1#"}
			}
			return nil
		}}, ">  mtu 2", 4, ErrNoMode, true},
		{"it left when it was only to leave the block", &console{says: func(line, _ string) []string {
			if line == "exit" {
				return []string{"ECHO" + "r1#"}
			}
			return nil
		}}, "> exit", 6, ErrNoMode, true},
		{"it will not leave the block", &console{says: func(line, _ string) []string {
			if line == "exit" {
				return []string{"ECHO" + "r1(config-if)#"}
			}
			return nil
		}}, "> exit", 5 + maxLeaving, ErrCommandRefused, true},
		{"it says so", &console{says: func(line, _ string) []string {
			if line == "exit" {
				return []string{"ECHO% Failed to create VLANs 10\r\nPROMPT"}
			}
			return nil
		}}, "> exit", 6, ErrCommandRefused, true},
		{"it says nothing at all", &console{says: func(line, _ string) []string {
			if line == "mtu 2" {
				return []string{""}
			}
			return nil
		}}, ">  mtu 2", 4, nil, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			got, res, err := c.con.restore(t, "cisco_iosxe", from, to, false)
			lines := strings.Split(got, "\n")
			if err == nil || c.is != nil && !errors.Is(err, c.is) || !strings.HasSuffix(lines[len(lines)-1], c.last) || len(lines) != c.sent {
				t.Errorf("%v after %d lines\n%s", err, len(lines), got)
			}
			if res.Dirty != c.live {
				t.Errorf("part of the change is on the device: %v", res.Dirty)
			}
		})
	}
	// Inside a session of EOS nothing is live until it is committed.
	c := &console{modes: map[string]string{"interface ": "config-if"}, says: func(line, _ string) []string {
		if line == "mtu 2" {
			return []string{""}
		}
		return nil
	}}
	if _, res, err := c.restore(t, "arista_eos", "interface Ethernet1\n mtu 1", "interface Ethernet1\n mtu 2", true); err == nil || res.Dirty {
		t.Errorf("%v %+v", err, res)
	}
}

// The text of a banner is neither a prompt nor an answer.
func TestABannerIsNotTakenForWhatTheDeviceSays(t *testing.T) {
	route := "\nip route 1.1.1.1 255.255.255.255 Null0"
	for _, c := range []struct{ name, platform, text string }{
		{"like a prompt", "cisco_iosxe", "banner login ^C\nr1 core router, room 4 #\n^C"},
		{"like the prompt of a block", "cisco_iosxe", "banner login ^C\nr1(config-if)#\n^C"},
		{"like a refusal", "cisco_iosxe", "banner login ^C\n% keep out %\n^C"},
		{"like another", "arista_eos", "banner login\nIf you are not authorized to use this system, disconnect.\nEOF"},
	} {
		for _, late := range []bool{false, true} {
			t.Run(c.name, func(t *testing.T) {
				t.Parallel()
				inside, body := false, strings.Split(c.text, "\n")[1]
				con := &console{says: func(line, _ string) []string {
					switch {
					case strings.HasPrefix(line, "banner "):
						inside = true
						return []string{"ECHOEnter TEXT message.\r\n"}
					case inside && line == body:
						if late {
							return []string{"", "ECHO"}
						}
						return []string{"ECHO"}
					case inside:
						inside = false
					}
					return nil
				}}
				got, res, err := con.restore(t, c.platform, "ip routing\ninterface Vlan10\n mtu 1", "ip routing\n"+c.text+"\ninterface Vlan10\n mtu 2"+route, false)
				if err != nil || !strings.HasSuffix(got, "config-if>  mtu 2\nconfig-if> exit\nconfig> ip route 1.1.1.1 255.255.255.255 Null0\nconfig> end") {
					t.Errorf("%v\n%s", err, got)
				}
				if !strings.Contains(res.Transcript, "\n> "+body+"\n") {
					t.Errorf("the text is not in the record:\n%s", res.Transcript)
				}
			})
		}
	}
	// But what the device says after it is.
	con := &console{says: func(line, _ string) []string {
		switch {
		case strings.HasPrefix(line, "banner "):
			return []string{"ECHOEnter TEXT message.\r\n"}
		case line == "keep out":
			return []string{"ECHO"}
		case line == "#":
			return []string{"ECHO% Banner is too long\r\nPROMPT"}
		}
		return nil
	}}
	if _, _, err := con.restore(t, "cisco_iosxe", "ip routing\na b", "ip routing\nbanner login ^C\nkeep out\n^C", false); !errors.Is(err, ErrCommandRefused) || !strings.Contains(err.Error(), "too long") {
		t.Errorf("%v", err)
	}
}

// What a Catalyst says while it makes a VLAN is not a refusal.
func TestProgressIsNotARefusal(t *testing.T) {
	c := &console{says: func(line, _ string) []string {
		if line == "exit" {
			return []string{"ECHO% Applying VLAN changes may take few minutes.  Please wait...\r\n\r\nPROMPT"}
		}
		return nil
	}}
	got, _, err := c.restore(t, "cisco_iosxe", "ip routing", "ip routing\nvlan 20\n name x\nvlan 30\n name y", false)
	if err != nil || !strings.Contains(got, "config-vlan> exit\nconfig> vlan 30\nconfig-vlan>  name y") {
		t.Errorf("%v\n%s", err, got)
	}
	for _, key := range []string{"cisco_ios", "cisco_iosxe"} {
		d := planDriver(t, key)
		for reply, refused := range map[string]bool{
			"% Applying VLAN changes may take few minutes.  Please wait...":                   false,
			"% Applying VLAN changes may take few minutes.\n% Failed to create VLANs 20 (12)": true,
			"% Invalid input detected": true,
		} {
			if d.IsCommandError(reply) != refused {
				t.Errorf("%s: %q", key, reply)
			}
		}
	}
}

// EOS writes out in its prompt every block it is in, and IOS shortens its name.
func TestThePromptOfABlockIsRecognised(t *testing.T) {
	for _, c := range []struct {
		name, prompt, mode string
		is                 bool
	}{
		{"sw1", "sw1(config-s-vantag-router-bgp-vrf-CUSTOMER-ACME-NORTH)#", "config-s-vantag-router-bgp-vrf-CUSTOMER-ACME-NORTH", true},
		{"sw1", "sw1#", "", true},
		{"sw1", "sw1>", "", true},
		{"sw1", "sw10(config)#", "config", true}, // as before: a name that was changed
		{"sw1", "sw1 is a switch in the long corridor of building 4, room 7, behind the door (config)#", "", false},
		{"building-4-floor-7-access-12", "building-4-floor-7-a(config-if)#", "config-if", true},
		{"building-4-floor-7-access-12", "building-4-floor-7-a#", "", false},
		{"building-4-floor-7-access-12", "building-4-floor-7-a(dhcp-config)#", "dhcp-config", true},
		{"building-4-floor-7-access-12", "building-4-floor-7-a(cfg-crypto-trans)#", "cfg-crypto-trans", true},
		{"building-4-floor-7-access-12", "building-4-floor(config)#", "config", true},
		{"building-4-floor-7-access-12", "building-4-floor 7 (config)#", "", false},
		{"sw1", "sw1(config-if)# no shutdown", "", false},
	} {
		p := promptPattern(c.name + "#")
		if p.MatchString("x\r\n"+c.prompt) != c.is || modeOf("x\r\n"+c.prompt, p) != c.mode {
			t.Errorf("%q: %v, mode %q", c.prompt, p.MatchString(c.prompt), modeOf(c.prompt, p))
		}
	}
	const vrf = "router bgp 65000\n   vrf CUSTOMER-ACME-NORTH-AND-SOUTH-COMBINED\n      rd 1:"
	c := &console{modes: map[string]string{"router bgp": "config-router-bgp", "vrf ": "config-router-bgp-vrf-CUSTOMER-ACME-NORTH-AND-SOUTH-COMBINED"}}
	if got, _, err := c.restore(t, "arista_eos", vrf+"1", vrf+"2", false); err != nil {
		t.Errorf("%v\n%s", err, got)
	}
}

// A device answers to its new name from the moment it has it.
func TestADeviceCanBeRenamed(t *testing.T) {
	from, to := "hostname r1\ninterface Vlan10\n mtu 1", "hostname core-7.example.net\ninterface Vlan10\n mtu 2\nip routing"
	for _, taken := range []bool{true, false} {
		c := &console{}
		c.says = func(line, _ string) []string {
			if strings.HasPrefix(line, "hostname ") && taken {
				c.name = "core-7"
				return []string{"ECHO" + "core-7(config)#"}
			}
			return nil
		}
		got, _, err := c.restore(t, "cisco_iosxe", from, to, false)
		if err != nil || !strings.HasSuffix(got, "config-if>  mtu 2\nconfig-if> exit\nconfig> ip routing\nconfig> end") {
			t.Errorf("%v\n%s", err, got)
		}
	}
}

// What an operator typed is sent as it was typed, and nothing else.
func TestASnippetIsSentAsItWasTyped(t *testing.T) {
	body := "router bgp 65000\naddress-family ipv4 vrf A\nmaximum-paths 2\nexit-address-family\ninterface Vlan10\nmtu 9000\nip route 1.1.1.1 255.255.255.255 Null0\nbanner motd #\nroom 4\nr1 #"
	c := &console{says: func(line, _ string) []string {
		if strings.HasPrefix(line, "banner ") {
			return []string{"ECHOEnter TEXT message.\r\n"}
		}
		if line == "room 4" {
			return []string{"ECHO"}
		}
		return nil
	}}
	got, _, err := c.restore(t, "cisco_iosxe", "", body, false)
	var typed []string
	for _, ln := range strings.Split(got, "\n") {
		_, cmd, _ := strings.Cut(ln, "> ")
		typed = append(typed, cmd)
	}
	if err != nil || strings.Join(typed, "\n") != "configure terminal\n"+body+"\nend" {
		t.Errorf("%v\n%s", err, strings.Join(typed, "\n"))
	}
}

// The same words can be a credential in one block and a number in another, and only the
// line before can tell a password that is typed at a prompt.
func TestTheRecordOfARestoreShowsNoCredential(t *testing.T) {
	const applet = "event manager applet A\n event none\n action 1.0 cli command \"enable\""
	for _, c := range []struct{ name, from, to, secret string }{
		{"first where it is one", "ip routing", "ip routing\nradius server A\n key 4471\nkey chain K\n key 4471\n  key-string 7719", "4471"},
		{"then", "ip routing", "ip routing\nkey chain K\n key 4471\n  key-string 7719\nradius server A\n key 4471", "4471"},
		{"typed at a prompt", applet, applet + "\n action 2.0 cli command \"copy a b\" pattern \"assword\"\n action 3.0 cli command \"Appl3pw\"", "Appl3pw"},
	} {
		con := &console{modes: map[string]string{"radius ": "config-radius", "key chain": "config-keychain", "event manager": "config-applet"}}
		got, res, err := con.restore(t, "cisco_iosxe", c.from, c.to, false)
		if err != nil || !strings.Contains(got, c.secret) || strings.Contains(res.Transcript, c.secret) || strings.Contains(res.Transcript, "7719") {
			t.Errorf("%s: %v\n%s", c.name, err, res.Transcript)
		}
	}
}

// after is an answer in two parts, with a time between them in which a device says nothing:
// n times the wait after which it is taken to be done.
func after(n float64, first, then string) []string {
	out := []string{first}
	for range int(n * 200 / float64(pause.Milliseconds())) {
		out = append(out, "")
	}
	return append(out, then)
}

// answers is a device that answers one command in its own way, the first time.
func answers(cmd string, pieces ...string) func(string, string) []string {
	done := false
	return func(line, _ string) []string {
		if done || line != cmd {
			return nil
		}
		done = true
		return pieces
	}
}

// The text of a banner is prose, and "exit" is a line like any other in it. If the device
// does not take the first line it would carry out the rest.
func TestTheTextOfABannerIsOnlySentToADeviceThatAsksForIt(t *testing.T) {
	const body = "banner login #\nTo leave type\nexit\nreload\n#"
	refusal := "% Invalid input detected at '^' marker.\r\nPROMPT"
	for _, c := range []struct {
		name string
		con  *console
		is   error
		says string
		live bool // it may have taken something all the same
	}{
		{"it refuses", &console{says: answers("banner login #", "ECHO"+refusal)}, ErrCommandRefused, "Invalid input", false},
		{"after a while", &console{says: answers("banner login #", after(1.8, "ECHO", refusal)...)}, ErrCommandRefused, "Invalid input", false},
		{"in the middle of something else", &console{says: answers("banner login #", after(1.8, linkUp+"BEFORE", "ECHO"+refusal)...)}, ErrCommandRefused, "Invalid input", false},
		{"without repeating it", &console{mute: true, says: answers("banner login #", refusal)}, ErrCommandRefused, "Invalid input", false},
		{"it takes it for a whole command", &console{says: answers("banner login #", "ECHOPROMPT")}, ErrCommandRefused, "did not ask", true},
		{"it says nothing", &console{says: answers("banner login #", "ECHO")}, nil, "timed out", true},
	} {
		for _, planned := range []bool{true, false} {
			con := c.con
			if !planned {
				if c.name != "it refuses" {
					continue
				}
				con = &console{says: answers("banner login #", "ECHO"+refusal)}
			}
			t.Run(c.name, func(t *testing.T) {
				t.Parallel()
				from, to := "ip routing", "ip routing\n"+strings.ReplaceAll(body, "#", "^C")
				if !planned {
					from, to = "", body
				}
				got, res, err := con.restore(t, "cisco_iosxe", from, to, false)
				if err == nil || c.is != nil && !errors.Is(err, c.is) || !strings.Contains(err.Error(), c.says) || res.Dirty != c.live {
					t.Errorf("%v %v", err, res.Dirty)
				}
				if got != "> configure terminal\nconfig> banner login #" {
					t.Errorf("it got\n%s", got)
				}
			})
		}
	}
	// A refusal at the end is quoted, and not what was said at the beginning.
	con := &console{says: func(line, _ string) []string {
		switch line {
		case "configure terminal":
			return nil
		case "banner login #":
			return []string{"ECHOEnter TEXT message.  End with the character '#'.\r\n"}
		case "#":
			return []string{"ECHO% Banner is too long\r\nPROMPT"}
		}
		return []string{"ECHO"}
	}}
	if _, _, err := con.restore(t, "cisco_iosxe", "", body, false); err == nil || strings.Contains(err.Error(), "Enter TEXT") || !strings.Contains(err.Error(), "too long") {
		t.Error(err)
	}
}

// "exit" is said once more only to a device that has answered to the last one. Two of them
// can lead out of configuration mode.
func TestExitIsNotSaidTwiceForAnAnswerThatIsLate(t *testing.T) {
	const from, to = "vrf definition A\n rd 1:1", "vrf definition A\n rd 1:2\nip route 1.1.1.1 255.255.255.255 Null0\nip route 2.2.2.2 255.255.255.255 Null0"
	refusal := "% Failed to create VLANs 10\r\nr1(config)#"
	for _, c := range []struct {
		name    string
		con     *console
		refused bool
	}{
		{"late", &console{says: answers("exit", after(2.4, linkUp+"BEFORE", "ECHOPROMPT")...)}, false},
		{"late, and nothing is repeated", &console{mute: true, says: answers("exit", after(1.4, linkUp+"BEFORE", "PROMPT")...)}, false},
		{"slow", &console{says: answers("exit", after(1.8, linkUp+"BEFOREECHO", "PROMPT")...)}, false},
		{"a late refusal", &console{says: answers("exit", after(1.4, linkUp+"BEFORE", "ECHO"+refusal)...)}, true},
		{"a late refusal, and nothing is repeated", &console{mute: true, says: answers("exit", linkUp+"BEFORE", refusal)}, true},
		{"a slow refusal", &console{says: answers("exit", after(1.8, linkUp+"BEFOREECHO", refusal)...)}, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			got, res, err := c.con.restore(t, "cisco_iosxe", from, to, false)
			if n := strings.Count(got, "> exit"); n != 1 {
				t.Errorf("exit was sent %d times", n)
			}
			if !c.refused {
				if err != nil || !strings.HasSuffix(got, "\nconfig> ip route 1.1.1.1 255.255.255.255 Null0\nconfig> ip route 2.2.2.2 255.255.255.255 Null0\nconfig> end") {
					t.Errorf("%v\n%s", err, got)
				}
				return
			}
			if !errors.Is(err, ErrCommandRefused) || !strings.HasSuffix(got, "> exit") || !res.Dirty || !strings.Contains(res.Transcript, "Failed to create") {
				t.Errorf("%v %v\n%s\n%s", err, res.Dirty, got, res.Transcript)
			}
		})
	}
	// Nor if there never is an answer.
	con := &console{says: answers("exit", linkUp+"BEFORE")}
	if got, _, err := con.restore(t, "cisco_iosxe", from, to, false); !errors.Is(err, ErrNoMode) || strings.Count(got, "> exit") != 1 {
		t.Errorf("%v\n%s", err, got)
	}
}

// What a device said on the way into configuration mode is looked at as well.
func TestARefusalOnTheWayInIsNotLost(t *testing.T) {
	con := &console{mute: true, says: answers("configure terminal", linkUp+"BEFORE", "% Configuration mode is locked by process 7\r\nr1#")}
	got, res, err := con.restore(t, "cisco_iosxe", "ip routing", "ip routing\na b", false)
	if !errors.Is(err, ErrCommandRefused) || !strings.Contains(err.Error(), "locked") || got != "> configure terminal" || res.Dirty {
		t.Errorf("%v %v\n%s", err, res.Dirty, got)
	}
}

// A long command is not repeated as it was typed: the line scrolls, or wraps. Waiting to see
// it would cost a second and a half every time.
func TestALongCommandIsKnownByItsEnd(t *testing.T) {
	long := "remark " + strings.Repeat("the quick brown fox ", 6) + "end"
	var acl, want []string
	for i := range 6 {
		acl = append(acl, fmt.Sprintf(" permit ip host 10.0.0.%d any", i), fmt.Sprintf(" %s %d", long, i))
	}
	want = append([]string{"ip access-list extended X"}, acl...)
	for name, echo := range map[string]func(string) string{
		"scrolls": func(s string) string {
			return s[:70] + strings.Repeat("\b", 70) + "$" + s[len(s)-60:]
		},
		"wraps": func(s string) string { return s[:len(s)-9] + "\r\n" + s[len(s)-9:] },
	} {
		con := &console{modes: map[string]string{"ip access-list ": "config-ext-nacl"}, says: func(line, _ string) []string {
			if len(line) > 70 {
				return []string{echo(line) + "\r\nPROMPT"}
			}
			return nil
		}}
		begun := time.Now()
		_, res, err := con.restore(t, "cisco_iosxe", "ip routing", "ip routing\n"+strings.Join(want, "\n"), false)
		if err != nil || res.Sent != len(want)+1 || time.Since(begun) > 900*time.Millisecond {
			t.Errorf("%s: %v, %d sent in %v", name, err, res.Sent, time.Since(begun))
		}
	}
}

// A message can hold the command before, and that can end like this one.
func TestALoggedCommandIsNotTheOneThatWasTyped(t *testing.T) {
	const a, b = "ip route 10.1.0.0 255.255.0.0 10.0.0.1", "ip route 10.2.0.0 255.255.0.0 10.0.0.1"
	con := &console{says: answers(b, "\r\n000123: *Dec 29 10:00:00.000: %PARSER-5-CFGLOG_LOGGEDCMD: User:u  logged command:"+a+"\r\nBEFORE", "ECHO% Invalid next hop address\r\nPROMPT")}
	got, res, err := con.restore(t, "cisco_iosxe", "ip routing", "ip routing\n"+a+"\n"+b+"\nntp server 1.1.1.1", false)
	if !errors.Is(err, ErrCommandRefused) || !strings.HasSuffix(got, b) || !strings.Contains(res.Transcript, "Invalid next hop") {
		t.Errorf("%v\n%s\n%s", err, got, res.Transcript)
	}
}

// Of a password that wraps, the second line is as secret as the first.
func TestAWrappedCredentialIsNotInTheRecord(t *testing.T) {
	const hash = "$9$2MJBozw/9R3UsU$2lFhcKvpghcyw8deP25GOfyZaagyUOGBymkryvOdfo6"
	for _, last := range []string{"PROMPT", "% Invalid password\r\nPROMPT", ""} {
		con := &console{says: func(line, _ string) []string {
			if !strings.HasPrefix(line, "username") {
				return nil
			}
			return []string{line[:len(line)-30] + "\r\n" + line[len(line)-30:] + "\r\n" + last}
		}}
		got, res, err := con.restore(t, "cisco_iosxe", "ip routing", "ip routing\nusername bob privilege 15 secret 9 "+hash, false)
		if !strings.Contains(got, hash) || strings.Contains(res.Transcript, hash[len(hash)-12:]) || err != nil && strings.Contains(err.Error(), hash[len(hash)-12:]) || (err == nil) != (last == "PROMPT") {
			t.Errorf("%v\n%s", err, res.Transcript)
		}
	}
}

// A device that falls silent while it repeats a password has repeated half of it.
func TestHalfOfACredentialIsNotInTheRecordEither(t *testing.T) {
	const cmd = "crypto isakmp key Sup3rS3cretKey99 address 192.0.2.1"
	for _, half := range []string{"crypto isakmp key Sup3rS3c", "crypto isakmp key Sup3r\r\nS3cretKey99", "crypto isakmp key \r\nSup3rS3cretKey99 addr"} {
		con := &console{says: answers(cmd, half)}
		got, res, err := con.restore(t, "cisco_iosxe", "ip routing", "ip routing\n"+cmd, false)
		if err == nil || !strings.HasSuffix(got, cmd) || strings.Contains(res.Transcript, "S3c") || strings.Contains(err.Error(), "S3c") {
			t.Errorf("%q: %v\n%s", half, err, res.Transcript)
		}
	}
}

// IOS asks whether "no username" is meant, and says nothing more until it is told.
func TestAQuestionIsAnsweredThatOnlyTheCommandLeadsTo(t *testing.T) {
	con := &console{says: func(line, mode string) []string {
		switch {
		case line == "no username bob":
			return []string{"ECHOThis operation will remove all username related configurations with same name.\r\n", "Do you want to continue? [confirm]"}
		case line == "" && mode != "":
			return []string{"\r\nPROMPT"}
		}
		return nil
	}}
	got, _, err := con.restore(t, "cisco_iosxe", "username bob secret 9 x\nip routing", "username bob password 7 0822\nip routing\na b", false)
	if err != nil || got != "> configure terminal\nconfig> no username bob\nconfig> \nconfig> username bob password 7 0822\nconfig> a b\nconfig> end" {
		t.Errorf("%v\n%s", err, got)
	}
	// Also if something else came first.
	con = &console{}
	question := "ECHOThis operation will remove all username related configurations with same name.\r\nDo you want to continue? [confirm]"
	first := answers("no username bob", linkUp+"BEFORE", question)
	con.says = func(line, mode string) []string {
		if line == "" && mode != "" {
			return []string{"\r\nPROMPT"}
		}
		return first(line, mode)
	}
	if got, res, err := con.restore(t, "cisco_iosxe", "username bob secret 9 x\nip routing", "ip routing\na b", false); err != nil || !strings.HasSuffix(got, "config> no username bob\nconfig> \nconfig> a b\nconfig> end") ||
		!strings.Contains(res.Transcript, "Do you want to continue") {
		t.Errorf("%v\n%s\n%s", err, got, res.Transcript)
	}
	// Any other question is for a person.
	con = &console{says: answers("a b", "ECHOErase all of it? [confirm]")}
	got, res, err := con.restore(t, "cisco_iosxe", "ip routing", "ip routing\na b", false)
	if err == nil || !strings.HasSuffix(got, "> a b") || !strings.Contains(res.Transcript, "Erase all of it?") {
		t.Errorf("%v\n%s\n%s", err, got, res.Transcript)
	}
}

// The commands before the first one that matters say whether a device repeats what is typed.
// Without that a message at the wrong moment is taken for the configuration.
func TestAMessageIsNotTakenForTheFirstAnswer(t *testing.T) {
	c := &console{name: "r1", says: answers("show running-config", after(0.5, linkUp+"BEFORE", "ECHOhostname r1\r\nPROMPT")...)}
	s := c.open(t)
	s.RunSetup(context.Background(), "terminal length 0")
	if got, err := s.Run(context.Background(), "show running-config"); err != nil || !strings.Contains(got, "hostname r1") {
		t.Errorf("%v %q", err, got)
	}
	// A device that repeats a command and says no more is not done with it.
	c = &console{name: "r1", says: answers("show running-config", linkUp+"BEFORE", "ECHOBuilding configuration...\r\n")}
	s = c.open(t)
	s.RunSetup(context.Background(), "terminal length 0")
	if got, err := s.Run(context.Background(), "show running-config"); err == nil {
		t.Errorf("half an answer is taken for all of it: %q", got)
	}
	// One that does not repeat everything is not waited for as long.
	c = &console{name: "r1", says: answers("show clock", "10:00\r\nPROMPT")}
	s = c.open(t)
	s.RunSetup(context.Background(), "terminal length 0")
	begun := time.Now()
	if got, err := s.Run(context.Background(), "show clock"); err != nil || strings.TrimSpace(got) != "10:00" || time.Since(begun) > time.Second {
		t.Errorf("%v %q after %v", err, got, time.Since(begun))
	}
	// One that goes on for ever is not listened to for ever.
	c = &console{name: "r1", says: func(line, _ string) []string {
		if line != "x" {
			return nil
		}
		out := []string{linkUp + "BEFORE"}
		for range 60 {
			out = append(out, linkUp+"BEFORE")
		}
		return out
	}}
	s = c.open(t)
	s.RunSetup(context.Background(), "terminal length 0")
	begun = time.Now()
	if _, _ = s.Run(context.Background(), "x"); time.Since(begun) > 3*time.Second {
		t.Errorf("it took %v", time.Since(begun))
	}
}
