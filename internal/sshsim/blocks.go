package sshsim

import "strings"

// Where a command typed in configuration mode ends up.
//
// These devices pay no attention to indentation. A command is tried in the block the
// session is in, then in the ones around it, and what it means can differ between them:
// "ip route" is a route of the VRF inside a VRF, and one of the device outside. A
// simulator that placed a line by how it was indented would be agreeing with the sender
// about something a device has no opinion on.

// opensIn says which commands open a block inside another, by how the two begin.
var opensIn = []struct{ outer, inner string }{
	{"router ", "address-family "}, {"router ", "vrf "}, {"router ", "vlan "},
	{"vrf ", "address-family "}, {"neighbor ", "address-family "},
	{"policy-map ", "class "}, {"key chain ", "key "},
	{"crypto pki certificate chain ", "certificate "}, {"event-handler ", "action bash"},
}

// globals are commands that mean the whole device wherever they are typed, unless the
// block has one of the same name.
var globals = []string{
	"hostname ", "snmp-server ", "ntp ", "logging ", "username ", "enable ", "aaa ",
	"ip route ", "ip routing", "ip name-server ", "ip domain", "ip http ", "ip ssh ",
	"access-list ", "banner ", "service ", "feature ", "tacacs-server ", "radius-server ",
	"spanning-tree mode ", "vlan ", "interface ",
}

// ownIn are the commands of a block that would mean something else outside it.
var ownIn = []struct{ outer, command string }{
	{"vrf ", "ip route "}, {"vrf ", "ip name-server "}, {"vrf ", "ip domain"},
	{"interface ", "logging event "}, {"line ", "logging "},
}

func begins(s string, prefixes ...string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(strings.ToLower(s), p) {
			return true
		}
	}
	return false
}

// place finds the block a command is for. opens says that it goes into a block itself.
func (d *Device) place(cmd string, path []string) (in []string, opens bool) {
	for k := len(path); k > 0; k-- {
		outer := path[k-1]
		for _, o := range opensIn {
			if begins(outer, o.outer) && begins(cmd, o.inner) {
				return path[:k], true
			}
		}
		if d.Platform == "cisco_nxos" && begins(outer, "router ", "vrf ") &&
			begins(cmd, "neighbor ") && len(strings.Fields(cmd)) == 2 {
			return path[:k], true
		}
		for _, o := range ownIn {
			if begins(outer, o.outer) && begins(cmd, o.command) {
				return path[:k], false
			}
		}
	}
	if isSectionOpener(cmd) {
		return nil, true
	}
	if begins(cmd, globals...) {
		return nil, false
	}
	return path, false
}

// configure applies one command. It returns the block the session is in after it, and what
// the device has to say.
func (d *Device) configure(cmd string, path []string) (at []string, reply string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	lines := ungroup(strings.Split(d.running, "\n"))
	defer func() {
		if len(path) > 0 && vlanRe.MatchString(path[0]) {
			lines = d.showVLANs(lines, nil, nil) // it may have more to it now, or less
		}
		d.running = strings.Join(lines, "\n")
		d.Running = d.running
		d.changed = true
		d.applied++
	}()

	if after, at, reply, ok := d.special(lines, cmd, path); ok {
		lines = after
		return at, reply
	}
	if begins(cmd, "no ") && !shownAsNo(cmd) {
		subject := strings.TrimSpace(cmd[3:])
		in, _ := d.place(subject, path)
		if peer := peerOf(subject); peer != "" && !hasPeer(lines, in, peer) {
			return path, noPeer
		}
		if at, end, ok := findBlock(lines, in); ok {
			if i := findLine(lines, at, end, subject, len(in) == 0); i >= 0 {
				lines = append(lines[:i:i], lines[lineEnd(lines, i):]...)
				if peer := peerOf(subject); peer != "" && isPeering(subject) {
					lines = withoutPeer(lines, in, peer)
				}
			}
		}
		if len(in) < len(path) {
			return in, ""
		}
		return path, ""
	}

	in, opens := d.place(cmd, path)
	if peer := peerOf(cmd); peer != "" && !opens {
		if isPeering(cmd) {
			// A second number, or group, takes the place of the first.
			if at, end, ok := findBlock(lines, in); ok {
				if i := findLine(lines, at, end, strings.Join(strings.Fields(cmd)[:3], " "), true); i >= 0 {
					lines = append(lines[:i:i], lines[i+1:]...)
				}
			}
		} else if !hasPeer(lines, in, peer) {
			return path, noPeer
		}
	}
	for k := 1; k <= len(in); k++ {
		lines = insert(lines, in[:k-1], in[k-1])
	}
	lines = insert(withoutNo(lines, in, cmd), in, cmd)
	if opens {
		return append(append([]string{}, in...), cmd), ""
	}
	return in, ""
}

// A BGP neighbour is made by its remote-as or by the group it is in, and goes with either,
// whatever is said about it in however many address families. Until there is one, nothing
// can be said about it.

const noPeer = "% Specify remote-as or peer-group commands first"

func peerOf(cmd string) string {
	if words := strings.Fields(cmd); len(words) > 2 && words[0] == "neighbor" {
		return words[1]
	}
	return ""
}

func isPeering(cmd string) bool {
	word := strings.Fields(cmd)[2]
	return word == "remote-as" || word == "peer-group"
}

// hasPeer looks in the block and in the router around it.
func hasPeer(lines []string, path []string, peer string) bool {
	for k := len(path); k > 0; k-- {
		at, end, ok := findBlock(lines, path[:k])
		for _, made := range []string{" remote-as", " peer-group"} {
			if ok && findLine(lines, at, end, "neighbor "+peer+made, true) >= 0 {
				return true
			}
		}
	}
	return false
}

func withoutPeer(lines []string, path []string, peer string) []string {
	at, end, ok := findBlock(lines, path)
	if !ok {
		return lines
	}
	out := append([]string{}, lines[:at]...)
	for _, ln := range lines[at:end] {
		if peerOf(strings.TrimPrefix(strings.TrimSpace(ln), "no ")) != peer {
			out = append(out, ln)
		}
	}
	return append(out, lines[end:]...)
}

// shownAsNo reports a command that a device keeps in the form it was typed.
func shownAsNo(cmd string) bool {
	switch strings.ToLower(cmd) {
	case "no switchport", "no ip address", "no ip http server", "no aaa root", "no enable password":
		return true
	}
	return false
}

// withoutNo takes out the "no" form that a command is the opposite of: "no ip address" is
// shown only while there is none.
func withoutNo(lines []string, path []string, cmd string) []string {
	at, end, ok := findBlock(lines, path)
	for i := at; ok && i < end; i++ {
		if was, no := strings.CutPrefix(strings.TrimSpace(lines[i]), "no "); no &&
			(cmd == was || strings.HasPrefix(cmd, was+" ")) {
			return append(lines[:i:i], lines[i+1:]...)
		}
	}
	return lines
}

// insert adds a line at the end of a block, unless it is there.
func insert(lines []string, path []string, text string) []string {
	at, end, ok := findBlock(lines, path)
	if !ok {
		return lines
	}
	if findLine(lines, at, end, text, false) >= 0 {
		return lines
	}
	if len(path) == 0 {
		return addTopLevel(lines, text)
	}
	indent := indentation(lines[at-1]) + " "
	if at < end {
		indent = indentation(lines[at])
	}
	return append(lines[:end:end], append([]string{indent + text}, lines[end:]...)...)
}

func indentation(s string) string { return s[:len(s)-len(strings.TrimLeft(s, " \t"))] }

// findBlock is the lines inside a block, from the first to the one after the last.
func findBlock(lines []string, path []string) (at, end int, ok bool) {
	at, end = 0, len(lines)
	for _, name := range path {
		i := findLine(lines, at, end, name, false)
		if i < 0 {
			return 0, 0, false
		}
		at, end = i+1, lineEnd(lines, i)
	}
	return at, end, true
}

// findLine looks for a line of a block, and not of the blocks inside it. loose finds
// "snmp-server community public RO" by its beginning, as a device does for "no".
func findLine(lines []string, at, end int, text string, loose bool) int {
	depth := -1
	begun := -1
	for i := at; i < end; i++ {
		have := strings.TrimSpace(lines[i])
		if have == "" {
			continue
		}
		in := len(indentation(lines[i]))
		if depth < 0 {
			depth = in
		}
		switch {
		case in > depth:
		case have == text:
			return i
		case loose && begun < 0 && strings.HasPrefix(have, text+" "):
			begun = i
		}
	}
	return begun
}

// lineEnd is the line after a command and all that is inside it.
func lineEnd(lines []string, i int) int {
	if over := proseOver(lines[i]); over != nil {
		for k := i + 1; k < len(lines); k++ {
			if over(lines[k]) {
				return k + 1
			}
		}
	}
	end := i + 1
	for k := i + 1; k < len(lines) && (strings.TrimSpace(lines[k]) == "" ||
		len(indentation(lines[k])) > len(indentation(lines[i]))); k++ {
		if strings.TrimSpace(lines[k]) != "" {
			end = k + 1
		}
	}
	return end
}
