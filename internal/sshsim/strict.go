package sshsim

import (
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// What a device does with a command beyond the line it is on: what adds up, what goes
// along with something else, and what it refuses because it is there already.

// --- Accounts -----------------------------------------------------------------

type account struct{ credential, privilege, role string }

func (a account) kind() string { kind, _, _ := strings.Cut(a.credential, " "); return kind }

func accountOf(line string) (a account) {
	words := strings.Fields(line)
	for i := 2; i < len(words); i++ {
		switch {
		case words[i] == "privilege" && i+1 < len(words):
			i++
			a.privilege = words[i]
		case words[i] == "role" && i+1 < len(words):
			i++
			a.role = words[i]
		default:
			a.credential = strings.TrimSpace(a.credential + " " + words[i])
		}
	}
	return a
}

func (d *Device) isIOS() bool { return d.Platform == "cisco_ios" || d.Platform == "cisco_iosxe" }

// onAccount is the line of an account with a command about it carried out. What one says
// adds to what there is, and roles add up on NX-OS.
func (d *Device) onAccount(lines []string, subject string, no bool) ([]string, string) {
	words := strings.Fields(subject)
	name := words[0] + " " + words[1]
	has := func(s string) bool { return s == name || strings.HasPrefix(s, name+" ") }
	isMain := func(s string) bool { return has(s) && setsLogin(s) }
	nxos := d.Platform == "cisco_nxos"
	said := accountOf(subject)
	if no && (len(words) == 2 || said.kind() == "password" || said.kind() == "secret") {
		return without(lines, nil, has), ""
	}
	i := slices.IndexFunc(lines, isMain)
	var a account
	if i >= 0 {
		a = accountOf(lines[i])
	}
	own := func(role string) string { return name + " role " + role }
	switch {
	case no && words[2] == "role" && nxos:
		if a.role != said.role {
			return without(lines, nil, func(s string) bool { return s == own(said.role) }), ""
		}
		a.role = ""
	case no && words[2] == "role":
		a.role = ""
	case no && words[2] == "privilege":
		a.privilege = ""
	case !setsLogin(subject) && (words[2] != "role" || nxos):
		if no {
			return without(lines, nil, func(s string) bool { return s == subject }), ""
		}
		return insert(lines, nil, subject), ""
	case !no:
		if d.isIOS() && a.credential != "" && said.credential != "" && a.kind() != said.kind() {
			return lines, "ERROR: Can not have both a user password and a user secret."
		}
		if said.credential != "" {
			a.credential = said.credential
		}
		if said.privilege != "" {
			if a.privilege = said.privilege; a.privilege == "1" {
				a.privilege = "" // what an account has by itself
			}
		}
		if said.role != "" {
			lines = without(lines, nil, func(s string) bool { return nxos && s == own(said.role) })
			if nxos && a.role != "" && a.role != said.role {
				lines = insert(lines, nil, own(a.role))
			}
			a.role = said.role
		}
	}
	shown := name
	if a.privilege != "" {
		shown += " privilege " + a.privilege
	}
	if a.role != "" && !nxos {
		shown += " role " + a.role
	}
	if a.credential != "" {
		shown += " " + a.credential
	}
	if a.role != "" && nxos {
		shown += " role " + a.role
	}
	return insert(without(lines, nil, isMain), nil, shown), ""
}

// --- What there can be only one of ---------------------------------------------

// taken is why a device refuses a line of a block: another block has it.
func (d *Device) taken(lines []string, in []string, cmd string) string {
	if len(in) != 1 {
		return ""
	}
	kind, _, _ := strings.Cut(in[0], " ")
	switch {
	case kind == "vlan" && begins(cmd, "name ") && d.Platform != "arista_eos":
		if other := holder(lines, kind, in[0], func(s string) bool { return s == cmd }); other != "" {
			if !d.isIOS() {
				return "ERROR: VLAN name is in use"
			}
			return fmt.Sprintf("%%VLAN #%s and #%s have an identical name: %s", other[5:], in[0][5:], cmd[5:])
		}
	case kind == "vlan" && begins(cmd, "vn-segment "), kind == "interface" && begins(cmd, "vpc "):
		if holder(lines, kind, in[0], func(s string) bool { return s == cmd }) != "" {
			return "ERROR: " + cmd + " is in use"
		}
	case kind == "vrf" && begins(cmd, "rd "):
		if holder(lines, kind, in[0], func(s string) bool { return s == cmd }) != "" {
			return "% Cannot set RD, check if it's unique"
		}
	case kind == "interface" && begins(cmd, "ip address "):
		net, ok := network(cmd)
		if !ok {
			return ""
		}
		vrf := vrfOf(lines, in[0])
		for _, name := range blocks(lines, kind) {
			if name == in[0] || vrfOf(lines, name) != vrf {
				continue
			}
			if holder(lines, name, "", func(s string) bool {
				other, ok := network(s)
				return ok && other.Overlaps(net)
			}) != "" {
				return fmt.Sprintf("%% %s overlaps with %s", net.Addr(), name[len("interface "):])
			}
		}
	}
	return ""
}

// holder is the block of a kind, other than one, that has a line.
func holder(lines []string, kind, but string, is func(string) bool) string {
	for _, name := range blocks(lines, kind) {
		at, end, _ := findBlock(lines, []string{name})
		if name != but && slices.ContainsFunc(lines[at:end], func(s string) bool { return is(strings.TrimSpace(s)) }) {
			return name
		}
	}
	return ""
}

func blocks(lines []string, begin string) []string {
	return slices.DeleteFunc(slices.Clone(lines), func(s string) bool { return s != begin && !strings.HasPrefix(s, begin+" ") })
}

func network(line string) (netip.Prefix, bool) {
	words := strings.Fields(line)
	if len(words) < 4 || words[0] != "ip" || words[1] != "address" {
		return netip.Prefix{}, false
	}
	addr, err := netip.ParseAddr(words[2])
	bits := map[string]int{"255.0.0.0": 8, "255.255.0.0": 16, "255.255.255.0": 24}[words[3]]
	if err != nil || bits == 0 {
		return netip.Prefix{}, false
	}
	return netip.PrefixFrom(addr, bits).Masked(), true
}

// --- VRFs ---------------------------------------------------------------------

var portVRFRe = regexp.MustCompile(`^(?:ip vrf forwarding|vrf forwarding|vrf member) (\S+)$`)

func vrfOf(lines []string, port string) string {
	at, end, _ := findBlock(lines, []string{port})
	for _, ln := range lines[at:end] {
		if m := portVRFRe.FindStringSubmatch(strings.TrimSpace(ln)); m != nil {
			return m[1]
		}
	}
	return ""
}

// intoVRF puts an interface into a VRF, or takes it out, and its addresses away.
func intoVRF(lines []string, port, line string) []string {
	in := []string{port}
	had := false
	lines = without(lines, in, func(s string) bool {
		address := strings.HasPrefix(s, "ip address ")
		had = had || address
		return address || portVRFRe.MatchString(s)
	})
	if had {
		lines = insert(lines, in, "no ip address")
	}
	if line != "" {
		lines = insert(insert(lines, nil, port), in, line)
	}
	return lines
}

// withoutVRF takes a VRF away with all that is in it.
func withoutVRF(lines []string, name string) []string {
	for _, port := range blocks(lines, "interface") {
		if vrfOf(lines, port) == name {
			lines = intoVRF(lines, port, "")
		}
	}
	for _, router := range blocks(lines, "router") {
		lines = without(lines, []string{router}, func(s string) bool { return s == "address-family ipv4 vrf "+name })
	}
	return without(lines, nil, func(s string) bool {
		return s == "vrf definition "+name || strings.HasPrefix(s, "ip route vrf "+name+" ")
	})
}

// --- VLANs, routes, neighbours --------------------------------------------------

// ungroup writes the VLANs that have their contents in common one by one.
func ungroup(lines []string) []string {
	var out []string
	for i := 0; i < len(lines); {
		next := i + 1
		if m := vlanRe.FindStringSubmatch(lines[i]); m != nil {
			next = lineEnd(lines, i)
			if vlans := vlansOf(m[1]); len(vlans) > 1 && next > i+1 {
				for _, v := range vlans {
					out = append(append(out, "vlan "+strconv.Itoa(v)), lines[i+1:next]...)
				}
				i = next
				continue
			}
		}
		out = append(out, lines[i:next]...)
		i = next
	}
	return out
}

// hopOf is a route without what else is said about it.
func hopOf(cmd string) string {
	words := strings.Fields(cmd)
	if len(words) < 5 || words[0] != "ip" || words[1] != "route" {
		return ""
	}
	n := 5
	if words[2] == "vrf" {
		n = 7
	}
	return strings.Join(words[:min(n, len(words))], " ")
}

var activeRe = regexp.MustCompile(`^neighbor (\S+) activate$`)

// activeAlone is where a neighbour is active without being told. There the device shows
// that it is not.
func activeAlone(in []string) bool { return len(in) == 2 && in[1] == "address-family ipv4" }

// groupOf is the neighbours that are in a group.
func groupOf(lines []string, in []string, group string) (peers []string) {
	at, end, _ := findBlock(lines, in)
	for _, ln := range lines[at:end] {
		if words := strings.Fields(ln); len(words) == 4 && words[0] == "neighbor" && words[2] == "peer-group" && words[3] == group {
			peers = append(peers, words[1])
		}
	}
	return peers
}

// wantsConfirmed reports the command that IOS asks back about.
func (d *Device) wantsConfirmed(cmd string) bool {
	return d.isIOS() && begins(cmd, "no username ") && len(strings.Fields(cmd)) == 3
}
