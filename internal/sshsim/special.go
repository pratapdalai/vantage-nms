package sshsim

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Commands that do something else than adding or taking away one line. Every one of these
// has undone more, or less, than a plan made by comparing lines expected of it. They are
// modelled on the documentation of the platforms.

var (
	numberedRe = regexp.MustCompile(`^access-list (\d+)\b`)
	vlanRe     = regexp.MustCompile(`^vlan ([\d,-]+)$`)
)

// featureOf is the commands that NX-OS does not know until a feature is on.
var featureOf = map[string]string{"hsrp": "feature hsrp", "vpc": "feature vpc"}

// special applies one of them. ok is false for any other command.
func (d *Device) special(lines []string, cmd string, path []string) (after []string, at []string, reply string, ok bool) {
	subject, no := strings.CutPrefix(cmd, "no ")
	words := strings.Fields(subject)
	if len(words) == 0 {
		return nil, nil, "", false
	}
	in, _ := d.place(subject, path)
	if len(path) == 1 && begins(path[0], "interface ") && portVRFRe.MatchString(subject) {
		if no {
			return intoVRF(lines, path[0], ""), path, "", true
		}
		name := portVRFRe.FindStringSubmatch(subject)[1]
		if findLine(lines, 0, len(lines), "vrf definition "+name, false) < 0 {
			return lines, path, "% VRF " + name + " does not exist or does not have a RD.", true
		}
		return intoVRF(lines, path[0], subject), path, "", true
	}
	if len(path) == 1 && vlanRe.MatchString(path[0]) && len(in) == 1 {
		// What is said about several VLANs is said about each.
		if vlans := vlansOf(path[0][5:]); len(vlans) > 1 {
			for _, v := range vlans {
				one := []string{"vlan " + strconv.Itoa(v)}
				if no {
					lines = without(lines, one, func(s string) bool { return s == subject })
				} else {
					lines = insert(insert(lines, nil, one[0]), one, cmd)
				}
			}
			return lines, path, "", true
		}
	}
	if !no {
		if why := d.taken(lines, in, cmd); why != "" {
			return lines, path, why, true
		}
	}
	nxos := d.Platform == "cisco_nxos"
	ios := d.Platform == "cisco_ios" || d.Platform == "cisco_iosxe"
	if f := featureOf[words[0]]; nxos && f != "" && findLine(lines, 0, len(lines), f, false) < 0 {
		return lines, path, "% Invalid command at '^' marker.", true
	}
	if cmd == "aaa root" || cmd == "enable password" {
		return lines, path, "% Incomplete command", true
	}

	switch {
	case d.Platform == "arista_eos" && strings.HasPrefix(cmd, "!!"):
		return insert(lines, path, cmd), path, "", true
	case d.Platform == "arista_eos" && cmd == "no comment":
		return without(lines, path, func(s string) bool { return strings.HasPrefix(s, "!!") }), path, "", true
	case cmd[0] == '!':
		return lines, path, "", true

	case !no && words[0] == "banner" && d.Platform != "arista_eos" && len(words) > 2:
		// All on one line. What follows the second delimiter is not looked at.
		kind := "banner " + words[1]
		rest := strings.TrimSpace(strings.TrimPrefix(cmd, kind))
		text, _, _ := strings.Cut(rest[1:], rest[:1])
		lines = without(lines, nil, func(s string) bool { return strings.HasPrefix(s, kind+" ") })
		return insert(lines, nil, kind+" "+shownDelim+text+shownDelim), nil, "", true
	case no && len(words) > 1 && isNamed(lines, words):
		return lines, path, "% " + words[len(words)-1] + " is being used", true

	case no && numberedRe.MatchString(subject):
		// Whatever comes after the number.
		list := numberedRe.FindString(subject)
		return without(lines, nil, func(s string) bool { return strings.HasPrefix(s, list+" ") }), nil, "", true
	case words[0] == "username" && (len(words) > 2 || no && len(words) == 2):
		after, reply = d.onAccount(lines, subject, no)
		return after, nil, reply, true
	case no && len(words) == 3 && strings.HasPrefix(subject, "vrf definition "):
		return withoutVRF(lines, words[2]), nil, "", true
	case !no && len(in) == 0 && hopOf(cmd) != "":
		// The same hop once more is the same route.
		return insert(without(lines, nil, func(s string) bool { return hopOf(s) == hopOf(cmd) }), nil, cmd), nil, "", true
	case activeAlone(in) && activeRe.MatchString(subject) && hasPeer(lines, in, words[1]):
		lines = without(lines, in, func(s string) bool { return strings.TrimPrefix(s, "no ") == subject })
		return insert(insert(lines, in[:1], in[1]), in, cmd), path, "", true
	case no && len(words) == 3 && words[0] == "neighbor" && words[2] == "peer-group" && hasPeer(lines, in, words[1]):
		for _, peer := range append(groupOf(lines, in, words[1]), words[1]) {
			lines = withoutPeer(lines, in, peer)
		}
		return lines, in, "", true

	case len(in) == 0 && vlanRe.MatchString(subject):
		vlans := vlansOf(vlanRe.FindStringSubmatch(subject)[1])
		if no && slices.Contains(vlans, 1) {
			return lines, nil, "% Default VLAN 1 may not be deleted.", true
		}
		if no {
			return d.showVLANs(lines, nil, vlans), nil, "", true
		}
		return d.showVLANs(lines, vlans, nil), []string{cmd}, "", true

	case ios && no && words[0] == "redistribute" && len(words) == 2:
		return without(lines, in, func(s string) bool { return s == subject || strings.HasPrefix(s, subject+" ") }), path, "", true
	case ios && words[0] == "redistribute" && len(words) > 1 && len(in) > 0:
		// What is said about one source adds up, and "no" takes off the options it names
		// and goes on redistributing the routes.
		source := strings.Join(words[:2], " ")
		subnets, routeMap, had := false, "", false
		at := func(s string) (bool, string) {
			_, name, _ := strings.Cut(s, " route-map ")
			return strings.Contains(s, " subnets"), name
		}
		lines = without(lines, in, func(s string) bool {
			if s != source && !strings.HasPrefix(s, source+" ") {
				return false
			}
			had = true
			subnets, routeMap = at(s)
			return true
		})
		if no && !had {
			return lines, path, "", true
		}
		s, m := at(subject)
		subnets = subnets && !(no && s) || !no && s
		if m != "" {
			routeMap = map[bool]string{true: "", false: m}[no]
		}
		shown := source
		if subnets {
			shown += " subnets"
		}
		if routeMap != "" {
			shown += " route-map " + routeMap
		}
		for k := 1; k <= len(in); k++ {
			lines = insert(lines, in[:k-1], in[k-1])
		}
		return insert(lines, in, shown), in, "", true

	case len(in) == 1 && begins(in[0], "interface "):
		after, reply, ok = d.onInterface(lines, in, subject, no)
		return after, in, reply, ok
	}
	return nil, nil, "", false
}

const allowed = "switchport trunk allowed vlan"

func (d *Device) onInterface(lines []string, in []string, subject string, no bool) (after []string, reply string, ok bool) {
	isAddress := func(s string) bool { return strings.HasPrefix(s, "ip address ") }
	isSecond := func(s string) bool { return isAddress(s) && strings.HasSuffix(s, " secondary") }
	at, end, there := findBlock(lines, in)
	has := func(is func(string) bool) bool {
		return there && slices.ContainsFunc(lines[at:end], func(s string) bool { return is(strings.TrimSpace(s)) })
	}
	switch {
	case subject == "ip address" && no:
		lines = without(lines, in, isAddress)
		return insert(insert(lines, nil, in[0]), in, "no ip address"), "", true
	case isAddress(subject) && no && !isSecond(subject):
		if has(isSecond) {
			return lines, "Must delete secondary before deleting primary", true
		}
	case isAddress(subject) && !no && !isSecond(subject):
		if has(func(s string) bool { return s == subject+" secondary" }) {
			return lines, "% Address is a secondary one of this interface", true
		}
		lines = without(lines, in, func(s string) bool {
			return isAddress(s) && !isSecond(s) || s == "no ip address"
		})
		return insert(insert(lines, nil, in[0]), in, subject), "", true
	case strings.HasPrefix(subject, allowed):
		is := func(s string) bool { return strings.HasPrefix(s, allowed) }
		if no {
			return without(lines, in, is), "", true
		}
		if !strings.HasPrefix(subject, allowed+" add ") {
			lines = without(lines, in, is)
		}
		return insert(insert(lines, nil, in[0]), in, subject), "", true
	case subject == "switchport", d.Platform == "cisco_nxos" && subject == "shutdown":
		return d.onPort(lines, in, subject, no), "", true
	}
	return nil, "", false
}

// onPort shuts a port down or makes it routed. NX-OS shows whether it is shut down only
// where that is not what such a port is by itself.
func (d *Device) onPort(lines []string, in []string, subject string, no bool) []string {
	is := func(line string) func(string) bool { return func(s string) bool { return s == line } }
	lines = insert(lines, nil, in[0])
	has := func(line string) bool {
		at, end, _ := findBlock(lines, in)
		return findLine(lines, at, end, line, false) >= 0
	}
	downAlone := func() bool {
		return begins(in[0], "interface vlan") || strings.Contains(in[0], ".") || has("no switchport")
	}
	down := has("shutdown") || downAlone() && !has("no shutdown")
	if subject == "shutdown" {
		down = !no
	} else {
		lines = without(lines, in, is("no switchport"))
		if no {
			lines = insert(lines, in, "no switchport")
		} else {
			lines = without(lines, in, func(s string) bool { return strings.HasPrefix(s, "ip address ") || s == "no ip address" })
		}
	}
	if d.Platform != "cisco_nxos" {
		return lines
	}
	lines = without(without(lines, in, is("shutdown")), in, is("no shutdown"))
	if down != downAlone() {
		lines = insert(lines, in, map[bool]string{true: "shutdown", false: "no shutdown"}[down])
	}
	return lines
}

func setsLogin(s string) bool {
	return strings.Contains(s, " password ") || strings.Contains(s, " secret ") || strings.Contains(s, " privilege ") ||
		strings.HasSuffix(s, " nopassword")
}

// isNamed reports a definition that something else still names.
func isNamed(lines, words []string) bool {
	name := words[len(words)-1]
	uses := map[string]string{"class-map": "class", "policy-map": "service-policy", "object-group": "permit"}[words[0]]
	return uses != "" && slices.ContainsFunc(lines, func(s string) bool {
		have := strings.Fields(s)
		return len(have) > 1 && have[0] == uses && slices.Contains(have[1:], name)
	})
}

// without takes out the lines of one block, and what is in them.
func without(lines, path []string, is func(string) bool) []string {
	at, end, ok := findBlock(lines, path)
	if !ok {
		return lines
	}
	out := slices.Clone(lines[:at])
	depth := -1
	for i := at; i < end; {
		have := strings.TrimSpace(lines[i])
		in := len(indentation(lines[i]))
		if have != "" && depth < 0 {
			depth = in
		}
		next := i + 1
		if have != "" && in == depth {
			next = lineEnd(lines, i)
			if is(have) {
				i = next
				continue
			}
		}
		out = append(out, lines[i:next]...)
		i = next
	}
	return append(out, lines[end:]...)
}

// showVLANs adds and removes VLANs. They are shown in one list, on NX-OS all of them and
// elsewhere the ones there is nothing else to say about.
func (d *Device) showVLANs(lines []string, add, remove []int) []string {
	have, named := map[int]bool{}, map[int]bool{}
	first := ""
	for i, ln := range lines {
		m := vlanRe.FindStringSubmatch(ln)
		if m == nil {
			continue
		}
		own := lineEnd(lines, i) > i+1
		if first == "" && !own {
			first = ln
		}
		for _, v := range vlansOf(m[1]) {
			have[v] = true
			named[v] = named[v] || own
		}
	}
	for _, v := range add {
		have[v] = true
	}
	for _, v := range remove {
		delete(have, v)
	}
	if d.Platform == "cisco_nxos" {
		have[1] = true // always listed
	}
	var shown []int
	for v := range have {
		if d.Platform == "cisco_nxos" || !named[v] {
			shown = append(shown, v)
		}
	}
	slices.Sort(shown)
	list := make([]string, len(shown))
	for i, v := range shown {
		list[i] = strconv.Itoa(v)
	}
	line := fmt.Sprintf("vlan %s", strings.Join(list, ","))

	var out []string
	put := len(shown) == 0
	for i := 0; i < len(lines); {
		m := vlanRe.FindStringSubmatch(lines[i])
		next := lineEnd(lines, i)
		switch {
		case m == nil:
			next = i + 1
			out = append(out, lines[i])
		case next == i+1: // in the list
			if !put && lines[i] == first {
				out, put = append(out, line), true
			}
		case !slices.ContainsFunc(vlansOf(m[1]), func(v int) bool { return !have[v] }):
			out = append(out, lines[i:next]...)
		}
		i = next
	}
	if !put {
		out = addTopLevel(out, line)
	}
	return out
}

func vlansOf(list string) []int {
	var out []int
	for _, part := range strings.Split(list, ",") {
		from, to, ranged := strings.Cut(part, "-")
		lo := atoiSafe(from)
		hi := lo
		if ranged {
			hi = atoiSafe(to)
		}
		for v := lo; v <= hi && v < 4095; v++ {
			out = append(out, v)
		}
	}
	return out
}
