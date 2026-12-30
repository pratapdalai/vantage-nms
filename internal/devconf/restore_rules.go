package devconf

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/pratapdalai/vantage-nms/internal/drivers"
	"github.com/pratapdalai/vantage-nms/internal/model"
)

// What is known about particular commands.
//
// "no" and the line undoes most of them. Here are the ones for which it does something
// else: it takes away more than the line says, or less, or it is not needed, or it is
// refused. What a device does is taken from the documentation of the platforms. Where a
// command could do harm if that is wrong nothing is sent, and the read-back reports the
// difference.

// ErrBannerEnds is a banner that the device would end before its text does.
var ErrBannerEnds = errors.New(
	"the text of a banner contains the character that ends it, and the device would take the rest for commands")

// --- Text over several lines --------------------------------------------------

// textAt reports text that starts at a line and that a device takes in without printing a
// prompt: the line it ends on, and what "no" is said to in order to remove it.
func textAt(lines []string, i int) (end int, undo string, ok bool) {
	if kind, _, end, ok := bannerAt(lines, i); ok {
		return end, kind, true
	}
	text := strings.TrimSpace(lines[i])
	closes := ""
	if m := textRe.FindStringSubmatch(text); m != nil {
		delim, ok := bannerDelim(m[2])
		if !ok {
			return i, "", false
		}
		for k := i; k < len(lines) && k-i <= maxProseLines; k++ {
			ln := lines[k]
			if k == i {
				ln = m[2][len(delim):]
			}
			if strings.Contains(ln, delim) {
				return k, m[1], true
			}
		}
		return i, "", false
	}
	switch {
	case text == "action bash", strings.HasPrefix(text, "code unit "):
		undo, closes = text, "EOF"
	case strings.HasPrefix(text, "macro name "):
		undo, closes = text, "@"
	case strings.HasPrefix(text, "banner ") && isIndentedLine(lines[i]):
		// That of a VPN group. It has no kind, only its delimiter.
		rest := strings.TrimSpace(text[len("banner "):])
		if rest == "" {
			return i, "", false
		}
		delim, ok := bannerDelim(rest)
		if !ok {
			return i, "", false
		}
		if strings.Contains(rest[len(delim):], delim) {
			return i, "banner", true
		}
		undo, closes = "banner", delim
	default:
		return i, "", false
	}
	for k := i + 1; k < len(lines) && k-i <= maxProseLines; k++ {
		if strings.TrimSpace(lines[k]) == closes || undo == "banner" && strings.Contains(lines[k], closes) {
			return k, undo, true
		}
	}
	return i, "", false
}

// textRe is text between two delimiters that is not one of the banners of the device.
var textRe = regexp.MustCompile(`^(banner text|aaa authentication (?:banner|fail-message)) (\S.*)$`)

// isDelimited reports text that ends at a character of its own choice, by what removes it.
func isDelimited(undo string) bool {
	return strings.HasPrefix(undo, "banner") || strings.HasPrefix(undo, "aaa authentication ")
}

// endsEarly reports a banner that a device takes for shorter than it is. The delimiter is
// one character. "^C", which is how IOS shows it, is a caret to a device it is typed into,
// and a caret in the text then ends the banner there.
func endsEarly(lines []string) bool {
	words := strings.Fields(lines[0])
	rest := ""
	if m := textRe.FindStringSubmatch(strings.TrimSpace(lines[0])); m != nil {
		rest = m[2]
	} else if m := bannerRe.FindStringSubmatch(lines[0]); m != nil {
		rest = m[1]
	} else if len(words) > 1 && words[0] == "banner" {
		rest = words[1]
	}
	if rest == "" || len(lines) < 2 {
		return false // ended by EOF, or on the line it began
	}
	delim := string([]rune(rest)[0])
	for i, ln := range lines[:len(lines)-1] {
		if i == 0 {
			_, ln, _ = strings.Cut(ln, delim)
		}
		if strings.Contains(ln, delim) {
			return true
		}
	}
	return false
}

// noteMark begins a comment that EOS keeps with a block. Any other comment is only there to
// separate blocks, and is not kept.
const noteMark = "!!"

func isNote(text string, d *drivers.Driver) bool {
	return d.Key == "arista_eos" && strings.HasPrefix(text, noteMark)
}

// --- Lines that belong together -----------------------------------------------

const allowedVLANs = "switchport trunk allowed vlan"

var numberedACLRe = regexp.MustCompile(`^access-list \d+ `)

// foldLists makes one command of every numbered access list. "no access-list 10 permit
// 10.0.0.1" does not take that entry away on IOS: it takes away list 10.
func foldLists(nodes []*diffNode) []*diffNode {
	lists := map[string]*diffNode{}
	return slices.DeleteFunc(nodes, func(n *diffNode) bool {
		if len(n.kids) > 0 || !numberedACLRe.MatchString(n.key) {
			return false
		}
		name := strings.Join(strings.Fields(n.key)[:2], " ")
		if first := lists[name]; first != nil {
			first.also(n)
			return true
		}
		n.undo, n.slot = name, name
		lists[name] = n
		return false
	})
}

// nameSlots marks the lines another line takes the place of. "no" to the first of the two
// is not needed there, and for some of them it does harm: an interface without an address,
// a neighbour gone with all that is said about it, an account nobody can log in with.
func nameSlots(block *diffNode, depth int) {
	var allowed *diffNode
	block.kids = slices.DeleteFunc(block.kids, func(n *diffNode) bool {
		if len(n.kids) > 0 {
			nameSlots(n, depth+1)
			return false
		}
		if n.slot != "" || len(n.more) > 0 {
			return false
		}
		words := strings.Fields(n.key)
		switch {
		case strings.HasPrefix(n.key, allowedVLANs+" "):
			// A long list is shown as one line and more that add to it.
			if len(words) > 4 && words[4] == "add" && allowed != nil {
				allowed.also(n)
				return true
			}
			n.undo, n.slot, allowed = allowedVLANs, allowedVLANs, n
		case n.key == "no ip address", strings.HasPrefix(n.key, "ip address ") && !isSecondary(n):
			if depth > 0 {
				n.slot = "ip address"
			}
		case isMembership(words):
			n.slot = strings.Join(words[:3], " ")
		case depth == 0 && len(words) > 2 && words[0] == "username" &&
			slices.ContainsFunc(words[2:], func(s string) bool {
				return s == "password" || s == "secret" || s == "nopassword" || s == "privilege"
			}):
			n.slot = strings.Join(words[:2], " ")
			n.undo = n.slot
		case depth == 0 && len(words) == 2 && (words[0] == "hostname" || words[0] == "switchname"):
			n.slot = "hostname"
		case depth == 0 && strings.HasPrefix(n.key, "ip default-gateway "):
			n.slot = "ip default-gateway"
		default:
			if to, hop := routeOf(n.key); hop != "" {
				n.slot = to
			}
		}
		return false
	})
}

func isSecondary(n *diffNode) bool { return slices.Contains(strings.Fields(n.key), "secondary") }

// isMembership reports a line that makes a BGP neighbour, by its number or by the group it
// is in: "neighbor 10.0.0.1 remote-as 65001", "neighbor 10.0.0.1 peer-group SPINE", and
// "peer group" in two words on EOS.
func isMembership(words []string) bool {
	return len(words) > 3 && words[0] == "neighbor" && (words[2] == "remote-as" ||
		words[2] == "peer-group" || len(words) > 4 && words[2] == "peer" && words[3] == "group")
}

// isGroup reports the line that makes a group of BGP neighbours.
func isGroup(words []string) bool {
	return len(words) == 3 && words[0] == "neighbor" && words[2] == "peer-group" ||
		len(words) == 4 && words[0] == "neighbor" && words[2] == "peer" && words[3] == "group"
}

// inGroup is the group that a line puts a neighbour in, "" for any other line.
func inGroup(words []string) string {
	if isMembership(words) && words[2] != "remote-as" {
		return words[len(words)-1]
	}
	return ""
}

// rankIn is a line, or less than that, where lines that have it in common have to stay in
// the order they are in: the first entry of an access list that matches decides, and the
// first image that can be loaded is started.
//
// Order counts between lines of one kind unless it is known not to. Taken for a difference
// where it is none, it is reported and somebody looks. The other way about, a router starts
// the wrong image after a restore that was called good.
func rankIn(in string, n *diffNode) string {
	switch {
	case classesAreOrdered(in), orderedInRe.MatchString(in):
		return ""
	case len(n.kids) > 0, strings.HasPrefix(in, "object-group "), anyOrderRe.MatchString(n.key):
		return n.key
	}
	first, rest, _ := strings.Cut(n.key, " ")
	second, _, _ := strings.Cut(rest, " ")
	return first + " " + second
}

var (
	orderedInRe = regexp.MustCompile(`^(?:(?:ip|ipv6|mac|arp) access-list|aaa group server) `)
	anyOrderRe  = regexp.MustCompile(`^(?:no|aaa|access-list|alias|area|class-map|crypto (?:ipsec transform-set|isakmp key)|errdisable|event manager|feature|hsrp|ip (?:address|dhcp|flow-export|helper-address|host|http|igmp|inspect|nat|ospf|pim|prefix-list|route|sla|ssh|vrf)|ipv6|logging|mac address-table|match|monitor session|neighbor|network|ntp|passive-interface|policy-map|privilege|redistribute|route-map|route-target|service|snmp-server|spanning-tree|standby|switchport|username|vlan|vrf (?:context|definition|instance)) `)
	// lastInRe is lines of which a new one goes to the end, and which can be taken out for
	// a moment to be put back after it.
	lastInRe = regexp.MustCompile(`^(?:boot system|ip name-server|ip domain[ -]list|set peer) `)
)

// change writes a line over another for the same slot.
func (w *differ) change(path []step, p pair) {
	if _, is := routeOf(p.to.key); is != "" {
		// There is a way there all the time, which can be the way to the collector. The
		// same hop with something else said about it is the same route to the device.
		w.write(path, p.to, 0)
		if _, was := routeOf(p.from.key); was != is {
			w.put(model.PlanRemove, path, negate(p.from.text, w.neg), w.aroundFrom[p.from.line])
		}
		return
	}
	switch {
	case strings.HasPrefix(p.to.slot, "username "):
		w.account(path, p)
		return
	case p.to.slot == noteMark, numberedACLRe.MatchString(p.to.key):
		if strings.HasPrefix(p.to.key, p.from.key+"\n") && p.to.slot != noteMark {
			w.write(path, p.to, len(p.from.more)+1) // entries go to the end of a list
			return
		}
		w.put(model.PlanRemove, path, p.from.text[:indentOf(p.from.text)]+w.neg+p.from.undo,
			w.aroundFrom[p.from.line])
	}
	w.write(path, p.to, 0)
}

// --- Accounts -----------------------------------------------------------------

// login is what a line says about an account.
type login struct {
	kind            string // of its credential
	privilege, role string
	more            string // anything else
}

func loginOf(key string) (l login) {
	words := strings.Fields(key)
	for i := 2; i < len(words); i++ {
		next := ""
		if i+1 < len(words) {
			next = words[i+1]
		}
		switch words[i] {
		case "privilege":
			l.privilege = next
			i++
		case "role":
			l.role = next
			i++
		case "nopassword":
			l.kind = words[i]
		case "password", "secret":
			l.kind = words[i]
			i++
			if len(next) <= 2 || next == "sha512" || next == "sha256" || next == "scrypt" {
				i++ // how it is encrypted comes first
			}
		default:
			l.more += " " + words[i]
		}
	}
	return l
}

// remade reports an account that has to go before it can be what the target says. IOS does
// not take a password where there is a secret.
func (w *differ) remade(p pair) bool {
	if !p.changed() || !strings.HasPrefix(p.to.slot, "username ") ||
		w.platform != "cisco_ios" && w.platform != "cisco_iosxe" {
		return false
	}
	was, is := loginOf(p.from.key), loginOf(p.to.key)
	return was.kind != "" && was.kind != is.kind || was.more != "" && was.more != is.more
}

// account writes one line about an account over another. What it says adds to what there
// is, so a privilege or a role that it no longer says has to be taken away: a restore that
// is to make an administrator an ordinary user must not leave one.
func (w *differ) account(path []step, p pair) {
	name, around := p.to.slot, w.aroundFrom[p.from.line]
	was, is := loginOf(p.from.key), loginOf(p.to.key)
	if w.remade(p) {
		w.put(model.PlanRemove, path, w.neg+name, around)
		w.write(path, p.to, 0)
		return
	}
	if was.privilege != "" && was.privilege != "1" && is.privilege == "" {
		w.put(model.PlanAdd, path, name+" privilege 1", around)
	}
	w.write(path, p.to, 0)
	switch had := name + " role " + was.role; {
	case was.role == "" || was.role == is.role:
	case w.platform == "cisco_nxos":
		if !w.wanted[had] { // on a line of its own
			w.put(model.PlanRemove, path, w.neg+had, around)
		}
	case is.role == "": // elsewhere there is one role
		w.put(model.PlanRemove, path, w.neg+name+" role", around)
	}
}

// accountsAgain is a level in which what else is said about an account that goes, or is
// made anew, has still to come.
func (w *differ) accountsAgain(level []pair) []pair {
	lost := map[string]bool{}
	for _, p := range level {
		if w.remade(p) {
			lost[p.to.slot] = true
		} else if p.to == nil && strings.HasPrefix(p.from.slot, "username ") {
			lost[p.from.slot] = true
		}
	}
	if len(lost) == 0 {
		return level
	}
	out := slices.Clone(level)
	for i, p := range out {
		if p.from == nil || p.from.slot != "" {
			continue
		}
		words := strings.Fields(p.from.key)
		if len(words) < 3 || !lost[strings.Join(words[:2], " ")] {
			continue
		}
		if out[i].from = nil; p.to == nil {
			out[i].to = nil // gone with the account
		}
	}
	return slices.DeleteFunc(out, func(p pair) bool { return p == pair{} })
}

// --- What there can be only one of ---------------------------------------------

// isUnique reports a line of a block that no other block can have as well.
func (w *differ) isUnique(block, key string) bool {
	switch {
	case strings.HasPrefix(block, "vlan "):
		return strings.HasPrefix(key, "name ") && w.platform != "arista_eos" || strings.HasPrefix(key, "vn-segment ")
	case strings.HasPrefix(block, "interface "):
		return w.platform == "cisco_nxos" && strings.HasPrefix(key, "vpc ") && len(strings.Fields(key)) == 2
	case isVRF(block):
		return strings.HasPrefix(key, "rd ") && key != "rd auto"
	}
	return false
}

// release takes such a line out of the block that has it before another one gets it. A
// device refuses the second.
func (w *differ) release(from, to []*diffNode) {
	holder, stays := map[string]string{}, map[string]bool{}
	for _, n := range to {
		stays[n.key] = true
		for _, k := range n.kids {
			if w.isUnique(n.key, k.key) {
				holder[k.key] = n.key
			}
		}
	}
	if len(holder) == 0 {
		return
	}
	for _, n := range from {
		if !stays[n.key] && !strings.HasPrefix(n.key, "vlan ") {
			continue // an interface goes before anything comes, for a VRF see replacedVRFs
		}
		n.kids = slices.DeleteFunc(n.kids, func(k *diffNode) bool {
			next := holder[k.key]
			if next == "" || next == n.key || !w.isUnique(n.key, k.key) {
				return false
			}
			path := w.into(nil, pair{from: n}, true)
			w.goTo(path)
			w.put(model.PlanRemove, path, negate(k.text, w.neg), w.aroundFrom[k.line])
			return true
		})
	}
}

func isVRF(key string) bool {
	return strings.HasPrefix(key, "vrf ") || strings.HasPrefix(key, "ip vrf ")
}

// vrfIn is the VRF a line names, "" if it names none.
func vrfIn(key string) string {
	line, _, _ := strings.Cut(key, "\n")
	words := strings.Fields(line)
	i := slices.IndexFunc(words, func(s string) bool { return s == "vrf" || s == "use-vrf" })
	if i < 0 {
		return ""
	}
	for i++; i < len(words); i++ {
		if !slices.Contains([]string{"forwarding", "member", "definition", "context", "instance"}, words[i]) {
			return words[i]
		}
	}
	return ""
}

// replacedVRFs takes away a VRF whose route distinguisher another one gets, after all that
// names it. Without its route distinguisher it would lose its routing protocols as well, so
// that is not taken away by itself. It returns what is done with by then.
func (w *differ) replacedVRFs(level []pair, coming *arrivals) map[*diffNode]bool {
	wanted := map[string]bool{}
	for _, p := range level {
		if p.to == nil || !isVRF(p.to.key) {
			continue
		}
		for _, k := range p.to.kids {
			if w.isUnique(p.to.key, k.key) {
				wanted[k.key] = true
			}
		}
	}
	var going, using []pair
	names := map[string]bool{}
	for _, p := range level {
		if p.to == nil && isVRF(p.from.key) &&
			slices.ContainsFunc(p.from.kids, func(k *diffNode) bool { return wanted[k.key] }) {
			going = append(going, p)
			names[vrfIn(p.from.key)] = true
		}
	}
	if len(going) == 0 {
		return nil
	}
	var uses func(n *diffNode) bool
	uses = func(n *diffNode) bool { return names[vrfIn(n.key)] || slices.ContainsFunc(n.kids, uses) }
	done := map[*diffNode]bool{}
	for _, p := range level {
		if p.from != nil && !isVRF(p.from.key) && !p.changed() && uses(p.from) {
			using = append(using, p)
			done[p.from] = true
		}
	}
	w.removals(nil, using, coming)
	w.removals(nil, going, coming)
	for _, p := range going {
		done[p.from] = true
	}
	return done
}

// --- Addresses and routes -----------------------------------------------------

// addressOf is the network an interface is in by one of its lines.
func addressOf(key string) (netip.Prefix, bool) {
	words := strings.Fields(key)
	if len(words) < 3 || words[1] != "address" || words[0] != "ip" && words[0] != "ipv6" {
		return netip.Prefix{}, false
	}
	p, err := netip.ParsePrefix(words[2])
	if err != nil {
		if len(words) < 4 {
			return netip.Prefix{}, false
		}
		addr, err1 := netip.ParseAddr(words[2])
		mask, err2 := netip.ParseAddr(words[3])
		if err1 != nil || err2 != nil || !addr.Is4() || !mask.Is4() {
			return netip.Prefix{}, false
		}
		bits := 0
		for _, b := range mask.As4() {
			for ; b&0x80 != 0; b <<= 1 {
				bits++
			}
		}
		p = netip.PrefixFrom(addr, bits)
	}
	return p.Masked(), !p.Addr().IsLinkLocalUnicast()
}

// setsVRF reports the line of an interface that says which VRF it is in.
func setsVRF(n *diffNode) bool {
	return n != nil && (strings.HasPrefix(n.key, "vrf ") || strings.HasPrefix(n.key, "ip vrf forwarding "))
}

// vrfAt is the VRF an interface is in, "" for none.
func vrfAt(port *diffNode) string {
	if i := slices.IndexFunc(port.kids, setsVRF); i >= 0 {
		return vrfIn(port.kids[i].key)
	}
	return ""
}

// network is one in the VRF it is in.
type network struct {
	vrf string
	netip.Prefix
}

// networks calls f with every network of every interface.
func networks(nodes []*diffNode, f func(port *diffNode, net network)) {
	for _, n := range nodes {
		if !strings.HasPrefix(n.key, "interface ") {
			continue
		}
		vrf := vrfAt(n)
		for _, k := range n.kids {
			if p, ok := addressOf(k.key); ok {
				f(n, network{vrf, p})
			}
		}
	}
}

// freeAddresses takes the addresses of an interface away before another interface gets one
// in the same network. A device refuses networks that overlap.
func (w *differ) freeAddresses(from, to []*diffNode) {
	type held struct {
		port string
		network
	}
	had, has := map[held]bool{}, map[held]bool{}
	networks(from, func(n *diffNode, net network) { had[held{n.key, net}] = true })
	networks(to, func(n *diffNode, net network) { has[held{n.key, net}] = true })

	comes, goes := map[network]map[string]bool{}, map[network]map[string]bool{}
	add := func(all map[network]map[string]bool, h held) {
		if all[h.network] == nil {
			all[h.network] = map[string]bool{}
		}
		all[h.network][h.port] = true
	}
	for h := range has {
		if !had[h] {
			add(comes, h)
		}
	}
	for h := range had {
		if !has[h] {
			add(goes, h)
		}
	}
	// Networks overlap where one is in the other, so each is looked for in those that are
	// as large or larger.
	around := func(all map[network]map[string]bool, net network, f func(ports map[string]bool)) {
		for bits := net.Bits(); bits >= 0; bits-- {
			larger, _ := net.Addr().Prefix(bits)
			f(all[network{net.vrf, larger}])
		}
	}
	free := map[held]bool{}
	for net, ports := range goes {
		around(comes, net, func(by map[string]bool) {
			for port := range ports {
				if len(by) > 1 || len(by) == 1 && !by[port] {
					free[held{port, net}] = true
				}
			}
		})
	}
	for net, ports := range comes {
		for bits := net.Bits(); bits >= 0; bits-- {
			larger, _ := net.Addr().Prefix(bits)
			by := goes[network{net.vrf, larger}]
			for port := range by {
				if len(ports) > 1 || !ports[port] {
					free[held{port, network{net.vrf, larger}}] = true
					delete(by, port) // once is enough
				}
			}
		}
	}
	if len(free) == 0 {
		return
	}
	target := map[string]*diffNode{}
	for _, n := range to {
		target[n.key] = n
	}
	for _, n := range from {
		if !strings.HasPrefix(n.key, "interface ") || target[n.key] == nil {
			continue // an interface that goes does so before anything comes
		}
		vrf := vrfAt(n)
		isFree := func(k *diffNode) bool {
			p, ok := addressOf(k.key)
			return ok && free[held{n.key, network{vrf, p}}]
		}
		send := func(op model.PushPlanOp, k *diffNode, text string) {
			path := w.into(nil, pair{from: n}, true)
			w.goTo(path)
			w.put(op, path, k.text[:indentOf(k.text)]+text, w.aroundFrom[k.line])
		}
		// Of an address that stays nothing is said: it can be the one that the collector
		// reaches the device by. Only without its first address has an interface to do
		// without the others too.
		first := slices.IndexFunc(n.kids, func(k *diffNode) bool {
			return isFree(k) && strings.HasPrefix(k.key, "ip ") && !isSecondary(k)
		})
		if first >= 0 {
			k := n.kids[first]
			if next := narrower(k, target[n.key]); next != nil && vrfAt(target[n.key]) == vrf {
				send(model.PlanAdd, k, next.key)
				k.key, k.text = next.key, next.text
			} else {
				send(model.PlanRemove, k, w.neg+"ip address")
				n.kids = slices.DeleteFunc(n.kids, func(k *diffNode) bool {
					return strings.HasPrefix(k.key, "ip address ")
				})
			}
		}
		n.kids = slices.DeleteFunc(n.kids, func(k *diffNode) bool {
			if !isFree(k) {
				return false
			}
			send(model.PlanRemove, k, w.neg+k.key)
			return true
		})
	}
}

// narrower is the line that gives an interface the address it has, in a smaller network.
func narrower(k, port *diffNode) *diffNode {
	was, _ := addressOf(k.key)
	i := slices.IndexFunc(port.kids, func(n *diffNode) bool {
		is, ok := addressOf(n.key)
		return ok && !isSecondary(n) && is.Bits() > was.Bits() && hostOf(n.key) == hostOf(k.key)
	})
	if i < 0 {
		return nil
	}
	return port.kids[i]
}

// hostOf is the address in a line that gives one to an interface.
func hostOf(key string) string {
	host, _, _ := strings.Cut(strings.Fields(key)[2], "/")
	return host
}

// addressesAgain is what is said about an interface, with its addresses still to come if
// it goes from one VRF into another. A device takes them away then.
func (w *differ) addressesAgain(in string, level []pair) []pair {
	if !strings.HasPrefix(in, "interface ") || !slices.ContainsFunc(level, func(p pair) bool {
		return p.from == nil && setsVRF(p.to) || p.to == nil && setsVRF(p.from)
	}) {
		return level
	}
	out := slices.Clone(level)
	for i, p := range out {
		if p.to == nil || p.changed() {
			continue
		}
		key := strings.TrimPrefix(p.to.key, "no ")
		if strings.HasPrefix(key, "ip address ") || strings.HasPrefix(key, "ipv6 ") ||
			w.platform == "cisco_nxos" && (strings.HasPrefix(key, "ip ") ||
				strings.HasPrefix(key, "hsrp ") || strings.HasPrefix(key, "vrrp")) {
			out[i].from = nil // on NX-OS with all else that is said about IP
		}
	}
	return out
}

// routeOf takes a static route apart into where it goes and what it goes by, "" for any
// other line.
func routeOf(key string) (to, hop string) {
	words := strings.Fields(key)
	if len(words) < 4 || words[1] != "route" || words[0] != "ip" && words[0] != "ipv6" {
		return "", ""
	}
	isAddress := func(s string) bool { _, err := netip.ParseAddr(s); return err == nil }
	at := 2
	if words[at] == "vrf" {
		at += 2
	}
	if at >= len(words) {
		return "", ""
	}
	if _, err := netip.ParsePrefix(words[at]); err == nil {
		at++
	} else if at+1 < len(words) && isAddress(words[at]) && isAddress(words[at+1]) {
		at += 2 // with a mask
	} else {
		return "", ""
	}
	if at >= len(words) {
		return "", ""
	}
	to, hop = strings.Join(words[:at], " "), words[at]
	if !isAddress(hop) && at+1 < len(words) && isAddress(words[at+1]) {
		hop += " " + words[at+1] // by an interface, to an address
	}
	return to, hop
}

// routesByPort leaves out the routes by an interface that goes. They cannot stay until
// there is another one.
func routesByPort(from, to []*diffNode) {
	gone := map[string]bool{}
	for _, n := range from {
		if name, ok := strings.CutPrefix(n.key, "interface "); ok {
			gone[name] = true
		}
	}
	for _, n := range to {
		delete(gone, strings.TrimPrefix(n.key, "interface "))
	}
	var walk func(nodes []*diffNode)
	walk = func(nodes []*diffNode) {
		for _, n := range nodes {
			if _, hop := routeOf(n.key); hop != "" && gone[strings.Fields(hop)[0]] {
				n.slot = ""
			}
			walk(n.kids)
		}
	}
	walk(from)
}

// counterpart is which of the lines that go a line takes the place of, -1 for none. A
// route takes that of the one by the same hop, and leaves one that has such a route coming.
func counterpart(n *diffNode, from []*diffNode, hops map[string]bool) int {
	to, hop := routeOf(n.key)
	if hop == "" {
		return 0
	}
	byHop := func(same bool) int {
		return slices.IndexFunc(from, func(f *diffNode) bool {
			_, was := routeOf(f.key)
			return was == hop && same || !same && !hops[to+" "+was]
		})
	}
	if i := byHop(true); i >= 0 {
		return i
	}
	return byHop(false)
}

// --- VLANs --------------------------------------------------------------------

// compareVLANs compares the VLANs and not the lines they are listed in. "vlan 10,20" that
// becomes "vlan 10,20,30" is one more VLAN, and "no vlan 10,20" would take down two that
// stay. A VLAN is shown in the list, or as a block with its name, or as both.
func compareVLANs(from, to []*diffNode) ([]*diffNode, []*diffNode) {
	held := func(nodes []*diffNode) (map[int]bool, map[int]bool) {
		all, own := map[int]bool{}, map[int]bool{}
		for _, n := range nodes {
			for _, v := range vlansOf(n) {
				all[v] = true
				if len(n.kids) > 0 {
					own[v] = true
				}
			}
		}
		return all, own
	}
	had, wasOwn := held(from)
	have, own := held(to)
	from, to = splitVLANs(from, to, wasOwn, own)
	var gone, come []int
	for v := 2; v < 4095; v++ {
		if v >= 1002 && v <= 1005 {
			continue // always there
		}
		switch {
		case had[v] && !have[v]:
			gone = append(gone, v)
		case have[v] && !had[v] && !own[v]:
			come = append(come, v)
		}
	}

	lists := func(nodes []*diffNode, vlans []int) []*diffNode {
		var out []*diffNode
		at := slices.IndexFunc(nodes, func(n *diffNode) bool { return vlansOf(n) != nil })
		for _, list := range vlanLists(vlans) {
			out = append(out, &diffNode{line: nodes[at].line, text: "vlan " + list, key: "vlan " + list})
		}
		return out
	}
	var before, after []*diffNode
	listed := false
	for _, n := range from {
		vlans := vlansOf(n)
		if vlans == nil {
			before = append(before, n)
			continue
		}
		if !listed {
			listed = true
			before = append(before, lists(from, gone)...)
		}
		if len(n.kids) > 0 && slices.ContainsFunc(vlans, func(v int) bool { return have[v] }) {
			n.stays = true
			before = append(before, n)
		}
	}
	listed = false
	for _, n := range to {
		if vlansOf(n) == nil {
			after = append(after, n)
			continue
		}
		if !listed {
			listed = true
			after = append(after, lists(to, come)...)
		}
		if len(n.kids) > 0 {
			after = append(after, n)
		}
	}
	return before, after
}

// splitVLANs takes blocks for several VLANs apart, where those are not the same ones on
// both sides. What is said about a VLAN is said about that VLAN, whichever others are shown
// with it. The ones the other side says nothing about stay together.
func splitVLANs(from, to []*diffNode, wasOwn, own map[int]bool) ([]*diffNode, []*diffNode) {
	keys := func(nodes []*diffNode) map[string]bool {
		out := map[string]bool{}
		for _, n := range nodes {
			if len(n.kids) > 0 {
				out[n.key] = true
			}
		}
		return out
	}
	apart := func(nodes []*diffNode, there map[string]bool, both map[int]bool) []*diffNode {
		var out []*diffNode
		for _, n := range nodes {
			vlans := vlansOf(n)
			if len(vlans) < 2 || len(n.kids) == 0 || there[n.key] {
				out = append(out, n)
				continue
			}
			var rest []int
			var lists []string
			for _, v := range vlans {
				if both[v] {
					lists = append(lists, strconv.Itoa(v))
				} else {
					rest = append(rest, v)
				}
			}
			for _, list := range append(vlanLists(rest), lists...) {
				one := *n
				one.text, one.key = "vlan "+list, "vlan "+list
				out = append(out, &one)
			}
		}
		return out
	}
	inFrom, inTo := keys(from), keys(to)
	return apart(from, inTo, own), apart(to, inFrom, wasOwn)
}

func vlansOf(n *diffNode) []int {
	if m := vlansRe.FindStringSubmatch(n.key); m != nil {
		return vlansIn(m[1])
	}
	return nil
}

// vlanLists writes VLANs as these devices do, in lines of a length they accept.
func vlanLists(vlans []int) []string {
	const longest = 180
	var out []string
	line := ""
	for i := 0; i < len(vlans); {
		k := i
		for k+1 < len(vlans) && vlans[k+1] == vlans[k]+1 {
			k++
		}
		part := strconv.Itoa(vlans[i])
		if k > i {
			part = fmt.Sprintf("%d-%d", vlans[i], vlans[k])
		}
		if line != "" && len(line)+len(part) >= longest {
			out, line = append(out, line), ""
		}
		if line != "" {
			line += ","
		}
		line += part
		i = k + 1
	}
	if line != "" {
		out = append(out, line)
	}
	return out
}

// --- Which goes first ---------------------------------------------------------

// usedRe is what other parts of a configuration name. While they do, a device refuses to
// remove it, or removes it from under them.
var usedRe = regexp.MustCompile(`^(?:class-map|policy-map|object-group|vrf (?:definition|context|instance)|ip vrf|route-map|(?:ip |ipv6 |mac )?access-list|(?:ip|ipv6) (?:prefix-list|community-list|extcommunity-list|as-path)|crypto|key chain|aaa group|(?:radius|tacacs|ldap) server|flow|sampler|template|parameter-map|time-range|ip sla \d+|router|vlan \d+|vlan access-map)\b`)

func isUsed(key string) bool { return usedRe.MatchString(key) }

var entryRe = regexp.MustCompile(` (?:seq|permit|deny|description|remark) `)

// nameOf is what a definition is known by to what uses it. One that comes back under the
// same name, as another kind or with another first line, has to make room before that.
func nameOf(key string) string {
	key, _, _ = strings.Cut(key, "\n")
	words := strings.Fields(key)
	last := words[len(words)-1]
	switch {
	case words[0] == "access-list" && len(words) > 1:
		return "access-list " + words[1]
	case len(words) > 2 && words[1] == "access-list":
		return "access-list " + last
	case words[0] == "vrf", strings.HasPrefix(key, "ip vrf "):
		return "vrf " + last
	case words[0] == "class-map", words[0] == "policy-map", words[0] == "object-group":
		return words[0] + " " + last
	case len(words) > 1 && (words[0] == "route-map" || words[0] == "router"):
		return words[0] + " " + words[1]
	case len(words) > 2 && words[0] == "crypto" && words[1] == "map":
		return strings.Join(words[:3], " ")
	}
	if at := entryRe.FindStringIndex(key); at != nil {
		return key[:at[0]]
	}
	return key
}

// removalOrder is the order in which the lines of a level go: the last first, except that
// some are refused as long as another one is there. "Must delete secondary before deleting
// primary" is one answer, and the other is that there is no such neighbour any more.
//
// A group of neighbours takes along its number and the neighbours in it, so nothing is said
// about those, and it goes after all else that is.
func removalOrder(level []pair) []pair {
	type place struct {
		pair
		at int
	}
	var out []place
	second, about := -1, map[string]int{}
	members := map[string][]string{} // of the groups that go
	for _, p := range level {
		if p.to == nil && len(p.from.kids) == 0 {
			if words := strings.Fields(p.from.key); isGroup(words) {
				members[words[1]] = []string{words[1]}
			}
		}
	}
	for _, p := range level {
		if len(members) > 0 && p.from != nil && len(p.from.kids) == 0 {
			words := strings.Fields(p.from.key)
			if all := members[inGroup(words)]; all != nil {
				members[inGroup(words)] = append(all, words[1])
			}
		}
	}
	for i := len(level) - 1; i >= 0; i-- {
		p := level[i]
		if p.from == nil || p.to != nil && (p.changed() || len(p.from.kids) == 0) {
			continue
		}
		if words := strings.Fields(p.from.key); len(p.from.kids) == 0 && isMembership(words) &&
			(members[words[1]] != nil || members[inGroup(words)] != nil) {
			continue
		}
		at := 2 * len(out)
		out = append(out, place{p, at})
		if p.to == nil && strings.HasPrefix(p.from.key, "ip address ") && isSecondary(p.from) {
			second = at
		}
		peersIn(p.from, func(peer string, words []string) {
			if !isMembership(words) && !isGroup(words) || len(p.from.kids) > 0 {
				about[peer] = at
			}
		})
	}
	for i, p := range out {
		if p.to != nil || len(p.from.kids) > 0 {
			continue
		}
		words := strings.Fields(p.from.key)
		switch at, ok := 0, false; {
		case p.from.slot == "ip address":
			out[i].at = max(p.at, second+1)
		case isMembership(words):
			if at, ok = about[words[1]]; ok {
				out[i].at = max(p.at, at+1)
				about[words[1]] = out[i].at
			} else {
				about[words[1]] = p.at
			}
		}
	}
	for i, p := range out {
		if words := strings.Fields(p.from.key); p.to == nil && isGroup(words) {
			for _, peer := range members[words[1]] {
				if at, ok := about[peer]; ok {
					out[i].at = max(out[i].at, at+1)
				}
			}
		}
	}
	slices.SortStableFunc(out, func(a, b place) int { return a.at - b.at })
	pairs := make([]pair, len(out))
	for i, p := range out {
		pairs[i] = p.pair
	}
	return pairs
}

// addressFirst puts another address of an interface before its further ones, one of which
// can be the address it had.
func addressFirst(level []pair) []pair {
	i := slices.IndexFunc(level, func(p pair) bool { return p.changed() && p.to.slot == "ip address" })
	if i <= 0 {
		return level
	}
	k := slices.IndexFunc(level, func(p pair) bool { return p.to != nil && isSecondary(p.to) })
	if k < 0 || k > i {
		return level
	}
	out := slices.Clone(level)
	return slices.Insert(slices.Delete(out, i, i+1), k, level[i])
}

// classesAreOrdered reports a policy whose classes are tried from the first to the last.
// In a queuing or network-qos policy of NX-OS the system says where they stand, and some
// of them cannot be taken out.
func classesAreOrdered(in string) bool {
	return strings.HasPrefix(in, "policy-map ") && !strings.HasPrefix(in, "policy-map type queuing ") &&
		!strings.HasPrefix(in, "policy-map type network-qos ")
}

// --- Neighbours ---------------------------------------------------------------

// peersIn calls f with every line about a BGP neighbour, in a line and in the blocks
// inside it.
func peersIn(n *diffNode, f func(peer string, words []string)) {
	if strings.HasPrefix(n.key, "neighbor ") {
		if words := strings.Fields(n.key); len(words) > 2 {
			f(words[1], words)
		}
	}
	for _, k := range n.kids {
		peersIn(k, f)
	}
}

// again is a level in which the neighbours that a removal took away have still to come.
// The line that makes a neighbour cannot be taken back without the neighbour, and then the
// lines about it that are on both sides have to be sent once more.
func again(level []pair, anew map[string]bool) ([]pair, map[string]bool) {
	var lost map[string]bool
	for _, p := range level {
		if p.to == nil && len(p.from.kids) == 0 {
			if words := strings.Fields(p.from.key); isMembership(words) || isGroup(words) {
				if lost == nil {
					lost = map[string]bool{}
				}
				lost[words[1]] = true
			}
		}
	}
	if len(lost) > 0 {
		// A group takes the neighbours in it along.
		for _, p := range level {
			if p.from != nil && len(p.from.kids) == 0 {
				if words := strings.Fields(p.from.key); lost[inGroup(words)] {
					lost[words[1]] = true
				}
			}
		}
		for peer := range anew {
			lost[peer] = true
		}
		anew = lost
	}
	if len(anew) == 0 {
		return level, nil
	}
	out := slices.Clone(level)
	for i, p := range out {
		if p.to == nil || len(p.to.kids) > 0 {
			continue
		}
		// What a neighbour does by itself can have been turned off.
		if words := strings.Fields(strings.TrimPrefix(p.to.key, "no ")); len(words) > 2 && words[0] == "neighbor" && anew[words[1]] {
			out[i].from = nil
		}
	}
	return out, anew
}

// --- Undoing a line -----------------------------------------------------------

// arrivals is what comes at one level, for a removal to know what it makes room for.
type arrivals struct {
	level  []pair
	lines  map[string]bool
	begins map[string]bool
	names  map[string]bool
	peers  map[string]bool
}

func comingIn(level []pair) *arrivals {
	c := &arrivals{level: level, lines: map[string]bool{}}
	c.each(func(n *diffNode) { c.lines[n.key] = true })
	return c
}

func (c *arrivals) each(f func(n *diffNode)) {
	for _, p := range c.level {
		if p.to != nil && (p.from == nil || p.changed()) {
			f(p.to)
		}
	}
}

// begun reports a line to come that begins with these words.
func (c *arrivals) begun(words string) bool {
	const most = 6 // words of a line that are looked at
	if c.begins == nil {
		c.begins = map[string]bool{}
		c.each(func(n *diffNode) {
			line, _, _ := strings.Cut(n.key, "\n")
			for at, k := 0, 0; k < most; k++ {
				next := strings.IndexByte(line[at:], ' ')
				if next < 0 {
					c.begins[line] = true
					return
				}
				c.begins[line[:at+next]] = true
				at += next + 1
			}
		})
	}
	return c.begins[words]
}

// named reports a definition to come under the name of this one.
func (c *arrivals) named(key string) bool {
	if c.names == nil {
		c.names = map[string]bool{}
		c.each(func(n *diffNode) {
			if isUsed(n.key) {
				c.names[nameOf(n.key)] = true
			}
		})
	}
	return c.names[nameOf(key)]
}

// peer reports a neighbour that the target says something about.
func (c *arrivals) peer(name string) bool {
	if c.peers == nil {
		c.peers = map[string]bool{}
		for _, p := range c.level {
			if p.to != nil {
				peersIn(p.to, func(peer string, _ []string) { c.peers[peer] = true })
			}
		}
	}
	return c.peers[name]
}

// takeAway is the command that undoes a line, "" where what comes instead does that. in is
// the block it is in.
func (w *differ) takeAway(n *diffNode, in pair, coming *arrivals) (model.PushPlanOp, string) {
	indent := n.text[:indentOf(n.text)]
	words := strings.Fields(n.key)

	switch w.syntax {
	case drivers.SyntaxBlocks:
		switch {
		case words[0] == "edit":
			return model.PlanRemove, indent + "delete" + strings.TrimPrefix(n.key, "edit")
		case words[0] == "set" && len(words) > 1 && !coming.begun("set "+words[1]):
			return model.PlanRemove, indent + "unset " + words[1]
		}
		return "", ""
	case drivers.SyntaxStatements:
		return model.PlanRemove, negate(strings.TrimRight(strings.TrimSuffix(n.text, "{"), " "), w.neg)
	}

	if n.key == "switchport" || n.key == w.neg+"switchport" {
		if routed, known := w.isRouted(in.to, w.portsTo); known {
			// Without the line the port is what the target makes it, which it can be
			// already.
			if routed == (n.key != "switchport") || coming.lines["switchport"] || coming.lines[w.neg+"switchport"] {
				return "", ""
			}
			if routed {
				return model.PlanRemove, indent + w.neg + "switchport"
			}
			return model.PlanAdd, indent + "switchport"
		}
	}
	if rest, ok := strings.CutPrefix(n.key, w.neg); ok {
		// There is no "no no": " no switchport" goes by saying "switchport".
		if w.isOpposite(rest, in, coming) {
			return model.PlanAdd, indent + rest
		}
		return "", ""
	}
	switch {
	case coming.lines[w.neg+n.key]:
		return "", ""
	case n.key == "shutdown" && w.portKind(in.to) != portUnknown:
		return "", "" // see unsaid
	case n.undo != "":
		return model.PlanRemove, indent + w.neg + n.undo
	case words[0] == "redistribute" && (w.platform == "cisco_ios" || w.platform == "cisco_iosxe"):
		return model.PlanRemove, withdrawn(indent, w.neg, words, coming)
	}
	return model.PlanRemove, negate(n.text, w.neg)
}

// halfCommands are shown as "no X" where X alone is not a command. Of any other X a longer
// line says something else than X: "spanning-tree vlan 10 priority 4096" does not turn it
// on.
var halfCommands = []string{"ip address", "ipv6 address", "enable password", "enable secret", "aaa root"}

// isOpposite reports whether "no X", which is in the configuration and not in the target,
// is to be answered with X. A device only shows "no X" where X is what it does by itself,
// but whether it does that can depend on something else that changes too, and then the line
// being gone does not mean X.
func (w *differ) isOpposite(rest string, in pair, coming *arrivals) bool {
	words := strings.Fields(rest)
	switch {
	case coming.lines[rest]:
		return false
	case slices.Contains(halfCommands, rest), rest == "login" && coming.begun(rest):
		// The line that comes says it. A bare "login" would ask for a password of the line.
		return false
	case rest == "shutdown":
		// Left off by itself, on these. For a port see unsaid.
		return w.platform == "arista_eos" && in.from != nil &&
			(strings.HasPrefix(in.from.key, "management ") || strings.HasPrefix(in.from.key, "daemon "))
	case words[0] == "passive-interface":
		return len(words) > 1 && words[1] != "default" && in.to != nil &&
			slices.ContainsFunc(in.to.kids, func(n *diffNode) bool { return n.key == "passive-interface default" })
	case words[0] == "neighbor" && len(words) > 2:
		return coming.peer(words[1])
	}
	return true
}

// redistributeOptions is what can follow the source of a route in "redistribute".
var redistributeOptions = []string{"subnets", "metric", "metric-type", "route-map", "tag", "match",
	"include-connected", "level-1", "level-2", "level-1-2", "nssa-only", "weight"}

// withdrawn stops routes from being redistributed. "no redistribute static route-map R"
// takes away the route map and goes on redistributing, now everything.
func withdrawn(indent, neg string, words []string, coming *arrivals) string {
	source := words
	if i := slices.IndexFunc(words, func(s string) bool { return slices.Contains(redistributeOptions, s) }); i > 0 {
		source = words[:i]
	}
	if i := slices.Index(words, "into"); i > 0 && i+1 < len(words) {
		source = words[:i+2] // from one level of IS-IS into the other
	}
	if len(source) < len(words) && coming.begun(strings.Join(source, " ")) {
		return indent + neg + strings.Join(words, " ")
	}
	return indent + neg + strings.Join(source, " ")
}

// --- Ports of NX-OS -----------------------------------------------------------

// NX-OS leaves out whether a port is shut down where that is what such a port is by
// itself: a switched one is up, and a routed one, a VLAN interface and a subinterface are
// down. A port that goes from one kind to the other can so mean another state by saying
// nothing, and the state is sent whenever that is so.

type portKind int

const (
	portUnknown portKind = iota
	portSwitched
	portRouted
)

// portDefaults is what a configuration says about ports that say nothing.
type portDefaults struct{ routed, shut bool }

func defaultsOf(top []*diffNode) portDefaults {
	var d portDefaults
	for _, n := range top {
		switch n.key {
		case "no system default switchport", "switchport default mode routed":
			d.routed = true
		case "system default switchport shutdown":
			d.shut = true
		}
	}
	return d
}

// isRouted reports whether a port is routed, where the platform has a default for that
// which the configuration can change.
func (w *differ) isRouted(n *diffNode, d portDefaults) (routed, known bool) {
	kind := w.kindOf(n, d)
	if n != nil && w.platform == "arista_eos" {
		kind = switchable(n, d)
	}
	return kind == portRouted, kind != portUnknown
}

func (w *differ) portKind(n *diffNode) portKind { return w.kindOf(n, w.portsTo) }

func (w *differ) kindOf(n *diffNode, d portDefaults) portKind {
	if n == nil || w.platform != "cisco_nxos" {
		return portUnknown
	}
	if strings.HasPrefix(strings.ToLower(n.key), "interface vlan") {
		return portRouted
	}
	return switchable(n, d)
}

// switchable is the kind of a port that can be of either.
func switchable(n *diffNode, d portDefaults) portKind {
	name := strings.ToLower(n.key)
	switch {
	case !strings.HasPrefix(name, "interface ethernet") && !strings.HasPrefix(name, "interface port-channel"):
		return portUnknown
	case strings.Contains(name, "."):
		return portRouted
	}
	routed := d.routed
	for _, k := range n.kids {
		switch k.key {
		case "switchport":
			routed = false
		case "no switchport":
			routed = true
		}
	}
	if routed {
		return portRouted
	}
	return portSwitched
}

// said is what an interface says about being shut down, "" if nothing.
func said(n *diffNode) string {
	for _, k := range n.kids {
		if k.key == "shutdown" || k.key == "no shutdown" {
			return k.key
		}
	}
	return ""
}

// unsaid is the state a port has to be told, because the target means it without saying it
// or because the port changes to the other kind, which can take the state along.
func (w *differ) unsaid(p pair) string {
	if p.to == nil {
		return ""
	}
	if p.from == nil {
		p.from = &diffNode{key: p.to.key} // such a port as it is by itself
	}
	was, is := w.kindOf(p.from, w.portsFrom), w.kindOf(p.to, w.portsTo)
	if is == portUnknown {
		return ""
	}
	state := func(n *diffNode, kind portKind, d portDefaults) string {
		if s := said(n); s != "" {
			return s
		}
		if kind == portRouted || d.shut {
			return "shutdown"
		}
		return "no shutdown"
	}
	have, want := state(p.from, was, w.portsFrom), state(p.to, is, w.portsTo)
	switch {
	case was != is && (said(p.to) == "" || said(p.to) == said(p.from)):
		return want
	case have != want && said(p.to) == "":
		return want
	}
	return ""
}

// innerIndent is how far in the lines of a block are.
func innerIndent(p pair) string {
	for _, n := range []*diffNode{p.to, p.from} {
		if n != nil && len(n.kids) > 0 {
			return n.kids[0].text[:indentOf(n.kids[0].text)]
		}
	}
	return "  "
}
