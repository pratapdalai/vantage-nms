package devconf

import (
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/pratapdalai/vantage-nms/internal/drivers"
	"github.com/pratapdalai/vantage-nms/internal/model"
)

// Where a command goes, and whether it is there.
//
// A short configuration command means nothing without the blocks around it, ALL of them:
// "set status down" under "edit port2" says nothing about port1, and "neighbor 10.0.0.1
// activate" in one address family says nothing about the next. Planning asks which lines
// of a snippet the device already has, verification asks which have landed, and the two
// have to be asked in the same way, so both are answered here.
//
// Nor does every line of a snippet leave something behind to look for. "exit" goes
// somewhere; a line that a later one takes back has left nothing; FortiOS does not show a
// setting that has its default value. A line nothing can be said about is reported as
// that. Calling it missing would have a correct change put back.

// standing is what can be said about one line of a change.
type standing uint8

const (
	// standsAside: the line changes nothing itself -- it moves between blocks, or is a
	// comment.
	standsAside standing = iota
	// standsThere: the configuration has it. For a removal, it has what was to go.
	standsThere
	standsMissing
	// standsUnclear: the configuration does not say.
	standsUnclear
)

// placed is one line of a change, looked up.
type placed struct {
	op       model.PushPlanOp
	standing standing
	// removal says that the line takes something away; subject is what.
	removal bool
	subject string
	// overtaken says that a later line of the same change undoes or replaces this one, so
	// what it did cannot be seen afterwards and should not be.
	overtaken bool
	// already says that sending the line would change nothing.
	already bool
	// secret says that the line, or a block it is in, is recognised by a credential in it,
	// or that the line of the configuration it was found as is.
	secret bool
	// part says that the line continues the one before: a banner, a quoted page.
	part bool
	// blocks are the lines of the change that this one is inside of, outermost first.
	blocks []int
	// undo is the command that takes it back, where that is not the line negated.
	undo string
}

// held is the configuration a change is looked for in.
type held struct {
	lines []string
	// secret marks the lines with a credential in them. Only planning needs to know.
	//
	// It is asked of the configuration and not only of what was typed, because there is no
	// end to the ways a line can be typed that this product does not take for a
	// credential and a device, or the lookup below, still takes for the same line.
	secret []bool
	// before is what the device had before the change, where that is known.
	before []string
}

func (h held) secretAt(line int) bool { return line < len(h.secret) && h.secret[line] }

// heldForPlanning is a configuration with its credentials marked.
func heldForPlanning(lines []string, red *Redactor) held {
	h := held{lines: lines, secret: make([]bool, len(lines))}
	_, found := red.RedactSecrets(lines)
	for _, s := range found {
		if s.Line < len(h.secret) {
			h.secret[s.Line] = true
		}
	}
	return h
}

// place looks up every line of a change in a configuration. red says what a credential is.
func place(body []model.PushPlanLine, conf held, d *drivers.Driver, red *Redactor) []placed {
	shown := redactLines(body, red, d.Config.Push.Negate)
	switch d.Config.Push.Syntax {
	case drivers.SyntaxStatements:
		return placeStatements(body, shown, conf)
	case drivers.SyntaxBlocks:
		return placeBlocks(body, shown, conf)
	}
	return placeIndented(body, shown, conf, d.Config.Push.Negate)
}

// confNode is a line of a configuration and the lines inside it.
type confNode struct {
	kids map[string]*confNode
	// alias finds a line by another way of writing it.
	alias map[string]*confNode
	// value is the rest of a FortiOS setting, which is found by its name, or the text of a
	// banner.
	value  string
	secret bool
	sorted []string
}

func (n *confNode) kid(text string) *confNode {
	if n == nil {
		return nil
	}
	if k := n.kids[text]; k != nil {
		return k
	}
	return n.alias[text]
}

func (n *confNode) add(text string, secret bool) *confNode {
	k := n.kids[text]
	if k == nil {
		k = &confNode{}
		if n.kids == nil {
			n.kids = map[string]*confNode{}
		}
		n.kids[text] = k
	}
	k.secret = k.secret || secret || n.secret
	return k
}

func (n *confNode) also(text string, k *confNode) {
	if n.alias == nil {
		n.alias = map[string]*confNode{}
	}
	if n.alias[text] == nil {
		n.alias[text] = k
	}
}

// beginning calls f with each line inside that begins with the text, until it says stop.
func (n *confNode) beginning(text string, f func(string) bool) {
	if n == nil {
		return
	}
	if n.sorted == nil && len(n.kids) > 0 {
		n.sorted = make([]string, 0, len(n.kids))
		for k := range n.kids {
			n.sorted = append(n.sorted, k)
		}
		sort.Strings(n.sorted)
	}
	for i := sort.SearchStrings(n.sorted, text); i < len(n.sorted) && strings.HasPrefix(n.sorted[i], text); i++ {
		if !f(n.sorted[i]) {
			return
		}
	}
}

func (n *confNode) begins(text string) bool {
	found := false
	n.beginning(text, func(string) bool { found = true; return false })
	return found
}

func plainWords(s string) string { return oneSpaced(strings.ReplaceAll(s, `"`, "")) }

func oneSpaced(s string) string { return strings.Join(strings.Fields(s), " ") }

func indentOf(s string) int { return len(s) - len(strings.TrimLeft(s, " \t")) }

// blockIDs numbers blocks by what they are called and what they are in.
type blockIDs map[blockName]int

type blockName struct {
	in   int
	text string
}

func (b blockIDs) of(in int, text string) int {
	name := blockName{in, text}
	id, ok := b[name]
	if !ok {
		id = len(b) + 1
		b[name] = id
	}
	return id
}

// maskOf is a prefix length written as a mask.
func maskOf(bits int) string {
	mask := uint32(0)
	if bits > 0 {
		mask = ^uint32(0) << (32 - bits)
	}
	return netip.AddrFrom4([4]byte{byte(mask >> 24), byte(mask >> 16), byte(mask >> 8), byte(mask)}).String()
}

// --- Blocks by indentation: IOS, NX-OS, EOS -----------------------------------

var (
	entryListRe  = regexp.MustCompile(`^(?:(?:ip|ipv6|mac) access-list|ip(?:v6)? prefix-list) `)
	numberedRe   = regexp.MustCompile(`^(?:seq )?(\d+) (.+)$`)
	numericACLRe = regexp.MustCompile(`^ip access-list (?:standard |extended )?(\d+)$`)
	prefixLineRe = regexp.MustCompile(`^(ip(?:v6)? prefix-list \S+) seq \d+ (.+)$`)
)

// indentedLine is a line as it can be compared.
func indentedLine(s string) string {
	text := oneSpaced(s)
	switch {
	case strings.HasPrefix(text, "address-family "):
		text = strings.TrimSuffix(text, " unicast")
	case strings.HasPrefix(text, "ip address "):
		words := strings.Fields(text)
		if p, err := netip.ParsePrefix(words[2]); err == nil && p.Addr().Is4() {
			words[2] = p.Addr().String() + " " + maskOf(p.Bits())
			text = strings.Join(words, " ")
		}
	}
	return text
}

func indentedTree(conf held) *confNode {
	type open struct {
		indent int
		text   string
		node   *confNode
	}
	root := &confNode{}
	stack := []open{{-1, "", root}}
	for i := 0; i < len(conf.lines); i++ {
		if kind, text, end, ok := bannerAt(conf.lines, i); ok {
			n := root.add(kind, false)
			n.value = text
			for ; i <= end; i++ {
				n.secret = n.secret || conf.secretAt(i)
			}
			i--
			stack = stack[:1]
			continue
		}
		text := indentedLine(conf.lines[i])
		if text == "" || text[0] == '!' {
			continue
		}
		in := indentOf(conf.lines[i])
		for len(stack) > 1 && stack[len(stack)-1].indent >= in {
			stack = stack[:len(stack)-1]
		}
		top := stack[len(stack)-1]
		n := top.node.add(text, conf.secretAt(i))
		if entryListRe.MatchString(top.text) {
			if m := numberedRe.FindStringSubmatch(text); m != nil {
				top.node.also(m[2], n)
				top.node.also(m[1], n)
				if a := numericACLRe.FindStringSubmatch(top.text); a != nil {
					root.also("access-list "+a[1]+" "+m[2], n)
				}
				if strings.Contains(top.text, "prefix-list") {
					root.also(top.text+" "+text, n)
					root.also(top.text+" "+m[2], n)
				}
			}
		} else if m := prefixLineRe.FindStringSubmatch(text); m != nil {
			top.node.also(m[1]+" "+m[2], n)
		}
		if len(stack) < deepest {
			stack = append(stack, open{in, text, n})
		}
	}
	return root
}

// bannerAt reads the banner that starts at a line: "banner login", its text, and the line
// it ends on. Which character stood at its ends does not matter, and IOS always shows its
// own.
func bannerAt(lines []string, i int) (kind, text string, end int, ok bool) {
	m := bannerRe.FindStringSubmatch(lines[i])
	words := strings.Fields(lines[i])
	if m == nil || len(words) < 2 {
		return "", "", 0, false
	}
	kind, end = "banner "+words[1], bannerEnd(lines, i)
	if end == i {
		text = bannerHead(lines[i])
		return kind, text, end, text != ""
	}
	delim, delimited := "", false
	if m[1] != "" {
		delim, delimited = bannerDelim(m[1])
	}
	var said []string
	say := func(s string) {
		if s = strings.TrimSpace(s); s != "" && s != "!" { // neither is kept by everything a banner goes through
			said = append(said, s)
		}
	}
	say(strings.TrimPrefix(m[1], delim))
	for _, ln := range lines[i+1 : end] {
		say(ln)
	}
	if delimited {
		last, _, _ := strings.Cut(lines[end], delim)
		say(last)
	}
	return kind, strings.Join(said, "\n"), end, true
}

var (
	// headerRe is a command that opens a block, for a snippet typed without indentation.
	headerRe = regexp.MustCompile(`(?i)^(?:interface|router|line|vlan \d|vrf|ip vrf|ip access-list|ipv6 access-list|mac access-list|ip dhcp pool|policy-map|class-map|route-map \S|control-plane|controller|object-group|template|key chain|key \d+$|crypto map|crypto isakmp policy|aaa group|(?:tacacs|radius|ldap) server|monitor session|address-family|class|service instance)\b`)

	// hashedRe is a credential as a device stores it.
	hashedRe = regexp.MustCompile(`^(?:\d+ )?(?:\$\w+\$|sha512 |[0-9A-Fa-f]{4,}(?: 7)?$)|^(?:[4-9]|10) \S`)
	// hashingRe is how the hash is to be made, which is not kept.
	hashingRe = regexp.MustCompile(` algorithm-type \S+`)

	// unseenRe is what these devices do not show, or fold into something else: defaults,
	// SNMPv3 users, a change to a list.
	unseenRe = regexp.MustCompile(`(?i)^(?:switchport|switchport mode access|switchport access vlan 1|speed auto|duplex (?:auto|full)|negotiation auto|mtu 1500|snmp-server user .*|key config-key .*|switchport trunk allowed vlan (?:add|remove|except|all|none)\b.*)$`)
	// rangeRe is a block that stands for several, and is shown as those.
	rangeRe = regexp.MustCompile(`(?i)^(?:interface range |interface [A-Za-z\-]+ ?[\d/.]+ ?[-,]|line \w+ \d+ \d+$)`)
	vlansRe = regexp.MustCompile(`^vlan ([\d,-]+)$`)

	// inVRFRe is a command that means one thing inside such a block and another outside.
	inVRFRe  = regexp.MustCompile(`(?i)^(?:vrf|address-family|router)\b`)
	eitherRe = regexp.MustCompile(`(?i)^(?:(?:ip|ipv6) route|neighbor|network|redistribute|aggregate-address|maximum-paths|distance|timers|default-information|router-id|rd|route-target|import|export)\b`)
)

// placeIndented follows a snippet the way these devices do. They do not look at the
// indentation: a command is tried in the block they are in, and then in the ones around
// it. Where a snippet is indented, though, its author has said which block is meant, and a
// line is not looked for further out than that.
//
// Nor do they show a line as it was typed, always. They number it, hash it, fold it into a
// list or leave it out. So a line that is not to be found is only called missing when the
// block it goes in has not changed in some way that could be it.
func placeIndented(body, shown []model.PushPlanLine, conf held, negation string) []placed {
	type block struct {
		indent int
		text   string
		node   *confNode // nil: the device does not have it
		id     int
		line   int
		secret bool
		// spread says that the device shows it as several blocks, or as part of one.
		spread bool
		// nested says that what is in it was typed further in.
		nested bool
	}
	root := indentedTree(conf)
	raw := make([]string, len(body))
	for i, l := range body {
		raw[i] = l.Text
	}
	out := make([]placed, len(body))
	ids := blockIDs{}
	var stack []block

	removed := map[int]int{}     // the last removal of a block or line, by id
	added := map[*confNode]int{} // the last line that is there
	taken := map[string]bool{}   // what the removals name
	self := make([]int, len(body))
	inside := make([][]int, len(body))
	subjects := make([]*confNode, len(body))
	homes := make([][]*confNode, len(body)) // where a missing line was looked for

	for i := 0; i < len(body); i++ {
		in, text := indentOf(raw[i]), indentedLine(raw[i])
		p := &out[i]
		p.op, p.subject = model.PlanAdd, strings.TrimRight(raw[i], " \t")
		p.secret = shown[i].Secret

		if kind, said, end, ok := bannerAt(raw, i); ok {
			stack = nil
			p.standing, p.undo = standsMissing, negate(kind, negation)
			if n := root.kid(kind); n != nil && n.value == said {
				p.standing, p.already = standsThere, true
				p.secret = p.secret || n.secret
				added[n] = i
			}
			for k := i + 1; k <= end; k++ {
				out[k] = placed{op: model.PlanAdd, subject: raw[k], part: true, secret: shown[k].Secret}
				p.secret = p.secret || shown[k].Secret
			}
			i = end
			continue
		}

		low := strings.ToLower(text)
		switch {
		case text == "", text[0] == '!':
			p.op = model.PlanSection
			continue
		case low == "end":
			p.op, stack = model.PlanSection, nil
			continue
		case low == "exit", strings.HasPrefix(low, "exit-"):
			p.op = model.PlanSection
			to := len(stack) - 1
			if low == "exit-address-family" {
				for k := to; k >= 0; k-- {
					if strings.HasPrefix(stack[k].text, "address-family") {
						to = k
						break
					}
				}
			}
			stack = stack[:max(to, 0)]
			continue
		case strings.HasPrefix(low, "do "), strings.HasPrefix(low, "default "):
			p.standing = standsUnclear
			continue
		}

		p.removal = isNegation(raw[i], negation)
		find := text
		if p.removal {
			p.op = model.PlanRemove
			p.subject = strings.TrimRight(denegate(raw[i], negation), " \t")
			find = indentedLine(p.subject)
		}
		header := i+1 < len(body) && indentOf(raw[i+1]) > in
		if in == 0 && header {
			p.op = model.PlanSection
		}

		// The blocks the line may be in, and how many of them it certainly is.
		for len(stack) > 0 && stack[len(stack)-1].indent > in {
			stack = stack[:len(stack)-1]
		}
		outer := 0
		for outer < len(stack) && stack[outer].indent < in {
			outer++
		}
		within := func(k int) *confNode {
			if k == 0 {
				return root
			}
			return stack[k-1].node
		}
		idIn := func(k int, text string) int {
			if k == 0 {
				return ids.of(0, text)
			}
			return ids.of(stack[k-1].id, text)
		}
		look := func(text string) (*confNode, int) {
			for k := len(stack); k >= outer; k-- {
				if n := within(k).kid(text); n != nil {
					return n, k
				}
			}
			return nil, -1
		}
		node, at := look(find)
		elsewhere := false
		if node != nil {
			p.secret = p.secret || node.secret
			for _, b := range stack[at:] {
				elsewhere = elsewhere || inVRFRe.MatchString(b.text) && eitherRe.MatchString(find) ||
					strings.HasPrefix(b.text, "vrf ") && strings.HasPrefix(find, "address-family")
			}
		}
		spread := false
		for _, b := range stack {
			p.secret = p.secret || b.secret
			spread = spread || b.spread
			p.blocks = append(p.blocks, b.line)
		}

		if p.removal {
			for k := outer; k <= len(stack); k++ {
				removed[idIn(k, find)] = i
			}
			taken[find] = true
			literal, _ := look(text)
			p.already = literal != nil // "no ip http server" is shown as it is written
			switch {
			case node != nil:
				p.standing, subjects[i] = standsThere, node
			case spread:
				p.standing = standsUnclear
			default:
				p.standing = standsMissing
				for k := outer; k <= len(stack); k++ {
					if within(k).begins(find + " ") {
						// "no description", with one still there. It may be another line that
						// begins the same.
						p.standing = standsUnclear
					}
				}
			}
			continue
		}

		b := block{indent: in, text: text, node: node, line: i, secret: p.secret}
		if node != nil && !elsewhere {
			p.standing, p.already = standsThere, true
			added[node] = i
		} else if node != nil {
			p.standing = standsUnclear
		} else {
			p.standing = standsMissing
			for k := outer; k <= len(stack); k++ {
				if n := within(k); n != nil {
					homes[i] = append(homes[i], n)
				}
			}
			if m := vlansRe.FindStringSubmatch(text); m != nil && len(stack[:outer]) == 0 && vlansShown(root, m[1]) {
				p.standing, p.already = standsThere, true
			}
			b.spread = rangeRe.MatchString(text)
			if spread || b.spread || unseenRe.MatchString(text) ||
				shown[i].Secret && storedOtherwise(shown[i].Text, homes[i]) {
				p.standing = standsUnclear
			}
		}
		// Which of them it went into, if the device does not say.
		opens, to := header || headerRe.MatchString(text) || node != nil && len(node.kids) > 0, at
		if node == nil || p.secret {
			// Nor where it was found, when that would tell that it was.
			to = len(stack)
			for to > outer && (stack[to-1].nested || opens && !sameParent(stack[to-1].text, text)) {
				to--
			}
			if opens && to > outer && firstWord(stack[to-1].text) == firstWord(text) {
				to--
			}
		}
		for _, b := range stack[:to] {
			inside[i] = append(inside[i], b.id)
		}
		self[i], p.blocks = idIn(to, text), p.blocks[:to]
		if opens && len(stack) < deepest {
			b.id, b.nested = self[i], header
			stack = append(stack[:to:to], b)
		}
		if p.op == model.PlanSection {
			p.standing = standsAside
		}
	}

	var changes *blockChanges
	if conf.before != nil {
		changes = &blockChanges{}
		changes.between(indentedTree(held{lines: conf.before}), root, added, taken)
	}
	for i := range out {
		if n := subjects[i]; n != nil && added[n] > i {
			out[i].overtaken = true // "no ip access-list X", and then the list again
		}
		if out[i].removal || self[i] == 0 {
			continue
		}
		out[i].overtaken = out[i].standing != standsThere && removed[self[i]] > i
		for _, id := range inside[i] {
			out[i].overtaken = out[i].overtaken || removed[id] > i
		}
		if out[i].standing == standsMissing && changes != nil {
			for _, home := range homes[i] {
				if changes.at[home][commandOf(indentedLine(raw[i]))] {
					out[i].standing = standsUnclear
				}
			}
		}
	}
	return out
}

// sameParent reports whether a block can be in the one before it, or beside it in the same.
func sameParent(before, text string) bool {
	switch firstWord(text) {
	case "address-family":
		return firstWord(before) == "address-family" || firstWord(before) == "router" || firstWord(before) == "vrf"
	case "vrf":
		return firstWord(before) == "router"
	case "class":
		return firstWord(before) == "class" || firstWord(before) == "policy-map"
	case "key":
		return firstWord(before) == "key"
	case "service":
		return firstWord(before) == "service" || firstWord(before) == "interface"
	}
	return false
}

// blockChanges is, for each block of a configuration, which commands in it have changed in
// a way that no line of the change accounts for.
type blockChanges struct {
	at map[*confNode]map[string]bool
}

func (c *blockChanges) between(before, after *confNode, added map[*confNode]int, taken map[string]bool) {
	note := func(text string) {
		if c.at == nil {
			c.at = map[*confNode]map[string]bool{}
		}
		if c.at[after] == nil {
			c.at[after] = map[string]bool{}
		}
		c.at[after][commandOf(text)] = true
	}
	for text, n := range after.kids {
		old := before.kid(text)
		_, ours := added[n]
		switch {
		case old != nil:
			c.between(old, n, added, taken)
		case ours:
			c.between(&confNode{}, n, added, taken) // new, with what is in it
		default:
			note(text)
		}
	}
	for text := range before.kids {
		if after.kids[text] == nil && !taken[text] {
			note(text)
		}
	}
}

// commandOf is the word or two that say what a line is a setting of.
func commandOf(text string) string {
	if m := numberedRe.FindStringSubmatch(text); m != nil {
		text = m[2]
	}
	if strings.HasPrefix(text, "access-list ") {
		return "ip access-list"
	}
	words := strings.Fields(text)
	switch {
	case len(words) == 0:
		return ""
	case len(words) > 1:
		switch words[0] {
		case "ip", "ipv6", "switchport", "snmp-server", "spanning-tree", "aaa", "logging", "username", "neighbor":
			return words[0] + " " + words[1]
		}
	}
	return words[0]
}

// vlansShown reports whether every VLAN of a list is in the lists a device shows.
func vlansShown(root *confNode, list string) bool {
	have := map[int]bool{}
	root.beginning("vlan ", func(ln string) bool {
		if m := vlansRe.FindStringSubmatch(ln); m != nil {
			for _, v := range vlansIn(m[1]) {
				have[v] = true
			}
		}
		return true
	})
	want := vlansIn(list)
	for _, v := range want {
		if !have[v] {
			return false
		}
	}
	return len(want) > 0
}

func vlansIn(list string) []int {
	var out []int
	for _, part := range strings.Split(list, ",") {
		from, to, ranged := strings.Cut(part, "-")
		lo, err := strconv.Atoi(from)
		hi := lo
		if ranged && err == nil {
			hi, err = strconv.Atoi(to)
		}
		if err != nil || lo < 1 || hi > 4094 {
			return nil
		}
		for v := lo; v <= hi; v++ {
			out = append(out, v)
		}
	}
	return out
}

// storedOtherwise reports whether one of the lines in a block is the same command with a
// credential in the form a device keeps it in. Whether it is the credential that was sent
// cannot be told from that, one way or the other.
func storedOtherwise(shown string, blocks []*confNode) bool {
	at := strings.Index(shown, maskPrefix)
	if at < 0 {
		return false
	}
	head := hashingRe.ReplaceAllString(oneSpaced(shown[:at]), "")
	head = strings.TrimSuffix(head, " 0") + " "
	found := false
	for _, b := range blocks {
		b.beginning(head, func(ln string) bool {
			found = hashedRe.MatchString(ln[len(head):])
			return !found
		})
		if found {
			return true
		}
	}
	return false
}

// --- Blocks by words: FortiOS ---------------------------------------------------

// blockStatement is one FortiOS command, which may go on over several lines inside quotes.
type blockStatement struct {
	from, to int // body lines, to exclusive
	verb     string
	name     string
	value    string
}

func blockStatements(lines []string) []blockStatement {
	var out []blockStatement
	for i := 0; i < len(lines); {
		text, end := strings.TrimSpace(lines[i]), i+1
		if text == "" || text[0] == '#' {
			i++
			continue
		}
		if openQuote(text) {
			for k := i + 1; k < len(lines); k++ {
				if openQuote(lines[k]) {
					text, end = strings.Join(lines[i:k+1], "\n"), k+1
					break
				}
			}
		}
		st := blockStatement{from: i, to: end}
		words := strings.SplitN(strings.TrimSpace(text), " ", 2)
		st.verb = strings.ToLower(words[0])
		rest := ""
		if len(words) > 1 {
			rest = strings.TrimSpace(words[1])
		}
		switch st.verb {
		case "set", "append", "select", "unselect", "unset":
			kv := strings.SplitN(rest, " ", 2)
			st.name = kv[0]
			if len(kv) > 1 {
				st.value = blockValue(kv[1])
			}
		default:
			st.name = plainWords(rest)
		}
		out = append(out, st)
		i = end
	}
	return out
}

// openQuote reports an odd number of quotes on a line.
func openQuote(s string) bool {
	n := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case '"':
			n++
		}
	}
	return n%2 == 1
}

// blockValue is a value as it can be compared: a device adds quotes, writes a prefix
// length as a mask, and has its own order for a list.
func blockValue(v string) string {
	if strings.Contains(v, "\n") {
		return strings.Trim(strings.TrimSpace(v), `"`)
	}
	words := strings.Fields(strings.ReplaceAll(v, `"`, ""))
	for i, w := range words {
		if p, err := netip.ParsePrefix(w); err == nil && p.Addr().Is4() {
			words[i] = p.Addr().String() + " " + maskOf(p.Bits())
		}
	}
	return strings.Join(words, " ")
}

func sameValue(a, b string) bool {
	if a == b {
		return true
	}
	x, y := strings.Fields(a), strings.Fields(b)
	sort.Strings(x)
	sort.Strings(y)
	return slices.Equal(x, y)
}

func blockTree(conf held) *confNode {
	type open struct {
		verb string
		node *confNode
	}
	root := &confNode{}
	stack := []open{{"", root}}
	for _, st := range blockStatements(conf.lines) {
		top := stack[len(stack)-1].node
		secret := false
		for i := st.from; i < st.to; i++ {
			secret = secret || conf.secretAt(i)
		}
		switch st.verb {
		case "config", "edit":
			n := top.add(st.verb+" "+st.name, secret)
			if len(stack) < deepest {
				stack = append(stack, open{st.verb, n})
			}
		case "next", "end":
			opener := map[string]string{"next": "edit", "end": "config"}[st.verb]
			for k := len(stack) - 1; k > 0; k-- {
				if stack[k].verb == opener {
					stack = stack[:k]
					break
				}
			}
		case "set":
			top.add("set "+st.name, secret).value = st.value
		}
	}
	return root
}

func placeBlocks(body, shown []model.PushPlanLine, conf held) []placed {
	const (
		here   = iota
		hidden // not shown: the block has nothing in it but defaults, or is not there
		absent
	)
	type block struct {
		verb, text string
		node       *confNode
		state      int
		secret     bool
		id, line   int
	}
	out := make([]placed, len(body))
	raw := make([]string, len(body))
	for i, l := range body {
		raw[i] = l.Text
		out[i] = placed{op: model.PlanSection, subject: strings.TrimRight(l.Text, " \t"), secret: shown[i].Secret}
	}
	stack := []block{{node: blockTree(conf)}}
	ids := blockIDs{}
	last := map[int]int{}    // the last statement that settles a setting or an entry
	deleted := map[int]int{} // the last that deleted an entry
	keys := make([]int, len(body))
	inside := make([][]int, len(body))

	statements := blockStatements(raw)
	for _, st := range statements {
		i := st.from
		p := &out[i]
		top := stack[len(stack)-1]
		for _, b := range stack[1:] {
			p.secret = p.secret || b.secret
			inside[i] = append(inside[i], b.id)
			p.blocks = append(p.blocks, b.line)
		}
		for k := st.from; k < st.to; k++ {
			out[k].secret = p.secret || shown[k].Secret
			out[k].part = k > st.from
			p.secret = out[k].secret
		}
		// note says what a line is about, and finds that in the configuration.
		note := func(what string, settles bool) *confNode {
			keys[i] = ids.of(top.id, what)
			if settles {
				last[keys[i]] = i
			}
			n := top.node.kid(what)
			if n != nil {
				p.secret = p.secret || n.secret
			}
			return n
		}

		switch st.verb {
		case "config":
			text := "config " + st.name
			b := block{"config", text, top.node.kid(text), top.state, p.secret, ids.of(top.id, text), i}
			if b.node == nil && b.state == here {
				b.state = hidden
			}
			if len(stack) < deepest {
				stack = append(stack, b)
			}

		case "edit":
			text := "edit " + st.name
			b := block{"edit", text, note(text, true), here, false, ids.of(top.id, text), i}
			b.secret = p.secret
			p.standing, p.already = standsThere, true
			if b.node == nil {
				b.state = absent
				p.standing, p.already = standsMissing, false
			}
			if n, err := strconv.Atoi(st.name); err == nil && n == 0 {
				// "edit 0" asks for the next free number.
				b.state, p.standing = hidden, standsUnclear
			}
			if len(stack) < deepest {
				stack = append(stack, b)
			}

		case "next", "end", "abort":
			opener := map[string]string{"next": "edit"}[st.verb]
			for k := len(stack) - 1; k > 0; k-- {
				if stack[k].verb == opener || opener == "" && stack[k].verb == "config" {
					stack = stack[:k]
					break
				}
			}

		case "set", "append", "select":
			p.op, p.standing = model.PlanAdd, standsUnclear
			held := note("set "+st.name, st.verb == "set")
			switch {
			case top.state == absent:
				p.standing = standsMissing
			case held == nil:
				// Not shown, so it has its default value. Which that is, nothing says.
			case st.verb == "set" && sameValue(held.value, st.value),
				st.verb != "set" && hasWords(held.value, st.value):
				p.standing, p.already = standsThere, true
			case strings.HasPrefix(held.value, "ENC "), strings.Contains(held.value, "BEGIN ENCRYPTED"):
				// Encrypted afresh each time it is shown.
			default:
				p.standing = standsMissing
			}

		case "unset", "unselect":
			p.op, p.removal, p.standing = model.PlanRemove, true, standsMissing
			if held := note("set "+st.name, st.verb == "unset"); held != nil {
				if st.verb == "unset" || hasWords(held.value, st.value) {
					// Some defaults are shown.
					p.standing = standsUnclear
				}
			}

		case "delete":
			p.op, p.removal, p.standing = model.PlanRemove, true, standsMissing
			if note("edit "+st.name, true) != nil {
				p.standing = standsThere
			}
			deleted[keys[i]] = i

		default: // purge, move, rename, clone; get, show, execute
			p.op, p.standing = model.PlanAdd, standsUnclear
		}
	}
	for _, st := range statements {
		i := st.from
		if keys[i] != 0 && last[keys[i]] > i {
			// Opening the same entry a second time takes nothing back.
			out[i].overtaken = st.verb != "edit" || deleted[keys[i]] > i
		}
		for _, k := range inside[i] {
			if deleted[k] > i {
				out[i].overtaken = true
			}
		}
	}
	return out
}

func hasWords(list, words string) bool {
	have := strings.Fields(list)
	for _, w := range strings.Fields(words) {
		if !slices.Contains(have, w) {
			return false
		}
	}
	return true
}

// --- Whole statements: Junos ------------------------------------------------------

// statement is one statement of a configuration with everything it is inside of in front
// of it: "show configuration | display set" without the "set".
type statement struct {
	text   string
	secret bool
	// idle marks one that is there and has been deactivated.
	idle bool
}

// statementList is a configuration as its statements, in order.
type statementList []statement

var (
	junosTagRe  = regexp.MustCompile(`^(?:(?:inactive|protect|unprotect|active|replace|delete):\s*)+`)
	junosHashRe = regexp.MustCompile(`^\$\w+\$`)
)

// junosWords splits a line into its words. A quoted one is a word whatever is in it, with
// something else in place of its blanks, and is the same word without the quotes. ends is
// the ";", "{" or "}" the line closes with.
func junosWords(line string) (words []string, ends string) {
	var b strings.Builder
	open := false // a word has begun
	flush := func() {
		if open {
			words = append(words, b.String())
			b.Reset()
			open = false
		}
	}
	for i := 0; i < len(line); i++ {
		c := line[i]
		switch {
		case c == '"':
			open = true
			for i++; i < len(line) && line[i] != '"'; i++ {
				if line[i] == '\\' && i+1 < len(line) {
					i++
				}
				if line[i] == ' ' {
					b.WriteByte(0x1f)
				} else {
					b.WriteByte(line[i])
				}
			}
		case c == ' ' || c == '\t':
			flush()
		case c == ';' || c == '{' || c == '}':
			flush()
			return words, string(c) // what follows is a comment
		case c == '[' || c == ']':
			flush()
			words = append(words, string(c)+"\x1f") // no quoted word is this
		case c == '#' && !open, c == '/' && !open && strings.HasPrefix(line[i:], "/*"):
			return words, ""
		default:
			open = true
			b.WriteByte(c)
		}
	}
	flush()
	return words, ""
}

// spelled writes words out as statements: one, or one for each member of a list.
func spelled(base string, words []string) []string {
	from, to := slices.Index(words, "[\x1f"), slices.Index(words, "]\x1f")
	if from < 0 || to < from {
		return []string{joinWords(base, strings.Join(words, " "))}
	}
	var out []string
	for _, member := range words[from+1 : to] {
		out = append(out, joinWords(base, strings.Join(append(append(slices.Clone(words[:from]), member), words[to+1:]...), " ")))
	}
	return out
}

func statementsOf(conf held) statementList {
	var (
		out   statementList
		stack []statement
	)
	for i, ln := range conf.lines {
		text := strings.TrimSpace(ln)
		at := statement{secret: conf.secretAt(i)}
		if len(stack) > 0 {
			base := stack[len(stack)-1]
			at = statement{base.text, at.secret || base.secret, base.idle}
		}
		if tags := junosTagRe.FindString(text); tags != "" {
			at.idle = at.idle || strings.Contains(tags, "inactive:")
			text = text[len(tags):]
		}
		words, ends := junosWords(text)
		if ends == "}" {
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
			continue
		}
		if len(words) == 0 {
			continue
		}
		if len(stack) == 0 && ends == "" && words[0] == "set" {
			words = words[1:]
		}
		for _, text := range spelled(at.text, words) {
			out = append(out, statement{text, at.secret, at.idle})
		}
		if ends == "{" {
			at.text = joinWords(at.text, strings.Join(words, " "))
			stack = append(stack, at)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].text < out[j].text })
	return out
}

func joinWords(a, b string) string { return strings.TrimSpace(a + " " + b) }

// from is where the statements that are the text, or begin with it, start.
func (l statementList) from(text string) int {
	return sort.Search(len(l), func(i int) bool { return l[i].text >= text })
}

// exact is the statement itself, and within the first one inside it.
func (l statementList) exact(text string) *statement {
	if at := l.from(text); at < len(l) && l[at].text == text {
		return &l[at]
	}
	return nil
}

func (l statementList) within(text string) *statement {
	if at := l.from(text + " "); at < len(l) && strings.HasPrefix(l[at].text, text+" ") {
		return &l[at]
	}
	return nil
}

func (l statementList) has(text string) *statement {
	if s := l.exact(text); s != nil {
		return s
	}
	return l.within(text)
}

// holds finds everything one "set" says. It may say several things about the same object:
// "set snmp community x authorization read-only clients 10/8".
func (l statementList) holds(text string) *statement {
	if s := l.has(text); s != nil {
		return s
	}
	words := strings.Fields(text)
	for n := len(words) - 1; n >= 2; n-- {
		done := l.exact(strings.Join(words[:n], " "))
		if done == nil || l.within(done.text) != nil {
			continue // not a statement that ends there
		}
		for k := n - 1; k >= 2; k-- {
			object := strings.Join(words[:k], " ")
			if l.exact(object) == nil {
				continue
			}
			if rest := l.holds(object + " " + strings.Join(words[n:], " ")); rest != nil {
				return &statement{text, done.secret || rest.secret, done.idle || rest.idle}
			}
		}
		return nil
	}
	return nil
}

func placeStatements(body, shown []model.PushPlanLine, conf held) []placed {
	have := statementsOf(conf)
	out := make([]placed, len(body))
	full := make([][]string, len(body))
	type level struct {
		text, typed string
		secret      bool
	}
	var (
		at     level
		before []level
		lost   bool
	)
	for i, l := range body {
		p := &out[i]
		p.op, p.subject, p.secret = model.PlanSection, strings.TrimRight(l.Text, " \t"), shown[i].Secret
		words, _ := junosWords(strings.TrimSpace(l.Text))
		// typed is the rest of the line as it was written, for writing it back.
		typed := strings.TrimSpace(l.Text)
		next := func() string {
			w := words[0]
			words = words[1:]
			typed = strings.TrimSpace(strings.TrimPrefix(typed, w))
			return strings.ToLower(w)
		}
		if len(words) == 0 {
			continue
		}
		here, gone := at, lost
		verb := next()
		if verb == "top" && len(words) > 0 {
			here, gone, verb = level{}, false, next()
		}
		p.secret = p.secret || here.secret
		switch verb {
		case "top":
			before = append(before, at)
			at, lost = level{}, false
			continue
		case "edit":
			before = append(before, at)
			at, lost = level{joinWords(here.text, strings.Join(words, " ")), joinWords(here.typed, typed), p.secret}, gone
			if s := have.has(at.text); s != nil {
				at.secret = at.secret || s.secret
			}
			continue
		case "up", "exit", "quit":
			// How many words a level is, only the device knows.
			if n := len(before); n > 0 && verb != "up" {
				at, before = before[n-1], before[:n-1]
			} else {
				lost = true
			}
			continue
		case "set", "delete":
			p.op, p.standing = model.PlanAdd, standsUnclear
			if verb == "delete" {
				p.op, p.removal = model.PlanRemove, true
			}
			if gone || len(words) == 0 {
				continue
			}
		default: // deactivate, rename, insert, annotate, load; a statement in braces
			p.op, p.standing = model.PlanAdd, standsUnclear
			continue
		}
		full[i] = spelled(here.text, words)
		if verb == "delete" {
			p.undo = "set " + joinWords(here.typed, typed)
			p.standing, p.already = standsMissing, true
			for _, text := range full[i] {
				if s := have.has(text); s != nil {
					p.standing, p.already = standsThere, false
					p.secret = p.secret || s.secret
				}
			}
			continue
		}
		p.undo = "delete " + joinWords(here.typed, typed)
		p.standing, p.already = standsThere, len(full[i]) > 0
		for _, text := range full[i] {
			s := have.holds(text)
			if s != nil {
				p.secret = p.secret || s.secret
			}
			switch {
			case s != nil && !s.idle:
			case s != nil, strings.Contains(text, "plain-text-password"), p.secret && have.hashed(text):
				// It is there and does nothing, or as something that cannot be compared.
				p.already = false
				if p.standing != standsMissing {
					p.standing = standsUnclear
				}
			default:
				p.standing, p.already = standsMissing, false
			}
		}
	}

	inside := func(texts, of []string) bool {
		return slices.ContainsFunc(texts, func(t string) bool {
			return slices.ContainsFunc(of, func(o string) bool { return t == o || strings.HasPrefix(t, o+" ") })
		})
	}
	var sets, deletes []int
	for i := len(out) - 1; i >= 0; i-- {
		if full[i] == nil {
			continue
		}
		if out[i].removal {
			if out[i].standing == standsThere {
				out[i].overtaken = slices.ContainsFunc(sets, func(k int) bool { return inside(full[k], full[i]) })
			}
			deletes = append(deletes, i)
			continue
		}
		if out[i].standing == standsMissing {
			out[i].overtaken = slices.ContainsFunc(deletes, func(k int) bool { return inside(full[i], full[k]) })
		}
		sets = append(sets, i)
	}
	return out
}

// hashed reports whether the statement is there with something encrypted in place of one
// of its words.
func (l statementList) hashed(text string) bool {
	words := strings.Fields(text)
	for n := len(words) - 1; n >= 2; n-- {
		head := strings.Join(words[:n], " ") + " "
		if s := l.within(head[:len(head)-1]); s != nil {
			at := l.from(head + "$")
			return at < len(l) && strings.HasPrefix(l[at].text, head+"$") && junosHashRe.MatchString(l[at].text[len(head):])
		}
	}
	return false
}
