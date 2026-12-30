package devconf

import (
	"fmt"
	"slices"
	"strings"

	"github.com/pratapdalai/vantage-nms/internal/drivers"
	"github.com/pratapdalai/vantage-nms/internal/model"
)

// The commands between two configurations.
//
// They are compared block by block and not line by line. " neighbor 10.0.0.1 activate"
// stands in every address family of a router, and a comparison of lines alone cannot say
// which of them gained one, takes the contents of a block that was renamed for unchanged,
// and has nothing to go by when it comes to sending the line but the outermost block it
// was in. A device given a command one level too far out does not refuse it. It does
// something else.

// diffNode is a line of a configuration that can be sent, with the lines inside it.
type diffNode struct {
	line int    // where it is in the configuration
	text string // as it is sent
	key  string // as it is compared
	kids []*diffNode
	// more is the rest of a command that goes on over several lines: a banner, a
	// certificate, an access list that can only be taken away whole.
	more []moreText

	// undo is what "no" is said to, where that is not the line.
	undo string
	// slot names what the line sets, where there can only be one of it: another line for
	// the same slot takes the place of this one.
	slot string
	// stays says that the block is not taken away, only what is in it.
	stays bool
	// whole is the key while lines are added to it. Joining them one at a time would copy
	// all of it every time.
	whole *strings.Builder
}

type moreText struct {
	line int
	text string
}

// diffTree reads a configuration into blocks. Lines that only say where a block ends, and
// comments, are left out: a block is entered by its name and left by going elsewhere.
func diffTree(lines []string, d *drivers.Driver) []*diffNode {
	if d.Config.Push.Syntax == drivers.SyntaxBlocks {
		return closedTree(lines, d)
	}
	type open struct {
		indent int
		node   *diffNode
	}
	var (
		red      = NewRedactor(nil, d.Config.Redact)
		indented = d.Config.Push.Syntax == drivers.SyntaxIndented
		root     = &diffNode{}
		stack    = []open{{-1, root}}
	)
	for i := 0; i < len(lines); i++ {
		text := strings.TrimSpace(lines[i])
		note := indented && isNote(text, d)
		if text == "" || !note && isFiller(text, d.Config.Push.Syntax) {
			continue
		}
		n := &diffNode{line: i, text: strings.TrimRight(lines[i], " \t"), key: text}
		if !indented {
			n.key = sectionName(text)
		}

		end, prose := i, false
		if indented {
			end, n.undo, prose = textAt(lines, i)
		}
		if !prose {
			end = certificateEnd(lines, i, red)
		}
		for k := i + 1; k <= end; k++ {
			said := strings.TrimSpace(lines[k])
			if prose {
				said = strings.TrimRight(lines[k], " \t")
			}
			n.more = append(n.more, moreText{k, lines[k]})
			n.key += "\n" + said
		}
		if prose && isDelimited(n.undo) {
			n.redelimit()
		}

		in := indentOf(lines[i])
		if prose && !isIndentedLine(lines[i]) {
			stack = stack[:1]
		}
		for len(stack) > 1 && stack[len(stack)-1].indent >= in {
			stack = stack[:len(stack)-1]
		}
		top := stack[len(stack)-1].node
		if note {
			n.undo, n.slot = "comment", noteMark
			if k := len(top.kids); k > 0 && top.kids[k-1].slot == noteMark {
				top.kids[k-1].also(n) // one note, over several lines
				continue
			}
		}
		top.kids = append(top.kids, n)
		if len(n.more) == 0 && !prose && !note && len(stack) < deepest {
			stack = append(stack, open{in, n})
		}
		i = end
	}
	if indented {
		root.kids = foldLists(root.kids)
		nameSlots(root, 0)
	}
	return root.kids
}

// also makes a line the continuation of another.
func (n *diffNode) also(next *diffNode) {
	n.more = append(append(n.more, moreText{next.line, next.text}), next.more...)
	if n.whole == nil {
		n.whole = &strings.Builder{}
		n.whole.WriteString(n.key)
	}
	n.whole.WriteString("\n" + next.key)
	n.key = n.whole.String()
}

// closedTree is diffTree for FortiOS, where a block goes on until it is closed, and is not
// indented in every place. One that is opened again is the same block.
func closedTree(lines []string, d *drivers.Driver) []*diffNode {
	var (
		red   = NewRedactor(nil, d.Config.Redact)
		root  = &diffNode{}
		stack = []*diffNode{root}
		known = map[*diffNode]map[string]*diffNode{}
	)
	// close goes out of the innermost block of a kind, and of what was left open in it.
	leave := func(kind string) {
		for k := len(stack) - 1; k > 0; k-- {
			if strings.HasPrefix(stack[k].key, kind) {
				stack = stack[:k]
				return
			}
		}
	}
	for i := 0; i < len(lines); i++ {
		text := strings.TrimSpace(lines[i])
		switch {
		case text == "" || text[0] == '#':
			continue
		case text == "next":
			leave("edit ")
			continue
		case text == "end":
			leave("config ")
			continue
		}
		n := &diffNode{line: i, text: strings.TrimRight(lines[i], " \t"), key: text}
		end := certificateEnd(lines, i, red)
		if openQuote(lines[i]) {
			for k := i + 1; k < len(lines); k++ {
				if openQuote(lines[k]) {
					end = max(end, k)
					break
				}
			}
		}
		for k := i + 1; k <= end; k++ {
			n.more = append(n.more, moreText{k, lines[k]})
			n.key += "\n" + strings.TrimSpace(lines[k])
		}
		i = end

		top := stack[len(stack)-1]
		if !opensBlock(text) || len(n.more) > 0 {
			top.kids = append(top.kids, n)
			continue
		}
		same := known[top][n.key]
		if same == nil {
			n.stays = strings.HasPrefix(text, "config ")
			top.kids = append(top.kids, n)
			if known[top] == nil {
				known[top] = map[string]*diffNode{}
			}
			known[top][n.key], same = n, n
		}
		if len(stack) < deepest {
			stack = append(stack, same)
		}
	}
	return root.kids
}

// certificateEnd is the last line of the certificate or key that starts at a line.
func certificateEnd(lines []string, i int, red *Redactor) int {
	if rl, _, ok := red.matchBlock(lines[i]); ok {
		for k := i + 1; k < len(lines); k++ {
			if rl.end.MatchString(lines[k]) {
				return k
			}
		}
	}
	return i
}

// isFiller reports a line that is not a command, or that only goes somewhere.
func isFiller(text, syntax string) bool {
	if syntax == drivers.SyntaxStatements {
		return text[0] == '}' || text[0] == '#' || strings.HasPrefix(text, "/*")
	}
	return text[0] == '!' || text == "end" || text == "exit" || strings.HasPrefix(text, "exit-") ||
		text == "boot-start-marker" || text == "boot-end-marker"
}

// sendable is the lines of a configuration that a plan can put there or take away, and
// where they stand in it. They come in an order of their own, except where another order
// means something else: a device shows its blocks in the order it likes, and one that was
// put back is not where it was.
func sendable(lines []string, d *drivers.Driver) (kept []string, at []int) {
	if d.Config.Push.Syntax != drivers.SyntaxIndented {
		for i := range lines {
			at = append(at, i)
		}
		return lines, at
	}
	var walk func(in string, nodes []*diffNode)
	walk = func(in string, nodes []*diffNode) {
		nodes = slices.Clone(nodes)
		slices.SortStableFunc(nodes, func(a, b *diffNode) int {
			return strings.Compare(rankIn(in, a), rankIn(in, b))
		})
		for _, n := range nodes {
			at = append(at, n.line)
			for _, m := range n.more {
				at = append(at, m.line)
			}
			walk(n.key, n.kids)
		}
	}
	walk("", diffTree(lines, d))
	for _, i := range at {
		kept = append(kept, lines[i])
	}
	return kept, at
}

// redelimit gives a banner a delimiter that can be typed. IOS shows "^C" at both ends
// whatever was used, and takes those two characters for a caret and a banner that begins
// with C.
func (n *diffNode) redelimit() {
	const shown = "^C"
	whole := n.text
	for _, m := range n.more {
		whole += m.text
	}
	if strings.Count(whole, shown) != 2 {
		return
	}
	for _, c := range "#%~@$|+=*&;_<>[]{}" {
		if strings.ContainsRune(whole, c) {
			continue
		}
		n.text = strings.ReplaceAll(n.text, shown, string(c))
		for i := range n.more {
			n.more[i].text = strings.ReplaceAll(n.more[i].text, shown, string(c))
		}
		return
	}
}

// pair is one line on both sides of a comparison, or on the one side that has it.
type pair struct{ from, to *diffNode }

// changed reports two lines for the same slot.
func (p pair) changed() bool {
	return p.from != nil && p.to != nil && p.to.slot != "" && p.from.key != p.to.key
}

// step is one block on the way to a line.
type step struct {
	pair
	around *model.LineSurroundings
}

// differ writes the commands that turn one configuration into another.
type differ struct {
	platform   string
	neg        string
	syntax     string
	aroundFrom []*model.LineSurroundings
	aroundTo   []*model.LineSurroundings
	portsFrom  portDefaults
	portsTo    portDefaults
	out        []model.PushPlanLine
	at         []step          // the blocks the last command was in
	wanted     map[string]bool // the lines of the target outside any block
	moved      bool            // something stands in another order, which nothing here changes
	err        error
}

// diffPlan is the commands that turn fromLines into toLines. The second result says that
// there is a difference no command was found for: the same blocks, in another order.
func diffPlan(fromLines, toLines []string, d *drivers.Driver) ([]model.PushPlanLine, bool, error) {
	w := &differ{
		platform: d.Key, neg: d.Config.Push.Negate, syntax: d.Config.Push.Syntax,
		aroundFrom: surroundings(fromLines, d.Config.Redact),
		aroundTo:   surroundings(toLines, d.Config.Redact),
	}
	if w.neg == "" {
		w.neg = "no "
	}
	from, to := diffTree(fromLines, d), diffTree(toLines, d)
	if w.syntax == drivers.SyntaxIndented {
		w.portsFrom, w.portsTo = defaultsOf(from), defaultsOf(to)
		routesByPort(from, to)
		w.release(from, to)
		w.freeAddresses(from, to)
		from, to = compareVLANs(from, to)
	}
	w.wanted = map[string]bool{}
	for _, n := range to {
		w.wanted[n.key] = true
	}

	// Outside any block: what goes and is used by nothing else, the last first. Then what
	// comes, and what changes in the blocks that stay, where it stands in the
	// configuration, so that nothing is named before it is there. What others are made
	// with goes at the end, once they do without it.
	level := w.align("", from, to)
	coming := comingIn(level)
	var early map[*diffNode]bool
	if w.syntax == drivers.SyntaxIndented {
		level = w.accountsAgain(level)
		early = w.replacedVRFs(level, coming)
	}
	var first, last, features []pair
	for _, p := range level {
		switch {
		case p.to != nil, early[p.from]:
		case strings.HasPrefix(p.from.key, "feature"):
			features = append(features, p)
		case w.syntax == drivers.SyntaxIndented && isUsed(p.from.key) && !coming.named(p.from.key):
			last = append(last, p)
		default:
			first = append(first, p)
		}
	}
	w.removals(nil, first, coming)
	for _, p := range level {
		if p.to != nil {
			// Inside a block it is the other way about, with what goes before what comes,
			// from the inside out: what is said about a neighbour in an address family has
			// to go before the neighbour does, and to come after it.
			if !early[p.from] {
				w.removals(nil, []pair{p}, coming)
			}
			w.additions(nil, []pair{p}, nil)
		}
	}
	w.removals(nil, last, coming)
	w.removals(nil, features, coming)
	if w.syntax == drivers.SyntaxBlocks {
		w.goTo(nil)
	}

	if w.err != nil {
		return nil, w.moved, w.err
	}
	if n := len(Plan{Body: w.out}.Commands()); n > model.MaxPlanLines {
		return nil, w.moved, fmt.Errorf("%w: %d commands, limit %d",
			ErrPlanTooLarge, n, model.MaxPlanLines)
	}
	return w.out, w.moved, nil
}

// align pairs the lines of one level. in is the block they are in.
func (w *differ) align(in string, from, to []*diffNode) []pair {
	keys := func(nodes []*diffNode) []string {
		out := make([]string, len(nodes))
		for i, n := range nodes {
			out[i] = n.key
		}
		return out
	}
	edits, _ := Diff(keys(from), keys(to))

	// A block that is on both sides is the same block wherever it stands. Taking it away to
	// put it back would drop what depends on it. So is a line whose place means nothing, and
	// a line for the same slot.
	left, slots := map[string][]*diffNode{}, map[string][]*diffNode{}
	alike := map[string]int{} // lines of one kind
	for _, nodes := range [][]*diffNode{from, to} {
		here := map[string]int{}
		for _, n := range nodes {
			rank := rankIn(in, n)
			here[rank]++
			alike[rank] = max(alike[rank], here[rank])
		}
	}
	same := func(from, to *diffNode) bool {
		return len(to.kids)+len(from.kids) > 0 ||
			w.syntax == drivers.SyntaxIndented && alike[rankIn(in, to)] == 1
	}
	if w.syntax != drivers.SyntaxStatements {
		for _, e := range edits {
			if e.Op == model.DiffRemove {
				n := from[e.OldNo-1]
				left[n.key] = append(left[n.key], n)
				if n.slot != "" {
					slots[n.slot] = append(slots[n.slot], n)
				}
			}
		}
	}
	hops := map[string]bool{} // the routes to come, without what else is said about them
	for _, e := range edits {
		if e.Op == model.DiffAdd {
			if to, hop := routeOf(to[e.NewNo-1].key); hop != "" {
				hops[to+" "+hop] = true
			}
		}
	}
	found := map[*diffNode]bool{}
	var out []pair
	for _, e := range edits {
		switch e.Op {
		case model.DiffEqual:
			out = append(out, pair{from[e.OldNo-1], to[e.NewNo-1]})
		case model.DiffRemove:
			out = append(out, pair{from: from[e.OldNo-1]})
		case model.DiffAdd:
			p := pair{to: to[e.NewNo-1]}
			if have := left[p.to.key]; len(have) > 0 && same(have[0], p.to) {
				p.from, left[p.to.key] = have[0], have[1:]
				w.moved = true
			} else if have := slots[p.to.slot]; len(have) > 0 {
				if i := counterpart(p.to, have, hops); i >= 0 {
					p.from = have[i]
					slots[p.to.slot] = slices.Delete(have, i, i+1)
				}
			}
			if p.from != nil {
				found[p.from] = true
			}
			out = append(out, p)
		}
	}
	out = slices.DeleteFunc(out, func(p pair) bool { return p.to == nil && found[p.from] })
	if classesAreOrdered(in) {
		out = inOrder(out, to, func(n *diffNode) bool {
			return strings.HasPrefix(n.key, "class ") && !strings.HasSuffix(n.key, "class-default")
		})
	} else if w.syntax == drivers.SyntaxIndented {
		for _, kind := range kindsIn(to) {
			out = inOrder(out, to, func(n *diffNode) bool { return strings.HasPrefix(n.key, kind) })
		}
	}
	for i, p := range out {
		if p.to == nil && p.from.stays {
			out[i].to = &diffNode{line: -1, text: p.from.text, key: p.from.key}
		}
	}
	return out
}

// kindsIn is the kinds of lines that have to be put in order, see lastInRe.
func kindsIn(nodes []*diffNode) (kinds []string) {
	for _, n := range nodes {
		if kind := lastInRe.FindString(n.key); kind != "" && !slices.Contains(kinds, kind) {
			kinds = append(kinds, kind)
		}
	}
	return kinds
}

// inOrder is for the classes of a policy, and other lines that are tried from the first to
// the last. A new one goes to the end, so those that are to stand after it are taken out and
// put back.
func inOrder(pairs []pair, to []*diffNode, classes func(n *diffNode) bool) []pair {
	var want []*diffNode
	for _, n := range to {
		if classes(n) {
			want = append(want, n)
		}
	}
	both := map[*diffNode]*diffNode{}
	for _, p := range pairs {
		if p.from != nil && p.to != nil {
			both[p.from] = p.to
		}
	}
	stay := map[*diffNode]bool{}
	next := 0
	// By where they stand now.
	have := make([]*diffNode, 0, len(both))
	for n := range both {
		have = append(have, n)
	}
	slices.SortFunc(have, func(a, b *diffNode) int { return a.line - b.line })
	for _, n := range have {
		if next < len(want) && both[n] == want[next] {
			stay[n] = true
			next++
		}
	}
	var out []pair
	for _, p := range pairs {
		if p.from != nil && p.to != nil && classes(p.to) && !stay[p.from] {
			out = append(out, pair{from: p.from}, pair{to: p.to})
			continue
		}
		out = append(out, p)
	}
	return out
}

// removals writes what goes from one level and the blocks inside it, last first. coming is
// what comes at that level.
func (w *differ) removals(path []step, level []pair, coming *arrivals) {
	for _, p := range removalOrder(level) {
		if p.to != nil {
			if len(p.from.kids) > 0 {
				inner := w.align(p.from.key, p.from.kids, p.to.kids)
				w.removals(w.into(path, p, true), inner, comingIn(inner))
			}
			continue
		}
		var in pair
		if len(path) > 0 {
			in = path[len(path)-1].pair
		}
		if op, text := w.takeAway(p.from, in, coming); text != "" {
			w.goTo(path)
			w.put(op, path, text, w.aroundFrom[p.from.line])
		}
	}
}

// additions writes what comes, in the order of the configuration it comes from. anew are
// the neighbours that went with a line about them, and are said again from the start.
func (w *differ) additions(path []step, level []pair, anew map[string]bool) {
	level, anew = again(level, anew)
	if len(path) > 0 {
		level = w.addressesAgain(path[len(path)-1].to.key, level)
	}
	for _, p := range addressFirst(level) {
		switch {
		case p.to == nil:
		case p.changed():
			w.goTo(path)
			w.change(path, p)
		case len(p.to.kids) > 0 || p.from != nil && len(p.from.kids) > 0:
			var from []*diffNode
			key := ""
			if p.from != nil {
				from, key = p.from.kids, p.from.key
			}
			in := w.into(path, p, false)
			w.additions(in, w.align(key, from, p.to.kids), anew)
			if state := w.unsaid(p); state != "" {
				w.goTo(in)
				w.put(model.PlanAdd, in, innerIndent(p)+state, &model.LineSurroundings{})
			}
		case p.from == nil:
			w.goTo(path)
			w.write(path, p.to, 0)
			if w.syntax == drivers.SyntaxBlocks && opensBlock(p.to.key) {
				w.at = append(path[:len(path):len(path)], step{pair: p}) // to be closed
			}
		}
	}
}

// write sends a line and what goes on after it, from the skip-th of its lines.
func (w *differ) write(path []step, n *diffNode, skip int) {
	if isDelimited(n.undo) && endsEarly(n.lines()) {
		w.err = ErrBannerEnds
	}
	if skip == 0 {
		w.put(model.PlanAdd, path, n.text, w.aroundTo[n.line])
		skip = 1
	}
	for _, m := range n.more[skip-1:] {
		w.put(model.PlanAdd, path, m.text, w.aroundTo[m.line])
	}
}

func (n *diffNode) lines() []string {
	out := []string{n.text}
	for _, m := range n.more {
		out = append(out, m.text)
	}
	return out
}

func (w *differ) into(path []step, p pair, removing bool) []step {
	s := step{pair: p}
	if removing || p.to.line < 0 {
		s.around = w.aroundFrom[p.from.line]
	} else {
		s.around = w.aroundTo[p.to.line]
	}
	return append(path[:len(path):len(path)], s)
}

// leaveCommand goes out of a block on every platform that is restored by commands.
const leaveCommand = "exit"

func opensBlock(key string) bool {
	return strings.HasPrefix(key, "config ") || strings.HasPrefix(key, "edit ")
}

// goTo enters the blocks a command belongs in, from the outermost. Going deeper from
// where the last command was needs only the rest of the way. Anything else starts again,
// since nothing says what "exit" leads to: out of one block here, out of all of them there.
// The sender sends as many as it takes. They are in the plan for whoever reads it.
func (w *differ) goTo(path []step) {
	same := 0
	for same < len(path) && same < len(w.at) && w.at[same].pair == path[same].pair {
		same++
	}
	if w.syntax == drivers.SyntaxBlocks {
		// Here every block is closed by name.
		for k := len(w.at) - 1; k >= same; k-- {
			n := w.at[k].to
			if n == nil {
				n = w.at[k].from
			}
			closer := "end"
			if strings.HasPrefix(n.key, "edit ") {
				closer = "next"
			}
			w.put(model.PlanSection, w.at[:k], n.text[:indentOf(n.text)]+closer, &model.LineSurroundings{})
		}
	} else if same < len(w.at) {
		same = 0
		for range w.at {
			if w.syntax == drivers.SyntaxIndented {
				w.out = append(w.out, model.PushPlanLine{
					Op: model.PlanControl, Text: leaveCommand, Around: &model.LineSurroundings{}})
			}
		}
	}
	w.at = path[:same:same]
	for _, s := range path[same:] {
		n := s.to
		if n == nil || n.line < 0 {
			n = s.from
		}
		w.at = append(w.at, s)
		w.put(model.PlanSection, w.at[:1], n.text, s.around)
	}
}

func (w *differ) put(op model.PushPlanOp, path []step, text string, around *model.LineSurroundings) {
	section := ""
	if len(path) > 0 {
		n := path[0].to
		if n == nil {
			n = path[0].from
		}
		section = sectionName(n.text)
	}
	w.out = append(w.out, model.PushPlanLine{Op: op, Text: text, Section: section, Around: around})
}
