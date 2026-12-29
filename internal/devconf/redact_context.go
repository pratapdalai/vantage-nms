package devconf

import (
	"strings"

	"github.com/pratapdalai/vantage-nms/internal/drivers"
	"github.com/pratapdalai/vantage-nms/internal/model"
)

// What encloses a line, as far as masking needs to know.

// lineContext is the blocks a line sits in.
type lineContext struct {
	// parents are the enclosing lines, outermost first, lower case.
	parents []string
	// freeText marks a line inside a banner: written for people, not for the device.
	freeText bool
	// answersPrompt marks the command an event-manager applet types after it has waited
	// for a password prompt. Nothing on that line says it is a password.
	answersPrompt bool
	// text is the line with whatever is not part of its command blanked out -- a prompt, a
	// Junos "inactive:", the column of a patch -- so that positions still agree.
	text string
	// typed marks text a person wrote and no device has yet read back: a template, a
	// change, the command inside an applet. It may be abbreviated.
	typed bool
	// sentence marks what may be a command or may be English about one.
	sentence bool
	// wrapped marks a line whose predecessor ended where its credential should have been.
	wrapped bool
	// named is what the entry being read has called itself so far. FortiOS writes an HTTP
	// header as two settings, and only the first says whether the second is a credential.
	named string
	// block marks a line of a key or certificate whose opening is not among the lines
	// being masked.
	block model.SecretClass
	// message says that this is part of something a device said.
	message bool
	// work is what is left to spend on the line. See effort.
	work *effort
}

// surroundings works out, for every line of a whole text, what masking needs to know
// about it once it has been taken out. extra are the driver's own patterns, some of which
// may be blocks.
func surroundings(lines []string, extra []drivers.RedactSpec) []*model.LineSurroundings {
	out := make([]*model.LineSurroundings, len(lines))
	red := NewRedactor(nil, extra)
	track := newContextTracker()
	for i := 0; i < len(lines); i++ {
		ctx := track.next(lines, i)
		out[i] = &model.LineSurroundings{
			Within: ctx.parents, Named: ctx.named, Prose: ctx.freeText,
			Prompted: ctx.answersPrompt, Wrapped: ctx.wrapped,
		}
		rl, _, ok := red.matchBlock(lines[i])
		if !ok {
			continue
		}
		end := i + 1
		for end < len(lines) && !rl.end.MatchString(lines[end]) {
			end++
		}
		for k := i + 1; k < end; k++ {
			out[k] = &model.LineSurroundings{Block: rl.class}
		}
		i = end
		if end < len(lines) {
			out[end] = &model.LineSurroundings{}
		}
	}
	return out
}

func contextOf(a *model.LineSurroundings, line string) lineContext {
	return lineContext{
		parents: a.Within, named: a.Named, freeText: a.Prose, answersPrompt: a.Prompted,
		wrapped: a.Wrapped, block: a.Block, text: newContextTracker().command(plainSpaces(line)),
	}
}

func (c lineContext) in(re *pattern) bool {
	for i := len(c.parents) - 1; i >= 0; i-- {
		if re.MatchString(c.parents[i]) {
			return true
		}
	}
	return false
}

var (
	keyContextRe      = mustPattern(`^(?:no )?(?:tacacs|radius|aaa |ldap|server-private|crypto|ip ddns|peer |cts|dot1x|fcsp|policy \d|server )|tac(?:acs|plus)|radius`)
	keyChainContextRe = mustPattern(`^(?:no )?(?:key[ -]chain|key-chains?|keychain|macsec|mac security)\b|^profile |key-chain`)
	pskContextRe      = mustPattern(`^(?:no )?crypto |isakmp|\bike\b|ezvpn`)

	certContextRe           = mustPattern(`^(?:auto-certificate|ssl) profile `)
	snmpContextRe           = mustPattern(`^(?:set )?(?:groups \S+ )?snmp(?: |$)`)
	fortiCommunityContextRe = mustPattern(`^conf\w* (?:\S+ )*snmp[ -]comm`)
	fortiPairContextRe      = mustPattern(`^config (?:\S+ )*(?:http-headers|headers|form-data)$`)
	snmpV3ContextRe         = mustPattern(`^(?:groups \S+ )?(?:snmp )?v3\b`)
	macroContextRe          = mustPattern(`^(?:set .* )?apply-macro `)
	ntpContextRe            = mustPattern(`^(?:system )?ntp\b`)
	licenceContextRe        = mustPattern(`^mac security`)
	redundancyContextRe     = mustPattern(`^(?:no )?(?:hsrp|vrrp|vrrpv3|glbp|standby|application redundancy|protocol \d|vrrp-group|ip virtual)\b`)

	// openerRe is a line that opens a block, for text whose indentation has been lost.
	// A template pasted from an email has none, and the device does not need any.
	openerRe = mustPattern(`^(?:no )?(?:(?:tacacs|radius|ldap) server |aaa group |key[ -]chain|crypto |interface |router |line |vlan |hsrp |vrrp |macsec|cts )`)
	// closerRe is a command that is never inside a block.
	closerRe = mustPattern(`^(?:no )?(?:ntp|snmp-server|logging|hostname|username|clock|banner|(?:tacacs|radius)-server) `)

	tunnelContextRe = mustPattern(`^tunnel(?: \{)?$`)
	// bufferRe is a page or a message, in quotes that a later line closes.
	bufferRe = mustPattern(`^set (?:buffer|content|message|text) "[^"]*$`)

	namedRe = mustPattern(`^set (?:key|name) "?([^"]+)"?$`)

	// Applets match "assword:" or "[Pp]ass" so as not to depend on the case.
	promptRe  = mustPattern(`(?i)\bpattern\s+"?[^"]*(?:pass|\]ass|word|secret|\bpin\b)|\bcommand\s+"ssh\s+[^"]*-l\s[^"]*"\s*$`)
	commandIn = mustPattern(`(?i)\bcommand\b`)

	// wrapRe is a line broken between the type of a credential and the credential.
	// askedRe is a Junos command that asks for the password on the lines after it.
	askedRe = mustPattern(`(?i)\bplain-text-password\s*$`)

	// tagRe is what Junos puts before a statement to say something about it.
	tagRe = mustPattern(`^(\s*)((?:(?:inactive|protect|unprotect|active|replace|delete):\s*)+)`)
	// pastedPromptRe is a prompt with spaces in it: "FGT (community) # ".
	pastedPromptRe = mustPattern(`^\s*[\w.\-]+ (?:\([\w.\- ]+\) )?[#$] `)
	promptedRe     = mustPattern(`^\s*[\w.@:/\-]+(?:\([\w.\-]+\))?[#>] ?(?:[a-z]|$)`)
	// editRe is a Junos session going to a level of the hierarchy, or a banner or patch
	// header saying which one it is at.
	editRe       = mustPattern(`^(?:(?:top )?edit (\S.*)|\[edit ?([^\]]*)\])$`)
	adderRe      = mustPattern(`^\s*(append|select) `)
	quotedSNMPRe = mustPattern(`^\s*(?:(?:set|delete|edit)\s+)?("snmp"\s+"?community"?|snmp\s+"community")\s`)
	// scriptRe is a FortiOS script held in a quoted setting that starts on this line.
	scriptRe = mustPattern(`"(config [^"]*)$`)

	wrapRe = mustPattern(`(?i)(?:password|secret|key-string|key|md5)\s+[5-9]\s*$`)
)

// plainSpaces turns the spaces a word processor or a wiki puts in into ordinary ones, of
// the same length, so that positions in the result are positions in the line. A
// no-break space is not a space to a device either, but the credential is still there to
// be read.
var plainSpaces = strings.NewReplacer("\u00a0", "  ", "\u2007", "   ", "\u202f", "   ",
	"\u200b", "   ", "\u3000", "   ", "\ufeff", "   ", "\u0085", "  ", "\u1680", "   ",
	"\u2000", "   ", "\u2001", "   ", "\u2002", "   ", "\u2003", "   ", "\u2004", "   ",
	"\u2005", "   ", "\u2006", "   ", "\u2008", "   ", "\u2009", "   ", "\u200a", "   ",
	"\u2028", "   ", "\u2029", "   ", "\u205f", "   ", "\v", " ", "\f", " ").Replace

// contextTracker follows the blocks as lines go by.
type contextTracker struct {
	stack  []openBlock
	opener string
	prompt bool
	named  string
	wrap   int
	// nest is the blocks by the words that open and close them, for text that has lost
	// its indentation, and always for FortiOS and Junos, which both say.
	nest []string
	// base is the level a Junos session has gone to.
	base  string
	patch bool
	// The banner being read is the lines after bannerStart, to bannerEnd.
	bannerStart, bannerEnd int
	// unclosed says that no later line closes a quoted page.
	unclosed bool
}

// deepest is how many blocks within blocks are kept. No device goes a quarter as deep;
// text that forgets to close them could go on for as long as it is.
const deepest = 64

// into adds a block, and past the limit lets go of one in the middle: the outermost say
// what the text is, and the innermost what the line is.
func into[T any](blocks []T, b T) []T {
	if len(blocks) >= deepest {
		blocks = append(blocks[:deepest/4], blocks[deepest/4+1:]...)
	}
	return append(blocks, b)
}

type openBlock struct {
	indent int
	text   string
}

func newContextTracker() *contextTracker { return &contextTracker{bannerStart: -1, bannerEnd: -1} }

// next returns the context of lines[i] and advances past it.
func (t *contextTracker) next(lines []string, i int) lineContext {
	line := plainSpaces(lines[i])
	if i <= t.bannerEnd && i > t.bannerStart {
		return lineContext{freeText: true}
	}
	line = t.command(line)
	trimmed := strings.TrimLeft(line, " \t")
	if trimmed == "" {
		return lineContext{text: line}
	}
	// Shared with the compliance engine, which cares for the opposite reason: there, a
	// line of a banner must not count as configuration. A banner whose end is not found is
	// not a banner in either. Free text is masked more sparingly, and an unterminated
	// banner must not be a way to have the rest of a configuration read as prose.
	if end := bannerEnd(lines, i); end > i {
		t.bannerStart, t.bannerEnd = i, end
	}

	indent := len(line) - len(trimmed)
	for len(t.stack) > 0 && t.stack[len(t.stack)-1].indent >= indent {
		t.stack = t.stack[:len(t.stack)-1]
	}
	low := strings.ToLower(trimmed)

	switch low = strings.TrimRight(low, " \t\r"); {
	case strings.HasPrefix(low, "edit "), strings.HasPrefix(low, "config "), low == "next", low == "end":
		t.named = ""
	default:
		if m := namedRe.FindStringSubmatch(low); m != nil {
			t.named = m[1]
		}
	}

	ctx := lineContext{answersPrompt: t.prompt, named: t.named, wrapped: t.wrap > 0, text: line}
	if t.wrap--; wrapRe.MatchString(line) {
		t.wrap = 1
	} else if askedRe.MatchString(line) {
		t.wrap = 2 // and again, to confirm
	}
	// A wait or a comment between the prompt and the answer does not change what the
	// answer is.
	if commandIn.MatchString(line) || !strings.HasPrefix(low, "action") {
		t.prompt = !strings.HasPrefix(low, "event ") && promptRe.MatchString(line)
	}
	switch {
	case openerRe.MatchString(low):
		t.opener = low
	case indent > 0 && len(t.stack) > 0, closerRe.MatchString(low):
		// Text that is indented says where its blocks end.
		t.opener = ""
	}
	if !t.unclosed && bufferRe.MatchString(low) && !strings.Contains(low, "-----begin") {
		t.unclosed = true
		for end := i + 1; end < len(lines); end++ {
			if strings.HasSuffix(strings.TrimRight(lines[end], " \t\r"), `"`) {
				t.bannerStart, t.bannerEnd, t.unclosed = i, end, false
				break
			}
		}
	}
	for _, b := range t.stack {
		ctx.parents = append(ctx.parents, b.text)
	}
	if len(t.stack) == 0 && t.opener != "" && low != t.opener {
		ctx.parents = append(ctx.parents, t.opener)
	}
	if t.base != "" {
		ctx.parents = append(ctx.parents, t.base)
	}
	t.close(low)
	ctx.parents = append(ctx.parents, t.nest...)
	t.open(low)
	t.stack = into(t.stack, openBlock{indent, low})
	return ctx
}

// command blanks out what precedes the command on a line, and notes what it says.
func (t *contextTracker) command(line string) string {
	blank := func(n int) { line = strings.Repeat(" ", n) + line[n:] }

	if m := editRe.FindStringSubmatch(strings.ToLower(strings.TrimSpace(line))); m != nil && len(t.nest) == 0 {
		switch {
		case strings.HasPrefix(strings.TrimSpace(line), "["):
			t.base, t.patch = m[2], true
		case !strings.HasPrefix(m[1], `"`) && !numberRe.MatchString(m[1]):
			t.base = m[1]
		}
		return line
	}
	switch strings.TrimSpace(line) {
	case "top", "exit", "up":
		t.base = ""
	}
	if t.patch && len(line) > 0 && (line[0] == '+' || line[0] == '-') {
		blank(1)
	}
	if m := tagRe.FindStringIndex(line); m != nil {
		blank(m[1])
	}
	if m := promptedRe.FindStringIndex(line); m != nil {
		blank(strings.IndexAny(line, "#>") + 1)
	} else if m := pastedPromptRe.FindStringIndex(line); m != nil {
		blank(m[1])
	}
	// The same command in other words: "append name x", and Junos keywords in quotes.
	if m := adderRe.FindStringSubmatchIndex(line); m != nil {
		line = line[:m[2]] + "set   " + line[m[3]:]
	}
	if m := quotedSNMPRe.FindStringSubmatchIndex(line); m != nil {
		line = line[:m[2]] + strings.ReplaceAll(line[m[2]:m[3]], `"`, " ") + line[m[3]:]
	}
	return line
}

// open and close follow the blocks that say where they begin and end: "x {" and "}" in
// Junos, "config" and "end", "edit" and "next" in FortiOS.
func (t *contextTracker) open(low string) {
	switch {
	case strings.HasSuffix(low, "{"):
		t.nest = into(t.nest, strings.TrimSpace(strings.TrimSuffix(low, "{")))
	case strings.HasPrefix(low, "config ") || strings.HasPrefix(low, "conf "):
		// Quotes and extra blanks mean nothing in the name of a block.
		t.nest = into(t.nest, plainWords(low))
	case strings.HasPrefix(low, "edit ") && len(t.nest) > 0:
		t.nest = into(t.nest, low)
	default:
		if m := scriptRe.FindStringSubmatch(low); m != nil {
			t.nest = into(t.nest, m[1])
		}
	}
}

func (t *contextTracker) close(low string) {
	upTo := func(prefix string) {
		for i := len(t.nest) - 1; i >= 0; i-- {
			if strings.HasPrefix(t.nest[i], prefix) {
				t.nest = t.nest[:i]
				return
			}
		}
	}
	switch strings.TrimRight(low, `"`) {
	case "}":
		if n := len(t.nest); n > 0 {
			t.nest = t.nest[:n-1]
		}
	case "next":
		upTo("edit ")
	case "end":
		upTo("conf")
	}
}
