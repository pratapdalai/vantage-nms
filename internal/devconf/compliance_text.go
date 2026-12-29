package devconf

import (
	"regexp"
	"strings"

	"github.com/pratapdalai/vantage-nms/internal/model"
)

// Telling configuration from prose.
//
// Two things in a stored configuration are text somebody typed for people to read: the
// body of a login banner, and a quoted value that runs over several lines. Both are
// printed in column one, exactly like a command, and read as commands they do real harm
// in both directions. A banner that says "service password-encryption is mandatory here"
// must not satisfy a rule that requires the command; a banner line that opens with the
// words "line vty" must not become a vty block with no access list in it; and the second
// line of a firewall policy's comment must not end the block, because every policy after
// it would then sit in no block at all and the rule about them would find nothing wrong.
//
// So these lines are set aside. A rule about the whole configuration does not see them.
// A block rule sees them only when the block IS the text -- `banner motd` with its own
// body under it -- which is how "the banner must say authorised use only" is written.
//
// Both spans are recognised by finding their END. Where no end is found the lines are
// left as configuration: a guess here would hide everything down to the end of the file,
// and hiding is the one mistake that makes a device look compliant.

// maxProseLines bounds one span. No platform accepts a banner or a comment near this
// long, so a span that reaches it was not opened by what it seemed to be.
const maxProseLines = 500

var (
	bannerRe = regexp.MustCompile(`^banner\s+[a-z-]+(?:\s+(\S.*))?$`)
	// Lines that only structure can produce, seen inside what was taken for a quoted
	// value: the quote was not the opening of one.
	fortiStructureRe = regexp.MustCompile(`^\s*(?:next|end|edit (?:\d+|"[^"]*")|config [a-z].*)$`)
)

// quotesValues reports whether a platform writes text as quoted values that may run over
// several lines, which FortiOS does in place of delimited banners.
func quotesValues(platform string) bool {
	return strings.EqualFold(strings.TrimSpace(platform), "fortinet_fortios")
}

// proseLines marks the lines that are text rather than configuration. The value is the
// index of the line that opened the span plus one, or zero for a line of configuration.
// It is nil when there are none, which is the usual case.
func proseLines(platform string, lines []string) []int {
	quoted := quotesValues(platform)
	var out []int
	for i := 0; i < len(lines); i++ {
		end := 0
		if quoted {
			end = quotedValueEnd(lines, i)
		} else {
			end = bannerEnd(lines, i)
		}
		if end <= i {
			continue
		}
		if out == nil {
			out = make([]int, len(lines))
		}
		for j := i + 1; j <= end; j++ {
			out[j] = i + 1
		}
		i = end
	}
	return out
}

// bannerEnd returns the last line of the banner opening at i, or i if none does or it
// finishes on the line it began on.
//
// IOS and NX-OS print the delimiter straight after the kind of banner, IOS always as the
// two characters ^C. EOS prints none and ends the text with EOF on a line of its own.
func bannerEnd(lines []string, i int) int {
	if !strings.HasPrefix(lines[i], "banner ") {
		return i
	}
	m := bannerRe.FindStringSubmatch(lines[i])
	if m == nil {
		return i
	}
	closes := func(s string) bool { return s == "EOF" }
	if rest := m[1]; rest != "" {
		delim, ok := bannerDelim(rest)
		if !ok {
			// Looking for the next one would run on through the configuration.
			return i
		}
		if strings.Contains(rest[len(delim):], delim) {
			return i
		}
		closes = func(s string) bool { return strings.Contains(s, delim) }
	}
	for j := i + 1; j < len(lines) && j-i <= maxProseLines; j++ {
		if closes(lines[j]) {
			return j
		}
	}
	return i
}

// bannerHead is the text a banner has on the line that opens it, or "" if there is none or
// the line opens no banner. IOS prints a short banner whole on that line, and a longer one
// may start there.
func bannerHead(line string) string {
	m := bannerRe.FindStringSubmatch(line)
	if m == nil || m[1] == "" {
		return ""
	}
	rest := m[1]
	if delim, ok := bannerDelim(rest); ok {
		rest, _, _ = strings.Cut(rest[len(delim):], delim)
	}
	return strings.TrimSpace(rest)
}

// bannerDelim is what ends the banner whose text begins with rest. A letter or digit there
// is text whose delimiter has been lost, and is not one.
func bannerDelim(rest string) (string, bool) {
	if strings.HasPrefix(rest, "^C") {
		return "^C", true
	}
	first := []rune(rest)[0]
	return string(first), first >= 0x80 || !isWordByte(byte(first))
}

// quotedValueEnd returns the last line of the quoted value left open on line i, or i if
// the line leaves none open.
func quotedValueEnd(lines []string, i int) int {
	if !leavesQuoteOpen(lines[i]) {
		return i
	}
	for j := i + 1; j < len(lines) && j-i <= maxProseLines; j++ {
		if leavesQuoteOpen(lines[j]) {
			return j
		}
		if fortiStructureRe.MatchString(lines[j]) {
			return i
		}
	}
	return i
}

// leavesQuoteOpen reports whether a line holds an odd number of unescaped quotes.
func leavesQuoteOpen(s string) bool {
	open := false
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case '"':
			open = !open
		}
	}
	return open
}

// configText is a configuration as the rules read it.
type configText struct {
	lines  []string
	prose  []int
	blocks []Block
	split  bool
	quoted bool // text here is quoted values, and not banners
}

func newConfigText(platform string, lines []string) *configText {
	return &configText{lines: lines, prose: proseLines(platform, lines), quoted: quotesValues(platform)}
}

// proseOnly explains a rule whose only match was text. Said on a pass as well as on a
// failure, because either way the reader can see the words in the configuration and will
// want to know why they did not count.
//
// The way round it is offered only where there is one: a banner is a block that a block
// rule can name, and a quoted value is not.
func (c *configText) proseOnly() string {
	if c.quoted {
		return "the only match is inside a quoted value that runs over several lines, " +
			"which is text and not configuration"
	}
	return "the only match is inside banner text, which is not configuration; " +
		"to check what a banner says, use a block rule with ^banner as the block"
}

func (c *configText) isProse(i int) bool { return c.prose != nil && c.prose[i] != 0 }

// readable reports whether line i counts as part of block b: any line of configuration
// does, and text does only in the block it is the text of.
func (c *configText) readable(b Block, i int) bool {
	return !c.isProse(i) || c.prose[i] == b.Start+1
}

// stanzas splits the configuration once, however many block rules there are.
func (c *configText) stanzas() []Block {
	if !c.split {
		c.blocks, c.split = splitBlocks(c.lines, c.isProse), true
	}
	return c.blocks
}

// section names the block line i sits in. Text belongs to the block of the line that
// opened it, and never names a block itself.
func (c *configText) section(i int) string {
	if c.prose == nil || i < 0 || i >= len(c.lines) {
		return model.SectionOf(c.lines, i)
	}
	if c.isProse(i) {
		i = c.prose[i] - 1
	}
	for j := i; j >= 0; j-- {
		if c.isProse(j) || strings.TrimSpace(c.lines[j]) == "" || isIndentedLine(c.lines[j]) {
			continue
		}
		return sectionName(c.lines[j])
	}
	return ""
}
