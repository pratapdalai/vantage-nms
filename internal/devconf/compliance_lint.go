package devconf

import (
	"fmt"
	"regexp"
	"regexp/syntax"
	"slices"
	"sort"
	"strings"

	"github.com/pratapdalai/vantage-nms/internal/drivers"
	"github.com/pratapdalai/vantage-nms/internal/model"
)

// Telling a rule's author that the rule cannot do what they meant.
//
// A compliance rule fails safe in one direction only. A `required` rule that can never
// match fails on every device, and somebody notices within the hour. A `forbidden` rule
// that can never match PASSES on every device -- which is precisely what its author
// hoped to see -- and nobody notices at all. The report says "No default SNMP
// community: compliant" across the estate, for years, on the strength of a pattern that
// was never able to see the thing it was written to find.
//
// Nothing at evaluation time can tell those two situations apart: zero matches is zero
// matches. So the check is made here, on the rule itself, before it ever runs.
//
// These are warnings and not refusals. Each is a judgement about what a regular
// expression was intended to mean, and a product that is certain about somebody else's
// intent ends up blocking the one legitimate rule that happens to look like a mistake.
// They are recomputed every time a policy is read rather than stored, so they cannot be
// dismissed and forgotten: a rule that cannot work says so for as long as it exists,
// and stops saying so the moment it -- or the redactor it was tripping over -- changes.

// lintSentinel stands in for "the rest of the line" when a pattern is probed.
//
// A pattern is usually a prefix: `^enable secret 5 ` is meant to be followed by a hash.
// Probing the bare prefix would have the redactor treat the LAST word of the pattern as
// the credential, because nothing follows it, and the author would be told that "5" is
// masked when on a real line it is not. With something after it the redactor masks that
// instead, as it would on a device.
//
// No letters or digits, so that it can never be confused with a word from the pattern
// when the two renderings are compared.
const lintSentinel = "\u00a4\u00a4\u00a4"

// lintBlob stands in for a wildcard -- `\S+`, `.*`, a character class. It has to look
// like a value to the redactor and like nothing to the word comparison.
const lintBlob = "\u00a7"

var (
	lintWordRe  = regexp.MustCompile(`[\p{L}\p{N}_]+`)
	lintTokenRe = regexp.MustCompile(`\[secret:[a-z]+:[0-9a-f]{6}\]`)
	lintFlagsRe = regexp.MustCompile(`^\(\?[a-zA-Z-]+\)`)
)

// LintRule lists the reasons a rule may not do what its author intends. Empty means
// nothing was noticed, which is not the same as the rule being right.
//
// reg supplies the per-platform redaction patterns and may be nil, in which case only
// the built-in baseline is consulted.
func LintRule(r model.ComplianceRule, reg *drivers.Registry) []string {
	if r.Kind == model.RuleWeakSecret {
		return nil
	}
	var out []string

	if w := lintEmptyMatch(r); w != "" {
		out = append(out, w)
	}
	if w := lintUnmatchable(r.Pattern); w != "" {
		out = append(out, w)
	}
	within := ""
	if r.Kind.Scoped() {
		within = r.Within
	}
	if w := lintMasked(r.Pattern, within, r.Platforms, reg); w != "" {
		out = append(out, w)
	}
	if r.Kind.Scoped() {
		if w := lintBlockAnchor(r.Pattern, r.Within); w != "" {
			out = append(out, w)
		}
		if w := lintHeaderIndent(r.Within); w != "" {
			out = append(out, w)
		}
	}
	return out
}

// LintPolicy fills in each rule's warnings. The result is for display: Normalise drops
// the field again, so nothing a client sends back can be stored as a warning.
func LintPolicy(p model.CompliancePolicy, reg *drivers.Registry) model.CompliancePolicy {
	rules := make([]model.ComplianceRule, len(p.Rules))
	copy(rules, p.Rules)
	for i := range rules {
		rules[i].Warnings = LintRule(rules[i], reg)
	}
	p.Rules = rules
	return p
}

// lintEmptyMatch catches a pattern that matches the empty string, and therefore every
// line of every configuration.
//
// On a `required` rule that is the silent case: it is satisfied by any device with any
// configuration at all. It is usually a quantifier that was meant to be `+` and is `*`.
func lintEmptyMatch(r model.ComplianceRule) string {
	re, err := regexp.Compile(r.Pattern)
	if err != nil {
		return ""
	}
	if !re.MatchString("") {
		// `.` and `\S` do need a character, and there is one on every line that matters.
		// Not for block rules, where "has anything in it at all" is a fair thing to ask
		// of a block. The words are ones no configuration is about.
		if r.Kind.Scoped() || !re.MatchString("zqj") || !re.MatchString(" zqj wvx") {
			return ""
		}
		if r.Kind == model.RuleRequired {
			return "This pattern matches almost any line, so it is satisfied by any configuration at all and the check can never fail."
		}
		return "This pattern matches almost any line, so the check will fail everywhere."
	}
	switch r.Kind {
	case model.RuleRequired, model.RuleBlockRequired:
		return "This pattern matches an empty line, so it is satisfied by any configuration at all and the check can never fail."
	default:
		return "This pattern matches an empty line, so it matches every line of every configuration and the check will fail everywhere."
	}
}

// lintMasked catches a pattern that looks for a literal word in a position the product
// masks.
//
// The test is made by the redactor itself rather than by a second list of "places
// secrets go". The pattern is turned into the line it describes, that line is redacted
// exactly as a device's would have been, and any word of the pattern that did not
// survive is a word no stored configuration contains in that position. Because it is
// the same code that produced the stored text, the answer cannot disagree with it: a
// platform whose redaction is extended starts producing this warning for the rules it
// affects, with nothing here having changed.
//
// It is one-sided on purpose. It can miss -- a pattern written as an unanchored
// fragment may not look enough like a line for any redaction rule to recognise -- but
// when it speaks, the word really is masked.
//
// within is the pattern of the block the line is looked for in, which decides what some
// lines are: "authentication" under one block is a method and under another a credential.
func lintMasked(pattern, within string, platforms []string, reg *drivers.Registry) string {
	probes := lintProbes(pattern)
	if len(probes) == 0 {
		return ""
	}
	var parents []string
	if headers := lintProbes(within); len(headers) == 1 {
		parents = headers
	}

	// The baseline applies to every platform, so a hit there needs no qualification.
	// A wildcard is written as one odd character, and next to a word that makes an odd
	// word. If the word is not masked when they are apart, the rule can match.
	apart := make([]string, len(probes))
	for i, p := range probes {
		apart[i] = oneSpaced(strings.ReplaceAll(p, lintBlob, " "+lintBlob+" "))
	}
	masked := func(red *Redactor) []string {
		words, _ := maskedWords(probes, parents, red)
		if len(words) == 0 {
			return nil
		}
		either, _ := maskedWords(apart, parents, red)
		return slices.DeleteFunc(words, func(w string) bool { return !slices.Contains(either, w) })
	}
	if words := masked(NewRedactor(lintKey, nil)); len(words) > 0 {
		return maskedWarning(words, "")
	}
	if reg == nil {
		return ""
	}

	// Otherwise ask each platform the rule can apply to, since a driver may mask
	// positions the baseline does not.
	for _, d := range reg.All() {
		if len(d.Config.Redact) == 0 || !ruleCovers(platforms, d.Key) {
			continue
		}
		if words := masked(NewRedactor(lintKey, d.Config.Redact)); len(words) > 0 {
			return maskedWarning(words, d.Key)
		}
	}
	return ""
}

// lintKey is the key the probe is fingerprinted under. Which key is irrelevant: the
// lint never looks at a fingerprint, only at whether a word was replaced by one.
var lintKey = []byte("lint")

func ruleCovers(platforms []string, key string) bool {
	if len(platforms) == 0 {
		return true
	}
	for _, p := range platforms {
		if strings.EqualFold(strings.TrimSpace(p), key) {
			return true
		}
	}
	return false
}

func maskedWarning(words []string, platform string) string {
	quoted := make([]string, len(words))
	for i, w := range words {
		quoted[i] = fmt.Sprintf("%q", w)
	}
	where := ""
	if platform != "" {
		where = " on " + platform
	}
	return fmt.Sprintf(
		"This pattern looks for %s where the product masks a credential%s. Stored configurations hold a fingerprint there, never the value, so the pattern cannot match. To check for a known credential use a \"must not use a default credential\" rule; to match the line whatever the credential is, put \\S+ in its place.",
		strings.Join(quoted, " and "), where)
}

// maskedWords returns the words of the probes that the redactor replaced. parents are the
// lines they are inside of, outermost first. values is what was replaced, as a whole.
func maskedWords(probes, parents []string, r *Redactor) (words, values []string) {
	low := make([]string, len(parents))
	for i, p := range parents {
		low[i] = strings.ToLower(p)
	}
	seen := map[string]bool{}
	var out []string
	for _, p := range probes {
		line := p + " " + lintSentinel
		red, found := r.redactIn(line, lineContext{parents: low, text: line})
		if len(found) == 0 {
			continue
		}
		for _, s := range found {
			values = append(values, s.Value)
		}
		// The token names its class -- [secret:community:...] -- so it has to go
		// before words are counted, or masking the word "community" would appear to
		// leave it in place.
		after := wordCounts(lintTokenRe.ReplaceAllString(red, " "))
		for w, before := range wordCounts(p) {
			// Every lost word is reported, however short. An earlier version ignored
			// single characters on the theory that they were type digits caught by
			// accident, and that theory was wrong twice over: the sentinel already
			// keeps a real type digit from being taken for the credential, and the
			// single characters that ARE lost are the ones in `"\$1\$` -- a rule
			// forbidding MD5 password hashes, which can never match because the hash
			// prefix is masked along with the hash.
			if after[w] >= before || seen[w] {
				continue
			}
			seen[w] = true
			out = append(out, w)
		}
	}
	sort.Strings(out)
	return out, values
}

func wordCounts(s string) map[string]int {
	m := map[string]int{}
	for _, w := range lintWordRe.FindAllString(s, -1) {
		m[w]++
	}
	return m
}

// lintProbes turns a regular expression into the lines it describes.
//
// This is not a regexp parser and does not try to be. It keeps literal text literal,
// turns anything that matches "some value" into an opaque blob, turns whitespace
// classes into a space, and splits on alternation so that each branch is probed as a
// line of its own. That is enough to recover the shape of a configuration line from
// the patterns people actually write for one, and where it is not, the result is a
// probe no redaction rule recognises and therefore no warning -- which is the safe way
// for this to be wrong.
func lintProbes(pattern string) []string {
	p := strings.TrimSpace(pattern)
	for {
		loc := lintFlagsRe.FindStringIndex(p)
		if loc == nil {
			break
		}
		p = p[loc[1]:]
	}

	var (
		lines []string
		b     strings.Builder
	)
	flush := func() {
		if s := strings.Join(strings.Fields(b.String()), " "); s != "" {
			lines = append(lines, s)
		}
		b.Reset()
	}

	rs := []rune(p)
	for i := 0; i < len(rs); i++ {
		c := rs[i]
		switch c {
		case '\\':
			if i+1 >= len(rs) {
				break
			}
			i++
			switch e := rs[i]; e {
			case 's':
				b.WriteByte(' ')
				i = skipQuantifier(rs, i)
			case 'd':
				// A number, and to be read as one: in "authentication-key \d+ md5" it is
				// what says that md5 is an algorithm.
				b.WriteString(patternDigit)
				i = skipQuantifier(rs, i)
			case 'S', 'D', 'w', 'W':
				b.WriteString(lintBlob)
				i = skipQuantifier(rs, i)
			case 'b', 'B', 'A', 'z':
				// Assertions take up no room on the line.
			case 't':
				b.WriteByte(' ')
				i = skipQuantifier(rs, i)
			default:
				// An escaped punctuation mark is that mark.
				b.WriteRune(e)
				i = skipQuantifier(rs, i)
			}

		case '^', '$':
			// Anchors take up no room on the line.

		case '.':
			b.WriteString(lintBlob)
			i = skipQuantifier(rs, i)

		case '[':
			end, spaceLike := classEnd(rs, i)
			switch body := string(rs[i+1 : max(end, i+1)]); {
			case spaceLike:
				b.WriteByte(' ')
			case body != "" && strings.Trim(body, "0123456789-") == "":
				b.WriteString(patternDigit)
			default:
				b.WriteString(lintBlob)
			}
			i = skipQuantifier(rs, end)

		case '(':
			// Group syntax is not text. (?:...), (?P<name>...) and (?i) all vanish.
			if i+1 < len(rs) && rs[i+1] == '?' {
				j := i + 2
				switch {
				case j < len(rs) && rs[j] == ':':
					i = j
				case j < len(rs) && (rs[j] == 'P' || rs[j] == '<'):
					for j < len(rs) && rs[j] != '>' {
						j++
					}
					i = j
				default:
					for j < len(rs) && rs[j] != ')' && rs[j] != ':' {
						j++
					}
					i = j
				}
			}

		case ')':
			i = skipQuantifier(rs, i)

		case '|':
			flush()

		case '*', '+', '?':
			// A quantifier on a literal: the literal is already written.

		case '{':
			if j := quantifierEnd(rs, i); j > i {
				i = j
			} else {
				b.WriteRune(c)
			}

		default:
			b.WriteRune(c)
		}
	}
	flush()
	return lines
}

// skipQuantifier returns the index of the last rune of any quantifier following i.
func skipQuantifier(rs []rune, i int) int {
	for i+1 < len(rs) {
		switch rs[i+1] {
		case '*', '+', '?':
			i++
			continue
		case '{':
			if j := quantifierEnd(rs, i+1); j > i+1 {
				i = j
				continue
			}
		}
		break
	}
	return i
}

// quantifierEnd returns the index of the closing brace of a {n,m} quantifier opening
// at i, or i if what opens there is not one.
func quantifierEnd(rs []rune, i int) int {
	j := i + 1
	for j < len(rs) && (rs[j] == ',' || (rs[j] >= '0' && rs[j] <= '9')) {
		j++
	}
	if j < len(rs) && rs[j] == '}' && j > i+1 {
		return j
	}
	return i
}

// classEnd returns the index of the bracket closing the character class opening at i,
// and whether the class matches only whitespace.
func classEnd(rs []rune, i int) (int, bool) {
	j := i + 1
	if j < len(rs) && rs[j] == '^' {
		j++
	}
	// A bracket first in a class is a literal bracket.
	if j < len(rs) && rs[j] == ']' {
		j++
	}
	start := j
	for j < len(rs) && rs[j] != ']' {
		if rs[j] == '\\' && j+1 < len(rs) {
			j++
		}
		j++
	}
	body := string(rs[start:min(j, len(rs))])
	negated := i+1 < len(rs) && rs[i+1] == '^'
	spaceLike := !negated && body != "" && strings.Trim(body, ` \ts`) == ""
	if j >= len(rs) {
		return len(rs) - 1, spaceLike
	}
	return j, spaceLike
}

// lintBlockAnchor catches a block rule whose pattern is anchored to column one.
//
// Every line inside a block is indented -- that is what makes it inside the block --
// so `^transport input telnet` can match none of them. On a `block_forbidden` rule
// that is the silent case again: the rule reports every vty in the estate as free of
// telnet because it was never able to match a line on any of them.
//
// A banner is the exception: its text is printed in column one and is in the block all
// the same.
func lintBlockAnchor(pattern, within string) string {
	if w, err := regexp.Compile(within); err == nil && within != "" && w.MatchString("banner motd ^C") {
		return ""
	}
	r := edge(pattern, false, isBlank)
	switch {
	case !r.can:
		return "This pattern is anchored to the start of the line with ^, but every line inside a block is indented, so it cannot match any of them. Begin it with ^\\s+ or drop the anchor."
	case r.cannot:
		return "Every line inside a block is indented, and one of the alternatives in this pattern is anchored to the start of the line with ^, so that alternative cannot match. Begin each one with ^\\s+ or drop the anchor."
	}
	return ""
}

// lintHeaderIndent catches a block pattern that requires indentation. A block header is
// by definition the line that is not indented.
func lintHeaderIndent(within string) string {
	r := edge(within, false, notBlank)
	switch {
	case !r.can:
		return "The block pattern requires leading whitespace, but a block header is the line that starts in column one, so it cannot match any block."
	case r.cannot:
		return "One of the alternatives in the block pattern requires leading whitespace, but a block header is the line that starts in column one, so that alternative cannot match any block."
	}
	return ""
}

// lintUnmatchable catches a pattern that asks for something no stored line has: blanks
// at the end, which are stripped before a configuration is stored, or a line break,
// because patterns are tried against one line at a time.
func lintUnmatchable(pattern string) string {
	re, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return ""
	}
	if wantsNewline(re) {
		return "This pattern looks for a line break, but patterns are tried against one line at a time, so it cannot match. To check that one line sits under another, use a block rule."
	}
	r := edge(pattern, true, notBlank)
	switch {
	case !r.can:
		return "This pattern requires blanks at the end of the line, but trailing blanks are removed before a configuration is stored, so it cannot match."
	case r.cannot:
		return "One of the alternatives in this pattern requires blanks at the end of the line, but trailing blanks are removed before a configuration is stored, so that alternative cannot match."
	}
	return ""
}

func isWordByte(c byte) bool {
	return c == '_' || (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}
