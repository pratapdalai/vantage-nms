package devconf

import (
	"crypto/sha256"
	"fmt"
	"regexp"
	"regexp/syntax"
	"strings"
	"sync"

	"github.com/pratapdalai/vantage-nms/internal/drivers"
	"github.com/pratapdalai/vantage-nms/internal/model"
)

// A credential typed into a rule.
//
// Somebody looking for an old community writes a rule that forbids it: "^snmp-server
// community FooBarBaz9". The rule cannot work, and is saved with a warning that says so,
// but the community is now in a policy every signed-in user can read, in the warning
// itself, and in the audit log. The words that made the lint speak are the ones to take
// out, so the two cannot disagree about what a credential is.

// hiddenWord stands for a word of a pattern that is not shown.
const hiddenWord = "[masked]"

var (
	hiddenRunRe  = regexp.MustCompile(`\[masked\](?:[^\sA-Za-z0-9\[\](){}|]*\[masked\])+`)
	quotedWordRe = regexp.MustCompile(`"([\p{L}\p{N}_]+)"`)
)

// HideRuleCredentials returns the rule with every credential written into its patterns
// taken out of them, and out of its warnings. Words on the built-in list of well-known
// defaults stay: they are not anybody's secret, and hiding them would hide what the rule
// is for.
func HideRuleCredentials(r model.ComplianceRule, reg *drivers.Registry) model.ComplianceRule {
	if r.Kind == model.RuleWeakSecret {
		return r // its list is a list, and is dealt with as one
	}
	within := r.Within
	if !r.Kind.Scoped() {
		within = ""
	}
	h := hiddenPatterns(r.Pattern, r.Within, within, reg)
	r.Pattern, r.Within = h.pattern, h.within
	if len(h.words) == 0 {
		return r
	}
	warnings := make([]string, len(r.Warnings))
	for i, w := range r.Warnings {
		warnings[i] = quotedWordRe.ReplaceAllStringFunc(w, func(q string) string {
			if word := strings.ToLower(strings.Trim(q, `"`)); h.words[word] || (h.words[""] && !defaultWord(word)) {
				return hiddenWord
			}
			return q
		})
	}
	r.Warnings = warnings
	return r
}

// hiddenForm is a rule's two patterns as they are shown, and the words taken out of them.
type hiddenForm struct {
	pattern, within string
	words           map[string]bool
}

// hiddenForms remembers them. Working one out costs milliseconds, a list of policies has
// hundreds, and every signed-in user loads it. Kept by digest: the credentials themselves
// have no business staying in memory.
var hiddenForms = struct {
	sync.Mutex
	m map[[sha256.Size]byte]hiddenForm
}{m: map[[sha256.Size]byte]hiddenForm{}}

const maxHiddenForms = 4096

func hiddenPatterns(pattern, header, within string, reg *drivers.Registry) hiddenForm {
	key := sha256.Sum256([]byte(fmt.Sprintf("%q %q %q %s", pattern, header, within, MaskingRules(reg))))
	hiddenForms.Lock()
	form, ok := hiddenForms.m[key]
	hiddenForms.Unlock()
	if ok {
		return form
	}

	form.words = map[string]bool{}
	hidden := func(pattern, within string) string {
		lost, whole := patternCredentials(pattern, within, reg)
		if whole {
			form.words[""] = true
			return hiddenWord
		}
		for w := range lost {
			form.words[w] = true
		}
		return hideWords(pattern, lost)
	}
	form.pattern, form.within = hidden(pattern, within), hidden(header, "")

	hiddenForms.Lock()
	if len(hiddenForms.m) >= maxHiddenForms {
		clear(hiddenForms.m)
	}
	hiddenForms.m[key] = form
	hiddenForms.Unlock()
	return form
}

// probe is a line a pattern describes, for asking which of its words would be masked.
type probe struct {
	text string
	// guess says that a word was put in that the pattern does not have, so that only what
	// looks like somebody chose it is taken for a credential.
	guess bool
}

// How many bytes of probes one pattern is worth. An ordinary one makes a few hundred.
const maxProbed = 16 << 10

var (
	// credentialCommandRe is a command that has a credential somewhere in it, and
	// plainCommandRe one of those that does not.
	credentialCommandRe = regexp.MustCompile(`(?i)^(?:no |set )?(?:enable|username|snmp-server|snmp|neighbor|tacacs|radius|ntp|key|crypto|aaa|ip ospf|standby|system login)\b`)
	plainCommandRe      = regexp.MustCompile(`(?i)\b(?:source|source-interface|trap-source|trustpoint|location|contact|(?:tacacs|radius|ntp|ldap) server|group|access-group|chassis-id|engineid|view|map|enrollment|update-source|route-map|prefix-list)\b`)
	// headWordRe is a sign that a pattern is about credentials at all.
	headWordRe = regexp.MustCompile(`(?i)pass|secret|key|community|token|psk|md5|sha|credential|auth|phrase|string`)
	// strayCommunityRe is a line that is about SNMP or about BGP, which its block says.
	strayCommunityRe = regexp.MustCompile(`(?i)^(?:no |delete )?(?:community|trap-group)\s`)
	strayAuthRe      = regexp.MustCompile(`(?i)^(?:no )?authentication\s`)
	hashPrefixRe     = regexp.MustCompile(`\$[0-9A-Za-z]{1,2}\$`)
	portNameRe       = regexp.MustCompile(`(?i)^(?:loopback|vlan|ethernet|eth|port|tunnel|mgmt|management|lo|ae|xe|ge|et|bdi|bvi|irb|serial|(?:fast|gigabit|tengigabit|tengige|twentyfivegige|fortygigabit|hundredgige?)(?:ethernet|e)?)\d+$`)

	// commandWords are words of these commands. One that a wildcard is in front of is only a
	// credential if there is no other way to read the pattern.
	commandWords = wordSet(`version view network operator role admin authorization read write only ro rw address privilege
		group access traps informs host encryption timeout retransmit port key type auth priv noauth md5 sha sha256 sha512 aes des
		scrypt local ipv4 ipv6 clients client level trusted prefer vrf use class line any permit deny v1 v2c v3 1 2c 3 mode text
		dot1x mab webauth order priority open multi domain single server secret password community string enable`)
)

// patternCredentials are the words of a pattern that stand where a credential does, on
// any platform there is a driver for, in lower case. Whichever platforms the rule is
// limited to, its author meant the word as what it is. within is the pattern of the block
// it is looked for in. whole says there are more ways to read the pattern than were looked
// at, and none of it should be shown.
func patternCredentials(pattern, within string, reg *drivers.Registry) (words map[string]bool, whole bool) {
	if strings.TrimSpace(pattern) == "" {
		return nil, false
	}
	probes, all := patternProbes(pattern)
	if !all {
		return nil, headWordRe.MatchString(pattern)
	}
	blocks := [][]string{nil}
	if within != "" {
		headers, all := patternProbes(within)
		if !all {
			return nil, headWordRe.MatchString(pattern)
		}
		for _, h := range headers {
			if h.guess {
				continue
			}
			blocks = append(blocks, []string{h.text})
			if strings.Contains(h.text, "snmp") && !strings.HasPrefix(h.text, "config") {
				blocks = append(blocks, []string{"config " + h.text})
			}
		}
		if len(blocks) > 1 {
			blocks = blocks[1:] // else it is any block
		}
	}

	red := NewRedactor(lintKey, AllRedactSpecs(reg))
	size := 0
	out, telling := map[string]bool{}, false
	kept := map[string]bool{} // in some way of reading the pattern, not a credential
	ask := func(p probe, parents []string, guess bool) {
		size += len(p.text)
		for _, h := range parents {
			size += len(h)
		}
		lost, values := maskedWords([]string{p.text}, parents, red)
		gone := map[string]bool{}
		for _, w := range lost {
			gone[w] = true
			if defaultWord(w) || isPatternDigit(w) || guess && !looksChosen(w) {
				continue
			}
			out[strings.ToLower(w)] = true
		}
		if !guess {
			for w := range wordCounts(p.text) {
				if !gone[w] {
					kept[strings.ToLower(w)] = true
				}
			}
		}
		for _, v := range values {
			// `"\$1\$` finds every MD5 hash and gives none of them away.
			v = strings.TrimSpace(strings.NewReplacer(lintSentinel, "", lintBlob, "").Replace(hashPrefixRe.ReplaceAllString(v, "")))
			telling = telling || v != "" && !isPatternDigit(v) && !defaultWord(v)
		}
	}
	for _, p := range probes {
		for _, parents := range blocks {
			if size > maxProbed {
				return nil, headWordRe.MatchString(pattern)
			}
			ask(p, parents, p.guess)
			// The rule names the outermost block, and the line may be further in.
			switch {
			case strayCommunityRe.MatchString(p.text) && within == "":
				ask(p, []string{"snmp"}, p.guess)
			case strayAuthRe.MatchString(p.text):
				ask(p, append(parents[:len(parents):len(parents)], "hsrp 1"), true)
			}
		}
	}
	for w := range out {
		if kept[w] && (commandWords[w] || len(w) < minScrubbed) {
			delete(out, w)
		}
	}
	if !telling || len(out) == 0 {
		return nil, false
	}
	return out, false
}

// looksChosen reports a word that has the look of a credential rather than of a keyword.
func looksChosen(w string) bool {
	if commandWords[strings.ToLower(w)] || portNameRe.MatchString(w) {
		return false
	}
	var digit, letter, upper, lower bool
	for i := 0; i < len(w); i++ {
		c := w[i]
		digit = digit || c >= '0' && c <= '9'
		upper = upper || i > 0 && c >= 'A' && c <= 'Z'
		lower = lower || c >= 'a' && c <= 'z'
		letter = letter || lower || c >= 'A' && c <= 'Z'
	}
	return len(w) >= minScrubbed && (digit && letter || upper && lower)
}

func defaultWord(w string) bool {
	for d := range DefaultCandidates() {
		if strings.EqualFold(d, w) {
			return true
		}
	}
	return false
}

// patternProbes writes a pattern out as the lines it describes, and says whether that was
// all of them. The lint reads "(?:public|FooBar)" as one odd word, which costs it a
// warning. Here it would cost the credential, so every alternative is written out, and
// whatever could be a blank is tried as one.
func patternProbes(pattern string) ([]probe, bool) {
	seen := map[string]bool{}
	var out []probe
	add := func(lines []string, guess bool) {
		for _, ln := range lines {
			if ln = oneSpaced(ln); ln != "" && !seen[ln] {
				seen[ln] = true
				out = append(out, probe{ln, guess})
			}
		}
	}
	fillings := []filling{
		{any: lintBlob}, {any: " "}, {any: " " + lintBlob + " "}, {any: lintBlob, omit: true},
		// The parser writes "Summer21|Summer24" as "Summer2[14]". With another number, that is
		// a word the pattern does not have, and then none of it is shown.
		{any: " ", digit: "8"},
	}
	guesses := []filling{}
	literal := lintProbes(pattern)
	if len(literal) > 0 {
		switch first := literal[0]; {
		case strings.HasPrefix(first, "set"), strings.HasPrefix(first, lintBlob):
			// Any command, or anything in the tree.
			fillings = append(fillings, filling{any: " snmp ", word: "snmp-server"})
		case credentialCommandRe.MatchString(first) && !plainCommandRe.MatchString(first):
			for _, word := range []string{"password", "secret", "community", "key"} {
				guesses = append(guesses, filling{any: " " + word + " ", word: word})
			}
		}
	}
	for _, f := range fillings {
		lines, all := expandPattern(pattern, f)
		if !all {
			return nil, false
		}
		add(lines, false)
	}
	add(literal, false)
	for _, f := range guesses {
		lines, _ := expandPattern(pattern, f)
		add(lines, true)
	}
	return out, true
}

// maxExpanded is how many lines one pattern is written out as.
const maxExpanded = 128

// patternDigit stands for a number a pattern leaves open: a key id, an encoding.
const patternDigit = "1"

func isPatternDigit(w string) bool { return w == patternDigit || w == "8" }

// filling is how the open parts of a pattern are written.
type filling struct {
	any   string // whatever could be a blank among other things
	word  string // whatever could not, if anything in particular
	digit string // a number; patternDigit if not given
	omit  bool   // leave out what is optional
}

// expandPattern writes a pattern out as the lines it describes, one for each choice of
// alternatives, and says whether that was all of them.
func expandPattern(pattern string, fill filling) ([]string, bool) {
	tree, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return nil, true // not saved, then
	}
	if fill.word == "" {
		fill.word = lintBlob
	}
	if fill.digit == "" {
		fill.digit = patternDigit
	}
	all := true
	var expand func(re *syntax.Regexp) []string
	expand = func(re *syntax.Regexp) []string {
		switch re.Op {
		case syntax.OpLiteral:
			text := string(re.Rune)
			if re.Flags&syntax.FoldCase != 0 {
				text = strings.ToLower(text) // the parser keeps these in capitals
			}
			return []string{text}
		case syntax.OpCharClass:
			digits, blanks, blank := true, true, false
			for i := 0; i < len(re.Rune); i += 2 {
				lo, hi := re.Rune[i], re.Rune[i+1]
				digits = digits && lo >= '0' && hi <= '9'
				blanks = blanks && hi <= ' '
				blank = blank || lo <= ' ' && hi >= ' '
			}
			switch {
			case digits:
				return []string{fill.digit}
			case blanks:
				return []string{" "}
			case blank:
				return []string{fill.any}
			}
			return []string{fill.word}
		case syntax.OpAnyChar, syntax.OpAnyCharNotNL:
			return []string{fill.any}
		case syntax.OpAlternate:
			var out []string
			for _, sub := range re.Sub {
				out = append(out, expand(sub)...)
			}
			if len(out) > maxExpanded {
				out, all = out[:maxExpanded], false
			}
			return out
		case syntax.OpConcat:
			out := []string{""}
			for _, sub := range re.Sub {
				tails := expand(sub)
				if len(out)*len(tails) > maxExpanded {
					all = false
					return out
				}
				next := make([]string, 0, len(out)*len(tails))
				for _, head := range out {
					for _, tail := range tails {
						next = append(next, head+tail)
					}
				}
				out = next
			}
			return out
		case syntax.OpStar, syntax.OpQuest:
			if fill.omit {
				return []string{""}
			}
			return expand(re.Sub[0])
		case syntax.OpRepeat:
			if fill.omit && re.Min == 0 {
				return []string{""}
			}
			return expand(re.Sub[0])
		case syntax.OpCapture, syntax.OpPlus:
			return expand(re.Sub[0])
		}
		return []string{""}
	}
	return expand(tree), all
}

// hideWords replaces words of a regular expression. One that was lost and is not in it
// as it stands was put together from pieces -- "(Foo|Bar)Baz" -- and then none of the
// pattern is shown.
func hideWords(pattern string, words map[string]bool) string {
	if len(words) == 0 {
		return pattern
	}
	var b strings.Builder
	found := map[string]bool{}
	for i := 0; i < len(pattern); {
		if pattern[i] == '\\' && i+1 < len(pattern) {
			b.WriteString(pattern[i : i+2]) // \bFoo is not the word "bFoo"
			i += 2
			continue
		}
		end := i
		for end < len(pattern) && (isWordByte(pattern[end]) || pattern[end] >= 0x80) {
			end++
		}
		if end == i {
			b.WriteByte(pattern[i])
			i++
			continue
		}
		word := pattern[i:end]
		if low := strings.ToLower(word); words[low] {
			found[low] = true
			word = hiddenWord
		}
		b.WriteString(word)
		i = end
	}
	if len(found) < len(words) {
		return hiddenWord
	}
	return hiddenRunRe.ReplaceAllString(b.String(), hiddenWord)
}
