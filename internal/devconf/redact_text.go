package devconf

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/pratapdalai/vantage-nms/internal/drivers"
	"github.com/pratapdalai/vantage-nms/internal/model"
)

// Masking text that is ABOUT a configuration rather than one.
//
// A session transcript, an error that quotes the command a device refused, the reason a
// plan was blocked: each can hold a credential, and none of them is a configuration the
// redactor can simply be run over. A device echoes a command behind its prompt, breaks it
// across lines, or prints half of it back inside a complaint.
//
// What is known, though, is exactly which values were sent. So those are taken out
// wherever they appear, and then what is left is read as configuration as well, for
// anything the device volunteered that nobody sent.

// minScrubbed is the shortest value taken out of text by its appearance alone. A
// community of "r" cannot be, without taking the letter out of every word.
const minScrubbed = 3

// scrubber masks text about one plan.
type scrubber struct {
	// commands maps each command as it was sent to how the plan shows it.
	commands map[string]string
	values   []Secret
	// rest masks what a device said, every credential of a kind alike, under a key kept
	// nowhere.
	//
	// A reply can hold both what the caller typed and what the device already had. Were
	// the two told apart by their tokens, or the first given the token it has in the
	// plan, a change that lists guesses and then asks the device to show what it has
	// would be answered. See CallerTextKey.
	rest *Redactor
}

// newScrubber builds one for a plan: its commands, how they are shown, and what was
// masked in them.
func newScrubber(raw, shown []model.PushPlanLine, values []Secret, extra []drivers.RedactSpec) (*scrubber, error) {
	rest, err := NewOneTimeRedactor(extra)
	if err != nil {
		return nil, err
	}
	rest.alike = true
	s := &scrubber{commands: map[string]string{}, rest: rest}
	if len(raw) == len(shown) {
		for i := range raw {
			// The same words can be a credential in one block and none in another. Where
			// a command came from is not known here, so it is masked wherever it is.
			cmd := strings.TrimSpace(raw[i].Text)
			if have, ok := s.commands[cmd]; !ok || have == cmd {
				s.commands[cmd] = strings.TrimSpace(shown[i].Text)
			}
		}
	}
	seen := map[string]bool{}
	for _, v := range values {
		if len(v.Value) >= minScrubbed && !seen[v.Value] && !strings.Contains(v.Value, "\n") {
			seen[v.Value] = true
			s.values = append(s.values, v)
		}
	}
	// Longest first, so that a value containing another is not left with its ends
	// showing.
	sort.SliceStable(s.values, func(i, j int) bool { return len(s.values[i].Value) > len(s.values[j].Value) })
	return s, nil
}

// command is how a command is shown: exactly as the plan showed it, when it is one of the
// plan's.
func (s *scrubber) command(cmd string) string {
	if shown, ok := s.commands[strings.TrimSpace(cmd)]; ok {
		return shown
	}
	out, _ := s.rest.redactLine(s.known(cmd))
	return out
}

// text masks what a device said, or a message about it.
func (s *scrubber) text(t string) string {
	return strings.Join(s.replies(strings.Split(t, "\n")), "\n")
}

var (
	// saidRe is a line in which a device explains itself, rather than one it is showing.
	saidRe = regexp.MustCompile(`(?i)^\s*(?:%|(?:error|warning|info|notice|note|the|this|that|your|a|an|invalid|unknown|unable|cannot|could|failed|dial|connect|connection|ssh|read|write|session|there|please|no such)\b)`)
	// tellingRe is a credential the way "show" commands print one.
	tellingRe = []*regexp.Regexp{
		regexp.MustCompile(`(?i)\bcommunity\s*(?:name|security\s*name|string|index)?\s*:\s*(\S+)`),
		regexp.MustCompile(`(?i)\b(?:secret|key|password|passphrase)\s*:\s*(\S.*)$`),
		regexp.MustCompile(`(?i)\bkey\s+\d+\s+--\s+text\s+(\S.*)$`),
		regexp.MustCompile(`(?i)\b(?:text|string|password|key)[,:]?\s+(?:string\s+)?("[^"]+"|'[^']+')`),
		regexp.MustCompile(`(?i)\bcommunity\s+(?:string\s+)?("[^"]+"|'[^']+'|\S+)\s+(?:is|was|already|exists|not|does|has|cannot)\b`),
	}
	// columnRe is a heading over credentials in a table.
	columnRe = regexp.MustCompile(`(?i)\b(?:community(?: name| string)?|pre-?shared[ -]key|md5 string|auth(?:entication)? key|key string|password|secret)\b`)
	ruledRe  = regexp.MustCompile(`^[\s\-=+|]+$`)
	// tokensRe is several credentials in a row, and any quotes they were in.
	tokensRe = regexp.MustCompile(`["']?` + secretSpanRe.String() + `(?:[ ,]*` + secretSpanRe.String() + `)*["']?`)
)

// replies masks the lines of an answer. What a device shows is read as configuration, and
// what it says as English. All that is masked looks the same, so that neither what kind of
// credential it is, nor how many words it has, tells which one it is.
func (s *scrubber) replies(lines []string) []string {
	given := make([]string, len(lines))
	for i := range lines {
		given[i] = s.standIns(lines[i])
	}
	out, _ := s.rest.Redact(given)
	if len(out) == len(given) {
		said := MessageMasker{s.rest}
		for i, ln := range given {
			if saidRe.MatchString(ln) {
				out[i] = said.Mask(ln)
			}
		}
	}
	mask := s.rest.token(model.SecretPassword, "")
	from := -1 // where the column of a table starts
	for i, ln := range out {
		if from >= 0 {
			switch {
			case strings.TrimSpace(ln) == "":
				from = -1
			case !ruledRe.MatchString(ln) && len(ln) > from:
				start := from
				for start > 0 && ln[start] != ' ' && ln[start-1] != ' ' {
					start--
				}
				v, _, _ := strings.Cut(ln[start:], "  ")
				if v = strings.TrimSpace(v); v != "" && !strings.Contains(v, maskPrefix) {
					ln = ln[:start] + strings.Replace(ln[start:], v, mask, 1)
				}
			}
		} else if g := columnRe.FindStringIndex(ln); g != nil && isHeading(ln, g[0], g[1]) && !commandRe.MatchString(strings.TrimSpace(ln)) {
			from = g[0]
		}
		for _, re := range tellingRe {
			for _, g := range re.FindAllStringSubmatchIndex(ln, -1) {
				if v := ln[g[2]:g[3]]; !strings.Contains(v, maskPrefix) && !insideToken(ln, g[2]) && !remark(strings.ToLower(strings.Trim(v, `"'.,`))) {
					ln = ln[:g[2]] + mask + ln[g[3]:]
					break
				}
			}
		}
		ln = strings.ReplaceAll(ln, placeholderProbe, mask)
		out[i] = tokensRe.ReplaceAllString(ln, mask)
	}
	return out
}

// isHeading reports whether what is at from..to stands alone in a column: words, with two
// blanks or the end of the line on both sides.
func isHeading(ln string, from, to int) bool {
	left := from == 0 || strings.TrimSpace(ln[:from]) == "" || strings.HasSuffix(ln[:from], "  ")
	right := strings.TrimSpace(ln[to:]) == "" || strings.HasPrefix(ln[to:], "  ")
	alone := strings.TrimSpace(ln[:from]) == "" && strings.TrimSpace(ln[to:]) == ""
	return left && right && !alone
}

// standIns puts one word that looks like a credential in place of every value that was
// sent, for the text to be read with. So a value looks the same whether or not it was among
// the ones sent, and one is still taken out where nothing around it says that it is a
// credential.
func (s *scrubber) standIns(t string) string {
	for _, v := range s.values {
		t = replaceWhole(t, v.Value, placeholderProbe)
	}
	return t
}

// transcript masks a session recorded before its commands were masked as they were
// written: "> command", and the answer indented by two.
func (s *scrubber) transcript(t string) string {
	if t == "" {
		return t
	}
	var (
		out   []string
		reply []string
	)
	answered := func() {
		if len(reply) > 0 {
			for _, ln := range s.replies(reply) {
				out = append(out, "  "+ln)
			}
			reply = nil
		}
	}
	for _, ln := range strings.Split(t, "\n") {
		switch {
		case strings.HasPrefix(ln, "> "):
			answered()
			out = append(out, "> "+s.command(ln[2:]))
		case strings.HasPrefix(ln, "  "):
			reply = append(reply, ln[2:])
		default:
			answered()
			out = append(out, s.replies([]string{ln})...)
		}
	}
	answered()
	return strings.Join(out, "\n")
}

// message masks one line of prose with commands inside it, as this product writes them:
// "the device refused a configuration command: <command> -> <reply>".
func (s *scrubber) message(m string) string {
	m, reply, answered := strings.Cut(m, " -> ")
	if answered {
		return s.message(m) + " -> " + s.text(reply)
	}
	m = s.known(m)
	for _, sep := range []string{": ", "; "} {
		parts := strings.Split(m, sep)
		for i := range parts {
			if shown, ok := s.commands[strings.TrimSpace(parts[i])]; ok {
				parts[i] = strings.Replace(parts[i], strings.TrimSpace(parts[i]), shown, 1)
			} else if commandRe.MatchString(strings.TrimSpace(parts[i])) {
				parts[i], _ = s.rest.redactLine(parts[i])
			} else {
				said := MessageMasker{s.rest}
				parts[i] = said.Mask(parts[i])
			}
		}
		m = strings.Join(parts, sep)
	}
	return m
}

func (s *scrubber) known(t string) string {
	for _, v := range s.values {
		t = replaceWhole(t, v.Value, v.Token)
	}
	return t
}

// replaceWhole replaces old where it stands by itself, so that a community called "core"
// does not take the middle out of "score". It does not look inside tokens.
func replaceWhole(s, old, with string) string {
	if old == "" || !strings.Contains(s, old) {
		return s
	}
	wordAt := func(i int) bool { return i >= 0 && i < len(s) && isWordByte(s[i]) }
	var b strings.Builder
	at := 0
	for {
		i := strings.Index(s[at:], old)
		if i < 0 {
			break
		}
		i += at
		end := i + len(old)
		joined := (wordAt(i) && wordAt(i-1)) || (wordAt(end-1) && wordAt(end))
		if joined || insideToken(s, i) {
			b.WriteString(s[at : i+1])
			at = i + 1
			continue
		}
		b.WriteString(s[at:i])
		b.WriteString(with)
		at = end
	}
	b.WriteString(s[at:])
	return b.String()
}

// AllRedactSpecs is every loaded driver's masking patterns, for text that names no
// platform. A body pasted into a job may be meant for any of them, and masking it by one
// platform's idea of a credential when it is written in another's is how it gets shown.
func AllRedactSpecs(reg *drivers.Registry) []drivers.RedactSpec {
	if reg == nil {
		return nil
	}
	var out []drivers.RedactSpec
	for _, d := range reg.All() {
		out = append(out, d.Config.Redact...)
	}
	return out
}

// redactSpecsFor is one platform's patterns, or everybody's where the platform is not
// given or not known here.
func redactSpecsFor(reg *drivers.Registry, platform string) []drivers.RedactSpec {
	// Get answers an unknown key with the generic driver, which has no patterns at all. A
	// device whose driver file has been taken away still has its history.
	if reg != nil && platform != "" {
		if d := reg.Get(platform); d != nil && d.Key == platform {
			return d.Config.Redact
		}
	}
	return AllRedactSpecs(reg)
}

// MaskingRules identifies the rules a process masks by: the revision of those built in,
// and every loaded driver's own.
func MaskingRules(reg *drivers.Registry) string {
	h := sha256.New()
	fmt.Fprintf(h, "%d\x00", model.RedactRev)
	if reg != nil {
		ds := append([]*drivers.Driver(nil), reg.All()...)
		sort.Slice(ds, func(i, j int) bool { return ds[i].Key < ds[j].Key })
		for _, d := range ds {
			for _, r := range d.Config.Redact {
				fmt.Fprintf(h, "%q %q %q %d %q\n", d.Key, r.Pattern, r.BlockEnd, r.Group, r.Class)
			}
		}
	}
	return hex.EncodeToString(h.Sum(nil))
}

// MaskBody masks a template or a pasted body for display, under a key of its own that is
// kept nowhere. Never the tenant's: whoever wrote the body chose the values, and showing
// them those values under the key the configurations are masked with would let them read a
// device's credential off by comparing tokens. See CallerTextKey.
func MaskBody(reg *drivers.Registry, platform, body string) (string, int, error) {
	red, err := NewOneTimeRedactor(redactSpecsFor(reg, platform))
	if err != nil {
		return "", 0, err
	}
	masked, n := red.Redact(splitBody(body))
	return strings.Join(masked, "\n"), n, nil
}

// placeholderProbe stands in for a value when asking whether its position is masked.
const placeholderProbe = "Vq7x1Z9k"

// MaskVariables renders the values given for a body's placeholders, masking each one that
// lands where a credential goes.
//
// Which ones do cannot be told from their names -- "snmp-server community {{ro}}" is as
// good a template as any -- so the body is asked. A value is shown only if a word nobody
// could mistake for anything, put in its place, comes through the masking untouched
// everywhere it is used, and so does the value itself. One the body does not use, or a
// body that cannot be read, gives no evidence either way, and is masked.
func MaskVariables(reg *drivers.Registry, body string, vars map[string]string) (map[string]string, error) {
	red, err := NewOneTimeRedactor(AllRedactSpecs(reg))
	if err != nil {
		return nil, err
	}
	used := map[string]bool{}
	for _, name := range PushVariables(body) {
		used[name] = true
	}
	fill := func(name, with string) string {
		text := pushVarRe.ReplaceAllStringFunc(body, func(m string) string {
			n := pushVarRe.FindStringSubmatch(m)[1]
			if n == name {
				return with
			}
			if v, ok := vars[n]; ok && v != "" {
				return v
			}
			return "device"
		})
		masked, _ := red.Redact(splitBody(text))
		return strings.Join(masked, "\n")
	}

	out := make(map[string]string, len(vars))
	for name, value := range vars {
		if value == "" {
			out[name] = value
			continue
		}
		if used[name] {
			probe := fill(name, placeholderProbe)
			uses := 0
			for _, m := range pushVarRe.FindAllStringSubmatch(body, -1) {
				if m[1] == name {
					uses++
				}
			}
			if strings.Count(probe, placeholderProbe) == uses &&
				fill(name, value) == strings.ReplaceAll(probe, placeholderProbe, strings.TrimRight(value, " \t")) {
				out[name] = value
				continue
			}
		}
		out[name] = red.token(model.SecretPassword, value)
	}
	return out, nil
}
