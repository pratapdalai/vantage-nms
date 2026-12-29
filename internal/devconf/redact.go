// Package devconf retrieves, normalises, compares and stores device configurations.
//
// The subsystem answers the question that follows a configuration-change notification.
// The product can already tell an operator that somebody wrote the configuration at
// 09:14 and, from the syslog tag, who; this package tells them what was written.
//
// What it deliberately does NOT do is write a configuration back to a device. Restore
// is a separate decision with a separate blast radius -- the failure mode is pushing a
// stale config to a live core at 3am -- and it needs a confirmation path, a dry run and
// an audit trail of its own rather than a button next to "download".
package devconf

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"sort"
	"strings"

	"github.com/pratapdalai/vantage-nms/internal/drivers"
	"github.com/pratapdalai/vantage-nms/internal/model"
)

// rule is one redaction. A line rule masks a capture group within a line; a block rule
// masks everything from an opening line to a closing one.
type rule struct {
	re    *pattern
	end   *pattern
	group int
	class model.SecretClass
}

// Masking is in two halves that both live in Go: scanLine, in redact_scan.go, finds the
// credentials on a line, and baselineBlocks below are the ones that span lines.
//
// They live in Go, not in a driver YAML, for one reason: a driver file is editable by
// an operator, and an edit that stops a password being masked has no symptom. The only
// evidence would be a credential sitting in a stored configuration, found by whoever
// reads it next. Drivers may ADD patterns -- a platform with a vendor-specific
// encoding needs to -- but nothing a driver does can take one away.
//
// Only the value is masked, never the whole line. That is what keeps a diff useful:
// "username admin privilege 15 secret 9 [secret:hash:4f1ac8]" still shows a privilege
// level changing from 1 to 15, which is the change that matters, and still shows the
// hash changing without showing the hash.
//
// A change to either half that masks more than before must raise model.RedactRev, or
// what is already stored keeps the old rendering. TestMaskingRulesArePinnedToTheirRevision
// is what notices.
var baselineBlocks = []struct {
	pattern  string
	blockEnd string
	class    model.SecretClass
}{
	// A private key is several hundred lines of base64 and no line rule can see it.
	{
		pattern:  `-----BEGIN (?:RSA |DSA |EC |OPENSSH |ENCRYPTED )?PRIVATE KEY-----`,
		blockEnd: `-----END (?:RSA |DSA |EC |OPENSSH |ENCRYPTED )?PRIVATE KEY-----`,
		class:    model.SecretCert,
	},
	{
		pattern:  `-----BEGIN CERTIFICATE-----`,
		blockEnd: `-----END CERTIFICATE-----`,
		class:    model.SecretCert,
	},
	// IOS stores certificates and keys as a hex blob terminated by "quit". The
	// certificate itself is public, but it is also several hundred lines of noise that
	// would dominate every diff, and it sits beside the private key in the same block
	// structure.
	{
		pattern:  `(?i)^\s*certificate\s+(?:self-signed|ca)?\s*[0-9A-Fa-f]*\s*$`,
		blockEnd: `(?i)^\s*quit\s*$`,
		class:    model.SecretCert,
	},
	// A bundle holding a private key, pasted in. It has no header to know it by.
	{
		pattern:  `(?i)^\s*request\s+system\s+license\s+add\s+terminal\b.*$`,
		blockEnd: `^\s*$`,
		class:    model.SecretToken,
	},
	{
		pattern:  `(?i)\bcrypto\s+(?:pki|ca)\s+import\s+\S+\s+pkcs12\s+terminal\b.*$`,
		blockEnd: `(?i)^\s*quit\s*$`,
		class:    model.SecretCert,
	},
}

var compiledBlocks []rule

func init() {
	for _, b := range baselineBlocks {
		compiledBlocks = append(compiledBlocks, rule{
			re: mustPattern(b.pattern), end: mustPattern(b.blockEnd), class: b.class,
		})
	}
}

// BaselineRuleCount is how many forms of credential are recognised without any driver's
// help, and so cannot be removed by one. The API publishes it so an operator can see that
// the floor exists.
func BaselineRuleCount() int { return len(compiledBlocks) + scanForms }

// Redactor masks secrets. It is cheap to construct and safe for concurrent use.
type Redactor struct {
	key   []byte
	rules []rule
	// typed says that what it is given was written by a person, who abbreviates.
	typed bool
	// alike gives every credential of a kind the same token, for text in which even
	// whether two of them are equal is not to be told.
	alike bool
}

// NewRedactor builds a redactor for one platform. key is the tenant's fingerprint key;
// extra are the driver's own patterns, appended after the baseline.
func NewRedactor(key []byte, extra []drivers.RedactSpec) *Redactor {
	rs := make([]rule, 0, len(compiledBlocks)+len(extra))
	rs = append(rs, compiledBlocks...)
	for i := range extra {
		e := &extra[i]
		if e.Compiled() == nil {
			continue
		}
		r := rule{re: newPattern(e.Compiled()), end: newPattern(e.CompiledEnd()), group: e.Group, class: model.SecretClass(e.Class)}
		if r.group == 0 {
			r.group = 1
		}
		if r.end != nil {
			r.group = 0
		}
		if r.class == "" {
			r.class = model.SecretPassword
		}
		rs = append(rs, r)
	}
	return &Redactor{key: key, rules: rs}
}

// CallerTextKey is the key for masking text that somebody SUPPLIED -- a push template, a
// snippet, the plan made from one -- as opposed to text read off a device.
//
// It must not be the tenant's own redaction key. A token is only opaque while nobody can
// choose the input: mask a caller's text under the key the configurations are masked
// under, show them the result, and one template of two thousand lines reading
// "snmp-server community <guess>" is two thousand guesses at every device in the estate
// at once, answered by comparing tokens on two screens. The keyed fingerprint exists
// precisely so that a dictionary does not work against it.
//
// Derived and not random, so that the same value reads the same on every device in one
// job. scope keeps two callers' texts apart, for the same reason: a template somebody
// else wrote holds secrets too.
func CallerTextKey(tenantKey []byte, scope string) []byte {
	mac := hmac.New(sha256.New, tenantKey)
	mac.Write([]byte("vantage/caller-text/v1\x00" + scope))
	return mac.Sum(nil)
}

// NewOneTimeRedactor masks under a key that is made here and kept nowhere. Equal secrets
// in one body still read as equal; nothing about the tokens means anything outside it.
func NewOneTimeRedactor(extra []drivers.RedactSpec) (*Redactor, error) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	r := NewRedactor(key, extra)
	r.typed = true
	return r, nil
}

// NewCallerRedactor masks what somebody supplied, under a key of its own. See
// CallerTextKey.
func NewCallerRedactor(tenantKey []byte, scope string, extra []drivers.RedactSpec) *Redactor {
	r := NewRedactor(CallerTextKey(tenantKey, scope), extra)
	r.typed = true
	return r
}

// fingerprint is a keyed MAC of the secret, truncated. The implementation moved to
// model.SecretFingerprint when notification channels needed the identical answer for a
// sealed webhook URL; it is still called from here so this file reads as it did when it
// owned it, and so that a secret cannot fingerprint two ways in two screens.
func (r *Redactor) fingerprint(secret string) string {
	return model.SecretFingerprint(r.key, secret)
}

// token renders the replacement for one secret.
func (r *Redactor) token(class model.SecretClass, secret string) string {
	if r.alike {
		secret = saltedValue
	}
	return model.SecretTokenFor(class, r.fingerprint(secret))
}

// maskPrefix opens every token, which is how masking recognises its own output.
const maskPrefix = "[secret:"

// Secret is one credential that was masked: the value, what was put in its place, and the
// input line it was on. It exists so that text ABOUT a configuration -- what a device
// echoed back, an error quoting a command -- can have the same values taken out of it.
// It must never be stored or logged.
type Secret struct {
	Value string
	Token string
	Line  int
	// part marks one line of a masked block. The block is counted once.
	part bool
	// first is the word the line opened with, for finding the same line elsewhere.
	first string
}

// Redact masks every secret in lines, returning the redacted copy and how many spans
// were masked. The input is not modified.
func (r *Redactor) Redact(lines []string) ([]string, int) {
	out, found := r.RedactSecrets(lines)
	return out, countSecrets(found)
}

// countSecrets is how many tokens stand for what was found.
func countSecrets(found []Secret) int {
	n := 0
	for _, s := range found {
		if !s.part {
			n++
		}
	}
	return n
}

// RedactSecrets is Redact, returning what was masked as well.
func (r *Redactor) RedactSecrets(lines []string) ([]string, []Secret) {
	return r.redactWithin(lines, nil)
}

// redactWithin is RedactSecrets for lines that have been taken out of the blocks they were
// in. within names the block of each line, "" for none; nil says the lines are a whole
// text, whose blocks can be read off its indentation.
func (r *Redactor) redactWithin(lines, within []string) ([]string, []Secret) {
	out := make([]string, 0, len(lines))
	var found []Secret
	track := newContextTracker()

	for i := 0; i < len(lines); i++ {
		line := lines[i]
		ctx := track.next(lines, i)
		if within != nil && within[i] != "" {
			ctx.parents = append(ctx.parents, strings.ToLower(within[i]))
			// Only the outermost block was kept. Where the line is further in than that,
			// and reads as a credential in some block it could have been in, it is taken
			// for one.
			if m := lostRe.FindStringSubmatch(line); m != nil {
				ctx.parents = append(ctx.parents, map[bool]string{true: "hsrp 1", false: "snmp"}[m[1] == "authentication"])
			}
		}

		// Block rules first: a private key's base64 body would otherwise be examined
		// by every line rule, which is both wasteful and a chance to mangle it.
		if blockRule, head, ok := r.matchBlock(line); ok {
			end := i
			for end+1 < len(lines) && !blockRule.end.MatchString(lines[end+1]) {
				end++
			}
			// One that never ends is masked to the last line. That line is not the
			// terminator, and showing it as if it were would print the tail of a key.
			closed := end+1 < len(lines)
			if closed {
				end++
			}
			body := strings.Join(lines[i:end+1], "\n")
			// Keep the opening line so the diff still shows that a key exists and what
			// kind, then one token for the body. A reader needs to know a private key
			// is configured; they do not need its bytes.
			//
			// Up to where the block opens, and masked like any other line: whatever
			// follows the opening is already the key.
			// (ctx.text is of the whole line, and is only used for that.)
			opening, before := r.redactIn(line[:head], ctx)
			found = append(found, before...)
			tok := r.token(blockRule.class, body)
			if strings.Contains(line, "BEGIN ENCRYPTED PRIVATE KEY") {
				tok = r.token(blockRule.class, saltedValue)
			}
			if within := strings.TrimSpace(strings.Join(lines[i+1:blockBody(end, closed)], "")); tokenOnlyRe.MatchString(within) {
				// Masked already.
				tok = within
			}
			out = append(out, opening, "  "+tok)
			found = append(found, Secret{Value: body, Token: tok, Line: i, first: firstWord(line)})
			if v := strings.Trim(line[head:], " \t\""); v != "" {
				found = append(found, Secret{Value: v, Token: tok, Line: i, part: true})
			}
			for k := i + 1; k < end || k == end && !closed; k++ {
				if v := strings.TrimSpace(lines[k]); v != "" {
					found = append(found, Secret{Value: v, Token: tok, Line: k, part: true})
				}
			}
			if closed {
				closing, after := r.redactIn(lines[end], ctx)
				out = append(out, closing)
				found = append(found, after...)
			}
			i = end
			continue
		}

		redacted, secrets := r.redactIn(line, ctx)
		for k := range secrets {
			secrets[k].Line, secrets[k].first = i, firstWord(line)
		}
		out = append(out, redacted)
		found = append(found, secrets...)
	}
	var tokens map[string]string
	for i, line := range out {
		// "## 'x' was inherited from group 'y'", above the statement that says x itself.
		m := inheritedRe.FindStringSubmatchIndex(line)
		if m == nil {
			continue
		}
		if tokens == nil {
			tokens = map[string]string{}
			for k := len(found) - 1; k >= 0; k-- {
				tokens[found[k].Value] = found[k].Token
			}
		}
		if tok, ok := tokens[line[m[2]:m[3]]]; ok {
			out[i] = line[:m[2]] + tok + line[m[3]:]
		}
	}
	return out, found
}

// tokenOnlyRe is a token and nothing else.
var tokenOnlyRe = mustPattern(`^\[secret:[a-z]+:[0-9a-f]{6}\]$`)

// blockBody is where the inside of a block ends, given its last line.
func blockBody(end int, closed bool) int {
	if closed {
		return end
	}
	return end + 1
}

// lostRe is a line at the second level or below that is a credential, or not, by the block
// around it.
var lostRe = mustPattern(`^(?: {4,}|\t{2,}|\t* {2,}\t+)(?:no |delete )?(community|trap-group|authentication)\s`)

var inheritedRe = mustPattern(`^\s*##\s*'(.+)' was inherited from group`)

// matchBlock reports whether line opens a block, and where on the line the opening ends.
// One that also closes on the same line is not a block but a value: Junos prints a whole
// key as one quoted string.
func (r *Redactor) matchBlock(line string) (rule, int, bool) {
	from := 0
	if i := strings.LastIndex(line, "-----END "); i >= 0 {
		from = i
	}
	for _, rl := range r.rules {
		if rl.end == nil {
			continue
		}
		if m := rl.re.FindStringIndex(line[from:]); m != nil {
			return rl, from + m[1], true
		}
	}
	return rule{}, 0, false
}

// redactLine masks every secret in one line standing by itself.
func (r *Redactor) redactLine(line string) (string, int) {
	out, found := r.redactIn(line, lineContext{})
	return out, len(found)
}

// redactIn masks one line: what the scanner finds, then whatever else the driver's own
// patterns match in what is left.
func (r *Redactor) redactIn(line string, ctx lineContext) (string, []Secret) {
	var found []Secret
	ctx.typed = ctx.typed || r.typed
	if ctx.block != "" {
		from := len(line) - len(strings.TrimLeft(line, " \t"))
		return r.maskSpans(line, []span{{from, len(strings.TrimRight(line, " \t")), ctx.block, false}}, &found), found
	}
	line = r.maskSpans(line, scan(line, ctx), &found)
	low := fold(line)
	for _, rl := range r.rules {
		if rl.end != nil {
			continue
		}
		if spans := rl.spans(line, low); len(spans) > 0 {
			line = r.maskSpans(line, spans, &found)
			low = fold(line)
		}
	}
	return line, found
}

// spans are what a driver's line pattern finds in a line.
func (rl *rule) spans(line string, low folded) []span {
	var out []span
	for _, m := range rl.re.findAllIn(line, low, -1) {
		gi := 2 * rl.group
		if gi+1 >= len(m) || m[gi] < 0 {
			continue
		}
		if v := strings.ToLower(line[m[gi]:m[gi+1]]); noValue[v] || english[v] || between[v] || algorithmRe.MatchString(v) {
			continue
		}
		out = append(out, span{m[gi], m[gi+1], rl.class, false})
	}
	return out
}

// maskSpans replaces spans of line with their tokens. Spans may overlap -- two ways of
// recognising one value often do -- and the wider wins, so that nothing is left showing
// at the edge of a narrower one.
func (r *Redactor) maskSpans(line string, spans []span, found *[]Secret) string {
	if len(spans) == 0 {
		return line
	}
	sort.SliceStable(spans, func(i, j int) bool {
		if spans[i].start != spans[j].start {
			return spans[i].start < spans[j].start
		}
		return spans[i].end > spans[j].end
	})
	merged := spans[:0:0]
	for _, sp := range spans {
		if sp.start >= sp.end {
			continue
		}
		if n := len(merged); n > 0 && sp.start < merged[n-1].end {
			merged[n-1].end = max(merged[n-1].end, sp.end)
			merged[n-1].salted = merged[n-1].salted || sp.salted
			continue
		}
		merged = append(merged, sp)
	}

	var b strings.Builder
	at := 0
	for _, sp := range merged {
		secret := line[sp.start:sp.end]
		// Already masked: a second rule matching the same span must not mask the token
		// and produce [secret:x:[secret:y:...]].
		if strings.Contains(secret, maskPrefix) || insideToken(line, sp.start) {
			continue
		}
		// "community {{ro}}" in a template is the name of a value and not one.
		if placeholderRe.MatchString(secret) {
			continue
		}
		tok := r.token(sp.class, secret)
		if sp.salted {
			tok = r.token(sp.class, saltedValue)
		}
		b.WriteString(line[at:sp.start])
		b.WriteString(tok)
		at = sp.end
		*found = append(*found, Secret{Value: secret, Token: tok})
	}
	b.WriteString(line[at:])
	return b.String()
}

// saltedValue is what stands for every value a device encrypts afresh each time it is
// asked. Told apart, they would make each capture of a device nobody has touched a change
// to every credential on it; and since they differ whether or not the password does, there
// is nothing to be learned from telling them apart.
const saltedValue = "encrypted afresh each time it is printed"

func firstWord(line string) string {
	line = strings.TrimLeft(line, " \t")
	if i := strings.IndexAny(line, " \t"); i >= 0 {
		return line[:i]
	}
	return line
}

var placeholderRe = mustPattern(`^(?:` + model.PushVariablePattern + `)$`)

// insideToken reports whether position i of line is within a token.
func insideToken(line string, i int) bool {
	open := strings.LastIndex(line[:i], maskPrefix)
	return open >= 0 && !strings.Contains(line[open:i], "]")
}

// LineHasSecret reports whether a rendered line carries a masked span, which is how the
// diff marks the lines whose change it is declining to show.
func LineHasSecret(s string) bool { return strings.Contains(s, "[secret:") }
