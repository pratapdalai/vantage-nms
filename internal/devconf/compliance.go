package devconf

import (
	"context"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/pratapdalai/vantage-nms/internal/model"
)

// Evaluating a compliance policy against a stored configuration.
//
// Everything here reads the REDACTED rendering -- the same text the product searches
// and diffs -- and never the sealed body. That is a deliberate limit with a real cost
// and a real payment, and both are worth stating plainly because the limit is the first
// thing an operator will notice.
//
// The cost: a rule cannot test the VALUE of a secret the redactor masked. `snmp-server
// community public` reaches this code as `snmp-server community [secret:community:3f9a1c]`,
// so a pattern hunting for the word "public" matches nothing, on every device, for ever
// -- and a compliance rule that silently always passes is worse than one that does not
// exist. Hence RuleWeakSecret, below, which compares fingerprints instead, and hence
// LintRule, which runs the real redactor over a pattern to tell its author when the
// word they are looking for sits somewhere the product masks.
//
// The payment: evaluation touches no key material, so a compliance sweep across ten
// thousand devices does not decrypt ten thousand configurations, and a fault in this
// code path cannot disclose more than the stored rendering already does. A policy
// engine that read plaintext would, in exchange for matching on "public", become the
// one component whose bugs leak the estate's credentials.
//
// What this does NOT buy is a guarantee that the text is free of secrets. Redaction is
// a list of patterns and is exactly as complete as the list; a line shape it does not
// recognise reaches this code, and the page, with its credential intact. Two things
// follow, and both are structural rather than aspirational:
//
//   - Findings are stored as line numbers and never as text. See model.ConfigCitation.
//
//   - RuleWeakSecret finds a default credential only where the redactor recognised a
//     credential at all. It is not evidence that no default credential exists.

// ComplianceEngineRev identifies the behaviour of this file.
//
// A stored verdict is carried forward, without the configuration being read again, for
// as long as the policy and the configuration it was reached on are unchanged. That is
// only sound if the code that reached it is unchanged as well: a release that fixes how
// blocks are split, or how a rule kind is judged, would otherwise leave every verdict
// in the estate standing on the old behaviour until somebody happened to edit a policy
// or a device happened to change -- which on a stable core is never.
//
// So this number is part of what a verdict was reached under. RAISE IT whenever a change
// here could make Evaluate return something different for the same policy and the same
// text; the next sweep after the upgrade then re-derives everything, once.
const ComplianceEngineRev = 1

// ComplianceInput is one configuration, ready to assess.
type ComplianceInput struct {
	DeviceID int64
	Hostname string
	Platform string

	// VersionID, ContentHash and CapturedAt identify the configuration, and travel into
	// the result so a verdict can always be traced to the evidence it was reached on.
	VersionID   int64
	ContentHash string
	CapturedAt  time.Time

	// Redacted is the stored rendering: normalised, secrets masked.
	Redacted string

	// FingerprintKey is the tenant's redaction key, needed only by weak-secret rules.
	// Absent, those rules report an error rather than a pass -- a credential check
	// that cannot run has not found the credentials acceptable.
	FingerprintKey []byte
}

// Compile prepares a policy for evaluation.
//
// Patterns are compiled once per sweep rather than once per device. On an estate of ten
// thousand devices and a policy of fifty rules that is the difference between five
// hundred thousand regexp compilations and fifty.
type CompiledPolicy struct {
	Policy model.CompliancePolicy
	rules  []compiledRule
}

type compiledRule struct {
	rule   model.ComplianceRule
	re     *regexp.Regexp
	within *regexp.Regexp
	err    error
}

// CompilePolicy compiles every pattern in a policy.
//
// A pattern that does not compile does not disable the rule: it makes the rule report
// ComplianceError on every device in scope. Skipping it would mean a policy quietly
// doing less than it says, and the stored rules are validated at save time, so the only
// way to reach this is a regexp whose meaning changed under a Go upgrade or a row
// edited in the database by hand. Both of those are worth shouting about.
func CompilePolicy(p model.CompliancePolicy) *CompiledPolicy {
	cp := &CompiledPolicy{Policy: p, rules: make([]compiledRule, 0, len(p.Rules))}
	for _, r := range p.Rules {
		cr := compiledRule{rule: r}
		if r.Kind != model.RuleWeakSecret {
			re, err := regexp.Compile(r.Pattern)
			if err != nil {
				cr.err = fmt.Errorf("pattern does not compile: %w", err)
			}
			cr.re = re
		}
		if r.Kind.Scoped() && cr.err == nil {
			w, err := regexp.Compile(r.Within)
			if err != nil {
				cr.err = fmt.Errorf("block pattern does not compile: %w", err)
			}
			cr.within = w
		}
		cp.rules = append(cp.rules, cr)
	}
	return cp
}

// meter stops an evaluation that has run out of time or whose caller has gone away.
//
// A match cannot be interrupted, so this is consulted between lines. Asking the clock on
// every line of a two-hundred-thousand-line configuration, fifty rules over, would cost
// more than most of the matching; counting the bytes matched and asking every few
// thousand costs nothing measurable and still stops the most expensive permitted pattern
// within a tenth of a second.
type meter struct {
	ctx      context.Context
	deadline time.Time // zero for no limit
	unasked  int
	stopped  bool
}

const meterEvery = 4096

// over records that n more bytes were matched and reports whether to stop.
func (m *meter) over(n int) bool {
	if m == nil {
		return false
	}
	if m.stopped {
		return true
	}
	// Plus a little, so that a file of ten thousand empty lines is still noticed.
	if m.unasked += n + 16; m.unasked < meterEvery {
		return false
	}
	m.unasked = 0
	m.stopped = m.ctx.Err() != nil || (!m.deadline.IsZero() && time.Now().After(m.deadline))
	return m.stopped
}

// Evaluate assesses one configuration against the policy, however long it takes.
func (cp *CompiledPolicy) Evaluate(in ComplianceInput, now time.Time) model.ComplianceResult {
	return cp.EvaluateWithin(context.Background(), in, now, 0)
}

// EvaluateWithin assesses one configuration against the policy, giving up after budget.
//
// Giving up is an ERROR and never a pass or a failure: some of the rules were not
// applied, so nothing has been established about the device. If it was ctx that ended,
// the result means nothing at all and the caller must discard it.
//
// The verdict is decided here and the waiver is applied by the caller, because whether
// an exception is in force is a question about the database and the clock rather than
// about the configuration, and mixing the two would make this function untestable
// without one.
func (cp *CompiledPolicy) EvaluateWithin(ctx context.Context, in ComplianceInput,
	now time.Time, budget time.Duration) model.ComplianceResult {

	m := &meter{ctx: ctx}
	if budget > 0 {
		m.deadline = time.Now().Add(budget)
	}
	res := model.ComplianceResult{
		PolicyID:         cp.Policy.ID,
		PolicyName:       cp.Policy.Name,
		DeviceID:         in.DeviceID,
		Hostname:         in.Hostname,
		Platform:         in.Platform,
		Severity:         cp.Policy.Severity,
		ConfigVersionID:  in.VersionID,
		ConfigCapturedAt: in.CapturedAt,
		ConfigHash:       in.ContentHash,
		EvaluatedAt:      now,
	}

	// Whether the policy has anything to say about this platform is asked FIRST, before
	// whether there is a configuration to read. "Not applicable" is true of a Juniper
	// device under a Cisco policy whether or not it has ever been backed up, and
	// answering "not assessed" instead would count every such device as a gap in the
	// policy's coverage -- on a mixed estate, enough of them to withhold the figure for
	// a policy that has in fact looked at everything it was written for.
	if !cp.Policy.AppliesToPlatform(in.Platform) {
		res.Skipped = len(cp.rules)
		res.Verdict = model.ComplianceNotApplicable
		return res
	}

	// No configuration is not compliance. This is the single most important branch in
	// the file: an estate whose backups have been failing for a month must not report
	// as clean, and the obvious implementation -- evaluate an empty string, match
	// nothing, pass every `forbidden` rule -- reports exactly that.
	if strings.TrimSpace(in.Redacted) == "" {
		res.Verdict = model.ComplianceUnknown
		return res
	}

	// A configuration is read whole or not at all. Reading the first part of one would
	// report every `required` line in the rest of it as missing and every `forbidden`
	// one as absent. Nothing this long is ever stored, so this is a safeguard on a row
	// that did not come from this product; what bounds the work is the time budget.
	lines := strings.Split(in.Redacted, "\n")
	if len(lines) > model.MaxConfigLines {
		res.Error = fmt.Sprintf("the configuration has %d lines, more than the %d this product reads",
			len(lines), model.MaxConfigLines)
		res.Verdict = model.ComplianceError
		return res
	}
	text := newConfigText(in.Platform, lines)

	for i := range cp.rules {
		cr := &cp.rules[i]

		if !cr.rule.AppliesTo(in.Platform) {
			res.Skipped++
			continue
		}

		res.Checked++
		f := cp.evaluateRule(cr, in, text, m)
		if m.stopped {
			f = model.ComplianceFinding{
				Rule: cr.rule.Name, Kind: cr.rule.Kind, Verdict: model.ComplianceError,
				Detail: fmt.Sprintf("the checks had not finished after %s and were stopped here, "+
					"so this rule and those after it were not applied", budget),
			}
			res.Findings = append(res.Findings, f)
			res.Error = appendDetail(res.Error, cr.rule.Name+": "+f.Detail)
			break
		}
		if f.Verdict == model.ComplianceFail {
			res.Failed++
		}
		if f.Verdict == model.ComplianceError {
			res.Error = appendDetail(res.Error, cr.rule.Name+": "+f.Detail)
		}
		// Passing findings are kept as well as failing ones. A compliance report has
		// to be able to show what was checked and satisfied, not only what broke --
		// "we check for telnet and this device does not have it" is the evidence an
		// audit asks for, and a product that stores only failures cannot produce it.
		res.Findings = append(res.Findings, f)
	}

	switch {
	case res.Error != "":
		res.Verdict = model.ComplianceError
	case res.Checked == 0:
		// Every rule was skipped, so nothing was examined.
		res.Verdict = model.ComplianceNotApplicable
	case res.Failed > 0:
		res.Verdict = model.ComplianceFail
	default:
		res.Verdict = model.CompliancePass
	}
	return res
}

// evaluateRule applies one rule.
func (cp *CompiledPolicy) evaluateRule(cr *compiledRule, in ComplianceInput, text *configText, m *meter) model.ComplianceFinding {
	f := model.ComplianceFinding{
		Rule:        cr.rule.Name,
		Kind:        cr.rule.Kind,
		Remediation: cr.rule.Remediation,
	}
	if cr.err != nil {
		f.Verdict = model.ComplianceError
		f.Detail = cr.err.Error()
		return f
	}

	switch cr.rule.Kind {
	case model.RuleForbidden:
		cites, n, prose := matchLines(text, cr.re, m)
		if n > 0 {
			f.Verdict = model.ComplianceFail
			f.Matches = n
			f.Evidence = cites
			f.Detail = fmt.Sprintf("%s present", linesPhrase(n))
		} else {
			f.Verdict = model.CompliancePass
			if prose > 0 {
				f.Detail = text.proseOnly()
			}
		}

	case model.RuleRequired:
		cites, n, prose := matchLines(text, cr.re, m)
		if n == 0 {
			f.Verdict = model.ComplianceFail
			// There is no line to cite: the finding IS the absence. The rule's name
			// and remediation carry the whole meaning, which is why Validate insists
			// on a name.
			f.Detail = "no line in the configuration matches"
			if prose > 0 {
				f.Detail = text.proseOnly()
			}
		} else {
			f.Verdict = model.CompliancePass
			f.Matches = n
			f.Evidence = cites
		}

	case model.RuleBlockRequired, model.RuleBlockForbidden:
		f = cp.evaluateBlockRule(cr, text, f, m)

	case model.RuleWeakSecret:
		f = cp.evaluateSecretRule(cr, in, text, f, m)

	default:
		f.Verdict = model.ComplianceError
		f.Detail = fmt.Sprintf("unknown rule kind %q", cr.rule.Kind)
	}
	return f
}

// evaluateBlockRule applies a rule inside each matching configuration block.
//
// This is the kind that separates a compliance engine from a grep. "There is an
// `exec-timeout` somewhere in the file" is not the control; "every vty has one" is, and
// a device with five vty blocks where the fifth was added last Tuesday without a
// timeout passes a whole-file search and fails the control.
func (cp *CompiledPolicy) evaluateBlockRule(cr *compiledRule, text *configText, f model.ComplianceFinding, m *meter) model.ComplianceFinding {
	lines := text.lines
	matched := 0

	for _, b := range text.stanzas() {
		if m.over(len(b.Header)) {
			return f
		}
		// Against the header as it is named and as it is printed. Whoever writes a
		// rule for a brace platform is looking at `system {`, and a pattern with the
		// brace in it that quietly matched no block would pass on every device.
		if !cr.within.MatchString(b.Header) && !cr.within.MatchString(lines[b.Start]) {
			continue
		}
		matched++

		hit := false
		var where model.ConfigCitation
		if head := bannerHead(lines[b.Start]); head != "" && cr.re.MatchString(head) {
			hit = true
			where = model.ConfigCitation{Line: b.Start + 1, Text: lines[b.Start], Section: b.Header}
		}
		for i := b.Start + 1; !hit && i <= b.End && i < len(lines); i++ {
			if m.over(len(lines[i])) {
				return f
			}
			if text.readable(b, i) && cr.re.MatchString(lines[i]) {
				hit = true
				where = model.ConfigCitation{Line: i + 1, Text: lines[i], Section: b.Header}
				break
			}
		}

		bad := (cr.rule.Kind == model.RuleBlockRequired && !hit) ||
			(cr.rule.Kind == model.RuleBlockForbidden && hit)
		if !bad {
			continue
		}

		f.Matches++
		if len(f.Evidence) < model.MaxComplianceEvidence {
			if cr.rule.Kind == model.RuleBlockRequired {
				// Cite the block header, because the fault is inside this block and
				// there is no line in it to point at. Without this an operator is
				// told "a vty is missing exec-timeout" and has to find which.
				f.Evidence = append(f.Evidence, model.ConfigCitation{
					Line: b.Start + 1, Text: lines[b.Start], Section: b.Header,
				})
			} else {
				f.Evidence = append(f.Evidence, where)
			}
		}
	}

	switch {
	case matched == 0:
		// No block of this sort exists, so the rule has nothing to say. This passes
		// rather than fails, and the distinction is load-bearing in both directions:
		// a switch with no BGP stanza has not violated a rule about BGP neighbours,
		// and reporting that it has would bury the devices that do run BGP under
		// every device that does not.
		//
		// The cost is that "every vty must have a timeout" cannot also mean "there
		// must be a vty". That is a different control and wants a `required` rule, so
		// the detail below says which devices this one passed vacuously.
		f.Verdict = model.CompliancePass
		f.Detail = "no matching block in this configuration"
	case f.Matches > 0:
		f.Verdict = model.ComplianceFail
		if cr.rule.Kind == model.RuleBlockRequired {
			f.Detail = blocksAtFault(f.Matches, matched, "does not contain it", "do not contain it")
		} else {
			f.Detail = blocksAtFault(f.Matches, matched, "contains it", "contain it")
		}
	default:
		f.Verdict = model.CompliancePass
		f.Detail = fmt.Sprintf("all %d matching blocks satisfy it", matched)
		if matched == 1 {
			f.Detail = "the one matching block satisfies it"
		}
	}
	return f
}

// evaluateSecretRule checks masked secrets against known-default credentials.
//
// The mechanism is the one thing this product can do that a plaintext policy engine
// cannot do safely. Each candidate -- "public", "cisco", "admin" -- is fingerprinted
// under the tenant's redaction key, which produces exactly the token a configuration
// carrying that credential would have been redacted to. Matching tokens against tokens
// answers "does any device still use a default community" without the configuration
// being decrypted, without the evaluator holding a plaintext credential, and without
// the finding disclosing one.
//
// It is also, unavoidably, an oracle: the answer to "does this device use X" is served
// to whoever chose X. Nothing in this function can prevent that, so it is governed where
// the candidates come in -- adding one that is not on the built-in list is an
// administrator's action. See api.gateCredentials.
//
// Three honest limits:
//
//   - It compares what the configuration STORES, and for most passwords that is not
//     the password. `enable secret 9 $9$...` holds a hash and `password 7 0822...` an
//     encoding, so the fingerprint is of the hash or the encoding and "cisco" never
//     matches it however weak the password behind it is. The check is fully effective
//     for SNMP communities, which every platform stores as typed, and for passwords
//     and keys held unencrypted; for everything else a pass means only that no listed
//     value was stored verbatim. The finding says how many values it actually compared
//     so that a pass over nothing is visibly a pass over nothing.
//
//   - The fingerprint is six hex characters, so two different secrets collide about
//     once in sixteen million comparisons. A finding is therefore "this matches the
//     fingerprint of a listed credential", and at estate scale a false positive is
//     possible; the detail says how the comparison was made rather than asserting the
//     credential outright.
//
//   - It finds only the candidates it was given, and only where the redactor
//     recognised a credential at all. It is not a password-strength check, and it is
//     not evidence that no default credential exists.
func (cp *CompiledPolicy) evaluateSecretRule(cr *compiledRule, in ComplianceInput, text *configText, f model.ComplianceFinding, m *meter) model.ComplianceFinding {
	if len(in.FingerprintKey) == 0 {
		// Not a pass. A credential check that could not run has established nothing,
		// and reporting "compliant" here would be the product asserting something it
		// did not look at.
		f.Verdict = model.ComplianceError
		f.Detail = "the tenant's redaction key was not available, so no credential could be checked"
		return f
	}

	// Fingerprint the candidates. Done per device because the key is per tenant and a
	// sweep is per tenant; the cost is one HMAC per candidate, which is nothing beside
	// reading the configuration.
	//
	// A set, and not a map back to the word. Which candidate matched is the one thing
	// this function must never say: "this device uses a listed default" is a finding,
	// and "this device's community is `private`" is the device's community. The second
	// would be written to the results table, shown to every signed-in reader and put in
	// the export somebody mails to an assessor. Not keeping the word here is what stops
	// a later edit from helpfully adding it to the sentence.
	want := make(map[string]struct{}, len(cr.rule.Wordlist))
	for _, w := range cr.rule.Wordlist {
		want[model.SecretFingerprint(in.FingerprintKey, w)] = struct{}{}
	}

	classes := map[model.SecretClass]bool{}
	for _, c := range cr.rule.Classes {
		classes[c] = true
	}

	seen := map[string]bool{}
	compared := 0
	// Text as well as configuration: a credential is no less exposed for being in a
	// banner.
	for i, line := range text.lines {
		if m.over(len(line)) {
			return f
		}
		for _, tok := range model.SecretTokensIn(line) {
			if len(classes) > 0 && !classes[tok.Class] {
				continue
			}
			compared++
			if _, bad := want[tok.Fingerprint]; !bad {
				continue
			}
			f.Matches++
			key := fmt.Sprintf("%d:%s", i, tok.Fingerprint)
			if seen[key] || len(f.Evidence) >= model.MaxComplianceEvidence {
				continue
			}
			seen[key] = true
			f.Evidence = append(f.Evidence, model.ConfigCitation{
				Line: i + 1,
				// Cited as stored, which is to say still masked. The line is enough to
				// fix it: the remedy for a default credential is to replace it, and
				// nobody needs to be told the old value to do that.
				Text:    line,
				Section: text.section(i),
			})
		}
	}

	switch {
	case f.Matches > 0:
		f.Verdict = model.ComplianceFail
		verb := "match"
		if f.Matches == 1 {
			verb = "matches"
		}
		f.Detail = fmt.Sprintf("%d of %s %s a listed credential, compared by fingerprint",
			f.Matches, valuesPhrase(compared), verb)
	case compared == 0:
		// Nothing was compared, so nothing was found. This passes -- there is no
		// default credential here that the product can see -- but it says so in terms
		// nobody can mistake for "every credential was checked and is fine". On a
		// platform whose credentials the redactor does not recognise, this is the
		// sentence that stops the rule being read as assurance.
		f.Verdict = model.CompliancePass
		f.Detail = "no masked value of the selected kind in this configuration, so there was nothing to compare"
	default:
		f.Verdict = model.CompliancePass
		f.Detail = fmt.Sprintf("none of the %d listed credentials match the %s compared",
			len(cr.rule.Wordlist), valuesPhrase(compared))
	}
	return f
}

func valuesPhrase(n int) string {
	if n == 1 {
		return "1 stored value"
	}
	return fmt.Sprintf("%d stored values", n)
}

// ---------------------------------------------------------------------------
// Block parsing
// ---------------------------------------------------------------------------

// Block is a configuration stanza: an unindented header and the indented lines under it.
type Block struct {
	Header string
	// Start is the header's index; End is the last line belonging to the block, which
	// equals Start for a header with nothing under it.
	Start int
	End   int
}

// Blocks splits a configuration into stanzas by indentation.
//
// Indentation rather than a vendor grammar, for the same reason model.SectionOf uses
// it: it is the one convention every platform this product talks to actually follows in
// the output of a "show configuration" -- IOS, IOS-XE, NX-OS and EOS all indent
// sub-commands, and the brace platforms indent as well as bracing, so trimming the
// brace leaves a header that reads correctly.
//
// What this does NOT do is nest. "interface Gi0/1" and the "ipv4 address" under it in
// an IOS-XR configuration are two levels, and a rule scoped to the interface sees both;
// a rule that needs to distinguish the second level from the first has to say so in its
// pattern. Supporting real nesting would mean a per-platform grammar, and a
// half-implemented grammar that is right on IOS and wrong on Junos is worse for a
// compliance report than an honest flat one, because its failures look like findings.
func Blocks(lines []string) []Block {
	return splitBlocks(lines, func(int) bool { return false })
}

// splitBlocks is Blocks told which lines are text. Those stay in the block they were
// opened in whatever column they are printed in. See proseLines.
func splitBlocks(lines []string, prose func(int) bool) []Block {
	var out []Block
	cur := -1
	for i, l := range lines {
		if strings.TrimSpace(l) == "" {
			continue
		}
		if prose(i) || isIndentedLine(l) {
			if cur >= 0 {
				out[cur].End = i
			}
			continue
		}
		// A closing brace on its own column ends the stanza it closes and is not a
		// header of its own, which it would otherwise become on every Junos block.
		if strings.TrimSpace(l) == "}" {
			cur = -1
			continue
		}
		out = append(out, Block{Header: sectionName(l), Start: i, End: i})
		cur = len(out) - 1
	}
	return out
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

// matchLines returns citations for matching lines of configuration, the total number of
// them, and how many lines of text matched as well. The citation list is capped; the
// counts are not. See model.MaxComplianceEvidence.
func matchLines(text *configText, re *regexp.Regexp, m *meter) (cites []model.ConfigCitation, n, prose int) {
	for i, l := range text.lines {
		if m.over(len(l)) {
			return nil, 0, 0 // the caller discards this; see EvaluateWithin
		}
		if !re.MatchString(l) {
			continue
		}
		if text.isProse(i) {
			prose++
			continue
		}
		n++
		if len(cites) < model.MaxComplianceEvidence {
			cites = append(cites, model.ConfigCitation{
				Line: i + 1, Text: l, Section: text.section(i),
			})
		}
	}
	return cites, n, prose
}

func linesPhrase(n int) string {
	if n == 1 {
		return "1 line"
	}
	return fmt.Sprintf("%d lines", n)
}

// blocksAtFault says how many of the matching blocks break the rule.
//
// "1 of 1" is spelled out because a reader takes it for a fraction and looks for the
// other blocks. The verb agrees with the number at fault, not the number that matched.
func blocksAtFault(bad, matched int, one, many string) string {
	switch {
	case matched == 1:
		return "the one matching block " + one
	case bad == 1:
		return fmt.Sprintf("1 of %d matching blocks %s", matched, one)
	}
	return fmt.Sprintf("%d of %d matching blocks %s", bad, matched, many)
}

func appendDetail(s, add string) string {
	if add == "" {
		return s
	}
	if s == "" {
		return add
	}
	return s + "; " + add
}

// ApplyWaiver turns a failing result into a waived one.
//
// The findings are left exactly as they are. A waiver changes how a violation is
// counted in the posture, never whether it is recorded -- an exception register whose
// entries hide the thing being excepted cannot be reviewed, and reviewing them is the
// only reason to make waivers expire.
func ApplyWaiver(res *model.ComplianceResult, w model.ComplianceWaiver, now time.Time) bool {
	if res.Verdict != model.ComplianceFail || !w.Active(now) {
		return false
	}
	res.Verdict = model.ComplianceWaived
	res.WaiverID = w.ID
	res.WaiverReason = w.Reason
	res.WaiverExpires = w.ExpiresAt
	return true
}

// SortFindings orders a result's findings so the failures are read first, then the
// errors, then everything that passed, each group by rule name for stability.
func SortFindings(fs []model.ComplianceFinding) {
	rank := func(v model.ComplianceVerdict) int {
		switch v {
		case model.ComplianceFail:
			return 0
		case model.ComplianceError:
			return 1
		default:
			return 2
		}
	}
	sort.SliceStable(fs, func(i, j int) bool {
		if a, b := rank(fs[i].Verdict), rank(fs[j].Verdict); a != b {
			return a < b
		}
		return fs[i].Rule < fs[j].Rule
	})
}
