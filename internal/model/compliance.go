package model

import (
	"encoding/json"
	"fmt"
	"regexp"
	"regexp/syntax"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

// Configuration compliance: standing policy evaluated against stored configurations.
//
// The configuration subsystem can already say what a device's configuration IS and how
// it changed. This says whether it is ALLOWED to be that, which is a different question
// with a different audience -- the first is asked by an engineer at 09:15 after a
// change notification, the second by an auditor in March asking for twelve months of
// evidence that no device in the estate has had telnet enabled.
//
// Three properties are load-bearing, and each of them exists because the obvious
// implementation of a compliance engine gets it wrong in the direction that flatters
// the operator:
//
//   - A device with no stored configuration is UNKNOWN, never compliant. A product
//     that counts unreachable devices as passing reports its best numbers on the day
//     backup breaks across the estate.
//
//   - A rule that does not apply to a platform is NOT APPLICABLE, never compliant.
//     "no ip http server" is meaningless on Junos, and counting every Juniper device
//     in the estate as passing a Cisco rule inflates the headline figure with devices
//     the rule never looked at. That is the arithmetic an auditor checks first.
//
//   - A waiver expires. Policy exemptions are genuinely necessary -- real audits run
//     on compensating controls -- but an exemption with no end date is how an estate
//     arrives at a state where everything is approved and the report has been green
//     for two years. See ComplianceWaiver.
//
// This is the policy engine that devconf/risk.go declines to be. The distinction is
// deliberate and worth keeping straight: risk.go classifies what a configuration change
// would DO to a device, to decide how loudly to present a push, and refuses to take
// per-pattern overrides because a push gate that can be switched off is not a gate.
// This evaluates what a configuration IS against a written standard, reports it, and
// does not block anything. One is a brake; the other is a measurement.

// ---------------------------------------------------------------------------
// Severity
// ---------------------------------------------------------------------------

// ComplianceSeverity ranks a policy's importance. It orders a report and nothing else:
// no severity causes an alert on its own, because a compliance finding is a standing
// position rather than an event, and paging somebody at 03:00 about an NTP server that
// has been wrong for nine months trains them to silence the channel.
type ComplianceSeverity string

const (
	ComplianceCritical ComplianceSeverity = "critical"
	ComplianceHigh     ComplianceSeverity = "high"
	ComplianceMedium   ComplianceSeverity = "medium"
	ComplianceLow      ComplianceSeverity = "low"
)

// Valid reports whether s is a severity this build recognises.
func (s ComplianceSeverity) Valid() bool {
	switch s {
	case ComplianceCritical, ComplianceHigh, ComplianceMedium, ComplianceLow:
		return true
	}
	return false
}

// Rank orders severities for presentation, most serious first.
func (s ComplianceSeverity) Rank() int {
	switch s {
	case ComplianceCritical:
		return 0
	case ComplianceHigh:
		return 1
	case ComplianceMedium:
		return 2
	case ComplianceLow:
		return 3
	}
	return 4
}

// Label is the severity as a person reads it.
func (s ComplianceSeverity) Label() string {
	switch s {
	case ComplianceCritical:
		return "Critical"
	case ComplianceHigh:
		return "High"
	case ComplianceMedium:
		return "Medium"
	case ComplianceLow:
		return "Low"
	}
	return string(s)
}

// AllComplianceSeverities lists severities in rank order, for the editor.
func AllComplianceSeverities() []ComplianceSeverity {
	return []ComplianceSeverity{ComplianceCritical, ComplianceHigh, ComplianceMedium, ComplianceLow}
}

// ---------------------------------------------------------------------------
// Verdicts
// ---------------------------------------------------------------------------

// ComplianceVerdict is the outcome of evaluating one policy against one device.
//
// The three non-binary values are the point of this type. A compliance engine with
// only pass and fail has to put every device it could not assess into one of them, and
// whichever it picks is a lie: in `pass` it manufactures compliance it never checked,
// in `fail` it buries the real findings under devices whose only fault is that nobody
// has backed them up yet.
type ComplianceVerdict string

const (
	// CompliancePass means every applicable rule was evaluated and satisfied.
	CompliancePass ComplianceVerdict = "pass"
	// ComplianceFail means at least one applicable rule was violated.
	ComplianceFail ComplianceVerdict = "fail"
	// ComplianceWaived means the device fails but an unexpired waiver covers it. The
	// findings are still recorded in full: a waiver changes how a failure is counted,
	// never whether it is visible.
	ComplianceWaived ComplianceVerdict = "waived"
	// ComplianceNotApplicable means no rule in the policy applies to this platform.
	ComplianceNotApplicable ComplianceVerdict = "not_applicable"
	// ComplianceUnknown means there is no configuration to assess.
	ComplianceUnknown ComplianceVerdict = "unknown"
	// ComplianceError means evaluation itself failed -- a pattern that no longer
	// compiles, a body that could not be read. Distinct from unknown because the fault
	// is the product's, not the estate's, and the two need different people to look.
	ComplianceError ComplianceVerdict = "error"
)

// Valid reports whether v is a verdict this build recognises.
func (v ComplianceVerdict) Valid() bool {
	switch v {
	case CompliancePass, ComplianceFail, ComplianceWaived,
		ComplianceNotApplicable, ComplianceUnknown, ComplianceError:
		return true
	}
	return false
}

// Assessed reports whether the verdict reflects a configuration that was actually
// examined against at least one applicable rule.
//
// This is the denominator of every compliance percentage in the product. Getting it
// from a helper rather than from each call site is deliberate: a report that divides by
// the wrong population is the single most common way a compliance figure comes out
// wrong, and it comes out wrong in the flattering direction.
func (v ComplianceVerdict) Assessed() bool {
	switch v {
	case CompliancePass, ComplianceFail, ComplianceWaived:
		return true
	}
	return false
}

// Bad reports whether the verdict should be presented as a problem with the estate.
// Waived is excluded: it is a problem somebody has already accepted in writing, and
// listing it beside unaccepted ones makes the list useless for deciding what to do
// next. ComplianceError is excluded for the opposite reason -- it is a problem with
// the product, surfaced separately so it cannot be mistaken for a finding.
func (v ComplianceVerdict) Bad() bool { return v == ComplianceFail }

// Label is the verdict as a person reads it.
func (v ComplianceVerdict) Label() string {
	switch v {
	case CompliancePass:
		return "Compliant"
	case ComplianceFail:
		return "Violation"
	case ComplianceWaived:
		return "Waived"
	case ComplianceNotApplicable:
		return "Not applicable"
	case ComplianceUnknown:
		return "Not assessed"
	case ComplianceError:
		return "Check failed"
	}
	return string(v)
}

// Describe explains a verdict in the terms that matter to whoever is reading it.
func (v ComplianceVerdict) Describe() string {
	switch v {
	case CompliancePass:
		return "Every rule that applies to this platform was checked and satisfied."
	case ComplianceFail:
		return "At least one rule that applies to this platform was violated."
	case ComplianceWaived:
		return "The configuration violates the policy, and an unexpired waiver accepts it."
	case ComplianceNotApplicable:
		return "No rule in this policy applies to this device's platform, so nothing was checked."
	case ComplianceUnknown:
		return "There is no stored configuration for this device, so nothing could be checked."
	case ComplianceError:
		return "The check could not be run. This is a fault in the policy or the product, not a finding about the device."
	}
	return ""
}

// ---------------------------------------------------------------------------
// Rules
// ---------------------------------------------------------------------------

// ComplianceRuleKind names how a rule reads a configuration.
type ComplianceRuleKind string

const (
	// RuleForbidden fails when the pattern matches any line.
	RuleForbidden ComplianceRuleKind = "forbidden"
	// RuleRequired fails when the pattern matches no line.
	RuleRequired ComplianceRuleKind = "required"
	// RuleBlockRequired fails when a block whose header matches Within does not
	// contain a line matching Pattern. Every matching block must satisfy it.
	RuleBlockRequired ComplianceRuleKind = "block_required"
	// RuleBlockForbidden fails when a block whose header matches Within contains a
	// line matching Pattern.
	RuleBlockForbidden ComplianceRuleKind = "block_forbidden"
	// RuleWeakSecret fails when a masked secret's fingerprint matches one of a list
	// of known-default credentials. See ComplianceRule.Wordlist.
	RuleWeakSecret ComplianceRuleKind = "weak_secret"
)

// Valid reports whether k is a rule kind this build recognises.
func (k ComplianceRuleKind) Valid() bool {
	switch k {
	case RuleForbidden, RuleRequired, RuleBlockRequired, RuleBlockForbidden, RuleWeakSecret:
		return true
	}
	return false
}

// Scoped reports whether the kind reads blocks rather than whole-configuration lines.
func (k ComplianceRuleKind) Scoped() bool {
	return k == RuleBlockRequired || k == RuleBlockForbidden
}

// Label is the kind as the editor presents it.
func (k ComplianceRuleKind) Label() string {
	switch k {
	case RuleForbidden:
		return "Must not appear"
	case RuleRequired:
		return "Must appear"
	case RuleBlockRequired:
		return "Must appear in every matching block"
	case RuleBlockForbidden:
		return "Must not appear in any matching block"
	case RuleWeakSecret:
		return "Must not use a default credential"
	}
	return string(k)
}

// Describe explains what the kind checks, for the editor's help text.
func (k ComplianceRuleKind) Describe() string {
	switch k {
	case RuleForbidden:
		return "The check fails if any line of the configuration matches the pattern."
	case RuleRequired:
		return "The check fails if no line of the configuration matches the pattern."
	case RuleBlockRequired:
		return "Every block whose header matches must contain a line matching the pattern. A configuration with no matching block passes, because there is nothing the rule is about."
	case RuleBlockForbidden:
		return "No block whose header matches may contain a line matching the pattern."
	case RuleWeakSecret:
		return "Compares each masked value against the fingerprints of the credentials you list. The configuration is never decrypted. It finds a listed credential only where the device stores it as typed -- SNMP communities, and passwords or keys held unencrypted. A hashed or encoded password stores the hash, not the password, so it never matches."
	}
	return ""
}

// AllComplianceRuleKinds lists the kinds in editor order.
func AllComplianceRuleKinds() []ComplianceRuleKind {
	return []ComplianceRuleKind{
		RuleForbidden, RuleRequired, RuleBlockRequired, RuleBlockForbidden, RuleWeakSecret,
	}
}

// Caps on what a policy may contain. These bound the work one evaluation can do: a
// policy is operator-supplied and runs against every device in scope, so an estate of
// ten thousand devices multiplies whatever is allowed here by ten thousand.
const (
	MaxCompliancePattern = 500
	// MaxCompliancePatternCost caps a pattern's COMPILED size, in instructions.
	//
	// The length says almost nothing about this. Matching is linear in the text and also
	// in the size of the program, and a repeat count is written in four characters and
	// compiled by copying: (?:.?){1000} is thirteen characters and thousands of
	// instructions, every one of them live on every character of every line. An ordinary
	// pattern is under a hundred, and a careless one with a .{1,240} in it about five
	// hundred.
	MaxCompliancePatternCost = 1000
	MaxComplianceRules       = 50
	MaxComplianceName        = 200
	// MaxComplianceEvidence caps the lines stored for one finding. A forbidden
	// pattern that matches a thousand lines does not need a thousand citations to be
	// understood, and storing them turns one bad policy into a table that will not
	// load. The count of matches is kept in full; only the citations are capped.
	MaxComplianceEvidence = 20
	// MaxComplianceWordlist caps a weak-secret rule's candidate list. Each entry is
	// one HMAC per distinct secret per device, which is cheap, but the list is
	// operator-supplied and the product should not promise to fingerprint a dictionary.
	MaxComplianceWordlist = 200
	// MaxComplianceText caps the free-text fields: a description, a remediation. They
	// are shown beside every finding and exported with every report, so a field with a
	// pasted runbook in it is a page that does not load.
	MaxComplianceText = 2000
	// MaxComplianceCandidate caps one candidate credential. Nothing a device accepts as
	// a community or a password is longer.
	MaxComplianceCandidate = 128
)

// ComplianceRule is one check within a policy.
type ComplianceRule struct {
	// Name is what a report calls this check. It carries the whole meaning of a
	// `required` failure, where there is no offending line to cite -- the finding is
	// an absence, and "Must appear: ^service password-encryption" tells an operator
	// nothing they can act on that the name does not.
	Name string             `json:"name"`
	Kind ComplianceRuleKind `json:"kind"`

	// Pattern is a regular expression matched against single configuration lines.
	//
	// Go's regexp is RE2: it runs in time linear in the input and has no backtracking,
	// so an operator-supplied pattern cannot blow up the way (a+)+$ does in a PCRE
	// engine. That is the reason this accepts raw regular expressions from the UI at all
	// rather than a restricted glob syntax. Linear is not the same as cheap, though, and
	// the constant is the author's to choose: see MaxCompliancePatternCost, and the time
	// budget the sweep gives each configuration.
	Pattern string `json:"pattern,omitempty"`

	// Within selects blocks for the two block kinds. Matched against a block header
	// -- the unindented line that opens it.
	Within string `json:"within,omitempty"`

	// Platforms restricts the rule to driver keys. Empty means every platform, which
	// is correct for a genuinely cross-vendor rule and wrong for most real ones; a
	// rule left unscoped on an estate of mixed vendors reports violations on devices
	// whose syntax simply differs. See ComplianceRule.AppliesTo.
	Platforms []string `json:"platforms,omitempty"`

	// Wordlist holds the candidate credentials for a weak-secret rule, in clear text.
	//
	// These are the strings a rule declares to be unacceptable -- "public", "cisco",
	// "admin" -- not secrets harvested from the estate. They are stored as given
	// because the check needs to fingerprint them under the tenant key at evaluation
	// time.
	//
	// The built-in list is public knowledge. A list an administrator has added to need
	// not be: the most useful entry on one is the site's own old community, the one
	// that leaked, and that string is worth keeping from people who may only read. So
	// the API serves Wordlist to those who may write policies and Candidates to
	// everybody.
	Wordlist []string `json:"wordlist,omitempty"`

	// Candidates is how many credentials the rule checks for. Computed when a policy is
	// read and never stored, so that a reader who is not shown the list can still tell
	// a rule that checks eleven strings from one that checks none.
	Candidates int `json:"candidates,omitempty"`

	// Classes narrows a weak-secret rule to particular kinds of secret. Empty means
	// every class.
	Classes []SecretClass `json:"classes,omitempty"`

	// Remediation is what to do about a failure. Shown with the finding, because a
	// compliance report whose output is a list of violations and no fixes generates
	// a meeting rather than a change.
	Remediation string `json:"remediation,omitempty"`

	// Warnings are reasons this rule may not do what its author meant -- most often
	// that it looks for a word in a position the product masks, and so passes on every
	// device without ever having been able to fail. Computed when a policy is read and
	// never stored: see devconf.LintRule for why they are not dismissable.
	Warnings []string `json:"warnings,omitempty"`
}

// AppliesTo reports whether the rule is meaningful for a device's platform.
//
// A rule that does not apply does not pass: see ComplianceVerdict.
func (r ComplianceRule) AppliesTo(platform string) bool {
	if len(r.Platforms) == 0 {
		return true
	}
	for _, p := range r.Platforms {
		if strings.EqualFold(strings.TrimSpace(p), platform) {
			return true
		}
	}
	return false
}

// Validate checks one rule, reporting the first fault in terms an operator can act on.
func (r ComplianceRule) Validate(idx int) error {
	where := fmt.Sprintf("rule %d", idx+1)
	if r.Name != "" {
		where = fmt.Sprintf("rule %d (%q)", idx+1, r.Name)
	}
	if strings.TrimSpace(r.Name) == "" {
		return fmt.Errorf("%s needs a name: it is what the report calls the check, and for a rule that requires a line it is the only description of what is missing", where)
	}
	if len(r.Name) > MaxComplianceName {
		return fmt.Errorf("%s name is longer than %d characters", where, MaxComplianceName)
	}
	if !r.Kind.Valid() {
		return fmt.Errorf("%s has an unknown kind %q", where, r.Kind)
	}
	if len(r.Remediation) > MaxComplianceText {
		return fmt.Errorf("%s remediation is longer than %d characters", where, MaxComplianceText)
	}

	if r.Kind == RuleWeakSecret {
		if len(r.Wordlist) == 0 {
			return fmt.Errorf("%s needs at least one candidate credential to check for", where)
		}
		if len(r.Wordlist) > MaxComplianceWordlist {
			return fmt.Errorf("%s lists %d candidate credentials, more than the %d this build will fingerprint", where, len(r.Wordlist), MaxComplianceWordlist)
		}
		for _, w := range r.Wordlist {
			if strings.TrimSpace(w) == "" {
				return fmt.Errorf("%s has an empty candidate credential", where)
			}
			if len(w) > MaxComplianceCandidate {
				return fmt.Errorf("%s has a candidate credential longer than %d characters", where, MaxComplianceCandidate)
			}
		}
		for _, c := range r.Classes {
			if !c.Valid() {
				return fmt.Errorf("%s names an unknown secret class %q", where, c)
			}
		}
		if r.Pattern != "" || r.Within != "" {
			return fmt.Errorf("%s is a credential check and takes a candidate list, not a pattern", where)
		}
		return nil
	}

	if strings.TrimSpace(r.Pattern) == "" {
		return fmt.Errorf("%s needs a pattern", where)
	}
	if len(r.Pattern) > MaxCompliancePattern {
		return fmt.Errorf("%s pattern is longer than %d characters", where, MaxCompliancePattern)
	}
	if err := checkCompliancePattern(r.Pattern); err != nil {
		return fmt.Errorf("%s pattern %w", where, err)
	}
	if len(r.Wordlist) > 0 {
		return fmt.Errorf("%s takes a pattern, not a candidate credential list", where)
	}

	if r.Kind.Scoped() {
		if strings.TrimSpace(r.Within) == "" {
			return fmt.Errorf("%s checks inside blocks, so it needs a pattern for the block header -- 'line vty' or 'interface ' for example", where)
		}
		if len(r.Within) > MaxCompliancePattern {
			return fmt.Errorf("%s block pattern is longer than %d characters", where, MaxCompliancePattern)
		}
		if err := checkCompliancePattern(r.Within); err != nil {
			return fmt.Errorf("%s block pattern %w", where, err)
		}
	} else if strings.TrimSpace(r.Within) != "" {
		return fmt.Errorf("%s does not read blocks, so it cannot take a block pattern", where)
	}
	return nil
}

// checkCompliancePattern refuses a pattern that does not compile, or that compiles into
// something too expensive to run against every line of every configuration.
func checkCompliancePattern(p string) error {
	if _, err := regexp.Compile(p); err != nil {
		return fmt.Errorf("is not a valid regular expression: %v", err)
	}
	// The same steps regexp.Compile takes, to reach the one number it does not expose.
	re, err := syntax.Parse(p, syntax.Perl)
	if err != nil {
		return fmt.Errorf("is not a valid regular expression: %v", err)
	}
	prog, err := syntax.Compile(re.Simplify())
	if err != nil {
		return fmt.Errorf("is not a valid regular expression: %v", err)
	}
	if n := len(prog.Inst); n > MaxCompliancePatternCost {
		return fmt.Errorf("is too expensive to run against every line of every device: it expands to %d steps "+
			"and the limit is %d. A large repeat count is the usual cause -- {1,1000} is written once and "+
			"compiled a thousand times -- and * or + nearly always says what was meant", n, MaxCompliancePatternCost)
	}
	return nil
}

// Normalise trims the operator's whitespace. It does NOT touch the patterns: leading
// whitespace in a pattern is often the whole point -- `^\s+transport input` matches an
// indented line and `^transport input` matches nothing at all -- so trimming it would
// silently break rules that were correct when they were typed.
func (r ComplianceRule) Normalise() ComplianceRule {
	r.Name = strings.TrimSpace(r.Name)
	r.Remediation = strings.TrimSpace(r.Remediation)
	// Derived on read. Whatever a client sent back in this field is not a warning the
	// product issued, and storing it would let one be forged or, worse, suppressed.
	r.Warnings = nil
	r.Candidates = 0
	plats := make([]string, 0, len(r.Platforms))
	for _, p := range r.Platforms {
		if p = strings.TrimSpace(p); p != "" {
			plats = append(plats, p)
		}
	}
	sort.Strings(plats)
	r.Platforms = plats

	words := make([]string, 0, len(r.Wordlist))
	seen := make(map[string]bool, len(r.Wordlist))
	for _, w := range r.Wordlist {
		// Only surrounding whitespace goes. A credential is whatever it is, and
		// case matters: "Public" and "public" are different strings to a device and
		// must fingerprint differently here, or the check quietly stops finding one
		// of them.
		if w = strings.TrimSpace(w); w != "" && !seen[w] {
			seen[w] = true
			words = append(words, w)
		}
	}
	r.Wordlist = words
	return r
}

// Summary describes the rule in one line, for a list that has no room for the pattern.
func (r ComplianceRule) Summary() string {
	switch r.Kind {
	case RuleForbidden:
		return "must not contain " + r.Pattern
	case RuleRequired:
		return "must contain " + r.Pattern
	case RuleBlockRequired:
		return "every " + r.Within + " block must contain " + r.Pattern
	case RuleBlockForbidden:
		return "no " + r.Within + " block may contain " + r.Pattern
	case RuleWeakSecret:
		return fmt.Sprintf("must not use any of %d known default credentials", len(r.Wordlist))
	}
	return r.Pattern
}

// ---------------------------------------------------------------------------
// Policies
// ---------------------------------------------------------------------------

// CompliancePolicy is a named standard, its rules, and the devices it covers.
type CompliancePolicy struct {
	ID       int64  `json:"id"`
	TenantID int64  `json:"tenant_id,omitempty"`
	Name     string `json:"name"`

	// Standard cites the external document this policy implements -- "CIS Cisco IOS
	// 12 v4.1.1 §1.1.1", "PCI-DSS 4.0 §2.2.4". Free text, because the product has no
	// business holding an authoritative list of benchmark clauses, and an auditor
	// asking "which control is this" needs the citation rather than our paraphrase.
	Standard    string             `json:"standard,omitempty"`
	Description string             `json:"description,omitempty"`
	Severity    ComplianceSeverity `json:"severity"`

	// Selector restricts the policy to part of the estate. Empty covers everything,
	// which for a compliance policy is usually what is meant.
	Selector Selector `json:"selector"`

	// Kind is which stored configuration to read. A policy about what the device is
	// doing now reads `running`; one about what it will do after a reload reads
	// `startup`, and those differ on precisely the devices somebody forgot to save.
	Kind ConfigKind `json:"kind"`

	Enabled bool             `json:"enabled"`
	Rules   []ComplianceRule `json:"rules"`

	// ChannelID names where a new violation is announced. Optional: with none set a
	// policy is still evaluated and still shown, it simply waits to be looked at.
	ChannelID   *int64 `json:"channel_id,omitempty"`
	ChannelName string `json:"channel_name,omitempty"`

	// Revision counts the edits that changed what the policy CHECKS. A result records
	// the revision it was reached under, which is how a verdict is known to be current
	// without re-reading the configuration to find out.
	Revision int `json:"revision,omitempty"`

	// EvaluateRequestedAt is set while an evaluation has been asked for and not yet
	// performed, so a page can say "evaluating" instead of showing the verdicts of the
	// policy as it was before the edit as if they were the answer.
	EvaluateRequestedAt *time.Time `json:"evaluate_requested_at,omitempty"`

	// Awaiting is how many devices in scope had no verdict when last counted. It is
	// served as part of the posture, which is where it means something.
	Awaiting int `json:"-"`

	// SweptAt is when an evaluation last went over every device in scope, nil if none has.
	SweptAt *time.Time `json:"-"`

	CreatedAt time.Time `json:"created_at,omitzero"`
	UpdatedAt time.Time `json:"updated_at,omitzero"`
	CreatedBy string    `json:"created_by,omitempty"`

	// Current posture, filled by the store for a list view. Nil when never evaluated.
	Posture *CompliancePosture `json:"posture,omitempty"`
}

// DefaultCompliancePolicy is the shape the editor opens on.
func DefaultCompliancePolicy() CompliancePolicy {
	return CompliancePolicy{
		Severity: ComplianceMedium,
		Kind:     ConfigRunning,
		Enabled:  true,
		Rules:    []ComplianceRule{},
	}
}

// Validate checks a policy before it is stored.
func (p CompliancePolicy) Validate() error {
	if strings.TrimSpace(p.Name) == "" {
		return fmt.Errorf("the policy needs a name")
	}
	if len(p.Name) > MaxComplianceName {
		return fmt.Errorf("the policy name is longer than %d characters", MaxComplianceName)
	}
	if !p.Severity.Valid() {
		return fmt.Errorf("unknown severity %q", p.Severity)
	}
	if !p.Kind.Valid() {
		return fmt.Errorf("unknown configuration kind %q", p.Kind)
	}
	if len(p.Rules) == 0 {
		return fmt.Errorf("the policy needs at least one rule: a policy with none would report every device in scope as compliant without checking anything")
	}
	if len(p.Rules) > MaxComplianceRules {
		return fmt.Errorf("the policy has %d rules, more than the %d this build will evaluate", len(p.Rules), MaxComplianceRules)
	}
	if len(p.Standard) > MaxComplianceName {
		return fmt.Errorf("the standard citation is longer than %d characters", MaxComplianceName)
	}
	if len(p.Description) > MaxComplianceText {
		return fmt.Errorf("the description is longer than %d characters", MaxComplianceText)
	}
	seen := make(map[string]int, len(p.Rules))
	for i, r := range p.Rules {
		if err := r.Validate(i); err != nil {
			return err
		}
		// A finding is reported under its rule's name and nothing else, so two rules
		// that share one produce two findings nobody can tell apart -- and the
		// remediation shown beside each is whichever rule happened to be read last.
		k := strings.ToLower(strings.TrimSpace(r.Name))
		if first, dup := seen[k]; dup {
			return fmt.Errorf("rules %d and %d are both called %q: a finding is reported by its rule's name, so two rules cannot share one", first+1, i+1, strings.TrimSpace(r.Name))
		}
		seen[k] = i
	}
	return nil
}

// Normalise tidies a policy for storage.
func (p CompliancePolicy) Normalise() CompliancePolicy {
	p.Name = strings.TrimSpace(p.Name)
	p.Standard = strings.TrimSpace(p.Standard)
	p.Description = strings.TrimSpace(p.Description)
	if p.Kind == "" {
		p.Kind = ConfigRunning
	}
	if p.Severity == "" {
		p.Severity = ComplianceMedium
	}
	rules := make([]ComplianceRule, 0, len(p.Rules))
	for _, r := range p.Rules {
		rules = append(rules, r.Normalise())
	}
	p.Rules = rules
	return p
}

// AppliesToPlatform reports whether any rule in the policy is meaningful for a
// platform. A policy none of whose rules apply yields not_applicable rather than a
// pass, and this is how that is decided.
func (p CompliancePolicy) AppliesToPlatform(platform string) bool {
	for _, r := range p.Rules {
		if r.AppliesTo(platform) {
			return true
		}
	}
	return false
}

// PlatformScope lists the platforms the policy's rules name, for a UI that wants to
// say what a policy covers without reading every rule. Empty means unscoped, and
// therefore every platform.
func (p CompliancePolicy) PlatformScope() []string {
	seen := map[string]bool{}
	out := []string{}
	for _, r := range p.Rules {
		if len(r.Platforms) == 0 {
			return nil
		}
		for _, pl := range r.Platforms {
			if !seen[pl] {
				seen[pl] = true
				out = append(out, pl)
			}
		}
	}
	sort.Strings(out)
	return out
}

// ---------------------------------------------------------------------------
// Findings
// ---------------------------------------------------------------------------

// ComplianceFinding is the outcome of one rule against one configuration.
type ComplianceFinding struct {
	Rule     string             `json:"rule"`
	Kind     ComplianceRuleKind `json:"kind"`
	Verdict  ComplianceVerdict  `json:"verdict"`
	Detail   string             `json:"detail,omitempty"`
	Evidence []ConfigCitation   `json:"evidence,omitempty"`
	// Matches is how many lines or blocks the rule actually matched, which can exceed
	// len(Evidence). A finding that cites twenty lines of a hundred has to say so, or
	// an operator fixes the twenty and expects to be finished.
	Matches     int    `json:"matches,omitempty"`
	Remediation string `json:"remediation,omitempty"`
}

// ConfigCitation points at a line of a stored configuration.
//
// Only Line is ever stored. Text and Section are filled in when a result is read, from
// the one stored rendering of the configuration the verdict was reached on, and they
// are served under the same permission as the configuration itself.
//
// That is a deliberate refusal to keep a second copy. The rendering is redacted, and
// redaction is a list of patterns: it is exactly as good as the list, and a line shape
// the list does not know leaves a credential in the text. A compliance table that
// copied every cited line would freeze whatever the redactor missed on the day of the
// sweep into rows that no later fix to the redactor could reach -- and then mail them
// to an auditor. Pointing at the line instead means evidence is never worse than what
// the configuration viewer already shows, and improves the moment the rendering does.
type ConfigCitation struct {
	Line int    `json:"line"`
	Text string `json:"text,omitempty"`
	// Section names the block the line sits in, for a citation that would otherwise
	// be a bare "transport input telnet" with no indication of which vty it was on.
	Section string `json:"section,omitempty"`
}

// ComplianceResult is one policy's standing position on one device.
type ComplianceResult struct {
	PolicyID   int64  `json:"policy_id"`
	PolicyName string `json:"policy_name,omitempty"`
	DeviceID   int64  `json:"device_id"`
	Hostname   string `json:"hostname,omitempty"`
	Platform   string `json:"platform,omitempty"`

	Verdict  ComplianceVerdict  `json:"verdict"`
	Severity ComplianceSeverity `json:"severity,omitempty"`

	// Checked, Failed and Skipped describe the rules, not the devices: how many
	// applied, how many of those failed, and how many were skipped as not applicable
	// to this platform.
	Checked int `json:"checked"`
	Failed  int `json:"failed"`
	Skipped int `json:"skipped"`

	Findings []ComplianceFinding `json:"findings,omitempty"`

	// ConfigVersionID is the configuration this verdict was reached against, and
	// ConfigCapturedAt is when the device presented it. Both travel with the result
	// because a compliance verdict is a statement about a configuration rather than
	// about a device: "compliant" with no indication that the evidence is eleven
	// months old is the kind of assurance that fails an audit.
	ConfigVersionID  int64     `json:"config_version_id,omitempty"`
	ConfigCapturedAt time.Time `json:"config_captured_at,omitzero"`
	// ConfigHash is the content hash of the rendering that was read. A finding cites
	// line numbers, and line numbers are only meaningful against the exact text they
	// were counted in; if the stored rendering has since been rewritten this stops
	// matching, and the product declines to quote lines it can no longer vouch for.
	ConfigHash  string    `json:"config_hash,omitempty"`
	EvaluatedAt time.Time `json:"evaluated_at"`

	// EvidenceStale is set on read when ConfigHash no longer matches the stored
	// rendering, so the citations were left as bare line numbers.
	EvidenceStale bool `json:"evidence_stale,omitempty"`

	// VerdictSince is when the verdict last CHANGED, as opposed to when it was last
	// confirmed. Both are true of the same row, and a page showing only EvaluatedAt
	// makes a nine-month-old violation look as if it appeared a minute ago.
	VerdictSince time.Time `json:"verdict_since,omitzero"`
	// PolicyRevision is the revision of the policy the verdict was reached under.
	PolicyRevision int `json:"policy_revision,omitempty"`

	// Outdated is set on read when the policy has been changed since, so that what is
	// shown is an answer to a question it no longer asks. Kind is which configuration the
	// policy reads, for a page that has the result and not the policy.
	Outdated bool       `json:"outdated,omitempty"`
	Kind     ConfigKind `json:"config_kind,omitempty"`

	// WaiverID, when set, is the waiver that turned a fail into waived.
	WaiverID      int64     `json:"waiver_id,omitempty"`
	WaiverReason  string    `json:"waiver_reason,omitempty"`
	WaiverExpires time.Time `json:"waiver_expires,omitzero"`

	Error string `json:"error,omitempty"`
}

// Stale reports whether the result was reached against a configuration older than age.
// A verdict is only as current as the configuration it read.
func (r ComplianceResult) Stale(now time.Time, age time.Duration) bool {
	if r.ConfigCapturedAt.IsZero() {
		return false
	}
	return now.Sub(r.ConfigCapturedAt) > age
}

// ---------------------------------------------------------------------------
// Posture
// ---------------------------------------------------------------------------

// CompliancePosture counts devices by verdict for one policy, or for the estate.
//
// The counts are kept separate rather than collapsed into a percentage because the
// percentage alone cannot be audited. "94% compliant" is consistent with sixty devices
// passing and four failing, and with sixty passing, four failing and nine hundred
// never assessed; those are different situations and only one of them is good.
type CompliancePosture struct {
	Pass          int `json:"pass"`
	Fail          int `json:"fail"`
	Waived        int `json:"waived"`
	NotApplicable int `json:"not_applicable"`
	Unknown       int `json:"unknown"`
	Errored       int `json:"errored"`

	// Pending is devices in scope that no sweep has reached yet: the policy is new, or a
	// thousand devices were imported, or a sweep was cut short. They have no verdict, so
	// they are in none of the counts above, and leaving them out of the scope as well
	// would certify a policy on the strength of the devices it happened to start with.
	Pending int `json:"pending"`

	// Superseded is set while some verdict counted here was, or may have been, reached
	// under rules the policy no longer has. The counts are the best there is; a
	// percentage made of answers to two different questions is not one.
	Superseded bool `json:"superseded"`

	EvaluatedAt time.Time `json:"evaluated_at,omitzero"`
}

// MarshalJSON serves the counts together with the figures derived from them.
//
// The derived figures are computed here, once, and not by whoever reads the counts. A
// percentage has a definition -- what is in the denominator, whether a waiver counts --
// and a page, an export and somebody's script each re-deriving it from six integers
// would be three definitions that agree until the day one of them is asked about a
// policy with a backup outage in it.
//
// compliant_pct is null unless the posture is certified. That is the rule "withhold the
// figure when too little of the scope was assessed" made structural instead of being
// left to each consumer's manners: a reader that ignores `certified` has no number to
// misuse. It is floored, not rounded, to two places, so that 24,999 devices of 25,000
// reads 99.99 and the only thing that ever reads 100 is a hundred per cent.
func (p CompliancePosture) MarshalJSON() ([]byte, error) {
	type counts CompliancePosture // the fields without this method, or it would recurse
	out := struct {
		counts
		Assessed     int               `json:"assessed"`
		InScope      int               `json:"in_scope"`
		Certified    bool              `json:"certified"`
		CompliantPct *float64          `json:"compliant_pct"`
		Verdict      ComplianceVerdict `json:"verdict"`
	}{
		counts:    counts(p),
		Assessed:  p.Assessed(),
		InScope:   p.InScope(),
		Certified: p.Certified(),
		Verdict:   p.Verdict(),
	}
	if out.Certified && out.Assessed > 0 {
		// Whole hundredths of a per cent, by integer division, and only then a float.
		// Flooring the floating-point percentage instead is wrong in the other
		// direction: 57 of 100 is 56.99999999999999 in binary, and would be served as
		// 56.99.
		hundredths := int64(p.Pass+p.Waived) * 10000 / int64(out.Assessed)
		v := float64(hundredths) / 100
		out.CompliantPct = &v
	}
	return json.Marshal(out)
}

// Assessed is the number of devices a verdict was actually reached for. This is the
// denominator for CompliantPct.
func (p CompliancePosture) Assessed() int { return p.Pass + p.Fail + p.Waived }

// InScope is every device the policy covers, assessed or not.
func (p CompliancePosture) InScope() int {
	return p.Assessed() + p.NotApplicable + p.Unknown + p.Errored + p.Pending
}

// CompliantPct is the share of ASSESSED devices that pass, counting a waived device as
// compliant because somebody accepted it in writing.
//
// Devices that could not be assessed are excluded from both halves of this fraction
// rather than counted either way, and the count of them is published beside it as
// Unknown. Folding them into the numerator would report an estate nobody has looked at
// as fully compliant; folding them into the denominator would report a backup outage
// as a compliance collapse. Neither is true, so the product declines to say either and
// shows the number it does know with the number it does not standing next to it.
func (p CompliancePosture) CompliantPct() float64 {
	n := p.Assessed()
	if n == 0 {
		return 0
	}
	return float64(p.Pass+p.Waived) / float64(n) * 100
}

// Certified reports whether enough of the scope was assessed for the percentage to
// mean anything. Below this a report shows the counts and withholds the figure.
func (p CompliancePosture) Certified() bool {
	scope := p.InScope()
	if scope == 0 || p.Superseded {
		return false
	}
	// Not applicable counts as covered: the rule genuinely has nothing to say about
	// those devices, and excluding them would make a Cisco-only policy on a mixed
	// estate permanently uncertified.
	return float64(p.Assessed()+p.NotApplicable)/float64(scope) >= 0.9
}

// Verdict collapses the posture into the single worst thing true of it, for a badge.
func (p CompliancePosture) Verdict() ComplianceVerdict {
	switch {
	case p.Fail > 0:
		return ComplianceFail
	case p.Errored > 0:
		return ComplianceError
	case p.Unknown+p.Pending > 0 && !p.Certified(), p.Superseded:
		// A badge that says "Compliant" beside a percentage withheld for want of
		// evidence would be the figure under another name.
		return ComplianceUnknown
	case p.Assessed() == 0 && p.Unknown+p.Pending > 0:
		return ComplianceUnknown
	case p.Assessed() == 0:
		return ComplianceNotApplicable
	case p.Waived > 0:
		return ComplianceWaived
	default:
		return CompliancePass
	}
}

// Add folds one verdict into the posture.
func (p *CompliancePosture) Add(v ComplianceVerdict) {
	switch v {
	case CompliancePass:
		p.Pass++
	case ComplianceFail:
		p.Fail++
	case ComplianceWaived:
		p.Waived++
	case ComplianceNotApplicable:
		p.NotApplicable++
	case ComplianceUnknown:
		p.Unknown++
	case ComplianceError:
		p.Errored++
	}
}

// ---------------------------------------------------------------------------
// Waivers
// ---------------------------------------------------------------------------

// MaxWaiverTerm caps how long one waiver can run.
//
// A year, because the point of the cap is that a waiver outlives the conversation that
// produced it and must come back for another one. Longer than an audit cycle and it
// never does.
const MaxWaiverTerm = 366 * 24 * time.Hour

// MinWaiverReason is the shortest reason that can plausibly say anything. "ok" and "-"
// are what a mandatory field collects when nobody intends to fill it in, and a waiver
// whose justification is "-" is indistinguishable in an audit from no justification.
const MinWaiverReason = 12

// ComplianceWaiver accepts a known violation for a time.
//
// Every field here exists to answer a question an auditor will ask about an exception:
// which control, on which device, why, who decided, and when does the decision lapse.
// ExpiresAt is not optional -- see MaxWaiverTerm -- which is the single structural
// difference between an exception register and a list of things everyone stopped
// looking at.
type ComplianceWaiver struct {
	ID       int64 `json:"id"`
	TenantID int64 `json:"tenant_id,omitempty"`
	PolicyID int64 `json:"policy_id"`
	DeviceID int64 `json:"device_id"`

	PolicyName string `json:"policy_name,omitempty"`
	Hostname   string `json:"hostname,omitempty"`

	Reason    string    `json:"reason"`
	CreatedBy string    `json:"created_by,omitempty"`
	CreatedAt time.Time `json:"created_at,omitzero"`
	ExpiresAt time.Time `json:"expires_at"`

	// EndedAt is set when the waiver stopped applying before its expiry: withdrawn by a
	// person ("revoked") or replaced by a later one for the same device ("renewed"). A
	// waiver is ended and never deleted -- one revoked in June still excused the device
	// in May, and a register that forgets it cannot explain May's report.
	EndedAt  *time.Time `json:"ended_at,omitempty"`
	EndedBy  string     `json:"ended_by,omitempty"`
	EndedWhy string     `json:"ended_why,omitempty"`

	// State is the waiver's position at the time it was read: active, expired, revoked
	// or renewed. Derived, so that every screen agrees on what "active" means.
	State string `json:"state,omitempty"`
}

// Waiver states, as WaiverState reports them.
const (
	WaiverActive  = "active"
	WaiverExpired = "expired"
	WaiverRevoked = "revoked"
	WaiverRenewed = "renewed"
)

// Active reports whether the waiver is in force at now.
func (w ComplianceWaiver) Active(now time.Time) bool {
	return w.EndedAt == nil && now.Before(w.ExpiresAt)
}

// StateAt names the waiver's position at now.
func (w ComplianceWaiver) StateAt(now time.Time) string {
	switch {
	case w.EndedAt != nil && w.EndedWhy == WaiverRenewed:
		return WaiverRenewed
	case w.EndedAt != nil:
		return WaiverRevoked
	case !now.Before(w.ExpiresAt):
		return WaiverExpired
	}
	return WaiverActive
}

// Expiring reports whether the waiver lapses within d. A waiver that expires on
// Saturday turns into a violation on Saturday, and somebody should hear about it
// before then rather than from the report afterwards.
func (w ComplianceWaiver) Expiring(now time.Time, d time.Duration) bool {
	return w.Active(now) && now.Add(d).After(w.ExpiresAt)
}

// Validate checks a waiver before it is stored.
func (w ComplianceWaiver) Validate(now time.Time) error {
	if w.PolicyID <= 0 {
		return fmt.Errorf("a waiver has to name the policy it excepts")
	}
	if w.DeviceID <= 0 {
		return fmt.Errorf("a waiver has to name the device it covers")
	}
	reason := strings.TrimSpace(w.Reason)
	// Characters and not bytes: six letters of Cyrillic are twelve bytes and no more of a
	// reason than six of anything else.
	if utf8.RuneCountInString(reason) < MinWaiverReason {
		return fmt.Errorf("a waiver needs a reason of at least %d characters: it is the only record of why this exception was accepted, and it will be read by somebody deciding whether to renew it", MinWaiverReason)
	}
	if w.ExpiresAt.IsZero() {
		return fmt.Errorf("a waiver has to expire: an exception with no end date stops being a decision and becomes a thing nobody looks at")
	}
	if !w.ExpiresAt.After(now) {
		return fmt.Errorf("the expiry has already passed")
	}
	if w.ExpiresAt.Sub(now) > MaxWaiverTerm {
		return fmt.Errorf("a waiver cannot run longer than a year, so that it comes back for a decision inside one audit cycle")
	}
	return nil
}

// ---------------------------------------------------------------------------
// Sweeps
// ---------------------------------------------------------------------------

// ComplianceTrigger records why an evaluation ran.
type ComplianceTrigger string

const (
	ComplianceScheduled ComplianceTrigger = "schedule"
	ComplianceOnChange  ComplianceTrigger = "change"
	ComplianceManual    ComplianceTrigger = "manual"
	ComplianceOnSave    ComplianceTrigger = "policy"
)

// Valid reports whether t is a trigger this build recognises.
func (t ComplianceTrigger) Valid() bool {
	switch t {
	case ComplianceScheduled, ComplianceOnChange, ComplianceManual, ComplianceOnSave:
		return true
	}
	return false
}

// Describe explains the trigger for a run list.
func (t ComplianceTrigger) Describe() string {
	switch t {
	case ComplianceScheduled:
		return "the regular sweep"
	case ComplianceOnChange:
		return "a configuration changed"
	case ComplianceManual:
		return "somebody asked for it"
	case ComplianceOnSave:
		return "a policy was edited"
	}
	return string(t)
}

// ComplianceRun is one evaluation sweep.
type ComplianceRun struct {
	ID       int64             `json:"id"`
	TenantID int64             `json:"tenant_id,omitempty"`
	Trigger  ComplianceTrigger `json:"trigger"`

	StartedAt  time.Time `json:"started_at"`
	FinishedAt time.Time `json:"finished_at,omitzero"`
	DurationMS int       `json:"duration_ms,omitempty"`

	Policies int `json:"policies"`
	Devices  int `json:"devices"`
	// Evaluated counts verdicts re-derived from configuration text, as opposed to
	// carried forward because neither the policy nor the configuration had changed. On
	// a quiet estate it is zero, and that zero is how the cache is seen to be working.
	Evaluated int `json:"evaluated"`
	// Changed counts verdicts that differ from the previous evaluation, which is what
	// makes a run worth reading. A sweep that changed nothing is the normal case and
	// should be visibly the normal case.
	Changed int `json:"changed"`

	Posture CompliancePosture `json:"posture"`
	Error   string            `json:"error,omitempty"`
}

// ComplianceSnapshot is the estate's posture for one policy on one day.
//
// Daily and not per-run, because the question a snapshot answers -- "is this getting
// better?" -- is asked over months, and keeping a row per sweep would store the same
// answer a hundred times a day to draw the same line.
type ComplianceSnapshot struct {
	Day      time.Time         `json:"day"`
	PolicyID int64             `json:"policy_id"`
	Posture  CompliancePosture `json:"posture"`
}

// ComplianceOverview is the estate's whole compliance position.
type ComplianceOverview struct {
	Policies int               `json:"policies"`
	Enabled  int               `json:"enabled"`
	Posture  CompliancePosture `json:"posture"`

	// WorstPolicies ranks the policies with violations, most severe first.
	WorstPolicies []CompliancePolicySummary `json:"worst_policies,omitempty"`
	// ExpiringWaivers are the exceptions about to lapse into violations.
	ExpiringWaivers []ComplianceWaiver `json:"expiring_waivers,omitempty"`

	LastRun *ComplianceRun `json:"last_run,omitempty"`
}

// CompliancePolicySummary is a policy as a league table shows it.
type CompliancePolicySummary struct {
	PolicyID int64              `json:"policy_id"`
	Name     string             `json:"name"`
	Standard string             `json:"standard,omitempty"`
	Severity ComplianceSeverity `json:"severity"`
	Posture  CompliancePosture  `json:"posture"`
}

// SortPolicySummaries orders a league table: severity first, then by how much of the
// assessed estate is failing, then by name so the order is stable between loads.
//
// By share rather than by count, because an estate has far more access switches than
// cores: ranking by count puts "nine of four hundred access switches" above "both
// cores", and the second is the one to read first.
func SortPolicySummaries(xs []CompliancePolicySummary) {
	sort.SliceStable(xs, func(i, j int) bool {
		a, b := xs[i], xs[j]
		if a.Severity.Rank() != b.Severity.Rank() {
			return a.Severity.Rank() < b.Severity.Rank()
		}
		af, bf := failShare(a.Posture), failShare(b.Posture)
		if af != bf {
			return af > bf
		}
		return a.Name < b.Name
	})
}

func failShare(p CompliancePosture) float64 {
	n := p.Assessed()
	if n == 0 {
		return 0
	}
	return float64(p.Fail) / float64(n)
}
