package model

import (
	"strings"
	"testing"
	"time"
)

func sev(n int) *int { return &n }

func eventRule(spec EventSpec, occurrences int) AlertRule {
	return AlertRule{
		Kind:       RuleEvent,
		TargetKind: TargetDevice,
		Metric:     MetricEventCount,
		Comparison: CmpGTE,
		Threshold:  float64(occurrences),
		Severity:   SevMajor,
		Event:      &spec,
	}
}

func linkDownMatch() EventMatch {
	return EventMatch{Kinds: []EventKind{EventTrap}, TrapOIDs: []string{"1.3.6.1.6.3.1.1.5.3"}}
}

// ---------------------------------------------------------------------------
// What a rule is allowed to be
// ---------------------------------------------------------------------------

// A match with nothing in it selects every event the product receives. A rule like
// that fires on the first datagram and then never stops, so it is refused rather than
// stored and discovered later.
func TestAnEmptyMatchIsRefused(t *testing.T) {
	spec := EventSpec{Window: 10 * time.Minute, Clear: ClearWindow}
	err := spec.Validate(1)
	if err == nil {
		t.Fatal("an empty match was accepted")
	}
	if !strings.Contains(err.Error(), "every event") {
		t.Errorf("the refusal does not say why: %v", err)
	}
}

// "Every trap" is not a rule either. Naming only the transport narrows nothing: a
// product receiving traps receives them from everything that has been configured to
// send them, and a rule matching all of them pages on the first one.
func TestMatchingOnlyTheTransportIsRefused(t *testing.T) {
	spec := EventSpec{
		Match:  EventMatch{Kinds: []EventKind{EventTrap}},
		Window: 10 * time.Minute, Clear: ClearWindow,
	}
	if err := spec.Validate(1); err == nil {
		t.Fatal("a rule matching every trap was accepted")
	}

	// The same match with one narrowing criterion is fine.
	spec.Match.TrapOIDs = []string{"1.3.6.1.6.3.1.1.5.3"}
	if err := spec.Validate(1); err != nil {
		t.Fatalf("a narrowed match was refused: %v", err)
	}
}

// Clearing on a match without saying what clears it would leave an alert open for
// ever. This has to be caught at save time: at evaluation time it looks like a rule
// that is working.
func TestClearingOnAMatchNeedsAMatch(t *testing.T) {
	spec := EventSpec{Match: linkDownMatch(), Window: 5 * time.Minute, Clear: ClearMatch}
	if err := spec.Validate(1); err == nil {
		t.Fatal("clear=match was accepted with nothing to clear on")
	}

	up := EventMatch{Kinds: []EventKind{EventTrap}, TrapOIDs: []string{"1.3.6.1.6.3.1.1.5.4"}}
	spec.ClearMatch = &up
	if err := spec.Validate(1); err != nil {
		t.Fatalf("a paired rule was refused: %v", err)
	}
}

// A clearing match on a mode that never consults it is a rule whose author believed
// something false about it, so it is refused rather than silently ignored.
func TestAClearingMatchOnTheWrongModeIsRefused(t *testing.T) {
	up := EventMatch{TrapOIDs: []string{"1.3.6.1.6.3.1.1.5.4"}}
	spec := EventSpec{
		Match: linkDownMatch(), Window: 5 * time.Minute,
		Clear: ClearWindow, ClearMatch: &up,
	}
	if err := spec.Validate(1); err == nil {
		t.Fatal("a clearing match was accepted on a rule that clears on its window")
	}
}

// The window floor exists because of the alerting interval. A window shorter than one
// cycle can hold events the next cycle has already dropped out of it, so the rule
// fires or does not depending on scheduling jitter -- the least debuggable failure a
// rule can have.
func TestTheWindowHasAFloorAndACeiling(t *testing.T) {
	for _, tc := range []struct {
		name   string
		window time.Duration
		ok     bool
	}{
		{"a second", time.Second, false},
		{"the floor itself", MinEventWindow, true},
		{"ten minutes", 10 * time.Minute, true},
		{"the ceiling itself", MaxEventWindow, true},
		{"a week", 7 * 24 * time.Hour, false},
	} {
		spec := EventSpec{Match: linkDownMatch(), Window: tc.window, Clear: ClearWindow}
		err := spec.Validate(3)
		if tc.ok && err != nil {
			t.Errorf("%s was refused: %v", tc.name, err)
		}
		if !tc.ok && err == nil {
			t.Errorf("%s was accepted", tc.name)
		}
	}
}

// An occurrence target above what flood control will ever deliver is a rule that
// cannot fire while looking perfectly healthy.
func TestOccurrencesAreBounded(t *testing.T) {
	spec := EventSpec{Match: linkDownMatch(), Window: time.Hour, Clear: ClearWindow}
	if err := spec.Validate(0); err == nil {
		t.Error("an occurrence target of zero was accepted")
	}
	if err := spec.Validate(MaxEventOccurrences + 1); err == nil {
		t.Error("an absurd occurrence target was accepted")
	}
	if err := spec.Validate(1); err != nil {
		t.Errorf("one occurrence was refused: %v", err)
	}
}

// An OID selector reaches a LIKE pattern, so it is restricted to digits and dots.
// That is what guarantees there is no wildcard left in it to widen the match with --
// a selector that silently became "every notification" would be the worst possible
// outcome for a rule somebody wrote to be narrow.
func TestOnlyRealOIDsAreAcceptedAsTrapSelectors(t *testing.T) {
	for _, bad := range []string{
		"1.3.6.1.%", "1.3.6.1.6.3.1.1.5.*.2", "not-an-oid", "1.3.6..1", "", "1.3.6.1.6.3.1.1.5.3 OR 1=1",
	} {
		m := EventMatch{TrapOIDs: []string{bad}}
		if err := m.Validate("match"); err == nil {
			t.Errorf("%q was accepted as a trap OID", bad)
		}
	}
	for _, good := range []string{"1.3.6.1.6.3.1.1.5.3", "1.3.6.1.4.1.9.*", "1"} {
		m := EventMatch{TrapOIDs: []string{good}}
		if err := m.Validate("match"); err != nil {
			t.Errorf("%q was refused as a trap OID: %v", good, err)
		}
	}
}

// Severity is on the syslog scale here, not the product's, and the scale has eight
// points. Nine would be a typo nobody notices, because a rule matching severity 9
// matches nothing and a rule that matches nothing looks like a quiet network.
func TestSyslogSeverityAndFacilityStayOnTheirScales(t *testing.T) {
	for _, n := range []int{-1, 8, 99} {
		m := EventMatch{MinSeverityNum: sev(n)}
		if err := m.Validate("match"); err == nil {
			t.Errorf("severity %d was accepted", n)
		}
	}
	for n := 0; n <= 7; n++ {
		m := EventMatch{MinSeverityNum: sev(n)}
		if err := m.Validate("match"); err != nil {
			t.Errorf("severity %d was refused: %v", n, err)
		}
	}
	if err := (EventMatch{Facilities: []int{24}}).Validate("match"); err == nil {
		t.Error("facility 24 was accepted; the scale stops at 23")
	}
}

// A pattern that cannot compile is caught before the rule is stored. The store checks
// it again in PostgreSQL's own engine, because the two flavours differ -- but a
// pattern that is broken in both should fail without a round trip.
func TestABrokenPatternIsRefused(t *testing.T) {
	m := EventMatch{Pattern: "%LINK-3-UPDOWN: Interface ((\\S+"}
	if err := m.Validate("match"); err == nil {
		t.Fatal("an unclosed group was accepted")
	}
	long := EventMatch{Pattern: strings.Repeat("a", MaxEventPatternLen+1)}
	if err := long.Validate("match"); err == nil {
		t.Fatal("an unbounded pattern was accepted")
	}
}

// ---------------------------------------------------------------------------
// Storage shape
// ---------------------------------------------------------------------------

// Two matches written differently must store identically, or the editor shows a rule
// as changed when nothing about it has changed.
func TestNormaliseIsStableAndDeduplicates(t *testing.T) {
	a := EventMatch{
		Kinds:      []EventKind{EventTrap, EventSyslog, EventTrap},
		TrapOIDs:   []string{".1.3.6.1.6.3.1.1.5.4", "1.3.6.1.6.3.1.1.5.3", "1.3.6.1.6.3.1.1.5.3"},
		Facilities: []int{23, 4, 4},
		AppNames:   []string{" bgpd ", "bgpd"},
		Pattern:    "  adjacency  ",
	}
	got := a.Normalise()

	if len(got.Kinds) != 2 {
		t.Errorf("kinds were not deduplicated: %v", got.Kinds)
	}
	if len(got.TrapOIDs) != 2 {
		t.Errorf("OIDs were not deduplicated or the leading dot survived: %v", got.TrapOIDs)
	}
	if got.TrapOIDs[0] != "1.3.6.1.6.3.1.1.5.3" {
		t.Errorf("OIDs are not sorted: %v", got.TrapOIDs)
	}
	if len(got.Facilities) != 2 || got.Facilities[0] != 4 {
		t.Errorf("facilities were not deduplicated and sorted: %v", got.Facilities)
	}
	if len(got.AppNames) != 1 || got.AppNames[0] != "bgpd" {
		t.Errorf("app names were not trimmed and deduplicated: %v", got.AppNames)
	}
	if got.Pattern != "adjacency" {
		t.Errorf("the pattern was not trimmed: %q", got.Pattern)
	}

	// Idempotent: normalising twice is normalising once.
	again := got.Normalise()
	if len(again.TrapOIDs) != len(got.TrapOIDs) || again.Pattern != got.Pattern {
		t.Error("normalise is not idempotent")
	}
}

// A clearing match must not survive a switch away from the mode that uses it, or a
// rule saved as "closes on its window" would still carry the instruction to close on a
// linkUp and nobody reading the row could tell which applied.
func TestNormaliseDropsAClearingMatchTheModeIgnores(t *testing.T) {
	up := EventMatch{TrapOIDs: []string{"1.3.6.1.6.3.1.1.5.4"}}
	spec := EventSpec{
		Match: linkDownMatch(), Window: time.Minute,
		Clear: ClearManual, ClearMatch: &up,
	}
	if got := spec.Normalise(); got.ClearMatch != nil {
		t.Error("a manual-clearing rule kept a clearing match")
	}
}

// An absent clearing mode means the default, not an empty string in the column: the
// database's CHECK constraint refuses the empty one on an event rule, so a rule saved
// without one would fail at the database with a message about a constraint.
func TestAnAbsentClearModeBecomesTheDefault(t *testing.T) {
	spec := EventSpec{Match: linkDownMatch(), Window: time.Minute}
	if got := spec.Normalise(); got.Clear != ClearWindow {
		t.Errorf("clear mode defaulted to %q, not %q", got.Clear, ClearWindow)
	}
}

// ---------------------------------------------------------------------------
// What it says to a person
// ---------------------------------------------------------------------------

// A trap OID is unreadable. If the product knows the notification's name it uses it,
// because "3 × linkDown" is a rule an operator can check and "3 × 1.3.6.1.6.3.1.1.5.3"
// is one they will take on trust.
func TestAKnownTrapIsDescribedByName(t *testing.T) {
	got := linkDownMatch().Describe()
	if !strings.Contains(got, "linkDown") {
		t.Errorf("a known trap was described by its OID: %q", got)
	}

	// A subtree selector is described by the subtree it names, not silently expanded.
	sub := EventMatch{TrapOIDs: []string{"1.3.6.1.4.1.9.*"}}
	if got := sub.Describe(); !strings.Contains(got, "1.3.6.1.4.1.9") {
		t.Errorf("an enterprise subtree lost its OID: %q", got)
	}
}

// The syslog scale is inverted and the description must not be. "error or worse"
// reads correctly; "error or above" would be read as the opposite by anyone who knows
// the numbers.
func TestSeverityReadsInTheRightDirection(t *testing.T) {
	m := EventMatch{MinSeverityNum: sev(SyslogError)}
	got := m.Describe()
	if !strings.Contains(got, "error") || !strings.Contains(got, "worse") {
		t.Errorf("severity described as %q", got)
	}
}

// The rule summary is what the table shows. It has to say the count, the window and
// the grouping, because those three are what distinguish a rule that raises one alert
// from one that raises four hundred.
func TestTheRuleSummarySaysCountWindowAndGrouping(t *testing.T) {
	r := eventRule(EventSpec{
		Match: linkDownMatch(), Window: 10 * time.Minute, Clear: ClearWindow,
	}, 3)
	r.TargetKind = TargetInterface

	got := r.EventRuleSummary()
	for _, want := range []string{"3", "linkDown", "10m", "per interface"} {
		if !strings.Contains(got, want) {
			t.Errorf("summary %q is missing %q", got, want)
		}
	}

	// A single occurrence does not need a window in the sentence: "any linkDown" is
	// what it means, and "1 × linkDown within 10m" reads as though the one mattered.
	r.Threshold = 1
	if got := r.EventRuleSummary(); !strings.HasPrefix(got, "Any ") {
		t.Errorf("a one-occurrence rule reads as %q", got)
	}
}

// A metric rule has no event summary. Returning something plausible would put an
// invented sentence next to half the rules in the table.
func TestAMetricRuleHasNoEventSummary(t *testing.T) {
	r := AlertRule{Kind: RuleMetric, Metric: MetricCPUPct}
	if got := r.EventRuleSummary(); got != "" {
		t.Errorf("a metric rule described itself as an event rule: %q", got)
	}
}

// The occurrence target is read from the threshold, because that is where it is
// stored. A fractional or absurd value has to resolve to something a count can be,
// rather than making the comparison undefined.
func TestOccurrencesAreAWholeNumberWhateverIsStored(t *testing.T) {
	for _, tc := range []struct {
		stored float64
		want   int
	}{
		{0, 1}, {-5, 1}, {1, 1}, {3.9, 3}, {MaxEventOccurrences + 100, MaxEventOccurrences},
	} {
		r := AlertRule{Kind: RuleEvent, Threshold: tc.stored}
		if got := r.Occurrences(); got != tc.want {
			t.Errorf("threshold %v became %d occurrences, wanted %d", tc.stored, got, tc.want)
		}
	}
}

// Every clearing mode must have a sentence, because the mode decides what a
// resolution means and the UI shows that sentence rather than the word.
func TestEveryClearModeExplainsItself(t *testing.T) {
	for _, m := range []ClearMode{ClearWindow, ClearMatch, ClearManual} {
		if !m.Valid() {
			t.Errorf("%q is in the list but not valid", m)
		}
		if m.Describe() == "" {
			t.Errorf("%q has no explanation", m)
		}
	}
	if ClearMode("whenever").Valid() {
		t.Error("an invented clearing mode validated")
	}
}

func TestCompactDurationReadsLikeAnOperatorWroteIt(t *testing.T) {
	for _, tc := range []struct {
		d    time.Duration
		want string
	}{
		{0, "0s"}, {30 * time.Second, "30s"}, {10 * time.Minute, "10m"},
		{time.Hour, "1h"}, {90 * time.Minute, "90m"}, {24 * time.Hour, "24h"},
	} {
		if got := CompactDuration(tc.d); got != tc.want {
			t.Errorf("%s rendered as %q, wanted %q", tc.d, got, tc.want)
		}
	}
}

func TestRuleKindValidity(t *testing.T) {
	if !RuleMetric.Valid() || !RuleEvent.Valid() {
		t.Error("a shipped rule kind did not validate")
	}
	if RuleKind("").Valid() || RuleKind("composite").Valid() {
		t.Error("an unknown rule kind validated")
	}
}
