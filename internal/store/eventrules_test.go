package store

import (
	"strings"
	"testing"
	"time"

	"github.com/pratapdalai/vantage-nms/internal/model"
)

// These cover the parts of event-rule evaluation that are decided before any query
// runs: how a match becomes SQL, how a grouping key is chosen, and how far back an
// evaluation looks. All three are wrong in ways a database would not complain about --
// a widened match still returns rows, and a key that is always the same still groups.

func ptr[T any](v T) *T { return &v }

// ---------------------------------------------------------------------------
// Match to SQL
// ---------------------------------------------------------------------------

// Every value a rule carries has to arrive as a parameter. The OID selectors are the
// ones worth proving: they are the only match field that reaches a LIKE pattern, and
// a literal there would be both an injection and a silently widened rule.
func TestEveryMatchValueIsAParameter(t *testing.T) {
	b := &sqlBuilder{}
	m := model.EventMatch{
		Kinds:          []model.EventKind{model.EventTrap},
		MinSeverityNum: ptr(3),
		Facilities:     []int{23},
		TrapOIDs:       []string{"1.3.6.1.6.3.1.1.5.3", "1.3.6.1.4.1.9.*"},
		AppNames:       []string{"bgpd"},
		Pattern:        "ADJCHANGE",
	}
	sql := eventMatchSQL(b, m)

	for _, literal := range []string{"bgpd", "ADJCHANGE", "1.3.6.1.6.3.1.1.5.3", "1.3.6.1.4.1.9"} {
		if strings.Contains(sql, literal) {
			t.Errorf("%q was inlined into the SQL instead of being parameterised:\n%s",
				literal, sql)
		}
	}
	// Seven: kinds, severity, facilities, app names, pattern, and two for the OIDs --
	// a subtree selector costs a LIKE pattern of its own on top of the exact list.
	if len(b.args) != 7 {
		t.Errorf("expected 7 parameters, got %d: %v", len(b.args), b.args)
	}
}

// The syslog scale runs backwards: 0 is emergency, 7 is debug. "At or worse than
// error" is severity_num <= 3. Getting this round the wrong way returns debug
// messages to a rule written for errors, which is the quietest way an event rule can
// be wrong -- it fires constantly and every alert looks legitimate.
func TestSeverityComparesInTheInvertedDirection(t *testing.T) {
	b := &sqlBuilder{}
	sql := eventMatchSQL(b, model.EventMatch{MinSeverityNum: ptr(3)})
	if !strings.Contains(sql, "severity_num <= ") {
		t.Errorf("severity is not compared downwards: %s", sql)
	}
	if strings.Contains(sql, "severity_num >= ") {
		t.Errorf("severity is compared upwards, which inverts the rule: %s", sql)
	}
}

// A subtree selector has to match the subtree's own root as well as everything under
// it. "1.3.6.1.4.1.9.*" meaning "everything below Cisco but not Cisco itself" would be
// a distinction nobody writing the rule intended.
func TestASubtreeSelectorIncludesItsOwnRoot(t *testing.T) {
	b := &sqlBuilder{}
	sql := eventMatchSQL(b, model.EventMatch{TrapOIDs: []string{"1.3.6.1.4.1.9.*"}})

	if !strings.Contains(sql, "LIKE") {
		t.Fatalf("a subtree selector did not become a prefix match: %s", sql)
	}
	if !strings.Contains(sql, "= ANY(") {
		t.Fatalf("a subtree selector did not also match its root: %s", sql)
	}

	var sawPrefix, sawRoot bool
	for _, a := range b.args {
		switch v := a.(type) {
		case string:
			if v == "1.3.6.1.4.1.9.%" {
				sawPrefix = true
			}
		case []string:
			for _, s := range v {
				if s == "1.3.6.1.4.1.9" {
					sawRoot = true
				}
			}
		}
	}
	if !sawPrefix {
		t.Error("the prefix pattern was not built with a trailing wildcard")
	}
	if !sawRoot {
		t.Error("the subtree's own OID was not in the exact list")
	}
}

// An exact selector must not become a prefix. "1.3.6.1.6.3.1.1.5.3" matching
// "1.3.6.1.6.3.1.1.5.30" would quietly pull in a vendor notification nobody asked for.
func TestAnExactOIDIsNotAPrefix(t *testing.T) {
	b := &sqlBuilder{}
	sql := eventMatchSQL(b, model.EventMatch{TrapOIDs: []string{"1.3.6.1.6.3.1.1.5.3"}})
	if strings.Contains(sql, "LIKE") {
		t.Errorf("an exact OID became a prefix match: %s", sql)
	}
}

// A match with no criteria must select nothing, not everything. The API refuses to
// save one, but a row written straight into the table would otherwise make the engine
// raise an alert for every device that has ever sent anything.
func TestAnEmptyMatchCompilesToFalseNotTrue(t *testing.T) {
	b := &sqlBuilder{}
	if got := eventMatchSQL(b, model.EventMatch{}); got != "FALSE" {
		t.Errorf("an empty match compiled to %q; anything but FALSE pages the estate", got)
	}
}

// Fields narrow and never widen: everything a match says is ANDed.
func TestMatchFieldsAreAnded(t *testing.T) {
	b := &sqlBuilder{}
	sql := eventMatchSQL(b, model.EventMatch{
		Kinds:    []model.EventKind{model.EventSyslog},
		AppNames: []string{"bgpd"},
	})
	if strings.Count(sql, " AND ") != 1 {
		t.Errorf("two criteria did not combine with AND: %s", sql)
	}
	if strings.Contains(sql, " OR ") {
		t.Errorf("two criteria combined with OR, which widens the rule: %s", sql)
	}
}

// ---------------------------------------------------------------------------
// Grouping keys
// ---------------------------------------------------------------------------

// PostgreSQL's substring(text FROM pattern) returns the first capturing group when
// there is one and the whole match when there is not. Using it on a pattern with no
// group would key each alert on the text that matched -- so two messages differing
// only by a timestamp would become two alerts for one port.
func TestCaptureGroupDetection(t *testing.T) {
	for _, tc := range []struct {
		pattern string
		want    bool
	}{
		{"", false},
		{"%LINK-3-UPDOWN", false},
		{"Interface (\\S+), changed", true},
		{"(?:non-capturing) only", false},
		{"(?:a)(b)", true},
		{"a\\(literal\\) paren", false},
		{"[(] in a bracket expression", false},
		{"[\\]] then (group)", true},
		{"trailing backslash \\", false},
	} {
		if got := hasCaptureGroup(tc.pattern); got != tc.want {
			t.Errorf("hasCaptureGroup(%q) = %v, wanted %v", tc.pattern, got, tc.want)
		}
	}
}

// A device-level rule has no key. If it had one, two events about different ports on
// one device would become two alerts from a rule written to produce one.
func TestADeviceRuleGroupsOnNothing(t *testing.T) {
	b := &sqlBuilder{}
	rule := model.AlertRule{
		Kind: model.RuleEvent, TargetKind: model.TargetDevice,
		Event: &model.EventSpec{Match: model.EventMatch{Pattern: "Interface (\\S+)"}},
	}
	if got := eventKeySQL(b, rule); got != "''::text" {
		t.Errorf("a device rule grouped on %q", got)
	}
	if len(b.args) != 0 {
		t.Error("a device rule's key consumed a parameter")
	}
}

// An interface rule with no capture group groups on the trap's ifIndex, which is the
// only place a trap says which port it meant.
func TestAnInterfaceRuleWithoutACaptureUsesTheIfIndexVarbind(t *testing.T) {
	b := &sqlBuilder{}
	rule := model.AlertRule{
		Kind: model.RuleEvent, TargetKind: model.TargetInterface,
		Event: &model.EventSpec{Match: model.EventMatch{
			TrapOIDs: []string{"1.3.6.1.6.3.1.1.5.3"},
		}},
	}
	got := eventKeySQL(b, rule)
	if !strings.Contains(got, "if_index") {
		t.Errorf("an interface rule did not group on ifIndex: %q", got)
	}
	if strings.Contains(got, "substring") {
		t.Errorf("a rule with no capture group still tried to capture: %q", got)
	}
}

// With a capture group, the capture is preferred and the ifIndex is the fallback --
// in that order, because a rule whose pattern names the port is a rule about syslog,
// and a trap that happens to match the pattern still carries the authoritative index.
func TestAnInterfaceRuleWithACapturePrefersItAndFallsBack(t *testing.T) {
	b := &sqlBuilder{}
	rule := model.AlertRule{
		Kind: model.RuleEvent, TargetKind: model.TargetInterface,
		Event: &model.EventSpec{Match: model.EventMatch{
			Pattern: "Interface (\\S+), changed state",
		}},
	}
	got := eventKeySQL(b, rule)
	if !strings.Contains(got, "substring") || !strings.Contains(got, "if_index") {
		t.Errorf("the key is not capture-then-ifIndex: %q", got)
	}
	if strings.Index(got, "substring") > strings.Index(got, "if_index") {
		t.Errorf("the ifIndex is consulted before the capture: %q", got)
	}
	if len(b.args) != 1 {
		t.Errorf("the pattern was not parameterised: %v", b.args)
	}
}

// ---------------------------------------------------------------------------
// How far back an evaluation looks
// ---------------------------------------------------------------------------

// A rule that clears on its window never needs history: an empty window is the whole
// answer. Reaching back further would scan partitions to compute a column nothing
// reads.
func TestWindowClearingLooksBackExactlyOneWindow(t *testing.T) {
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	old := now.Add(-48 * time.Hour)
	rule := model.AlertRule{
		Kind:  model.RuleEvent,
		Event: &model.EventSpec{Window: 10 * time.Minute, Clear: model.ClearWindow},
	}

	w := EventWindowFor(rule, now, &old)
	if !w.WindowStart.Equal(now.Add(-10 * time.Minute)) {
		t.Errorf("window started at %v", w.WindowStart)
	}
	if !w.LookbackStart.Equal(w.WindowStart) {
		t.Errorf("a window-clearing rule looked back to %v, past its own window",
			w.LookbackStart)
	}
}

// A rule that clears on a matching event has to reach back to the first event of the oldest
// alert it still holds open, which can have been sent a whole window before that was raised.
// Otherwise a linkUp that arrives an hour after its linkDown would never be seen, and an alert
// that is withheld never be judged again.
func TestMatchClearingReachesBackToTheOldestOpenAlert(t *testing.T) {
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	opened := now.Add(-3 * time.Hour)
	rule := model.AlertRule{
		Kind:  model.RuleEvent,
		Event: &model.EventSpec{Window: 5 * time.Minute, Clear: model.ClearMatch},
	}

	w := EventWindowFor(rule, now, &opened)
	if want := opened.Add(-5 * time.Minute); !w.LookbackStart.Equal(want) {
		t.Errorf("lookback started at %v, want %v", w.LookbackStart, want)
	}
	if !w.WindowStart.Equal(now.Add(-5 * time.Minute)) {
		t.Errorf("the counting window was widened to %v", w.WindowStart)
	}
}

// With nothing open there is nothing to reach back for.
func TestMatchClearingWithNothingOpenLooksBackOneWindow(t *testing.T) {
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	rule := model.AlertRule{
		Kind:  model.RuleEvent,
		Event: &model.EventSpec{Window: 5 * time.Minute, Clear: model.ClearMatch},
	}
	w := EventWindowFor(rule, now, nil)
	if !w.LookbackStart.Equal(w.WindowStart) {
		t.Errorf("lookback %v differs from the window %v with no alert open",
			w.LookbackStart, w.WindowStart)
	}
}

// The lookback is capped. An alert held open for a fortnight is not going to be
// closed by a clearing event, and rescanning a fortnight of partitions every cycle to
// keep asking costs more than the answer is worth.
func TestTheLookbackIsCapped(t *testing.T) {
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	ancient := now.Add(-60 * 24 * time.Hour)
	rule := model.AlertRule{
		Kind:  model.RuleEvent,
		Event: &model.EventSpec{Window: time.Minute, Clear: model.ClearMatch},
	}
	w := EventWindowFor(rule, now, &ancient)
	if w.LookbackStart.Before(now.Add(-MaxEventLookback)) {
		t.Errorf("lookback reached %v, past the %s cap", w.LookbackStart, MaxEventLookback)
	}
}

// ---------------------------------------------------------------------------
// Clearing
// ---------------------------------------------------------------------------

// The clearing decision compares two event timestamps and never an event against the
// clock. A linkUp three seconds after its linkDown, both before the next evaluation,
// has cleared the fault -- and comparing against the cycle time would decide it had
// not, leaving an alert open over a port that came back immediately.
func TestClearingComparesEventsToEachOtherNotToTheClock(t *testing.T) {
	down := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	up := down.Add(3 * time.Second)

	cleared := EventRuleGroup{LastMatch: &down, LastClear: &up}
	if !cleared.Cleared() {
		t.Error("a linkUp after its linkDown did not clear the alert")
	}

	// A new fault after the recovery must not read as cleared.
	again := down.Add(time.Minute)
	reopened := EventRuleGroup{LastMatch: &again, LastClear: &up}
	if reopened.Cleared() {
		t.Error("a fault that recurred after a recovery still read as cleared")
	}

	// No clearing event at all is not a clear.
	if (EventRuleGroup{LastMatch: &down}).Cleared() {
		t.Error("an alert cleared with no clearing event")
	}

	// A clearing event with no matching event ever is cleared: whatever opened the
	// alert has since been contradicted.
	if !(EventRuleGroup{LastClear: &up}).Cleared() {
		t.Error("a clearing event with no outstanding match did not clear")
	}

	// Simultaneous is not cleared. Two events in the same millisecond give no
	// evidence about which came last, and guessing in favour of "fixed" would close
	// an alert on a coin toss.
	same := EventRuleGroup{LastMatch: &down, LastClear: &down}
	if same.Cleared() {
		t.Error("a simultaneous match and clear resolved the alert")
	}
}
