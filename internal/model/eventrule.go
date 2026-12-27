package model

import (
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// ---------------------------------------------------------------------------
// Event rules
// ---------------------------------------------------------------------------
//
// An event rule fires on what a device pushed rather than on what the collector
// measured. Everything below exists to make that difference explicit, because the
// three ways it differs from a threshold rule are each a way to get it wrong.
//
//  1. An event has no current value. A metric rule asks "what is the CPU now"; there
//     is no equivalent question for a trap, which happened once and is over. What an
//     event stream does have is a rate, so an event rule's condition is a count inside
//     a window: "five of these in ten minutes". That count is the value, the
//     occurrence target is the threshold, and the comparison is >= -- which is why an
//     event rule is stored in the same table, in the same columns, as a metric rule.
//     It is not a different kind of rule wearing the same clothes; it is the same
//     comparison over a different series.
//
//  2. An event never says it is over. A metric alert resolves because a later sample
//     says the condition is false. Nothing arrives to say a linkDown has stopped being
//     true -- the absence of a trap is not a linkUp. So clearing has to be chosen
//     rather than assumed, and the three honest choices are named in ClearMode. The
//     default, ClearWindow, resolves when the window empties, which is an expiry and
//     not a recovery; the product says so in those words rather than printing
//     "resolved" as though somebody fixed something.
//
//  3. A device can lie about who it is. A metric sample is attributed by the
//     collector, which chose the address it polled. An event is attributed from the
//     datagram's source address, and the hostname inside the message is a claim.
//     Event rules therefore scope on inventory, like every other rule, and never on
//     the hostname an event asserted.

// RuleKind distinguishes what a rule evaluates. It is a separate field from
// TargetKind, which says what the rule is evaluated *against* -- an event rule still
// targets a device or an interface.
type RuleKind string

const (
	// RuleMetric is a threshold or state condition over collected metrics.
	RuleMetric RuleKind = "metric"
	// RuleEvent is an occurrence count over received syslog messages and traps.
	RuleEvent RuleKind = "event"
)

// Valid reports whether k is a kind this build evaluates.
func (k RuleKind) Valid() bool { return k == RuleMetric || k == RuleEvent }

// MetricEventCount is the synthetic metric name carried by an alert an event rule
// raised. It is a real measurement -- how many matching events arrived inside the
// rule's window -- and it is named rather than left blank so that an alert's metric
// column always says what the number next to it means.
const MetricEventCount = "event.count"

// ClearMode says how an alert raised by an event rule is allowed to end.
type ClearMode string

const (
	// ClearWindow resolves the alert once the window no longer holds enough matching
	// events. This is an expiry: it means the noise stopped, not that the fault was
	// fixed, and the product labels it that way.
	ClearWindow ClearMode = "window"
	// ClearMatch resolves the alert when a clearing event arrives -- linkUp after
	// linkDown, an adjacency coming back up. This is the only mode that resolves on
	// evidence, so it is the right one wherever the equipment sends a paired event.
	ClearMatch ClearMode = "match"
	// ClearManual never resolves the alert automatically. It is correct for events
	// that report something irreversible: a configuration was written, a device
	// rebooted, somebody authenticated and failed. Nothing will arrive to say that is
	// no longer the case, and auto-resolving it would quietly close a record a human
	// has not looked at.
	ClearManual ClearMode = "manual"
)

// Valid reports whether m is a clearing mode this build implements.
func (m ClearMode) Valid() bool {
	return m == ClearWindow || m == ClearMatch || m == ClearManual
}

// Describe renders the mode as the sentence the UI shows beside it.
func (m ClearMode) Describe() string {
	switch m {
	case ClearWindow:
		return "Closes when the matching events stop arriving. That is the noise " +
			"stopping, not the fault being fixed."
	case ClearMatch:
		return "Closes when a clearing event arrives. The only mode that closes on " +
			"evidence rather than on silence."
	case ClearManual:
		return "Stays open until a person closes it. Correct when nothing will ever " +
			"arrive to say the condition has ended."
	}
	return ""
}

// EventMatch selects events. Fields are ANDed; values inside one field are ORed. An
// empty field places no restriction.
type EventMatch struct {
	// Kinds restricts to syslog or trap. Empty means both.
	Kinds []EventKind `json:"kinds,omitempty"`

	// MinSeverityNum matches events at or worse than this point on the syslog scale.
	// The scale runs backwards -- 0 is emergency and 7 is debug -- so "at or worse
	// than error" is severity_num <= 3. It is a pointer because 0 is a meaningful
	// value and the zero value of an int would silently mean "emergency only".
	MinSeverityNum *int `json:"min_severity_num,omitempty"`

	// Facilities matches syslog facility numbers. A trap has facility -1 and matches
	// nothing here, which is deliberate: a facility filter is a syslog filter.
	Facilities []int `json:"facilities,omitempty"`

	// TrapOIDs matches the notification OID exactly, or by prefix when the entry ends
	// in ".*" -- "1.3.6.1.4.1.9.*" for every Cisco enterprise notification. An OID is
	// validated to digits and dots, which is also what makes it safe to put in a LIKE
	// pattern: there is no wildcard character left for it to smuggle.
	TrapOIDs []string `json:"trap_oids,omitempty"`

	// AppNames matches the RFC 5424 APP-NAME, or the tag an RFC 3164 message carried.
	// Cisco mnemonics live in the message, not the tag, so they belong in Pattern.
	AppNames []string `json:"app_names,omitempty"`

	// Pattern is a PostgreSQL regular expression applied to the message text. It is
	// matched in the database rather than in Go because the alternative is reading
	// every event in the window across the wire to discard most of them.
	//
	// Its first capture group, if it has one, becomes the alert's grouping key. That
	// is how "GigabitEthernet0/1 flapped six times" is one alert and the port next to
	// it is another, from a message format the product has never seen before.
	Pattern string `json:"pattern,omitempty"`
}

// Empty reports whether the match places no restriction at all.
func (m EventMatch) Empty() bool {
	return len(m.Kinds) == 0 && m.MinSeverityNum == nil && len(m.Facilities) == 0 &&
		len(m.TrapOIDs) == 0 && len(m.AppNames) == 0 && strings.TrimSpace(m.Pattern) == ""
}

// Narrowed reports whether the match says anything beyond which transport delivered
// the event. "Every trap" and "every syslog message" are not rules; they are the
// event stream with a severity stapled to it, and a rule like that fires on the first
// datagram the product ever receives and then never stops.
func (m EventMatch) Narrowed() bool {
	return m.MinSeverityNum != nil || len(m.Facilities) > 0 || len(m.TrapOIDs) > 0 ||
		len(m.AppNames) > 0 || strings.TrimSpace(m.Pattern) != ""
}

// oidPattern is the only shape a trap OID selector may take. Restricting it to digits
// and dots is a safety property, not tidiness: the value reaches a LIKE pattern, and
// a string with no %, _ or backslash in it cannot widen one.
var oidPattern = regexp.MustCompile(`^[0-9]+(\.[0-9]+)*(\.\*)?$`)

// MaxEventPatternLen bounds a message pattern. A regular expression is evaluated once
// per row in the window, so an unbounded one is a way to spend the database's time.
const MaxEventPatternLen = 500

// Validate checks a match is coherent and safe to compile into SQL.
func (m EventMatch) Validate(field string) error {
	for _, k := range m.Kinds {
		if !k.Valid() {
			return fmt.Errorf("%s: %q is not an event kind", field, k)
		}
	}
	if m.MinSeverityNum != nil {
		if n := *m.MinSeverityNum; n < 0 || n > 7 {
			return fmt.Errorf("%s: syslog severity must be 0 (emergency) to 7 (debug)", field)
		}
	}
	for _, f := range m.Facilities {
		if f < 0 || f > 23 {
			return fmt.Errorf("%s: syslog facility must be 0 to 23", field)
		}
	}
	for _, oid := range m.TrapOIDs {
		if !oidPattern.MatchString(oid) {
			return fmt.Errorf(
				"%s: %q is not an OID -- use digits and dots, optionally ending in .* "+
					"to match a subtree", field, oid)
		}
	}
	for _, a := range m.AppNames {
		if strings.TrimSpace(a) == "" {
			return fmt.Errorf("%s: an empty app name matches nothing", field)
		}
	}
	if p := strings.TrimSpace(m.Pattern); p != "" {
		if len(p) > MaxEventPatternLen {
			return fmt.Errorf("%s: pattern is longer than %d characters",
				field, MaxEventPatternLen)
		}
		// Go's regexp is not PostgreSQL's, so this catches obvious syntax errors
		// early and cheaply. It is not the authority: the store validates the pattern
		// in the real engine before a rule is saved, because a pattern Go accepts and
		// PostgreSQL rejects would otherwise fail at evaluation time, inside the
		// alerting loop, where nobody is looking.
		if _, err := regexp.Compile(p); err != nil {
			return fmt.Errorf("%s: %v", field, err)
		}
	}
	return nil
}

// Normalise trims and deduplicates, so that two matches written differently are
// stored identically and compare equal.
func (m EventMatch) Normalise() EventMatch {
	out := EventMatch{MinSeverityNum: m.MinSeverityNum, Pattern: strings.TrimSpace(m.Pattern)}

	seenKind := map[EventKind]bool{}
	for _, k := range m.Kinds {
		if !seenKind[k] {
			seenKind[k] = true
			out.Kinds = append(out.Kinds, k)
		}
	}
	sort.Slice(out.Kinds, func(i, j int) bool { return out.Kinds[i] < out.Kinds[j] })

	seenFac := map[int]bool{}
	for _, f := range m.Facilities {
		if !seenFac[f] {
			seenFac[f] = true
			out.Facilities = append(out.Facilities, f)
		}
	}
	sort.Ints(out.Facilities)

	seenOID := map[string]bool{}
	for _, o := range m.TrapOIDs {
		o = strings.TrimSpace(strings.TrimPrefix(o, "."))
		if o != "" && !seenOID[o] {
			seenOID[o] = true
			out.TrapOIDs = append(out.TrapOIDs, o)
		}
	}
	sort.Strings(out.TrapOIDs)

	seenApp := map[string]bool{}
	for _, a := range m.AppNames {
		a = strings.TrimSpace(a)
		if a != "" && !seenApp[a] {
			seenApp[a] = true
			out.AppNames = append(out.AppNames, a)
		}
	}
	sort.Strings(out.AppNames)

	return out
}

// Describe renders the match as one line of English, for the rule table and the
// alert's own summary. A rule nobody can read is a rule nobody audits.
func (m EventMatch) Describe() string {
	var parts []string

	if len(m.Kinds) == 1 {
		switch m.Kinds[0] {
		case EventSyslog:
			parts = append(parts, "syslog")
		case EventTrap:
			parts = append(parts, "traps")
		}
	}
	if len(m.TrapOIDs) > 0 {
		named := make([]string, 0, len(m.TrapOIDs))
		for _, oid := range m.TrapOIDs {
			if n := TrapName(strings.TrimSuffix(oid, ".*")); n != "" {
				named = append(named, n)
				continue
			}
			named = append(named, oid)
		}
		parts = append(parts, strings.Join(named, " or "))
	}
	if m.MinSeverityNum != nil {
		parts = append(parts, SyslogSeverityName(*m.MinSeverityNum)+" or worse")
	}
	if len(m.Facilities) > 0 {
		names := make([]string, 0, len(m.Facilities))
		for _, f := range m.Facilities {
			names = append(names, SyslogFacilityName(f))
		}
		parts = append(parts, "facility "+strings.Join(names, " or "))
	}
	if len(m.AppNames) > 0 {
		parts = append(parts, "from "+strings.Join(m.AppNames, " or "))
	}
	if m.Pattern != "" {
		parts = append(parts, "matching /"+m.Pattern+"/")
	}

	if len(parts) == 0 {
		return "every event"
	}
	return strings.Join(parts, ", ")
}

// MaxEventWindow bounds a rule's counting window. A day is already far longer than
// any useful one, and a rule counting over a month is one somebody mistyped -- it
// would also scan a month of partitions every evaluation cycle.
const MaxEventWindow = 24 * time.Hour

// MinEventWindow keeps the window above the alerting interval. A window shorter than
// one cycle can hold events that the next cycle has already forgotten, so a rule
// written that way fires or not depending on scheduling jitter.
const MinEventWindow = time.Minute

// MaxEventOccurrences bounds the occurrence target. Past this, per-sender flood
// control has already discarded the events the rule is waiting for, so the rule can
// never fire and looks healthy while doing it.
const MaxEventOccurrences = 10000

// EventSpec is the event half of a rule: what to match, how many, how long, and how
// it is allowed to end. The occurrence target is not here -- it lives in the rule's
// Threshold, because it is the threshold.
type EventSpec struct {
	Match EventMatch `json:"match"`

	// Window is the span the occurrences are counted over.
	Window time.Duration `json:"window"`

	// Clear says how the alert ends. See ClearMode.
	Clear ClearMode `json:"clear"`

	// ClearMatch selects the clearing event, when Clear is ClearMatch. It is scoped
	// to the same target as the alert, so a linkUp on one port does not close the
	// alert for another.
	ClearMatch *EventMatch `json:"clear_match,omitempty"`
}

// Validate checks the spec, given the occurrence target it will be evaluated with.
func (s EventSpec) Validate(occurrences int) error {
	if err := s.Match.Validate("match"); err != nil {
		return err
	}
	if s.Match.Empty() {
		return errors.New("an event rule needs something to match; an empty match " +
			"selects every event the product receives")
	}
	if !s.Match.Narrowed() {
		return errors.New("match on more than the transport: a rule that selects " +
			"every trap, or every syslog message, fires on the first one that arrives")
	}
	if !s.Clear.Valid() {
		return errors.New(`clear must be one of "window", "match" or "manual"`)
	}
	if s.Clear == ClearMatch {
		if s.ClearMatch == nil || s.ClearMatch.Empty() {
			return errors.New(`clear "match" needs a clearing event to match; ` +
				"without one the alert would never close")
		}
		if err := s.ClearMatch.Validate("clear_match"); err != nil {
			return err
		}
	} else if s.ClearMatch != nil && !s.ClearMatch.Empty() {
		return errors.New(`a clearing match only applies when clear is "match"`)
	}
	if s.Window < MinEventWindow {
		return fmt.Errorf("window must be at least %s; a shorter one can hold events "+
			"that the next evaluation has already dropped out of it", MinEventWindow)
	}
	if s.Window > MaxEventWindow {
		return fmt.Errorf("window cannot exceed %s", MaxEventWindow)
	}
	if occurrences < 1 {
		return errors.New("occurrences must be at least 1")
	}
	if occurrences > MaxEventOccurrences {
		return fmt.Errorf("occurrences cannot exceed %d", MaxEventOccurrences)
	}
	return nil
}

// Normalise returns the spec in stored form.
func (s EventSpec) Normalise() EventSpec {
	out := EventSpec{Match: s.Match.Normalise(), Window: s.Window, Clear: s.Clear}
	if s.Clear == ClearMatch && s.ClearMatch != nil {
		cm := s.ClearMatch.Normalise()
		out.ClearMatch = &cm
	}
	if out.Clear == "" {
		out.Clear = ClearWindow
	}
	return out
}

// GroupsByInterface reports whether this rule raises one alert per interface rather
// than one per device.
func (r AlertRule) GroupsByInterface() bool {
	return r.TargetKind == TargetInterface
}

// Occurrences is the rule's occurrence target, read from the threshold it is stored
// in. A count is a whole number, and a rule saying "fire at 2.5 occurrences" would be
// a rule whose behaviour nobody could predict, so it is truncated here rather than
// compared as a float.
func (r AlertRule) Occurrences() int {
	if r.Threshold < 1 {
		return 1
	}
	if r.Threshold > MaxEventOccurrences {
		return MaxEventOccurrences
	}
	return int(r.Threshold)
}

// EventRuleSummary renders what the rule does, for the rule table and for the
// description of an alert it raised.
func (r AlertRule) EventRuleSummary() string {
	if r.Kind != RuleEvent || r.Event == nil {
		return ""
	}
	occ := r.Occurrences()
	subject := r.Event.Match.Describe()

	var b strings.Builder
	if occ == 1 {
		b.WriteString("Any " + subject)
	} else {
		b.WriteString(strconv.Itoa(occ) + " × " + subject)
		b.WriteString(" within " + CompactDuration(r.Event.Window))
	}
	if r.TargetKind == TargetInterface {
		b.WriteString(", per interface")
	} else {
		b.WriteString(", per device")
	}
	return b.String()
}

// CompactDuration renders a duration the way an operator writes one.
func CompactDuration(d time.Duration) string {
	switch {
	case d <= 0:
		return "0s"
	case d%time.Hour == 0:
		return strconv.Itoa(int(d/time.Hour)) + "h"
	case d%time.Minute == 0:
		return strconv.Itoa(int(d/time.Minute)) + "m"
	default:
		return strconv.Itoa(int(d/time.Second)) + "s"
	}
}

// EventGroup is one grouping key's worth of matching events inside a rule's window:
// the unit an event rule turns into a single alert.
type EventGroup struct {
	DeviceID int64
	// IfID is set when the rule groups by interface and the key resolved to an
	// interface this product has in inventory.
	IfID *int64
	// Key is the raw grouping key the events carried -- an ifIndex, or the first
	// capture group of the pattern. Empty for a device-level rule.
	Key string

	Count int
	// First and Last bound the occurrences inside the window.
	First time.Time
	Last  time.Time

	// SampleID and SampleText are one representative event, so the alert can quote
	// what it fired on instead of only counting it.
	SampleID   int64
	SampleText string
}
