package model

import (
	"testing"
	"time"
)

func TestClockKeepsAPlausibleClaim(t *testing.T) {
	c := DefaultEventClock()
	received := time.Date(2026, time.June, 15, 12, 0, 30, 0, time.UTC)
	claimed := time.Date(2026, time.June, 15, 12, 0, 28, 0, time.UTC)

	at, skew, abandoned := c.Resolve(claimed, false, received)
	if abandoned {
		t.Fatal("a two-second skew is normal and must not discard the sender's time")
	}
	if !at.Equal(claimed) {
		t.Errorf("at = %s, want the claim %s", at, claimed)
	}
	if skew != 2 {
		t.Errorf("skew = %d, want 2", skew)
	}
}

func TestNewYearsEveMessageIsNotFiledAYearAhead(t *testing.T) {
	// The defect this exists to prevent: RFC 3164 carries no year, so the parser
	// fills in the receive year. A message sent at 23:59:58 on 31 December and
	// received four seconds later, at 00:00:02 on 1 January, gets next year's
	// stamp -- putting it eleven months and thirty days in the future, in a
	// partition that does not exist, where no "last hour" query will ever find it.
	c := DefaultEventClock()
	received := time.Date(2027, time.January, 1, 0, 0, 2, 0, time.UTC)
	claimed := time.Date(2027, time.December, 31, 23, 59, 58, 0, time.UTC) // year filled in wrong

	at, skew, abandoned := c.Resolve(claimed, false, received)
	if abandoned {
		t.Fatal("this claim is repairable, not unusable")
	}
	if at.Year() != 2026 {
		t.Errorf("year = %d, want 2026 -- the year should have rolled back", at.Year())
	}
	if !at.Equal(time.Date(2026, time.December, 31, 23, 59, 58, 0, time.UTC)) {
		t.Errorf("at = %s, want 2026-12-31T23:59:58Z", at)
	}
	if skew != 4 {
		t.Errorf("skew = %d, want 4 seconds", skew)
	}
}

func TestAStatedYearIsNeverRolledBack(t *testing.T) {
	// RFC 5424 states the year. If a device says 2027 and it is 2026, the device is
	// wrong -- and silently subtracting a year would turn a clock fault into clean
	// data, hiding the only evidence of it.
	c := DefaultEventClock()
	received := time.Date(2026, time.June, 15, 12, 0, 0, 0, time.UTC)
	claimed := time.Date(2026, time.December, 31, 23, 59, 58, 0, time.UTC)

	at, _, abandoned := c.Resolve(claimed, true, received)
	if at.Year() == 2025 {
		t.Fatal("a stated year was rolled back")
	}
	// Six months in the future exceeds MaxSkew, so the claim is abandoned rather
	// than honoured -- but by the skew rule, not the year rule.
	if !abandoned {
		t.Error("a claim six months ahead of receipt should be abandoned")
	}
	if !at.Equal(received) {
		t.Errorf("at = %s, want the receive time when the claim is abandoned", at)
	}
}

func TestAnAbsurdClaimIsAbandonedButItsSkewIsKept(t *testing.T) {
	c := DefaultEventClock()
	received := time.Date(2026, time.June, 15, 12, 0, 0, 0, time.UTC)
	claimed := time.Date(2001, time.January, 1, 0, 0, 0, 0, time.UTC)

	at, skew, abandoned := c.Resolve(claimed, true, received)
	if !abandoned {
		t.Fatal("a device claiming 2001 must not dictate the partition this lands in")
	}
	if !at.Equal(received) {
		t.Errorf("at = %s, want the receive time", at)
	}
	if skew <= 0 {
		t.Errorf("skew = %d, want the measured difference kept as the explanation", skew)
	}
}

func TestLatenessIsAcceptedAndEarlinessIsRepaired(t *testing.T) {
	// An event can genuinely arrive late -- a queued relay, a congested link -- but
	// it cannot genuinely happen after it arrives. The policy is asymmetric for that
	// reason, so check both directions at the same magnitude.
	c := DefaultEventClock()
	received := time.Date(2026, time.June, 15, 12, 0, 0, 0, time.UTC)

	late := received.Add(-30 * time.Minute)
	if at, _, abandoned := c.Resolve(late, true, received); abandoned || !at.Equal(late) {
		t.Errorf("a 30-minute-late event should be honoured, got at=%s abandoned=%v", at, abandoned)
	}

	early := received.Add(30 * time.Minute)
	if _, _, abandoned := c.Resolve(early, true, received); abandoned {
		t.Error("30 minutes ahead is within MaxSkew, so it is kept and reported as skew")
	}
}

func TestNoTimestampFallsBackToReceiptWithoutClaimingSkew(t *testing.T) {
	c := DefaultEventClock()
	received := time.Date(2026, time.June, 15, 12, 0, 0, 0, time.UTC)

	at, skew, abandoned := c.Resolve(time.Time{}, false, received)
	if !at.Equal(received) {
		t.Errorf("at = %s, want the receive time", at)
	}
	if skew != 0 {
		t.Errorf("skew = %d, want 0 -- there was no claim to differ from", skew)
	}
	if !abandoned {
		t.Error("abandoned should be true: the stored time is ours, not the sender's")
	}
}

func TestSyslogSeverityMapsOntoTheProductScale(t *testing.T) {
	cases := map[int]Severity{
		SyslogEmergency: SevCritical,
		SyslogAlert:     SevCritical,
		SyslogCritical:  SevCritical,
		SyslogError:     SevMajor,
		SyslogWarning:   SevWarning,
		SyslogNotice:    SevMinor,
		SyslogInfo:      SevInfo,
		SyslogDebug:     SevInfo,
	}
	for in, want := range cases {
		if got := SeverityOfSyslog(in); got != want {
			t.Errorf("SeverityOfSyslog(%d) = %q, want %q", in, got, want)
		}
	}
	// Every mapping must land on a severity that ranks, or sorting an event list
	// beside an alert list silently puts events last.
	for n := 0; n <= 7; n++ {
		if SeverityOfSyslog(n).Rank() == 0 {
			t.Errorf("severity %d maps to a rank-0 severity", n)
		}
	}
}

func TestTheSyslogScaleIsInverted(t *testing.T) {
	// Guard the thing most likely to be got backwards by a later change: on the
	// syslog scale a smaller number is worse, and on the product scale a larger
	// rank is worse.
	if SeverityOfSyslog(SyslogEmergency).Rank() <= SeverityOfSyslog(SyslogDebug).Rank() {
		t.Error("emergency (0) must map to a worse product severity than debug (7)")
	}
}

func TestFacilityAndSeverityNamesCoverTheirRanges(t *testing.T) {
	for n := 0; n <= 23; n++ {
		if SyslogFacilityName(n) == "unknown" {
			t.Errorf("facility %d has no name", n)
		}
	}
	for n := 0; n <= 7; n++ {
		if SyslogSeverityName(n) == "unknown" {
			t.Errorf("severity %d has no name", n)
		}
	}
	for _, n := range []int{-1, 24, 8, 999} {
		if n <= 7 && n >= 0 {
			continue
		}
		if SyslogFacilityName(n) != "unknown" && n > 23 {
			t.Errorf("facility %d should be unknown", n)
		}
	}
	if SyslogSeverityName(8) != "unknown" || SyslogSeverityName(-1) != "unknown" {
		t.Error("out-of-range severities must not index the name table")
	}
}

func TestKnownTrapsResolveAndUnknownOnesDoNot(t *testing.T) {
	if got := TrapName("1.3.6.1.6.3.1.1.5.3"); got != "linkDown" {
		t.Errorf("linkDown OID resolved to %q", got)
	}
	if got := TrapName("1.3.6.1.4.1.99999.1.2.3"); got != "" {
		t.Errorf("an unknown OID resolved to %q; it must stay numeric rather than be guessed", got)
	}
}

func TestTrapSeveritiesAreOnTheSyslogScale(t *testing.T) {
	for oid := range wellKnownTraps {
		s := TrapSeverity(oid)
		if s < 0 || s > 7 {
			t.Errorf("TrapSeverity(%s) = %d, outside the syslog scale", oid, s)
		}
	}
	// A link going down must be worse than it coming up, or an event list sorted by
	// severity buries the half that matters.
	if TrapSeverity("1.3.6.1.6.3.1.1.5.3") >= TrapSeverity("1.3.6.1.6.3.1.1.5.4") {
		t.Error("linkDown should carry a worse severity than linkUp")
	}
	// An unknown trap is visible but not urgent.
	if got := TrapSeverity("1.3.6.1.4.1.99999.1"); got != SyslogNotice {
		t.Errorf("unknown trap severity = %d, want notice (%d)", got, SyslogNotice)
	}
}

func TestEventSummaryNeverRendersATrapAsBlank(t *testing.T) {
	// A trap has no message text. Without a summary the event list shows empty cells
	// for exactly the events that were pushed because they mattered.
	e := Event{Kind: EventTrap, TrapOID: "1.3.6.1.6.3.1.1.5.3", TrapName: "linkDown",
		Varbinds: map[string]any{"1.3.6.1.2.1.2.2.1.1.3": 3}}
	if got := e.EventSummary(); got != "linkDown (1 varbinds)" {
		t.Errorf("summary = %q", got)
	}

	bare := Event{Kind: EventTrap, TrapOID: "1.3.6.1.4.1.1.2.3"}
	if got := bare.EventSummary(); got != "1.3.6.1.4.1.1.2.3" {
		t.Errorf("summary = %q, want the numeric OID", got)
	}

	empty := Event{Kind: EventTrap}
	if got := empty.EventSummary(); got == "" {
		t.Error("even a trap with no type at all must render something")
	}

	msg := Event{Kind: EventSyslog, Message: "link down"}
	if got := msg.EventSummary(); got != "link down" {
		t.Errorf("summary = %q", got)
	}
}

func TestEventKindValidity(t *testing.T) {
	if !EventSyslog.Valid() || !EventTrap.Valid() {
		t.Error("the two real kinds must validate")
	}
	if EventKind("netflow").Valid() {
		t.Error("an unimplemented kind must not validate")
	}
}

func TestUnresolvedOnlyCoversTheUnknownState(t *testing.T) {
	if !(EventSource{State: SourceUnknown}).Unresolved() {
		t.Error("unknown is the state that needs a decision")
	}
	// Ignored is a decision already taken; resolved needs none. Neither belongs in
	// a review queue, or the queue never empties.
	if (EventSource{State: SourceIgnored}).Unresolved() {
		t.Error("ignored is a decision, not a pending one")
	}
	if (EventSource{State: SourceResolved}).Unresolved() {
		t.Error("resolved needs no decision")
	}
}
