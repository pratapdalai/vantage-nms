package model

import (
	"net/netip"
	"sort"
	"strconv"
	"time"
)

// ---------------------------------------------------------------------------
// Events: the push side of ingestion
// ---------------------------------------------------------------------------
//
// Everything in the P1 slice was pulled. The collector decided when to look, so the
// fastest it could ever notice a fault was one poll interval, and anything that
// happened and resolved between two polls did not happen as far as the product was
// concerned. Syslog and traps are the other half: the device decides when to speak.
//
// That inverts two things the pull path could take for granted.
//
// The first is trust. A poll is a conversation we started with an address we hold in
// inventory, authenticated with a credential we stored. An event is an unsolicited
// UDP datagram from whoever sent it, carrying whatever source address they chose to
// put in it. Nothing here may treat an event's self-description as fact: not its
// claimed hostname, not its claimed timestamp, and not its claimed identity.
//
// The second is time. A polled sample is stamped by the collector at the moment it
// read the value, so its clock is our clock. An event carries the sender's idea of
// the time, and network devices are famous for having no idea of the time -- a switch
// that has lost NTP will cheerfully report a date years out, and RFC 3164 does not
// even carry a year or a timezone to be wrong about. So an event has two timestamps
// and the difference between them is kept, because an estate's clock skew is itself
// an operational finding and because silently rewriting the sender's claim would
// destroy the evidence that it was wrong.

// EventKind is the transport an event arrived on.
type EventKind string

const (
	EventSyslog EventKind = "syslog"
	EventTrap   EventKind = "trap"
)

// Valid reports whether k is a kind this build accepts.
func (k EventKind) Valid() bool { return k == EventSyslog || k == EventTrap }

// Syslog severities, as RFC 5424 §6.2.1 numbers them. Lower is worse, which is the
// opposite of this product's Severity.Rank, so the two are never compared directly --
// SeverityOfSyslog does the translation in one place.
const (
	SyslogEmergency = 0
	SyslogAlert     = 1
	SyslogCritical  = 2
	SyslogError     = 3
	SyslogWarning   = 4
	SyslogNotice    = 5
	SyslogInfo      = 6
	SyslogDebug     = 7
)

// syslogSeverityNames are the keywords RFC 5424 §6.2.1 gives each severity.
var syslogSeverityNames = [8]string{
	"emergency", "alert", "critical", "error", "warning", "notice", "info", "debug",
}

// SyslogSeverityName renders a numeric severity for a human.
func SyslogSeverityName(n int) string {
	if n < 0 || n > 7 {
		return "unknown"
	}
	return syslogSeverityNames[n]
}

// syslogFacilityNames are the facilities of RFC 5424 §6.2.1. Values 16-23 are the
// "local use" facilities, which in network equipment is where almost everything
// interesting actually arrives: Cisco defaults to local7, Juniper and Arista are
// commonly configured onto one of local0-local7 by the site's own convention. So the
// names below are the standard ones, and nothing in the product attaches meaning to a
// facility beyond letting an operator filter on it.
var syslogFacilityNames = [24]string{
	"kern", "user", "mail", "daemon", "auth", "syslog", "lpr", "news",
	"uucp", "cron", "authpriv", "ftp", "ntp", "audit", "alert", "clock",
	"local0", "local1", "local2", "local3", "local4", "local5", "local6", "local7",
}

// SyslogFacilityName renders a numeric facility for a human.
func SyslogFacilityName(n int) string {
	if n < 0 || n > 23 {
		return "unknown"
	}
	return syslogFacilityNames[n]
}

// SeverityOfSyslog maps a syslog severity onto the product's own scale.
//
// The mapping deliberately collapses the top three. RFC 5424 distinguishes emergency,
// alert and critical, but no network operating system agrees on which of them to use
// for the same class of event -- one vendor's "link down" is another's "emergency" --
// so treating them as distinct product severities would encode vendor habit as
// operational meaning. They all mean "a human should look now", which is what
// SevCritical means here.
//
// Debug maps to SevInfo rather than being dropped. A device left in debug is a
// configuration mistake that floods the collector, and it is far better that an
// operator can see and filter the flood than that the product hides it and the only
// symptom is a disk filling.
func SeverityOfSyslog(n int) Severity {
	switch n {
	case SyslogEmergency, SyslogAlert, SyslogCritical:
		return SevCritical
	case SyslogError:
		return SevMajor
	case SyslogWarning:
		return SevWarning
	case SyslogNotice:
		return SevMinor
	default:
		// Info, debug, and anything out of range. Out-of-range cannot happen from a
		// parsed PRI, which is masked to three bits, but a trap's synthesised severity
		// goes through here too.
		return SevInfo
	}
}

// MaxEventMessageBytes bounds a stored message.
//
// RFC 3164 §4.1 caps a datagram at 1024 bytes; RFC 5424 §6.1 sets no limit and
// requires receivers to accept at least 2048. Real equipment sends longer, especially
// when a stack trace or a full configuration diff ends up in a log line. The listener
// reads the whole datagram so the parse is not corrupted by a truncated tail, and the
// message is then clipped to this before storage, with the clipping recorded -- a
// message silently shortened reads as a device that stopped mid-sentence.
const MaxEventMessageBytes = 8192

// Event is one received syslog message or SNMP trap.
//
// It is an observation, not a judgement: nothing here says whether anyone should be
// woken up. Turning events into alerts is a separate decision made against rules, for
// the same reason thresholds are separate from samples -- the record of what the
// network said must survive a change of mind about what matters.
type Event struct {
	ID       int64 `json:"id"`
	TenantID int64 `json:"tenant_id"`

	// Time is the event's own timestamp: when the sender says it happened, after
	// the year and timezone repair described on EventClock. This is the axis the
	// table is partitioned on and the one a human reasons in.
	Time time.Time `json:"time"`
	// ReceivedAt is when this collector had the bytes. It is never the sender's
	// claim, so it is the timestamp to trust when the two disagree.
	ReceivedAt time.Time `json:"received_at"`
	// ClockSkewSec is ReceivedAt - Time in seconds. Non-zero is normal at the
	// second scale and a finding at the hour scale: it means an NTP problem on the
	// sender, and it means every correlation involving that device's events is
	// working from a lie.
	ClockSkewSec int `json:"clock_skew_sec"`

	Kind EventKind `json:"kind"`

	// SourceIP is the datagram's source address, which is the only identity claim
	// in an event that we observed rather than were told.
	SourceIP netip.Addr `json:"source_ip"`
	// DeviceID is the resolved sender, or nil when no device in inventory owns that
	// address. Unresolved events are kept, not dropped: see EventSourceState.
	DeviceID *int64 `json:"device_id,omitempty"`
	// Hostname is what the sender called itself. Advisory only -- it is unverified,
	// frequently a short name that collides across sites, and sometimes absent.
	Hostname string `json:"hostname,omitempty"`

	// Facility is the syslog facility 0-23, or -1 for a trap, which has none.
	Facility int `json:"facility"`
	// SeverityNum is the syslog severity 0-7. For a trap it is synthesised from the
	// trap's own meaning, so the two kinds can be filtered on one scale.
	SeverityNum int `json:"severity_num"`
	// Severity is SeverityNum mapped onto the product scale.
	Severity Severity `json:"severity"`

	// AppName is RFC 5424's APP-NAME, or the RFC 3164 TAG. On Cisco IOS this is
	// where the facility-and-mnemonic lives, e.g. "%LINK-3-UPDOWN".
	AppName string `json:"app_name,omitempty"`
	ProcID  string `json:"proc_id,omitempty"`
	// MsgID is RFC 5424's MSGID. For a trap it is the trap's OID.
	MsgID string `json:"msg_id,omitempty"`

	Message string `json:"message"`
	// Truncated records that Message was clipped at MaxEventMessageBytes.
	Truncated bool `json:"truncated,omitempty"`

	// TrapOID is the snmpTrapOID.0 varbind: what kind of trap this is.
	TrapOID string `json:"trap_oid,omitempty"`
	// TrapName is TrapOID resolved to a name when this build knows one. Unknown OIDs
	// keep their numeric form rather than being hidden.
	TrapName string `json:"trap_name,omitempty"`
	// Varbinds are the trap's bindings, OID to rendered value.
	Varbinds map[string]any `json:"varbinds,omitempty"`
}

// EventSourceState is what the ingest pipeline decided about a sender's identity.
//
// An event from an address no device in inventory claims is the awkward case, and
// both easy answers are wrong. Dropping it loses exactly the evidence an operator
// needs when a device is sending but not yet discovered -- the commonest cause is a
// device that was configured to log here before it was added to monitoring, which is
// the normal order of events at a new site. Creating a device for it is worse: it
// lets anyone who can reach the listener write rows into the inventory that
// everything else in the product trusts, which is the "unguarded crown jewel" failure
// (research/03-GAPS-AND-STRATEGY.md Gap 6).
//
// So the event is stored with no device, and the address is surfaced as a pending
// source for a human to either adopt or ignore.
type EventSourceState string

const (
	// SourceResolved means the address matched a device's management address or one
	// of its collected interface addresses.
	SourceResolved EventSourceState = "resolved"
	// SourceUnknown means nothing in inventory claims the address.
	SourceUnknown EventSourceState = "unknown"
	// SourceIgnored means an operator has seen the address and does not want it.
	// Events from it are counted and discarded rather than stored.
	SourceIgnored EventSourceState = "ignored"
)

// EventSource is an address that has sent events, with what is known about it.
type EventSource struct {
	TenantID int64            `json:"tenant_id"`
	SourceIP netip.Addr       `json:"source_ip"`
	State    EventSourceState `json:"state"`

	DeviceID *int64 `json:"device_id,omitempty"`
	Hostname string `json:"hostname,omitempty"`
	// ClaimedHostname is the name the sender used, which for an unknown source is
	// the main clue a human has about what it is.
	ClaimedHostname string `json:"claimed_hostname,omitempty"`

	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`

	// EventCount is how many events this source has contributed, and DroppedCount
	// how many were refused -- by the rate budget, or because the source is ignored.
	// Both are kept because "we are not receiving from X" and "we are throwing away
	// everything X sends" look identical from the event table alone.
	EventCount   int64 `json:"event_count"`
	DroppedCount int64 `json:"dropped_count"`
}

// Unresolved reports whether this source still needs a human decision.
func (s EventSource) Unresolved() bool { return s.State == SourceUnknown }

// EventClock repairs a sender's timestamp.
//
// RFC 3164 timestamps carry a month, day and wall-clock time: no year, no timezone,
// no sub-second. The year has to be inferred, and the obvious inference -- "the year
// it is now" -- produces a spectacular off-by-one every New Year's Eve, when a
// message sent at 23:59:58 on 31 December arrives and is filed eleven months and
// thirty days in the future. Partitioned by time, that lands it in a partition that
// may not exist, and an operator looking at the last hour never sees it.
//
// So: assume the current year, and if that puts the event implausibly far ahead of
// when we received it, try the year before. The asymmetry is deliberate. An event
// cannot genuinely happen after it arrives -- that direction is always a clock
// problem -- whereas an event genuinely arriving late is routine, so lateness is
// accepted and earliness is repaired.
type EventClock struct {
	// MaxFuture is how far ahead of ReceivedAt a claimed time may be before it is
	// treated as a clock error rather than a fact. A little slack absorbs ordinary
	// NTP jitter and the sub-second rounding of RFC 3164.
	MaxFuture time.Duration
	// MaxSkew bounds how far the claim may be from ReceivedAt in either direction
	// before the claim is abandoned entirely and ReceivedAt is used as the event
	// time. A device claiming 2001 is not worth honouring: filing its events eleven
	// hundred partitions ago hides them, and creating those partitions to hold them
	// is worse.
	MaxSkew time.Duration
}

// DefaultEventClock is the repair policy for the listeners.
func DefaultEventClock() EventClock {
	return EventClock{
		MaxFuture: 5 * time.Minute,
		MaxSkew:   48 * time.Hour,
	}
}

// Resolve returns the event time to store, the skew in seconds, and whether the
// sender's claim had to be abandoned.
//
// claimed is the sender's timestamp, or the zero time if it carried none; hasYear
// says whether the claim included a year at all, which is false for RFC 3164 and
// decides whether the year rollback is allowed.
func (c EventClock) Resolve(claimed time.Time, hasYear bool, receivedAt time.Time) (at time.Time, skewSec int, abandoned bool) {
	if claimed.IsZero() {
		// No timestamp at all. This is legal in RFC 3164 -- a message may be bare
		// content -- and common from embedded agents.
		return receivedAt, 0, true
	}

	if !hasYear && claimed.After(receivedAt.Add(c.MaxFuture)) {
		// The year we guessed is one too many: this is December's message read in
		// January. Only a yearless format earns this repair; a sender that stated
		// 2027 stated it, and is simply wrong.
		claimed = claimed.AddDate(-1, 0, 0)
	}

	skew := receivedAt.Sub(claimed)
	if skew > c.MaxSkew || skew < -c.MaxSkew {
		// Keep the measured skew on the event even though the claim is discarded:
		// it is the whole explanation for why the timestamp is not the sender's.
		return receivedAt, int(skew / time.Second), true
	}
	return claimed, int(skew / time.Second), false
}

// EventFilter narrows an event query.
type EventFilter struct {
	DeviceIDs []int64
	Kinds     []EventKind
	// MinSeverityNum keeps events at or worse than a syslog severity. Because the
	// syslog scale runs the other way, "at least error" is severity_num <= 3, which
	// is exactly the sort of inversion that is wrong in half the products that offer
	// it; the store does the comparison, callers state the intent.
	MinSeverityNum *int
	Facilities     []int
	// Search matches the message text and the app name.
	Search string
	// SourceIP filters on the datagram source, including unresolved senders.
	SourceIP   *netip.Addr
	Unresolved bool
	TrapOID    string

	Since  time.Time
	Until  time.Time
	Limit  int
	Offset int
}

// EventCountBucket is one point of an event histogram.
type EventCountBucket struct {
	Bucket time.Time `json:"bucket"`
	Count  int64     `json:"count"`
	// BySeverity counts within the bucket, keyed by the product severity, so a
	// quiet hour with one critical does not look like a quiet hour.
	BySeverity map[Severity]int64 `json:"by_severity,omitempty"`
}

// TrapName resolves a trap OID to a readable name where this build knows one.
//
// The list is short on purpose. A full MIB compiler is a Phase 3 concern, and the
// alternative to one is not "no names" but "names for the traps that carry
// operational meaning on the platforms this build supports". An OID that is not here
// keeps its numeric form: a wrong name is worse than a number, because a number
// prompts a lookup and a wrong name prompts a wrong conclusion.
func TrapName(oid string) string {
	if n, ok := wellKnownTraps[oid]; ok {
		return n
	}
	return ""
}

// wellKnownTraps covers RFC 3418's generic traps, the IF-MIB link transitions that
// every platform sends, and the BGP and OSPF neighbour transitions that are the
// events an operator actually wants pushed rather than polled.
var wellKnownTraps = map[string]string{
	"1.3.6.1.6.3.1.1.5.1": "coldStart",
	"1.3.6.1.6.3.1.1.5.2": "warmStart",
	"1.3.6.1.6.3.1.1.5.3": "linkDown",
	"1.3.6.1.6.3.1.1.5.4": "linkUp",
	"1.3.6.1.6.3.1.1.5.5": "authenticationFailure",
	"1.3.6.1.6.3.1.1.5.6": "egpNeighborLoss",

	"1.3.6.1.2.1.14.16.2.2":  "ospfNbrStateChange",
	"1.3.6.1.2.1.14.16.2.16": "ospfIfStateChange",

	"1.3.6.1.2.1.15.7.1": "bgpEstablished",
	"1.3.6.1.2.1.15.7.2": "bgpBackwardTransition",

	"1.3.6.1.4.1.9.9.43.2.0.1":  "ciscoConfigManEvent",
	"1.3.6.1.4.1.9.9.41.2.0.1":  "clogMessageGenerated",
	"1.3.6.1.4.1.9.9.187.0.1":   "cbgpFsmStateChange",
	"1.3.6.1.4.1.9.9.187.0.2":   "cbgpBackwardTransition",
	"1.3.6.1.4.1.2636.4.5.0.1":  "jnxCmCfgChange",
	"1.3.6.1.4.1.30065.3.1.0.1": "aristaConfigChange",

	"1.3.6.1.2.1.47.2.0.1": "entConfigChange",
	"1.3.6.1.6.3.1.1.5.0":  "snmpTraps",
}

// TrapInfo is one entry in the published catalog of notifications this build can name.
type TrapInfo struct {
	OID  string `json:"oid"`
	Name string `json:"name"`
	// Help says what the notification means, for an operator choosing one in a rule
	// editor who should not have to know the MIB.
	Help string `json:"help,omitempty"`
}

// trapHelp explains the notifications worth writing a rule against. Entries without
// one are still offered; they just have nothing useful to add beyond the name.
var trapHelp = map[string]string{
	"1.3.6.1.6.3.1.1.5.1":       "The device restarted and reinitialised itself. Polling sees this as an uptime that went backwards, minutes later; the device says so at once.",
	"1.3.6.1.6.3.1.1.5.2":       "The device restarted without reinitialising. Usually a process restart rather than a reboot.",
	"1.3.6.1.6.3.1.1.5.3":       "A link went down. Carries the ifIndex, so a rule can raise one alert per port.",
	"1.3.6.1.6.3.1.1.5.4":       "A link came back up. This is the clearing event for linkDown.",
	"1.3.6.1.6.3.1.1.5.5":       "An SNMP request arrived with a community or user the device rejected. Read backwards, a run of these is somebody scanning.",
	"1.3.6.1.2.1.15.7.1":        "A BGP session reached Established. This is the clearing event for a backward transition.",
	"1.3.6.1.2.1.15.7.2":        "A BGP session left Established. The adjacency is down.",
	"1.3.6.1.2.1.14.16.2.2":     "An OSPF neighbour changed state.",
	"1.3.6.1.4.1.9.9.43.2.0.1":  "A configuration was changed on a Cisco device.",
	"1.3.6.1.4.1.2636.4.5.0.1":  "A configuration was changed on a Junos device.",
	"1.3.6.1.4.1.30065.3.1.0.1": "A configuration was changed on an Arista device.",
	"1.3.6.1.2.1.47.2.0.1":      "The physical inventory changed: a module was inserted or removed.",
}

// TrapCatalog publishes the notifications this build can name, sorted by name.
//
// It is served rather than hard-coded in the UI for the same reason the metric catalog
// is: an operator writing "alert me on linkDown" should pick the notification by name.
// Asking them to type 1.3.6.1.6.3.1.1.5.3 from memory is asking them not to write the
// rule, and a mistyped OID produces a rule that matches nothing and looks healthy.
func TrapCatalog() []TrapInfo {
	out := make([]TrapInfo, 0, len(wellKnownTraps))
	for oid, name := range wellKnownTraps {
		out = append(out, TrapInfo{OID: oid, Name: name, Help: trapHelp[oid]})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// TrapSeverity is the syslog-scale severity given to a trap.
//
// A trap has no severity field. SNMP's position is that a trap is a notification and
// the manager decides what it is worth, which is correct and unhelpful: an operator
// filtering a mixed event stream needs one scale. So the few traps whose meaning is
// unambiguous are given one, and everything else arrives as notice -- visible, not
// urgent, and available to a rule that knows better.
//
// linkDown is error rather than critical deliberately. A single port going down is
// not an emergency in any estate with more than one port, and the product's answer to
// "is this link important" is dependency analysis, not a severity guess made at parse
// time by something that has not looked at the topology.
func TrapSeverity(oid string) int {
	switch oid {
	case "1.3.6.1.6.3.1.1.5.3", // linkDown
		"1.3.6.1.2.1.15.7.2",      // bgpBackwardTransition
		"1.3.6.1.4.1.9.9.187.0.2": // cbgpBackwardTransition
		return SyslogError
	case "1.3.6.1.6.3.1.1.5.1": // coldStart: it rebooted, and we did not ask it to
		return SyslogWarning
	case "1.3.6.1.6.3.1.1.5.5": // authenticationFailure
		return SyslogWarning
	case "1.3.6.1.6.3.1.1.5.4", // linkUp
		"1.3.6.1.6.3.1.1.5.2", // warmStart
		"1.3.6.1.2.1.15.7.1":  // bgpEstablished
		return SyslogNotice
	}
	return SyslogNotice
}

// EventSummary renders a one-line description for a list view.
//
// Traps have no message text, only varbinds, so without this an event list shows a
// column of empty cells for exactly the events that were pushed because they
// mattered.
func (e Event) EventSummary() string {
	if e.Message != "" {
		return e.Message
	}
	if e.Kind == EventTrap {
		name := e.TrapName
		if name == "" {
			name = e.TrapOID
		}
		if name == "" {
			return "trap with no type"
		}
		if n := len(e.Varbinds); n > 0 {
			return name + " (" + strconv.Itoa(n) + " varbinds)"
		}
		return name
	}
	return ""
}
