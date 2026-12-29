// Package syslogd receives and parses syslog messages.
//
// Three formats arrive on port 514 in practice, and a receiver that handles only the
// standardised ones handles almost nothing:
//
//   - RFC 5424, the current standard. Self-describing, with a real timestamp.
//   - RFC 3164, the "BSD" format the standard replaced in 2009 and which remains the
//     default on most network equipment. Its timestamp has no year and no timezone.
//   - The Cisco IOS variant, which is RFC 3164 with a sequence number, a sub-second
//     timestamp, a timezone name, and the facility-severity-mnemonic triple that
//     operators actually grep for. It is not any RFC and it is probably the single
//     most common thing on the wire in an enterprise network.
//
// The parser's contract with the rest of the pipeline is that a datagram it cannot
// understand is still an event. ErrMalformed carries the bytes back so the caller can
// store them as a message with no structure rather than drop them; a monitoring
// product that discards what it cannot parse is lying about a quiet network.
package syslogd

import (
	"bytes"
	"errors"
	"strconv"
	"strings"
	"time"
)

// ErrMalformed means the datagram had no usable syslog header. The caller is expected
// to store the payload anyway, not to discard it.
var ErrMalformed = errors.New("syslogd: no usable syslog header")

// Format records which of the three shapes a message was read as, so an operator
// debugging an integration can see what the receiver decided.
type Format string

const (
	FormatRFC5424 Format = "rfc5424"
	FormatRFC3164 Format = "rfc3164"
	FormatCisco   Format = "cisco"
	FormatRaw     Format = "raw"
)

// Message is a parsed syslog message.
type Message struct {
	Format Format

	// Priority is the raw PRI value; Facility and Severity are its two halves.
	Priority int
	Facility int
	Severity int

	// Timestamp is the sender's claim, with a year filled in from the receive time
	// when the format carried none. HasYear says whether the year was stated or
	// inferred, which decides whether model.EventClock is allowed to roll it back.
	Timestamp time.Time
	HasYear   bool
	// HasTimezone says whether the sender stated an offset. When false the timestamp
	// was read as UTC, which is a guess: a device in UTC+5:30 with a correct clock
	// and no stated zone is indistinguishable from one in UTC that is five and a half
	// hours fast. The skew this produces is reported rather than hidden, because the
	// fix is to configure the devices to send RFC 5424 or to state a zone, and an
	// operator cannot make that fix if the product quietly papers over it.
	HasTimezone bool
	// ClockUnsynced is set when the sender itself said its clock is not authoritative.
	// Cisco marks this with a leading '*' on the timestamp, which is a far better
	// signal than anything we could infer, because it comes from the device's own
	// view of whether NTP is working.
	ClockUnsynced bool

	Hostname string
	AppName  string
	ProcID   string
	MsgID    string

	// StructuredData is RFC 5424's SD element, kept verbatim. It is not parsed into
	// fields here: the useful ones are vendor-specific, and a half-parse that drops
	// the rest is worse than the text.
	StructuredData string

	Message string
}

// Parse reads one datagram.
//
// now is the receive time, used only to infer the year for the formats that omit it.
// It is passed in rather than read from the clock so the parse is deterministic and
// testable, including across a year boundary.
func Parse(b []byte, now time.Time) (Message, error) {
	// Trim the trailing newline a TCP framing or a chatty sender leaves behind, and
	// any NUL padding: some agents pad datagrams to a fixed size.
	b = bytes.TrimRight(b, "\x00\r\n ")
	if len(b) == 0 {
		return Message{Format: FormatRaw}, ErrMalformed
	}

	pri, rest, ok := parsePriority(b)
	if !ok {
		// No <PRI>. Legal nowhere, common anyway -- notably from devices relaying
		// through a host that strips it. Keep the text, admit we know nothing else.
		return Message{
			Format:   FormatRaw,
			Priority: -1,
			Facility: -1,
			Severity: defaultSeverity,
			Message:  string(b),
		}, ErrMalformed
	}

	m := Message{
		Priority: pri,
		Facility: pri / 8,
		Severity: pri % 8,
	}

	// RFC 5424 announces itself with a version digit immediately after the PRI.
	// Version 1 is the only one defined; a different digit is not something to guess
	// at, so it falls through to the 3164 path.
	if len(rest) > 1 && rest[0] == '1' && rest[1] == ' ' {
		if parse5424(rest[2:], &m) {
			m.Format = FormatRFC5424
			return m, nil
		}
	}

	if parse3164(rest, now, &m) {
		return m, nil
	}

	// A valid PRI and nothing else recognisable. Still worth keeping: the severity
	// and facility are real, and they are most of what a filter needs.
	m.Format = FormatRaw
	m.Message = string(rest)
	return m, nil
}

// defaultSeverity is what a message with no stated severity is given. Notice, not
// info: a sender that cannot form a header is itself mildly interesting, and notice
// is the lowest severity that survives the default "notice and worse" filters.
const defaultSeverity = 5

// parsePriority reads "<N>" from the front.
func parsePriority(b []byte) (int, []byte, bool) {
	if len(b) < 3 || b[0] != '<' {
		return 0, b, false
	}
	end := bytes.IndexByte(b, '>')
	// A PRI is at most three digits. Scanning further would let a '>' arbitrarily
	// deep in the message text be read as the end of a header.
	if end < 2 || end > 4 {
		return 0, b, false
	}
	n, err := strconv.Atoi(string(b[1:end]))
	if err != nil {
		return 0, b, false
	}
	// RFC 5424 §6.2.1: PRI is below 192. Above that the facility would exceed 23,
	// which no facility is, so this is not a priority -- it is a '<' that happens to
	// be followed by digits.
	if n < 0 || n > 191 {
		return 0, b, false
	}
	return n, b[end+1:], true
}

// parse5424 reads the standard format's fixed field order.
//
// Returns false rather than a partial parse: the fields are positional, so a message
// that runs out of them part-way has not been understood, and guessing which field
// the remainder was would put hostnames in app-name columns.
func parse5424(b []byte, m *Message) bool {
	fields := make([][]byte, 0, 6)
	rest := b
	// TIMESTAMP HOSTNAME APP-NAME PROCID MSGID, then structured data and the message.
	for i := 0; i < 5; i++ {
		sp := bytes.IndexByte(rest, ' ')
		if sp < 0 {
			return false
		}
		fields = append(fields, rest[:sp])
		rest = rest[sp+1:]
	}

	if ts := string(fields[0]); ts != "-" {
		// RFC 5424 §6.2.3 is RFC 3339 with optional fractional seconds. Both layouts
		// are tried because time.Parse will not accept a fraction the layout omits.
		t, err := time.Parse(time.RFC3339Nano, ts)
		if err != nil {
			if t, err = time.Parse(time.RFC3339, ts); err != nil {
				return false
			}
		}
		m.Timestamp = t
		m.HasYear = true
		m.HasTimezone = true
	}

	m.Hostname = nilable(fields[1])
	m.AppName = nilable(fields[2])
	m.ProcID = nilable(fields[3])
	m.MsgID = nilable(fields[4])

	// Structured data: '-' or one or more [SD-ID key="value"] elements. Escapes
	// inside a param value may contain ']', so the scan tracks quoting rather than
	// looking for the first ']'.
	if len(rest) > 0 && rest[0] == '-' {
		rest = bytes.TrimPrefix(rest[1:], []byte(" "))
	} else if len(rest) > 0 && rest[0] == '[' {
		end := endOfStructuredData(rest)
		if end < 0 {
			return false
		}
		m.StructuredData = string(rest[:end])
		rest = bytes.TrimPrefix(rest[end:], []byte(" "))
	}

	// RFC 5424 §6.4 permits a UTF-8 BOM before the message. It is not part of the
	// text and shows up as a stray glyph wherever the message is displayed.
	rest = bytes.TrimPrefix(rest, []byte{0xEF, 0xBB, 0xBF})
	m.Message = string(rest)
	return true
}

// endOfStructuredData returns the index just past the last SD element.
func endOfStructuredData(b []byte) int {
	i := 0
	for i < len(b) && b[i] == '[' {
		inQuote := false
		j := i + 1
		for ; j < len(b); j++ {
			switch b[j] {
			case '\\':
				// RFC 5424 §6.3.3 escapes '"', '\' and ']' inside a param value.
				j++
			case '"':
				inQuote = !inQuote
			case ']':
				if !inQuote {
					j++
					goto done
				}
			}
		}
		return -1
	done:
		i = j
	}
	if i == 0 {
		return -1
	}
	return i
}

// nilable converts RFC 5424's NILVALUE to an empty string.
func nilable(b []byte) string {
	if len(b) == 1 && b[0] == '-' {
		return ""
	}
	return string(b)
}

// parse3164 reads the BSD format and the Cisco variant, which share a shape.
//
// The Cisco form is RFC 3164 with up to three extra things in front of the timestamp:
// a sequence number ("123: "), a hostname, and a '*' or '.' marking the clock as
// unsynchronised. They are optional and independently present depending on the
// platform and the `service sequence-numbers` / `service timestamps` configuration,
// so each is stripped if it is there rather than being required.
func parse3164(b []byte, now time.Time, m *Message) bool {
	s := bytes.TrimLeft(b, " ")

	// A leading sequence number, as `service sequence-numbers` produces: digits then
	// ':' then a space. Guarded by the colon so a bare numeric hostname is not eaten.
	if i := bytes.IndexByte(s, ':'); i > 0 && i <= 10 && allDigits(s[:i]) {
		if i+1 < len(s) && s[i+1] == ' ' {
			s = bytes.TrimLeft(s[i+1:], " ")
		}
	}

	// '*' means the clock is not NTP-synchronised; '.' means it is synchronised but
	// the configured timezone is not UTC. Both are Cisco's own admission about the
	// timestamp that follows, which is better evidence than anything inferred.
	cisco := false
	if len(s) > 0 && (s[0] == '*' || s[0] == '.') {
		m.ClockUnsynced = s[0] == '*'
		cisco = true
		s = s[1:]
	}

	ts, rest, hasTZ, ok := parseBSDTimestamp(s, now)
	if !ok {
		return false
	}
	m.Timestamp = ts
	m.HasYear = false
	m.HasTimezone = hasTZ
	if cisco {
		m.Format = FormatCisco
	} else {
		m.Format = FormatRFC3164
	}

	rest = bytes.TrimLeft(rest, " ")

	// Cisco puts a ':' after the timestamp and no hostname; BSD puts a hostname and
	// no colon. The colon is the discriminator, and it has to be checked before the
	// hostname is read or "%LINK-3-UPDOWN" becomes the hostname.
	if len(rest) > 0 && rest[0] == ':' {
		m.Format = FormatCisco
		rest = bytes.TrimLeft(rest[1:], " ")
	} else if sp := bytes.IndexByte(rest, ' '); sp > 0 {
		host := rest[:sp]
		// A hostname has no ':' in it. If this token does, it is already the tag --
		// which happens on senders that omit the hostname entirely.
		if !bytes.ContainsAny(host, ":%") {
			m.Hostname = string(host)
			rest = bytes.TrimLeft(rest[sp+1:], " ")
		}
	}

	// Some platforms repeat the hostname and then the timestamp again, or put the
	// hostname after the sequence number and before a second ':'; after the colon
	// handling above there can be one more timestamp-and-colon to skip.
	if ts2, rest2, _, ok := parseBSDTimestamp(bytes.TrimLeft(rest, "*. "), now); ok {
		r2 := bytes.TrimLeft(rest2, " ")
		if len(r2) > 0 && r2[0] == ':' {
			m.Timestamp = ts2
			m.Format = FormatCisco
			rest = bytes.TrimLeft(r2[1:], " ")
		}
	}

	// The tag. RFC 3164 §4.1.3 ends it at the first non-alphanumeric; in practice it
	// ends at ':' or '[', and Cisco's "%FACILITY-SEV-MNEMONIC" contains '-' and '%'
	// and is the most useful tag of the three.
	m.AppName, m.ProcID, m.Message = splitTag(rest)
	return true
}

// splitTag separates "tag[pid]: message" into its parts.
func splitTag(b []byte) (tag, procID, msg string) {
	colon := bytes.IndexByte(b, ':')
	if colon < 0 || colon > 64 {
		// No tag, or something far too long to be one. The whole remainder is the
		// message; inventing a tag from the first word would be guessing.
		return "", "", string(b)
	}
	t := b[:colon]
	if bytes.ContainsAny(t, " \t\"'{}=<>") || bytes.HasPrefix(b[colon+1:], []byte("//")) {
		// The start of a sentence, of JSON, or of an address. Cutting there would part a
		// setting from its value -- "New password" from what it is -- and whoever reads the
		// value alone has no way to know.
		return "", "", string(b)
	}
	rest := bytes.TrimLeft(b[colon+1:], " ")

	if open := bytes.IndexByte(t, '['); open >= 0 && bytes.HasSuffix(t, []byte("]")) {
		procID = string(t[open+1 : len(t)-1])
		t = t[:open]
	}
	return string(bytes.TrimSpace(t)), procID, string(rest)
}

// bsdLayouts are the timestamp shapes seen in the wild, longest first so that a
// fractional-second stamp is not matched by the layout that stops at the second.
//
// Note "Jan _2" (space-padded day) is the RFC 3164 form, and "Jan 2" (unpadded) is
// what several implementations actually send. time.Parse treats _2 as accepting both,
// but the explicit two-digit form is needed for senders that zero-pad.
var bsdLayouts = []string{
	"Jan _2 15:04:05.000",
	"Jan _2 15:04:05.00",
	"Jan _2 15:04:05.0",
	"Jan _2 15:04:05",
	"Jan 02 15:04:05.000",
	"Jan 02 15:04:05",
}

// parseBSDTimestamp reads a yearless timestamp and fills the year in from now.
func parseBSDTimestamp(b []byte, now time.Time) (t time.Time, rest []byte, hasTZ bool, ok bool) {
	// "Mmm dd hh:mm:ss" is 15 bytes; the fractional and zone suffixes extend it.
	if len(b) < 15 {
		return time.Time{}, b, false, false
	}

	for _, layout := range bsdLayouts {
		n := len(layout)
		if len(b) < n {
			continue
		}
		parsed, err := time.Parse(layout, string(b[:n]))
		if err != nil {
			continue
		}

		remainder := b[n:]
		loc := time.UTC

		// Cisco appends a timezone name: "Jan  2 15:04:05.123 UTC: ...". A name is
		// not an offset -- "EST" means different things in different tzdata sets and
		// nothing at all on a machine without one -- so only the zero-offset names
		// are honoured. Anything else is left as UTC and reported as unzoned, which
		// shows up as skew the operator can act on.
		if zone, after, found := leadingZone(remainder); found {
			switch zone {
			case "UTC", "GMT", "Z":
				hasTZ = true
				remainder = after
			default:
				// Consume the token so it does not end up in the message, but do not
				// claim to know the offset.
				remainder = after
			}
		}

		// Fill in the year, then let model.EventClock decide whether it was the
		// wrong one -- that repair needs the receive time, which is the caller's.
		t = time.Date(now.Year(), parsed.Month(), parsed.Day(),
			parsed.Hour(), parsed.Minute(), parsed.Second(), parsed.Nanosecond(), loc)
		return t, remainder, hasTZ, true
	}
	return time.Time{}, b, false, false
}

// leadingZone reads an uppercase timezone abbreviation from the front of b.
func leadingZone(b []byte) (zone string, rest []byte, ok bool) {
	s := bytes.TrimLeft(b, " ")
	if len(s) == len(b) {
		// No space separated it, so whatever follows is not a zone token.
		return "", b, false
	}
	end := 0
	for end < len(s) && end < 6 && s[end] >= 'A' && s[end] <= 'Z' {
		end++
	}
	if end < 2 {
		return "", b, false
	}
	// A zone token is followed by the ':' Cisco puts there, or by a space.
	if end < len(s) && s[end] != ':' && s[end] != ' ' {
		return "", b, false
	}
	return string(s[:end]), s[end:], true
}

func allDigits(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	for _, c := range b {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// CiscoMnemonic splits a Cisco tag "%LINK-3-UPDOWN" into its parts.
//
// This is the identifier an operator greps for and the one a vendor's documentation
// is indexed by, so it is worth pulling out of the tag. The severity in the middle is
// Cisco's own and is on the same 0-7 scale as syslog, but it is not always equal to
// the PRI's severity -- the PRI is derived from it by the logging subsystem and can be
// overridden per-destination -- so it is returned rather than used to overwrite.
func CiscoMnemonic(tag string) (facility string, severity int, mnemonic string, ok bool) {
	if !strings.HasPrefix(tag, "%") {
		return "", -1, "", false
	}
	parts := strings.SplitN(strings.TrimPrefix(tag, "%"), "-", 3)
	if len(parts) != 3 {
		return "", -1, "", false
	}
	sev, err := strconv.Atoi(parts[1])
	if err != nil || sev < 0 || sev > 7 {
		return "", -1, "", false
	}
	return parts[0], sev, parts[2], true
}
