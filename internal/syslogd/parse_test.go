package syslogd

import (
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"
)

// now is the fixed receive time every test parses against, so year inference is
// deterministic. Mid-year, so neither boundary is accidentally exercised.
var now = time.Date(2026, time.June, 15, 12, 0, 0, 0, time.UTC)

func parse(t *testing.T, s string) Message {
	t.Helper()
	m, err := Parse([]byte(s), now)
	if err != nil {
		t.Fatalf("Parse(%q) returned %v, wanted a parse", s, err)
	}
	return m
}

func TestRFC5424IsParsedWhole(t *testing.T) {
	const line = `<34>1 2026-06-15T03:14:15.003Z core-sw-1 sshd 1234 ID47 - Failed password for root`
	m := parse(t, line)

	if m.Format != FormatRFC5424 {
		t.Errorf("format = %q, want rfc5424", m.Format)
	}
	if m.Facility != 4 || m.Severity != 2 {
		t.Errorf("facility/severity = %d/%d, want 4/2", m.Facility, m.Severity)
	}
	if got, want := m.Timestamp.UTC().Format(time.RFC3339Nano), "2026-06-15T03:14:15.003Z"; got != want {
		t.Errorf("timestamp = %s, want %s", got, want)
	}
	if !m.HasYear || !m.HasTimezone {
		t.Error("an RFC 5424 timestamp states both a year and a zone")
	}
	if m.Hostname != "core-sw-1" || m.AppName != "sshd" || m.ProcID != "1234" || m.MsgID != "ID47" {
		t.Errorf("header = %q/%q/%q/%q", m.Hostname, m.AppName, m.ProcID, m.MsgID)
	}
	if m.Message != "Failed password for root" {
		t.Errorf("message = %q", m.Message)
	}
}

func TestRFC5424NilValuesBecomeEmpty(t *testing.T) {
	m := parse(t, `<13>1 - - - - - - message with no header fields at all`)
	if m.Hostname != "" || m.AppName != "" || m.ProcID != "" || m.MsgID != "" {
		t.Errorf("NILVALUE should read as empty, got %q/%q/%q/%q",
			m.Hostname, m.AppName, m.ProcID, m.MsgID)
	}
	if !m.Timestamp.IsZero() {
		t.Error("a '-' timestamp is no timestamp, not the zero date filled in")
	}
	if m.HasYear {
		t.Error("HasYear must be false when no timestamp was sent, or the clock repair will trust it")
	}
	if m.Message != "message with no header fields at all" {
		t.Errorf("message = %q", m.Message)
	}
}

func TestRFC5424StructuredDataIsKeptAndSkipped(t *testing.T) {
	const line = `<165>1 2026-06-15T03:14:15Z host app - - ` +
		`[exampleSDID@32473 iut="3" eventSource="App"][extra@1 k="v"] the message`
	m := parse(t, line)

	if !strings.HasPrefix(m.StructuredData, "[exampleSDID@32473") {
		t.Errorf("structured data = %q", m.StructuredData)
	}
	if !strings.HasSuffix(m.StructuredData, `[extra@1 k="v"]`) {
		t.Errorf("both SD elements belong to the structured data, got %q", m.StructuredData)
	}
	if m.Message != "the message" {
		t.Errorf("message = %q, want the text after the SD", m.Message)
	}
}

func TestRFC5424StructuredDataMayContainABracket(t *testing.T) {
	// A ']' inside a quoted param value is escaped per RFC 5424 6.3.3. A scan that
	// stops at the first ']' would cut the SD in half and spill the rest into the
	// message -- which is how a log line about an ACL entry loses its ACL entry.
	const line = `<165>1 2026-06-15T03:14:15Z host app - - [acl@1 rule="deny ip any any \]"] denied`
	m := parse(t, line)

	if m.Message != "denied" {
		t.Errorf("message = %q, want %q -- the escaped bracket ended the SD early", m.Message, "denied")
	}
}

func TestRFC5424BOMIsNotPartOfTheMessage(t *testing.T) {
	m := parse(t, "<165>1 2026-06-15T03:14:15Z host app - - - \ufeffinterface down")
	if m.Message != "interface down" {
		t.Errorf("message = %q, want the BOM stripped", m.Message)
	}
}

func TestRFC3164IsParsed(t *testing.T) {
	m := parse(t, `<34>Jun 15 03:14:15 core-sw-1 sshd[1234]: Failed password`)

	if m.Format != FormatRFC3164 {
		t.Errorf("format = %q, want rfc3164", m.Format)
	}
	if m.Hostname != "core-sw-1" {
		t.Errorf("hostname = %q", m.Hostname)
	}
	if m.AppName != "sshd" || m.ProcID != "1234" {
		t.Errorf("tag/pid = %q/%q, want sshd/1234", m.AppName, m.ProcID)
	}
	if m.Message != "Failed password" {
		t.Errorf("message = %q", m.Message)
	}
	if m.HasYear {
		t.Error("RFC 3164 carries no year; HasYear must say so")
	}
	if got := m.Timestamp.Year(); got != 2026 {
		t.Errorf("year = %d, want the receive year 2026", got)
	}
}

func TestRFC3164SpacePaddedDay(t *testing.T) {
	// RFC 3164 pads a single-digit day with a space, giving two spaces in a row.
	// A naive field split on whitespace loses the day.
	m := parse(t, `<34>Jun  5 03:14:15 host tag: text`)
	if got := m.Timestamp.Day(); got != 5 {
		t.Errorf("day = %d, want 5", got)
	}
	if m.Hostname != "host" {
		t.Errorf("hostname = %q, want host -- the padded day shifted the fields", m.Hostname)
	}
}

func TestCiscoIOSFormat(t *testing.T) {
	// The real thing: sequence number, unsynchronised-clock marker, sub-second
	// timestamp, timezone name, then the mnemonic.
	const line = `<189>42: *Jun 15 03:14:15.123 UTC: %LINK-3-UPDOWN: Interface GigabitEthernet0/1, changed state to down`
	m := parse(t, line)

	if m.Format != FormatCisco {
		t.Errorf("format = %q, want cisco", m.Format)
	}
	if !m.ClockUnsynced {
		t.Error("the '*' is the device telling us its clock is not NTP-synced")
	}
	if m.AppName != "%LINK-3-UPDOWN" {
		t.Errorf("tag = %q, want %%LINK-3-UPDOWN", m.AppName)
	}
	if m.Message != "Interface GigabitEthernet0/1, changed state to down" {
		t.Errorf("message = %q", m.Message)
	}
	if got := m.Timestamp.Nanosecond() / 1e6; got != 123 {
		t.Errorf("milliseconds = %d, want 123", got)
	}
}

func TestCiscoWithoutSequenceNumberOrMarker(t *testing.T) {
	const line = `<189>Jun 15 03:14:15 UTC: %SYS-5-CONFIG_I: Configured from console by admin`
	m := parse(t, line)

	if m.AppName != "%SYS-5-CONFIG_I" {
		t.Errorf("tag = %q", m.AppName)
	}
	if m.Message != "Configured from console by admin" {
		t.Errorf("message = %q", m.Message)
	}
	if m.Hostname != "" {
		t.Errorf("hostname = %q, want empty -- Cisco sends none in this form", m.Hostname)
	}
}

func TestTimezoneNameIsNotLeftInTheMessage(t *testing.T) {
	// A non-UTC zone name cannot be honoured without tzdata, but it must still be
	// consumed: left in place it becomes the tag and the real tag becomes the message.
	m := parse(t, `<189>Jun 15 03:14:15.000 EST: %LINK-3-UPDOWN: down`)
	if m.AppName != "%LINK-3-UPDOWN" {
		t.Errorf("tag = %q, want the mnemonic -- the zone name was read as the tag", m.AppName)
	}
	if strings.Contains(m.Message, "EST") {
		t.Errorf("message = %q, want the zone token consumed", m.Message)
	}
	if m.HasTimezone {
		t.Error("EST is a name, not an offset; the parser must not claim it knows the zone")
	}
}

func TestUTCZoneIsHonoured(t *testing.T) {
	m := parse(t, `<189>Jun 15 03:14:15 UTC: %SYS-5-CONFIG_I: x`)
	if !m.HasTimezone {
		t.Error("UTC is unambiguous and should be recorded as a known zone")
	}
}

func TestMissingPriorityStillYieldsAnEvent(t *testing.T) {
	m, err := Parse([]byte("a bare line with no priority at all"), now)
	if err != ErrMalformed {
		t.Fatalf("err = %v, want ErrMalformed", err)
	}
	if m.Message != "a bare line with no priority at all" {
		t.Errorf("message = %q -- the payload must survive an unparseable header", m.Message)
	}
	if m.Facility != -1 {
		t.Errorf("facility = %d, want -1 for unknown", m.Facility)
	}
	if m.Severity != defaultSeverity {
		t.Errorf("severity = %d, want the default %d", m.Severity, defaultSeverity)
	}
}

func TestPriorityAbove191IsNotAPriority(t *testing.T) {
	// Facility 24 does not exist. "<999>" is a '<' followed by digits, not a PRI,
	// and reading it as one would report facility 124.
	m, err := Parse([]byte("<999>Jun 15 03:14:15 host tag: text"), now)
	if err != ErrMalformed {
		t.Fatalf("err = %v, want ErrMalformed", err)
	}
	if m.Facility != -1 {
		t.Errorf("facility = %d, want -1", m.Facility)
	}
}

func TestPriorityDecodesBothHalves(t *testing.T) {
	for _, tc := range []struct{ pri, fac, sev int }{
		{0, 0, 0}, {7, 0, 7}, {8, 1, 0}, {34, 4, 2}, {165, 20, 5}, {191, 23, 7},
	} {
		m, err := Parse([]byte("<"+itoa(tc.pri)+">Jun 15 03:14:15 h t: m"), now)
		if err != nil {
			t.Fatalf("pri %d: %v", tc.pri, err)
		}
		if m.Facility != tc.fac || m.Severity != tc.sev {
			t.Errorf("pri %d -> %d/%d, want %d/%d", tc.pri, m.Facility, m.Severity, tc.fac, tc.sev)
		}
	}
}

func TestEmptyDatagramIsRejectedNotPanicked(t *testing.T) {
	for _, in := range []string{"", "\n", "<", "<>", "<34>", "\x00\x00"} {
		if _, err := Parse([]byte(in), now); err == nil {
			// Some of these legitimately parse to an empty message; the contract is
			// only that none of them panic or hang.
			continue
		}
	}
}

func TestTrailingNewlineAndNulPaddingAreTrimmed(t *testing.T) {
	m := parse(t, "<34>Jun 15 03:14:15 host tag: text\n\x00\x00")
	if m.Message != "text" {
		t.Errorf("message = %q, want %q", m.Message, "text")
	}
}

func TestMessageWithColonsKeepsThemAll(t *testing.T) {
	// splitTag must take the FIRST colon as the tag boundary and leave the rest,
	// or a message containing a time or a MAC address loses its tail.
	m := parse(t, "<34>Jun 15 03:14:15 host tag: peer 10.0.0.1:179 down at 03:14:15")
	if m.AppName != "tag" {
		t.Errorf("tag = %q", m.AppName)
	}
	if m.Message != "peer 10.0.0.1:179 down at 03:14:15" {
		t.Errorf("message = %q", m.Message)
	}
}

func TestNoTagMeansNoInventedTag(t *testing.T) {
	m := parse(t, "<34>Jun 15 03:14:15 host this message has no tag and no colon")
	if m.AppName != "" {
		t.Errorf("tag = %q, want empty rather than the first word", m.AppName)
	}
	if m.Message != "this message has no tag and no colon" {
		t.Errorf("message = %q", m.Message)
	}
}

func TestCiscoMnemonicSplits(t *testing.T) {
	fac, sev, mn, ok := CiscoMnemonic("%LINK-3-UPDOWN")
	if !ok {
		t.Fatal("expected a split")
	}
	if fac != "LINK" || sev != 3 || mn != "UPDOWN" {
		t.Errorf("got %q/%d/%q", fac, sev, mn)
	}

	// A mnemonic may itself contain a hyphen; SplitN with 3 keeps it whole.
	if _, _, mn, ok := CiscoMnemonic("%SEC-6-IPACCESSLOGP-X"); !ok || mn != "IPACCESSLOGP-X" {
		t.Errorf("mnemonic = %q (ok=%v), want the remainder kept whole", mn, ok)
	}

	for _, bad := range []string{"sshd", "%LINK", "%LINK-UPDOWN", "%LINK-9-X", "%LINK-x-X"} {
		if _, _, _, ok := CiscoMnemonic(bad); ok {
			t.Errorf("CiscoMnemonic(%q) claimed a split", bad)
		}
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [4]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

// discardLogger builds a logger that writes nowhere, so the listener tests do not
// scribble over the test output.
func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelError}))
}

// What looks like a tag may be the start of a sentence. Cutting there would leave a value
// with nothing to say what it is, and it could not be masked.
func TestTheStartOfASentenceIsNotATag(t *testing.T) {
	for _, body := range []string{
		`New password: Lantern88x`, `{"password":"Lantern88x","user":"bob"}`,
		`Backup to ftp://bob:Lantern88x@10.0.0.4/x failed`, `ftp://bob:Lantern88x@10.0.0.4/x failed`,
		`snmp-server host 10.0.0.9 Lantern88x: ok`,
	} {
		m, _ := Parse([]byte("<13>Dec  1 09:14:22 host1 "+body), time.Now())
		if m.AppName != "" || m.Message != body {
			t.Errorf("%q became tag %q and message %q", body, m.AppName, m.Message)
		}
	}
	m, _ := Parse([]byte("<13>Dec  1 09:14:22 host1 postfix/smtpd[123]: connect"), time.Now())
	if m.AppName != "postfix/smtpd" || m.ProcID != "123" {
		t.Errorf("%q %q", m.AppName, m.ProcID)
	}
}
