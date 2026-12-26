package snmpx

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"unicode"

	"github.com/gosnmp/gosnmp"
)

// Value is a decoded SNMP variable binding.
//
// SNMP agents are inconsistent about types — the same object can arrive as an
// OctetString on one platform and an Integer on another, and MAC addresses may be raw
// bytes or already-formatted text. Normalising that here keeps every caller from
// reimplementing the same defensive conversions.
type Value struct {
	Type  gosnmp.Asn1BER
	Raw   any
	bytes []byte
}

// NewValue decodes one variable binding.
//
// Exported because the trap receiver needs the same normalisation as the pollers.
// A trap's varbinds come off the wire with exactly the type inconsistencies described
// above, and a second renderer written for traps would disagree with this one about
// the same device -- so an interface index would print one way in a polled sample and
// another in the trap that announced it changed.
func NewValue(p gosnmp.SnmpPDU) Value { return newValue(p) }

func newValue(p gosnmp.SnmpPDU) Value {
	v := Value{Type: p.Type, Raw: p.Value}
	if b, ok := p.Value.([]byte); ok {
		v.bytes = b
	}
	return v
}

// Valid reports whether the agent returned a usable value.
func (v Value) Valid() bool {
	switch v.Type {
	case gosnmp.NoSuchObject, gosnmp.NoSuchInstance, gosnmp.EndOfMibView, gosnmp.Null:
		return false
	}
	return v.Raw != nil
}

// String renders the value as text, trimming trailing NULs and control characters
// that some agents pad into OctetStrings.
func (v Value) String() string {
	if !v.Valid() {
		return ""
	}
	switch val := v.Raw.(type) {
	case []byte:
		return sanitise(string(val))
	case string:
		return sanitise(val)
	case int:
		return strconv.Itoa(val)
	case int64:
		return strconv.FormatInt(val, 10)
	case uint:
		return strconv.FormatUint(uint64(val), 10)
	case uint64:
		return strconv.FormatUint(val, 10)
	case uint32:
		return strconv.FormatUint(uint64(val), 10)
	default:
		return fmt.Sprintf("%v", val)
	}
}

// Int returns the value as an int64 where it can be interpreted numerically.
func (v Value) Int() (int64, bool) {
	if !v.Valid() {
		return 0, false
	}
	switch val := v.Raw.(type) {
	case int:
		return int64(val), true
	case int64:
		return val, true
	case uint:
		return int64(val), true
	case uint32:
		return int64(val), true
	case uint64:
		if val > 1<<62 {
			return 0, false
		}
		return int64(val), true
	case string:
		n, err := strconv.ParseInt(strings.TrimSpace(val), 10, 64)
		return n, err == nil
	case []byte:
		n, err := strconv.ParseInt(strings.TrimSpace(string(val)), 10, 64)
		return n, err == nil
	}
	return 0, false
}

// IntOr returns the integer value or a fallback.
func (v Value) IntOr(def int64) int64 {
	if n, ok := v.Int(); ok {
		return n
	}
	return def
}

// Uint returns the value as a uint64, which is what counters need. gosnmp hands
// Counter64 back as uint64 and Counter32/Gauge32 as uint, so both are accepted.
func (v Value) Uint() (uint64, bool) {
	if !v.Valid() {
		return 0, false
	}
	switch val := v.Raw.(type) {
	case uint64:
		return val, true
	case uint:
		return uint64(val), true
	case uint32:
		return uint64(val), true
	case int:
		if val < 0 {
			return 0, false
		}
		return uint64(val), true
	case int64:
		if val < 0 {
			return 0, false
		}
		return uint64(val), true
	}
	return 0, false
}

// Float returns the value as a float64 for metric storage.
func (v Value) Float() (float64, bool) {
	if n, ok := v.Uint(); ok {
		return float64(n), true
	}
	if n, ok := v.Int(); ok {
		return float64(n), true
	}
	if s := v.String(); s != "" {
		f, err := strconv.ParseFloat(strings.TrimSpace(s), 64)
		return f, err == nil
	}
	return 0, false
}

// MAC formats the value as a colon-separated hardware address. Agents return these
// either as six raw bytes or as pre-formatted text; both are handled.
func (v Value) MAC() string {
	if !v.Valid() {
		return ""
	}
	if len(v.bytes) == 6 {
		parts := make([]string, 6)
		for i, b := range v.bytes {
			parts[i] = fmt.Sprintf("%02x", b)
		}
		return strings.Join(parts, ":")
	}
	s := strings.TrimSpace(v.String())
	if s == "" {
		return ""
	}
	// Normalise 0011.2233.4455 and 00-11-22-33-44-55 to colon form.
	cleaned := strings.NewReplacer(".", "", "-", "", ":", "", " ", "").Replace(s)
	if len(cleaned) == 12 && isHex(cleaned) {
		var parts []string
		for i := 0; i < 12; i += 2 {
			parts = append(parts, strings.ToLower(cleaned[i:i+2]))
		}
		return strings.Join(parts, ":")
	}
	return s
}

// IP interprets the value as an IP address. SNMP delivers these as 4 raw bytes for
// IPv4 (IpAddress), 16 for IPv6, or as dotted text.
func (v Value) IP() (netip.Addr, bool) {
	if !v.Valid() {
		return netip.Addr{}, false
	}
	switch len(v.bytes) {
	case 4:
		return netip.AddrFrom4([4]byte(v.bytes)), true
	case 16:
		return netip.AddrFrom16([16]byte(v.bytes)), true
	}
	if s := strings.TrimSpace(v.String()); s != "" {
		if a, err := netip.ParseAddr(s); err == nil {
			return a, true
		}
	}
	return netip.Addr{}, false
}

// OID renders an ObjectIdentifier value without its leading dot.
func (v Value) OID() string {
	return strings.TrimPrefix(v.String(), ".")
}

// Ticks interprets a TimeTicks value as seconds. SNMP reports uptime in hundredths
// of a second, which is a routine source of off-by-100 bugs.
func (v Value) Ticks() (float64, bool) {
	n, ok := v.Uint()
	if !ok {
		return 0, false
	}
	return float64(n) / 100.0, true
}

// MaskToPrefixLen converts a dotted-quad netmask value to a prefix length.
func (v Value) MaskToPrefixLen() (int, bool) {
	addr, ok := v.IP()
	if !ok || !addr.Is4() {
		return 0, false
	}
	b := addr.As4()
	mask := binary.BigEndian.Uint32(b[:])
	ones := 0
	for i := 31; i >= 0; i-- {
		if mask&(1<<uint(i)) == 0 {
			break
		}
		ones++
	}
	// Reject non-contiguous masks, which indicate a misconfigured or lying agent.
	if mask != ^uint32(0)<<(32-ones) && ones != 0 {
		return 0, false
	}
	return ones, true
}

func sanitise(s string) string {
	s = strings.TrimRight(s, "\x00")
	s = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' || r == '\r' {
			return ' '
		}
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, s)
	return strings.TrimSpace(s)
}

func isHex(s string) bool {
	for _, r := range s {
		if !strings.ContainsRune("0123456789abcdefABCDEF", r) {
			return false
		}
	}
	return true
}
