// Package snmpsim is a minimal SNMPv2c agent used to exercise collection against
// something that behaves like a device.
//
// It is written here rather than taken from a third-party simulator for three
// reasons that matter to this product:
//
//   - It has no runtime dependency, so integration tests run under plain `go test`
//     with no setup, and the whole thing still works in an air-gapped build.
//   - It encodes and decodes SNMP itself rather than reusing the client library under
//     test, so a bug in that library cannot cancel itself out across both sides.
//   - It reads snmpsim's .snmprec format, so a recording taken from real kit with
//     snmprec, or any of the public recorded-device corpora, drops straight in.
//
// It implements what a monitoring system actually exercises: GetRequest,
// GetNextRequest and GetBulkRequest over UDP, with lexicographic MIB ordering,
// end-of-MIB signalling, a response size cap that forces multi-PDU walks, and
// counters that advance in real time so rate derivation can be tested rather than
// merely parsed.
package snmpsim

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"net"
	"strconv"
	"strings"
)

// BER/ASN.1 tags used by SNMP.
const (
	tagInteger   byte = 0x02
	tagOctetStr  byte = 0x04
	tagNull      byte = 0x05
	tagOID       byte = 0x06
	tagSequence  byte = 0x30
	tagIPAddress byte = 0x40
	tagCounter32 byte = 0x41
	tagGauge32   byte = 0x42
	tagTimeTicks byte = 0x43
	tagOpaque    byte = 0x44
	tagCounter64 byte = 0x46

	tagNoSuchObject   byte = 0x80
	tagNoSuchInstance byte = 0x81
	tagEndOfMibView   byte = 0x82

	pduGetRequest     byte = 0xa0
	pduGetNextRequest byte = 0xa1
	pduResponse       byte = 0xa2
	pduGetBulkRequest byte = 0xa5
)

// OID is an object identifier as its sequence of sub-identifiers.
//
// Holding it numerically rather than as a dotted string is not a micro-optimisation:
// GETNEXT is defined over lexicographic order of sub-identifiers, and string ordering
// gets that wrong the moment a sub-identifier reaches ten ("1.10" sorts before "1.9").
// Agents that make this mistake break every table walk past the ninth row.
type OID []uint32

// ParseOID reads a dotted OID, with or without a leading dot.
func ParseOID(s string) (OID, error) {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, ".")
	if s == "" {
		return nil, errors.New("empty OID")
	}
	parts := strings.Split(s, ".")
	out := make(OID, 0, len(parts))
	for _, p := range parts {
		n, err := strconv.ParseUint(p, 10, 32)
		if err != nil {
			return nil, fmt.Errorf("OID %q: bad sub-identifier %q", s, p)
		}
		out = append(out, uint32(n))
	}
	return out, nil
}

// MustParseOID is ParseOID for compile-time-known constants.
func MustParseOID(s string) OID {
	o, err := ParseOID(s)
	if err != nil {
		panic(err)
	}
	return o
}

func (o OID) String() string {
	var b strings.Builder
	for i, v := range o {
		if i > 0 {
			b.WriteByte('.')
		}
		b.WriteString(strconv.FormatUint(uint64(v), 10))
	}
	return b.String()
}

// Compare orders two OIDs lexicographically: -1, 0 or 1.
func (o OID) Compare(other OID) int {
	n := len(o)
	if len(other) < n {
		n = len(other)
	}
	for i := 0; i < n; i++ {
		switch {
		case o[i] < other[i]:
			return -1
		case o[i] > other[i]:
			return 1
		}
	}
	switch {
	case len(o) < len(other):
		return -1
	case len(o) > len(other):
		return 1
	}
	return 0
}

// HasPrefix reports whether o sits under p.
func (o OID) HasPrefix(p OID) bool {
	if len(o) < len(p) {
		return false
	}
	for i := range p {
		if o[i] != p[i] {
			return false
		}
	}
	return true
}

func (o OID) clone() OID {
	c := make(OID, len(o))
	copy(c, o)
	return c
}

// --- encoding ---------------------------------------------------------------

func encodeLength(n int) []byte {
	if n < 0x80 {
		return []byte{byte(n)}
	}
	var buf []byte
	for v := n; v > 0; v >>= 8 {
		buf = append([]byte{byte(v)}, buf...)
	}
	return append([]byte{0x80 | byte(len(buf))}, buf...)
}

func encodeTLV(tag byte, body []byte) []byte {
	out := make([]byte, 0, len(body)+4)
	out = append(out, tag)
	out = append(out, encodeLength(len(body))...)
	return append(out, body...)
}

// encodeInt writes a signed BER integer in minimal two's-complement form.
func encodeInt(tag byte, v int64) []byte {
	if v == 0 {
		return encodeTLV(tag, []byte{0})
	}
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], uint64(v))
	i := 0
	// Drop redundant leading bytes while preserving the sign bit.
	for i < 7 {
		if v >= 0 && buf[i] == 0x00 && buf[i+1]&0x80 == 0 {
			i++
			continue
		}
		if v < 0 && buf[i] == 0xff && buf[i+1]&0x80 != 0 {
			i++
			continue
		}
		break
	}
	return encodeTLV(tag, buf[i:])
}

// encodeUint writes an unsigned quantity (Counter32, Gauge32, TimeTicks, Counter64).
//
// A leading zero byte is prepended when the high bit is set, because BER integers are
// signed: without it, 3000000000 would be read as negative. This is the single most
// common bug in hand-rolled agents, and it shows up as negative interface counters.
func encodeUint(tag byte, v uint64) []byte {
	if v == 0 {
		return encodeTLV(tag, []byte{0})
	}
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], v)
	i := 0
	for i < 7 && buf[i] == 0 {
		i++
	}
	body := buf[i:]
	if body[0]&0x80 != 0 {
		body = append([]byte{0x00}, body...)
	}
	return encodeTLV(tag, body)
}

func encodeOID(o OID) []byte {
	if len(o) < 2 {
		// Not a legal OID on the wire; emit something parseable rather than panic.
		o = OID{0, 0}
	}
	body := []byte{byte(o[0]*40 + o[1])}
	for _, sub := range o[2:] {
		body = append(body, encodeBase128(sub)...)
	}
	return encodeTLV(tagOID, body)
}

func encodeBase128(v uint32) []byte {
	if v == 0 {
		return []byte{0}
	}
	var out []byte
	for v > 0 {
		out = append([]byte{byte(v & 0x7f)}, out...)
		v >>= 7
	}
	for i := 0; i < len(out)-1; i++ {
		out[i] |= 0x80
	}
	return out
}

// --- decoding ----------------------------------------------------------------

type reader struct {
	b []byte
	i int
}

var errTruncated = errors.New("truncated BER")

func (r *reader) byte() (byte, error) {
	if r.i >= len(r.b) {
		return 0, errTruncated
	}
	v := r.b[r.i]
	r.i++
	return v, nil
}

// tlv reads one tag-length-value and returns the tag and body.
func (r *reader) tlv() (byte, []byte, error) {
	tag, err := r.byte()
	if err != nil {
		return 0, nil, err
	}
	first, err := r.byte()
	if err != nil {
		return 0, nil, err
	}
	n := int(first)
	if first&0x80 != 0 {
		count := int(first & 0x7f)
		if count == 0 {
			return 0, nil, errors.New("indefinite length is not valid in SNMP")
		}
		if count > 4 {
			return 0, nil, errors.New("length field too large")
		}
		n = 0
		for j := 0; j < count; j++ {
			c, err := r.byte()
			if err != nil {
				return 0, nil, err
			}
			n = n<<8 | int(c)
		}
	}
	if n < 0 || r.i+n > len(r.b) {
		return 0, nil, errTruncated
	}
	body := r.b[r.i : r.i+n]
	r.i += n
	return tag, body, nil
}

func decodeInt(body []byte) (int64, error) {
	if len(body) == 0 || len(body) > 9 {
		return 0, fmt.Errorf("integer of %d bytes", len(body))
	}
	v := int64(0)
	if body[0]&0x80 != 0 {
		v = -1 // sign-extend
	}
	for _, c := range body {
		v = v<<8 | int64(c)
	}
	return v, nil
}

func decodeOID(body []byte) (OID, error) {
	if len(body) == 0 {
		return nil, errors.New("empty OID body")
	}
	out := OID{uint32(body[0]) / 40, uint32(body[0]) % 40}
	var cur uint64
	var started bool
	for _, c := range body[1:] {
		cur = cur<<7 | uint64(c&0x7f)
		started = true
		if cur > math.MaxUint32 {
			return nil, errors.New("sub-identifier overflows 32 bits")
		}
		if c&0x80 == 0 {
			out = append(out, uint32(cur))
			cur, started = 0, false
		}
	}
	if started {
		return nil, errors.New("OID ends mid-sub-identifier")
	}
	return out, nil
}

func decodeIP(body []byte) net.IP {
	if len(body) != 4 {
		return nil
	}
	return net.IPv4(body[0], body[1], body[2], body[3])
}
