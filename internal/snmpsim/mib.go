package snmpsim

import (
	"net"
	"sort"
	"sync"
	"time"
)

// Value is one MIB variable.
type Value struct {
	Tag byte
	// Int carries Integer, Counter32, Gauge32, TimeTicks and Counter64.
	Int uint64
	// Signed carries Integer values that are genuinely negative (a few vendor MIBs
	// report temperatures and signal levels that way).
	Signed int64
	Str    []byte
	OID    OID
	IP     net.IP

	// Rate, when non-zero, makes this variable advance by that many units per second
	// from the agent's start time. Interface counters are the point: without movement
	// a poller can parse a counter but can never be shown to derive a rate from one,
	// and rate derivation is where the subtle bugs live.
	Rate float64
	// Wrap is the modulus a rated counter wraps at. 32-bit counters must wrap, and a
	// poller that treats a wrap as a device reload will under-report every busy link.
	Wrap uint64
}

func (v Value) encode(uptime time.Duration) []byte {
	switch v.Tag {
	case tagInteger:
		if v.Signed != 0 {
			return encodeInt(tagInteger, v.Signed)
		}
		return encodeInt(tagInteger, int64(v.Int))
	case tagOctetStr, tagOpaque:
		return encodeTLV(v.Tag, v.Str)
	case tagOID:
		return encodeOID(v.OID)
	case tagIPAddress:
		ip := v.IP.To4()
		if ip == nil {
			ip = net.IPv4zero.To4()
		}
		return encodeTLV(tagIPAddress, ip)
	case tagCounter32, tagGauge32, tagTimeTicks, tagCounter64:
		return encodeUint(v.Tag, v.current(uptime))
	case tagNull:
		return encodeTLV(tagNull, nil)
	default:
		return encodeTLV(v.Tag, nil)
	}
}

// current applies Rate and Wrap to produce the value as of now.
func (v Value) current(uptime time.Duration) uint64 {
	n := v.Int
	if v.Rate != 0 {
		n += uint64(v.Rate * uptime.Seconds())
	}
	wrap := v.Wrap
	if wrap == 0 {
		switch v.Tag {
		case tagCounter32, tagGauge32, tagTimeTicks:
			wrap = 1 << 32
		}
	}
	if wrap > 0 {
		n %= wrap
	}
	return n
}

// MIB is an ordered set of variables, which is what GETNEXT needs.
type MIB struct {
	mu   sync.RWMutex
	oids []OID
	vals map[string]Value
}

// NewMIB returns an empty MIB.
func NewMIB() *MIB {
	return &MIB{vals: make(map[string]Value)}
}

// Set inserts or replaces a variable, keeping the index sorted.
func (m *MIB) Set(oid OID, v Value) {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := oid.String()
	if _, exists := m.vals[key]; !exists {
		i := sort.Search(len(m.oids), func(i int) bool { return m.oids[i].Compare(oid) >= 0 })
		m.oids = append(m.oids, nil)
		copy(m.oids[i+1:], m.oids[i:])
		m.oids[i] = oid.clone()
	}
	m.vals[key] = v
}

// SetString is the common case.
func (m *MIB) SetString(oid, s string) {
	m.Set(MustParseOID(oid), Value{Tag: tagOctetStr, Str: []byte(s)})
}

// SetInt sets an INTEGER.
func (m *MIB) SetInt(oid string, n int64) {
	if n < 0 {
		m.Set(MustParseOID(oid), Value{Tag: tagInteger, Signed: n})
		return
	}
	m.Set(MustParseOID(oid), Value{Tag: tagInteger, Int: uint64(n)})
}

// SetGauge sets a Gauge32.
func (m *MIB) SetGauge(oid string, n uint64) {
	m.Set(MustParseOID(oid), Value{Tag: tagGauge32, Int: n})
}

// SetOID sets an OBJECT IDENTIFIER.
func (m *MIB) SetOID(oid, val string) {
	m.Set(MustParseOID(oid), Value{Tag: tagOID, OID: MustParseOID(val)})
}

// SetIP sets an IpAddress.
func (m *MIB) SetIP(oid string, ip net.IP) {
	m.Set(MustParseOID(oid), Value{Tag: tagIPAddress, IP: ip})
}

// SetBytes sets a raw OCTET STRING, for MAC addresses and the like.
func (m *MIB) SetBytes(oid string, b []byte) {
	m.Set(MustParseOID(oid), Value{Tag: tagOctetStr, Str: b})
}

// SetCounter32 sets a Counter32 that advances at ratePerSec and wraps at 2^32.
func (m *MIB) SetCounter32(oid string, start uint64, ratePerSec float64) {
	m.Set(MustParseOID(oid), Value{Tag: tagCounter32, Int: start, Rate: ratePerSec, Wrap: 1 << 32})
}

// SetCounter64 sets a Counter64 that advances at ratePerSec.
func (m *MIB) SetCounter64(oid string, start uint64, ratePerSec float64) {
	m.Set(MustParseOID(oid), Value{Tag: tagCounter64, Int: start, Rate: ratePerSec})
}

// Get returns one variable.
func (m *MIB) Get(oid OID) (Value, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	v, ok := m.vals[oid.String()]
	return v, ok
}

// Next returns the first variable strictly after oid, which is the whole of GETNEXT.
func (m *MIB) Next(oid OID) (OID, Value, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	i := sort.Search(len(m.oids), func(i int) bool { return m.oids[i].Compare(oid) > 0 })
	if i >= len(m.oids) {
		return nil, Value{}, false
	}
	next := m.oids[i]
	return next, m.vals[next.String()], true
}

// Len reports how many variables the MIB holds.
func (m *MIB) Len() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.oids)
}

// Delete removes a variable, which is how an interface is taken down mid-test.
func (m *MIB) Delete(oid OID) {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := oid.String()
	if _, ok := m.vals[key]; !ok {
		return
	}
	delete(m.vals, key)
	i := sort.Search(len(m.oids), func(i int) bool { return m.oids[i].Compare(oid) >= 0 })
	if i < len(m.oids) && m.oids[i].Compare(oid) == 0 {
		m.oids = append(m.oids[:i], m.oids[i+1:]...)
	}
}
