package flow

import (
	"encoding/binary"
	"net/netip"
	"slices"
	"time"
)

// Information elements this collector reads. NetFlow v9 and IPFIX share the numbers.
const (
	ieOctetDelta     = 1
	iePacketDelta    = 2
	ieProtocol       = 4
	ieTOS            = 5
	ieTCPFlags       = 6
	ieSrcPort        = 7
	ieSrcV4          = 8
	ieInIf           = 10
	ieDstPort        = 11
	ieDstV4          = 12
	ieOutIf          = 14
	ieSrcAS          = 16
	ieDstAS          = 17
	ieLastSwitched   = 21
	ieFirstSwitched  = 22
	iePostOctets     = 23
	iePostPackets    = 24
	ieSrcV6          = 27
	ieDstV6          = 28
	ieICMPv4         = 32
	ieSamplingRate   = 34
	ieSamplerID      = 48
	ieSamplerRate    = 50
	ieDirection      = 61
	ieOctetTotal     = 85
	iePacketTotal    = 86
	ieICMPv6         = 139
	ieStartSec       = 150
	ieEndSec         = 151
	ieStartMilli     = 152
	ieEndMilli       = 153
	ieStartMicro     = 154
	ieEndMicro       = 155
	ieStartNano      = 156
	ieEndNano        = 157
	ieStartDelta     = 158
	ieEndDelta       = 159
	ieInitTime       = 160
	ieDurationMilli  = 161
	ieDurationMicro  = 162
	ieInitiatorBytes = 231
	ieResponderBytes = 232
	ieInitiatorPkts  = 298
	ieResponderPkts  = 299
	iePhysicalIn     = 252
	iePhysicalOut    = 253
	ieSelectorID     = 302
	iePacketInterval = 305
	iePacketSpace    = 306
	ieObserved       = 323
	ieFirewallEvent  = 233
	ieSamplingSize   = 309
	ieSamplingPop    = 310
	ieL2Octets       = 352

	// penReverse marks the elements of the way back (RFC 5103).
	penReverse = 29305
	// v9ScopeInterface is what an option is about, in version 9's own numbering.
	v9ScopeInterface = 2
)

// firewallUpdate is a report about a connection that goes on. It counts what has passed
// since the last one, and still gives the time at which the connection began. ASA sends one
// a minute unless it is told otherwise.
const (
	firewallUpdate      = 5
	firewallUpdateEvery = time.Minute
)

// variableLength is the length that says the record itself carries one.
const variableLength = 0xffff

// The most a template may ask for. A real one has a few dozen fields.
const (
	maxTemplateFields = 256
	maxTemplates      = 1024
)

type field struct {
	id     uint16
	length uint16
	pen    uint32
	scope  bool
}

// template is the layout of the records in a set.
type template struct {
	fields  []field
	options bool
	// size is the least a record can take. Never 0: a set of records that take no space
	// would never end.
	size int
	// used is when it was last repeated or needed.
	used time.Time
}

func newTemplate(fields []field, options bool) *template {
	// Fields without a length say nothing. With hundreds of them, each byte of data would
	// cost as many steps.
	fields = slices.DeleteFunc(fields, func(f field) bool { return f.length == 0 })
	t := &template{fields: fields, options: options}
	for _, f := range fields {
		if f.length == variableLength {
			t.size++
		} else {
			t.size += int(f.length)
		}
	}
	if t.size == 0 {
		return nil
	}
	return t
}

// next splits the first record off a set. It reports false where the rest is padding, or
// a record that claims to be longer than what is there.
func (t *template) next(b []byte, each func(field, []byte)) (rest []byte, ok bool) {
	if len(b) < t.size {
		return nil, false
	}
	for _, f := range t.fields {
		n := int(f.length)
		if f.length == variableLength {
			if len(b) < 1 {
				return nil, false
			}
			n, b = int(b[0]), b[1:]
			if n == 255 {
				if len(b) < 2 {
					return nil, false
				}
				n, b = int(binary.BigEndian.Uint16(b)), b[2:]
			}
		}
		if len(b) < n {
			return nil, false
		}
		if each != nil {
			each(f, b[:n])
		}
		b = b[n:]
	}
	return b, true
}

// number reads an unsigned value of any length up to eight bytes. Exporters send a
// counter in fewer bytes than the element is defined with, and an interface in two or
// four.
func number(b []byte) uint64 {
	if len(b) > 8 {
		b = b[len(b)-8:]
	}
	var v uint64
	for _, c := range b {
		v = v<<8 | uint64(c)
	}
	return v
}

// ntpTime reads the 64 bits of seconds since 1900 and fractions of one that IPFIX uses
// for micro- and nanoseconds.
func ntpTime(b []byte) (time.Time, bool) {
	if len(b) != 8 {
		return time.Time{}, false
	}
	const to1970 = 2208988800
	sec := int64(binary.BigEndian.Uint32(b))
	frac := uint64(binary.BigEndian.Uint32(b[4:]))
	return time.Unix(sec-to1970, int64(frac*1e9>>32)), true
}

// message is what a header says, which the records in it are read by.
type message struct {
	received time.Time
	exported time.Time // by the exporter's clock
	uptime   uint32    // milliseconds, by version 9 only
	ipfix    bool
}

// values are the fields of one record, before anything is concluded from them.
type values struct {
	src, dst             netip.Addr
	sport, dport         uint16
	proto, tos, flags    uint8
	in, out              uint32
	physIn, physOut      uint32
	dir                  Direction
	srcAS, dstAS         uint32
	bytes, packets       counter
	postBytes, postPkts  counter
	totalBytes, totalPkt counter
	l2Bytes              counter
	initBytes, respBytes counter
	initPkts, respPkts   counter
	revBytes, revPkts    counter
	revFlags             counter
	icmp                 int

	first, last         counter // uptime
	start, end          time.Time
	revStart, revEnd    time.Time
	observed            time.Time
	initTime            time.Time
	startDelta, endDlta counter
	lasted              time.Duration
	haveLasted          bool
	update              bool

	rate                counter
	sampler             counter
	interval, space     counter
	sampleSize, samplOf counter
	scopeIf             counter
}

// counter is a number that a record may not have.
type counter struct {
	v  uint64
	ok bool
}

func (c *counter) set(b []byte) { c.v, c.ok = number(b), true }

// firstOf is the first of several ways to say the same thing that was used.
func firstOf(cs ...counter) counter {
	for _, c := range cs {
		if c.ok {
			return c
		}
	}
	return counter{}
}

func (v *values) take(f field, b []byte, ipfix bool) {
	if f.scope && !ipfix {
		// Version 9 numbers what an option is about differently from everything else.
		if f.id == v9ScopeInterface {
			v.scopeIf.set(b)
		}
		return
	}
	switch f.pen {
	case 0:
	case penReverse:
		switch f.id {
		case ieOctetDelta, ieOctetTotal:
			v.revBytes.set(b)
		case iePacketDelta, iePacketTotal:
			v.revPkts.set(b)
		case ieTCPFlags:
			v.revFlags.set(b)
		default:
			absolute(f.id, b, &v.revStart, &v.revEnd)
		}
		return
	default:
		return
	}

	switch f.id {
	case ieOctetDelta:
		v.bytes.set(b)
	case iePacketDelta:
		v.packets.set(b)
	case iePostOctets:
		v.postBytes.set(b)
	case iePostPackets:
		v.postPkts.set(b)
	case ieOctetTotal:
		v.totalBytes.set(b)
	case iePacketTotal:
		v.totalPkt.set(b)
	case ieL2Octets:
		v.l2Bytes.set(b)
	case ieInitiatorBytes:
		v.initBytes.set(b)
	case ieResponderBytes:
		v.respBytes.set(b)
	case ieInitiatorPkts:
		v.initPkts.set(b)
	case ieResponderPkts:
		v.respPkts.set(b)
	case ieProtocol:
		v.proto = uint8(number(b))
	case ieTOS:
		v.tos = uint8(number(b))
	case ieTCPFlags:
		v.flags = uint8(number(b))
	case ieSrcPort:
		v.sport = uint16(number(b))
	case ieDstPort:
		v.dport = uint16(number(b))
	case ieICMPv4, ieICMPv6:
		v.icmp = int(number(b))
	case ieSrcV4, ieSrcV6:
		v.src = address(b, v.src)
	case ieDstV4, ieDstV6:
		v.dst = address(b, v.dst)
	case ieInIf:
		v.in = uint32(number(b))
		if f.scope {
			v.scopeIf.set(b)
		}
	case ieOutIf:
		v.out = uint32(number(b))
	case iePhysicalIn:
		v.physIn = uint32(number(b))
	case iePhysicalOut:
		v.physOut = uint32(number(b))
	case ieDirection:
		switch number(b) {
		case 0:
			v.dir = DirIngress
		case 1:
			v.dir = DirEgress
		}
	case ieSrcAS:
		v.srcAS = uint32(number(b))
	case ieDstAS:
		v.dstAS = uint32(number(b))
	case ieFirstSwitched:
		v.first.set(b)
	case ieLastSwitched:
		v.last.set(b)
	case ieStartSec, ieEndSec, ieStartMilli, ieEndMilli, ieStartMicro, ieEndMicro, ieStartNano, ieEndNano:
		absolute(f.id, b, &v.start, &v.end)
	case ieObserved:
		v.observed = time.UnixMilli(int64(number(b)))
	case ieFirewallEvent:
		v.update = number(b) == firewallUpdate
	case ieStartDelta:
		v.startDelta.set(b)
	case ieEndDelta:
		v.endDlta.set(b)
	case ieInitTime:
		v.initTime = time.UnixMilli(int64(number(b)))
	case ieDurationMilli:
		v.lasted, v.haveLasted = time.Duration(min(number(b), 1<<32))*time.Millisecond, true
	case ieDurationMicro:
		v.lasted, v.haveLasted = time.Duration(min(number(b), 1<<42))*time.Microsecond, true
	case ieSamplingRate, ieSamplerRate:
		v.rate.set(b)
	case ieSamplerID, ieSelectorID:
		v.sampler.set(b)
	case iePacketInterval:
		v.interval.set(b)
	case iePacketSpace:
		v.space.set(b)
	case ieSamplingSize:
		v.sampleSize.set(b)
	case ieSamplingPop:
		v.samplOf.set(b)
	}
}

// absolute reads one of the elements that give the start or the end of a flow as a time.
// There is a pair of them for each precision.
func absolute(id uint16, b []byte, start, end *time.Time) {
	var at time.Time
	switch id {
	case ieStartSec, ieEndSec:
		at = time.Unix(int64(number(b)), 0)
	case ieStartMilli, ieEndMilli:
		at = time.UnixMilli(int64(number(b)))
	case ieStartMicro, ieEndMicro, ieStartNano, ieEndNano:
		var ok bool
		if at, ok = ntpTime(b); !ok {
			return
		}
	default:
		return
	}
	if (id-ieStartSec)%2 == 0 {
		*start = at
	} else {
		*end = at
	}
}

// address keeps the one it has if this one is empty. A template can have room for both
// families, and leaves the one that does not apply at zero.
func address(b []byte, had netip.Addr) netip.Addr {
	a, ok := netip.AddrFromSlice(b)
	if !ok || had.IsValid() && a.IsUnspecified() {
		return had
	}
	return a
}

// sampling is the rate a record or an option states: one packet in how many. ok is false
// where it states none.
func (v *values) sampling() (rate uint32, ok bool) {
	switch {
	case v.rate.ok:
		return bounded(v.rate.v), true
	case v.interval.ok && !v.space.ok:
		// Only half of it. What is meant is one in so many.
		return bounded(v.interval.v), true
	case v.interval.ok && v.interval.v > 0:
		// So many packets are taken, and then so many are let go.
		return bounded((v.interval.v + v.space.v + v.interval.v/2) / v.interval.v), true
	case v.sampleSize.ok && v.sampleSize.v > 0 && v.samplOf.ok:
		return bounded((v.samplOf.v + v.sampleSize.v/2) / v.sampleSize.v), true
	}
	return 0, false
}

// maxSampling is far above what any device offers. More than that is a damaged record,
// and would drown everything else.
const maxSampling = 1 << 24

// bounded turns the 0 that some devices send for "not sampled" into 1.
func bounded(rate uint64) uint32 {
	return uint32(min(max(rate, 1), maxSampling))
}

// times works out how long before the record was sent its flow ended, and how long the
// flow lasted, all by the exporter's clock.
func (v *values) times(m message) (age, lasted time.Duration) {
	switch {
	case !v.end.IsZero() || !v.start.IsZero():
		// A firewall gives the start of a connection and the time of the event it reports,
		// which is that the connection is over or still going on.
		end := v.end
		if end.IsZero() {
			end = v.observed
		}
		if end.IsZero() {
			end = m.exported
		}
		age = m.exported.Sub(end)
		if !v.start.IsZero() {
			lasted = end.Sub(v.start)
		}
		if v.update {
			lasted = min(lasted, firewallUpdateEvery)
		}
	case v.last.ok && !m.ipfix:
		// The counter starts again every 49 days. In 32 bits the difference is right
		// across that.
		age = time.Duration(int32(m.uptime-uint32(v.last.v))) * time.Millisecond
		if v.first.ok {
			lasted = time.Duration(int32(uint32(v.last.v)-uint32(v.first.v))) * time.Millisecond
		}
	case v.last.ok:
		if !v.initTime.IsZero() {
			uptime := uint32(m.exported.Sub(v.initTime) / time.Millisecond)
			age = time.Duration(int32(uptime-uint32(v.last.v))) * time.Millisecond
		}
		if v.first.ok {
			lasted = time.Duration(int32(uint32(v.last.v)-uint32(v.first.v))) * time.Millisecond
		}
	case v.endDlta.ok:
		age = time.Duration(uint32(v.endDlta.v)) * time.Microsecond
		if v.startDelta.ok {
			lasted = time.Duration(uint32(v.startDelta.v))*time.Microsecond - age
		}
	}
	if v.haveLasted {
		lasted = v.lasted
	}
	return age, lasted
}
