package flow

import (
	"encoding/binary"
	"net/netip"
	"time"
)

// sFlow is another idea than the rest. The switch does not keep account of conversations.
// It sends the beginning of one packet in so many, and lets the collector do the
// multiplication. A record here is therefore one packet that stands for all of those that
// were let go by.

// Sample and record formats of sFlow version 5. The upper 20 bits name an enterprise, 0
// for the standard's own.
const (
	sfFlowSample     = 1
	sfExpandedSample = 3

	sfRawHeader = 1
	sfIPv4      = 3
	sfIPv6      = 4
	sfGateway   = 1003

	sfProtoEthernet = 1
	sfProtoIPv4     = 11
	sfProtoIPv6     = 12
	sfProtoMPLS     = 13

	sfUnknownPort = 0x3fffffff
)

// xdr reads the encoding sFlow uses: everything in units of four bytes.
type xdr struct {
	b  []byte
	ok bool
}

func newXDR(b []byte) *xdr { return &xdr{b: b, ok: true} }

func (x *xdr) take(n int) []byte {
	if !x.ok || n < 0 || n > len(x.b) {
		x.ok = false
		return nil
	}
	out := x.b[:n]
	x.b = x.b[n:]
	return out
}

func (x *xdr) u32() uint32 {
	if b := x.take(4); b != nil {
		return binary.BigEndian.Uint32(b)
	}
	return 0
}

// opaque reads so many bytes and the padding behind them.
func (x *xdr) opaque(n uint32) []byte {
	if n > uint32(len(x.b)) {
		x.ok = false
		return nil
	}
	b := x.take(int(n))
	x.take(int(-n & 3))
	return b
}

func (x *xdr) address() netip.Addr {
	switch kind := x.u32(); kind {
	case 1:
		if b := x.take(4); b != nil {
			return netip.AddrFrom4([4]byte(b))
		}
	case 2:
		if b := x.take(16); b != nil {
			return netip.AddrFrom16([16]byte(b))
		}
	case 0:
	default:
		x.ok = false
	}
	return netip.Addr{}
}

func (d *Decoder) sflow(port uint16, b []byte, received time.Time) (Result, error) {
	res := Result{Format: FormatSFlow}
	x := newXDR(b[4:])
	res.Agent = x.address()
	sub, seq := x.u32(), x.u32()
	x.u32() // uptime
	samples := x.u32()
	if !x.ok {
		return res, ErrTruncated
	}
	// One agent address can stand for several agents behind one source address.
	dom := d.domain(FormatSFlow, uint64(sub), received)
	res.Seen, res.Lost = 1, dom.seqs.next(port, received, func(n *numbering) step { return n.follow(seq, 1) })

	for ; samples > 0; samples-- {
		format := x.u32()
		body := x.opaque(x.u32())
		if !x.ok {
			return res, ErrTruncated
		}
		if format != sfFlowSample && format != sfExpandedSample {
			continue // counters, which are polled anyway, and other vendors' own
		}
		if !d.sample(newXDR(body), format == sfExpandedSample, received, &res) {
			return res, ErrTruncated
		}
	}
	return res, nil
}

// sample reads one sampled packet. It reports false if the sample is damaged.
func (d *Decoder) sample(x *xdr, expanded bool, received time.Time, res *Result) bool {
	x.u32() // its number
	var source, in, out uint32
	port := func() uint32 {
		if expanded {
			format, value := x.u32(), x.u32()
			return ifIndex(format, value)
		}
		v := x.u32()
		return ifIndex(v>>30, v&sfUnknownPort)
	}
	if expanded {
		x.u32() // kind of source
		source = x.u32()
	} else {
		source = x.u32() & 0xffffff
	}
	rate := bounded(uint64(x.u32()))
	x.u32() // pool
	x.u32() // samples the agent itself had to drop
	in = port()
	out = port()
	records := x.u32()
	if !x.ok {
		return false
	}
	if d.Override > 0 {
		rate = d.Override
	}

	r := Record{InIf: in, OutIf: out, Direction: DirUnknown, Sampling: rate, Start: received, End: received}
	// The source is the interface that took the sample.
	switch {
	case source == 0:
	case source == in:
		r.Direction = DirIngress
	case source == out:
		r.Direction = DirEgress
	}

	var length uint64
	found := false
	for ; records > 0; records-- {
		format := x.u32()
		body := newXDR(x.opaque(x.u32()))
		if !x.ok {
			return false
		}
		switch format {
		case sfRawHeader:
			if proto, frame, _ := body.u32(), body.u32(), body.u32(); body.ok {
				if n, ok := r.packet(proto, body.opaque(body.u32())); ok {
					if n == 0 && proto == sfProtoEthernet && frame > 14 {
						// A server that leaves cutting up its packets to the network card
						// samples them before that has filled in how long they are.
						n = uint64(frame) - 14
					}
					length, found = n, true
				}
			}
		case sfIPv4, sfIPv6:
			if found {
				continue // the header said it better
			}
			if n, ok := r.sampledIP(body, format == sfIPv6); ok {
				length, found = n, true
			}
		case sfGateway:
			r.gateway(body)
		}
	}
	if !found || length == 0 {
		res.Skipped++
		return true
	}
	r.Bytes, r.Packets = scale(length, rate), scale(1, rate)
	res.Records = append(res.Records, r)
	return true
}

// ifIndex is the interface a port is, or 0. The other formats are a packet that was
// dropped and one that went out by several.
func ifIndex(format, value uint32) uint32 {
	if format != 0 || value == sfUnknownPort {
		return 0
	}
	return value
}

func (r *Record) sampledIP(x *xdr, v6 bool) (length uint64, ok bool) {
	length = uint64(x.u32())
	r.Proto = uint8(x.u32())
	size := 4
	if v6 {
		size = 16
	}
	src, _ := netip.AddrFromSlice(x.take(size))
	dst, _ := netip.AddrFromSlice(x.take(size))
	r.SrcPort, r.DstPort = uint16(x.u32()), uint16(x.u32())
	r.TCPFlags, r.TOS = uint8(x.u32()), uint8(x.u32())
	r.Src, r.Dst = src.Unmap(), dst.Unmap()
	return length, x.ok
}

// gateway reads the autonomous systems a border router knows about a packet.
func (r *Record) gateway(x *xdr) {
	x.address() // next hop
	own, src, _ := x.u32(), x.u32(), x.u32()
	last := own
	for segments := x.u32(); segments > 0 && x.ok; segments-- {
		x.u32() // set or sequence
		for n := x.u32(); n > 0 && x.ok; n-- {
			last = x.u32()
		}
	}
	if x.ok {
		r.SrcAS, r.DstAS = src, last
	}
}

// packet reads the beginning of a packet as it was on the wire, and returns the length of
// its IP part.
func (r *Record) packet(proto uint32, b []byte) (length uint64, ok bool) {
	kind := uint16(0)
	switch proto {
	case sfProtoEthernet:
		if len(b) < 14 {
			return 0, false
		}
		kind, b = binary.BigEndian.Uint16(b[12:]), b[14:]
		for kind == 0x8100 || kind == 0x88a8 || kind == 0x9100 {
			if len(b) < 4 {
				return 0, false
			}
			kind, b = binary.BigEndian.Uint16(b[2:]), b[4:]
		}
	case sfProtoIPv4:
		kind = 0x0800
	case sfProtoIPv6:
		kind = 0x86dd
	case sfProtoMPLS:
		kind = 0x8847
	}
	if kind == 0x8864 && len(b) >= 8 {
		// A subscriber's session: six bytes of that, and what is in it.
		switch inner := binary.BigEndian.Uint16(b[6:]); inner {
		case 0x0021:
			kind, b = 0x0800, b[8:]
		case 0x0057:
			kind, b = 0x86dd, b[8:]
		}
	}
	if kind == 0x8847 || kind == 0x8848 {
		for bottom := false; !bottom; b = b[4:] {
			if len(b) < 5 {
				return 0, false
			}
			bottom = b[2]&1 != 0
		}
		// Nothing says what is under the labels, except that the first four bits of an IP
		// packet are its version.
		switch b[0] >> 4 {
		case 4:
			kind = 0x0800
		case 6:
			kind = 0x86dd
		}
	}
	switch kind {
	case 0x0800:
		return r.ipv4(b)
	case 0x86dd:
		return r.ipv6(b)
	}
	return 0, false
}

func (r *Record) ipv4(b []byte) (length uint64, ok bool) {
	if len(b) < 20 || b[0]>>4 != 4 {
		return 0, false
	}
	size := int(b[0]&15) * 4
	r.TOS, r.Proto = b[1], b[9]
	r.Src, r.Dst = netip.AddrFrom4([4]byte(b[12:16])), netip.AddrFrom4([4]byte(b[16:20]))
	// Only the first fragment has the ports.
	if binary.BigEndian.Uint16(b[6:])&0x1fff == 0 && size >= 20 && len(b) >= size {
		r.ports(b[size:])
	}
	return uint64(binary.BigEndian.Uint16(b[2:])), true // 0 if the packet does not say
}

func (r *Record) ipv6(b []byte) (length uint64, ok bool) {
	if len(b) < 40 || b[0]>>4 != 6 {
		return 0, false
	}
	r.TOS = b[0]<<4 | b[1]>>4
	r.Src, r.Dst = netip.AddrFrom16([16]byte(b[8:24])), netip.AddrFrom16([16]byte(b[24:40]))
	if n := binary.BigEndian.Uint16(b[4:]); n > 0 {
		length = uint64(n) + 40
	}
	r.Proto = b[6]
	for b = b[40:]; ; {
		switch r.Proto {
		case 0, 43, 60: // options and routing
			if len(b) < 8 || len(b) < (int(b[1])+1)*8 {
				return length, true
			}
			r.Proto, b = b[0], b[(int(b[1])+1)*8:]
		case 44: // fragment
			if len(b) < 8 {
				return length, true
			}
			later := binary.BigEndian.Uint16(b[2:])&^7 != 0
			r.Proto, b = b[0], b[8:]
			if later {
				return length, true
			}
		default:
			r.ports(b)
			return length, true
		}
	}
}

func (r *Record) ports(b []byte) {
	switch r.Proto {
	case 6, 17, 132, 136, 33:
		if len(b) < 4 {
			return
		}
		r.SrcPort, r.DstPort = binary.BigEndian.Uint16(b), binary.BigEndian.Uint16(b[2:])
		if r.Proto == 6 && len(b) >= 14 {
			r.TCPFlags = b[13]
		}
	case 1, 58:
		// Type and code, where NetFlow has them.
		if len(b) >= 2 {
			r.DstPort = binary.BigEndian.Uint16(b)
		}
	}
}
