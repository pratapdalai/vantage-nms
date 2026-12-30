package flowsim

import (
	"fmt"
	"maps"
)

const (
	sampledHeaderLen = 128
	ethernetLen      = 14
	fcsLen           = 4
	minFrameLen      = 64

	// compactLimit is where the specification makes the expanded formats mandatory.
	compactLimit = 1 << 24
	// noInterface says a packet began or ended in the device itself.
	noInterface = 0x3fffffff
)

func (e *Exporter) dataSFlow(flows []Flow) ([][]byte, error) {
	if !e.Agent.IsValid() {
		return nil, fmt.Errorf("%s needs an agent address", e.Format)
	}

	seq := e.Seq
	flowSeq, counterSeq := maps.Clone(e.flowSamples), maps.Clone(e.counterSamples)
	if flowSeq == nil {
		flowSeq, counterSeq = map[uint32]uint32{}, map[uint32]uint32{}
	}

	var out [][]byte
	var b []byte
	var countAt int
	var samples uint32
	flush := func() {
		if samples == 0 {
			return
		}
		putAt32(b, countAt, samples)
		out = append(out, b)
		seq++
		samples = 0
	}
	for i := range flows {
		f := &flows[i]
		if err := e.checkSFlow(f); err != nil {
			return nil, fmt.Errorf("flow %d: %w", i, err)
		}
		source := f.source()
		flowSeq[source]++
		sample, err := e.flowSample(f, flowSeq[source])
		if err != nil {
			return nil, fmt.Errorf("flow %d: %w", i, err)
		}
		if len(b)+len(sample) > MaxDatagram {
			flush()
		}
		if samples == 0 {
			b, countAt = e.sflowHeader(seq)
			// The counter sample goes in front, so a receiver that cannot step over it
			// finds no flows at all rather than all but the last.
			counterSeq[source]++
			b = append(b, e.counterSample(source, counterSeq[source])...)
			samples = 1
		}
		b = append(b, sample...)
		samples++
	}
	flush()

	e.Seq, e.flowSamples, e.counterSamples = seq, flowSeq, counterSeq
	return out, nil
}

// source is the interface the sample was taken on.
func (f *Flow) source() uint32 {
	if f.Egress {
		return f.OutIf
	}
	return f.InIf
}

func (e *Exporter) checkSFlow(f *Flow) error {
	if e.Expanded {
		return nil
	}
	if f.source() >= compactLimit {
		return fmt.Errorf("source interface %d needs the expanded sample format", f.source())
	}
	if f.InIf >= compactLimit && f.InIf != noInterface {
		return fmt.Errorf("input interface %d needs the expanded sample format", f.InIf)
	}
	// The two top bits of the output word are a format, not part of the number: 1 is a
	// discarded packet and 2 is several interfaces. They pass through, so that a caller
	// can send 0x40000102 for a packet an ACL dropped.
	if low := f.OutIf & noInterface; low >= compactLimit && low != noInterface {
		return fmt.Errorf("output interface %#x needs the expanded sample format", f.OutIf)
	}
	return nil
}

func (e *Exporter) sflowHeader(seq uint32) (b []byte, countAt int) {
	b = make([]byte, 0, MaxDatagram)
	b = put32(b, 5)
	if agent := e.Agent.Unmap(); agent.Is4() {
		b = put32(b, 1)
		b = append(b, agent.AsSlice()...)
	} else {
		b = put32(b, 2)
		b = append(b, agent.AsSlice()...)
	}
	b = put32(b, e.Domain)
	b = put32(b, seq)
	b = put32(b, e.uptimeMillis())
	return put32(b, 0), len(b)
}

func (e *Exporter) flowSample(f *Flow, seq uint32) ([]byte, error) {
	header, frameLen, err := sampledPacket(f)
	if err != nil {
		return nil, err
	}
	rate := max(e.Sampling, 1)

	var b []byte
	b = e.putSource(put32(b, seq), f.source())
	b = put32(b, rate)
	b = put32(b, seq*rate) // sample_pool: what this many samples were drawn from
	b = put32(b, 0)        // drops
	if e.Expanded {
		b = put32(put32(b, 0), f.InIf)
		b = put32(put32(b, 0), f.OutIf)
	} else {
		b = put32(b, f.InIf)
		b = put32(b, f.OutIf)
	}
	b = put32(b, 1) // one flow record

	var raw []byte
	raw = put32(raw, 1) // header_protocol: Ethernet
	raw = put32(raw, frameLen)
	raw = put32(raw, fcsLen) // stripped: the checksum counts as received but is not sent
	raw = put32(raw, uint32(len(header)))
	raw = align(append(raw, header...))

	const rawPacketHeader = 1
	b = putOpaque(b, rawPacketHeader, raw)
	if e.Expanded {
		return putOpaque(nil, 3, b), nil
	}
	return putOpaque(nil, 1, b), nil
}

// counterSample reports the generic interface counters of one interface. The figures
// are arbitrary: the sample is there to be skipped.
func (e *Exporter) counterSample(ifIndex, seq uint32) []byte {
	var c []byte
	c = put32(c, ifIndex)
	c = put32(c, 6) // ifType: ethernetCsmacd
	c = put64(c, 1_000_000_000)
	c = put32(c, 1) // full duplex
	c = put32(c, 3) // administratively and operationally up
	c = put64(c, 123_456_789)
	for _, v := range []uint32{100_000, 10, 20, 0, 0, 0} { // unicast to unknown protocols
		c = put32(c, v)
	}
	c = put64(c, 987_654_321)
	for _, v := range []uint32{200_000, 30, 40, 0, 0} { // unicast to errors
		c = put32(c, v)
	}
	c = put32(c, 0) // not promiscuous

	b := e.putSource(put32(nil, seq), ifIndex)
	b = put32(b, 1) // one counter record
	const genericInterfaceCounters = 1
	b = putOpaque(b, genericInterfaceCounters, c)
	if e.Expanded {
		return putOpaque(nil, 4, b)
	}
	return putOpaque(nil, 2, b)
}

// putSource writes a source of type 0, an ifIndex. The compact form packs the type into
// the top byte, where a zero leaves nothing to see.
func (e *Exporter) putSource(b []byte, ifIndex uint32) []byte {
	if e.Expanded {
		b = put32(b, 0)
	}
	return put32(b, ifIndex)
}

// putOpaque writes a data format of enterprise 0, the length, and the body. Callers
// pass bodies that are already a multiple of four, as XDR requires.
func putOpaque(b []byte, format uint32, body []byte) []byte {
	b = put32(b, format)
	b = put32(b, uint32(len(body)))
	return append(b, body...)
}

func putAt32(b []byte, at int, v uint32) { put32(b[:at], v) }

// sampledPacket builds the start of the Ethernet frame the flow describes and returns
// it with the length the whole frame had on the network.
func sampledPacket(f *Flow) (header []byte, frameLen uint32, err error) {
	l4 := layer4(f)
	ipLen, maxLen := 20, 65535
	if !f.Src.Is4() {
		ipLen, maxLen = 40, 40+65535
	}
	if f.Bytes < uint64(ipLen+len(l4)) || f.Bytes > uint64(maxLen) {
		return nil, 0, fmt.Errorf("an IP packet of protocol %d cannot be %d bytes long, want %d to %d",
			f.Proto, f.Bytes, ipLen+len(l4), maxLen)
	}
	payloadLen := int(f.Bytes) - ipLen

	// Locally administered addresses, which no vendor can own.
	b := []byte{0x02, 0, 0, 0, 0, 0x02, 0x02, 0, 0, 0, 0, 0x01}
	if f.Src.Is4() {
		b = put16(b, 0x0800)
		ip := []byte{0x45, f.TOS}
		ip = put16(ip, uint16(f.Bytes))
		ip = put32(ip, 0) // identification, flags and fragment offset
		ip = append(ip, 64, f.Proto, 0, 0)
		ip = append(ip, f.Src.AsSlice()...)
		ip = append(ip, f.Dst.AsSlice()...)
		sum := checksum(ip)
		ip[10], ip[11] = byte(sum>>8), byte(sum)
		b = append(b, ip...)
	} else {
		b = put16(b, 0x86dd)
		b = put32(b, 6<<28|uint32(f.TOS)<<20)
		b = put16(b, uint16(payloadLen))
		b = append(b, f.Proto, 64)
		b = append(b, f.Src.AsSlice()...)
		b = append(b, f.Dst.AsSlice()...)
	}
	b = append(b, fillChecksum(f, l4, payloadLen)...)

	// A short packet is padded to the smallest Ethernet frame. This is why a receiver
	// has to take the packet length from the IP header and not from the frame length.
	frame := max(ethernetLen+int(f.Bytes)+fcsLen, minFrameLen)
	captured := min(frame-fcsLen, sampledHeaderLen)
	for len(b) < captured {
		b = append(b, 0)
	}
	return b[:captured], uint32(frame), nil
}

func (f *Flow) isICMP() bool { return f.Proto == protoICMP || f.Proto == protoICMPv6 }

// layer4 returns the transport header with its checksum still zero. A protocol without
// ports gets none, and the sample then shows only the IP header and zeros.
func layer4(f *Flow) []byte {
	var b []byte
	switch {
	case f.Proto == protoTCP:
		b = put16(b, f.SrcPort)
		b = put16(b, f.DstPort)
		b = put32(b, 1)                    // sequence number
		b = put32(b, 0)                    // acknowledgement number
		b = append(b, 5<<4, f.TCPFlags)    // five words of header, no options
		return append(b, 0xff, 0xff, 0, 0, // window and checksum
			0, 0) // urgent pointer
	case f.Proto == protoUDP:
		b = put16(b, f.SrcPort)
		b = put16(b, f.DstPort)
		return put32(b, 0) // length and checksum
	case f.isICMP():
		b = put16(b, f.DstPort) // type and code
		return append(b, 0, 0, 0, 0, 0, 1)
	}
	return nil
}

// fillChecksum completes the transport header. The payload is all zeros and so adds
// nothing to the sum, which leaves the header and the pseudo header.
func fillChecksum(f *Flow, l4 []byte, payloadLen int) []byte {
	var at int
	switch {
	case f.Proto == protoTCP:
		at = 16
	case f.Proto == protoUDP:
		at = 6
		l4[4], l4[5] = byte(payloadLen>>8), byte(payloadLen)
	case f.isICMP():
		at = 2
	default:
		return l4
	}

	var pseudo []byte
	if f.Proto != protoICMP { // only ICMP for IPv4 does without one
		pseudo = append(pseudo, f.Src.AsSlice()...)
		pseudo = append(pseudo, f.Dst.AsSlice()...)
		pseudo = put32(pseudo, uint32(payloadLen))
		pseudo = put32(pseudo, uint32(f.Proto))
	}
	sum := checksum(append(pseudo, l4...))
	if sum == 0 && f.Proto == protoUDP {
		sum = 0xffff // zero would mean that no checksum was computed
	}
	l4[at], l4[at+1] = byte(sum>>8), byte(sum)
	return l4
}

// checksum is the Internet checksum of an even number of bytes.
func checksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(b[i])<<8 | uint32(b[i+1])
	}
	for sum > 0xffff {
		sum = sum>>16 + sum&0xffff
	}
	return ^uint16(sum)
}
