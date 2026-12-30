// Package flow receives traffic records -- NetFlow v5 and v9, IPFIX and sFlow -- and
// turns them into an account of who used which link.
//
// An interface counter says a link is full. It cannot say with what. The devices
// already know, and will send it to anybody who listens; the work is in not lying about
// what they sent. Four things make a flow collector wrong while it looks right, and the
// package is arranged around them:
//
//   - Sampling. A router that looks at one packet in a thousand reports a thousandth of
//     the traffic. The rate it samples at arrives separately, and possibly later. Figures
//     without a known rate are marked, never shown as if they were whole.
//
//   - Templates. NetFlow v9 and IPFIX describe their own layout in a message that is
//     repeated every few minutes. Data that arrives before its description is kept until
//     the description comes, or a restart of this server would cost half an hour of it.
//
//   - Double counting. A conversation that crosses three routers is reported three
//     times. Adding the three up is the commonest wrong number in this field.
//
//   - Loss. The transport is UDP. Every format carries a sequence number, so what went
//     missing can be counted, and is.
package flow

import (
	"net/netip"
	"time"
)

// Direction is where on the interface a packet was when it was observed.
type Direction int8

// Directions. Most exporters that say nothing observe packets as they come in, but what
// was not said is not claimed.
const (
	DirUnknown Direction = -1
	DirIngress Direction = 0
	DirEgress  Direction = 1
)

func (d Direction) String() string {
	switch d {
	case DirIngress:
		return "ingress"
	case DirEgress:
		return "egress"
	}
	return "unknown"
}

// Record is one flow as an exporter reported it, or one sampled packet.
type Record struct {
	Src, Dst         netip.Addr
	SrcPort, DstPort uint16
	Proto            uint8
	TOS              uint8
	TCPFlags         uint8

	// InIf and OutIf are ifIndex values, 0 where the exporter does not know one.
	InIf, OutIf uint32
	Direction   Direction

	// Bytes and Packets have been multiplied by Sampling already. Bytes are counted from
	// the IP header, as NetFlow does.
	Bytes, Packets uint64
	// Sampling is one packet in how many was looked at: 1 if every packet was, 0 if
	// nothing says.
	Sampling uint32
	// Unscaled is a record that names a sampler nobody has described. Its figures are too
	// small by an unknown factor.
	Unscaled bool

	SrcAS, DstAS uint32

	// Start and End are in this collector's time. See clock.
	Start, End time.Time
}

// reversed is the other half of a record that describes both ways of a conversation.
func (r Record) reversed(bytes, packets uint64) Record {
	r.Src, r.Dst = r.Dst, r.Src
	r.SrcPort, r.DstPort = r.DstPort, r.SrcPort
	r.InIf, r.OutIf = r.OutIf, r.InIf
	r.SrcAS, r.DstAS = r.DstAS, r.SrcAS
	r.Bytes, r.Packets = bytes, packets
	r.Direction = DirUnknown
	return r
}

// maxFlowSpan is the longest a flow is taken to have lasted, and the longest ago it can
// have ended. Exporters report a long conversation in pieces, of half an hour at most by
// default. Anything longer is a broken clock or a broken record.
const maxFlowSpan = time.Hour

// clock places a flow in the collector's time.
//
// The exporter's own clock is not believed, because network equipment is famous for not
// having a right one, and does not have to be: it says when it sent the record and when
// the flow ended by the same clock, so the difference between the two is right whatever
// the clock says. That is counted back from the moment the record arrived.
func clock(received time.Time, age, lasted time.Duration) (start, end time.Time) {
	age = min(max(age, 0), maxFlowSpan)
	lasted = min(max(lasted, 0), maxFlowSpan)
	end = received.Add(-age)
	return end.Add(-lasted), end
}
