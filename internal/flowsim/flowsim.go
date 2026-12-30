// Package flowsim builds flow export datagrams the way a router or switch would.
//
// It exists so the flow collector can be tested against bytes that were laid out from
// the published formats rather than from the collector's own idea of them. A test that
// encodes and decodes with the same understanding passes even when that understanding
// is wrong. For the same reason nothing here imports the collector, and nothing in the
// collector should import this outside its tests.
//
// The layouts come from RFC 3954 (NetFlow v9), RFC 7011 (IPFIX), the IANA IPFIX
// information element registry, Cisco's published version 5 datagram tables and the
// sFlow version 5 specification.
//
// The exporter refuses what a format cannot carry instead of truncating it quietly. A
// harness that asks for one figure and unknowingly sends another would blame the
// collector for the difference.
package flowsim

import (
	"encoding/binary"
	"fmt"
	"math"
	"net/netip"
	"time"
)

// The values Exporter.Format accepts.
const (
	FormatNetFlow5 = "netflow5"
	FormatNetFlow9 = "netflow9"
	FormatIPFIX    = "ipfix"
	FormatSFlow    = "sflow"
)

// MaxDatagram is the largest datagram Data builds. It leaves room for IP and UDP
// headers inside a 1500 byte MTU, because exporters avoid fragmenting their exports.
const MaxDatagram = 1400

// samplerID is the sampler that SamplingOptions describes.
const samplerID = 1

const (
	protoICMP   = 1
	protoTCP    = 6
	protoUDP    = 17
	protoICMPv6 = 58
)

// Flow is one flow record, or for sFlow one sampled packet.
type Flow struct {
	Src, Dst netip.Addr
	// For ICMP, DstPort carries type*256+code, as NetFlow v5 does.
	SrcPort, DstPort     uint16
	Proto, TOS, TCPFlags uint8
	InIf, OutIf          uint32
	// Bytes and Packets are the figures put on the wire, before anybody scales them
	// for sampling. For sFlow, Bytes is the IP total length of the sampled packet and
	// Packets is ignored.
	Bytes, Packets uint64
	// Age is how long before the export the flow ended, Duration how long it lasted.
	// sFlow has no per-packet time, so it ignores both.
	Age, Duration time.Duration
	// Egress marks a flow metered on its way out. NetFlow v5 has no field for it and
	// sends the flow without the mark.
	Egress       bool
	SrcAS, DstAS uint32
	// SamplerID is sent by v9 and IPFIX when the exporter samples. Zero means the
	// sampler that SamplingOptions describes, so that a flow which does not name one
	// still refers to a sampler the collector can look up.
	SamplerID uint16
}

// Exporter is one simulated device. It is not safe for concurrent use, because the
// sequence number is the thing under test and has to follow the order of sending.
type Exporter struct {
	Format string
	// Domain is the v9 source ID, the IPFIX observation domain, the sFlow sub-agent,
	// and for v5 the engine type (high byte) and engine ID (low byte).
	Domain uint32
	// Sampling is N in one-out-of-N. Zero and one both mean every packet is counted.
	Sampling uint32
	// ClockOffset makes the exporter's wall clock wrong by this much. It does not
	// touch the uptime, which on a real device does not depend on the clock.
	ClockOffset time.Duration
	// Uptime is the time since boot at the moment of export. On the wire it is a 32
	// bit count of milliseconds, so a value beyond 49.7 days wraps as it really does.
	Uptime time.Duration
	// Seq is the sequence number of the next datagram.
	Seq uint32
	// Agent is the address an sFlow datagram names as its origin. Only sFlow has one.
	Agent netip.Addr
	// Expanded selects the expanded sFlow sample formats, which an agent has to use
	// once any ifIndex reaches 2^24.
	Expanded bool

	flowSamples    map[uint32]uint32 // sFlow flow sample sequence, per source interface
	counterSamples map[uint32]uint32 // sFlow counter sample sequence, likewise
}

// Templates returns the datagram that describes the data records, for the two formats
// that need describing. It is nil for v5 and sFlow, whose layouts are fixed.
func (e *Exporter) Templates(now time.Time) ([]byte, error) {
	switch e.Format {
	case FormatNetFlow9, FormatIPFIX:
		return e.templates(now)
	case FormatNetFlow5, FormatSFlow:
		return nil, nil
	}
	return nil, e.unknownFormat()
}

// SamplingOptions returns the datagram stating that sampler 1 picks one packet at
// random out of every Sampling. It is nil when nothing is sampled, and for v5 and
// sFlow, which state the rate alongside the data.
func (e *Exporter) SamplingOptions(now time.Time) ([]byte, error) {
	switch e.Format {
	case FormatNetFlow9, FormatIPFIX:
		if !e.sampled() {
			return nil, nil
		}
		return e.samplingOptions(now)
	case FormatNetFlow5, FormatSFlow:
		return nil, nil
	}
	return nil, e.unknownFormat()
}

// Data returns the flows in as many datagrams as they need, in the order given. On an
// error nothing is built and Seq does not move.
func (e *Exporter) Data(now time.Time, flows []Flow) ([][]byte, error) {
	for i := range flows {
		if err := flows[i].check(); err != nil {
			return nil, fmt.Errorf("flow %d: %w", i, err)
		}
	}
	switch e.Format {
	case FormatNetFlow5:
		return e.dataV5(now, flows)
	case FormatNetFlow9, FormatIPFIX:
		return e.dataTemplated(now, flows)
	case FormatSFlow:
		return e.dataSFlow(flows)
	}
	return nil, e.unknownFormat()
}

func (e *Exporter) unknownFormat() error {
	return fmt.Errorf("unknown flow format %q, want %s, %s, %s or %s",
		e.Format, FormatNetFlow5, FormatNetFlow9, FormatIPFIX, FormatSFlow)
}

func (e *Exporter) sampled() bool { return e.Sampling > 1 }

func (f *Flow) check() error {
	if !f.Src.IsValid() || !f.Dst.IsValid() {
		return fmt.Errorf("source and destination addresses are both required")
	}
	if f.Src.Is4() != f.Dst.Is4() {
		return fmt.Errorf("%s and %s are not of the same address family", f.Src, f.Dst)
	}
	// A flow from the future is what ClockOffset is for, so a negative age here is a
	// mistake in the caller rather than something worth sending.
	if f.Age < 0 || f.Duration < 0 {
		return fmt.Errorf("age %s and duration %s must not be negative", f.Age, f.Duration)
	}
	return nil
}

// clock returns the wall time the exporter believes it is.
func (e *Exporter) clock(now time.Time) (time.Time, error) {
	t := now.Add(e.ClockOffset)
	if s := t.Unix(); s < 0 || s > math.MaxUint32 {
		return time.Time{}, fmt.Errorf("export time %s does not fit 32 bits of Unix seconds", t.UTC())
	}
	return t, nil
}

// uptimeMillis is the uptime as sent. Converting to 32 bits wraps, which is what the
// counter does on a device that has been up for more than 49.7 days.
func (e *Exporter) uptimeMillis() uint32 { return uint32(e.Uptime.Milliseconds()) }

// switched returns the uptimes at which the flow's first and last packets were seen.
func (e *Exporter) switched(f *Flow) (first, last uint32, err error) {
	if f.Age+f.Duration > e.Uptime {
		return 0, 0, fmt.Errorf("flow began %s before the export but the exporter has only been up %s",
			f.Age+f.Duration, e.Uptime)
	}
	end := e.Uptime - f.Age
	return uint32((end - f.Duration).Milliseconds()), uint32(end.Milliseconds()), nil
}

func put16(b []byte, v uint16) []byte { return binary.BigEndian.AppendUint16(b, v) }
func put32(b []byte, v uint32) []byte { return binary.BigEndian.AppendUint32(b, v) }
func put64(b []byte, v uint64) []byte { return binary.BigEndian.AppendUint64(b, v) }

// pad4 rounds n up to a multiple of four.
func pad4(n int) int { return (n + 3) &^ 3 }

// align appends zeros up to a multiple of four bytes. Every header in these formats is
// itself a multiple of four, so aligning the datagram aligns the part within it.
func align(b []byte) []byte {
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	return b
}
