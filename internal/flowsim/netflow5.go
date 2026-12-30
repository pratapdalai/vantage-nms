package flowsim

import (
	"fmt"
	"math"
	"time"
)

const (
	v5HeaderLen = 24
	v5RecordLen = 48

	// The format allows 30 records, which makes 1464 bytes. The datagram limit is
	// reached first, at 28.
	v5MaxRecords = (MaxDatagram - v5HeaderLen) / v5RecordLen

	// v5ModeRandom is the two bit sampling mode in front of the 14 bit interval. The
	// published table says the bits exist but not what they mean. One for
	// deterministic and two for random is the customary reading.
	v5ModeRandom  = 2
	v5MaxInterval = 1<<14 - 1

	// asTrans stands in for an AS number that needs more than 16 bits. A router
	// exporting v5 sends this reserved number (RFC 6793) and not the low half of the
	// real one, which would name some unrelated network.
	asTrans = 23456
)

func (e *Exporter) dataV5(now time.Time, flows []Flow) ([][]byte, error) {
	clock, err := e.clock(now)
	if err != nil {
		return nil, err
	}
	if e.Domain > math.MaxUint16 {
		return nil, fmt.Errorf("domain %d does not fit the engine type and engine ID of %s", e.Domain, e.Format)
	}
	var sampling uint16
	if e.sampled() {
		if e.Sampling > v5MaxInterval {
			return nil, fmt.Errorf("sampling 1 in %d does not fit the 14 bit interval of %s", e.Sampling, e.Format)
		}
		sampling = v5ModeRandom<<14 | uint16(e.Sampling)
	}

	var out [][]byte
	seq := e.Seq
	for start := 0; start < len(flows); start += v5MaxRecords {
		batch := flows[start:min(start+v5MaxRecords, len(flows))]

		b := make([]byte, 0, v5HeaderLen+len(batch)*v5RecordLen)
		b = put16(b, 5)
		b = put16(b, uint16(len(batch)))
		b = put32(b, e.uptimeMillis())
		b = put32(b, uint32(clock.Unix()))
		b = put32(b, uint32(clock.Nanosecond()))
		b = put32(b, seq)
		b = put16(b, uint16(e.Domain)) // engine_type, then engine_id
		b = put16(b, sampling)
		for i := range batch {
			if b, err = e.recordV5(b, &batch[i]); err != nil {
				return nil, fmt.Errorf("flow %d: %w", start+i, err)
			}
		}
		out = append(out, b)
		// The sequence counts flows, not datagrams, so that a receiver can tell how
		// many flows went missing.
		seq += uint32(len(batch))
	}
	e.Seq = seq
	return out, nil
}

func (e *Exporter) recordV5(b []byte, f *Flow) ([]byte, error) {
	if !f.Src.Is4() {
		return nil, fmt.Errorf("%s cannot carry the IPv6 addresses %s and %s", e.Format, f.Src, f.Dst)
	}
	if f.InIf > math.MaxUint16 || f.OutIf > math.MaxUint16 {
		return nil, fmt.Errorf("interfaces %d and %d do not both fit the 16 bits of %s", f.InIf, f.OutIf, e.Format)
	}
	if f.Bytes > math.MaxUint32 || f.Packets > math.MaxUint32 {
		return nil, fmt.Errorf("%d bytes in %d packets do not both fit the 32 bits of %s", f.Bytes, f.Packets, e.Format)
	}
	first, last, err := e.switched(f)
	if err != nil {
		return nil, err
	}

	b = append(b, f.Src.AsSlice()...)
	b = append(b, f.Dst.AsSlice()...)
	b = put32(b, 0) // nexthop, unknown
	b = put16(b, uint16(f.InIf))
	b = put16(b, uint16(f.OutIf))
	b = put32(b, uint32(f.Packets))
	b = put32(b, uint32(f.Bytes))
	b = put32(b, first)
	b = put32(b, last)
	b = put16(b, f.SrcPort)
	b = put16(b, f.DstPort)
	b = append(b, 0, f.TCPFlags, f.Proto, f.TOS) // pad1 comes first
	b = put16(b, as16(f.SrcAS))
	b = put16(b, as16(f.DstAS))
	b = append(b, 0, 0) // prefix lengths, unknown
	return put16(b, 0), nil
}

func as16(as uint32) uint16 {
	if as > math.MaxUint16 {
		return asTrans
	}
	return uint16(as)
}
