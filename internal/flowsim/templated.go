package flowsim

import (
	"fmt"
	"math"
	"time"
)

// Template IDs. The sampled layouts have IDs of their own because both RFCs forbid
// giving a live template ID a new layout, and a run with sampling can follow one
// without it from the same address.
const (
	templateIPv4        = 256
	templateIPv6        = 257
	templateOptions     = 258
	templateIPv4Sampled = 259
	templateIPv6Sampled = 260
)

// variable is the template length that announces a variable-length field (RFC 7011
// section 7).
const variable = 0xffff

// examplePEN is the enterprise number RFC 5612 reserves for documentation.
const examplePEN = 32473

// record is a flow with its times already worked out for the format in hand.
type record struct {
	*Flow
	first, last uint64
	sampler     uint8
}

// field is one entry of a template together with the way its value is written. Keeping
// the two side by side is what stops a template from describing something other than
// the record it is sent with.
type field struct {
	id, length uint16
	enterprise uint32 // zero for a field from the IANA registry
	put        func(b []byte, r *record) []byte
}

var (
	putBytes   = func(b []byte, r *record) []byte { return put64(b, r.Bytes) }
	putPackets = func(b []byte, r *record) []byte { return put64(b, r.Packets) }
	putProto   = func(b []byte, r *record) []byte { return append(b, r.Proto) }
	putTOS     = func(b []byte, r *record) []byte { return append(b, r.TOS) }
	putFlags8  = func(b []byte, r *record) []byte { return append(b, r.TCPFlags) }
	putFlags16 = func(b []byte, r *record) []byte { return put16(b, uint16(r.TCPFlags)) }
	putSrcPort = func(b []byte, r *record) []byte { return put16(b, r.SrcPort) }
	putDstPort = func(b []byte, r *record) []byte { return put16(b, r.DstPort) }
	putSrc     = func(b []byte, r *record) []byte { return append(b, r.Src.AsSlice()...) }
	putDst     = func(b []byte, r *record) []byte { return append(b, r.Dst.AsSlice()...) }
	putInIf    = func(b []byte, r *record) []byte { return put32(b, r.InIf) }
	putOutIf   = func(b []byte, r *record) []byte { return put32(b, r.OutIf) }
	putSrcAS   = func(b []byte, r *record) []byte { return put32(b, r.SrcAS) }
	putDstAS   = func(b []byte, r *record) []byte { return put32(b, r.DstAS) }
	putFirst32 = func(b []byte, r *record) []byte { return put32(b, uint32(r.first)) }
	putLast32  = func(b []byte, r *record) []byte { return put32(b, uint32(r.last)) }
	putFirst64 = func(b []byte, r *record) []byte { return put64(b, r.first) }
	putLast64  = func(b []byte, r *record) []byte { return put64(b, r.last) }
	putSampler = func(b []byte, r *record) []byte { return append(b, r.sampler) }
	putVersion = func(b []byte, r *record) []byte {
		if r.Src.Is4() {
			return append(b, 4)
		}
		return append(b, 6)
	}
	putDirection = func(b []byte, r *record) []byte {
		if r.Egress {
			return append(b, 1)
		}
		return append(b, 0)
	}
	putEnterprise = func(b []byte, _ *record) []byte { return put32(b, 0xdeadbeef) }

	// The name has a different length for different interfaces, so records of one set
	// differ in length and a receiver cannot divide the set by a fixed size.
	//
	// RFC 7011 allows two encodings of the length for a short value. The IPv4 template
	// uses the one octet form and the IPv6 template the three octet form, so that both
	// are exercised.
	putInName = func(b []byte, r *record) []byte {
		name := interfaceName(r.InIf)
		if r.Src.Is4() {
			b = append(b, byte(len(name)))
		} else {
			b = put16(append(b, 255), uint16(len(name)))
		}
		return append(b, name...)
	}
)

func interfaceName(ifIndex uint32) string { return fmt.Sprintf("if%d", ifIndex) }

// fields returns the template for one address family.
func (e *Exporter) fields(v4 bool) []field {
	srcID, dstID, addrLen := uint16(27), uint16(28), uint16(16)
	if v4 {
		srcID, dstID, addrLen = 8, 12, 4
	}

	var fs []field
	if e.Format == FormatNetFlow9 {
		fs = []field{
			{id: 1, length: 8, put: putBytes},
			{id: 2, length: 8, put: putPackets},
			{id: 4, length: 1, put: putProto},
			{id: 5, length: 1, put: putTOS},
			{id: 6, length: 1, put: putFlags8},
			{id: 7, length: 2, put: putSrcPort},
			{id: srcID, length: addrLen, put: putSrc},
			{id: 10, length: 4, put: putInIf},
			{id: 11, length: 2, put: putDstPort},
			{id: dstID, length: addrLen, put: putDst},
			{id: 14, length: 4, put: putOutIf},
			{id: 16, length: 4, put: putSrcAS},
			{id: 17, length: 4, put: putDstAS},
			{id: 21, length: 4, put: putLast32},
			{id: 22, length: 4, put: putFirst32},
			{id: 61, length: 1, put: putDirection},
		}
		if !v4 {
			// RFC 3954 has the collector assume version 4 when this field is absent.
			fs = append(fs, field{id: 60, length: 1, put: putVersion})
		}
	} else {
		fs = []field{
			{id: srcID, length: addrLen, put: putSrc},
			{id: dstID, length: addrLen, put: putDst},
			{id: 7, length: 2, put: putSrcPort},
			{id: 11, length: 2, put: putDstPort},
			{id: 4, length: 1, put: putProto},
			{id: 5, length: 1, put: putTOS},
			// tcpControlBits is 16 bits wide in the registry, unlike in v9.
			{id: 6, length: 2, put: putFlags16},
			{id: 10, length: 4, put: putInIf},
			{id: 14, length: 4, put: putOutIf},
			{id: 1, length: 8, put: putBytes},
			// The enterprise field deliberately reuses the number of octetDeltaCount.
			// A receiver that drops the enterprise number would take it for a byte
			// count, and the result is far enough off to be noticed.
			{id: 1, length: 4, enterprise: examplePEN, put: putEnterprise},
			{id: 2, length: 8, put: putPackets},
			// The variable-length field sits in the middle for the same reason: with
			// its length misread, everything after it comes out wrong.
			{id: 82, length: variable, put: putInName},
			{id: 152, length: 8, put: putFirst64},
			{id: 153, length: 8, put: putLast64},
			{id: 16, length: 4, put: putSrcAS},
			{id: 17, length: 4, put: putDstAS},
			{id: 61, length: 1, put: putDirection},
		}
	}
	if e.sampled() {
		fs = append(fs, field{id: 48, length: 1, put: putSampler})
	}
	return fs
}

func (e *Exporter) templateID(v4 bool) uint16 {
	switch {
	case v4 && e.sampled():
		return templateIPv4Sampled
	case v4:
		return templateIPv4
	case e.sampled():
		return templateIPv6Sampled
	}
	return templateIPv6
}

func (e *Exporter) templates(now time.Time) ([]byte, error) {
	templateSet, optionsSet := uint16(0), uint16(1)
	if e.Format == FormatIPFIX {
		templateSet, optionsSet = 2, 3
	}

	b := make([]byte, e.headerLen(), MaxDatagram)
	set := len(b)
	b = put32(b, uint32(templateSet)<<16) // the length is filled in by closeSet
	for _, v4 := range []bool{true, false} {
		fs := e.fields(v4)
		b = put16(b, e.templateID(v4))
		b = put16(b, uint16(len(fs)))
		for _, f := range fs {
			if f.enterprise != 0 {
				b = put16(b, f.id|0x8000)
				b = put16(b, f.length)
				b = put32(b, f.enterprise)
				continue
			}
			b = put16(b, f.id)
			b = put16(b, f.length)
		}
	}
	b = closeSet(b, set)

	set = len(b)
	b = put32(b, uint32(optionsSet)<<16)
	b = put16(b, templateOptions)
	if e.Format == FormatNetFlow9 {
		// v9 gives the size of the two lists in bytes, and its scope types are a
		// numbering of their own in which 1 is the whole system.
		b = put16(b, 4)
		b = put16(b, 12)
		b = put16(b, 1)
	} else {
		// IPFIX counts fields instead, the total including the scope, and the scope is
		// an ordinary information element, here observationDomainId.
		b = put16(b, 4)
		b = put16(b, 1)
		b = put16(b, 149)
	}
	b = put16(b, 4) // length of the scope field
	for _, f := range [][2]uint16{{48, 1}, {49, 1}, {50, 4}} {
		b = put16(b, f[0])
		b = put16(b, f[1])
	}
	b = closeSet(b, set)

	// Two templates and an options template are three records to the v9 count. IPFIX
	// counts only data records, of which there are none.
	records := 3
	if e.Format == FormatIPFIX {
		records = 0
	}
	return e.finish(now, b, records)
}

func (e *Exporter) samplingOptions(now time.Time) ([]byte, error) {
	b := make([]byte, e.headerLen(), 64)
	set := len(b)
	b = put32(b, templateOptions<<16)
	if e.Format == FormatNetFlow9 {
		b = put32(b, 0) // scope system: there is only one, so its value says nothing
	} else {
		b = put32(b, e.Domain)
	}
	b = append(b, samplerID, 2) // sampler ID, then mode 2 for random
	b = put32(b, e.Sampling)
	b = closeSet(b, set)
	return e.finish(now, b, 1)
}

func (e *Exporter) dataTemplated(now time.Time, flows []Flow) ([][]byte, error) {
	clock, err := e.clock(now)
	if err != nil {
		return nil, err
	}

	// Encode everything before framing anything, so that an unusable flow is found
	// before the sequence number has moved.
	encoded := make([][]byte, len(flows))
	for i := range flows {
		r := record{Flow: &flows[i], sampler: samplerID}
		if r.SamplerID > math.MaxUint8 {
			return nil, fmt.Errorf("flow %d: sampler ID %d does not fit the 8 bits of field 48", i, r.SamplerID)
		}
		if r.SamplerID != 0 {
			r.sampler = uint8(r.SamplerID)
		}
		if e.Format == FormatNetFlow9 {
			first, last, err := e.switched(r.Flow)
			if err != nil {
				return nil, fmt.Errorf("flow %d: %w", i, err)
			}
			r.first, r.last = uint64(first), uint64(last)
		} else {
			end := clock.Add(-r.Age)
			r.first, r.last = uint64(end.Add(-r.Duration).UnixMilli()), uint64(end.UnixMilli())
		}
		for _, f := range e.fields(r.Src.Is4()) {
			encoded[i] = f.put(encoded[i], &r)
		}
	}

	var (
		out     [][]byte
		b       []byte
		set     int    // where the open set starts
		setID   uint16 // zero when no set is open
		records int
	)
	flush := func() error {
		if records == 0 {
			return nil
		}
		b, err := e.finish(now, closeSet(b, set), records)
		if err != nil {
			return err
		}
		out = append(out, b)
		return nil
	}
	for i, rec := range encoded {
		id := e.templateID(flows[i].Src.Is4())
		size := len(b) + len(rec)
		if id != setID {
			size = pad4(len(b)) + 4 + len(rec)
		}
		if records > 0 && pad4(size) > MaxDatagram {
			if err := flush(); err != nil {
				return nil, err
			}
			records = 0
		}
		if records == 0 {
			b, setID = make([]byte, e.headerLen(), MaxDatagram), 0
		}
		if id != setID {
			if setID != 0 {
				b = closeSet(b, set)
			}
			set, setID = len(b), id
			b = put32(b, uint32(id)<<16)
		}
		b = append(b, rec...)
		records++
	}
	if err := flush(); err != nil {
		return nil, err
	}
	return out, nil
}

// closeSet pads the set that starts at the given offset and fills in its length, which
// in both formats includes the padding.
func closeSet(b []byte, start int) []byte {
	b = align(b)
	n := uint16(len(b) - start)
	b[start+2], b[start+3] = byte(n>>8), byte(n)
	return b
}

func (e *Exporter) headerLen() int {
	if e.Format == FormatIPFIX {
		return 16
	}
	return 20
}

// finish writes the header into the space left for it and advances the sequence. The
// count of records is what v9 states in the header and what IPFIX adds to its sequence,
// options data included in both cases.
func (e *Exporter) finish(now time.Time, b []byte, records int) ([]byte, error) {
	clock, err := e.clock(now)
	if err != nil {
		return nil, err
	}
	h := b[:0]
	if e.Format == FormatIPFIX {
		h = put16(h, 10)
		h = put16(h, uint16(len(b)))
		h = put32(h, uint32(clock.Unix()))
		h = put32(h, e.Seq)
		put32(h, e.Domain)
		e.Seq += uint32(records)
		return b, nil
	}
	h = put16(h, 9)
	h = put16(h, uint16(records))
	h = put32(h, e.uptimeMillis())
	h = put32(h, uint32(clock.Unix()))
	h = put32(h, e.Seq)
	put32(h, e.Domain)
	e.Seq++
	return b, nil
}
