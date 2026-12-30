package flowsim

import (
	"bytes"
	"encoding/hex"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// The expected bytes in these tests were worked out from the published layouts, field
// by field, and written down as literals. Nothing here decodes a datagram through the
// package's own tables, because that would only show that the package agrees with
// itself.

// export is 2023-11-14 22:13:20.5 UTC, 1700000000 or 0x6553f100 seconds.
var export = time.Unix(1700000000, 500_000_000)

func flow4() Flow {
	return Flow{
		Src: netip.MustParseAddr("10.1.2.3"), Dst: netip.MustParseAddr("192.0.2.9"),
		SrcPort: 0xc001, DstPort: 443, Proto: 6, TOS: 0xb8, TCPFlags: 0x1b,
		InIf: 3, OutIf: 4, Bytes: 0x11223344, Packets: 0x556677,
		Age: 2 * time.Second, Duration: 5 * time.Second,
		SrcAS: 64500, DstAS: 64501,
	}
}

func flow6() Flow {
	f := flow4()
	f.Src = netip.MustParseAddr("2001:db8::1")
	f.Dst = netip.MustParseAddr("2001:db8::2")
	return f
}

// unhex turns a commented layout into bytes. Everything after a '#' is a note.
func unhex(t *testing.T, layout string) []byte {
	t.Helper()
	var digits strings.Builder
	for _, line := range strings.Split(layout, "\n") {
		line, _, _ = strings.Cut(line, "#")
		digits.WriteString(strings.Join(strings.Fields(line), ""))
	}
	b, err := hex.DecodeString(digits.String())
	if err != nil {
		t.Fatalf("bad layout: %v", err)
	}
	return b
}

func same(t *testing.T, got, want []byte) {
	t.Helper()
	if bytes.Equal(got, want) {
		return
	}
	at := 0
	for at < len(got) && at < len(want) && got[at] == want[at] {
		at++
	}
	t.Fatalf("differs at offset %d (got %d bytes, want %d)\ngot\n%swant\n%s",
		at, len(got), len(want), hex.Dump(got), hex.Dump(want))
}

func one(t *testing.T, e *Exporter, flows ...Flow) []byte {
	t.Helper()
	out, err := e.Data(export, flows)
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != 1 {
		t.Fatalf("got %d datagrams, want 1", len(out))
	}
	return out[0]
}

func TestNetFlow5(t *testing.T) {
	e := &Exporter{Format: "netflow5", Domain: 0x0102, Sampling: 100, Uptime: time.Hour, Seq: 7}
	f := flow4()
	f.DstAS = 4200000000
	// Uptime 3600000 ms is 0x36ee80. The flow ended at 3598000 and began at 3593000.
	same(t, one(t, e, f), unhex(t, `
		0005 0001          # 0  version, count
		0036ee80           # 4  SysUptime
		6553f100 1dcd6500  # 8  seconds, 500000000 nanoseconds
		00000007           # 16 flow_sequence
		01 02              # 20 engine_type, engine_id
		8064               # 22 mode 2 in the top two bits, interval 100
		0a010203 c0000209  # 0  srcaddr, dstaddr
		00000000           # 8  nexthop
		0003 0004          # 12 input, output
		00556677 11223344  # 16 dPkts, then dOctets
		0036d328 0036e6b0  # 24 First, then Last
		c001 01bb          # 32 ports
		00 1b 06 b8        # 36 pad1, tcp_flags, prot, tos
		fbf4 5ba0          # 40 AS 64500, AS_TRANS for a number above 16 bits
		00 00 0000         # 44 masks, pad2
	`))
	if e.Seq != 8 {
		t.Errorf("Seq = %d, want 8", e.Seq)
	}
}

func TestNetFlow5SplitsAndCountsFlows(t *testing.T) {
	e := &Exporter{Format: "netflow5", Uptime: time.Hour, Seq: 100}
	out, err := e.Data(export, repeat(flow4(), 60))
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != 3 {
		t.Fatalf("got %d datagrams, want 3", len(out))
	}
	for i, want := range []struct{ size, count, seq int }{
		{24 + 28*48, 28, 100}, {24 + 28*48, 28, 128}, {24 + 4*48, 4, 156},
	} {
		if len(out[i]) != want.size || int(out[i][3]) != want.count || int(out[i][19]) != want.seq {
			t.Errorf("datagram %d: %d bytes, count %d, sequence %d, want %+v",
				i, len(out[i]), out[i][3], out[i][19], want)
		}
	}
	if e.Seq != 160 {
		t.Errorf("Seq = %d, want 160", e.Seq)
	}
}

func TestNetFlow9Templates(t *testing.T) {
	e := &Exporter{Format: "netflow9", Domain: 0xa0b0c0d0, Uptime: time.Hour, Seq: 5}
	got, err := e.Templates(export)
	if err != nil {
		t.Fatal(err)
	}
	same(t, got, unhex(t, `
		0009 0003                    # 0  version, three records
		0036ee80 6553f100            # 4  uptime, seconds
		00000005 a0b0c0d0            # 12 sequence, source ID
		0000 0090                    # 20 template flowset, 4 + (4+16*4) + (4+17*4) = 144
		0100 0010                    # IPv4 template, 16 fields
		0001 0008  0002 0008  0004 0001  0005 0001
		0006 0001  0007 0002  0008 0004  000a 0004
		000b 0002  000c 0004  000e 0004  0010 0004
		0011 0004  0015 0004  0016 0004  003d 0001
		0101 0011                    # IPv6 template, 17 fields
		0001 0008  0002 0008  0004 0001  0005 0001
		0006 0001  0007 0002  001b 0010  000a 0004
		000b 0002  001c 0010  000e 0004  0010 0004
		0011 0004  0015 0004  0016 0004  003d 0001
		003c 0001                    # IP_PROTOCOL_VERSION
		0001 001c                    # options template flowset, 28 bytes with padding
		0102 0004 000c               # ID 258, 4 bytes of scope, 12 bytes of options
		0001 0004                    # scope system
		0030 0001  0031 0001  0032 0004
		0000                         # padding, counted in the length
	`))
	if e.Seq != 6 {
		t.Errorf("Seq = %d, want 6: v9 counts every datagram", e.Seq)
	}
}

func TestNetFlow9Data(t *testing.T) {
	e := &Exporter{Format: "netflow9", Domain: 9, Uptime: time.Hour, Seq: 5}
	f6 := flow6()
	f6.Egress = true
	same(t, one(t, e, flow4(), f6), unhex(t, `
		0009 0002 0036ee80 6553f100 00000005 00000009
		0100 003c                    # 4 + 56, no padding needed
		0000000011223344 0000000000556677
		06 b8 1b c001                # protocol, tos, flags, source port
		0a010203 00000003            # source address, input
		01bb c0000209 00000004       # destination port and address, output
		0000fbf4 0000fbf5            # AS numbers
		0036e6b0 0036d328            # LAST_SWITCHED (21) before FIRST_SWITCHED (22)
		00                           # ingress
		0101 0058                    # 4 + 81 + 3 of padding
		0000000011223344 0000000000556677
		06 b8 1b c001
		20010db8000000000000000000000001 00000003
		01bb 20010db8000000000000000000000002 00000004
		0000fbf4 0000fbf5
		0036e6b0 0036d328
		01                           # egress
		06                           # IP version
		000000
	`))
	if e.Seq != 6 {
		t.Errorf("Seq = %d, want 6", e.Seq)
	}
}

func TestNetFlow9Sampling(t *testing.T) {
	e := &Exporter{Format: "netflow9", Domain: 9, Sampling: 1000, Uptime: time.Hour}
	got, err := e.SamplingOptions(export)
	if err != nil {
		t.Fatal(err)
	}
	same(t, got, unhex(t, `
		0009 0001 0036ee80 6553f100 00000000 00000009
		0102 0010            # options data, 4 + 10 + 2 of padding
		00000000             # scope
		01 02 000003e8       # sampler 1, random, one out of 1000
		0000
	`))

	d := one(t, e, flow4())
	// 20 of header, 4 of flowset header, 56 of fields, then the sampler ID.
	if d[20] != 0x01 || d[21] != 0x03 || d[80] != 1 || len(d) != 84 {
		t.Errorf("sampled record is wrong:\n%s", hex.Dump(d))
	}
	tm, err := e.Templates(export)
	if err != nil {
		t.Fatal(err)
	}
	// The IPv4 template starts at 24 and its 17th field at 24+4+16*4.
	same(t, tm[24:28], []byte{0x01, 0x03, 0, 17})
	same(t, tm[92:96], []byte{0, 48, 0, 1})
}

func TestIPFIXTemplates(t *testing.T) {
	e := &Exporter{Format: "ipfix", Domain: 9, Seq: 5}
	got, err := e.Templates(export)
	if err != nil {
		t.Fatal(err)
	}
	same(t, got, unhex(t, `
		000a 00d0                    # 0  version, length of the whole message
		6553f100 00000005 00000009   # 4  export time, sequence, domain
		0002 00a4                    # template set, 4 + 2*(4 + 18*4 + 4)
		0100 0012                    # IPv4 template, 18 fields
		0008 0004  000c 0004  0007 0002  000b 0002
		0004 0001  0005 0001  0006 0002  000a 0004
		000e 0004  0001 0008
		8001 0004 00007ed9           # enterprise bit, element 1, enterprise 32473
		0002 0008
		0052 ffff                    # interfaceName, variable length
		0098 0008  0099 0008  0010 0004  0011 0004
		003d 0001
		0101 0012                    # IPv6 template
		001b 0010  001c 0010  0007 0002  000b 0002
		0004 0001  0005 0001  0006 0002  000a 0004
		000e 0004  0001 0008
		8001 0004 00007ed9
		0002 0008
		0052 ffff
		0098 0008  0099 0008  0010 0004  0011 0004
		003d 0001
		0003 001c                    # options template set
		0102 0004 0001               # ID 258, four fields, the first a scope
		0095 0004                    # observationDomainId
		0030 0001  0031 0001  0032 0004
		0000
	`))
	if e.Seq != 5 {
		t.Errorf("Seq = %d, want 5: templates are not data records", e.Seq)
	}
}

func TestIPFIXData(t *testing.T) {
	e := &Exporter{Format: "ipfix", Domain: 9, Seq: 5}
	f4 := flow4()
	f4.InIf = 1234
	// The end is 1699999998500 ms, 0x18bcfe56224, and the start 5000 ms earlier.
	same(t, one(t, e, f4, flow6()), unhex(t, `
		000a 00c8 6553f100 00000005 00000009
		0100 0050                    # 4 + 76, no padding needed
		0a010203 c0000209 c001 01bb
		06 b8 001b                   # tcpControlBits is two octets here
		000004d2 00000004
		0000000011223344
		deadbeef                     # the enterprise field
		0000000000556677
		06 696631323334              # one octet of length, "if1234"
		0000018bcfe54e9c 0000018bcfe56224
		0000fbf4 0000fbf5
		00
		0101 0068                    # 4 + 99 + 1 of padding
		20010db8000000000000000000000001 20010db8000000000000000000000002
		c001 01bb 06 b8 001b
		00000003 00000004
		0000000011223344 deadbeef 0000000000556677
		ff 0003 696633               # three octets of length, "if3"
		0000018bcfe54e9c 0000018bcfe56224
		0000fbf4 0000fbf5
		00                           # ingress
		00                           # padding
	`))
	if e.Seq != 7 {
		t.Errorf("Seq = %d, want 7: two data records", e.Seq)
	}
}

func TestIPFIXSampling(t *testing.T) {
	e := &Exporter{Format: "ipfix", Domain: 9, Sampling: 1000, Seq: 5}
	got, err := e.SamplingOptions(export)
	if err != nil {
		t.Fatal(err)
	}
	same(t, got, unhex(t, `
		000a 0020 6553f100 00000005 00000009
		0102 0010 00000009 01 02 000003e8 0000
	`))
	if e.Seq != 6 {
		t.Errorf("Seq = %d, want 6: options data are data records", e.Seq)
	}
}

func TestClockOffsetMovesTheClockAndNotTheUptime(t *testing.T) {
	const wrong = "6553ff10" // one hour later than 6553f100
	for format, at := range map[string]int{"netflow5": 8, "netflow9": 8, "ipfix": 4} {
		e := &Exporter{Format: format, Uptime: time.Hour, ClockOffset: time.Hour}
		d := one(t, e, flow4())
		if got := hex.EncodeToString(d[at : at+4]); got != wrong {
			t.Errorf("%s: export time %s, want %s", format, got, wrong)
		}
		if format != "ipfix" && hex.EncodeToString(d[4:8]) != "0036ee80" {
			t.Errorf("%s: uptime moved to %x", format, d[4:8])
		}
	}
}

func TestUptimeWraps(t *testing.T) {
	// 2^32 ms is 49d 17h 2m 47.296s. One second later the counter reads 1000, and a
	// flow that ended two seconds ago ended before the wrap.
	e := &Exporter{Format: "netflow5", Uptime: (1<<32 + 1000) * time.Millisecond}
	d := one(t, e, flow4())
	same(t, d[4:8], []byte{0, 0, 0x03, 0xe8})
	same(t, d[24+28:24+32], []byte{0xff, 0xff, 0xfc, 0x18})
}

func TestTemplatedSplitsAndKeepsOrder(t *testing.T) {
	for _, tc := range []struct {
		format     string
		headerLen  int
		seqAt      int
		seqPerFlow bool
	}{{"netflow9", 20, 12, false}, {"ipfix", 16, 8, true}} {
		t.Run(tc.format, func(t *testing.T) {
			var flows []Flow
			for i := range 100 {
				f := flow4()
				if i%7 > 3 {
					f = flow6()
				}
				f.InIf = uint32(1000 + i)
				flows = append(flows, f)
			}
			e := &Exporter{Format: tc.format, Uptime: time.Hour}
			out, err := e.Data(export, flows)
			if err != nil {
				t.Fatal(err)
			}
			if len(out) < 2 {
				t.Fatalf("got %d datagrams", len(out))
			}
			next := 0
			for i, d := range out {
				if len(d) > 1400 || len(d)%4 != 0 {
					t.Errorf("datagram %d is %d bytes", i, len(d))
				}
				wantSeq := i
				if tc.seqPerFlow {
					wantSeq = next
				}
				if got := int(d[tc.seqAt+2])<<8 | int(d[tc.seqAt+3]); got != wantSeq {
					t.Errorf("datagram %d has sequence %d, want %d", i, got, wantSeq)
				}
				// The sets have to fill the datagram exactly.
				at := tc.headerLen
				for at < len(d) {
					at += int(d[at+2])<<8 | int(d[at+3])
				}
				if at != len(d) {
					t.Errorf("datagram %d: sets end at %d of %d", i, at, len(d))
				}
				// Interface numbers 1000 to 1099 occur nowhere else in a record.
				start := next
				for next < len(flows) && bytes.Contains(d, []byte{0, 0, byte((1000 + next) >> 8), byte(1000 + next)}) {
					next++
				}
				if tc.format == "netflow9" && int(d[3]) != next-start {
					t.Errorf("datagram %d counts %d records, want %d", i, d[3], next-start)
				}
			}
			if next != len(flows) {
				t.Errorf("found the first %d flows of %d in order", next, len(flows))
			}
		})
	}
}

func TestSFlowCompact(t *testing.T) {
	e := &Exporter{Format: "sflow", Domain: 2, Sampling: 512, Uptime: time.Hour, Seq: 9,
		Agent: netip.MustParseAddr("192.0.2.1")}
	f := flow4()
	f.Bytes, f.TCPFlags = 1500, 0x10
	d := one(t, e, f)

	same(t, d[:28], unhex(t, `
		00000005                     # version
		00000001 c0000201            # agent address, IPv4
		00000002 00000009 0036ee80   # sub-agent, sequence, uptime
		00000002                     # two samples
	`))
	same(t, d[28:56], unhex(t, `
		00000002 0000006c            # counter sample, 108 bytes
		00000001 00000003            # its own sequence, source ifIndex 3
		00000001 00000001 00000058   # one record, generic counters, 88 bytes
	`))
	same(t, d[56:60], []byte{0, 0, 0, 3})
	// 56 + 88 is where the flow sample starts.
	same(t, d[144:208], unhex(t, `
		00000001 000000b8            # flow sample, 32 + 8 + 16 + 128 = 184 bytes
		00000001 00000003            # sequence, source
		00000200 00000200 00000000   # rate, pool, drops
		00000003 00000004            # input, output
		00000001                     # one record
		00000001 00000090            # raw packet header, 144 bytes
		00000001 000005ee 00000004   # Ethernet, 14 + 1500 + 4 on the wire, 4 stripped
		00000080                     # 128 bytes of header follow
	`))
	same(t, d[208:262], unhex(t, `
		020000000002 020000000001 0800
		45 b8 05dc 0000 0000 40 06 a657 0a010203 c0000209
		c001 01bb 00000001 00000000 50 10 ffff 1a56 0000
	`))
	if len(d) != 208+128 {
		t.Errorf("datagram is %d bytes, want %d", len(d), 208+128)
	}
	if e.Seq != 10 {
		t.Errorf("Seq = %d, want 10", e.Seq)
	}
}

func TestSFlowExpandedEgressIPv6(t *testing.T) {
	e := &Exporter{Format: "sflow", Uptime: time.Hour, Expanded: true,
		Agent: netip.MustParseAddr("2001:db8::a")}
	f := flow6()
	f.Proto, f.DstPort, f.Bytes, f.Egress, f.OutIf = 58, 128<<8, 48, true, 0x01000005
	d := one(t, e, f)

	same(t, d[:40], unhex(t, `
		00000005 00000002 20010db800000000000000000000000a
		00000000 00000000 0036ee80 00000002
	`))
	same(t, d[40:60], unhex(t, `
		00000004 00000070            # expanded counter sample, 112 bytes
		00000001 00000000 01000005   # sequence, source type, source index
	`))
	// 40 + 8 + 112.
	same(t, d[160:], unhex(t, `
		00000003 00000084            # expanded flow sample, 44 + 8 + 16 + 64 = 132
		00000001 00000000 01000005
		00000001 00000001 00000000   # rate 1 when nothing is sampled
		00000000 00000003            # input format and value
		00000000 01000005            # output format and value
		00000001
		00000001 00000050            # 16 + 62 + 2 of XDR padding
		00000001 00000042 00000004   # 14 + 48 + 4 = 66 on the wire
		0000003e                     # 62, without the padding
		020000000002 020000000001 86dd
		6b800000 0008 3a 40          # traffic class straddles two bytes
		20010db8000000000000000000000001 20010db8000000000000000000000002
		8000 2447 0000 0001          # echo request
		0000                         # padding
	`))
}

func TestSFlowPadsShortFrames(t *testing.T) {
	e := &Exporter{Format: "sflow", Agent: netip.MustParseAddr("192.0.2.1")}
	f := flow4()
	f.Bytes = 40
	d := one(t, e, f)
	// The frame length is at 144 + 52 and the header length eight bytes later. A 58
	// byte frame is padded to 64, of which 60 remain without the checksum.
	same(t, d[196:208], unhex(t, `00000040 00000004 0000003c`))
	same(t, d[208+16:208+18], []byte{0, 40}) // the IP length is still 40
	if len(d) != 208+60 {
		t.Errorf("datagram is %d bytes, want %d", len(d), 208+60)
	}
}

// TestSFlowChecksums sums each part again, which a receiver would do. A correct
// checksum makes the sum come out as all ones.
func TestSFlowChecksums(t *testing.T) {
	for _, proto := range []uint8{1, 6, 17, 58} {
		for _, f := range []Flow{flow4(), flow6()} {
			f.Proto, f.Bytes = proto, 101
			h, _, err := sampledPacket(&f)
			if err != nil {
				t.Fatal(err)
			}
			ip, addrs, ipLen := h[14:], h[26:34], 20
			if f.Src.Is4() {
				if s := onesSum(ip[:20]); s != 0xffff {
					t.Errorf("protocol %d: IPv4 header sums to %#x", proto, s)
				}
			} else {
				addrs, ipLen = h[22:54], 40
			}
			segment := h[14+ipLen : 14+101]
			if len(segment)%2 != 0 {
				segment = append(bytes.Clone(segment), 0)
			}
			var pseudo []byte
			if proto != 1 {
				pseudo = append(bytes.Clone(addrs), 0, proto, 0, byte(101-ipLen))
			}
			if s := onesSum(append(pseudo, segment...)); s != 0xffff {
				t.Errorf("protocol %d over %s: segment sums to %#x", proto, f.Src, s)
			}
		}
	}
}

func onesSum(b []byte) int {
	sum := 0
	for i := 0; i < len(b); i += 2 {
		sum += int(b[i])<<8 + int(b[i+1])
	}
	for sum > 0xffff {
		sum = sum%0x10000 + sum/0x10000
	}
	return sum
}

func TestSFlowSplits(t *testing.T) {
	e := &Exporter{Format: "sflow", Sampling: 10, Agent: netip.MustParseAddr("192.0.2.1")}
	f := flow4()
	f.Bytes = 1500
	for _, want := range []struct{ firstSeq, sampleSeq byte }{{0, 1}, {2, 8}} {
		out, err := e.Data(export, repeat(f, 7))
		if err != nil {
			t.Fatal(err)
		}
		// 28 + 116 + 6*192 = 1296, and a seventh would make 1488.
		if len(out) != 2 || len(out[0]) != 1296 || len(out[1]) != 28+116+192 {
			t.Fatalf("got %d datagrams, the first of %d bytes", len(out), len(out[0]))
		}
		if out[0][27] != 7 || out[1][27] != 2 {
			t.Errorf("sample counts %d and %d, want 7 and 2", out[0][27], out[1][27])
		}
		if out[0][19] != want.firstSeq || out[1][19] != want.firstSeq+1 {
			t.Errorf("sequences %d and %d", out[0][19], out[1][19])
		}
		// The samples of one source keep counting across datagrams and calls.
		if out[0][155] != want.sampleSeq {
			t.Errorf("first sample has sequence %d, want %d", out[0][155], want.sampleSeq)
		}
	}
}

func TestFormatsWithoutTemplates(t *testing.T) {
	for _, format := range []string{"netflow5", "sflow"} {
		e := &Exporter{Format: format, Sampling: 10, Seq: 3}
		tm, err1 := e.Templates(export)
		so, err2 := e.SamplingOptions(export)
		if tm != nil || so != nil || err1 != nil || err2 != nil || e.Seq != 3 {
			t.Errorf("%s: got %x, %x, %v, %v, Seq %d", format, tm, so, err1, err2, e.Seq)
		}
	}
	e := &Exporter{Format: "netflow9", Sampling: 1}
	if so, err := e.SamplingOptions(export); so != nil || err != nil {
		t.Errorf("unsampled: got %x, %v", so, err)
	}
}

func TestRefusals(t *testing.T) {
	agent := netip.MustParseAddr("192.0.2.1")
	with := func(change func(*Flow)) Flow {
		f := flow4()
		change(&f)
		return f
	}
	for name, tc := range map[string]struct {
		e Exporter
		f Flow
	}{
		"unknown format":       {Exporter{Format: "netflow7"}, flow4()},
		"v5 IPv6":              {Exporter{Format: "netflow5", Uptime: time.Hour}, flow6()},
		"v5 interface":         {Exporter{Format: "netflow5", Uptime: time.Hour}, with(func(f *Flow) { f.InIf = 65536 })},
		"v5 bytes":             {Exporter{Format: "netflow5", Uptime: time.Hour}, with(func(f *Flow) { f.Bytes = 1 << 32 })},
		"v5 sampling":          {Exporter{Format: "netflow5", Uptime: time.Hour, Sampling: 16384}, flow4()},
		"v9 before boot":       {Exporter{Format: "netflow9", Uptime: 6 * time.Second}, flow4()},
		"v9 sampler ID":        {Exporter{Format: "netflow9", Uptime: time.Hour}, with(func(f *Flow) { f.SamplerID = 256 })},
		"mixed families":       {Exporter{Format: "ipfix"}, with(func(f *Flow) { f.Dst = flow6().Dst })},
		"no address":           {Exporter{Format: "ipfix"}, Flow{}},
		"sflow agent":          {Exporter{Format: "sflow"}, with(func(f *Flow) { f.Bytes = 1500 })},
		"sflow short packet":   {Exporter{Format: "sflow", Agent: agent}, with(func(f *Flow) { f.Bytes = 39 })},
		"sflow long packet":    {Exporter{Format: "sflow", Agent: agent}, with(func(f *Flow) { f.Bytes = 65536 })},
		"sflow large if-index": {Exporter{Format: "sflow", Agent: agent}, with(func(f *Flow) { f.Bytes = 1500; f.InIf = 1 << 24 })},
	} {
		tc.e.Seq = 3
		good := flow4()
		good.Bytes = 1500
		out, err := tc.e.Data(export, []Flow{good, tc.f})
		if err == nil || out != nil {
			t.Errorf("%s: got %d datagrams and error %v", name, len(out), err)
		}
		if tc.e.Seq != 3 {
			t.Errorf("%s: Seq moved to %d", name, tc.e.Seq)
		}
	}
}

func repeat(f Flow, n int) []Flow {
	out := make([]Flow, n)
	for i := range out {
		out[i] = f
	}
	return out
}
