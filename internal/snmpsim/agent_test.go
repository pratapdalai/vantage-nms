package snmpsim

import (
	"bytes"
	"net"
	"strings"
	"testing"
)

func TestOIDCompareIsNumericNotLexical(t *testing.T) {
	// The bug this guards against: comparing OIDs as strings puts "1.3.6.1.10"
	// before "1.3.6.1.9", which makes every table walk stop at the ninth row.
	a := MustParseOID("1.3.6.1.2.1.2.2.1.1.9")
	b := MustParseOID("1.3.6.1.2.1.2.2.1.1.10")
	if a.Compare(b) >= 0 {
		t.Errorf("Compare(%s, %s) = %d, want negative: index 9 must sort before 10",
			a, b, a.Compare(b))
	}
	if strings.Compare(a.String(), b.String()) <= 0 {
		t.Log("note: string ordering happens to agree here; numeric ordering is still required")
	}

	// A prefix sorts before anything beneath it.
	p := MustParseOID("1.3.6.1.2.1.2.2")
	if p.Compare(MustParseOID("1.3.6.1.2.1.2.2.1")) >= 0 {
		t.Error("a prefix must sort before its children")
	}
	if p.Compare(p) != 0 {
		t.Error("an OID must equal itself")
	}
}

func TestMIBNextWalksInOrder(t *testing.T) {
	m := NewMIB()
	// Inserted out of order on purpose: the MIB must sort, not trust the caller.
	for _, i := range []int{3, 11, 1, 2, 10, 24} {
		m.SetInt("1.3.6.1.2.1.2.2.1.1."+itoa(i), int64(i))
	}

	var got []string
	cur := MustParseOID("1.3.6.1.2.1.2.2.1.1")
	for {
		next, _, ok := m.Next(cur)
		if !ok || !next.HasPrefix(MustParseOID("1.3.6.1.2.1.2.2.1.1")) {
			break
		}
		got = append(got, next.String())
		cur = next
	}

	want := []string{
		"1.3.6.1.2.1.2.2.1.1.1", "1.3.6.1.2.1.2.2.1.1.2", "1.3.6.1.2.1.2.2.1.1.3",
		"1.3.6.1.2.1.2.2.1.1.10", "1.3.6.1.2.1.2.2.1.1.11", "1.3.6.1.2.1.2.2.1.1.24",
	}
	if len(got) != len(want) {
		t.Fatalf("walked %d rows (%v), want %d", len(got), got, len(want))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("row %d = %s, want %s", i, got[i], want[i])
		}
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}

func TestEncodeUintPrependsZeroForHighBit(t *testing.T) {
	// Without the leading zero a BER integer with the high bit set reads as
	// negative, which is how hand-rolled agents end up reporting negative counters.
	cases := []struct {
		name string
		in   uint64
		want []byte
	}{
		{"zero", 0, []byte{tagCounter32, 0x01, 0x00}},
		{"small", 42, []byte{tagCounter32, 0x01, 0x2a}},
		{"high bit at one byte", 200, []byte{tagCounter32, 0x02, 0x00, 0xc8}},
		{"3 billion", 3_000_000_000, []byte{tagCounter32, 0x05, 0x00, 0xb2, 0xd0, 0x5e, 0x00}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := encodeUint(tagCounter32, tc.in)
			if !bytes.Equal(got, tc.want) {
				t.Errorf("encodeUint(%d) = % x, want % x", tc.in, got, tc.want)
			}
		})
	}
}

func TestOIDRoundTripsThroughBER(t *testing.T) {
	for _, s := range []string{
		"1.3.6.1.2.1.1.1.0",
		"1.3.6.1.4.1.9.9.109.1.1.1.1.8.1",
		// LLDP lives under 1.0.8802, whose second sub-identifier is 0 — a shape that
		// breaks encoders assuming the first byte is always 43.
		"1.0.8802.1.1.2.1.4.1.1.9.0.5.1",
		// Sub-identifiers above 127 must use multi-byte base-128 encoding.
		"1.3.6.1.4.1.30065.1.3011.7050",
		"1.3.6.1.4.1.12356.101.1.10001",
	} {
		o := MustParseOID(s)
		enc := encodeOID(o)
		r := &reader{b: enc}
		tag, body, err := r.tlv()
		if err != nil || tag != tagOID {
			t.Fatalf("%s: tlv() tag=%#x err=%v", s, tag, err)
		}
		back, err := decodeOID(body)
		if err != nil {
			t.Fatalf("%s: decodeOID: %v", s, err)
		}
		if back.String() != s {
			t.Errorf("round trip of %s gave %s", s, back)
		}
	}
}

func TestLengthEncodingLongForm(t *testing.T) {
	cases := []struct {
		n    int
		want []byte
	}{
		{0, []byte{0x00}},
		{127, []byte{0x7f}},
		{128, []byte{0x81, 0x80}},
		{255, []byte{0x81, 0xff}},
		{256, []byte{0x82, 0x01, 0x00}},
		{1400, []byte{0x82, 0x05, 0x78}},
	}
	for _, tc := range cases {
		if got := encodeLength(tc.n); !bytes.Equal(got, tc.want) {
			t.Errorf("encodeLength(%d) = % x, want % x", tc.n, got, tc.want)
		}
	}
}

func TestSnmprecRoundTrip(t *testing.T) {
	src := NewMIB()
	d := &Device{
		Hostname: "rt.sim.local", Platform: PlatformIOSXE,
		Serial: "ABC123", CPUPercent: 40, MemUsedKB: 1000, MemFreeKB: 1000,
		CDP: true, LLDP: true,
		Interfaces: []Iface{{
			Index: 1, Name: "GigabitEthernet1/0/1", Alias: "uplink",
			SpeedBps: 1_000_000_000, AdminUp: true, OperUp: true, Physical: true,
		}},
	}
	d.MgmtIP = net.ParseIP("10.0.0.1")
	d.Build(src)

	var buf bytes.Buffer
	if err := WriteSnmprec(src, &buf); err != nil {
		t.Fatalf("WriteSnmprec: %v", err)
	}

	dst := NewMIB()
	n, err := LoadSnmprec(&buf, dst)
	if err != nil {
		t.Fatalf("LoadSnmprec: %v", err)
	}
	if n != src.Len() {
		t.Errorf("loaded %d variables, wrote %d", n, src.Len())
	}

	// Spot-check that identity survived, since that is what driver matching needs.
	v, ok := dst.Get(MustParseOID("1.3.6.1.2.1.1.1.0"))
	if !ok || !strings.Contains(string(v.Str), "CAT9K_IOSXE") {
		t.Errorf("sysDescr did not survive the round trip: %q", v.Str)
	}
	oidVal, ok := dst.Get(MustParseOID("1.3.6.1.2.1.1.2.0"))
	if !ok || oidVal.OID.String() != "1.3.6.1.4.1.9.1.2494" {
		t.Errorf("sysObjectID did not survive: %v", oidVal.OID)
	}
	// A MAC address is not printable and must come back through the hex form.
	mac, ok := dst.Get(MustParseOID("1.3.6.1.2.1.2.2.1.6.1"))
	if !ok || len(mac.Str) != 6 {
		t.Errorf("ifPhysAddress did not survive as 6 raw bytes: % x", mac.Str)
	}
}

func TestSnmprecRejectsMalformedLines(t *testing.T) {
	for _, bad := range []string{
		"1.3.6.1.2.1.1.1.0|4",
		"not-an-oid|4|x",
		"1.3.6.1.2.1.1.1.0|99|x",
		"1.3.6.1.2.1.1.3.0|67|not-a-number",
	} {
		if _, err := LoadSnmprec(strings.NewReader(bad), NewMIB()); err == nil {
			t.Errorf("LoadSnmprec(%q) accepted a malformed line", bad)
		}
	}

	// Comments and blank lines are skipped, not rejected.
	good := "# a comment\n\n1.3.6.1.2.1.1.1.0|4|hello\n"
	n, err := LoadSnmprec(strings.NewReader(good), NewMIB())
	if err != nil || n != 1 {
		t.Errorf("LoadSnmprec(comments) = %d, %v; want 1, nil", n, err)
	}
}
