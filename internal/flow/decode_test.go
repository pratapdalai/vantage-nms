package flow

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"maps"
	"math"
	"math/rand/v2"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/pratapdalai/vantage-nms/internal/flowsim"
)

var (
	t0 = time.Date(2026, 3, 1, 12, 0, 30, 0, time.UTC)
	ip = netip.MustParseAddr
)

func someFlow() flowsim.Flow {
	return flowsim.Flow{
		Src: ip("10.1.1.1"), Dst: ip("10.2.2.2"), SrcPort: 51000, DstPort: 443, Proto: 6, TCPFlags: 0x1b,
		InIf: 3, OutIf: 7, Bytes: 1500, Packets: 3, Age: 2 * time.Second, Duration: 10 * time.Second,
	}
}

// exporter is a simulated device and the decoder that listens to it.
type lab struct {
	t *testing.T
	e *flowsim.Exporter
	d *Decoder
}

func newLab(t *testing.T, format string, sampling uint32) *lab {
	return &lab{t, &flowsim.Exporter{
		Format: format, Domain: 5, Sampling: sampling, Uptime: 100 * time.Hour, Seq: 1000, Agent: ip("192.0.2.1"),
	}, NewDecoder()}
}

func must[T any](t *testing.T) func(T, error) T {
	return func(v T, err error) T {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
}

func (l *lab) data(at time.Time, flows ...flowsim.Flow) []byte {
	l.t.Helper()
	b := must[[][]byte](l.t)(l.e.Data(at, flows))
	if len(b) != 1 {
		l.t.Fatalf("%d datagrams", len(b))
	}
	return b[0]
}

func (l *lab) decode(b []byte, at time.Time) Result {
	l.t.Helper()
	return must[Result](l.t)(l.d.Decode(b, at))
}

func (l *lab) describe(at time.Time) {
	l.t.Helper()
	if b := must[[]byte](l.t)(l.e.Templates(at)); b != nil {
		l.decode(b, at)
	}
	if b := must[[]byte](l.t)(l.e.SamplingOptions(at)); b != nil {
		l.decode(b, at)
	}
}

func TestEveryFormatSaysTheSame(t *testing.T) {
	for _, format := range []string{"netflow5", "netflow9", "ipfix", "sflow"} {
		for _, sampling := range []uint32{1, 1000} {
			for name, offset := range map[string]time.Duration{"right clock": 0, "clock 9 years slow": -9 * 365 * 24 * time.Hour, "clock a day fast": 24 * time.Hour} {
				t.Run(format+"/"+name, func(t *testing.T) {
					l := newLab(t, format, sampling)
					l.e.ClockOffset = offset
					l.describe(t0)
					res := l.decode(l.data(t0, someFlow()), t0)
					if len(res.Records) != 1 {
						t.Fatalf("%+v", res)
					}
					r, w := res.Records[0], someFlow()
					packets := uint64(3)
					start, end := t0.Add(-12*time.Second), t0.Add(-2*time.Second)
					if format == "sflow" {
						packets, start, end = 1, t0, t0
					}
					near := func(a, b time.Time) bool { return a.Sub(b).Abs() <= time.Second }
					if r.Src != w.Src || r.Dst != w.Dst || r.SrcPort != 51000 || r.DstPort != 443 || r.Proto != 6 || r.InIf != 3 || r.OutIf != 7 ||
						r.Bytes != 1500*uint64(sampling) || r.Packets != packets*uint64(sampling) || r.Unscaled ||
						!near(r.Start, start) || !near(r.End, end) {
						t.Errorf("%+v", r)
					}
					if res.Lost != 0 {
						t.Errorf("%d lost", res.Lost)
					}
				})
			}
		}
	}
}

// A server that has just started knows no templates, and a device repeats them every few
// minutes at best. What arrives until then is kept, and is counted in the minutes it was
// from.
func TestDataThatArrivesBeforeItsTemplate(t *testing.T) {
	for _, format := range []string{"netflow9", "ipfix"} {
		t.Run(format, func(t *testing.T) {
			l := newLab(t, format, 100)
			for i := range 5 {
				at := t0.Add(time.Duration(i) * time.Minute)
				res := l.decode(l.data(at, someFlow()), at)
				if len(res.Records) != 0 || res.Held != 1 || l.d.Waiting() != i+1 {
					t.Fatalf("%+v, %d waiting", res, l.d.Waiting())
				}
			}
			later := t0.Add(6 * time.Minute)
			res := l.decode(must[[]byte](t)(l.e.Templates(later)), later)
			if len(res.Records) != 0 || l.d.Waiting() != 5 {
				t.Fatalf("the sampler is not known yet: %+v, %d waiting", res, l.d.Waiting())
			}
			res = l.decode(must[[]byte](t)(l.e.SamplingOptions(later)), later)
			if len(res.Records) != 5 || l.d.Waiting() != 0 || l.d.heldBytes != 0 {
				t.Fatalf("%d records, %d waiting, %d bytes", len(res.Records), l.d.Waiting(), l.d.heldBytes)
			}
			for i, r := range res.Records {
				want := t0.Add(time.Duration(i)*time.Minute - 2*time.Second)
				if r.End.Sub(want).Abs() > time.Second || r.Bytes != 150000 || r.Unscaled {
					t.Errorf("record %d: %+v", i, r)
				}
			}
		})
	}
}

// Figures too small by an unknown factor are shown, but marked.
func TestASamplerThatIsNeverDescribed(t *testing.T) {
	l := newLab(t, "netflow9", 100)
	l.decode(must[[]byte](t)(l.e.Templates(t0)), t0)
	if res := l.decode(l.data(t0, someFlow()), t0); len(res.Records) != 0 {
		t.Fatalf("%+v", res)
	}
	if res := l.d.Expire(t0.Add(10 * time.Minute)); len(res.Records) != 0 {
		t.Fatalf("given up too early: %+v", res)
	}
	res := l.d.Expire(t0.Add(12 * time.Minute))
	if len(res.Records) != 1 || !res.Records[0].Unscaled || res.Records[0].Bytes != 1500 || res.Expired != 0 {
		t.Fatalf("%+v", res)
	}
	// What an operator says is believed over what the device leaves out.
	l.d.Override = 100
	res = l.decode(l.data(t0, someFlow()), t0)
	if len(res.Records) != 1 || res.Records[0].Unscaled || res.Records[0].Bytes != 150000 {
		t.Fatalf("%+v", res)
	}
}

func TestATemplateThatNeverComes(t *testing.T) {
	l := newLab(t, "ipfix", 1)
	l.decode(l.data(t0, someFlow()), t0)
	if res := l.d.Expire(t0.Add(34 * time.Minute)); res.Expired != 0 {
		t.Fatalf("%+v", res)
	}
	if res := l.d.Expire(t0.Add(36 * time.Minute)); res.Expired != 1 || l.d.Waiting() != 0 || l.d.heldBytes != 0 {
		t.Fatalf("%+v", res)
	}
}

func TestWhatIsMissingIsCounted(t *testing.T) {
	for _, format := range []string{"netflow5", "netflow9", "ipfix", "sflow"} {
		t.Run(format, func(t *testing.T) {
			l := newLab(t, format, 1)
			l.describe(t0)
			unit := int64(1)
			if format == "netflow5" || format == "ipfix" {
				unit = 4 // these number the flows, and there are four in a datagram
			}
			var all [][]byte
			for range 20 {
				all = append(all, l.data(t0, someFlow(), someFlow(), someFlow(), someFlow()))
			}
			var seen, lost int64
			feed := func(i int) {
				res := l.decode(all[i], t0)
				seen, lost = seen+res.Seen, lost+res.Lost
			}
			for _, i := range []int{0, 1, 2, 5, 6} {
				feed(i)
			}
			if lost != 2*unit {
				t.Fatalf("%d lost, want %d", lost, 2*unit)
			}
			// Not lost after all, only late.
			feed(3)
			if lost != unit {
				t.Fatalf("%d lost, want %d", lost, unit)
			}
			for i := 7; i < 20; i++ {
				feed(i)
			}
			if lost != unit || seen != 19*unit {
				t.Fatalf("%d of %d lost", lost, seen)
			}
			// It has started again, and counts from zero. That is not four billion lost, and
			// not a loss that never ends either.
			l.e.Seq, l.e.Uptime = 0, time.Minute
			l.describe(t0)
			lost = 0
			for range 10 {
				res := l.decode(l.data(t0, someFlow(), someFlow(), someFlow(), someFlow()), t0)
				lost += res.Lost
			}
			if lost > 0 || lost < -4*unit {
				t.Errorf("%d lost after a restart", lost)
			}
			// And from then on loss is found as before.
			l.e.Seq += uint32(3 * unit)
			if res := l.decode(l.data(t0, someFlow(), someFlow(), someFlow(), someFlow()), t0); res.Lost != 3*unit {
				t.Errorf("%d lost, want %d", res.Lost, 3*unit)
			}
		})
	}
}

// After a restart a device may use the number of an old template for a new layout.
func TestTemplatesDoNotOutliveARestart(t *testing.T) {
	l := newLab(t, "netflow9", 1)
	l.describe(t0)
	later := t0.Add(time.Hour)
	l.e.Uptime += time.Hour
	if res := l.decode(l.data(later, someFlow()), later); len(res.Records) != 1 {
		t.Fatalf("%+v", res)
	}
	l.e.Uptime = 3 * time.Minute
	if res := l.decode(l.data(later, someFlow()), later); len(res.Records) != 0 || res.Held != 1 {
		t.Fatalf("read by the old template: %+v", res)
	}
}

// The uptime runs over every 49.7 days, in the middle of a flow like at any other time.
func TestTheUptimeRunsOver(t *testing.T) {
	const turn = time.Duration(1<<32) * time.Millisecond
	for _, format := range []string{"netflow5", "netflow9"} {
		l := newLab(t, format, 1)
		l.e.Uptime = turn - time.Minute
		l.describe(t0)
		l.decode(l.data(t0, someFlow()), t0)
		l.e.Uptime = turn + 5*time.Second
		at := t0.Add(65 * time.Second)
		res := l.decode(l.data(at, someFlow()), at)
		if len(res.Records) != 1 {
			t.Fatalf("%s: %+v", format, res)
		}
		if r := res.Records[0]; r.End.Sub(at.Add(-2*time.Second)).Abs() > time.Second || r.End.Sub(r.Start) != 10*time.Second {
			t.Errorf("%s: %s to %s", format, r.Start, r.End)
		}
	}
}

// Which way a sampled packet was going is told by the interface that took the sample.
func TestWhichSideTookTheSample(t *testing.T) {
	sample := func(source, in, out uint32) Record {
		body := []byte{}
		for _, v := range []uint32{1, source, 10, 10, 0, in, out, 1, sfIPv4, 32, 100, 17} {
			body = binary.BigEndian.AppendUint32(body, v)
		}
		body = append(body, 10, 0, 0, 1, 10, 0, 0, 2)
		for _, v := range []uint32{1, 2, 0, 0} {
			body = binary.BigEndian.AppendUint32(body, v)
		}
		var res Result
		if !NewDecoder().sample(newXDR(body), false, t0, &res) || len(res.Records) != 1 {
			t.Fatalf("%+v", res)
		}
		return res.Records[0]
	}
	for _, c := range []struct {
		source, in, out uint32
		want            Direction
	}{{3, 3, 4, DirIngress}, {4, 3, 4, DirEgress}, {9, 3, 4, DirUnknown}, {0, 0, 4, DirUnknown}} {
		if r := sample(c.source, c.in, c.out); r.Direction != c.want {
			t.Errorf("%+v is %s", c, r.Direction)
		}
	}
}

// A host whose network card cuts up its packets samples them before their length has been
// filled in. The length of the frame is there all the same.
func TestASampledPacketWithoutALength(t *testing.T) {
	packet := append(make([]byte, 12), 0x08, 0x00, 0x45, 0, 0, 0, 0, 0, 0, 0, 64, 17, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2, 0, 53, 0, 99)
	body := []byte{}
	for _, v := range []uint32{1, 3, 10, 10, 0, 3, 4, 1, sfRawHeader, uint32(16 + len(packet)), sfProtoEthernet, 9014, 0, uint32(len(packet))} {
		body = binary.BigEndian.AppendUint32(body, v)
	}
	body = append(body, packet...)
	for len(body)%4 != 0 {
		body = append(body, 0)
	}
	var res Result
	if !NewDecoder().sample(newXDR(body), false, t0, &res) || len(res.Records) != 1 || res.Records[0].Bytes != 90000 || res.Records[0].SrcPort != 53 {
		t.Fatalf("%+v", res)
	}
}

func set(id uint16, body ...byte) []byte {
	b := binary.BigEndian.AppendUint16(nil, id)
	return append(binary.BigEndian.AppendUint16(b, uint16(len(body)+4)), body...)
}

func ipfixMessage(domain uint32, sets ...[]byte) []byte {
	b := []byte{0, 10, 0, 0}
	b = binary.BigEndian.AppendUint32(b, uint32(t0.Unix()))
	b = binary.BigEndian.AppendUint32(b, 0)
	b = binary.BigEndian.AppendUint32(b, domain)
	for _, s := range sets {
		b = append(b, s...)
	}
	binary.BigEndian.PutUint16(b[2:], uint16(len(b)))
	return b
}

// The port has no authentication, so whoever can reach it decides what arrives. What is
// kept because of it has to have an end.
func TestWhatOneExporterCanMakeThisProcessKeep(t *testing.T) {
	d := NewDecoder()
	big := make([]byte, 40000)
	for i := range 200 {
		for domain := range uint32(3) {
			res, err := d.Decode(ipfixMessage(domain, set(300, big...)), t0)
			if err != nil {
				t.Fatal(err)
			}
			if i > 120 && res.Expired == 0 {
				t.Fatal("something was given up without being counted")
			}
		}
		if d.heldBytes > maxHeldBytes {
			t.Fatalf("%d bytes held", d.heldBytes)
		}
	}
	books(t, d)

	for i := range uint32(5000) {
		// Each is new, and none says what its data means.
		if _, err := d.Decode(ipfixMessage(1000+i, set(301, 1, 2, 3, 4)), t0.Add(time.Duration(i)*time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	books(t, d)
	if d.count > maxDomains || d.heldBytes != (heldSetCost+4)*maxDomains {
		t.Errorf("%d domains, %d bytes", d.count, d.heldBytes)
	}

	// Sets of nothing, or of next to nothing, are not free.
	for i := range uint32(100) {
		must[Result](t)(d.Decode(ipfixMessage(i, bytes.Repeat(set(302), 8000), bytes.Repeat(set(303, 1), 5000)), t0.Add(2*time.Hour)))
	}
	books(t, d)
	if d.heldBytes > maxHeldBytes || d.Waiting() > maxHeldBytes/heldSetCost {
		t.Errorf("%d sets, %d bytes", d.Waiting(), d.heldBytes)
	}
	began := time.Now()
	d.Expire(t0.Add(4 * time.Hour))
	if took := time.Since(began); took > time.Second || d.Waiting() != 0 {
		t.Errorf("%d waiting after %s", d.Waiting(), took)
	}

	for id := 256; id < 65536; id++ {
		if _, err := d.Decode(ipfixMessage(1, set(2, byte(id>>8), byte(id), 0, 1, 0, 1, 0, 4)), t0); err != nil {
			t.Fatal(err)
		}
	}
	if n := len(d.domains[domainKey{FormatIPFIX, 1}][0].templates); n != maxTemplates {
		t.Errorf("%d templates", n)
	}
}

// A template of fields without a length describes records that take no space. A set would
// hold any number of them.
func TestATemplateOfNothing(t *testing.T) {
	d := NewDecoder()
	empty := set(2, 1, 44, 0, 2, 0, 1, 0, 0, 0, 2, 0, 0)
	res, err := d.Decode(ipfixMessage(1, empty, set(300, make([]byte, 100)...)), t0)
	if err != nil || len(res.Records) != 0 || res.Held != 1 {
		t.Fatalf("%+v, %v", res, err)
	}
	// One template with too many fields is damage.
	if _, err := d.Decode(ipfixMessage(1, set(2, 1, 44, 255, 255)), t0); err == nil {
		t.Error("a template of 65535 fields was accepted")
	}
}

// Whatever arrives, the decoder neither fails nor hangs, and no figure is larger than can
// be added up.
func TestDamagedDatagrams(t *testing.T) {
	b, err := os.ReadFile("testdata/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct{ Datagrams []string }
	if err := json.Unmarshal(b, &cases); err != nil {
		t.Fatal(err)
	}
	var good [][]byte
	for _, c := range cases {
		for _, h := range c.Datagrams {
			raw, err := hex.DecodeString(strings.Join(strings.Fields(h), ""))
			if err != nil {
				t.Fatal(err)
			}
			good = append(good, raw)
		}
	}
	seed := uint64(time.Now().UnixNano())
	rng := rand.New(rand.NewPCG(seed, 2))
	d := NewDecoder()
	at := t0
	for i := range 300000 {
		if i%2000 == 0 {
			d = NewDecoder()
		}
		b := append([]byte(nil), good[rng.IntN(len(good))]...)
		for range rng.IntN(6) {
			switch p := rng.IntN(len(b)); rng.IntN(4) {
			case 0:
				b[p] = byte(rng.IntN(256))
			case 1:
				b[p] = []byte{0, 0xff, 0x80, 0x7f}[rng.IntN(4)]
			case 2:
				b[p] ^= 1 << rng.IntN(8)
			case 3:
				if p > 4 {
					b = b[:p]
				}
			}
		}
		at = at.Add(time.Duration(rng.IntN(3000)) * time.Millisecond)
		began := time.Now()
		res, _ := d.Decode(b, at)
		if time.Since(began) > 2*time.Second {
			t.Fatalf("seed %d: %x took %s", seed, b, time.Since(began))
		}
		for _, r := range res.Records {
			if r.Bytes > maxCount || r.Packets > maxCount || r.End.After(at) || r.End.Before(r.Start) || at.Sub(r.Start) > holdFor+time.Minute+2*maxFlowSpan ||
				!r.Src.IsValid() || !r.Dst.IsValid() {
				t.Fatalf("seed %d: %x gave %+v", seed, b, r)
			}
		}
	}
}

// books checks what a decoder believes to have taken against what it has.
func books(t *testing.T, d *Decoder) {
	t.Helper()
	held, fields, count := 0, 0, 0
	for dom := range d.all() {
		count++
		fields += dom.kept()
		waits := map[uint16]int{}
		for _, h := range dom.held {
			if held += h.cost(); h.t == nil {
				waits[h.id]++
			}
		}
		if !maps.Equal(waits, dom.waits) {
			t.Fatalf("waiting for %v, thought to be %v", waits, dom.waits)
		}
	}
	if held != d.heldBytes || fields != d.fields || count != d.count || *d.room != (room{held, fields, count}) {
		t.Fatalf("%d held, %d fields and %d domains, thought to be %d, %d and %d, and together %+v", held, fields, count,
			d.heldBytes, d.fields, d.count, *d.room)
	}
}

func FuzzDecode(f *testing.F) {
	f.Add([]byte{0, 9, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0})
	f.Add(ipfixMessage(1, set(2, 1, 44, 0, 1, 0, 1, 0, 4), set(300, 0, 0, 0, 9)))
	f.Fuzz(func(t *testing.T, b []byte) {
		d := NewDecoder()
		_, _ = d.Decode(b, t0)
		_, _ = d.Decode(b, t0.Add(time.Minute))
		d.Expire(t0.Add(time.Hour))
		books(t, d)
		if d.heldBytes != 0 || d.Waiting() != 0 {
			t.Fatalf("%d bytes and %d sets left", d.heldBytes, d.Waiting())
		}
	})
}

func be16(vs ...uint16) (b []byte) {
	for _, v := range vs {
		b = binary.BigEndian.AppendUint16(b, v)
	}
	return b
}

func be32(vs ...uint32) (b []byte) {
	for _, v := range vs {
		b = binary.BigEndian.AppendUint32(b, v)
	}
	return b
}

func v9Message(at time.Time, uptime time.Duration, seq, source uint32, sets ...[]byte) []byte {
	b := append(be16(9, uint16(len(sets))), be32(uint32(uptime/time.Millisecond), uint32(at.Unix()), seq, source)...)
	for _, s := range sets {
		b = append(b, s...)
	}
	return b
}

// v9Simple describes records of two addresses and a count of bytes, and v9SimpleRate the
// sampling rate of all of them.
func v9Simple(id uint16) []byte {
	return set(0, be16(id, 3, ieSrcV4, 4, ieDstV4, 4, ieOctetDelta, 4)...)
}

func v9SimpleData(id uint16, bytes ...uint32) []byte {
	var b []byte
	for _, n := range bytes {
		b = append(b, be32(0x0a000001, 0x0a000002, n)...)
	}
	return set(id, b...)
}

var v9RateLayout = set(1, be16(300, 4, 4, 1, 4, ieSamplingRate, 4, 0)...)

func v9Rate(rate uint32) []byte { return set(300, be32(0, rate)...) }

// An exporter that states one rate for everything, and not in its records, cannot be seen
// to be sampling before it has said so.
func TestARateThatComesAfterTheData(t *testing.T) {
	d := NewDecoder()
	res := must[Result](t)(d.Decode(v9Message(t0, time.Hour, 1, 0, v9SimpleData(256, 100)), t0))
	if res.Held != 1 {
		t.Fatalf("%+v", res)
	}
	// All in one datagram, the rate last.
	res = must[Result](t)(d.Decode(v9Message(t0, time.Hour, 2, 0, v9Simple(256), v9SimpleData(256, 7), v9RateLayout, v9Rate(1000)), t0))
	if len(res.Records) != 2 || res.Records[0].Bytes != 100000 || res.Records[1].Bytes != 7000 || res.Unrated != 0 {
		t.Fatalf("%+v", res)
	}

	// Minutes later. What was passed on until then was too small, and that is counted.
	d = NewDecoder()
	res = must[Result](t)(d.Decode(v9Message(t0, time.Hour, 1, 0, v9Simple(256), v9SimpleData(256, 7, 8, 9)), t0))
	if len(res.Records) != 3 || res.Records[0].Sampling != 0 {
		t.Fatalf("%+v", res)
	}
	res = must[Result](t)(d.Decode(v9Message(t0, time.Hour, 2, 0, v9RateLayout, v9Rate(1000)), t0))
	if res.Unrated != 3 {
		t.Fatalf("%+v", res)
	}
	if res = must[Result](t)(d.Decode(v9Message(t0, time.Hour, 3, 0, v9Rate(1000)), t0)); res.Unrated != 0 {
		t.Fatalf("counted again: %+v", res)
	}
	// The device is started again. It samples as before, and says so later.
	res = must[Result](t)(d.Decode(v9Message(t0, time.Minute, 1, 0, v9Simple(256), v9SimpleData(256, 7)), t0))
	if len(res.Records) != 1 || res.Records[0].Bytes != 7000 {
		t.Fatalf("%+v", res)
	}
}

// A set that waits for its sampler is read by the template it was made with.
func TestATemplateThatChangesWhileDataWaits(t *testing.T) {
	with := set(0, be16(256, 4, ieSrcV4, 4, ieDstV4, 4, ieOctetDelta, 4, ieSamplerID, 4)...)
	other := set(0, be16(256, 4, ieOctetDelta, 4, ieSamplerID, 4, ieSrcV4, 4, ieDstV4, 4)...)
	d := NewDecoder()
	at := t0
	res := must[Result](t)(d.Decode(v9Message(at, time.Hour, 1, 0, with, set(256, be32(0x0a000001, 0x0a000002, 500, 9)...)), at))
	if res.Held != 1 {
		t.Fatalf("%+v", res)
	}
	must[Result](t)(d.Decode(v9Message(at, time.Hour, 2, 0, other), at))
	res = d.Expire(at.Add(12 * time.Minute))
	if len(res.Records) != 1 || res.Records[0].Bytes != 500 || res.Records[0].Src != ip("10.0.0.1") || !res.Records[0].Unscaled {
		t.Fatalf("%+v", res)
	}
}

// Two processes on one host, each watching an interface, have the address and the domain in
// common, and neither the uptime nor the numbers.
func TestTwoProcessesBehindOneAddress(t *testing.T) {
	d := NewDecoder()
	for i := range uint32(50) {
		at := t0.Add(time.Duration(i) * time.Second)
		for p, up := range map[uint16]time.Duration{40001: time.Hour, 40002: 9 * time.Hour} {
			sets := [][]byte{v9SimpleData(256, 1000)}
			if i == 0 {
				sets = [][]byte{v9Simple(256), sets[0]}
			}
			res := must[Result](t)(d.DecodeFrom(p, v9Message(at, up+time.Duration(i)*time.Second, uint32(p)*1000+i, 0, sets...), at))
			if len(res.Records) != 1 || res.Lost != 0 {
				t.Fatalf("datagram %d of port %d: %+v", i, p, res)
			}
		}
	}
}

// Version 9 says that its numbers count datagrams. There are exporters in which they count
// flows, from before the datagram or up to its end, and those have not lost anything.
func TestNumbersThatCountSomethingElse(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	var records, last, conversations uint32
	run := func(most int, lose float64, number func(datagram, before, after uint32) uint32) (lost, missing int64) {
		d := NewDecoder()
		records, last, conversations = 0, 0, 0
		for i := range uint32(3000) {
			n := 1 + rng.IntN(most)
			seq := number(i, records, records+uint32(n))
			records, conversations = records+uint32(n), conversations+uint32(n+1)/2
			if i > 0 && rng.Float64() < lose {
				continue
			}
			missing += int64(i - last)
			if i > 0 {
				missing--
			}
			last = i
			res := must[Result](t)(d.Decode(v9Message(t0, time.Hour, seq, 0, v9Simple(256), v9SimpleData(256, make([]uint32, n)...)), t0))
			lost += res.Lost
		}
		return lost, missing
	}
	for _, most := range []int{1, 2, 3, 5, 8, 15, 30} {
		for i, number := range []func(datagram, before, after uint32) uint32{
			func(_, before, _ uint32) uint32 { return before },
			func(_, _, after uint32) uint32 { return after },
			func(_, _, _ uint32) uint32 { return conversations },
		} {
			if lost, _ := run(most, 0, number); lost != 0 {
				t.Errorf("up to %d records, numbered by them in way %d: %d lost", most, i, lost)
			}
		}
		for _, lose := range []float64{0, 0.01, 0.3, 0.7, 0.95} {
			lost, missing := run(most, lose, func(i, _, _ uint32) uint32 { return i })
			least := missing*9/10 - 5
			if most == 2 {
				least = missing/3 - 5 // which it is cannot be told
			}
			if lost < least || lost > missing {
				t.Errorf("up to %d records, %.0f%% lost: %d, want %d", most, lose*100, lost, missing)
			}
		}
	}
}

// A device can describe its records from one port and send them from another, and number
// both together. Two processes that began together each have their own numbers.
func TestPortsAndTheirNumbers(t *testing.T) {
	d := NewDecoder()
	var lost int64
	seq := uint32(0)
	for minute := range 300 {
		at := t0.Add(time.Duration(minute) * time.Minute)
		up := time.Hour + time.Duration(minute)*time.Minute
		for i := range 10 {
			seq++
			b, port := v9Message(at, up, seq, 0, v9SimpleData(256, 1, 2, 3)), uint16(2000)
			if i == 0 {
				b, port = v9Message(at, up, seq, 0, v9Simple(256)), 1000
			}
			if minute == 100 && i == 5 || minute == 200 && i == 0 {
				continue // two that really are lost
			}
			lost += must[Result](t)(d.DecodeFrom(port, b, at)).Lost
		}
	}
	if lost != 2 {
		t.Errorf("%d lost, want 2", lost)
	}

	d, lost = NewDecoder(), 0
	for i := range uint32(1000) {
		for port, first := range map[uint16]uint32{1000: 0, 2000: 5000, 3000: 700} {
			if port == 2000 && i%100 == 50 {
				continue
			}
			lost += must[Result](t)(d.DecodeFrom(port, v9Message(t0, time.Hour, first+i, 0, v9Simple(256), v9SimpleData(256, 1, 2, 3)), t0)).Lost
		}
	}
	if lost != 10 {
		t.Errorf("%d lost of three processes, want 10", lost)
	}
}

// A process that has started again can have been given another port. Its records are not to
// be read by what the one before it said.
func TestARestartOnAnotherPort(t *testing.T) {
	old := set(0, be16(256, 4, ieSrcV4, 4, ieDstV4, 4, ieOctetDelta, 4, ieInIf, 4)...)
	other := set(0, be16(256, 4, ieSrcV4, 4, ieDstV4, 4, ieInIf, 4, ieOctetDelta, 4)...)
	for _, port := range []uint16{50000, 50001} {
		d := NewDecoder()
		res := must[Result](t)(d.DecodeFrom(50000, v9Message(t0, 100*time.Hour, 9, 0, old, set(256, be32(1<<24, 2<<24, 500, 3)...)), t0))
		if len(res.Records) != 1 {
			t.Fatalf("%+v", res)
		}
		at := t0.Add(5 * time.Minute)
		res = must[Result](t)(d.DecodeFrom(port, v9Message(at, time.Minute, 1, 0, set(256, be32(1<<24, 2<<24, 3, 500)...)), at))
		if len(res.Records) != 0 || res.Held != 1 || res.Lost != 0 {
			t.Fatalf("from port %d: %+v", port, res)
		}
		res = must[Result](t)(d.DecodeFrom(port, v9Message(at, time.Minute, 2, 0, other), at))
		if len(res.Records) != 1 || res.Records[0].InIf != 3 || res.Records[0].Bytes != 500 {
			t.Fatalf("from port %d: %+v", port, res)
		}
		books(t, d)
	}
}

// Without room for what a template has become, there is none. What it was before is wrong.
func TestAChangeThereIsNoRoomFor(t *testing.T) {
	d := NewDecoder()
	must[Result](t)(d.Decode(ipfixMessage(1, set(2, be16(256, 3, ieSrcV4, 4, ieDstV4, 4, ieOctetDelta, 4)...)), t0))
	d.room.fields = maxFieldsTogether
	res := must[Result](t)(d.Decode(ipfixMessage(1, set(2, be16(256, 4, ieSrcV4, 4, ieDstV4, 4, ieInIf, 4, ieOctetDelta, 4)...),
		set(256, be32(1<<24, 2<<24, 77, 500)...)), t0))
	if len(res.Records) != 0 || res.Held != 1 || d.fields != 0 {
		t.Errorf("%+v, %d fields", res, d.fields)
	}
}

// One interface is sampled and the other is not, and that is said when the traffic of both
// has been passed on.
func TestRatesOfInterfacesThatComeLate(t *testing.T) {
	layout := set(0, be16(256, 4, ieSrcV4, 4, ieDstV4, 4, ieInIf, 4, ieOctetDelta, 4)...)
	rates := set(1, be16(300, 4, 4, 2, 4, ieSamplingRate, 4, 0)...) // for each interface
	var data []byte
	for range 7 {
		data = append(data, be32(1<<24, 2<<24, 1, 500, 1<<24, 2<<24, 2, 500)...)
	}
	for _, said := range [][]uint32{{1, 1, 2, 1000}, {2, 1000, 1, 1}} {
		d := NewDecoder()
		must[Result](t)(d.Decode(v9Message(t0, time.Hour, 1, 0, layout, set(256, data...)), t0))
		res := must[Result](t)(d.Decode(v9Message(t0, time.Hour, 2, 0, rates, set(300, be32(said...)...)), t0))
		if res.Unrated != 7 {
			t.Errorf("%v: %d too small, want 7", said, res.Unrated)
		}
	}
	// What was passed on days ago was right, and sampling has been turned on since.
	d := NewDecoder()
	at := t0
	for i := range uint32(1000) {
		at = at.Add(10 * time.Minute)
		must[Result](t)(d.Decode(v9Message(at, time.Hour+at.Sub(t0), i, 0, v9Simple(256), v9SimpleData(256, 5)), at))
	}
	res := must[Result](t)(d.Decode(v9Message(at, time.Hour+at.Sub(t0), 1000, 0, v9RateLayout, v9Rate(100)), at))
	if res.Unrated == 0 || res.Unrated > 8 {
		t.Errorf("%d too small", res.Unrated)
	}
}

// An uptime that is given with the time at which it began runs over after 49 days too.
func TestIPFIXUptimeRunsOver(t *testing.T) {
	for _, up := range []time.Duration{time.Hour, 60 * 24 * time.Hour} {
		boot := t0.Add(-up)
		last := uint32((up - 10*time.Second) / time.Millisecond)
		body := append(be32(0x0a000001, 0x0a000002, 500, last-20000, last), binary.BigEndian.AppendUint64(nil, uint64(boot.UnixMilli()))...)
		m := ipfixMessage(1, set(2, be16(256, 6, ieSrcV4, 4, ieDstV4, 4, ieOctetDelta, 4, ieFirstSwitched, 4, ieLastSwitched, 4, ieInitTime, 8)...), set(256, body...))
		res := must[Result](t)(NewDecoder().Decode(m, t0))
		if len(res.Records) != 1 || !res.Records[0].End.Equal(t0.Add(-10*time.Second)) || res.Records[0].End.Sub(res.Records[0].Start) != 20*time.Second {
			t.Errorf("up for %s: %+v", up, res.Records)
		}
	}
}

// A firewall reports each minute what has passed since the last report, and when the
// connection began, which can be hours ago.
func TestAReportAboutAConnectionThatGoesOn(t *testing.T) {
	layout := set(2, be16(256, 6, ieSrcV4, 4, ieDstV4, 4, ieInitiatorBytes, 4, ieFirewallEvent, 1, ieStartMilli, 8, ieObserved, 8)...)
	for event, want := range map[byte]time.Duration{firewallUpdate: time.Minute, 2: 40 * time.Minute} {
		body := append(be32(0x0a000001, 0x0a000002, 500), event)
		body = binary.BigEndian.AppendUint64(body, uint64(t0.Add(-40*time.Minute).UnixMilli()))
		body = binary.BigEndian.AppendUint64(body, uint64(t0.UnixMilli()))
		res := must[Result](t)(NewDecoder().Decode(ipfixMessage(1, layout, set(256, body...)), t0))
		if len(res.Records) != 1 || res.Records[0].End.Sub(res.Records[0].Start) != want {
			t.Errorf("event %d: %+v", event, res.Records)
		}
	}
}

func TestHalfASamplingRate(t *testing.T) {
	for _, c := range []struct {
		v    values
		want uint32
	}{
		{values{interval: counter{1000, true}}, 1000},
		{values{interval: counter{1, true}, space: counter{999, true}}, 1000},
		{values{interval: counter{100, true}, space: counter{900, true}}, 10},
		{values{interval: counter{1, true}}, 1},
	} {
		if got, ok := c.v.sampling(); !ok || got != c.want {
			t.Errorf("%+v: %d, %v; want %d", c.v, got, ok, c.want)
		}
	}
}

// A subscriber's packets are inside a session.
func TestAPacketInsidePPPoE(t *testing.T) {
	packet := append(make([]byte, 12), 0x88, 0x64, 0x11, 0, 0, 7, 0, 30, 0, 0x21,
		0x45, 0, 5, 0, 0, 0, 0, 0, 64, 17, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2, 0, 53, 0, 99)
	var r Record
	if n, ok := r.packet(sfProtoEthernet, packet); !ok || n != 1280 || r.SrcPort != 53 || r.Dst != ip("10.0.0.2") {
		t.Errorf("%d, %v, %+v", n, ok, r)
	}
}

// Domains that there is no room for take what waited in them along, and that is counted.
func TestMoreDomainsThanThereIsRoomFor(t *testing.T) {
	d := NewDecoder()
	expired := 0
	for i := range uint32(maxDomains + 100) {
		expired += must[Result](t)(d.Decode(ipfixMessage(i, set(301, 1, 2, 3, 4)), t0.Add(time.Duration(i)*time.Second))).Expired
	}
	if expired != 100 {
		t.Errorf("%d given up on, want 100", expired)
	}
}

// Exporters have room together as well as each. What one gives back, another can use.
func TestRoomIsShared(t *testing.T) {
	var shared room
	a, b := NewDecoder(), NewDecoder()
	a.room, b.room = &shared, &shared
	shared.fields = maxFieldsTogether - 3
	layout := set(2, be16(256, 3, ieSrcV4, 4, ieDstV4, 4, ieOctetDelta, 4)...)
	must[Result](t)(a.Decode(ipfixMessage(1, layout), t0))
	must[Result](t)(b.Decode(ipfixMessage(1, layout, set(256, be32(1, 2, 3)...)), t0))
	if a.fields != 3 || b.fields != 0 || b.Waiting() != 1 {
		t.Fatalf("%d and %d fields", a.fields, b.fields)
	}
	a.Close()
	must[Result](t)(b.Decode(ipfixMessage(1, layout), t0))
	if b.fields != 3 || b.Waiting() != 0 || shared.fields != maxFieldsTogether {
		t.Errorf("%d fields, %d waiting, %d together", b.fields, b.Waiting(), shared.fields)
	}
	b.Expire(t0.Add(25 * time.Hour))
	if b.fields != 0 || shared != (room{fields: maxFieldsTogether - 3, domains: b.count}) {
		t.Errorf("never forgotten: %+v", shared)
	}
}

// What is remembered across a restart is what was there.
func TestRestore(t *testing.T) {
	for _, format := range []string{"netflow9", "ipfix"} {
		l := newLab(t, format, 100)
		l.describe(t0)
		l.decode(l.data(t0, someFlow()), t0)
		saved := l.d.Described()
		if saved == nil || l.d.Described() != nil {
			t.Fatalf("%s: %q, and again", format, saved)
		}
		later := t0.Add(5 * time.Minute)
		l.e.Uptime += 5 * time.Minute
		l.d = NewDecoder()
		if err := l.d.Restore(saved, later); err != nil {
			t.Fatal(err)
		}
		if res := l.decode(l.data(later, someFlow()), later); len(res.Records) != 1 || res.Records[0].Bytes != 150000 {
			t.Errorf("%s: %+v", format, res)
		}
	}
	if err := NewDecoder().Restore([]byte("{"), t0); err == nil {
		t.Error("damage was accepted")
	}
}

// What cannot be kept of a large device is left out, and does not leave what was kept
// before, which may have changed since.
func TestTooMuchToDescribe(t *testing.T) {
	d := NewDecoder()
	layout := func(id uint16) []byte {
		return be16(id, 4, ieSrcV4, 4, ieDstV4, 4, ieOctetDelta, 4, ieInIf, 4)
	}
	at := t0
	for domain := range uint32(1020) {
		at = at.Add(time.Second)
		for id := range uint16(16) {
			must[Result](t)(d.Decode(ipfixMessage(domain, set(2, layout(256+id)...)), at))
		}
	}
	b := d.Described()
	if len(b) > maxDescribed || len(b) < maxDescribed*9/10 {
		t.Fatalf("%d bytes", len(b))
	}
	back := NewDecoder()
	if err := back.Restore(b, at); err != nil {
		t.Fatal(err)
	}
	books(t, back)
	if back.domains[domainKey{FormatIPFIX, 1019}] == nil || back.domains[domainKey{FormatIPFIX, 0}] != nil {
		t.Error("what is kept is not what was heard last")
	}
}

func ipfixNumbered(seq, domain uint32, sets ...[]byte) []byte {
	b := ipfixMessage(domain, sets...)
	binary.BigEndian.PutUint32(b[8:], seq)
	return b
}

func ipfixSimple(id uint16) []byte {
	return set(2, be16(id, 3, ieSrcV4, 4, ieDstV4, 4, ieOctetDelta, 4)...)
}

// Loss is what an operator acts on, so none may be invented, and what is there may not be
// hidden, however the datagrams are numbered and whichever ports they come from.
func TestLossByPorts(t *testing.T) {
	type sent struct {
		port uint16
		b    []byte
	}
	v9 := func(seq uint32, records int) []byte {
		return v9Message(t0, time.Hour, seq, 0, v9Simple(256), v9SimpleData(256, make([]uint32, records)...))
	}
	// Two IPFIX processes with the same domain, both beginning at 0, of which one is faster.
	twoIPFIX := func() (out []sent) {
		out = append(out, sent{40001, ipfixNumbered(0, 0, ipfixSimple(256))}, sent{40002, ipfixNumbered(0, 0, ipfixSimple(256))})
		for i := range uint32(1000) {
			out = append(out, sent{40001, ipfixNumbered(i*30, 0, v9SimpleData(256, make([]uint32, 30)...))})
			if i%3 == 0 {
				out = append(out, sent{40002, ipfixNumbered(i/3*10, 0, v9SimpleData(256, make([]uint32, 10)...))})
			}
		}
		return out
	}
	for _, c := range []struct {
		name        string
		sent        []sent
		least, most int64
	}{
		{"two IPFIX processes", twoIPFIX(), 0, 0},
		{"two processes in step, a tenth of one missing", func() (out []sent) {
			for i := range uint32(1000) {
				if i%10 != 5 {
					out = append(out, sent{1, v9(500+i, 3)})
				}
				out = append(out, sent{2, v9(501+i, 3)})
			}
			return out
		}(), 100, 100},
		{"a number for both ports, the template late", func() (out []sent) {
			for i := range uint32(100) {
				b := ipfixNumbered(i*10, 0, v9SimpleData(256, make([]uint32, 10)...))
				if i == 10 {
					b = ipfixNumbered(i*10, 0, ipfixSimple(256), v9SimpleData(256, make([]uint32, 10)...))
				}
				out = append(out, sent{uint16(1000 + i%2), b})
			}
			return out
		}(), 0, 0},
		{"every tenth pair the wrong way round, a record each", func() (out []sent) {
			for i := range uint32(1000) {
				out = append(out, sent{1, v9(i, 1)})
				if i%10 == 9 {
					n := len(out)
					out[n-1], out[n-2] = out[n-2], out[n-1]
				}
			}
			return out
		}(), 0, 0},
		{"a restart soon after the start", func() (out []sent) {
			for i := range uint32(100) {
				if i%10 != 5 {
					out = append(out, sent{1, v5Numbered(i*6, 6)})
				}
			}
			for i := range uint32(50) {
				out = append(out, sent{1, v5Numbered(i*6, 6)})
			}
			return out
		}(), 60, 60},
		{"everything twice, a tenth missing", func() (out []sent) {
			for i := range uint32(1000) {
				if i%10 != 5 {
					out = append(out, sent{1, v5Numbered(i*30, 30)}, sent{1, v5Numbered(i*30, 30)})
				}
			}
			return out
		}(), 3000, 3000},
		{"each from another port, a fifth missing", func() (out []sent) {
			for i := range uint32(5000) {
				if i%5 != 3 {
					out = append(out, sent{uint16(i * 7919), v9(i, 3)})
				}
			}
			return out
		}(), 990, 1000},
	} {
		d := NewDecoder()
		var lost int64
		for _, s := range c.sent {
			lost += must[Result](t)(d.DecodeFrom(s.port, s.b, t0)).Lost
		}
		if lost < c.least || lost > c.most {
			t.Errorf("%s: %d lost, want %d to %d", c.name, lost, c.least, c.most)
		}
	}
}

func v5Numbered(seq uint32, records int) []byte {
	b := append(be16(5, uint16(records)), be32(0, uint32(t0.Unix()), 0, seq, 0)...)
	return append(b, make([]byte, records*v5RecordLen)...)
}

// What waits is looked at again when something it waits for has come, and not whenever the
// exporter repeats itself. It also keeps its template, and that is not free.
func TestWaitingIsCheap(t *testing.T) {
	d := NewDecoder()
	handed := 0
	d.Sink = func(res *Result) {
		if len(res.Records) > 3*sinkFrom {
			t.Errorf("%d records at once", len(res.Records))
		}
		handed, res.Records = handed+len(res.Records), nil
	}
	var fields []uint16
	for range 240 {
		fields = append(fields, 210, 0)
	}
	with := set(2, be16(append([]uint16{256, 244, ieSrcV4, 4, ieDstV4, 4, ieOctetDelta, 1, ieSamplerID, 1}, fields...)...)...)
	var body []byte
	for i := range 6000 {
		sampler := byte(7)
		if i >= 5990 {
			sampler = 8 // the last of them are of another
		}
		body = append(body, 10, 0, 0, 1, 10, 0, 0, 2, 100, sampler)
	}
	must[Result](t)(d.Decode(ipfixMessage(1, with), t0))
	for range 60 {
		must[Result](t)(d.Decode(ipfixMessage(1, set(256, body...)), t0))
	}
	if d.Waiting() != 60 {
		t.Fatalf("%d waiting", d.Waiting())
	}
	rate := set(3, be16(300, 2, 1, ieSamplerID, 1, ieSamplerRate, 4)...)
	must[Result](t)(d.Decode(ipfixMessage(1, rate, set(300, append([]byte{7}, be32(10)...)...)), t0))
	began := time.Now()
	for i := range uint32(2000) {
		must[Result](t)(d.Decode(ipfixMessage(1, with, set(300, append([]byte{7}, be32(10+i)...)...)), t0))
	}
	if took := time.Since(began); took > 2*time.Second {
		t.Errorf("2000 repetitions took %s", took)
	}
	books(t, d)
	if d.Waiting() != 60 || handed != 0 {
		t.Fatalf("%d waiting, %d records", d.Waiting(), handed)
	}
	res := must[Result](t)(d.Decode(ipfixMessage(1, set(300, append([]byte{8}, be32(20)...)...)), t0))
	if d.Waiting() != 0 || handed+len(res.Records) != 360000 {
		t.Fatalf("%d waiting, %d records", d.Waiting(), handed+len(res.Records))
	}
	books(t, d)

	// Each of these would be kept by a set of one byte.
	d = NewDecoder()
	for i := range 5000 {
		wide := []uint16{256, 250, ieSamplerID, 1}
		for f := range 249 {
			wide = append(wide, uint16(1000+(i+f)%300), 1)
		}
		must[Result](t)(d.Decode(ipfixMessage(1, set(2, be16(wide...)...), set(256, bytes.Repeat([]byte{9}, 250)...)), t0))
	}
	books(t, d)
	if n := d.Waiting(); n > maxHeldBytes/(250*fieldCost) {
		t.Errorf("%d sets wait, each with a template of its own", n)
	}

	// With a rate that an operator has set, nothing waits for a sampler any more.
	d.Override = 5
	res = must[Result](t)(d.Decode(ipfixMessage(1), t0))
	if d.Waiting() != 0 {
		t.Errorf("%d still waiting", d.Waiting())
	}
	books(t, d)
}

// A template can take half an hour to come, and the sampler that it names a little longer.
// The time that is given for the second begins when it is known to be missing.
func TestATemplateThatTakesItsTime(t *testing.T) {
	for _, format := range []string{"netflow9", "ipfix"} {
		for _, wait := range []time.Duration{6 * time.Minute, 20 * time.Minute, 34 * time.Minute} {
			l := newLab(t, format, 1000)
			l.decode(l.data(t0, someFlow()), t0)
			at := t0.Add(wait)
			l.e.Uptime += wait
			l.d.Expire(at)
			l.decode(must[[]byte](t)(l.e.Templates(at)), at)
			l.d.Expire(at)
			res := l.decode(must[[]byte](t)(l.e.SamplingOptions(at)), at)
			if len(res.Records) != 1 || res.Records[0].Bytes != 1500000 || res.Records[0].Unscaled {
				t.Errorf("%s after %s: %+v", format, wait, res)
			}
		}
	}
}

// What one process says about sampling is not true of another that is still there.
func TestARateIsNotTakenFromANeighbour(t *testing.T) {
	d := NewDecoder()
	must[Result](t)(d.DecodeFrom(1, v9Message(t0, 9*time.Hour, 1, 0, v9RateLayout, v9Rate(1000)), t0))
	res := must[Result](t)(d.DecodeFrom(2, v9Message(t0, time.Hour, 1, 0, v9Simple(256), v9SimpleData(256, 1500)), t0))
	if len(res.Records) != 1 || res.Records[0].Bytes != 1500 {
		t.Fatalf("%+v", res)
	}
	// One starts again on its own port, just after the other one was heard.
	for port, want := range map[uint16]uint64{1: 1500000, 2: 1500} {
		d := NewDecoder()
		must[Result](t)(d.DecodeFrom(1, v9Message(t0, 9*time.Hour, 1, 0, v9RateLayout, v9Rate(1000)), t0))
		must[Result](t)(d.DecodeFrom(2, v9Message(t0, time.Hour, 1, 0), t0))
		at := t0.Add(11 * time.Second)
		must[Result](t)(d.DecodeFrom(3-port, v9Message(at, map[uint16]time.Duration{2: 9 * time.Hour, 1: time.Hour}[port]+11*time.Second, 2, 0), at))
		at = t0.Add(20 * time.Second)
		res := must[Result](t)(d.DecodeFrom(port, v9Message(at, 5*time.Second, 1, 0, v9Simple(256), v9SimpleData(256, 1500)), at))
		if len(res.Records) != 1 || res.Records[0].Bytes != want {
			t.Errorf("after the restart of the one on port %d: %+v, want %d bytes", port, res, want)
		}
	}
	// Each of them starts again, on another port, while the other one goes on.
	for old, want := range map[uint16]uint64{1: 1500000, 2: 1500} {
		d := NewDecoder()
		must[Result](t)(d.DecodeFrom(1, v9Message(t0, 9*time.Hour, 1, 0, v9RateLayout, v9Rate(1000)), t0))
		must[Result](t)(d.DecodeFrom(2, v9Message(t0, time.Hour, 1, 0), t0))
		at := t0.Add(time.Hour)
		other, up := uint16(1), 10*time.Hour
		if old == 1 {
			other, up = 2, 2*time.Hour
		}
		must[Result](t)(d.DecodeFrom(other, v9Message(at, up, 2, 0), at))
		res := must[Result](t)(d.DecodeFrom(3, v9Message(at, time.Minute, 1, 0, v9Simple(256), v9SimpleData(256, 1500)), at))
		if len(res.Records) != 1 || res.Records[0].Bytes != want {
			t.Errorf("after the restart of the one on port %d: %+v, want %d bytes", old, res, want)
		}
	}
}

// Whatever order datagrams come in, and however many of them twice, what is reported is
// close to what is missing.
func TestLossInDisorder(t *testing.T) {
	seed := uint64(time.Now().UnixNano())
	t.Logf("seed %d", seed)
	rng := rand.New(rand.NewPCG(seed, 3))
	type one struct {
		port uint16
		b    []byte
	}
	v9 := func(seq int) []byte {
		return v9Message(t0, time.Hour, uint32(seq), 0, v9Simple(256), v9SimpleData(256, make([]uint32, 20+rng.IntN(10))...))
	}
	ways := map[string]func(i int) one{
		"version 9, two ports, together": func(i int) one { return one{uint16(1 + rng.IntN(2)), v9(i)} },
		"version 9, four ports in turn":  func(i int) one { return one{uint16(1 + i%4), v9(i)} },
		"version 9, two processes":       func(i int) one { return one{uint16(1 + i%2), v9(i/2 + i%2*3000)} },
		"one port":                       func(i int) one { return one{1, v5Numbered(uint32(i), 1)} },
		"two ports, together":            func(i int) one { return one{uint16(1 + rng.IntN(2)), v5Numbered(uint32(i), 1)} },
		"any port":                       func(i int) one { return one{uint16(rng.IntN(60000)), v5Numbered(uint32(i), 1)} },
		"three processes": func(i int) one {
			return one{uint16(1 + i%3), v5Numbered(uint32(i/3+[]int{0, 2000, 700000}[i%3]), 1)}
		},
	}
	for name, way := range ways {
		for _, lose := range []float64{0, 0.02, 0.3} {
			var in []one
			missing := 0
			for i := range 6000 {
				o := way(i)
				if i > 10 && i < 5990 && rng.Float64() < lose {
					missing++
					continue
				}
				if in = append(in, o); rng.IntN(20) == 0 {
					in = append(in, o)
				}
				if n := len(in); n > 5 && rng.IntN(20) == 0 {
					n--
					m := n - 1 - rng.IntN(4)
					in[n], in[m] = in[m], in[n]
				}
			}
			d := NewDecoder()
			var lost int64
			for _, o := range in {
				lost += must[Result](t)(d.DecodeFrom(o.port, o.b, t0)).Lost
			}
			if diff := math.Abs(float64(lost) - float64(missing)); diff > 20+float64(missing)/10 {
				t.Errorf("%s, %.0f%% missing: %d reported of %d", name, lose*100, lost, missing)
			}
		}
	}
}
