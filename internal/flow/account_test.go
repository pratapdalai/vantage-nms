package flow

import (
	"math/rand/v2"
	"net/netip"
	"testing"
	"time"

	"github.com/pratapdalai/vantage-nms/internal/model"
)

func rec(mod func(*Record)) *Record {
	r := &Record{
		Src: ip("10.0.0.1"), Dst: ip("10.0.0.2"), SrcPort: 50000, DstPort: 443, Proto: 6, InIf: 1, OutIf: 2,
		Direction: DirIngress, Bytes: 6000, Packets: 60, Start: t0, End: t0,
	}
	if mod != nil {
		mod(r)
	}
	return r
}

func totals(rows []model.FlowRow) (bytes, packets, flows int64) {
	for _, r := range rows {
		bytes, packets, flows = bytes+r.Bytes, packets+r.Packets, flows+r.Flows
	}
	return bytes, packets, flows
}

func TestALongFlowIsCountedWhenItTookPlace(t *testing.T) {
	a := newAccount(100)
	start := time.Date(2026, 3, 1, 11, 30, 30, 0, time.UTC)
	a.add(1, rec(func(r *Record) { r.Start, r.End, r.Bytes, r.Packets = start, start.Add(3*time.Minute), 1800, 7 }))
	got := map[string]model.FlowRow{}
	for _, r := range a.close(100) {
		got[r.Time.Format("15:04")] = r
	}
	// Half a minute, two whole ones and another half.
	for at, want := range map[string]int64{"11:30": 300, "11:31": 600, "11:32": 600, "11:33": 300} {
		if got[at].Bytes != want {
			t.Errorf("%s: %d bytes, want %d", at, got[at].Bytes, want)
		}
	}
	if len(got) != 4 || got["11:33"].Flows != 1 || got["11:30"].Flows != 0 {
		t.Errorf("%+v", got)
	}
}

func TestNothingIsLostInAddingUp(t *testing.T) {
	seed := uint64(time.Now().UnixNano())
	rng := rand.New(rand.NewPCG(seed, 3))
	for range 300 {
		limit, keep := 1+rng.IntN(40), 1+rng.IntN(20)
		a := newAccount(limit)
		var bytes, packets, flows int64
		for range rng.IntN(200) {
			r := rec(func(r *Record) {
				r.Src = netip.AddrFrom4([4]byte{10, 0, byte(rng.IntN(3)), byte(rng.IntN(30))})
				r.SrcPort, r.DstPort = uint16(rng.IntN(65536)), []uint16{443, 53, 0, 9999}[rng.IntN(4)]
				r.Proto = []uint8{6, 17, 1, 0}[rng.IntN(4)]
				r.InIf, r.OutIf = uint32(rng.IntN(60)), uint32(rng.IntN(60))
				r.Direction = Direction(rng.IntN(3) - 1)
				r.End = t0.Add(-time.Duration(rng.Int64N(int64(time.Hour))))
				r.Start = r.End.Add(-time.Duration(rng.Int64N(int64(time.Hour))))
				if rng.IntN(4) == 0 {
					r.Start = r.End
				}
				r.Bytes, r.Packets = uint64(rng.Int64N(1<<40)), uint64(rng.Int64N(1000))
			})
			a.add(int64(1+rng.IntN(2)), r)
			bytes, packets, flows = bytes+int64(r.Bytes), packets+int64(r.Packets), flows+1
		}
		rows := a.close(keep)
		if b, p, f := totals(rows); b != bytes || p != packets || f != flows {
			t.Fatalf("seed %d: %d bytes, %d packets, %d flows; want %d, %d, %d", seed, b, p, f, bytes, packets, flows)
		}
		apart := map[[2]int64]int{}
		for _, r := range rows {
			if !r.Folded {
				apart[[2]int64{r.DeviceID, r.Time.Unix()}]++
			} else if r.Src != noAddress || r.Dst != noAddress || r.SrcPort != 0 || r.DstPort != 0 || r.TOS != 0 {
				t.Fatalf("folded, and still says %+v", r)
			}
		}
		for k, n := range apart {
			if n > keep {
				t.Fatalf("seed %d: %d conversations apart in %v, want %d at most", seed, n, k, keep)
			}
		}
	}
}

func TestTheLargestStayApart(t *testing.T) {
	a := newAccount(1000)
	for i := range 100 {
		a.add(1, rec(func(r *Record) { r.SrcPort, r.Bytes = uint16(40000+i), uint64(1000*(i+1)) }))
	}
	rows := a.close(3)
	if len(rows) != 4 {
		t.Fatalf("%d rows", len(rows))
	}
	for _, r := range rows {
		if r.Folded && (r.AppPort != 443 || r.InIf != 1 || r.OutIf != 2 || r.Flows != 97) || !r.Folded && r.Bytes < 98000 {
			t.Errorf("%+v", r)
		}
	}
}

// Something that makes up interfaces cannot fill the memory with them.
func TestInventedInterfaces(t *testing.T) {
	a := newAccount(50)
	for i := range 100000 {
		a.add(1, rec(func(r *Record) { r.InIf, r.OutIf, r.SrcPort = uint32(i), uint32(i*7), uint16(i) }))
	}
	if n := len(a.devices[1].rows); n > 102 {
		t.Errorf("%d rows", n)
	}
	if b, _, f := totals(a.close(10)); b != 600000000 || f != 100000 {
		t.Errorf("%d bytes, %d flows", b, f)
	}
}

func TestSumsStopAtTheLargestNumber(t *testing.T) {
	a := newAccount(10)
	for range 9000 {
		a.add(1, rec(func(r *Record) { r.Bytes, r.Packets = maxCount, maxCount }))
	}
	if rows := a.close(10); len(rows) != 1 || rows[0].Bytes != 1<<63-1 {
		t.Errorf("%+v", rows)
	}
	if s := share(1<<63, 59999, 60000); s != 9223218313987494895 {
		t.Errorf("%d", s)
	}
}

// A scan of more addresses than there is room for comes first, and the transfer that fills
// the link after it.
func TestAScanDoesNotHideWhatComesAfterIt(t *testing.T) {
	a := newAccount(1000)
	const small, large = 40, 1 << 36
	for i := range 20000 {
		a.add(1, rec(func(r *Record) { r.Dst, r.Bytes = netip.AddrFrom4([4]byte{10, 9, byte(i >> 8), byte(i)}), small }))
	}
	a.add(1, rec(func(r *Record) { r.Src, r.Bytes = ip("10.7.7.7"), large }))
	for i := range 20000 {
		a.add(1, rec(func(r *Record) { r.Dst, r.Bytes = netip.AddrFrom4([4]byte{10, 8, byte(i >> 8), byte(i)}), small }))
	}
	rows := a.close(10)
	found := false
	for _, r := range rows {
		found = found || !r.Folded && r.Src == ip("10.7.7.7") && r.Bytes == large
	}
	if b, _, f := totals(rows); !found || b != 40000*small+large || f != 40001 {
		t.Errorf("found: %v, %d bytes, %d flows", found, b, f)
	}
}

// While the database is away, the account goes on growing. All devices together have an
// end too.
func TestAllDevicesTogether(t *testing.T) {
	a := newAccount(100)
	var bytes int64
	for i := range 60000 {
		a.add(int64(i%200), rec(func(r *Record) {
			r.SrcPort, r.Src = uint16(i), netip.AddrFrom4([4]byte{10, 1, byte(i >> 16), byte(i >> 8)})
			r.Bytes = uint64(i)
		}))
		bytes += int64(i)
		if a.apart > a.room {
			t.Fatalf("%d rows, and room for %d", a.apart, a.room)
		}
	}
	n := 0
	for _, d := range a.devices {
		n += d.apart
	}
	if n != a.apart {
		t.Errorf("%d rows, thought to be %d", n, a.apart)
	}
	if b, _, f := totals(a.close(50)); b != bytes || f != 60000 {
		t.Errorf("%d bytes and %d flows, want %d and 60000", b, f, bytes)
	}
}

// The reader is held up by nothing but this, every time one device has reached its limit.
func BenchmarkThin(b *testing.B) {
	for b.Loop() {
		a := newAccount(100000)
		for i := range 100001 {
			a.add(1, rec(func(r *Record) {
				r.Src, r.Bytes = netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)}), uint64(i*7919%100003)
			}))
		}
	}
}

// Records that lasted an hour are sixty rows each. A device that sends nothing else is not
// to keep the reader from everybody's data, and its totals are to stay right all the same.
func TestLongRecordsWithoutEnd(t *testing.T) {
	a := newAccount(1000)
	const n = 50000
	began := time.Now()
	for i := range n {
		r := rec(func(r *Record) {
			r.Start, r.End, r.Bytes = t0.Add(-time.Hour), t0, 100
			r.Src = netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)})
		})
		a.add(1, r)
	}
	if took := time.Since(began); took > 10*time.Second {
		t.Errorf("%d records took %s", n, took)
	}
	var bytes int64
	for _, r := range a.close(100) {
		bytes += r.Bytes
	}
	if bytes != n*100 {
		t.Errorf("%d bytes, want %d", bytes, n*100)
	}
}
