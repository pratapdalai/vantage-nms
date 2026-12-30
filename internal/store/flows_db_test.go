package store

import (
	"cmp"
	"context"
	crand "crypto/rand"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"math/rand/v2"
	"net/netip"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/pratapdalai/vantage-nms/internal/model"
)

// These need a database, because what they check is the SQL. Set
// VANTAGE_TEST_DATABASE_URL to one that may be written to; they are skipped without it.
type flowLab struct {
	*Store
	t      *testing.T
	tenant int64
	rates  map[int64]int64 // one in how many packets a device looks at
}

func newFlowLab(t *testing.T) *flowLab {
	t.Helper()
	dsn := os.Getenv("VANTAGE_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("VANTAGE_TEST_DATABASE_URL is not set")
	}
	ctx := context.Background()
	st, err := Open(ctx, dsn, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if err := st.EnsureFlowPartitions(ctx, 1); err != nil {
		t.Fatal(err)
	}
	l := &flowLab{Store: st, t: t, rates: map[int64]int64{}}
	l.tenant = l.id(`INSERT INTO tenants (name, slug) VALUES ('flow lab', $1) RETURNING id`, fmt.Sprintf("flow-lab-%d", time.Now().UnixNano()))
	t.Cleanup(func() {
		l.exec(`DELETE FROM flow_minutes WHERE tenant_id = $1`, l.tenant)
		l.exec(`DELETE FROM flow_hours WHERE tenant_id = $1`, l.tenant)
		l.exec(`DELETE FROM tenants WHERE id = $1`, l.tenant)
	})
	return l
}

func (l *flowLab) id(sql string, args ...any) (id int64) {
	l.t.Helper()
	if err := l.pool.QueryRow(context.Background(), sql, args...).Scan(&id); err != nil {
		l.t.Fatalf("%v\n%s", err, sql)
	}
	return id
}

func (l *flowLab) exec(sql string, args ...any) {
	l.t.Helper()
	if _, err := l.pool.Exec(context.Background(), sql, args...); err != nil {
		l.t.Fatalf("%v\n%s", err, sql)
	}
}

func (l *flowLab) device(name, ip string) int64 {
	return l.id(`INSERT INTO devices (tenant_id, hostname, mgmt_ip) VALUES ($1, $2, $3::inet) RETURNING id`, l.tenant, name, ip)
}

// write stores rows, those of the devices in rates as sampled.
func (l *flowLab) write(rows []model.FlowRow) {
	l.t.Helper()
	for i := range rows {
		rows[i].Rate = l.rates[rows[i].DeviceID]
	}
	if err := l.WriteFlows(context.Background(), l.tenant, crand.Text(), rows); err != nil {
		l.t.Fatal(err)
	}
}

func (l *flowLab) sum(keep int) int {
	l.t.Helper()
	n, err := l.SumFlowHours(context.Background(), l.tenant, time.Now(), FlowKeep{PerDevice: keep}, 100)
	if err != nil {
		l.t.Fatal(err)
	}
	return n
}

// counted is the rule the SQL implements, written down the long way: per hour, device and
// pair of interfaces, the side that saw most; and for the estate, per hour and
// conversation, the device that samples least, and then the one that saw most of what is
// left of it in the window; unless one that samples more caught at least thirty packets on
// one way through it and has more than twice the bytes there.
func counted(all []model.FlowRow, estate bool, from, to time.Time, rates map[int64]int64) []model.FlowRow {
	type side struct {
		hour    time.Time
		dev     int64
		in, out uint32
	}
	type saw struct{ bytes, packets int64 }
	sides := map[side]map[bool]saw{}
	for _, r := range all {
		k := side{r.Time.Truncate(time.Hour), r.DeviceID, r.InIf, r.OutIf}
		if sides[k] == nil {
			sides[k] = map[bool]saw{}
		}
		v := sides[k][r.Egress]
		sides[k][r.Egress] = saw{v.bytes + r.Bytes, v.packets + r.Packets}
	}
	var left []model.FlowRow
	for _, r := range all {
		by := sides[side{r.Time.Truncate(time.Hour), r.DeviceID, r.InIf, r.OutIf}]
		mine, there := by[r.Egress], false
		var other saw
		other, there = by[!r.Egress]
		c := cmp.Or(cmp.Compare(mine.bytes, other.bytes), cmp.Compare(mine.packets, other.packets))
		if !there || c > 0 || c == 0 && !r.Egress {
			left = append(left, r)
		}
	}
	left = slices.DeleteFunc(left, func(r model.FlowRow) bool { return r.Time.Before(from) || !r.Time.Before(to) })
	if !estate {
		return left
	}
	type conv struct {
		hour              time.Time
		src, dst          netip.Addr
		proto             uint8
		sport, dport, app uint16
	}
	of := func(r model.FlowRow) conv {
		return conv{r.Time.Truncate(time.Hour), r.Src, r.Dst, r.Proto, r.SrcPort, r.DstPort, r.AppPort}
	}
	seen := map[conv]map[int64]saw{}
	type way struct {
		conv
		dev     int64
		in, out uint32
	}
	ways, widest := map[way]saw{}, map[conv]map[int64]saw{}
	for _, r := range left {
		if r.Folded {
			continue
		}
		if seen[of(r)] == nil {
			seen[of(r)], widest[of(r)] = map[int64]saw{}, map[int64]saw{}
		}
		k := way{of(r), r.DeviceID, r.InIf, r.OutIf}
		one, most := ways[k], widest[of(r)][r.DeviceID]
		one = saw{one.bytes + r.Bytes, one.packets + r.Packets}
		ways[k], widest[of(r)][r.DeviceID] = one, saw{max(most.bytes, one.bytes), max(most.packets, one.packets)}
		v := seen[of(r)][r.DeviceID]
		seen[of(r)][r.DeviceID] = saw{v.bytes + r.Bytes, v.packets + r.Packets}
	}
	rate := func(dev int64) int64 { return max(rates[dev], 1) }
	winner := map[conv]int64{}
	for c, by := range seen {
		devs := slices.Collect(maps.Keys(by))
		slices.SortFunc(devs, func(a, b int64) int {
			return cmp.Or(cmp.Compare(rate(a), rate(b)), cmp.Compare(by[b].bytes, by[a].bytes), cmp.Compare(by[b].packets, by[a].packets), cmp.Compare(a, b))
		})
		best := devs[0]
		for _, dev := range devs[1:] {
			if v := widest[c][dev]; v.packets >= 30*rate(dev) && v.bytes > 2*by[devs[0]].bytes &&
				(best == devs[0] || v.bytes > widest[c][best].bytes) {
				best = dev
			}
		}
		winner[c] = best
	}
	beaten := func(r model.FlowRow) bool { return winner[of(r)] != r.DeviceID }
	// Of what was added together, each device counts the share it won of the rest: of the
	// same protocol, or of all if it has nothing else of that one. Protocol -1 is all.
	type part struct {
		hour  time.Time
		dev   int64
		proto int
	}
	won, had := map[part]int64{}, map[part]int64{}
	partsOf := func(r model.FlowRow) [2]part {
		h := r.Time.Truncate(time.Hour)
		return [2]part{{h, r.DeviceID, int(r.Proto)}, {h, r.DeviceID, -1}}
	}
	for _, r := range left {
		if !r.Folded {
			for _, p := range partsOf(r) {
				had[p] += r.Bytes
				if !beaten(r) {
					won[p] += r.Bytes
				}
			}
		}
	}
	out := make([]model.FlowRow, 0, len(left))
	for _, r := range left {
		if r.Folded {
			for _, p := range partsOf(r) {
				if n := had[p]; n > 0 {
					share := func(v int64) int64 { return (2*v*won[p] + n) / (2 * n) }
					r.Bytes, r.Packets, r.Flows = share(r.Bytes), share(r.Packets), share(r.Flows)
					break
				}
			}
			if r.Bytes == 0 && r.Packets == 0 && r.Flows == 0 {
				continue
			}
		} else if beaten(r) {
			continue
		}
		out = append(out, r)
	}
	return out
}

func keyOf(by model.FlowDimension, r model.FlowRow) []string {
	switch by {
	case model.FlowBySource:
		return []string{r.Src.String()}
	case model.FlowByDestination:
		return []string{r.Dst.String()}
	case model.FlowByHost:
		if r.Src == r.Dst {
			return []string{r.Src.String()}
		}
		return []string{r.Src.String(), r.Dst.String()}
	case model.FlowByConversation:
		return []string{fmt.Sprintf("%s|%s|%d|%d", r.Src, r.Dst, r.Proto, r.AppPort)}
	case model.FlowByApplication:
		return []string{fmt.Sprintf("%d|%d", r.Proto, r.AppPort)}
	case model.FlowByProtocol:
		return []string{fmt.Sprint(r.Proto)}
	case model.FlowByDSCP:
		return []string{fmt.Sprint(r.TOS >> 2)}
	case model.FlowByDevice:
		return []string{fmt.Sprint(r.DeviceID)}
	case model.FlowByInInterface:
		return []string{fmt.Sprintf("%d|%d", r.DeviceID, r.InIf)}
	case model.FlowByOutInterface:
		return []string{fmt.Sprintf("%d|%d", r.DeviceID, r.OutIf)}
	case model.FlowBySourceAS:
		return []string{fmt.Sprint(r.SrcAS)}
	case model.FlowByDestAS:
		return []string{fmt.Sprint(r.DstAS)}
	}
	return nil
}

func wants(f model.FlowFilter, r model.FlowRow) bool {
	if r.Time.Before(f.From) || !r.Time.Before(f.To) || f.DeviceID != nil && r.DeviceID != *f.DeviceID ||
		f.Port != nil && int(r.AppPort) != *f.Port || f.Proto != nil && int(r.Proto) != *f.Proto {
		return false
	}
	if (f.Src != nil || f.Dst != nil || f.Host != nil) && r.Folded {
		return false
	}
	if f.Src != nil && !f.Src.Contains(r.Src) || f.Dst != nil && !f.Dst.Contains(r.Dst) ||
		f.Host != nil && !f.Host.Contains(r.Src) && !f.Host.Contains(r.Dst) {
		return false
	}
	if f.IfIndex != nil {
		in, out := int64(r.InIf) == *f.IfIndex, int64(r.OutIf) == *f.IfIndex
		return f.Side == "in" && in || f.Side == "out" && out || f.Side == "" && (in || out)
	}
	return true
}

// randomFlows makes traffic with everything in it that makes counting hard: devices that
// see the same conversation, both sides of one, ties, folded rows, both address families.
func randomFlows(rng *rand.Rand, base time.Time, hours int, devices []int64, n int) []model.FlowRow {
	hosts := []string{"10.0.0.1", "10.0.0.2", "10.0.1.3", "192.0.2.4", "2001:db8::5", "2001:db8:1::6"}
	out := make([]model.FlowRow, 0, n)
	for len(out) < n {
		a := netip.MustParseAddr(hosts[rng.IntN(len(hosts))])
		b := netip.MustParseAddr(hosts[rng.IntN(len(hosts))])
		if a.Is4() != b.Is4() {
			continue
		}
		r := model.FlowRow{
			Time: base.Add(time.Duration(rng.IntN(hours*60)) * time.Minute), Src: a, Dst: b,
			Proto: []uint8{6, 6, 17, 1}[rng.IntN(4)], TOS: []uint8{0, 184, 32}[rng.IntN(3)], TCPFlags: uint8(rng.IntN(64)),
			SrcAS: uint32(rng.IntN(3)), DstAS: 4200000000 + uint32(rng.IntN(2)), Flows: 1,
		}
		if r.Proto != 1 {
			r.SrcPort, r.DstPort = uint16(50000+rng.IntN(3)), []uint16{443, 53, 7777}[rng.IntN(3)]
			r.AppPort = model.AppPort(r.Proto, r.SrcPort, r.DstPort)
		}
		if rng.IntN(8) == 0 {
			r.Folded, r.Src, r.Dst, r.SrcPort, r.DstPort = true, netip.IPv6Unspecified(), netip.IPv6Unspecified(), 0, 0
			r.TOS, r.SrcAS, r.DstAS = 0, 0, 0
			if !model.AppIsNamed(r.Proto, r.AppPort) {
				r.AppPort = 0
			}
		}
		bytes := int64(rng.IntN(6)) * 500
		for _, dev := range devices {
			for _, egress := range []bool{false, true} {
				if rng.IntN(3) == 0 {
					continue
				}
				r.DeviceID, r.Egress = dev, egress
				r.InIf, r.OutIf = uint32(1+rng.IntN(3)), uint32(1+rng.IntN(3))
				// Mostly the same, so that ties are common.
				r.Bytes, r.Packets = bytes, bytes/500
				if rng.IntN(3) == 0 {
					r.Bytes += int64(rng.IntN(3)) * 500
				}
				out = append(out, r)
			}
		}
	}
	return out
}

// Every breakdown, filter and table gives what the rule gives when it is followed by hand.
func TestTrafficIsCountedOnceWhicheverWayItIsAsked(t *testing.T) {
	l := newFlowLab(t)
	ctx := context.Background()
	devs := []int64{l.device("r1", "10.255.0.1"), l.device("r2", "10.255.0.2"), l.device("r3", "10.255.0.3")}
	rates := map[int64]int64{devs[2]: 100}
	l.rates[devs[2]] = 100
	base := time.Now().UTC().Truncate(time.Hour).Add(-7 * time.Hour)
	seed := uint64(time.Now().UnixNano())
	t.Logf("seed %d", seed)
	rng := rand.New(rand.NewPCG(seed, 1))
	all := randomFlows(rng, base, 7, devs, 1500)
	for part := range slices.Chunk(all, 700) {
		l.write(part)
	}

	check := func(t *testing.T, f model.FlowFilter, hourly bool) {
		t.Helper()
		pool := counted(all, f.DeviceID == nil, f.From, f.To, rates)
		for _, d := range model.FlowDimensions {
			want, folded := map[string]FlowTop{}, FlowTop{}
			total := FlowTop{}
			points := map[string]int64{}
			unit := time.Minute
			if hourly {
				unit = time.Hour
			}
			for _, r := range pool {
				if !wants(f, r) {
					continue
				}
				total.Bytes, total.Packets, total.Flows = total.Bytes+r.Bytes, total.Packets+r.Packets, total.Flows+r.Flows
				points[r.Time.Truncate(unit).Format(time.RFC3339)] += r.Bytes
				if r.Folded {
					folded.Bytes, folded.Packets, folded.Flows = folded.Bytes+r.Bytes, folded.Packets+r.Packets, folded.Flows+r.Flows
					if needsAddress(d.ID) {
						continue
					}
				}
				for _, k := range keyOf(d.ID, r) {
					if a, err := netip.ParseAddr(k); d.ID == model.FlowByHost && f.Host != nil && err == nil && !f.Host.Contains(a) {
						continue
					}
					v := want[k]
					want[k] = FlowTop{k, v.Bytes + r.Bytes, v.Packets + r.Packets, v.Flows + r.Flows}
				}
			}
			ans, err := l.FlowBreakdown(ctx, l.tenant, f, d.ID, 10000, 10000, time.Time{})
			if err != nil {
				t.Fatalf("%s: %v", d.ID, err)
			}
			if ans.Hourly != hourly {
				t.Fatalf("%s: hourly is %v", d.ID, ans.Hourly)
			}
			if ans.Total != total || ans.Folded != folded {
				t.Errorf("%s: total %+v and folded %+v, want %+v and %+v", d.ID, ans.Total, ans.Folded, total, folded)
			}
			got := map[string]FlowTop{}
			for i, k := range ans.Top {
				got[k.Key] = k
				if i > 0 && k.Bytes > ans.Top[i-1].Bytes {
					t.Errorf("%s: %+v comes after less", d.ID, k)
				}
			}
			for k, v := range want {
				if got[k] != v {
					t.Errorf("%s: %q is %+v, want %+v", d.ID, k, got[k], v)
				}
			}
			for k := range got {
				if _, ok := want[k]; !ok {
					t.Errorf("%s: %q should not be there", d.ID, k)
				}
			}
			lines := map[string]int64{}
			for _, p := range ans.Points {
				if p.Key == "" {
					if at := p.Time.Format(time.RFC3339); points[at] != p.Bytes {
						t.Errorf("%s: %d bytes at %s, want %d", d.ID, p.Bytes, at, points[at])
					}
					continue
				}
				lines[p.Key] += p.Bytes
			}
			for k, v := range got {
				if lines[k] != v.Bytes {
					t.Errorf("%s: the line of %q adds up to %d, not %d", d.ID, k, lines[k], v.Bytes)
				}
			}
		}
	}

	filters := map[string]model.FlowFilter{
		"all": {}, "device": {DeviceID: &devs[1]}, "interface": {DeviceID: &devs[1], IfIndex: ptr[int64](2)},
		"in": {DeviceID: &devs[0], IfIndex: ptr[int64](1), Side: "in"}, "out": {DeviceID: &devs[2], IfIndex: ptr[int64](3), Side: "out"},
		"source": {Src: ptr(netip.MustParsePrefix("10.0.0.0/24"))}, "destination": {Dst: ptr(netip.MustParsePrefix("2001:db8::/48"))},
		"host": {Host: ptr(netip.MustParsePrefix("10.0.0.2/32"))}, "port": {Port: ptr(443)}, "protocol": {Proto: ptr(17)},
		"several": {DeviceID: &devs[0], Host: ptr(netip.MustParsePrefix("10.0.0.0/23")), Port: ptr(7777), Proto: ptr(6)},
	}
	run := func(name string, from, to time.Time, hourly bool) {
		for n, f := range filters {
			f.From, f.To = from, to
			t.Run(name+"/"+n, func(t *testing.T) { check(t, f, hourly) })
		}
	}
	run("minutes", base.Add(37*time.Minute), base.Add(4*time.Hour+11*time.Minute), false)
	run("no hour added up", base, base.Add(7*time.Hour), true)

	if n := l.sum(1 << 30); n != 7 {
		t.Fatalf("%d hours added up, want 7", n)
	}
	if n := l.sum(1 << 30); n != 0 {
		t.Fatalf("%d hours added up again without having changed", n)
	}
	run("hours", base, base.Add(7*time.Hour), true)

	// Late data. The hours it is for are read from the minutes until they are added up
	// again, and the others are not.
	late := randomFlows(rng, base.Add(2*time.Hour), 2, devs, 200)
	l.write(late)
	all = append(all, late...)
	run("two hours stale", base, base.Add(7*time.Hour), true)
	if n, err := l.SumFlowHours(ctx, l.tenant, time.Now(), FlowKeep{PerDevice: 1 << 30, Rest: time.Hour}, 100); n != 0 || err != nil {
		t.Fatalf("%d hours added up before their rest was over, %v", n, err)
	}
	if n := l.sum(1 << 30); n != 2 {
		t.Fatalf("%d hours added up again, want 2", n)
	}
	run("hours again", base, base.Add(7*time.Hour), true)

	// With room for only a few, the totals and the applications with a name stay as they
	// were. That is what folding promises.
	before, err := l.FlowBreakdown(ctx, l.tenant, model.FlowFilter{From: base, To: base.Add(7 * time.Hour)}, model.FlowByApplication, 100, 7, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	l.exec(`DELETE FROM flow_hour_sums WHERE tenant_id = $1`, l.tenant)
	if n := l.sum(5); n != 7 {
		t.Fatalf("%d hours added up, want 7", n)
	}
	after, err := l.FlowBreakdown(ctx, l.tenant, model.FlowFilter{From: base, To: base.Add(7 * time.Hour)}, model.FlowByApplication, 100, 7, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if before.Total != after.Total || after.Folded.Bytes <= before.Folded.Bytes {
		t.Errorf("total %+v became %+v; folded %+v, then %+v", before.Total, after.Total, before.Folded, after.Folded)
	}
	named := func(a FlowAnswer) map[string]FlowTop {
		out := map[string]FlowTop{}
		for _, k := range a.Top {
			if k.Key == "6|443" || k.Key == "17|443" || k.Key == "6|53" || k.Key == "17|53" || k.Key == "1|0" {
				out[k.Key] = k
			}
		}
		return out
	}
	if b, a := named(before), named(after); len(b) != 5 || fmt.Sprint(a) != fmt.Sprint(b) {
		t.Errorf("applications %v became %v", b, a)
	}
	if n := l.id(`SELECT max(n) FROM (SELECT count(*) AS n FROM flow_hours WHERE tenant_id = $1 AND NOT folded GROUP BY time, device_id) x`, l.tenant); n != 5 {
		t.Errorf("%d conversations of a device in one hour, want 5", n)
	}
}

// Whose an address is decides where its traffic is filed, so what is not certain is left
// open.
func TestWhoseFlowDataItIs(t *testing.T) {
	l := newFlowLab(t)
	ctx := context.Background()
	a, b := l.device("a", "192.0.2.1"), l.device("b", "192.0.2.2")
	addr := func(dev int64, ifindex int, ips ...string) {
		i := l.id(`INSERT INTO interfaces (device_id, tenant_id, ifindex, name) VALUES ($1, $2, $3::int, 'x') RETURNING id`, dev, l.tenant, ifindex)
		for _, ip := range ips {
			l.exec(`INSERT INTO interface_addresses (interface_id, device_id, tenant_id, addr) VALUES ($1, $2, $3, $4::inet)`, i, dev, l.tenant, ip)
		}
	}
	addr(a, 1, "10.0.0.1/24", "10.9.9.9/24", "2001:db8::1/64")
	addr(a, 2, "10.0.0.1/24")
	addr(b, 1, "10.9.9.9/24", "192.0.2.1/24")
	get := func() map[netip.Addr]FlowSender {
		t.Helper()
		m, err := l.FlowSenders(ctx, l.tenant)
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	ip := netip.MustParseAddr
	mine := func(dev int64, rate uint32) FlowSender { return FlowSender{model.SourceResolved, dev, rate} }
	want := map[string]FlowSender{
		"192.0.2.1":   mine(a, 0), // b has it on an interface too, but it is how a is managed
		"192.0.2.2":   mine(b, 0),
		"10.0.0.1":    mine(a, 0), // twice, on one device
		"2001:db8::1": mine(a, 0),
		"10.9.9.9":    {}, // both have it
	}
	m := get()
	for k, v := range want {
		if m[ip(k)] != v {
			t.Errorf("%s is %+v, want %+v", k, m[ip(k)], v)
		}
	}
	if len(m) != 4 {
		t.Errorf("%v", m)
	}

	names, err := l.NameAddresses(ctx, l.tenant, []netip.Addr{ip("192.0.2.2"), ip("10.0.0.1"), ip("2001:db8::1"), ip("10.9.9.9"), ip("198.51.100.1")})
	if err != nil || len(names) != 3 || names[ip("192.0.2.2")] != "b" || names[ip("10.0.0.1")] != "a" || names[ip("2001:db8::1")] != "a" {
		t.Errorf("%v, %v", names, err)
	}

	now := time.Now()
	tally := func(addr string, state model.EventSourceState, dev int64, c model.FlowCounts) FlowTally {
		return FlowTally{SourceIP: ip(addr), State: state, DeviceID: dev, Format: "ipfix", LastSeen: now, Sampling: 50, SamplingSeen: true, ClockSkewSec: -7, FlowCounts: c}
	}
	record := func(ts ...FlowTally) {
		t.Helper()
		if err := l.RecordFlowExporters(ctx, l.tenant, ts); err != nil {
			t.Fatal(err)
		}
	}
	record(tally("10.9.9.9", model.SourceUnknown, 0, model.FlowCounts{Refused: 3}),
		tally("192.0.2.1", model.SourceResolved, a, model.FlowCounts{Datagrams: 2, Records: 20, Sequenced: 90, Lost: 10}),
		tally("192.0.2.2", model.SourceResolved, 1<<40, model.FlowCounts{Datagrams: 1}))
	record(tally("192.0.2.1", model.SourceResolved, a, model.FlowCounts{Datagrams: 1, Lost: -5}))
	list := func() map[string]model.FlowExporter {
		t.Helper()
		es, err := l.ListFlowExporters(ctx, l.tenant, now.Add(-time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]model.FlowExporter{}
		for _, e := range es {
			out[e.SourceIP.String()] = e
		}
		return out
	}
	es := list()
	if e := es["192.0.2.1"]; e.Datagrams != 3 || e.Lost != 5 || e.Hostname != "a" || e.Sampling != 50 || e.ClockSkewSec != -7 {
		t.Errorf("%+v", e)
	}
	if e := es["192.0.2.2"]; e.DeviceID != nil || e.Datagrams != 1 {
		t.Errorf("a device that is gone: %+v", e)
	}
	if all, n, err := l.CountFlowExporters(ctx, l.tenant, now.Add(-time.Minute)); all != 1 || n != 1 || err != nil {
		t.Errorf("%d sampled of %d, %v", n, all, err)
	}

	decide := func(addr string, state model.EventSourceState, dev, rate *int64) {
		t.Helper()
		if _, err := l.DecideFlowExporter(ctx, l.tenant, ip(addr), state, dev, rate); err != nil {
			t.Fatal(err)
		}
	}
	decide("10.9.9.9", model.SourceResolved, &b, ptr[int64](200))
	decide("192.0.2.1", model.SourceIgnored, nil, nil)
	decide("192.0.2.2", "", nil, ptr[int64](10))
	m = get()
	if m[ip("10.9.9.9")] != mine(b, 200) || m[ip("192.0.2.1")].State != model.SourceIgnored || m[ip("192.0.2.2")] != mine(b, 10) {
		t.Errorf("%+v", m)
	}
	// What the collector goes on reporting does not undo it.
	record(tally("192.0.2.1", model.SourceResolved, a, model.FlowCounts{Datagrams: 1}))
	if e := list()["192.0.2.1"]; e.State != model.SourceIgnored || !e.Decided || e.DeviceID != nil {
		t.Errorf("%+v", e)
	}
	decide("192.0.2.1", model.SourceUnknown, nil, nil)
	if m = get(); m[ip("192.0.2.1")] != mine(a, 0) {
		t.Errorf("inventory does not decide again: %+v", m[ip("192.0.2.1")])
	}
	if _, err := l.DecideFlowExporter(ctx, l.tenant, ip("203.0.113.1"), model.SourceIgnored, nil, nil); err != ErrNotFound {
		t.Errorf("an address nothing came from: %v", err)
	}
	// A device that somebody chose, and that is deleted, leaves nothing to file under.
	l.exec(`DELETE FROM devices WHERE id = $1`, b)
	if m = get(); m[ip("10.9.9.9")].DeviceID == b {
		t.Errorf("%+v", m[ip("10.9.9.9")])
	}
	if e := list()["10.9.9.9"]; e.State != model.SourceUnknown || e.Decided {
		t.Errorf("nothing says that its data is not stored: %+v", e)
	}
	// And inventory decides again, which it can now that only one device has the address.
	record(tally("10.9.9.9", model.SourceResolved, a, model.FlowCounts{Datagrams: 1}))
	if e := list()["10.9.9.9"]; e.State != model.SourceResolved || e.DeviceID == nil || *e.DeviceID != a {
		t.Errorf("%+v", e)
	}
}

func TestInventedSendersDoNotFillTheTable(t *testing.T) {
	l := newFlowLab(t)
	var ts []FlowTally
	for i := range maxUnknownExporters + 50 {
		ts = append(ts, FlowTally{SourceIP: netip.AddrFrom4([4]byte{100, 64, byte(i >> 8), byte(i)}), State: model.SourceUnknown,
			LastSeen: time.Now(), FlowCounts: model.FlowCounts{Refused: 1}})
	}
	for range 2 {
		if err := l.RecordFlowExporters(context.Background(), l.tenant, ts); err != nil {
			t.Fatal(err)
		}
	}
	if n := l.id(`SELECT count(*) FROM flow_exporters WHERE tenant_id = $1`, l.tenant); n != maxUnknownExporters {
		t.Errorf("%d kept", n)
	}
}

// The check that finds a missing sampling rate, or an interface nobody turned export on
// for: flow data next to what the interface counted.
func TestFlowsAgainstCounters(t *testing.T) {
	l := newFlowLab(t)
	ctx := context.Background()
	if err := l.EnsureMetricPartitions(ctx, 1); err != nil {
		t.Fatal(err)
	}
	dev := l.device("r", "192.0.2.1")
	ifID := l.id(`INSERT INTO interfaces (device_id, tenant_id, ifindex, name, speed_bps) VALUES ($1, $2, 1, 'Gi0/1', 1000000000) RETURNING id`, dev, l.tenant)
	from := time.Now().UTC().Truncate(time.Minute).Add(-10 * time.Minute)
	var rows []model.FlowRow
	for m := range 10 {
		r := model.FlowRow{Time: from.Add(time.Duration(m) * time.Minute), DeviceID: dev, InIf: 1, OutIf: 2, Src: netip.MustParseAddr("10.0.0.1"),
			Dst: netip.MustParseAddr("10.0.0.2"), Proto: 6, AppPort: 443, Bytes: 750000, Packets: 500, Flows: 1} // 100 kbit/s
		rows = append(rows, r)
		r.Egress = true // and once more, going out
		rows = append(rows, r)
		l.exec(`INSERT INTO metrics (time, tenant_id, device_id, if_id, metric, value) VALUES ($1, $2, $3, $4, $5, 200000)`,
			from.Add(time.Duration(m)*time.Minute), l.tenant, dev, ifID, model.MetricIfInBps)
	}
	l.write(rows)
	t.Cleanup(func() { l.exec(`DELETE FROM metrics WHERE tenant_id = $1`, l.tenant) })
	ans, err := l.FlowInterfaces(ctx, l.tenant, model.FlowFilter{From: from.Add(20 * time.Second), To: from.Add(10*time.Minute + 40*time.Second)}, 10)
	if err != nil || len(ans.Seen) != 2 || len(ans.Unseen) != 0 {
		t.Fatalf("%+v, %v", ans, err)
	}
	for _, i := range ans.Seen {
		switch i.IfIndex {
		case 1:
			if i.InBps != 100000 || i.OutBps != 0 || i.InCountedBps == nil || *i.InCountedBps != 200000 || i.OutCountedBps != nil || i.Name != "Gi0/1" {
				t.Errorf("%+v", i)
			}
		case 2:
			if i.OutBps != 100000 || i.InBps != 0 || i.Name != "" || i.Hostname != "r" {
				t.Errorf("%+v", i)
			}
		}
	}

	recs, err := l.ListFlowRecords(ctx, l.tenant, model.FlowFilter{From: from, To: from.Add(time.Hour), DeviceID: &dev, IfIndex: ptr[int64](1)}, 10)
	if err != nil || len(recs) != 2 {
		t.Fatalf("%+v, %v", recs, err)
	}
	if r := recs[0]; r.Bytes != 7500000 || r.Flows != 10 || !r.Time.Equal(from) || !r.LastTime.Equal(from.Add(9*time.Minute)) || r.Src.String() != "10.0.0.1" {
		t.Errorf("%+v", r)
	}
}

// A device that samples at both sides catches other packets at each. Each conversation is
// so short that it is caught once if at all, and the total still has to be the traffic
// that went through and not nearly twice that.
func TestSamplingAtBothSides(t *testing.T) {
	l := newFlowLab(t)
	dev := l.device("r", "192.0.2.1")
	at := time.Now().UTC().Truncate(time.Hour).Add(-time.Hour)
	var rows []model.FlowRow
	for i := range 2000 {
		rows = append(rows, model.FlowRow{Time: at, DeviceID: dev, InIf: 1, OutIf: 2, Egress: i%2 == 1, Proto: 6,
			Src: netip.AddrFrom4([4]byte{10, 0, byte(i >> 8), byte(i)}), Dst: netip.MustParseAddr("10.9.0.1"), SrcPort: 40000, DstPort: 443, AppPort: 443,
			Bytes: 1000, Packets: 1, Flows: 1})
	}
	l.write(rows)
	for _, d := range []*int64{&dev, nil} {
		ans, err := l.FlowBreakdown(context.Background(), l.tenant, model.FlowFilter{From: at, To: at.Add(time.Hour), DeviceID: d}, model.FlowByApplication, 5, 1, time.Time{})
		if err != nil || ans.Total.Bytes != 1000000 {
			t.Errorf("%d bytes, %v; want 1000000", ans.Total.Bytes, err)
		}
	}
}

func TestOldTrafficIsDropped(t *testing.T) {
	l := newFlowLab(t)
	ctx := context.Background()
	old := time.Date(2001, 1, 2, 0, 0, 0, 0, time.UTC)
	for _, d := range []int{0, 1} {
		l.exec(`SELECT ensure_flow_partition($1::date)`, old.AddDate(0, 0, d))
	}
	count := func() int64 {
		return l.id(`SELECT count(*) FROM pg_class WHERE relname IN ('flow_minutes_20010102', 'flow_minutes_20010103', 'flow_hours_20010102', 'flow_hours_20010103')`)
	}
	if n, err := l.DropFlowPartitionsBefore(ctx, time.Time{}, time.Time{}, FlowKeep{}); n != 0 || err != nil || count() != 4 {
		t.Fatalf("%d dropped with nothing to expire, %v", n, err)
	}
	if n, err := l.DropFlowPartitionsBefore(ctx, old.AddDate(0, 0, 2), old.AddDate(0, 0, 1).Add(5*time.Hour), FlowKeep{}); n != 3 || err != nil || count() != 1 {
		t.Fatalf("%d dropped, %d left, %v", n, count(), err)
	}
	if n, err := l.DropFlowPartitionsBefore(ctx, old.AddDate(0, 0, 9), old.AddDate(0, 0, 9), FlowKeep{}); n != 1 || err != nil || count() != 0 {
		t.Fatalf("%d dropped, %v", n, err)
	}
	err := l.WriteFlows(ctx, l.tenant, crand.Text(), []model.FlowRow{{Time: old, Src: netip.IPv6Unspecified(), Dst: netip.IPv6Unspecified()}})
	if !IsMissingPartition(err) {
		t.Errorf("a write into a day without a partition: %v", err)
	}
}

// row is a conversation of a client with a server, as a device saw it.
func row(at time.Time, dev int64, client int, bytes int64) model.FlowRow {
	return model.FlowRow{Time: at, DeviceID: dev, InIf: 1, OutIf: 2, Proto: 6, SrcPort: 40000, DstPort: 443, AppPort: 443,
		Src: netip.AddrFrom4([4]byte{10, byte(client >> 16), byte(client >> 8), byte(client)}), Dst: netip.MustParseAddr("192.0.2.200"),
		Bytes: bytes, Packets: max(bytes/1000, 1), Flows: 1}
}

func foldedRow(at time.Time, dev int64, bytes int64) model.FlowRow {
	r := row(at, dev, 0, bytes)
	r.Folded, r.Src, r.Dst, r.SrcPort, r.DstPort = true, netip.IPv6Unspecified(), netip.IPv6Unspecified(), 0, 0
	return r
}

func (l *flowLab) total(f model.FlowFilter) FlowAnswer {
	l.t.Helper()
	ans, err := l.FlowBreakdown(context.Background(), l.tenant, f, model.FlowByApplication, 10, 1, time.Time{})
	if err != nil {
		l.t.Fatal(err)
	}
	return ans
}

// What was added together because it was small says nothing about which conversations it
// was. Two sites that have none in common must not be taken for one, and two routers on one
// path not for two.
func TestWhatWasAddedTogetherIsSharedOut(t *testing.T) {
	l := newFlowLab(t)
	a, b, c := l.device("a", "192.0.2.1"), l.device("b", "192.0.2.2"), l.device("c", "192.0.2.3")
	apart := time.Now().UTC().Truncate(time.Hour).Add(-3 * time.Hour)
	path := apart.Add(time.Hour)
	rows := []model.FlowRow{
		// Two sites: 5 MB kept and 7 MB added together at each.
		row(apart, a, 1, 5e6), foldedRow(apart, a, 7e6), row(apart, b, 2, 5e6), foldedRow(apart, b, 7e6),
	}
	// One path: b and c see the same, and each is the one that saw most of half of it.
	for i := range 10 {
		more := int64(i % 2)
		rows = append(rows, row(path, b, i, 1e6+more), row(path, c, i, 1e6+1-more))
	}
	rows = append(rows, foldedRow(path, b, 4e6), foldedRow(path, c, 4e6))
	l.write(rows)
	check := func(when string) {
		t.Helper()
		for name, w := range map[string]struct {
			at           time.Time
			want, folded int64
		}{"two sites": {apart, 24e6, 14e6}, "one path": {path, 14e6 + 12, 4e6 + 2}} { // to the nearest byte at each
			ans := l.total(model.FlowFilter{From: w.at, To: w.at.Add(time.Hour)})
			if ans.Total.Bytes != w.want || ans.Folded.Bytes != w.folded {
				t.Errorf("%s, %s: %d bytes with %d added together, want %d with %d", name, when, ans.Total.Bytes, ans.Folded.Bytes, w.want, w.folded)
			}
		}
	}
	check("by the minute")
	l.sum(1)
	if n := l.id(`SELECT sum(estate_bytes)::bigint FROM flow_hours WHERE tenant_id = $1`, l.tenant); n != 38e6+12 {
		t.Errorf("%d bytes by the hour, want %d", n, int64(38e6+12))
	}
}

// Of two routers on one path, one looks at every packet and the other at one in a hundred.
// What the second caught of a short conversation stands for a hundred others, and those are
// there already.
func TestABetterWitnessIsPreferred(t *testing.T) {
	l := newFlowLab(t)
	all, some := l.device("all", "192.0.2.1"), l.device("some", "192.0.2.2")
	l.rates[some] = 100
	at := time.Now().UTC().Truncate(time.Hour).Add(-time.Hour)
	var rows []model.FlowRow
	for i := range 2000 {
		rows = append(rows, row(at, all, i, 1000))
		if i%100 == 0 {
			rows = append(rows, row(at, some, i, 100000))
		}
	}
	l.write(rows)
	for _, unit := range []string{"minutes", "hours"} {
		if top := l.hour(unit, at, model.FlowFilter{}, model.FlowByProtocol); len(top) != 1 || top[0].Bytes != 2e6 {
			t.Errorf("by %s: %+v, want 2000000 bytes", unit, top)
		}
	}
}

// hour asks about one hour, from the minutes or from the table of hours.
func (l *flowLab) hour(unit string, at time.Time, f model.FlowFilter, by model.FlowDimension) []FlowTop {
	l.t.Helper()
	f.From, f.To = at, at.Add(time.Hour)
	detail := time.Time{}
	if unit == "hours" {
		l.sum(100)
		detail = time.Now()
	}
	ans, err := l.FlowBreakdown(context.Background(), l.tenant, f, by, 5, 1, detail)
	if err != nil {
		l.t.Fatal(err)
	}
	return ans.Top
}

// A device that samples does know better if it saw all of a conversation of which the other
// one saw a minute, or if the other one samples too and does not say so.
func TestAWitnessThatCameLate(t *testing.T) {
	l := newFlowLab(t)
	late, some := l.device("late", "192.0.2.1"), l.device("some", "192.0.2.2")
	l.rates[some] = 200
	at := time.Now().UTC().Truncate(time.Hour).Add(-time.Hour)
	rows := []model.FlowRow{row(at.Add(59*time.Minute), late, 1, 48e6)}
	for m := range 60 {
		rows = append(rows, row(at.Add(time.Duration(m)*time.Minute), some, 1, 50e6))
	}
	// Here it caught four packets, which can be chance, and here not quite twice as much.
	rows = append(rows, row(at, late, 2, 1e5), row(at, some, 2, 8e5), row(at, late, 3, 30e6), row(at, some, 3, 59e6))
	l.write(rows)
	for _, unit := range []string{"minutes", "hours"} {
		if got, want := fmt.Sprint(l.hour(unit, at, model.FlowFilter{}, model.FlowBySource)), "[{10.0.0.1 3000000000 3000000 60} {10.0.0.3 30000000 30000 1} {10.0.0.2 100000 100 1}]"; got != want {
			t.Errorf("by %s: %s, want %s", unit, got, want)
		}
	}
}

// Behind a sampling core there is a firewall, and all traffic passes the core on the way to
// it and on the way back. That is not twice as much traffic.
func TestACoreThatIsCrossedTwice(t *testing.T) {
	l := newFlowLab(t)
	core, firewall := l.device("core", "192.0.2.1"), l.device("firewall", "192.0.2.2")
	l.rates[core] = 100
	at := time.Now().UTC().Truncate(time.Hour).Add(-time.Hour)
	var rows []model.FlowRow
	for i := range 50 {
		in, out := row(at, core, i, 52e6), row(at, core, i, 51e6)
		out.InIf, out.OutIf = 2, 3
		rows = append(rows, row(at, firewall, i, 50e6), in, out)
	}
	l.write(rows)
	for _, unit := range []string{"minutes", "hours"} {
		if top := l.hour(unit, at, model.FlowFilter{}, model.FlowByProtocol); len(top) != 1 || top[0].Bytes != 2500e6 {
			t.Errorf("by %s: %+v, want 2500000000 bytes", unit, top)
		}
	}
}

// Whatever becomes of an exporter, and whatever it says later, the figures of an hour stay
// what they were. A device that sampled in one hour and does not in the next is believed in
// each for what it did then, however long a time somebody asks about.
func TestARateIsThatOfTheHour(t *testing.T) {
	l := newFlowLab(t)
	changed, some := l.device("changed", "192.0.2.1"), l.device("some", "192.0.2.2")
	at := time.Now().UTC().Truncate(time.Hour).Add(-time.Hour)
	l.rates[some] = 100
	l.rates[changed] = 500
	l.write([]model.FlowRow{row(at.Add(-2*time.Hour), changed, 5000, 500000), row(at.Add(-2*time.Hour), some, 5000, 100000)})
	l.rates[changed] = 1
	var rows []model.FlowRow
	for i := range 2000 {
		if rows = append(rows, row(at, changed, i, 1000)); i%100 == 0 {
			rows = append(rows, row(at, some, i, 100000))
		}
	}
	l.write(rows)
	for range 2 {
		for window, want := range map[time.Duration]int64{time.Hour: 2e6, 3 * time.Hour: 2.1e6, 24 * time.Hour: 2.1e6, 700 * time.Hour: 2.1e6} {
			to := at.Add(time.Hour)
			if ans := l.total(model.FlowFilter{From: to.Add(-window), To: to}); ans.Total.Bytes != want {
				t.Errorf("%s: %d bytes, want %d", window, ans.Total.Bytes, want)
			}
		}
		l.sum(100)
	}
}

// Pings and the like are all small, so that none keeps a row of its own to compare. They
// are shared out as everything else of the device is.
func TestAProtocolOfSmallConversations(t *testing.T) {
	l := newFlowLab(t)
	at := time.Now().UTC().Truncate(time.Hour).Add(-time.Hour)
	var rows []model.FlowRow
	for d := range 3 {
		dev := l.device(fmt.Sprint("r", d), fmt.Sprint("192.0.2.", d+1))
		for i := range 9 {
			r := row(at, dev, i, 2e6)
			if i%3 == d {
				r.Bytes++
			}
			rows = append(rows, r)
		}
		ping := foldedRow(at, dev, 6e5)
		ping.Proto, ping.AppPort = 1, 0
		rows = append(rows, ping)
	}
	l.write(rows)
	for _, unit := range []string{"minutes", "hours"} {
		for _, proto := range []*int{nil, ptr(1)} {
			top := l.hour(unit, at, model.FlowFilter{Proto: proto}, model.FlowByProtocol)
			if i := slices.IndexFunc(top, func(l FlowTop) bool { return l.Key == "1" }); i < 0 || top[i].Bytes < 599999 || top[i].Bytes > 600001 {
				t.Errorf("by %s, protocol %v: %+v, want 600000 bytes of protocol 1", unit, proto, top)
			}
		}
	}
}

// A device with a broken counter shows nonsense about itself. It must not stop everybody's
// data from being stored, added up or read.
func TestABrokenCounterHarmsNobodyElse(t *testing.T) {
	l := newFlowLab(t)
	broken, other, fine := l.device("broken", "192.0.2.1"), l.device("other", "192.0.2.2"), l.device("fine", "192.0.2.3")
	at := time.Now().UTC().Truncate(time.Hour).Add(-time.Hour)
	const most = 1<<63 - 1
	for i := range 3 {
		l.write([]model.FlowRow{row(at, broken, i, most), row(at, broken, 100+i, most), row(at, other, 200+i, most), row(at, fine, 300+i, 1000)})
	}
	for range 2 {
		if ans := l.total(model.FlowFilter{From: at, To: at.Add(time.Hour)}); ans.Total.Bytes != most {
			t.Errorf("%d bytes", ans.Total.Bytes)
		}
		if ans := l.total(model.FlowFilter{From: at, To: at.Add(time.Hour), DeviceID: &fine}); ans.Total.Bytes != 3000 {
			t.Errorf("%d bytes of the device that is right, want 3000", ans.Total.Bytes)
		}
		if _, err := l.ListFlowRecords(context.Background(), l.tenant, model.FlowFilter{From: at, To: at.Add(time.Hour)}, 10); err != nil {
			t.Error(err)
		}
		l.sum(1)
	}
}

// The answer to a commit can be lost on the way. The batch is written again, and counts
// once.
func TestABatchThatIsWrittenTwice(t *testing.T) {
	l := newFlowLab(t)
	dev := l.device("r", "192.0.2.1")
	at := time.Now().UTC().Truncate(time.Hour).Add(-time.Hour)
	id := crand.Text()
	for range 2 {
		if err := l.WriteFlows(context.Background(), l.tenant, id, []model.FlowRow{row(at, dev, 1, 1000)}); err != nil {
			t.Fatal(err)
		}
	}
	if ans := l.total(model.FlowFilter{From: at, To: at.Add(time.Hour)}); ans.Total.Bytes != 1000 {
		t.Errorf("%d bytes, want 1000", ans.Total.Bytes)
	}
}

// Late data has an hour added up again. Its minutes must not go before that has happened,
// even if collection has been turned off in between.
func TestMinutesAreAddedUpBeforeTheyAreDropped(t *testing.T) {
	l := newFlowLab(t)
	ctx := context.Background()
	dev := l.device("r", "192.0.2.1")
	day := time.Date(2003, 5, 6, 0, 0, 0, 0, time.UTC)
	l.exec(`SELECT ensure_flow_partition($1::date)`, day)
	t.Cleanup(func() { l.exec(`DROP TABLE IF EXISTS flow_minutes_20030506, flow_hours_20030506`) })
	at := day.Add(9 * time.Hour)
	l.write([]model.FlowRow{row(at, dev, 1, 1000)})
	l.sum(10)
	l.write([]model.FlowRow{row(at, dev, 2, 500)})
	if _, err := l.DropFlowPartitionsBefore(ctx, day.AddDate(0, 0, 2), day, FlowKeep{PerDevice: 10, Rest: time.Hour}); err != nil {
		t.Fatal(err)
	}
	if n := l.id(`SELECT count(*) FROM pg_class WHERE relname = 'flow_minutes_20030506'`); n != 0 {
		t.Fatal("the minutes are still there")
	}
	// From when on there are minutes is known by looking, and only matters if there is
	// something older.
	if from, err := l.FlowMinutesFrom(ctx, l.tenant); err != nil || from.IsZero() || from.Before(day.AddDate(0, 0, 1)) || from != from.Truncate(24*time.Hour) || from.After(time.Now()) {
		t.Errorf("minutes from %s on, %v", from, err)
	}
	if from, err := l.FlowMinutesFrom(ctx, l.tenant+1000000); err != nil || !from.IsZero() {
		t.Errorf("minutes from %s on for somebody with nothing older, %v", from, err)
	}
	ans, err := l.FlowBreakdown(ctx, l.tenant, model.FlowFilter{From: day, To: day.AddDate(0, 0, 1)}, model.FlowByApplication, 5, 1, time.Now())
	if err != nil || ans.Total.Bytes != 1500 {
		t.Errorf("%d bytes left, %v; want 1500", ans.Total.Bytes, err)
	}
}

// With an address or a port to look for, traffic that was added together can neither be
// counted nor ruled out. How much that is has to be said.
func TestTrafficThatAFilterCannotBeHeldAgainst(t *testing.T) {
	l := newFlowLab(t)
	dev := l.device("r", "192.0.2.1")
	at := time.Now().UTC().Truncate(time.Hour).Add(-time.Hour)
	unnamed := func(r model.FlowRow, port uint16) model.FlowRow {
		r.AppPort = port
		if !r.Folded {
			r.DstPort = port
		}
		return r
	}
	l.write([]model.FlowRow{row(at, dev, 1, 1000), foldedRow(at, dev, 400), unnamed(row(at, dev, 2, 100), 8006), unnamed(foldedRow(at, dev, 30), 0)})
	host := netip.MustParsePrefix("10.0.0.0/8")
	filters := map[string]struct {
		f               model.FlowFilter
		total, unplaced int64
	}{
		"nothing":              {model.FlowFilter{}, 1530, 0},
		"an address":           {model.FlowFilter{Src: &host}, 1100, 430},
		"a port with a name":   {model.FlowFilter{Port: ptr(443), Proto: ptr(6)}, 1400, 0},
		"one without":          {model.FlowFilter{Port: ptr(8006), Proto: ptr(6)}, 100, 30},
		"an address and 443":   {model.FlowFilter{Src: &host, Port: ptr(443), Proto: ptr(6)}, 1000, 400},
		"an address and 8006":  {model.FlowFilter{Src: &host, Port: ptr(8006)}, 100, 30},
		"another protocol":     {model.FlowFilter{Src: &host, Proto: ptr(17)}, 0, 0},
		"one side of a device": {model.FlowFilter{Src: &host, DeviceID: &dev, IfIndex: ptr[int64](2), Side: "in"}, 0, 0},
	}
	for _, unit := range []string{"minutes", "hours"} {
		for name, c := range filters {
			c.f.From, c.f.To = at, at.Add(time.Hour)
			detail := time.Time{}
			if unit == "hours" {
				detail = time.Now()
			}
			ans, err := l.FlowBreakdown(context.Background(), l.tenant, c.f, model.FlowByApplication, 5, 1, detail)
			if err != nil || ans.Total.Bytes != c.total || ans.Unplaced.Bytes != c.unplaced {
				t.Errorf("%s, by %s: %d bytes and %d that could be, want %d and %d (%v)", name, unit, ans.Total.Bytes, ans.Unplaced.Bytes, c.total, c.unplaced, err)
			}
		}
		l.sum(100)
	}
}

// A device that began to export an hour ago is compared over that hour, whatever window
// somebody looks at. And an interface without flow data is named.
func TestTheComparisonIsOverTheSameTime(t *testing.T) {
	l := newFlowLab(t)
	ctx := context.Background()
	if err := l.EnsureMetricPartitions(ctx, 1); err != nil {
		t.Fatal(err)
	}
	l.exec(`SELECT ensure_metrics_partition(($1::timestamptz - interval '1 day')::date)`, time.Now())
	t.Cleanup(func() { l.exec(`DELETE FROM metrics WHERE tenant_id = $1`, l.tenant) })
	dev := l.device("r", "192.0.2.1")
	port := func(i int, name string) int64 {
		return l.id(`INSERT INTO interfaces (device_id, tenant_id, ifindex, name) VALUES ($1, $2, $3::int, $4) RETURNING id`, dev, l.tenant, i, name)
	}
	ports := []int64{port(1, "Gi0/1"), port(2, "Gi0/2"), port(3, "Gi0/3"), port(4, "Gi0/4")}
	now := time.Now().UTC().Truncate(time.Minute)
	var rows []model.FlowRow
	for m := range 60 {
		rows = append(rows, row(now.Add(-time.Duration(60-m)*time.Minute), dev, 1, 600e6)) // 80 Mbit/s
	}
	l.write(rows)
	for i, bps := range []float64{80e6, 80e6, 900e6, 2000} {
		l.exec(`INSERT INTO metrics (time, tenant_id, device_id, if_id, metric, value)
			SELECT $1::timestamptz - g * interval '1 minute', $2, $3, $4, $5, $6 FROM generate_series(1, 90) g`,
			now, l.tenant, dev, ports[i], map[bool]string{true: model.MetricIfInBps, false: model.MetricIfOutBps}[i != 1], bps)
	}
	for _, window := range []time.Duration{15 * time.Minute, time.Hour, 6 * time.Hour, 24 * time.Hour} {
		ans, err := l.FlowInterfaces(ctx, l.tenant, model.FlowFilter{From: now.Add(-window), To: now}, 10)
		if err != nil || len(ans.Seen) != 2 {
			t.Fatalf("%s: %+v, %v", window, ans, err)
		}
		for _, i := range ans.Seen {
			flows, counted := i.InBps, i.InCountedBps
			if i.IfIndex == 2 {
				flows, counted = i.OutBps, i.OutCountedBps
			}
			if counted == nil || *counted < 79e6 || *counted > 81e6 || flows < 79e6 || flows > 81e6 || i.ComparedSec <= 0 || i.ComparedSec > 3600 {
				t.Errorf("%s: %+v (%v counted)", window, i, deref(counted))
			}
		}
		if len(ans.Unseen) != 1 || ans.Unseen[0].Name != "Gi0/3" || deref(ans.Unseen[0].InCountedBps) != 900e6 {
			t.Errorf("%s: without flow data: %+v", window, ans.Unseen)
		}
	}
}

// The only sample of an interface can be in the part of the window that is left out for not
// being whole. What flow data says is shown all the same.
func TestPollingThatHasOnlyBegun(t *testing.T) {
	from := time.Unix(1_800_000_000, 0)
	bucket := func(n int64) int64 { return from.Unix()/int64(flowBucket.Seconds()) + n }
	flows := map[int64][2]float64{bucket(0): {600e6, 0}, bucket(1): {600e6, 0}}
	heard := map[int64]bool{bucket(0): true, bucket(1): true}
	var i FlowInterface
	i.compare(flows, map[int64][2]float64{bucket(2): {5e6, 0}}, heard, from, from.Add(25*time.Minute))
	if i.InBps != 8e6 || i.InCountedBps != nil || i.ComparedSec != 1200 {
		t.Errorf("%+v", i)
	}
}

// Every reader is asked about one tenant while another has the same addresses.
func TestTrafficOfAnotherTenant(t *testing.T) {
	mine, other := newFlowLab(t), newFlowLab(t)
	ctx := context.Background()
	at := time.Now().UTC().Truncate(time.Hour).Add(-time.Hour)
	theirs := other.device("secret-router", "192.0.2.1")
	other.id(`INSERT INTO interfaces (device_id, tenant_id, ifindex, name) VALUES ($1, $2, 1, 'secret') RETURNING id`, theirs, other.tenant)
	other.write([]model.FlowRow{row(at, theirs, 1, 1e6), foldedRow(at, theirs, 1e6)})
	if err := other.RecordFlowExporters(ctx, other.tenant, []FlowTally{{SourceIP: netip.MustParseAddr("192.0.2.1"), State: model.SourceResolved,
		DeviceID: theirs, LastSeen: time.Now(), Described: []byte(`[]`), Sampling: 10, SamplingSeen: true}}); err != nil {
		t.Fatal(err)
	}
	ask := func(l *flowLab, tenant int64) (seen []string) {
		t.Helper()
		add := func(what string, n int, err error) {
			if err != nil {
				t.Fatalf("%s: %v", what, err)
			}
			if n > 0 {
				seen = append(seen, what)
			}
		}
		for _, device := range []*int64{nil, &theirs} {
			f := model.FlowFilter{From: at, To: at.Add(time.Hour), DeviceID: device}
			net := netip.MustParsePrefix("10.0.0.0/8")
			g := f
			g.Src = &net
			for _, detail := range []time.Time{{}, time.Now()} {
				ans, err := l.FlowBreakdown(ctx, tenant, f, model.FlowByHost, 10, 5, detail)
				add("breakdown", int(ans.Total.Bytes)+len(ans.Top)+len(ans.Points), err)
				ans, err = l.FlowBreakdown(ctx, tenant, g, model.FlowByHost, 10, 5, detail)
				add("unplaced", int(ans.Unplaced.Bytes), err)
			}
			recs, err := l.ListFlowRecords(ctx, tenant, f, 10)
			add("records", len(recs), err)
			ifs, err := l.FlowInterfaces(ctx, tenant, f, 10)
			add("interfaces", len(ifs.Seen)+len(ifs.Unseen), err)
		}
		es, err := l.ListFlowExporters(ctx, tenant, at)
		add("exporters", len(es), err)
		names, err := l.NameAddresses(ctx, tenant, []netip.Addr{netip.MustParseAddr("192.0.2.1")})
		add("addresses", len(names), err)
		devs, err := l.NameFlowDevices(ctx, tenant, []int64{theirs})
		add("devices", len(devs.Devices)+len(devs.Interfaces), err)
		senders, err := l.FlowSenders(ctx, tenant)
		add("senders", len(senders), err)
		described, err := l.FlowDescriptions(ctx, tenant, at)
		add("descriptions", len(described), err)
		all, _, err := l.CountFlowExporters(ctx, tenant, at)
		add("count", all, err)
		return seen
	}
	for _, unit := range []string{"minutes", "hours"} {
		if seen := ask(mine, mine.tenant); len(seen) > 0 {
			t.Errorf("by %s, of another tenant: %v", unit, seen)
		}
		// And the questions are ones that have an answer.
		if seen := ask(other, other.tenant); len(seen) < 16 {
			t.Errorf("by %s: only %v", unit, seen)
		}
		other.sum(10)
	}
	if _, err := mine.DecideFlowExporter(ctx, mine.tenant, netip.MustParseAddr("192.0.2.1"), model.SourceIgnored, nil, nil); err != ErrNotFound {
		t.Errorf("deciding about it: %v", err)
	}
}

// Questions about traffic take turns, so that they do not take every connection.
func TestQuestionsTakeTurns(t *testing.T) {
	l := newFlowLab(t)
	for range flowReaders {
		l.flowReading <- struct{}{}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := l.ListFlowRecords(ctx, l.tenant, model.FlowFilter{From: time.Now().Add(-time.Hour), To: time.Now()}, 1); err != ErrFlowBusy {
		t.Errorf("%v", err)
	}
	<-l.flowReading
	if _, err := l.ListFlowRecords(context.Background(), l.tenant, model.FlowFilter{From: time.Now().Add(-time.Hour), To: time.Now()}, 1); err != nil {
		t.Error(err)
	}
}
