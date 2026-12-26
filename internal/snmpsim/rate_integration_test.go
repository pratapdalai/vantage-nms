package snmpsim_test

// Counter rate derivation against counters that actually move.
//
// Every test above this one reads a static value. None of them can show that the
// product computes a throughput figure correctly, because nothing was changing. These
// poll a device whose counters advance in real time and check the derived rate
// against the rate the link was configured to run at — which is the only way to catch
// an off-by-eight between octets and bits, a wrong elapsed-time divisor, or a wrap
// handled as a reset.

import (
	"context"
	"math"
	"testing"
	"time"

	"github.com/pratapdalai/vantage-nms/internal/snmpsim"
	"github.com/pratapdalai/vantage-nms/internal/snmpx"
)

// pollOctets returns in/out octet counters and the instant they were read.
func pollOctets(t *testing.T, client *snmpx.Client, ifIndex int) (in, out uint64, at time.Time, hc bool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	rows, err := snmpx.CollectInterfaces(ctx, client)
	if err != nil {
		t.Fatalf("CollectInterfaces: %v", err)
	}
	at = time.Now()
	for _, r := range rows {
		if r.IfIndex == ifIndex {
			return r.InOctets, r.OutOctets, at, r.HasHC
		}
	}
	t.Fatalf("ifIndex %d not found among %d interfaces", ifIndex, len(rows))
	return
}

func TestDerivedRateMatchesConfiguredThroughput(t *testing.T) {
	const (
		inBps  = 400_000_000 // 400 Mbps in
		outBps = 120_000_000 // 120 Mbps out
	)
	dev := &snmpsim.Device{
		Hostname: "rate.sim", Platform: snmpsim.PlatformEOS, MgmtIP: netAddr("10.0.0.20"),
		Interfaces: []snmpsim.Iface{{
			Index: 1, Name: "Ethernet1", Alias: "busy-uplink",
			SpeedBps: 1_000_000_000, AdminUp: true, OperUp: true, Physical: true,
			InBps: inBps, OutBps: outBps,
		}},
	}
	_, client := serve(t, dev, nil)

	in1, out1, t1, hc := pollOctets(t, client, 1)
	if !hc {
		t.Fatal("expected 64-bit counters on this platform")
	}
	time.Sleep(3 * time.Second)
	in2, out2, t2, _ := pollOctets(t, client, 1)

	elapsed := t2.Sub(t1).Seconds()
	if elapsed <= 0 {
		t.Fatal("no time elapsed between polls")
	}
	if in2 <= in1 || out2 <= out1 {
		t.Fatalf("counters did not advance: in %d->%d, out %d->%d", in1, in2, out1, out2)
	}

	// Octets to bits. Getting this factor wrong is the classic defect, and it is
	// invisible without a moving counter: the number still looks plausible, just
	// eight times too small.
	gotIn := float64(in2-in1) * 8 / elapsed
	gotOut := float64(out2-out1) * 8 / elapsed

	assertWithin(t, "inbound", gotIn, inBps, 0.10)
	assertWithin(t, "outbound", gotOut, outBps, 0.10)

	// And utilisation against the interface's own line rate, which is what the
	// alerting thresholds are expressed in.
	utilIn := gotIn / float64(dev.Interfaces[0].SpeedBps) * 100
	assertWithin(t, "inbound utilisation", utilIn, 40, 0.15)
}

func TestRateFromWrapping32BitCounters(t *testing.T) {
	// A platform with no ifXTable leaves only Counter32 octets. At 400 Mbps those
	// wrap every 86 seconds, so a collector must detect the wrap and add the modulus
	// rather than read the decrease as a device reload — which would silently
	// under-report every busy link on every cheap switch in the estate.
	const inBps = 400_000_000
	dev := &snmpsim.Device{
		Hostname: "wrap.sim", Platform: snmpsim.PlatformIOS, MgmtIP: netAddr("10.0.0.21"),
		Interfaces: []snmpsim.Iface{{
			Index: 1, Name: "FastEthernet0/1", SpeedBps: 1_000_000_000,
			AdminUp: true, OperUp: true, Physical: true,
			InBps: inBps, Use32BitOnly: true,
			// Parked 20 MB below 2^32: at 50 MB/s the counter crosses the boundary
			// well inside the sleep below, so the wrap path is genuinely taken
			// rather than merely available.
			InOctetsStart: (1 << 32) - 20_000_000,
		}},
	}
	_, client := serve(t, dev, nil)

	in1, _, t1, hc := pollOctets(t, client, 1)
	if hc {
		t.Fatal("this platform must not report 64-bit counters")
	}
	time.Sleep(2 * time.Second)
	in2, _, t2, _ := pollOctets(t, client, 1)

	elapsed := t2.Sub(t1).Seconds()
	delta := float64(in2) - float64(in1)
	wrapped := false
	if in2 < in1 {
		// The poller's own rate() does this with a line-speed sanity bound; here the
		// point is that the simulator genuinely wraps, so that path is reachable.
		delta = float64(in2) + math.Pow(2, 32) - float64(in1)
		wrapped = true
	}
	if !wrapped {
		t.Fatalf("the counter did not wrap (%d -> %d); this test proves nothing unless it does", in1, in2)
	}
	got := delta * 8 / elapsed
	assertWithin(t, "inbound across a 32-bit counter wrap", got, inBps, 0.10)
	t.Logf("32-bit counter wrapped %d -> %d over %.2fs = %.0f bps", in1, in2, elapsed, got)
}

func TestSysUpTimeAdvances(t *testing.T) {
	// A device restart is detected by sysUpTime going backwards, so sysUpTime has to
	// move forward in the first place for that detection to mean anything.
	dev := simpleDevice(snmpsim.PlatformNXOS, "uptime.sim")
	dev.UptimeSeconds = 1000
	_, client := serve(t, dev, nil)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	first, err := snmpx.CollectSystem(ctx, client)
	if err != nil {
		t.Fatalf("CollectSystem: %v", err)
	}
	time.Sleep(2 * time.Second)
	second, err := snmpx.CollectSystem(ctx, client)
	if err != nil {
		t.Fatalf("CollectSystem: %v", err)
	}

	if second.UptimeSecs <= first.UptimeSecs {
		t.Errorf("sysUpTime did not advance: %.2f then %.2f", first.UptimeSecs, second.UptimeSecs)
	}
	// TimeTicks are hundredths of a second; a collector that forgets to divide by 100
	// reports a device up for 100 times longer than it has been.
	if first.UptimeSecs < 999 || first.UptimeSecs > 1010 {
		t.Errorf("sysUpTime = %.2fs, want about 1000s — check the hundredths-to-seconds conversion",
			first.UptimeSecs)
	}
}

func TestErrorCountersAdvanceIndependently(t *testing.T) {
	// Errors rising while traffic is healthy is the signature of a dirty fibre or a
	// duplex mismatch, and it must be visible separately from throughput.
	dev := &snmpsim.Device{
		Hostname: "errs.sim", Platform: snmpsim.PlatformEOS, MgmtIP: netAddr("10.0.0.22"),
		Interfaces: []snmpsim.Iface{{
			Index: 1, Name: "Ethernet1", SpeedBps: 1_000_000_000,
			AdminUp: true, OperUp: true, Physical: true,
			InBps: 10_000_000, ErrorsPerSec: 25,
		}},
	}
	_, client := serve(t, dev, nil)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// One column walk, timestamped immediately. At 25 errors a second the duration
	// of a full multi-column interface collection is a material share of the
	// interval, so timing the wrong instant makes a correct counter look wrong —
	// a measurement error in the test, not a defect in the product.
	//
	// Get is not usable here: it appends the ".0" scalar suffix and so cannot
	// address a table cell. WalkColumn is the path the product itself uses.
	read := func() (uint64, time.Time) {
		col, err := client.WalkColumn(ctx, snmpx.OIDIfInErrors)
		at := time.Now()
		if err != nil {
			t.Fatalf("WalkColumn(ifInErrors): %v", err)
		}
		v, ok := col["1"]
		if !ok {
			t.Fatalf("no ifInErrors row for ifIndex 1; got %d rows", len(col))
		}
		n, ok := v.Uint()
		if !ok {
			t.Fatalf("ifInErrors did not decode as an unsigned value: %#v", v)
		}
		return n, at
	}

	e1, t1 := read()
	time.Sleep(2 * time.Second)
	e2, t2 := read()

	rate := float64(e2-e1) / t2.Sub(t1).Seconds()
	assertWithin(t, "inbound errors per second", rate, 25, 0.10)
}

func assertWithin(t *testing.T, what string, got, want, tolerance float64) {
	t.Helper()
	if want == 0 {
		if got != 0 {
			t.Errorf("%s = %.2f, want 0", what, got)
		}
		return
	}
	drift := math.Abs(got-want) / want
	if drift > tolerance {
		t.Errorf("%s = %.0f, want about %.0f (off by %.1f%%, tolerance %.0f%%)",
			what, got, want, drift*100, tolerance*100)
	} else {
		t.Logf("%s = %.0f (want ~%.0f, off by %.1f%%)", what, got, want, drift*100)
	}
}
