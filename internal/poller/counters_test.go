package poller

import (
	"testing"
	"time"
)

func TestCounterRate(t *testing.T) {
	c := newCounterCache()
	t0 := time.Now()

	const gigabit = 125_000_000.0 // octets per second

	// First reading establishes a baseline; no rate is available yet.
	if _, ok := c.rate(time.Hour, 1, "if.in_octets", 1000, t0, true, gigabit); ok {
		t.Fatal("first reading should not yield a rate")
	}

	// 1,000,000 octets over 10 seconds = 100,000 octets/sec.
	got, ok := c.rate(time.Hour, 1, "if.in_octets", 1_001_000, t0.Add(10*time.Second), true, gigabit)
	if !ok {
		t.Fatal("second reading should yield a rate")
	}
	if got != 100_000 {
		t.Fatalf("rate = %v, want 100000", got)
	}
}

func TestCounterResetIsDiscarded(t *testing.T) {
	c := newCounterCache()
	t0 := time.Now()

	c.rate(time.Hour, 1, "if.in_octets", 5_000_000, t0, true, 125_000_000)
	// A device reload resets the counter. Reporting a rate here would produce a
	// spike that trips every threshold rule on the box.
	if _, ok := c.rate(time.Hour, 1, "if.in_octets", 1000, t0.Add(10*time.Second), true, 125_000_000); ok {
		t.Fatal("a 64-bit counter going backwards must be treated as a reset, not a wrap")
	}
}

func TestCounter32Wrap(t *testing.T) {
	c := newCounterCache()
	t0 := time.Now()
	const maxUint32 = uint64(^uint32(0))

	// Counter near the 32-bit ceiling, then wraps past zero by 1000.
	c.rate(time.Hour, 2, "if.in_octets", maxUint32-500, t0, false, 125_000_000)
	got, ok := c.rate(time.Hour, 2, "if.in_octets", 499, t0.Add(10*time.Second), false, 125_000_000)
	if !ok {
		t.Fatal("a plausible 32-bit wrap should produce a rate")
	}
	// delta = 500 + 499 + 1 = 1000 over 10s.
	if got != 100 {
		t.Fatalf("wrapped rate = %v, want 100", got)
	}
}

func TestImplausibleWrapRejected(t *testing.T) {
	c := newCounterCache()
	t0 := time.Now()

	// A decrease from a low value on a 1 Gbps port cannot be a 32-bit wrap: it
	// would imply ~3.4 Gbps of traffic.
	c.rate(time.Hour, 3, "if.in_octets", 1_000_000, t0, false, 125_000_000)
	if _, ok := c.rate(time.Hour, 3, "if.in_octets", 10, t0.Add(10*time.Second), false, 125_000_000); ok {
		t.Fatal("implausible wrap should be rejected as a counter reset")
	}
}

func TestTooSoonYieldsNoRate(t *testing.T) {
	c := newCounterCache()
	t0 := time.Now()
	c.rate(time.Hour, 4, "if.in_octets", 100, t0, true, 125_000_000)
	if _, ok := c.rate(time.Hour, 4, "if.in_octets", 200, t0.Add(100*time.Millisecond), true, 125_000_000); ok {
		t.Fatal("sub-second gaps should not produce a rate")
	}
}

// A rate above line speed is an agent error, not traffic.
func TestRateAboveLineSpeedRejected(t *testing.T) {
	c := newCounterCache()
	t0 := time.Now()
	const gigabit = 125_000_000.0

	c.rate(time.Hour, 9, "if.in_octets", 0, t0, true, gigabit)
	// 10 Gbps worth of octets reported on a 1 Gbps port.
	if _, ok := c.rate(time.Hour, 9, "if.in_octets", 12_500_000_000, t0.Add(10*time.Second), true, gigabit); ok {
		t.Fatal("a rate far above line speed should be rejected")
	}
}

func TestForget(t *testing.T) {
	c := newCounterCache()
	t0 := time.Now()
	c.rate(time.Hour, 5, "if.in_octets", 100, t0, true, 0)
	c.rate(time.Hour, 5, "if.out_octets", 100, t0, true, 0)
	if c.size() != 2 {
		t.Fatalf("size = %d, want 2", c.size())
	}
	c.forget(5)
	if c.size() != 0 {
		t.Fatalf("size after forget = %d, want 0", c.size())
	}
}

func TestAnOldReadingIsNoRate(t *testing.T) {
	c := newCounterCache()
	t0 := time.Now()
	c.rate(15*time.Minute, 1, "if.in_octets", 1000, t0, true, 0)
	if r, ok := c.rate(15*time.Minute, 1, "if.in_octets", 5000, t0.Add(30*24*time.Hour), true, 0); ok {
		t.Fatalf("a reading of a month ago gives a rate of %v", r)
	}
	if _, ok := c.rate(15*time.Minute, 1, "if.in_octets", 6000, t0.Add(30*24*time.Hour+time.Minute), true, 0); !ok {
		t.Fatal("the reading after it gives none")
	}
	c.prune(t0.Add(31 * 24 * time.Hour))
	if n := c.size(); n != 0 {
		t.Fatalf("%d old readings are kept", n)
	}
}
