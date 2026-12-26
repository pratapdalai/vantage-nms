package ingest

import (
	"net/netip"
	"testing"
	"time"

	"github.com/pratapdalai/vantage-nms/internal/config"
)

// newLimiter builds a pipeline with no store. Only the rate limiter is exercised
// here, and it touches neither the database nor the queue; everything that does is
// covered end to end by scripts/verify-events.sh against a real PostgreSQL and a real
// UDP socket.
func newLimiter(rate, burst float64, maxSources int) *Pipeline {
	return &Pipeline{
		cfg: config.IngestConfig{
			PerSourceRate:     rate,
			PerSourceBurst:    burst,
			MaxTrackedSources: maxSources,
		},
		buckets: map[netip.Addr]*bucket{},
	}
}

func addr(s string) netip.Addr { return netip.MustParseAddr(s) }

func TestBurstIsAllowedThenRefused(t *testing.T) {
	p := newLimiter(10, 5, 100)
	ip := addr("192.0.2.10")
	now := time.Now()

	// The burst allowance is spent first, at one token per event.
	for i := 0; i < 5; i++ {
		if !p.allow(ip, now) {
			t.Fatalf("event %d of the burst was refused", i+1)
		}
	}
	if p.allow(ip, now) {
		t.Error("the sixth event in the same instant should exceed a burst of 5")
	}
}

func TestTokensRefillAtTheConfiguredRate(t *testing.T) {
	p := newLimiter(10, 5, 100)
	ip := addr("192.0.2.11")
	now := time.Now()

	for i := 0; i < 5; i++ {
		p.allow(ip, now)
	}
	if p.allow(ip, now) {
		t.Fatal("precondition: the burst should be spent")
	}

	// Half a second at ten per second is five tokens, which is the whole burst.
	later := now.Add(500 * time.Millisecond)
	for i := 0; i < 5; i++ {
		if !p.allow(ip, later) {
			t.Fatalf("refilled event %d was refused", i+1)
		}
	}
	if p.allow(ip, later) {
		t.Error("refill must be capped at the burst, not accumulate without limit")
	}
}

func TestRefillCannotExceedTheBurstCeiling(t *testing.T) {
	// A sender quiet for an hour must not be granted an hour's worth of tokens. If
	// it were, a device that logs nothing all night and then reboots would be allowed
	// to deliver 36,000 messages in one go -- which is the flood the limiter exists
	// to bound.
	p := newLimiter(10, 5, 100)
	ip := addr("192.0.2.12")
	now := time.Now()

	p.allow(ip, now)
	muchLater := now.Add(time.Hour)

	allowed := 0
	for i := 0; i < 100; i++ {
		if p.allow(ip, muchLater) {
			allowed++
		}
	}
	if allowed != 5 {
		t.Errorf("allowed %d events after an idle hour, want the burst ceiling of 5", allowed)
	}
}

func TestOneNoisySenderDoesNotSpendAnotherSendersBudget(t *testing.T) {
	// The whole point of making the budget per-sender: a switch in a reboot loop
	// should lose its own events, not the estate's.
	p := newLimiter(10, 5, 100)
	noisy, quiet := addr("192.0.2.13"), addr("192.0.2.14")
	now := time.Now()

	for i := 0; i < 50; i++ {
		p.allow(noisy, now)
	}
	if p.allow(noisy, now) {
		t.Fatal("precondition: the noisy sender should be out of tokens")
	}

	for i := 0; i < 5; i++ {
		if !p.allow(quiet, now) {
			t.Fatalf("the quiet sender was refused event %d because of a different sender", i+1)
		}
	}
}

func TestIdleSendersAreSweptToMakeRoomForNewOnes(t *testing.T) {
	// At the tracking cap, a genuine new device must still be admitted. Without the
	// sweep, a burst from many addresses would occupy the table permanently.
	p := newLimiter(10, 5, 2)
	now := time.Now()

	p.allow(addr("192.0.2.20"), now)
	p.allow(addr("192.0.2.21"), now)
	if got := len(p.buckets); got != 2 {
		t.Fatalf("tracked %d senders, want 2", got)
	}

	// Two minutes later both are idle, so a third sender displaces them.
	later := now.Add(2 * time.Minute)
	if !p.allow(addr("192.0.2.22"), later) {
		t.Error("a new sender was refused at the cap")
	}
	if len(p.buckets) > 2 {
		t.Errorf("tracked %d senders, want the cap respected", len(p.buckets))
	}
}

func TestAFullTableAcceptsRatherThanRefuses(t *testing.T) {
	// When the cap is reached and nothing is idle enough to sweep, an untracked
	// sender is accepted. The cap bounds memory; it must not become a way for an
	// attacker to get a real device's events discarded by filling the table first.
	p := newLimiter(10, 5, 2)
	now := time.Now()

	p.allow(addr("192.0.2.30"), now)
	p.allow(addr("192.0.2.31"), now)

	// Same instant, so neither existing sender is idle and neither can be swept.
	if !p.allow(addr("192.0.2.32"), now) {
		t.Error("a third sender must be accepted rather than refused when the table is full")
	}
	if len(p.buckets) != 2 {
		t.Errorf("tracked %d senders, want the cap held at 2", len(p.buckets))
	}
}

func TestDefaultsAreAppliedToAZeroConfig(t *testing.T) {
	// New() must not leave a zero rate in place: a zero PerSourceRate with a zero
	// burst would refuse every event from every sender, and the symptom would be an
	// event store that stays empty while the listeners report traffic.
	p := New(nil, 1, config.IngestConfig{}, nil)
	d := config.Default().Ingest

	if p.cfg.PerSourceRate != d.PerSourceRate || p.cfg.PerSourceBurst != d.PerSourceBurst {
		t.Errorf("rate/burst = %v/%v, want the defaults %v/%v",
			p.cfg.PerSourceRate, p.cfg.PerSourceBurst, d.PerSourceRate, d.PerSourceBurst)
	}
	if p.cfg.QueueSize != d.QueueSize || cap(p.queue) != d.QueueSize {
		t.Errorf("queue = %d (cap %d), want %d", p.cfg.QueueSize, cap(p.queue), d.QueueSize)
	}
	if p.cfg.BatchSize <= 0 || p.cfg.FlushInterval <= 0 {
		t.Error("batch size and flush interval must both be defaulted")
	}
	if p.cfg.ResolveNegativeTTL >= p.cfg.ResolveTTL {
		t.Error("the negative TTL should be shorter: an address is usually unknown " +
			"because the device is being added right now")
	}

	// And the defaults must actually permit traffic.
	if !p.allow(addr("192.0.2.40"), time.Now()) {
		t.Error("a freshly configured pipeline refused the first event it ever saw")
	}
}

func TestCountersSnapshotAndReset(t *testing.T) {
	p := New(nil, 1, config.IngestConfig{}, nil)

	p.counters.add(&p.counters.stored, 7)
	p.counters.add(&p.counters.rateLimited, 3)
	p.counters.add(&p.counters.ignored, 2)
	p.counters.add(&p.counters.queueDropped, 1)
	p.counters.add(&p.counters.unparseable, 4)

	got := p.Counters()
	if got.Stored != 7 || got.QueueDropped != 1 || got.Unparseable != 4 {
		t.Errorf("snapshot = %+v", got)
	}
	// Ignored senders are refusals too, and are reported as such rather than
	// silently vanishing from every counter.
	if got.RateLimited != 5 {
		t.Errorf("rate_limited = %d, want 5 (3 limited + 2 ignored)", got.RateLimited)
	}

	// A second call must not report the same events again: the stats flusher adds
	// deltas to a running total, so a non-resetting snapshot would multiply them.
	if again := p.Counters(); again.Stored != 0 || again.RateLimited != 0 {
		t.Errorf("counters were not reset: %+v", again)
	}
}
