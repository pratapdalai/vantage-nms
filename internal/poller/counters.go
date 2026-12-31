package poller

import (
	"sync"
	"time"
)

// counterKey identifies a monotonic counter instance.
type counterKey struct {
	ifID   int64
	metric string
}

type counterSample struct {
	value uint64
	at    time.Time
	until time.Time // after which it says nothing about the present
}

// counterCache remembers the previous reading of each interface counter so rates can
// be derived without a database round-trip per interface per poll.
//
// At 10,000 interfaces polled every 60 seconds, reading the previous value from
// Postgres would be 10,000 queries a minute purely to compute deltas. Holding them in
// memory makes rate derivation free; the only cost is that rates are unavailable for
// one cycle after a restart, which is the right trade.
type counterCache struct {
	mu   sync.RWMutex
	data map[counterKey]counterSample
	// pruned is when old readings were last dropped.
	pruned time.Time
}

func newCounterCache() *counterCache {
	return &counterCache{data: make(map[counterKey]counterSample)}
}

// rate records a new reading and returns the per-second rate since the previous one.
//
// maxBytesPerSec is the interface's line rate in octets per second, used to sanity
// check the result; pass 0 when the speed is unknown.
//
// Returns ok=false when there is no usable previous reading, when too little time has
// passed, or when the counter went backwards in a way that cannot be a wrap. That
// last case matters: a device reload resets counters to zero, and reporting the
// difference as traffic would spike every interface on the box and trip every
// threshold rule at once.
//
// A reading is good for as long as keep. An average over the weeks in which another server
// polled the device is not the rate of now, and a 32-bit counter has wrapped since.
func (c *counterCache) rate(keep time.Duration, ifID int64, metric string, value uint64, at time.Time, is64bit bool, maxBytesPerSec float64) (float64, bool) {
	key := counterKey{ifID: ifID, metric: metric}

	c.mu.Lock()
	prev, had := c.data[key]
	c.data[key] = counterSample{value: value, at: at, until: at.Add(keep)}
	c.mu.Unlock()

	if !had || at.After(prev.until) {
		return 0, false
	}
	elapsed := at.Sub(prev.at).Seconds()
	if elapsed <= 0.5 {
		return 0, false
	}

	var delta uint64
	if value >= prev.value {
		delta = value - prev.value
	} else {
		// The counter decreased. Either it wrapped, or the device restarted.
		// A wrap is only credible if the implied delta is small relative to the
		// counter width; anything else is a reset and must be discarded.
		if is64bit {
			// A 64-bit counter wrapping would require ~47 years at 100 Gbps.
			// Treat any decrease as a reset.
			return 0, false
		}
		const maxUint32 = uint64(^uint32(0))
		if prev.value > maxUint32 {
			return 0, false
		}
		wrapped := (maxUint32 - prev.value) + value + 1

		// A wrap is only credible if the implied rate fits down the wire. Judging it
		// against the interface's own speed is the only defensible test: without it,
		// any counter reset from a low value looks like a valid wrap. The 1.5x
		// tolerance absorbs agents that misreport speed on logical interfaces.
		implied := float64(wrapped) / elapsed
		ceiling := maxBytesPerSec * 1.5
		if ceiling <= 0 {
			// Speed unknown: fall back to 100 Gbps expressed in octets.
			ceiling = 12.5e9
		}
		if implied > ceiling {
			return 0, false
		}
		delta = wrapped
	}

	rate := float64(delta) / elapsed
	if maxBytesPerSec > 0 && rate > maxBytesPerSec*1.5 {
		// Even without a wrap, a rate above line speed is an agent error rather
		// than real traffic.
		return 0, false
	}
	return rate, true
}

// forget drops cached counters for an interface that no longer exists.
func (c *counterCache) forget(ifID int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for k := range c.data {
		if k.ifID == ifID {
			delete(c.data, k)
		}
	}
}

// prune drops readings that are of no use any more, now and then.
func (c *counterCache) prune(now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if now.Sub(c.pruned) < 10*time.Minute {
		return
	}
	c.pruned = now
	for k, s := range c.data {
		if now.After(s.until) {
			delete(c.data, k)
		}
	}
}

// size reports how many counters are cached, for self-monitoring.
func (c *counterCache) size() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return len(c.data)
}
