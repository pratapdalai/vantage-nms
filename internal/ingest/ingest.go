// Package ingest turns received syslog messages and SNMP notifications into stored
// events.
//
// It sits between the listeners, which must never block, and the database, which is
// slow by comparison and transactional. Three jobs live here, and each exists because
// of a specific way push ingestion fails:
//
//   - Identity. A datagram's source address is the only identity claim in it that was
//     observed rather than asserted, so the sender is resolved from inventory and
//     never from the hostname it put in the message.
//
//   - Flood control. One device in a reboot loop, or one left with `debugging` on,
//     can emit tens of thousands of messages a second. Without a per-sender budget
//     that device fills the queue, and the events it crowds out are everybody else's
//     -- so a single misconfigured switch becomes a blackout across the estate. The
//     budget is per sender for exactly that reason: the noisy one should lose its own
//     events, not everyone's.
//
//   - Visibility of loss. Every drop is counted and attributed. A UDP listener has no
//     way to tell a sender it discarded something, so an uncounted drop is invisible
//     forever, and a monitoring product whose event stream silently thins out under
//     load is worse than one with no event stream at all -- the empty screen reads as
//     a quiet network.
package ingest

import (
	"context"
	"log/slog"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/pratapdalai/vantage-nms/internal/config"
	"github.com/pratapdalai/vantage-nms/internal/model"
	"github.com/pratapdalai/vantage-nms/internal/store"
	"github.com/pratapdalai/vantage-nms/internal/syslogd"
	"github.com/pratapdalai/vantage-nms/internal/trapd"
)

// Pipeline accepts events from the listeners and writes them in batches.
type Pipeline struct {
	st       *store.Store
	tenantID int64
	cfg      config.IngestConfig
	clock    model.EventClock
	log      *slog.Logger

	queue chan model.Event

	mu       sync.Mutex
	resolved map[netip.Addr]resolution
	buckets  map[netip.Addr]*bucket
	tallies  map[netip.Addr]*store.SourceTally

	counters counters
}

type resolution struct {
	id       model.EventSourceState
	deviceID *int64
	hostname string
	expires  time.Time
}

// bucket is a token bucket for one sender.
type bucket struct {
	tokens   float64
	last     time.Time
	lastSeen time.Time
}

type counters struct {
	mu           sync.Mutex
	stored       int64
	unparseable  int64
	rateLimited  int64
	queueDropped int64
	ignored      int64
}

// New builds a pipeline.
func New(st *store.Store, tenantID int64, cfg config.IngestConfig, log *slog.Logger) *Pipeline {
	// Clamp every zero to its default: a config file that enables ingestion without
	// tuning it would otherwise get a zero rate limit, which refuses every event from
	// every sender while the listeners report traffic arriving.
	d := config.Default().Ingest
	if cfg.QueueSize <= 0 {
		cfg.QueueSize = d.QueueSize
	}
	if cfg.BatchSize <= 0 {
		cfg.BatchSize = d.BatchSize
	}
	if cfg.FlushInterval <= 0 {
		cfg.FlushInterval = d.FlushInterval
	}
	if cfg.PerSourceRate <= 0 {
		cfg.PerSourceRate = d.PerSourceRate
	}
	if cfg.PerSourceBurst <= 0 {
		cfg.PerSourceBurst = d.PerSourceBurst
	}
	if cfg.MaxTrackedSources <= 0 {
		cfg.MaxTrackedSources = d.MaxTrackedSources
	}
	if cfg.ResolveTTL <= 0 {
		cfg.ResolveTTL = d.ResolveTTL
	}
	if cfg.ResolveNegativeTTL <= 0 {
		cfg.ResolveNegativeTTL = d.ResolveNegativeTTL
	}

	return &Pipeline{
		st:       st,
		tenantID: tenantID,
		cfg:      cfg,
		clock:    model.DefaultEventClock(),
		log:      log,
		queue:    make(chan model.Event, cfg.QueueSize),
		resolved: map[netip.Addr]resolution{},
		buckets:  map[netip.Addr]*bucket{},
		tallies:  map[netip.Addr]*store.SourceTally{},
	}
}

// Syslog is the syslogd.Handler. It parses, resolves and enqueues.
func (p *Pipeline) Syslog(payload []byte, src netip.Addr, receivedAt time.Time) {
	msg, err := syslogd.Parse(payload, receivedAt)
	if err != nil {
		// Not a drop. A datagram with no usable header still carries its text, and
		// the commonest cause is a relay that stripped the priority -- losing the
		// message would lose the only record that the relay is misconfigured.
		p.counters.add(&p.counters.unparseable, 1)
	}

	at, skew, _ := p.clock.Resolve(msg.Timestamp, msg.HasYear, receivedAt)

	ev := model.Event{
		TenantID:     p.tenantID,
		Time:         at,
		ReceivedAt:   receivedAt,
		ClockSkewSec: skew,
		Kind:         model.EventSyslog,
		SourceIP:     src,
		Hostname:     msg.Hostname,
		Facility:     msg.Facility,
		SeverityNum:  msg.Severity,
		Severity:     model.SeverityOfSyslog(msg.Severity),
		AppName:      msg.AppName,
		ProcID:       msg.ProcID,
		MsgID:        msg.MsgID,
		Message:      msg.Message,
	}

	// A Cisco mnemonic is the identifier an operator greps for and a vendor's
	// documentation is indexed by, so it is lifted into msg_id where it is queryable
	// rather than left inside the tag.
	if _, _, mnemonic, ok := syslogd.CiscoMnemonic(msg.AppName); ok && ev.MsgID == "" {
		ev.MsgID = mnemonic
	}

	p.enqueue(ev, msg.Hostname)
}

// Trap is the trapd.Handler.
func (p *Pipeline) Trap(n trapd.Notification) {
	sev := model.TrapSeverity(n.TrapOID)

	ev := model.Event{
		TenantID:   p.tenantID,
		Time:       n.ReceivedAt,
		ReceivedAt: n.ReceivedAt,
		Kind:       model.EventTrap,
		SourceIP:   n.SourceIP,
		// A trap has no facility. -1 rather than 0, because 0 is `kern` and a filter
		// for kernel messages must not collect every trap in the estate.
		Facility:    -1,
		SeverityNum: sev,
		Severity:    model.SeverityOfSyslog(sev),
		MsgID:       n.TrapOID,
		TrapOID:     n.TrapOID,
		TrapName:    model.TrapName(n.TrapOID),
		Varbinds:    n.Varbinds,
	}

	// A trap carries no timestamp of its own, only the sender's uptime. There is
	// nothing to repair and nothing to doubt: the receive time is the best available
	// answer, and recording a skew would be inventing a discrepancy.
	if n.HasUptime {
		if ev.Varbinds == nil {
			ev.Varbinds = map[string]any{}
		}
		ev.Varbinds["sys_uptime_sec"] = int64(n.Uptime / time.Second)
	}
	if !n.Authenticated {
		if ev.Varbinds == nil {
			ev.Varbinds = map[string]any{}
		}
		// Recorded on the event, so that whoever looks into it sees that nobody proved to
		// be the sender. Alert rules do not tell such events apart.
		ev.Varbinds["unauthenticated"] = true
	}
	if n.AgentAddress.IsValid() && n.AgentAddress != n.SourceIP {
		if ev.Varbinds == nil {
			ev.Varbinds = map[string]any{}
		}
		// A v1 trap's agent-address differing from the datagram source is either a
		// relay or a lie, and an operator needs to be able to tell which.
		ev.Varbinds["agent_address_differs"] = n.AgentAddress.String()
	}

	p.enqueue(ev, "")
}

// enqueue resolves the sender and hands the event to the writer.
func (p *Pipeline) enqueue(ev model.Event, claimedHostname string) {
	now := ev.ReceivedAt

	res := p.resolve(ev.SourceIP)
	switch res.id {
	case model.SourceIgnored:
		// An operator has decided they do not want this sender. Counted as dropped
		// against the source, so "we are discarding everything X sends" stays
		// answerable.
		p.tally(ev.SourceIP, claimedHostname, res, 0, 1, now)
		p.counters.add(&p.counters.ignored, 1)
		return
	case model.SourceResolved:
		ev.DeviceID = res.deviceID
		if res.hostname != "" {
			ev.Hostname = res.hostname
		}
	}

	if !p.allow(ev.SourceIP, now) {
		p.tally(ev.SourceIP, claimedHostname, res, 0, 1, now)
		p.counters.add(&p.counters.rateLimited, 1)
		return
	}

	select {
	case p.queue <- ev:
		p.tally(ev.SourceIP, claimedHostname, res, 1, 0, now)
	default:
		// The writer is behind. Dropping here is the least-bad option: blocking the
		// listener would move the loss into the kernel's receive buffer, where it is
		// unattributable and uncounted.
		p.tally(ev.SourceIP, claimedHostname, res, 0, 1, now)
		p.counters.add(&p.counters.queueDropped, 1)
	}
}

// resolve maps a source address to a device, through a cache.
func (p *Pipeline) resolve(ip netip.Addr) resolution {
	now := time.Now()

	p.mu.Lock()
	if r, ok := p.resolved[ip]; ok && now.Before(r.expires) {
		p.mu.Unlock()
		return r
	}
	p.mu.Unlock()

	// The lookup runs outside the lock: it is a database round-trip, and holding the
	// mutex across it would serialise every listener thread behind one slow query.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	ident, err := p.st.ResolveEventSender(ctx, p.tenantID, ip)
	if err != nil {
		// Do not cache a failure as "unknown": a database blip would then attribute
		// several minutes of a device's events to nobody. Treat it as unknown for
		// this event only.
		p.log.Debug("could not resolve an event source", "source", ip.String(), "error", err)
		return resolution{id: model.SourceUnknown, expires: now}
	}

	ttl := p.cfg.ResolveTTL
	if ident.State != model.SourceResolved {
		ttl = p.cfg.ResolveNegativeTTL
	}
	r := resolution{
		id:       ident.State,
		deviceID: ident.DeviceID,
		hostname: ident.Hostname,
		expires:  now.Add(ttl),
	}

	p.mu.Lock()
	if len(p.resolved) > p.cfg.MaxTrackedSources {
		// Cheapest safe eviction: drop everything and refill. The cache is a
		// latency optimisation, not a source of truth, so losing it costs one
		// query per active sender and cannot produce a wrong answer.
		p.resolved = map[netip.Addr]resolution{}
	}
	p.resolved[ip] = r
	p.mu.Unlock()
	return r
}

// allow applies the per-sender token bucket.
func (p *Pipeline) allow(ip netip.Addr, now time.Time) bool {
	p.mu.Lock()
	defer p.mu.Unlock()

	b, ok := p.buckets[ip]
	if !ok {
		if len(p.buckets) >= p.cfg.MaxTrackedSources {
			// At the cap, sweep senders that have gone quiet before refusing to
			// track a new one. Without the sweep a burst of spoofed addresses would
			// permanently occupy the table and a genuine new device would never be
			// admitted.
			p.sweepBucketsLocked(now)
		}
		if len(p.buckets) >= p.cfg.MaxTrackedSources {
			// Still full: accept rather than refuse. The cap exists to bound memory,
			// and an untracked sender losing its rate limit is a smaller failure than
			// a real device's events being discarded because an attacker filled the
			// table.
			return true
		}
		p.buckets[ip] = &bucket{tokens: p.cfg.PerSourceBurst, last: now, lastSeen: now}
		b = p.buckets[ip]
	}

	elapsed := now.Sub(b.last).Seconds()
	if elapsed > 0 {
		b.tokens += elapsed * p.cfg.PerSourceRate
		if b.tokens > p.cfg.PerSourceBurst {
			b.tokens = p.cfg.PerSourceBurst
		}
		b.last = now
	}
	b.lastSeen = now

	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// sweepBucketsLocked removes senders idle for more than a minute. Caller holds p.mu.
func (p *Pipeline) sweepBucketsLocked(now time.Time) {
	for ip, b := range p.buckets {
		if now.Sub(b.lastSeen) > time.Minute {
			delete(p.buckets, ip)
		}
	}
}

// tally accumulates per-source counts for the next flush.
func (p *Pipeline) tally(ip netip.Addr, claimedHostname string, res resolution, accepted, dropped int64, now time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()

	t, ok := p.tallies[ip]
	if !ok {
		if len(p.tallies) >= p.cfg.MaxTrackedSources {
			// The tally map is flushed every interval, so this only trips under a
			// genuine flood from many addresses. Dropping the attribution is
			// preferable to unbounded growth; the listener-level counters still
			// record the volume.
			return
		}
		state := res.id
		if state == "" {
			state = model.SourceUnknown
		}
		t = &store.SourceTally{
			SourceIP: ip, DeviceID: res.deviceID,
			State: state, LastSeen: now,
		}
		p.tallies[ip] = t
	}
	t.Accepted += accepted
	t.Dropped += dropped
	if now.After(t.LastSeen) {
		t.LastSeen = now
	}
	if claimedHostname != "" {
		t.ClaimedHostname = strings.TrimSpace(claimedHostname)
	}
	if res.deviceID != nil {
		t.DeviceID = res.deviceID
	}
	if res.id != "" {
		t.State = res.id
	}
}

func (c *counters) add(field *int64, n int64) {
	c.mu.Lock()
	*field += n
	c.mu.Unlock()
}

// Run drains the queue into the store until ctx is done.
func (p *Pipeline) Run(ctx context.Context) {
	tick := time.NewTicker(p.cfg.FlushInterval)
	defer tick.Stop()

	batch := make([]model.Event, 0, p.cfg.BatchSize)

	flush := func() {
		if len(batch) == 0 {
			return
		}
		// A detached context with its own timeout, so a shutdown does not abandon a
		// batch that is already in hand. Events are evidence; losing the last two
		// seconds of them to a restart is avoidable.
		wctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		n, err := p.st.WriteEvents(wctx, batch)
		cancel()
		// A database that is failing over is back in a minute, and until then the queue
		// holds what arrives. Whether the first attempt was stored is not always known, and
		// an event told twice is better than one that is lost.
		for deadline := time.Now().Add(2 * time.Minute); (store.Broken(err) || store.Refusing(err)) && time.Now().Before(deadline); {
			if ctx.Err() != nil {
				break
			}
			// One that answers that it takes nothing just now, a standby say, is as good as away.
			refusing := store.Refusing(err)
			if !p.st.Reachable(ctx) {
				p.log.Warn("the database does not answer; keeping events until it does", "waiting", len(batch)+len(p.queue))
				select {
				case <-ctx.Done():
				case <-time.After(2 * time.Second):
				}
				continue
			}
			if refusing {
				p.log.Warn("the database takes no events at the moment; keeping them until it does",
					"waiting", len(batch)+len(p.queue), "error", err)
				select {
				case <-ctx.Done():
					continue
				case <-time.After(2 * time.Second):
				}
			} else {
				deadline = time.Time{} // the last attempt
			}
			wctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
			n, err = p.st.WriteEvents(wctx, batch)
			cancel()
		}
		if err != nil {
			p.log.Error("could not write events", "count", len(batch), "error", err)
		} else {
			p.counters.add(&p.counters.stored, n)
		}
		batch = batch[:0]
	}

	for {
		select {
		case <-ctx.Done():
			// Drain what is already queued before giving up, then flush.
			for {
				select {
				case ev := <-p.queue:
					batch = append(batch, ev)
					if len(batch) >= p.cfg.BatchSize {
						flush()
					}
					continue
				default:
				}
				break
			}
			flush()
			p.flushSources(context.WithoutCancel(ctx))
			return

		case ev := <-p.queue:
			batch = append(batch, ev)
			if len(batch) >= p.cfg.BatchSize {
				flush()
			}

		case <-tick.C:
			flush()
			p.flushSources(ctx)
		}
	}
}

// flushSources writes the accumulated per-sender tallies.
func (p *Pipeline) flushSources(ctx context.Context) {
	p.mu.Lock()
	if len(p.tallies) == 0 {
		p.mu.Unlock()
		return
	}
	tallies := make([]store.SourceTally, 0, len(p.tallies))
	for _, t := range p.tallies {
		tallies = append(tallies, *t)
	}
	p.tallies = map[netip.Addr]*store.SourceTally{}
	p.mu.Unlock()

	wctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if err := p.st.RecordEventSources(wctx, p.tenantID, tallies); err != nil {
		p.log.Error("could not record event sources", "count", len(tallies), "error", err)
	}
}

// Depth reports how full the queue is, which is the leading indicator that the writer
// is losing a race with the listeners.
func (p *Pipeline) Depth() (int, int) { return len(p.queue), cap(p.queue) }

// Counters snapshots and resets the pipeline's own counters, for the stats flusher.
func (p *Pipeline) Counters() store.ListenerStats {
	p.counters.mu.Lock()
	defer p.counters.mu.Unlock()
	st := store.ListenerStats{
		Stored:       p.counters.stored,
		Unparseable:  p.counters.unparseable,
		RateLimited:  p.counters.rateLimited + p.counters.ignored,
		QueueDropped: p.counters.queueDropped,
	}
	p.counters.stored = 0
	p.counters.unparseable = 0
	p.counters.rateLimited = 0
	p.counters.queueDropped = 0
	p.counters.ignored = 0
	return st
}
