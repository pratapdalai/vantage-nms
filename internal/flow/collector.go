package flow

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pratapdalai/vantage-nms/internal/config"
	"github.com/pratapdalai/vantage-nms/internal/model"
	"github.com/pratapdalai/vantage-nms/internal/store"
)

// Store is what the collector needs of the database.
type Store interface {
	FlowSenders(ctx context.Context, tenantID int64) (map[netip.Addr]store.FlowSender, error)
	WriteFlows(ctx context.Context, tenantID int64, batch string, rows []model.FlowRow) error
	RecordFlowExporters(ctx context.Context, tenantID int64, tallies []store.FlowTally) error
	FlowDescriptions(ctx context.Context, tenantID int64, since time.Time) (map[netip.Addr][]byte, error)
	EnsureFlowPartitions(ctx context.Context, ahead int) error
	Ping(ctx context.Context) error
}

// Collector receives flow data, adds it up and stores it.
//
// A datagram passes three stages. The socket is read by a loop that does nothing but look
// at the sender and put it in a queue, because what the loop has no time for is thrown away
// by the kernel without a trace. One goroutine reads the queue, so that the templates of an
// exporter need no locks. Another writes, so that a slow database holds up neither.
type Collector struct {
	st       Store
	tenantID int64
	cfg      config.FlowConfig
	log      *slog.Logger

	senders atomic.Pointer[map[netip.Addr]store.FlowSender]
	reload  chan struct{}
	queue   chan datagram

	mu      sync.Mutex
	gates   map[netip.Addr]*gate
	addrs   []net.Addr
	strange int64 // datagrams from addresses there was no room to count

	// Only touched by read.
	exporters map[netip.Addr]*exporter
	room      room
	described map[netip.Addr][]byte // from before this server started
	started   time.Time
	account   *account
	batches   chan batch
	busy      atomic.Bool // the writer has one
	untold    atomic.Bool // what exporters have said about their records could not be stored
}

type datagram struct {
	from netip.AddrPort
	at   time.Time
	b    []byte
}

// gate is what the socket loop knows about a sender: its budget, and what was turned away
// before anybody read it.
type gate struct {
	tokens float64
	last   time.Time

	refused, limited, dropped int64
	seen                      time.Time
}

type exporter struct {
	dec    *Decoder
	sender store.FlowSender
	tally  store.FlowTally
	seen   time.Time
}

// maxDatagram is the largest UDP payload there is. Reading less would cut the end off.
const maxDatagram = 65535

// maxStrangers is how many senders that nobody claims are counted by address.
const maxStrangers = 1000

// New builds a collector. A setting that is missing gets its default: a limit of zero
// would refuse everything while the socket reports traffic.
func New(st Store, tenantID int64, cfg config.FlowConfig, log *slog.Logger) *Collector {
	d := config.Default().Flow
	or := func(v *int, def int) {
		if *v <= 0 {
			*v = def
		}
	}
	or(&cfg.ReadBufferBytes, d.ReadBufferBytes)
	or(&cfg.QueueSize, d.QueueSize)
	or(&cfg.MaxConversations, d.MaxConversations)
	or(&cfg.KeepPerFlush, d.KeepPerFlush)
	or(&cfg.KeepPerHour, d.KeepPerHour)
	if cfg.PerSourceRate <= 0 {
		cfg.PerSourceRate = d.PerSourceRate
	}
	if cfg.PerSourceBurst <= 0 {
		cfg.PerSourceBurst = d.PerSourceBurst
	}
	if cfg.FlushInterval <= 0 {
		cfg.FlushInterval = d.FlushInterval
	}
	if cfg.SendersInterval <= 0 {
		cfg.SendersInterval = d.SendersInterval
	}
	c := &Collector{
		st: st, tenantID: tenantID, cfg: cfg, log: log,
		reload: make(chan struct{}, 1), queue: make(chan datagram, cfg.QueueSize),
		gates: map[netip.Addr]*gate{}, exporters: map[netip.Addr]*exporter{},
		account: newAccount(cfg.MaxConversations), batches: make(chan batch),
	}
	c.senders.Store(&map[netip.Addr]store.FlowSender{})
	return c
}

// Reload makes the collector read the senders again now, after somebody has decided about
// one.
func (c *Collector) Reload() {
	select {
	case c.reload <- struct{}{}:
	default:
	}
}

// Depth reports how full the queue is.
func (c *Collector) Depth() (int, int) { return len(c.queue), cap(c.queue) }

// Addrs are the addresses it listens on.
func (c *Collector) Addrs() []net.Addr {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]net.Addr(nil), c.addrs...)
}

// Run listens until ctx is done. An address that cannot be bound is an error, but the
// others are listened on all the same.
func (c *Collector) Run(ctx context.Context) error {
	c.loadSenders(ctx)
	c.loadDescriptions(ctx)

	var (
		conns   []*net.UDPConn
		failed  error
		sockets sync.WaitGroup
	)
	for _, listen := range c.cfg.Listen {
		conn, err := c.listen(listen)
		if err != nil {
			failed = err
			c.log.Error("cannot listen for flow data", "addr", listen, "error", err)
			continue
		}
		conns = append(conns, conn)
		sockets.Go(func() { c.receive(ctx, conn) })
	}
	if len(conns) == 0 {
		return failed
	}

	var work sync.WaitGroup
	work.Go(func() { c.write(ctx) })
	work.Go(func() { c.watchSenders(ctx) })
	reading := make(chan struct{})
	go func() {
		defer close(reading)
		c.read()
	}()

	<-ctx.Done()
	for _, conn := range conns {
		_ = conn.Close()
	}
	sockets.Wait()
	close(c.queue) // nobody sends any more
	<-reading
	work.Wait()
	return failed
}

func (c *Collector) listen(addr string) (*net.UDPConn, error) {
	udp, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, fmt.Errorf("resolve %s: %w", addr, err)
	}
	conn, err := net.ListenUDP("udp", udp)
	if err != nil {
		return nil, err
	}
	if err := conn.SetReadBuffer(c.cfg.ReadBufferBytes); err != nil {
		c.log.Warn("could not set the flow receive buffer", "requested_bytes", c.cfg.ReadBufferBytes, "error", err,
			"consequence", "a burst of flow data may be discarded by the kernel")
	}
	c.mu.Lock()
	c.addrs = append(c.addrs, conn.LocalAddr())
	c.mu.Unlock()
	c.log.Info("listening for flow data", "addr", conn.LocalAddr().String())
	return conn, nil
}

func (c *Collector) receive(ctx context.Context, conn *net.UDPConn) {
	buf := make([]byte, maxDatagram)
	for {
		n, from, err := conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			// Nearly always an answer to something sent before, and over by the next read. If
			// not, this must not take a processor to itself.
			c.log.Debug("flow read error", "error", err)
			time.Sleep(time.Millisecond)
			continue
		}
		c.admit(netip.AddrPortFrom(from.Addr().Unmap().WithZone(""), from.Port()), buf[:n], time.Now())
	}
}

// admit decides about a datagram by its sender.
func (c *Collector) admit(source netip.AddrPort, b []byte, now time.Time) {
	from := source.Addr()
	sender, known := (*c.senders.Load())[from]

	c.mu.Lock()
	defer c.mu.Unlock()
	g := c.gates[from]
	if g == nil {
		if !known && len(c.gates) >= maxStrangers+len(*c.senders.Load()) {
			c.strange++
			return
		}
		g = &gate{tokens: c.cfg.PerSourceBurst, last: now}
		c.gates[from] = g
	}
	g.seen = now
	if !known || sender.State != model.SourceResolved {
		g.refused++
		return
	}
	if past := now.Sub(g.last).Seconds(); past > 0 {
		g.tokens = min(g.tokens+past*c.cfg.PerSourceRate, c.cfg.PerSourceBurst)
		g.last = now
	}
	if g.tokens < 1 {
		g.limited++
		return
	}
	g.tokens--
	select {
	// The buffer is used again for the next datagram.
	case c.queue <- datagram{source, now, append([]byte(nil), b...)}:
	default:
		g.dropped++
	}
}

// read takes datagrams apart and adds them up.
func (c *Collector) read() {
	tick := time.NewTicker(c.cfg.FlushInterval)
	defer tick.Stop()
	defer close(c.batches)
	for {
		select {
		case d, ok := <-c.queue:
			if !ok {
				c.flush(time.Now(), true)
				return
			}
			c.decode(d)
		case now := <-tick.C:
			c.flush(now, false)
		}
	}
}

func (c *Collector) decode(d datagram) {
	from := d.from.Addr()
	sender := (*c.senders.Load())[from]
	if sender.State != model.SourceResolved {
		return // decided against while this was waiting
	}
	e := c.exporters[from]
	if e == nil {
		e = &exporter{dec: NewDecoder(), tally: store.FlowTally{SourceIP: from}}
		e.dec.room = &c.room
		e.dec.Sink = func(res *Result) { c.records(e, res) }
		if b := c.described[from]; b != nil {
			if err := e.dec.Restore(b, d.at); err != nil {
				c.log.Warn("could not read what an exporter had said about its records", "source", from.String(), "error", err)
			}
			delete(c.described, from)
		}
		c.exporters[from] = e
	}
	e.sender = sender
	e.dec.Override = sender.Sampling

	res, err := e.dec.DecodeFrom(d.from.Port(), d.b, d.at)
	t := &e.tally
	e.seen = d.at
	t.Datagrams++
	if err != nil {
		t.Malformed++
		c.log.Debug("damaged flow datagram", "source", from.String(), "bytes", len(d.b), "error", err)
	}
	if res.Format != "" {
		t.Format = string(res.Format)
	}
	if res.Agent.IsValid() {
		t.AgentIP = res.Agent.Unmap()
	}
	if !res.Exported.IsZero() {
		t.ClockSkewSec = int64(d.at.Sub(res.Exported).Round(time.Second) / time.Second)
	}
	c.take(e, res)
}

// take adds a result up.
func (c *Collector) take(e *exporter, res Result) {
	c.records(e, &res)
	t := &e.tally
	t.Records += int64(res.Skipped)
	t.Sequenced += res.Seen
	t.Lost += res.Lost
	t.Undescribed += int64(res.Expired)
	t.Unscaled += int64(res.Unrated)
}

// records takes the records off a result and adds them up.
func (c *Collector) records(e *exporter, res *Result) {
	t := &e.tally
	t.Records += int64(len(res.Records))
	for i := range res.Records {
		r := &res.Records[i]
		if r.Unscaled {
			t.Unscaled++
		} else {
			t.Sampling, t.SamplingSeen = int64(r.Sampling), true
		}
		c.account.add(e.sender.DeviceID, r)
	}
	res.Records = res.Records[:0]
}

// batch is what is written at once. The writer closes the account, which takes a while when
// it is large, and the reader has to get back to its queue.
type batch struct {
	id      string
	account *account
	tallies []store.FlowTally
}

// flush hands over what has been added up. While the writer is still busy with the last,
// everything stays here and goes on growing, up to the limits of the account. What has been
// folded cannot be unfolded, so an account is only closed when somebody is there to take
// it.
func (c *Collector) flush(now time.Time, last bool) {
	for _, e := range c.exporters {
		c.take(e, e.dec.Expire(now))
		if last {
			// What still waits for a description will not get it.
			c.take(e, e.dec.GiveUp())
		}
	}
	if c.described != nil && now.Sub(c.started) > describedFor {
		c.described = nil // whoever has not been heard from by now may have been given others
	}
	if !c.busy.CompareAndSwap(false, true) && !last {
		c.account.renew()
		return
	}
	b := batch{id: rand.Text(), account: c.account, tallies: c.tallies(now)}
	c.account = newAccount(c.cfg.MaxConversations)
	c.batches <- b
}

// tallies collects what each sender sent since the last time, and starts counting again.
func (c *Collector) tallies(now time.Time) []store.FlowTally {
	senders := *c.senders.Load()
	all := map[netip.Addr]store.FlowTally{}
	untold := c.untold.Swap(false)
	for from, e := range c.exporters {
		e.dec.changed = e.dec.changed || untold
		// A count can also come from giving up on something, long after the last datagram.
		e.tally.Held, e.tally.LastSeen = int64(e.dec.Waiting()), e.seen
		e.tally.Described = e.dec.Described()
		if e.tally.Datagrams > 0 || e.tally.Described != nil || e.tally.FlowCounts != (model.FlowCounts{}) {
			all[from] = e.tally
		}
		e.tally = store.FlowTally{SourceIP: from}
		if senders[from].State != model.SourceResolved {
			e.dec.Close()
			delete(c.exporters, from)
		}
	}

	c.mu.Lock()
	for from, g := range c.gates {
		if g.refused+g.limited+g.dropped > 0 {
			t := all[from]
			t.SourceIP, t.LastSeen = from, g.seen
			if e := c.exporters[from]; e != nil {
				t.Held = int64(e.dec.Waiting())
			}
			t.Refused, t.Limited, t.Dropped = g.refused, g.limited, g.dropped
			all[from] = t
			g.refused, g.limited, g.dropped = 0, 0, 0
		}
		if now.Sub(g.seen) > 10*time.Minute {
			delete(c.gates, from)
		}
	}
	strange := c.strange
	c.strange = 0
	c.mu.Unlock()
	if strange > 0 {
		c.log.Warn("flow data from more unknown addresses than can be listed", "datagrams", strange)
	}

	out := make([]store.FlowTally, 0, len(all))
	for from, t := range all {
		t.State, t.DeviceID = model.SourceUnknown, 0
		if s, ok := senders[from]; ok {
			t.State, t.DeviceID = s.State, s.DeviceID
		}
		out = append(out, t)
	}
	return out
}

// write stores batches one after the other.
func (c *Collector) write(ctx context.Context) {
	for b := range c.batches {
		c.store(ctx, b)
		c.busy.Store(false)
	}
}

// writeAttempts is how often a batch is tried that the database refuses. It ends, because
// one that it will never take must not keep out all of those after it. That the database
// cannot be reached is another matter: then nothing else could be written either, and
// traffic is added up in memory, where only detail is lost, until it is back.
const writeAttempts = 12

func (c *Collector) store(ctx context.Context, b batch) {
	rows := b.account.close(c.cfg.KeepPerFlush)
	b.account = nil
	if !c.keepTrying(ctx, "flow data", len(rows), func(ctx context.Context) error {
		if len(rows) == 0 {
			return nil
		}
		err := c.st.WriteFlows(ctx, c.tenantID, b.id, rows)
		if store.IsMissingPartition(err) {
			_ = c.st.EnsureFlowPartitions(ctx, 1)
		}
		return err
	}) {
		// What each sender sent is still told, and that it was lost.
		for i := range b.tallies {
			b.tallies[i].Dropped += b.tallies[i].Datagrams
		}
	}
	if !c.keepTrying(ctx, "what sent flow data", len(b.tallies), func(ctx context.Context) error {
		if len(b.tallies) == 0 {
			return nil
		}
		return c.st.RecordFlowExporters(ctx, c.tenantID, b.tallies)
	}) {
		c.untold.Store(true)
	}
}

func (c *Collector) keepTrying(ctx context.Context, what string, rows int, do func(context.Context) error) bool {
	wait := time.Second
	for refused := 0; ; {
		// Not the context that ends with the server: what is in hand is still written.
		limit := 60 * time.Second
		if ctx.Err() != nil {
			limit = 10 * time.Second
		}
		wctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), limit)
		err := do(wctx)
		cancel()
		if err == nil {
			return true
		}
		if !c.unreachable(err) || ctx.Err() != nil {
			refused++
		}
		if refused >= writeAttempts || ctx.Err() != nil && refused >= 3 {
			c.log.Error("lost: it could not be written", "what", what, "rows", rows, "attempts", refused, "error", err)
			return false
		}
		c.log.Warn("could not write; trying again", "what", what, "rows", rows, "error", err)
		select {
		case <-time.After(wait):
		case <-ctx.Done():
			time.Sleep(200 * time.Millisecond)
		}
		wait = min(wait*2, 30*time.Second)
	}
}

// unreachable is whether a write failed because there is no database to be had, and not for
// what was written. One whose host has gone, or is behind something that swallows packets,
// does not answer at all, and looks like one that takes too long.
func (c *Collector) unreachable(err error) bool {
	if !errors.Is(err, context.DeadlineExceeded) {
		return store.IsUnreachable(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return c.st.Ping(ctx) != nil
}

func (c *Collector) watchSenders(ctx context.Context) {
	tick := time.NewTicker(c.cfg.SendersInterval)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		case <-c.reload:
		}
		c.loadSenders(ctx)
	}
}

func (c *Collector) loadSenders(ctx context.Context) {
	lctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	senders, err := c.st.FlowSenders(lctx, c.tenantID)
	if err != nil {
		if ctx.Err() == nil {
			// The ones from last time go on being accepted.
			c.log.Error("could not read which devices may send flow data", "error", err)
		}
		return
	}
	c.senders.Store(&senders)
}

// describedFor is how old a description may be to be used after a restart. Exporters repeat
// theirs within half an hour, so one that has not been heard from for longer may have been
// given another.
const describedFor = 30 * time.Minute

func (c *Collector) loadDescriptions(ctx context.Context) {
	lctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	d, err := c.st.FlowDescriptions(lctx, c.tenantID, time.Now().Add(-describedFor))
	if err != nil {
		c.log.Warn("could not read what exporters had said about their records", "error", err,
			"consequence", "their data waits until they say it again")
		return
	}
	c.described, c.started = d, time.Now()
}

// Sums is what adding up hours needs of the database.
type Sums interface {
	SumFlowHours(ctx context.Context, tenantID int64, settled time.Time, keep store.FlowKeep, limit int) (int, error)
}

// settleTime is how long after its end an hour is first added up. Later data has it added
// up again.
const settleTime = 5 * time.Minute

// SumHours adds up what has been stored by the hour, until ctx is done. It is not part of
// the collector: the last hours are still to be done when that has been turned off.
func SumHours(ctx context.Context, st Sums, tenantID int64, keepPerHour int, log *slog.Logger) {
	if keepPerHour <= 0 {
		keepPerHour = config.Default().Flow.KeepPerHour
	}
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	for {
		n, err := st.SumFlowHours(ctx, tenantID, time.Now().Add(-settleTime), store.FlowKeep{PerDevice: keepPerHour, Rest: 10 * time.Minute}, 24)
		if err != nil && ctx.Err() == nil {
			log.Error("could not add up flow data by the hour", "error", err)
		}
		if n > 0 {
			log.Debug("added up flow data", "hours", n)
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}
