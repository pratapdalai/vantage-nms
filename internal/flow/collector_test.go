package flow

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/pratapdalai/vantage-nms/internal/config"
	"github.com/pratapdalai/vantage-nms/internal/flowsim"
	"github.com/pratapdalai/vantage-nms/internal/model"
	"github.com/pratapdalai/vantage-nms/internal/store"
)

type fakeStore struct {
	mu        sync.Mutex
	senders   map[netip.Addr]store.FlowSender
	rows      []model.FlowRow
	writes    int
	tallies   map[netip.Addr]store.FlowTally
	fail      int           // so many writes fail first
	hold      chan struct{} // closed when writes may go on
	refuse    bool          // every write is answered with an error
	described map[netip.Addr][]byte
	silent    time.Time // until then nothing is answered
	untold    int       // so many writes of tallies are answered with an error
}

// Ping is not answered while nothing is.
func (f *fakeStore) Ping(ctx context.Context) error { return f.wait(ctx) }

func (f *fakeStore) wait(ctx context.Context) error {
	if time.Now().Before(f.silent) {
		<-ctx.Done()
		return ctx.Err()
	}
	return nil
}

func (f *fakeStore) FlowSenders(context.Context, int64) (map[netip.Addr]store.FlowSender, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := map[netip.Addr]store.FlowSender{}
	for k, v := range f.senders {
		out[k] = v
	}
	return out, nil
}

func (f *fakeStore) WriteFlows(ctx context.Context, _ int64, _ string, rows []model.FlowRow) error {
	if err := f.wait(ctx); err != nil {
		return err
	}
	if f.hold != nil {
		<-f.hold
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.writes++
	if f.fail > 0 {
		f.fail--
		return errors.New("the database is away")
	}
	if f.refuse {
		return &pgconn.PgError{Code: "22003", Message: "bigint out of range"}
	}
	f.rows = append(f.rows, rows...)
	return nil
}

func (f *fakeStore) RecordFlowExporters(ctx context.Context, _ int64, ts []store.FlowTally) error {
	if err := f.wait(ctx); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.untold > 0 {
		f.untold--
		return &pgconn.PgError{Code: "42501"}
	}
	if f.tallies == nil {
		f.tallies = map[netip.Addr]store.FlowTally{}
	}
	for _, t := range ts {
		if t.LastSeen.IsZero() {
			return errors.New("a tally without a time")
		}
		if t.Described != nil {
			if f.described == nil {
				f.described = map[netip.Addr][]byte{}
			}
			f.described[t.SourceIP] = t.Described
		}
		sum, c := f.tallies[t.SourceIP], t.FlowCounts
		old := sum.FlowCounts
		if format := sum.Format; t.Format == "" { // nothing readable since the last one
			t.Format = format
		}
		sum = t
		sum.FlowCounts = model.FlowCounts{
			Datagrams: old.Datagrams + c.Datagrams, Records: old.Records + c.Records, Sequenced: old.Sequenced + c.Sequenced,
			Lost: old.Lost + c.Lost, Refused: old.Refused + c.Refused, Limited: old.Limited + c.Limited, Dropped: old.Dropped + c.Dropped,
			Malformed: old.Malformed + c.Malformed, Undescribed: old.Undescribed + c.Undescribed, Unscaled: old.Unscaled + c.Unscaled,
		}
		f.tallies[t.SourceIP] = sum
	}
	return nil
}

func (f *fakeStore) EnsureFlowPartitions(context.Context, int) error { return nil }

func (f *fakeStore) FlowDescriptions(context.Context, int64, time.Time) (map[netip.Addr][]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := map[netip.Addr][]byte{}
	for k, v := range f.described {
		out[k] = v
	}
	return out, nil
}

func (f *fakeStore) tally(a netip.Addr) store.FlowTally {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.tallies[a]
}

func (f *fakeStore) stored() (bytes int64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	b, _, _ := totals(f.rows)
	return b
}

var localhost = netip.MustParseAddr("127.0.0.1")

func startCollector(t *testing.T, st *fakeStore, change func(*config.FlowConfig)) (c *Collector, stop func()) {
	t.Helper()
	cfg := config.Default().Flow
	cfg.Listen, cfg.FlushInterval, cfg.SendersInterval = []string{"127.0.0.1:0"}, 20*time.Millisecond, 20*time.Millisecond
	if change != nil {
		change(&cfg)
	}
	c = New(st, 1, cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = c.Run(ctx)
	}()
	eventually(t, "the socket is open", func() bool { return len(c.Addrs()) == 1 })
	var once sync.Once
	stop = func() {
		once.Do(func() {
			cancel()
			select {
			case <-done:
			case <-time.After(20 * time.Second):
				t.Error("the collector does not stop")
			}
		})
	}
	t.Cleanup(stop)
	return c, stop
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(15 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatalf("waited in vain until %s", what)
}

func sendTo(t *testing.T, c *Collector, datagrams ...[]byte) {
	t.Helper()
	conn, err := net.Dial("udp", c.Addrs()[0].String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	for _, d := range datagrams {
		if _, err := conn.Write(d); err != nil {
			t.Fatal(err)
		}
	}
}

func oneDatagram(t *testing.T, seq uint32, flows ...flowsim.Flow) []byte {
	t.Helper()
	e := flowsim.Exporter{Format: "netflow5", Uptime: time.Hour, Seq: seq}
	return must[[][]byte](t)(e.Data(time.Now(), flows))[0]
}

func TestFromTheSocketToTheStore(t *testing.T) {
	st := &fakeStore{senders: map[netip.Addr]store.FlowSender{localhost: {State: model.SourceResolved, DeviceID: 7}}}
	c, _ := startCollector(t, st, nil)
	sendTo(t, c, oneDatagram(t, 1, someFlow()), oneDatagram(t, 5, someFlow()), []byte("GET / HTTP/1.1"))
	eventually(t, "two flows are stored", func() bool { return st.stored() == 3000 })
	eventually(t, "they are counted", func() bool { return st.tally(localhost).Malformed == 1 })
	got := st.tally(localhost)
	if got.Datagrams != 3 || got.Records != 2 || got.Sequenced != 2 || got.Lost != 3 || got.DeviceID != 7 ||
		got.Format != "netflow5" || got.State != model.SourceResolved {
		t.Errorf("%+v", got)
	}
	st.mu.Lock()
	for _, r := range st.rows {
		if r.DeviceID != 7 || r.InIf != 3 || r.OutIf != 7 || r.AppPort != 443 {
			t.Errorf("%+v", r)
		}
	}
	st.mu.Unlock()
}

// What has been added up when the server stops is written before it does.
func TestStoppingWritesWhatIsInHand(t *testing.T) {
	st := &fakeStore{senders: map[netip.Addr]store.FlowSender{localhost: {State: model.SourceResolved, DeviceID: 7}}}
	c, stop := startCollector(t, st, func(f *config.FlowConfig) { f.FlushInterval = time.Hour })
	sendTo(t, c, oneDatagram(t, 1, someFlow()))
	time.Sleep(100 * time.Millisecond)
	if st.stored() != 0 {
		t.Fatal("written before its time")
	}
	stop()
	if st.stored() != 1500 || st.tally(localhost).Datagrams != 1 {
		t.Errorf("%d bytes stored, %+v", st.stored(), st.tally(localhost))
	}
}

func TestStrangersAreCountedAndNotStored(t *testing.T) {
	st := &fakeStore{}
	c, _ := startCollector(t, st, nil)
	sendTo(t, c, oneDatagram(t, 1, someFlow()), oneDatagram(t, 2, someFlow()))
	eventually(t, "both are counted", func() bool { return st.tally(localhost).Refused == 2 })
	if got := st.tally(localhost); got.State != model.SourceUnknown || got.Datagrams != 0 || st.stored() != 0 {
		t.Errorf("%+v", got)
	}

	// Somebody says whose it is.
	st.mu.Lock()
	st.senders = map[netip.Addr]store.FlowSender{localhost: {State: model.SourceResolved, DeviceID: 9, Sampling: 100}}
	st.mu.Unlock()
	c.Reload()
	eventually(t, "it is taken", func() bool {
		sendTo(t, c, oneDatagram(t, 3, someFlow()))
		return st.stored() > 0
	})
	if n := st.stored(); n%150000 != 0 {
		t.Errorf("%d bytes: the rate that was set has not been used", n)
	}

	// And that it is to be ignored again.
	st.mu.Lock()
	st.senders = map[netip.Addr]store.FlowSender{localhost: {State: model.SourceIgnored}}
	st.mu.Unlock()
	time.Sleep(100 * time.Millisecond)
	before := st.stored()
	sendTo(t, c, oneDatagram(t, 4, someFlow()))
	eventually(t, "the state is recorded", func() bool { return st.tally(localhost).State == model.SourceIgnored })
	if st.stored() != before {
		t.Error("stored after it was to be ignored")
	}
}

func TestOneExporterCannotTakeEverything(t *testing.T) {
	st := &fakeStore{senders: map[netip.Addr]store.FlowSender{localhost: {State: model.SourceResolved, DeviceID: 7}}}
	c, _ := startCollector(t, st, func(f *config.FlowConfig) { f.PerSourceRate, f.PerSourceBurst = 0.001, 3 })
	for i := range uint32(10) {
		sendTo(t, c, oneDatagram(t, i, someFlow()))
	}
	eventually(t, "the rest is counted", func() bool { return st.tally(localhost).Limited == 7 })
	eventually(t, "the budget is used", func() bool { return st.stored() == 3*1500 })
}

// While the database is away, traffic is added up in memory, and nothing of it is missing
// when it is back.
func TestADatabaseThatIsAway(t *testing.T) {
	st := &fakeStore{
		senders: map[netip.Addr]store.FlowSender{localhost: {State: model.SourceResolved, DeviceID: 7}},
		hold:    make(chan struct{}), fail: 1,
	}
	c, _ := startCollector(t, st, nil)
	for i := range uint32(50) {
		sendTo(t, c, oneDatagram(t, i, someFlow()))
		time.Sleep(2 * time.Millisecond)
	}
	if st.stored() != 0 {
		t.Fatal("stored already")
	}
	close(st.hold)
	eventually(t, "all of it is stored", func() bool { return st.stored() == 50*1500 })
	if got := st.tally(localhost); got.Datagrams != 50 || got.Dropped != 0 {
		t.Errorf("%+v", got)
	}
}

// Addresses can be invented. Counting each would be a way to fill the memory.
func TestManyStrangers(t *testing.T) {
	c := New(&fakeStore{}, 1, config.FlowConfig{}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	now := time.Now()
	for i := range 5000 {
		c.admit(netip.AddrPortFrom(netip.AddrFrom4([4]byte{172, 16, byte(i >> 8), byte(i)}), 2055), []byte{0, 5}, now)
	}
	if len(c.gates) != maxStrangers || c.strange != 5000-maxStrangers {
		t.Errorf("%d listed, %d not", len(c.gates), c.strange)
	}
	c.tallies(now.Add(time.Hour))
	if len(c.gates) != 0 {
		t.Errorf("%d are never forgotten", len(c.gates))
	}
}

func TestAnAddressThatIsTaken(t *testing.T) {
	busy, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = busy.Close() }()
	st := &fakeStore{senders: map[netip.Addr]store.FlowSender{localhost: {State: model.SourceResolved, DeviceID: 7}}}
	c, _ := startCollector(t, st, func(f *config.FlowConfig) { f.Listen = []string{busy.LocalAddr().String(), "127.0.0.1:0"} })
	sendTo(t, c, oneDatagram(t, 1, someFlow()))
	eventually(t, "the other one is used", func() bool { return st.stored() == 1500 })

	cfg := config.Default().Flow
	cfg.Listen = []string{busy.LocalAddr().String()}
	if err := New(st, 1, cfg, slog.New(slog.NewTextHandler(io.Discard, nil))).Run(context.Background()); err == nil {
		t.Error("nothing to listen on, and no error")
	}
}

// A batch the database will not have ends some time, and is then lost. The exporters it
// came from say so.
func TestABatchTheDatabaseRefuses(t *testing.T) {
	st := &fakeStore{refuse: true}
	c := New(st, 1, config.FlowConfig{}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	a := newAccount(10)
	a.add(7, rec(nil))
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // so that it does not take the minutes it would
	c.store(ctx, batch{id: "x", account: a, tallies: []store.FlowTally{{SourceIP: localhost, LastSeen: time.Now(), FlowCounts: model.FlowCounts{Datagrams: 4}}}})
	if got := st.tally(localhost); got.Dropped != 4 || got.Datagrams != 4 || st.writes != 3 {
		t.Errorf("%+v after %d writes", got, st.writes)
	}
	// Which it is not while the database cannot be reached at all.
	for err, want := range map[error]bool{
		errors.New("closed connection"): true, &pgconn.PgError{Code: "57P01"}: true, &pgconn.PgError{Code: "53300"}: true,
		&pgconn.PgError{Code: "22003"}: false, &pgconn.PgError{Code: "57014"}: false, context.DeadlineExceeded: false,
	} {
		if store.IsUnreachable(err) != want {
			t.Errorf("%v: unreachable is %v", err, !want)
		}
	}
}

// What an exporter says about its records comes every ten minutes or more. A server that is
// started again remembers it, and reads the next datagram.
func TestARestartOfThisServer(t *testing.T) {
	st := &fakeStore{senders: map[netip.Addr]store.FlowSender{localhost: {State: model.SourceResolved, DeviceID: 7}}}
	c, stop := startCollector(t, st, nil)
	l := newLab(t, "netflow9", 100)
	now := time.Now()
	sendTo(t, c, must[[]byte](t)(l.e.Templates(now)), must[[]byte](t)(l.e.SamplingOptions(now)), l.data(now, someFlow()))
	eventually(t, "the first is stored", func() bool { return st.stored() == 150000 })
	stop()

	c, stop = startCollector(t, st, nil)
	sendTo(t, c, l.data(time.Now(), someFlow()))
	eventually(t, "the second is stored", func() bool { return st.stored() == 300000 })
	stop()

	// If the device has been started again too, what it said no longer holds.
	c, stop = startCollector(t, st, nil)
	l.e.Uptime = time.Minute
	sendTo(t, c, l.data(time.Now(), someFlow()))
	eventually(t, "the third waits", func() bool { return st.tally(localhost).Held == 1 })
	stop()
	if st.stored() != 300000 || st.tally(localhost).Undescribed != 1 {
		t.Errorf("%d bytes, %+v", st.stored(), st.tally(localhost))
	}
}

// What an exporter has said about its records is stored with the tallies, and only when it
// has changed. If those are refused it is stored with the next ones.
func TestADescriptionThatWasRefused(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		st := &fakeStore{untold: writeAttempts, senders: map[netip.Addr]store.FlowSender{localhost: {State: model.SourceResolved, DeviceID: 7}}}
		c := New(st, 1, config.FlowConfig{}, slog.New(slog.NewTextHandler(io.Discard, nil)))
		c.senders.Store(&st.senders)
		for range 2 {
			c.decode(datagram{netip.AddrPortFrom(localhost, 1), time.Now(), v9Message(time.Now(), time.Hour, 1, 0, v9Simple(256))})
			c.store(t.Context(), batch{id: "x", account: newAccount(1), tallies: c.tallies(time.Now())})
		}
		if len(st.described[localhost]) == 0 {
			t.Error("what was said is not stored")
		}
	})
}

// A database host that has gone does not refuse anything. It does not answer.
func TestADatabaseThatDoesNotAnswer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		st := &fakeStore{silent: time.Now().Add(3 * time.Hour)}
		c := New(st, 1, config.FlowConfig{}, slog.New(slog.NewTextHandler(io.Discard, nil)))
		a := newAccount(10)
		a.add(7, rec(nil))
		c.store(t.Context(), batch{id: "x", account: a, tallies: []store.FlowTally{{SourceIP: localhost, LastSeen: time.Now(), FlowCounts: model.FlowCounts{Datagrams: 4}}}})
		if got := st.tally(localhost); st.stored() == 0 || got.Dropped != 0 || got.Datagrams != 4 {
			t.Errorf("%d bytes stored, %+v", st.stored(), got)
		}
	})
}
