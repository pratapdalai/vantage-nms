package syslogd

import (
	"fmt"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/pratapdalai/vantage-nms/internal/config"
)

// collector is a Handler that records what the listener delivered.
type collector struct {
	mu   sync.Mutex
	msgs [][]byte
	srcs []netip.Addr
}

func (c *collector) handle(payload []byte, src netip.Addr, _ time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	cp := make([]byte, len(payload))
	copy(cp, payload)
	c.msgs = append(c.msgs, cp)
	c.srcs = append(c.srcs, src)
}

func (c *collector) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.msgs)
}

func (c *collector) at(i int) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if i >= len(c.msgs) {
		return ""
	}
	return string(c.msgs[i])
}

// waitFor polls until the collector has n messages or the deadline passes. UDP
// delivery is asynchronous even over loopback, so a bare sleep either flakes or is
// slower than it needs to be.
func (c *collector) waitFor(t *testing.T, n int) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if c.count() >= n {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %d messages; got %d", n, c.count())
}

// startServer brings a listener up on an ephemeral port and tears it down with the test.
func startServer(t *testing.T, cfg config.SyslogConfig, h Handler) *Server {
	t.Helper()
	if cfg.Listen == "" {
		cfg.Listen = "127.0.0.1:0"
	}
	srv := NewServer(cfg, discardLogger(), h)

	done := make(chan struct{})
	errCh := make(chan error, 1)
	go func() { errCh <- srv.Run(done) }()

	deadline := time.Now().Add(3 * time.Second)
	for srv.Addr() == nil && time.Now().Before(deadline) {
		select {
		case err := <-errCh:
			t.Fatalf("listener failed to start: %v", err)
		default:
		}
		time.Sleep(5 * time.Millisecond)
	}
	if srv.Addr() == nil {
		t.Fatal("listener never bound")
	}

	t.Cleanup(func() {
		close(done)
		select {
		case <-errCh:
		case <-time.After(3 * time.Second):
			t.Error("listener did not shut down")
		}
	})
	return srv
}

func TestUDPDatagramReachesTheHandler(t *testing.T) {
	c := &collector{}
	srv := startServer(t, config.SyslogConfig{}, c.handle)

	conn, err := net.Dial("udp", srv.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	const line = "<34>Jun 15 03:14:15 core-sw-1 sshd[1]: hello"
	if _, err := conn.Write([]byte(line)); err != nil {
		t.Fatal(err)
	}

	c.waitFor(t, 1)
	if got := c.at(0); got != line {
		t.Errorf("delivered %q, want %q", got, line)
	}
	if got := srv.Stats().Received.Load(); got != 1 {
		t.Errorf("received counter = %d, want 1", got)
	}
}

func TestEachDatagramGetsItsOwnBuffer(t *testing.T) {
	// The defect this guards: the read loop reuses one buffer, so handing the
	// handler a slice of it would let a later datagram overwrite an earlier queued
	// one. It only shows up under load, and the symptom is garbled device output
	// that looks like a device problem.
	c := &collector{}
	srv := startServer(t, config.SyslogConfig{}, c.handle)

	conn, err := net.Dial("udp", srv.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	const n = 50
	for i := 0; i < n; i++ {
		msg := fmt.Sprintf("<34>Jun 15 03:14:15 host tag: message number %d", i)
		if _, err := conn.Write([]byte(msg)); err != nil {
			t.Fatal(err)
		}
	}

	// UDP may legitimately lose some over loopback under load; the assertion is
	// about corruption, not delivery, so wait for a majority and check those.
	deadline := time.Now().Add(3 * time.Second)
	for c.count() < n && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if c.count() == 0 {
		t.Fatal("no messages arrived at all")
	}

	seen := map[string]bool{}
	for i := 0; i < c.count(); i++ {
		got := c.at(i)
		if seen[got] {
			t.Fatalf("message %q was delivered twice: the read buffer is being shared", got)
		}
		seen[got] = true
		var num int
		if _, err := fmt.Sscanf(got, "<34>Jun 15 03:14:15 host tag: message number %d", &num); err != nil {
			t.Fatalf("delivered a corrupted message %q", got)
		}
	}
}

func TestTCPNewlineFraming(t *testing.T) {
	c := &collector{}
	srv := startServer(t, config.SyslogConfig{ListenTCP: "127.0.0.1:0"}, c.handle)
	if srv.TCPAddr() == nil {
		t.Fatal("TCP listener never bound")
	}

	conn, err := net.Dial("tcp", srv.TCPAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	_, err = conn.Write([]byte("<34>Jun 15 03:14:15 host tag: first\n<34>Jun 15 03:14:16 host tag: second\n"))
	if err != nil {
		t.Fatal(err)
	}

	c.waitFor(t, 2)
	if got := c.at(0); got != "<34>Jun 15 03:14:15 host tag: first" {
		t.Errorf("first = %q", got)
	}
	if got := c.at(1); got != "<34>Jun 15 03:14:16 host tag: second" {
		t.Errorf("second = %q", got)
	}
}

func TestTCPOctetCountedFraming(t *testing.T) {
	// RFC 6587's recommended framing, and the only one that can carry a message
	// containing a newline.
	c := &collector{}
	srv := startServer(t, config.SyslogConfig{ListenTCP: "127.0.0.1:0"}, c.handle)

	conn, err := net.Dial("tcp", srv.TCPAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	body := "<34>Jun 15 03:14:15 host tag: line one\nline two"
	if _, err := fmt.Fprintf(conn, "%d %s", len(body), body); err != nil {
		t.Fatal(err)
	}

	c.waitFor(t, 1)
	if got := c.at(0); got != body {
		t.Errorf("delivered %q, want the whole framed body %q", got, body)
	}
}

func TestAnAbsurdOctetCountIsRefusedNotAllocated(t *testing.T) {
	// A length prefix on an unauthenticated socket is an allocation request from a
	// stranger. Honouring "2000000000 " would be a memory-exhaustion primitive.
	c := &collector{}
	srv := startServer(t, config.SyslogConfig{
		ListenTCP:       "127.0.0.1:0",
		MaxMessageBytes: 1024,
	}, c.handle)

	conn, err := net.Dial("tcp", srv.TCPAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	if _, err := conn.Write([]byte("2000000000 x")); err != nil {
		t.Fatal(err)
	}

	// The connection is dropped and nothing is delivered. Give it a moment to be
	// sure nothing arrives late.
	time.Sleep(200 * time.Millisecond)
	if n := c.count(); n != 0 {
		t.Errorf("delivered %d messages for an oversized frame, want 0", n)
	}
}

func TestTCPConnectionsAreCapped(t *testing.T) {
	c := &collector{}
	srv := startServer(t, config.SyslogConfig{
		ListenTCP:   "127.0.0.1:0",
		MaxTCPConns: 2,
	}, c.handle)

	var keep []net.Conn
	defer func() {
		for _, cn := range keep {
			cn.Close()
		}
	}()

	for i := 0; i < 2; i++ {
		cn, err := net.Dial("tcp", srv.TCPAddr().String())
		if err != nil {
			t.Fatal(err)
		}
		keep = append(keep, cn)
		// Send a byte so the connection is definitely established and counted.
		_, _ = cn.Write([]byte("<34>Jun 15 03:14:15 h t: x\n"))
	}
	c.waitFor(t, 2)

	// The third is accepted by the kernel and then closed by the server, so the
	// observable effect is the rejection counter rather than a dial failure.
	cn, err := net.Dial("tcp", srv.TCPAddr().String())
	if err == nil {
		keep = append(keep, cn)
		_, _ = cn.Write([]byte("<34>Jun 15 03:14:15 h t: third\n"))
	}

	deadline := time.Now().Add(2 * time.Second)
	for srv.Stats().TCPRejected.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got := srv.Stats().TCPRejected.Load(); got == 0 {
		t.Error("a connection beyond the cap was not counted as rejected")
	}
}

func TestZeroConfigStillListens(t *testing.T) {
	// A config file that sets only `enabled: true` leaves every other field zero. A
	// zero max-message size would make the listener accept nothing while reporting
	// that it is listening, which is the worst of both.
	c := &collector{}
	srv := startServer(t, config.SyslogConfig{Listen: "127.0.0.1:0"}, c.handle)

	conn, err := net.Dial("udp", srv.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	if _, err := conn.Write([]byte("<34>Jun 15 03:14:15 host tag: zero config")); err != nil {
		t.Fatal(err)
	}
	c.waitFor(t, 1)
}

func TestCloseIsIdempotent(t *testing.T) {
	srv := NewServer(config.SyslogConfig{Listen: "127.0.0.1:0"}, discardLogger(), func([]byte, netip.Addr, time.Time) {})
	// Closing a server that never ran, twice, must not panic -- shutdown races with
	// a bind failure in the real wiring.
	srv.Close()
	srv.Close()
}
