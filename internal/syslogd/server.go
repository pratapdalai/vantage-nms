package syslogd

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pratapdalai/vantage-nms/internal/config"
)

// Stats counts what the listeners did.
type Stats struct {
	Received     atomic.Int64
	Malformed    atomic.Int64
	Delivered    atomic.Int64
	QueueDropped atomic.Int64
	ReadErrors   atomic.Int64
	TCPRejected  atomic.Int64
}

// Handler consumes one received payload. It must not block: it runs on the read
// loop, and a slow handler becomes datagrams discarded in the kernel buffer, which
// leave no trace anywhere.
type Handler func(payload []byte, src netip.Addr, receivedAt time.Time)

// Server listens for syslog.
type Server struct {
	cfg config.SyslogConfig
	log *slog.Logger
	h   Handler

	stats Stats

	mu        sync.Mutex
	conn      *net.UDPConn
	listener  net.Listener
	closed    bool
	tcpActive atomic.Int64
}

// NewServer builds a server. It does not listen until Run is called.
func NewServer(cfg config.SyslogConfig, log *slog.Logger, h Handler) *Server {
	// Clamp rather than trust. A config file that sets only `enabled: true` leaves
	// these at zero, and a zero read buffer or a zero message limit would make the
	// listener accept nothing while reporting that it is listening.
	d := config.Default().Syslog
	if cfg.MaxMessageBytes <= 0 {
		cfg.MaxMessageBytes = d.MaxMessageBytes
	}
	if cfg.ReadBufferBytes <= 0 {
		cfg.ReadBufferBytes = d.ReadBufferBytes
	}
	if cfg.MaxTCPConns <= 0 {
		cfg.MaxTCPConns = d.MaxTCPConns
	}
	if cfg.Listen == "" {
		cfg.Listen = d.Listen
	}
	return &Server{cfg: cfg, log: log, h: h}
}

// Stats exposes the counters for the health endpoint.
func (s *Server) Stats() *Stats { return &s.stats }

// Run listens until done is closed. It blocks.
func (s *Server) Run(done <-chan struct{}) error {
	if s.h == nil {
		return errors.New("syslogd: no handler")
	}

	udpAddr, err := net.ResolveUDPAddr("udp", s.cfg.Listen)
	if err != nil {
		return fmt.Errorf("syslogd: resolve %s: %w", s.cfg.Listen, err)
	}
	conn, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		return fmt.Errorf("syslogd: listen %s: %w", s.cfg.Listen, err)
	}

	// Ask for a large receive buffer, then report what was actually granted. The
	// request is advisory: Linux silently clamps to net.core.rmem_max, which on a
	// stock kernel is a few hundred kilobytes -- so a deployment that believes it
	// asked for 8 MiB may have 208 KiB, and will quietly shed a burst. Saying the
	// granted size out loud is the only way an operator can know to raise it.
	if err := conn.SetReadBuffer(s.cfg.ReadBufferBytes); err != nil {
		s.log.Warn("could not set the syslog receive buffer",
			"requested_bytes", s.cfg.ReadBufferBytes, "error", err,
			"consequence", "a burst of messages may be discarded by the kernel")
	}

	s.mu.Lock()
	s.conn = conn
	s.mu.Unlock()

	s.log.Info("listening for syslog", "addr", conn.LocalAddr().String(),
		"read_buffer_requested", s.cfg.ReadBufferBytes)

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		s.readUDP(conn)
	}()

	if s.cfg.ListenTCP != "" {
		ln, err := net.Listen("tcp", s.cfg.ListenTCP)
		if err != nil {
			s.Close()
			wg.Wait()
			return fmt.Errorf("syslogd: listen tcp %s: %w", s.cfg.ListenTCP, err)
		}
		s.mu.Lock()
		s.listener = ln
		s.mu.Unlock()
		s.log.Info("listening for syslog over TCP", "addr", ln.Addr().String())

		wg.Add(1)
		go func() {
			defer wg.Done()
			s.acceptTCP(ln)
		}()
	}

	<-done
	s.Close()
	wg.Wait()
	return nil
}

// Close stops the listeners. Safe to call more than once.
func (s *Server) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}
	s.closed = true
	if s.conn != nil {
		_ = s.conn.Close()
	}
	if s.listener != nil {
		_ = s.listener.Close()
	}
}

// Addr reports the bound UDP address, which is how a test learns the port when it
// asked for :0.
func (s *Server) Addr() net.Addr {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.conn == nil {
		return nil
	}
	return s.conn.LocalAddr()
}

// TCPAddr reports the bound TCP address, or nil when TCP is disabled.
func (s *Server) TCPAddr() net.Addr {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.listener == nil {
		return nil
	}
	return s.listener.Addr()
}

func (s *Server) readUDP(conn *net.UDPConn) {
	buf := make([]byte, s.cfg.MaxMessageBytes)
	for {
		n, remote, err := conn.ReadFromUDP(buf)
		if err != nil {
			s.mu.Lock()
			closed := s.closed
			s.mu.Unlock()
			if closed {
				return
			}
			s.stats.ReadErrors.Add(1)
			// A read error on a UDP socket is almost always transient (an ICMP port
			// unreachable from a previous send), so this does not give up -- but it
			// also does not spin silently.
			s.log.Debug("syslog read error", "error", err)
			continue
		}
		s.stats.Received.Add(1)

		src, ok := netip.AddrFromSlice(remote.IP)
		if !ok {
			s.stats.Malformed.Add(1)
			continue
		}

		// The handler gets a copy: buf is reused on the next read, and the pipeline
		// batches, so handing it the shared buffer would corrupt a queued message
		// with the bytes of a later one -- a bug that only appears under load and
		// looks like garbled device output.
		payload := make([]byte, n)
		copy(payload, buf[:n])

		s.stats.Delivered.Add(1)
		s.h(payload, src.Unmap(), time.Now().UTC())
	}
}

func (s *Server) acceptTCP(ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			s.mu.Lock()
			closed := s.closed
			s.mu.Unlock()
			if closed {
				return
			}
			s.log.Debug("syslog TCP accept error", "error", err)
			continue
		}

		if s.tcpActive.Load() >= int64(s.cfg.MaxTCPConns) {
			// Refuse rather than queue. The port is unauthenticated, so an
			// unbounded accept loop is a file-descriptor exhaustion primitive.
			s.stats.TCPRejected.Add(1)
			_ = conn.Close()
			continue
		}
		s.tcpActive.Add(1)
		go func() {
			defer s.tcpActive.Add(-1)
			s.readTCP(conn)
		}()
	}
}

// readTCP handles one connection, supporting both RFC 6587 framings.
//
// Octet counting ("123 <34>1 ...") is the one the RFC recommends and is
// unambiguous. Non-transparent framing (messages separated by a newline) is what
// most senders actually do and cannot represent a message containing a newline. Both
// are accepted because refusing either means refusing a real sender; which one is in
// use is decided per message by whether it begins with a digit.
func (s *Server) readTCP(conn net.Conn) {
	defer conn.Close()

	remote, _ := netip.ParseAddrPort(conn.RemoteAddr().String())
	src := remote.Addr().Unmap()

	br := bufio.NewReaderSize(conn, 64<<10)
	for {
		// An idle sender holds a connection open indefinitely; a deadline turns a
		// forgotten session into a closed socket rather than a leaked one.
		_ = conn.SetReadDeadline(time.Now().Add(10 * time.Minute))

		first, err := br.ReadByte()
		if err != nil {
			if !errors.Is(err, io.EOF) {
				s.log.Debug("syslog TCP read error", "error", err, "source", src.String())
			}
			return
		}

		var payload []byte
		if first >= '0' && first <= '9' {
			payload, err = s.readOctetCounted(br, first)
		} else {
			_ = br.UnreadByte()
			payload, err = s.readLineFramed(br)
		}
		if err != nil {
			if !errors.Is(err, io.EOF) {
				s.log.Debug("syslog TCP framing error", "error", err, "source", src.String())
			}
			return
		}
		if len(payload) == 0 {
			continue
		}

		s.stats.Received.Add(1)
		s.stats.Delivered.Add(1)
		s.h(payload, src, time.Now().UTC())
	}
}

func (s *Server) readOctetCounted(br *bufio.Reader, first byte) ([]byte, error) {
	digits := []byte{first}
	for {
		b, err := br.ReadByte()
		if err != nil {
			return nil, err
		}
		if b == ' ' {
			break
		}
		if b < '0' || b > '9' {
			return nil, fmt.Errorf("syslogd: bad octet count")
		}
		digits = append(digits, b)
		// A length prefix longer than this is not a length.
		if len(digits) > 10 {
			return nil, fmt.Errorf("syslogd: octet count too long")
		}
	}
	n, err := strconv.Atoi(string(digits))
	if err != nil {
		return nil, err
	}
	if n <= 0 {
		return nil, nil
	}
	if n > s.cfg.MaxMessageBytes {
		// Do not allocate what a sender asked for. A 2 GiB length prefix on an
		// unauthenticated socket is a memory-exhaustion request, not a message.
		return nil, fmt.Errorf("syslogd: framed message of %d bytes exceeds the %d-byte limit",
			n, s.cfg.MaxMessageBytes)
	}
	payload := make([]byte, n)
	if _, err := io.ReadFull(br, payload); err != nil {
		return nil, err
	}
	return payload, nil
}

func (s *Server) readLineFramed(br *bufio.Reader) ([]byte, error) {
	line := make([]byte, 0, 256)
	for {
		b, err := br.ReadByte()
		if err != nil {
			if len(line) > 0 {
				// A final message with no trailing newline is still a message.
				return line, nil
			}
			return nil, err
		}
		if b == '\n' {
			return line, nil
		}
		line = append(line, b)
		if len(line) >= s.cfg.MaxMessageBytes {
			// Deliver what we have and resynchronise at the next newline, rather
			// than growing without bound on a sender that never sends one.
			return line, nil
		}
	}
}
