// Package notifysim receives notifications, so delivery can be tested against
// something that behaves like the real far end.
//
// It exists for the same reason internal/sshsim does. The alternative to a simulator is
// a unit test with a mocked HTTP client, and a mock cannot find the defects this
// subsystem actually has: that a request was shaped wrongly, that a 429 was treated as
// terminal, that a resolve went out with a different dedup key from the trigger it was
// supposed to close, that a digest was built from a query instead of the frozen
// payload. Those are all visible from the receiving end and invisible from the sending
// one.
//
// It also deliberately misbehaves on request. A notification system is mostly judged on
// what it does when the far end is broken, so the receiver can be told to answer 500, to
// answer 429, to hang past the timeout, or to reject with a 400 -- and the test then
// asserts the product retried the first two, gave up on the last, and recorded all four
// somewhere an operator could find them.
package notifysim

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/smtp"
	"strings"
	"sync"
	"time"
)

// Received is one request the receiver accepted.
type Received struct {
	At          time.Time
	Path        string
	Method      string
	ContentType string
	Auth        string
	Headers     http.Header
	Body        []byte

	// Parsed is the body decoded as JSON, when it was JSON.
	Parsed map[string]any
}

// Behaviour tells the receiver how to answer.
type Behaviour struct {
	// Status is the HTTP status to return. Zero means 200, except for the PagerDuty
	// path, which answers 202 as the real one does.
	Status int
	// Body is the response body to return. Empty means a plausible one for the path.
	Body string
	// Delay holds the response back, for testing a client's timeout.
	Delay time.Duration
	// FailTimes answers with Status this many times and then succeeds, which is how a
	// transient outage is simulated: the test asserts the message arrived eventually
	// rather than that a retry happened.
	FailTimes int
}

// Receiver is an HTTP endpoint that accepts webhook, Slack and PagerDuty posts.
type Receiver struct {
	srv *http.Server
	ln  net.Listener

	mu        sync.Mutex
	received  []Received
	behaviour Behaviour
	failsLeft int
}

// NewReceiver starts a receiver on an ephemeral loopback port.
//
// Loopback is what the product's own guard refuses by default, which is the point: a
// test that reaches this receiver has proved the allow-list works, and a test that
// expects a refusal gets one without needing a routable address to aim at.
func NewReceiver() (*Receiver, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	r := &Receiver{ln: ln}
	mux := http.NewServeMux()
	mux.HandleFunc("/", r.handle)
	r.srv = &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = r.srv.Serve(ln) }()
	return r, nil
}

// URL returns the base URL.
func (r *Receiver) URL() string { return "http://" + r.ln.Addr().String() }

// Addr returns host:port.
func (r *Receiver) Addr() string { return r.ln.Addr().String() }

// Close stops the receiver.
func (r *Receiver) Close() error { return r.srv.Close() }

// SetBehaviour changes how the receiver answers.
func (r *Receiver) SetBehaviour(b Behaviour) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.behaviour = b
	r.failsLeft = b.FailTimes
}

// Received returns a copy of everything accepted so far.
func (r *Receiver) Received() []Received {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]Received, len(r.received))
	copy(out, r.received)
	return out
}

// Count returns how many requests arrived.
func (r *Receiver) Count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.received)
}

// Reset clears the log without changing the behaviour.
func (r *Receiver) Reset() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.received = nil
}

// Last returns the most recent request, and whether there was one.
func (r *Receiver) Last() (Received, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.received) == 0 {
		return Received{}, false
	}
	return r.received[len(r.received)-1], true
}

// WaitFor blocks until at least n requests have arrived, or the timeout elapses.
//
// Returns the count seen, so a test that times out can report "wanted 2, saw 1" rather
// than only that it waited. Polling rather than a channel because a test usually wants
// "at least n", and a channel-per-request makes the assertion about ordering as well.
func (r *Receiver) WaitFor(n int, timeout time.Duration) int {
	deadline := time.Now().Add(timeout)
	for {
		if c := r.Count(); c >= n {
			return c
		}
		if time.Now().After(deadline) {
			return r.Count()
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func (r *Receiver) handle(w http.ResponseWriter, req *http.Request) {
	body, _ := io.ReadAll(io.LimitReader(req.Body, 1<<20))

	rec := Received{
		At:          time.Now(),
		Path:        req.URL.Path,
		Method:      req.Method,
		ContentType: req.Header.Get("Content-Type"),
		Auth:        req.Header.Get("Authorization"),
		Headers:     req.Header.Clone(),
		Body:        body,
	}
	var parsed map[string]any
	if json.Unmarshal(body, &parsed) == nil {
		rec.Parsed = parsed
	}

	r.mu.Lock()
	r.received = append(r.received, rec)
	b := r.behaviour
	failing := r.failsLeft > 0
	if failing {
		r.failsLeft--
	}
	r.mu.Unlock()

	if b.Delay > 0 {
		time.Sleep(b.Delay)
	}

	status := b.Status
	if b.FailTimes > 0 && !failing {
		// The transient outage is over.
		status = 0
	}
	if status == 0 {
		if strings.Contains(req.URL.Path, "enqueue") {
			status = http.StatusAccepted
		} else {
			status = http.StatusOK
		}
	}

	respBody := b.Body
	if respBody == "" {
		switch {
		case strings.Contains(req.URL.Path, "enqueue"):
			respBody = `{"status":"success","message":"Event processed","dedup_key":"sim"}`
		default:
			respBody = "ok"
		}
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, respBody)
}

// ---------------------------------------------------------------------------
// SMTP
// ---------------------------------------------------------------------------

// Mail is one message the SMTP sink accepted.
type Mail struct {
	At   time.Time
	From string
	To   []string
	Data string
}

// Subject extracts the Subject header, which is what most assertions want.
func (m Mail) Subject() string {
	for _, line := range strings.Split(m.Data, "\r\n") {
		if strings.HasPrefix(line, "Subject: ") {
			return strings.TrimPrefix(line, "Subject: ")
		}
		if line == "" {
			break
		}
	}
	return ""
}

// HeaderBlock returns everything before the blank line that ends the headers.
//
// Tests assert on this rather than on the whole message, because the distinction is the
// one that matters: "Bcc:" among the headers is an injected recipient, and the same text
// in the body is just text an alert happened to contain.
func (m Mail) HeaderBlock() string {
	if i := strings.Index(m.Data, "\r\n\r\n"); i >= 0 {
		return m.Data[:i]
	}
	return m.Data
}

// Header returns a named header's value.
func (m Mail) Header(name string) string {
	prefix := name + ": "
	for _, line := range strings.Split(m.Data, "\r\n") {
		if strings.HasPrefix(line, prefix) {
			return strings.TrimPrefix(line, prefix)
		}
		if line == "" {
			break
		}
	}
	return ""
}

// SMTPSink is a minimal SMTP server that accepts mail and records it.
//
// It speaks only enough of the protocol to accept a message, and deliberately does NOT
// advertise STARTTLS, which makes it the test fixture for the one refusal in email.go
// that matters: a channel configured for STARTTLS against a server that will not
// upgrade must fail rather than send the password in the clear.
type SMTPSink struct {
	ln net.Listener

	mu       sync.Mutex
	mails    []Mail
	closed   bool
	announce string
}

// NewSMTPSink starts a sink on an ephemeral loopback port. advertiseSTARTTLS is
// deliberately a parameter: both answers are a test case.
func NewSMTPSink(advertiseSTARTTLS bool) (*SMTPSink, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	s := &SMTPSink{ln: ln, announce: "250-SIZE 10485760\r\n250 AUTH PLAIN LOGIN\r\n"}
	if advertiseSTARTTLS {
		s.announce = "250-SIZE 10485760\r\n250-STARTTLS\r\n250 AUTH PLAIN LOGIN\r\n"
	}
	go s.accept()
	return s, nil
}

// Addr returns host:port.
func (s *SMTPSink) Addr() string { return s.ln.Addr().String() }

// Host and Port split the address for a channel configuration.
func (s *SMTPSink) Host() string {
	host, _, _ := net.SplitHostPort(s.ln.Addr().String())
	return host
}

// Port returns the listening port.
func (s *SMTPSink) Port() int {
	_, port, _ := net.SplitHostPort(s.ln.Addr().String())
	var n int
	_, _ = fmt.Sscanf(port, "%d", &n)
	return n
}

// Close stops the sink.
func (s *SMTPSink) Close() error {
	s.mu.Lock()
	s.closed = true
	s.mu.Unlock()
	return s.ln.Close()
}

// Mails returns what was accepted.
func (s *SMTPSink) Mails() []Mail {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Mail, len(s.mails))
	copy(out, s.mails)
	return out
}

// WaitFor blocks until n messages have arrived or the timeout elapses.
func (s *SMTPSink) WaitFor(n int, timeout time.Duration) int {
	deadline := time.Now().Add(timeout)
	for {
		s.mu.Lock()
		c := len(s.mails)
		s.mu.Unlock()
		if c >= n {
			return c
		}
		if time.Now().After(deadline) {
			return c
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func (s *SMTPSink) accept() {
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			s.mu.Lock()
			closed := s.closed
			s.mu.Unlock()
			if closed {
				return
			}
			continue
		}
		go s.serve(conn)
	}
}

func (s *SMTPSink) serve(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))

	// Two writers on purpose. The announcement is assembled at construction time and is
	// not a format string; passing it to Fprintf would make a percent sign in it a
	// verb, which go vet correctly refuses.
	write := func(s string) {
		_, _ = io.WriteString(conn, s)
	}
	write("220 notifysim ESMTP\r\n")

	buf := make([]byte, 0, 4096)
	tmp := make([]byte, 1024)
	readLine := func() (string, error) {
		for {
			if i := indexCRLF(buf); i >= 0 {
				line := string(buf[:i])
				buf = buf[i+2:]
				return line, nil
			}
			n, err := conn.Read(tmp)
			if n > 0 {
				buf = append(buf, tmp[:n]...)
				continue
			}
			if err != nil {
				return "", err
			}
		}
	}

	var mail Mail
	for {
		line, err := readLine()
		if err != nil {
			return
		}
		upper := strings.ToUpper(line)
		switch {
		case strings.HasPrefix(upper, "EHLO"), strings.HasPrefix(upper, "HELO"):
			write("250-notifysim\r\n" + s.announce)
		case strings.HasPrefix(upper, "STARTTLS"):
			// Refused even when advertised: completing a handshake would need a
			// certificate, and the cases this sink is here for do not need one.
			write("454 TLS not available\r\n")
		case strings.HasPrefix(upper, "AUTH"):
			write("235 authenticated\r\n")
		case strings.HasPrefix(upper, "MAIL FROM"):
			mail = Mail{At: time.Now(), From: extractAddr(line)}
			write("250 ok\r\n")
		case strings.HasPrefix(upper, "RCPT TO"):
			addr := extractAddr(line)
			if strings.Contains(addr, "refuse") {
				// A recipient the test wants refused, so the partial-delivery path can
				// be exercised: one bad address on a distribution list must not stop
				// the message reaching everyone else.
				write("550 no such user\r\n")
				continue
			}
			mail.To = append(mail.To, addr)
			write("250 ok\r\n")
		case strings.HasPrefix(upper, "DATA"):
			write("354 go ahead\r\n")
			var data strings.Builder
			for {
				dl, err := readLine()
				if err != nil {
					return
				}
				if dl == "." {
					break
				}
				data.WriteString(dl)
				data.WriteString("\r\n")
			}
			mail.Data = data.String()
			s.mu.Lock()
			s.mails = append(s.mails, mail)
			s.mu.Unlock()
			write("250 queued\r\n")
		case strings.HasPrefix(upper, "QUIT"):
			write("221 bye\r\n")
			return
		case strings.HasPrefix(upper, "RSET"):
			mail = Mail{}
			write("250 ok\r\n")
		case strings.HasPrefix(upper, "NOOP"):
			write("250 ok\r\n")
		default:
			write("502 not implemented\r\n")
		}
	}
}

func indexCRLF(b []byte) int {
	for i := 0; i+1 < len(b); i++ {
		if b[i] == '\r' && b[i+1] == '\n' {
			return i
		}
	}
	return -1
}

func extractAddr(line string) string {
	start := strings.Index(line, "<")
	end := strings.LastIndex(line, ">")
	if start >= 0 && end > start {
		return line[start+1 : end]
	}
	if i := strings.Index(line, ":"); i >= 0 {
		return strings.TrimSpace(line[i+1:])
	}
	return strings.TrimSpace(line)
}

// SelfTest proves the sink speaks enough SMTP to accept a message, so a failing
// delivery test can be attributed to the product rather than to the fixture.
func (s *SMTPSink) SelfTest() error {
	return smtp.SendMail(s.Addr(), nil, "sim@local", []string{"to@local"},
		[]byte("Subject: selftest\r\n\r\nbody\r\n"))
}

// NewReceiverOn starts a receiver on a given address, for the shell harness, which
// needs a port it chose rather than one it has to discover.
func NewReceiverOn(addr string) (*Receiver, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	r := &Receiver{ln: ln}
	mux := http.NewServeMux()
	mux.HandleFunc("/", r.handle)
	r.srv = &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = r.srv.Serve(ln) }()
	return r, nil
}

// NewSMTPSinkOn starts a sink on a given address, for the same reason.
func NewSMTPSinkOn(addr string, advertiseSTARTTLS bool) (*SMTPSink, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	s := &SMTPSink{ln: ln, announce: "250-SIZE 10485760\r\n250 AUTH PLAIN LOGIN\r\n"}
	if advertiseSTARTTLS {
		s.announce = "250-SIZE 10485760\r\n250-STARTTLS\r\n250 AUTH PLAIN LOGIN\r\n"
	}
	go s.accept()
	return s, nil
}
