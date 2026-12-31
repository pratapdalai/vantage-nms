package notify

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"html"
	"mime"
	"net"
	"net/mail"
	"net/smtp"
	"strings"
	"sync/atomic"
	"time"

	"github.com/pratapdalai/vantage-nms/internal/model"
)

// Mail, over SMTP. The enterprise floor: every organisation has it, and it is the only
// channel here that reaches somebody who has not been given an account on anything.
//
// Two things in this file are security rather than formatting.
//
// The first is that there is no opportunistic TLS. The modes are starttls, implicit and
// none, and starttls fails if the server will not upgrade rather than continuing in the
// clear. Opportunistic encryption is the default in a lot of mail tooling and it is the
// shape of a credential leak: the operator chose TLS, the server declined, the library
// carried on, and the SMTP password crossed the network in base64 every five minutes
// for a year. If somebody genuinely has a relay with no TLS they can say "none" and
// mean it, which at least leaves a record of the decision.
//
// The second is header injection. A subject line here carries an alert summary, which
// carries a device hostname -- and on a discovered estate a hostname is whatever the
// device's sysName says it is, which is to say whatever was configured on the device by
// whoever configured it. A carriage return in that name would end the Subject header
// and begin a new one, and "Bcc:" is a header. So every header value is stripped of
// CR, LF and NUL, and non-ASCII subjects are encoded rather than passed through.

type emailSender struct {
	guard   Guard
	timeout time.Duration
}

func (emailSender) Kind() model.ChannelKind { return model.ChannelEmail }

const (
	tlsStartTLS = "starttls"
	tlsImplicit = "implicit"
	tlsNone     = "none"
)

func (s emailSender) Validate(ctx context.Context, ch Target) error {
	c := ch.Config
	if strings.TrimSpace(c.SMTPHost) == "" {
		return errors.New("an email channel needs an SMTP host")
	}
	if c.SMTPPort <= 0 || c.SMTPPort > 65535 {
		return errors.New("the SMTP port must be between 1 and 65535")
	}
	if strings.TrimSpace(c.From) == "" {
		return errors.New("an email channel needs a from address")
	}
	if _, err := mail.ParseAddress(c.From); err != nil {
		return fmt.Errorf("the from address %q is not a valid address: %w", c.From, err)
	}
	if len(c.To) == 0 {
		return errors.New("an email channel needs at least one recipient")
	}
	for _, to := range c.To {
		if _, err := mail.ParseAddress(to); err != nil {
			return fmt.Errorf("the recipient %q is not a valid address: %w", to, err)
		}
	}
	switch c.TLSMode {
	case "", tlsStartTLS, tlsImplicit:
	case tlsNone:
		if c.SMTPUser != "" {
			// net/smtp refuses PLAIN over an unencrypted connection, and it is right
			// to. Saying so here means the operator finds out while configuring rather
			// than from a delivery that never arrives.
			return errors.New("a username cannot be sent over an unencrypted connection; " +
				"use starttls or implicit TLS, or remove the username")
		}
	default:
		return fmt.Errorf("tls_mode is %q; it must be %s, %s or %s",
			c.TLSMode, tlsStartTLS, tlsImplicit, tlsNone)
	}
	if c.SMTPUser != "" && ch.Secret == "" {
		return errors.New("an SMTP username was given with no password")
	}
	// The host is checked the same way a webhook URL is: a relay on the internal
	// network is ordinary, and one on the loopback interface is this server.
	return s.guard.CheckHost(ctx, c.SMTPHost)
}

func (s emailSender) Send(ctx context.Context, ch Target, ns []model.Notification) Result {
	if len(ns) == 0 {
		return Result{Outcome: model.DeliveryDropped, Err: errors.New("nothing to send")}
	}
	c := ch.Config
	addr := net.JoinHostPort(c.SMTPHost, itoa(c.SMTPPort))

	msg, err := buildMessage(ch, ns)
	if err != nil {
		// A message that cannot be built will not build on the next attempt either.
		return Result{Outcome: model.DeliveryFailed, Err: err, Retryable: false}
	}

	// The mail library knows nothing of contexts. Closing the connection is what ends a
	// conversation that is to be over, and it is closed when this returns in any case.
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	client, err := s.dial(ctx, ch, addr)
	if err != nil {
		if errors.Is(err, ErrBlocked) {
			return Result{Outcome: model.DeliveryBlocked, Err: err, Retryable: false}
		}
		return Result{Outcome: model.DeliveryRetrying, Err: err, Retryable: true}
	}
	defer client.Close()

	if c.SMTPUser != "" {
		ok, _ := client.Extension("AUTH")
		if !ok {
			return Result{
				Outcome:   model.DeliveryFailed,
				Err:       errors.New("the server advertises no AUTH support but a username is configured"),
				Retryable: false,
			}
		}
		auth := smtp.PlainAuth("", c.SMTPUser, ch.Secret, c.SMTPHost)
		if err := client.Auth(auth); err != nil {
			// Bad credentials will be bad next time too. Retrying a rejected login
			// every thirty minutes is also how an account gets locked out.
			return Result{
				Outcome:   model.DeliveryFailed,
				Err:       fmt.Errorf("the SMTP server rejected the login: %w", scrubErr(err, ch.Secret)),
				Retryable: false,
			}
		}
	}

	from, _ := mail.ParseAddress(c.From)
	if err := client.Mail(from.Address); err != nil {
		return Result{Outcome: model.DeliveryRetrying, Err: err, Retryable: true,
			StatusCode: smtpCode(err)}
	}
	var accepted int
	var refusals []string
	for _, to := range c.To {
		a, err := mail.ParseAddress(to)
		if err != nil {
			continue
		}
		if err := client.Rcpt(a.Address); err != nil {
			// One bad recipient must not stop the message reaching the others. A
			// distribution list with a departed colleague on it is the normal case,
			// and failing the whole delivery over it means nobody is told anything.
			refusals = append(refusals, fmt.Sprintf("%s: %v", a.Address, err))
			continue
		}
		accepted++
	}
	if accepted == 0 {
		return Result{
			Outcome:   model.DeliveryFailed,
			Err:       fmt.Errorf("every recipient was refused: %s", strings.Join(refusals, "; ")),
			Retryable: false,
		}
	}

	w, err := client.Data()
	if err != nil {
		return Result{Outcome: model.DeliveryRetrying, Err: err, Retryable: true}
	}
	if _, err := w.Write(msg); err != nil {
		return Result{Outcome: model.DeliveryRetrying, Err: err, Retryable: true}
	}
	if err := w.Close(); err != nil {
		return Result{Outcome: model.DeliveryRetrying, Err: err, Retryable: true}
	}
	_ = client.Quit()

	res := Result{Outcome: model.DeliverySent, StatusCode: 250}
	if len(refusals) > 0 {
		// Delivered, but not to everyone. Recorded on the successful attempt rather
		// than swallowed, because "it was sent" and "it was sent to four of five
		// people" are different answers to the question asked after an outage.
		res.Response = truncate("accepted "+itoa(accepted)+" of "+itoa(len(c.To))+
			" recipients; refused: "+strings.Join(refusals, "; "), 512)
	}
	return res
}

// connect opens a connection that closes with ctx, and on which a server that falls silent is
// given up after the timeout. Without that, a mail server that accepts the connection and
// never says anything would hold up every notification there is, for ever.
func (s emailSender) connect(ctx context.Context, dialer *net.Dialer, addr string) (net.Conn, error) {
	raw, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	context.AfterFunc(ctx, func() { _ = raw.Close() })
	return &impatientConn{Conn: raw, timeout: s.timeout}, nil
}

// impatientConn gives every read and every write its own time limit.
type impatientConn struct {
	net.Conn
	timeout time.Duration
}

func (c *impatientConn) Read(b []byte) (int, error) {
	if c.timeout > 0 {
		_ = c.SetReadDeadline(time.Now().Add(c.timeout))
	}
	return c.Conn.Read(b)
}

func (c *impatientConn) Write(b []byte) (int, error) {
	if c.timeout > 0 {
		_ = c.SetWriteDeadline(time.Now().Add(c.timeout))
	}
	return c.Conn.Write(b)
}

// dial opens the connection in the configured TLS mode.
func (s emailSender) dial(ctx context.Context, ch Target, addr string) (*smtp.Client, error) {
	c := ch.Config
	mode := c.TLSMode
	if mode == "" {
		mode = tlsStartTLS
	}
	dialer := s.guard.SMTPDialer(s.timeout, c.SMTPHost)

	if mode == tlsImplicit {
		raw, err := s.connect(ctx, dialer, addr)
		if err != nil {
			return nil, err
		}
		conn := tls.Client(raw, &tls.Config{ServerName: c.SMTPHost, MinVersion: tls.VersionTLS12})
		if err := conn.HandshakeContext(ctx); err != nil {
			raw.Close()
			return nil, fmt.Errorf("the TLS handshake failed: %w", err)
		}
		return smtp.NewClient(conn, c.SMTPHost)
	}

	raw, err := s.connect(ctx, dialer, addr)
	if err != nil {
		return nil, err
	}
	client, err := smtp.NewClient(raw, c.SMTPHost)
	if err != nil {
		raw.Close()
		return nil, err
	}
	if mode == tlsNone {
		return client, nil
	}
	if ok, _ := client.Extension("STARTTLS"); !ok {
		client.Close()
		// The decision this file exists to make. See the header.
		return nil, errors.New("the server does not offer STARTTLS; refusing to continue " +
			"in the clear because the login would cross the network unencrypted. Set tls_mode " +
			"to none if that is genuinely intended")
	}
	if err := client.StartTLS(&tls.Config{ServerName: c.SMTPHost, MinVersion: tls.VersionTLS12}); err != nil {
		client.Close()
		return nil, fmt.Errorf("STARTTLS failed: %w", err)
	}
	return client, nil
}

// buildMessage assembles a multipart/alternative message: plain text for every client
// and an HTML part for the ones that render it.
//
// Both parts carry the same facts. The HTML part is not the real message with the text
// part as a fallback -- an operator reading the plain text in a terminal mail client at
// 3am is a first-class reader, and a plain part that says "please view in HTML" is how
// a product tells that person it was not built for them.
func buildMessage(ch Target, ns []model.Notification) ([]byte, error) {
	c := ch.Config
	from, err := mail.ParseAddress(c.From)
	if err != nil {
		return nil, err
	}
	var tos []string
	for _, to := range c.To {
		if a, err := mail.ParseAddress(to); err == nil {
			tos = append(tos, a.String())
		}
	}
	if len(tos) == 0 {
		return nil, errors.New("no valid recipient")
	}

	worst := worstSeverity(ns)
	subject := batchTitle(ns)
	if len(ns) == 1 {
		subject = ns[0].Title
	}
	// The severity is in the subject as a word because a mail client sorts and filters
	// on the subject, and an operator's rule that files critical faults into a folder
	// has nothing else to match on.
	subject = fmt.Sprintf("[Vantage %s] %s", strings.ToUpper(string(worst)), subject)

	boundary := fmt.Sprintf("vantage-%x", time.Now().UnixNano())

	var b strings.Builder
	writeHeader(&b, "From", from.String())
	writeHeader(&b, "To", strings.Join(tos, ", "))
	writeHeader(&b, "Subject", encodeSubject(subject))
	writeHeader(&b, "Date", time.Now().Format(time.RFC1123Z))
	// A message with no Message-ID is penalised or refused outright by a good number of
	// relays and filters, and it is the identifier a mail client threads on -- without
	// it a resolve cannot be attached to the fire it closes, whatever References says.
	// The domain is taken from the from address so the identifier belongs to a domain
	// the operator actually configured.
	writeHeader(&b, "Message-ID", messageID(from.Address))
	writeHeader(&b, "MIME-Version", "1.0")
	// Auto-Submitted stops a vacation responder replying to every alert, and stops a
	// ticketing system opening a case per message. Both have happened to every
	// monitoring deployment that left it off.
	writeHeader(&b, "Auto-Submitted", "auto-generated")
	writeHeader(&b, "X-Vantage-Severity", string(worst))
	writeHeader(&b, "X-Vantage-Count", itoa(len(ns)))
	if len(ns) == 1 && ns[0].AlertID > 0 {
		// Lets a mail client thread a resolve under the fire it closes.
		writeHeader(&b, "References", fmt.Sprintf("<alert-%d@vantage>", ns[0].AlertID))
	}
	writeHeader(&b, "Content-Type", `multipart/alternative; boundary="`+boundary+`"`)
	b.WriteString("\r\n")

	b.WriteString("--" + boundary + "\r\n")
	b.WriteString("Content-Type: text/plain; charset=utf-8\r\n")
	b.WriteString("Content-Transfer-Encoding: 8bit\r\n\r\n")
	b.WriteString(plainBody(ns))
	b.WriteString("\r\n")

	b.WriteString("--" + boundary + "\r\n")
	b.WriteString("Content-Type: text/html; charset=utf-8\r\n")
	b.WriteString("Content-Transfer-Encoding: 8bit\r\n\r\n")
	b.WriteString(htmlBody(ns))
	b.WriteString("\r\n")

	b.WriteString("--" + boundary + "--\r\n")
	return []byte(b.String()), nil
}

// messageID builds a globally unique identifier for one message.
//
// Uniqueness comes from the clock in nanoseconds plus a counter, because two messages
// built in the same nanosecond on the same host would otherwise collide -- and a mail
// client that sees a repeated Message-ID is entitled to treat the second as a duplicate
// it has already shown, which is a notification silently not displayed.
func messageID(fromAddr string) string {
	domain := "vantage"
	if at := strings.LastIndex(fromAddr, "@"); at >= 0 && at+1 < len(fromAddr) {
		domain = fromAddr[at+1:]
	}
	n := atomic.AddUint64(&messageIDSeq, 1)
	return fmt.Sprintf("<vantage.%x.%x@%s>", time.Now().UnixNano(), n, domain)
}

var messageIDSeq uint64

// flatten collapses a value that is meant to occupy one line.
//
// Applied to the title where it is written into a message BODY, not only into a header.
// A carriage return there cannot inject a header -- the part's headers are already
// closed -- but it can introduce blank lines and, given a known boundary, MIME
// structure. The boundary is unguessable, so this is defence in depth rather than a
// fix for a reachable bug; it costs one function and removes the whole class.
func flatten(s string) string {
	return strings.NewReplacer("\r\n", " ", "\r", " ", "\n", " ", "\x00", "").Replace(s)
}

// writeHeader emits one header with its value stripped of anything that would end it.
//
// This is the header-injection control. See the file header for why a device hostname
// is untrusted input.
func writeHeader(b *strings.Builder, name, value string) {
	value = strings.NewReplacer("\r", " ", "\n", " ", "\x00", "").Replace(value)
	b.WriteString(name)
	b.WriteString(": ")
	b.WriteString(value)
	b.WriteString("\r\n")
}

// encodeSubject RFC 2047-encodes a subject that is not plain ASCII, so a device named
// in another script arrives readable rather than as mojibake.
func encodeSubject(s string) string {
	for _, r := range s {
		if r > 127 {
			return mime.QEncoding.Encode("utf-8", s)
		}
	}
	return s
}

func plainBody(ns []model.Notification) string {
	var b strings.Builder
	if len(ns) > 1 {
		fmt.Fprintf(&b, "%d notifications\r\n", len(ns))
		b.WriteString(strings.Repeat("=", 60) + "\r\n\r\n")
	}
	for i, n := range ns {
		if i > 0 {
			b.WriteString("\r\n" + strings.Repeat("-", 60) + "\r\n\r\n")
		}
		fmt.Fprintf(&b, "%s\r\n\r\n", flatten(n.Title))
		fmt.Fprintf(&b, "Severity: %s\r\n", strings.ToUpper(string(n.Severity)))
		fmt.Fprintf(&b, "At: %s\r\n", n.At.UTC().Format("2006-01-02 15:04:05 MST"))
		if n.Body != "" {
			b.WriteString("\r\n")
			for _, line := range strings.Split(n.Body, "\n") {
				b.WriteString(line + "\r\n")
			}
		}
		if n.URL != "" {
			fmt.Fprintf(&b, "\r\nOpen in Vantage: %s\r\n", n.URL)
		}
	}
	return b.String()
}

// htmlBody renders the same facts with inline styles, because a mail client strips a
// stylesheet.
//
// Every interpolation goes through html.EscapeString. A device hostname in an HTML mail
// body is the same untrusted string as it is in a header, and a mail client that
// renders HTML will render a script tag in a device's description exactly as asked.
func htmlBody(ns []model.Notification) string {
	var b strings.Builder
	b.WriteString(`<!DOCTYPE html><html><body style="margin:0;padding:16px;` +
		`font:14px/1.5 -apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;color:#1a1d21">`)
	if len(ns) > 1 {
		fmt.Fprintf(&b, `<p style="margin:0 0 16px;font-weight:600">%d notifications</p>`, len(ns))
	}
	for _, n := range ns {
		colour := model.SeverityColour(n.Severity)
		fmt.Fprintf(&b, `<div style="border-left:4px solid %s;padding:0 0 0 12px;margin:0 0 20px">`, colour)
		// The severity is a word, in text, as well as the colour of the bar. A reader
		// who cannot distinguish the hues, or whose client strips the style attribute,
		// still gets it.
		fmt.Fprintf(&b, `<p style="margin:0 0 4px"><strong style="color:%s">%s</strong> `+
			`<span style="color:#5a6672">%s</span></p>`,
			colour, html.EscapeString(strings.ToUpper(string(n.Severity))),
			html.EscapeString(n.At.UTC().Format("2006-01-02 15:04 MST")))
		fmt.Fprintf(&b, `<p style="margin:0 0 8px;font-size:15px;font-weight:600">%s</p>`,
			html.EscapeString(n.Title))
		if n.Body != "" {
			fmt.Fprintf(&b, `<pre style="margin:0;padding:8px 10px;background:#f4f6f8;`+
				`border-radius:4px;font:12px/1.5 ui-monospace,Menlo,Consolas,monospace;`+
				`white-space:pre-wrap">%s</pre>`, html.EscapeString(n.Body))
		}
		if n.URL != "" {
			fmt.Fprintf(&b, `<p style="margin:8px 0 0"><a href="%s" style="color:#2a6fb5">`+
				`Open in Vantage</a></p>`, html.EscapeString(n.URL))
		}
		b.WriteString(`</div>`)
	}
	b.WriteString(`</body></html>`)
	return b.String()
}

// scrubErr keeps a password out of an error string that is about to be stored.
func scrubErr(err error, secret string) error {
	if err == nil {
		return nil
	}
	if s := scrub(err.Error(), secret); s != err.Error() {
		return errors.New(s)
	}
	return err
}

// smtpCode pulls the numeric reply out of a net/smtp error, which carries it as text.
func smtpCode(err error) int {
	if err == nil {
		return 0
	}
	s := err.Error()
	if len(s) >= 3 && s[0] >= '2' && s[0] <= '5' {
		n := 0
		for i := 0; i < 3; i++ {
			if s[i] < '0' || s[i] > '9' {
				return 0
			}
			n = n*10 + int(s[i]-'0')
		}
		return n
	}
	return 0
}

func itoa(n int) string { return fmt.Sprintf("%d", n) }
