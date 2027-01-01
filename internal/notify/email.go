package notify

import (
	"cmp"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"mime"
	"net"
	"net/mail"
	"net/smtp"
	"net/textproto"
	"os"
	"strings"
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
	timeout time.Duration // for one answer of the server
	// For the conversation until the message has been handed over, and for the verdict on it
	// after that. Zero is the usual.
	talkFor, verdictFor time.Duration
}

// A server that answers each command just in time could otherwise go on for as long as it has
// recipients. And one that looks into a message before it takes it, for viruses or spam, needs
// longer for that answer than for any other, and may deliver the message although nobody waited
// for it: then every attempt is another copy.
const (
	defaultTalkFor    = 5 * time.Minute
	defaultVerdictFor = 5 * time.Minute
)

var errTooSlow = errors.New("the SMTP server was too slow; the whole conversation took longer than a message may take")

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
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	limit := time.AfterFunc(cmp.Or(s.talkFor, defaultTalkFor), func() { cancel(errTooSlow) })
	defer limit.Stop()
	// refused is what becomes of a message that the server did not take. If it may answer
	// otherwise later, it is asked again. What it refuses for good is not: it would be the same
	// answer each time, and to a filter it looks like somebody who does not listen.
	refused := func(what string, err error) Result {
		again := temporary(err)
		if errors.Is(context.Cause(ctx), errTooSlow) {
			err = errTooSlow // and not that the connection is closed, which was us
		}
		r := Result{Outcome: model.DeliveryFailed, StatusCode: smtpCode(err), Err: fmt.Errorf("%s: %w", what, scrubErr(err, ch.Secret))}
		if again {
			r.Outcome, r.Retryable = model.DeliveryRetrying, true
		}
		return r
	}

	client, conn, err := s.dial(ctx, ch, addr)
	if err != nil {
		if errors.Is(err, ErrBlocked) {
			return Result{Outcome: model.DeliveryBlocked, Err: err, Retryable: false}
		}
		if errors.Is(context.Cause(ctx), errTooSlow) {
			err = errTooSlow
		}
		return Result{Outcome: model.DeliveryRetrying, Err: err, Retryable: true,
			StatusCode: smtpCode(err), Unreached: true}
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
			if temporary(err) {
				r := refused("the login to the SMTP server could not be completed", err)
				r.Unreached = true
				return r
			}
			// Bad credentials will be bad next time too. Retrying a rejected login
			// every thirty minutes is also how an account gets locked out.
			return refused("the SMTP server rejected the login", err)
		}
	}

	from, _ := mail.ParseAddress(c.From)
	if err := client.Mail(from.Address); err != nil {
		return refused("the SMTP server did not accept the sender "+from.Address, err)
	}
	var accepted int
	var putOff, waiting, refusals []string
	for _, to := range c.To {
		a, err := mail.ParseAddress(to)
		if err != nil {
			continue
		}
		if err := client.Rcpt(a.Address); err != nil {
			if hungUp(err) {
				// Nobody is refused by that, and there is nobody left to ask about the others.
				return refused("the SMTP server ended the conversation at the recipient "+a.Address, err)
			}
			why := fmt.Sprintf("%s: %v", a.Address, err)
			if temporary(err) {
				// Greylisting among other things, where a server turns away everything it has
				// not seen before and takes it at the next attempt. Or a mailbox is full.
				putOff, waiting = append(putOff, to), append(waiting, why)
				continue
			}
			// One bad recipient must not stop the message reaching the others. A
			// distribution list with a departed colleague on it is the normal case,
			// and failing the whole delivery over it means nobody is told anything.
			refusals = append(refusals, why)
			continue
		}
		accepted++
	}
	if accepted == 0 && len(putOff) > 0 {
		return Result{
			Outcome:   model.DeliveryRetrying,
			Err:       fmt.Errorf("the SMTP server accepts no recipient at the moment: %s", strings.Join(append(waiting, refusals...), "; ")),
			Retryable: true,
			Refused:   true,
		}
	}
	if accepted == 0 {
		return Result{
			Outcome:   model.DeliveryFailed,
			Err:       fmt.Errorf("every recipient was refused: %s", strings.Join(refusals, "; ")),
			Retryable: false,
			Refused:   true,
		}
	}

	w, err := client.Data()
	if err != nil {
		return refused("the SMTP server did not accept the message", err)
	}
	if _, err := w.Write(msg); err != nil {
		return refused("the SMTP server did not take the whole message", err)
	}
	// From the final dot on it is the server that has the message. It is waited for longer now,
	// and no longer than that.
	limit.Stop()
	conn.timeout = max(s.timeout, cmp.Or(s.verdictFor, defaultVerdictFor))
	if err := w.Close(); err != nil {
		var reply *textproto.Error
		if errors.As(err, &reply) {
			return refused("the SMTP server did not accept the message", err)
		}
		r := refused("the SMTP server was given the message and did not say whether it accepts it", err)
		r.MaybeDelivered = true
		return r
	}
	conn.timeout = s.timeout
	_ = client.Quit()

	res := Result{Outcome: model.DeliverySent, StatusCode: 250, PutOff: putOff}
	if len(waiting)+len(refusals) > 0 {
		// Delivered, but not to everyone. Recorded on the successful attempt rather
		// than swallowed, because "it was sent" and "it was sent to four of five
		// people" are different answers to the question asked after an outage.
		res.Response = "accepted " + itoa(accepted) + " of " + itoa(len(c.To)) + " recipients"
		if len(waiting) > 0 {
			res.Response += "; not yet, and tried again: " + strings.Join(waiting, "; ")
		}
		if len(refusals) > 0 {
			res.Response += "; refused: " + strings.Join(refusals, "; ")
		}
		res.Response = truncate(res.Response, 512)
	}
	return res
}

// address is the bare address of a recipient as it was configured.
func address(who string) string {
	if a, err := mail.ParseAddress(who); err == nil {
		return a.Address
	}
	return who
}

// temporary reports whether a server may give another answer to the same thing later. A reply
// that begins with 4 asks for that, and where the connection was lost there was no answer.
// What the mail library itself refuses to do, such as a login in the clear, stays refused.
func temporary(err error) bool {
	var reply *textproto.Error
	if errors.As(err, &reply) {
		return reply.Code >= 400 && reply.Code < 500
	}
	return hungUp(err)
}

// hungUp reports whether a conversation is over: the connection is gone, the server has fallen
// silent or says nothing that makes sense, or it has announced with a 421 that it leaves.
func hungUp(err error) bool {
	var reply *textproto.Error
	if errors.As(err, &reply) {
		return reply.Code == 421
	}
	var network net.Error
	var nonsense textproto.ProtocolError
	return errors.As(err, &network) || errors.As(err, &nonsense) ||
		errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, net.ErrClosed)
}

// connect opens a connection that closes with ctx, and on which a server that falls silent is
// given up after the timeout. Without that, a mail server that accepts the connection and
// never says anything would hold up every notification there is, for ever.
func (s emailSender) connect(ctx context.Context, dialer *net.Dialer, addr string) (*impatientConn, error) {
	raw, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	context.AfterFunc(ctx, func() { _ = raw.Close() })
	return &impatientConn{Conn: raw, timeout: s.timeout}, nil
}

// impatientConn gives every read and every write its own time limit. A server that has once let
// one pass is not listened to again: the mail library goes on to say goodbye, and would wait
// as long for the answer to that.
type impatientConn struct {
	net.Conn
	timeout time.Duration
	silent  error
}

func (c *impatientConn) Read(b []byte) (int, error) {
	if c.silent != nil {
		return 0, c.silent
	}
	if c.timeout > 0 {
		_ = c.SetReadDeadline(time.Now().Add(c.timeout))
	}
	n, err := c.Conn.Read(b)
	if errors.Is(err, os.ErrDeadlineExceeded) {
		c.silent = err
	}
	return n, err
}

func (c *impatientConn) Write(b []byte) (int, error) {
	if c.timeout > 0 {
		_ = c.SetWriteDeadline(time.Now().Add(c.timeout))
	}
	return c.Conn.Write(b)
}

// greet begins the conversation. Asked for an extension before that, the mail library says
// hello itself and keeps to itself that it failed, and a server that hung up would pass for
// one that has no logins.
func greet(conn net.Conn, host string) (*smtp.Client, error) {
	client, err := smtp.NewClient(conn, host)
	if err != nil {
		conn.Close()
		return nil, err
	}
	if err := client.Hello("localhost"); err != nil {
		client.Close()
		return nil, fmt.Errorf("the SMTP server did not return the greeting: %w", err)
	}
	return client, nil
}

// dial opens the connection in the configured TLS mode. The second result is what is below the
// encryption, if there is any.
func (s emailSender) dial(ctx context.Context, ch Target, addr string) (*smtp.Client, *impatientConn, error) {
	c := ch.Config
	mode := c.TLSMode
	if mode == "" {
		mode = tlsStartTLS
	}
	dialer := s.guard.SMTPDialer(s.timeout, c.SMTPHost)

	if mode == tlsImplicit {
		raw, err := s.connect(ctx, dialer, addr)
		if err != nil {
			return nil, nil, err
		}
		conn := tls.Client(raw, &tls.Config{ServerName: c.SMTPHost, MinVersion: tls.VersionTLS12})
		if err := conn.HandshakeContext(ctx); err != nil {
			raw.Close()
			return nil, nil, fmt.Errorf("the TLS handshake failed: %w", err)
		}
		client, err := greet(conn, c.SMTPHost)
		return client, raw, err
	}

	raw, err := s.connect(ctx, dialer, addr)
	if err != nil {
		return nil, nil, err
	}
	client, err := greet(raw, c.SMTPHost)
	if err != nil {
		return nil, nil, err
	}
	if mode == tlsNone {
		return client, raw, nil
	}
	if ok, _ := client.Extension("STARTTLS"); !ok {
		client.Close()
		// The decision this file exists to make. See the header.
		return nil, nil, errors.New("the server does not offer STARTTLS; refusing to continue " +
			"in the clear because the login would cross the network unencrypted. Set tls_mode " +
			"to none if that is genuinely intended")
	}
	if err := client.StartTLS(&tls.Config{ServerName: c.SMTPHost, MinVersion: tls.VersionTLS12}); err != nil {
		client.Close()
		return nil, nil, fmt.Errorf("STARTTLS failed: %w", err)
	}
	return client, raw, nil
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
	id, err := messageID(ch, from.Address, ns)
	if err != nil {
		return nil, err
	}
	writeHeader(&b, "Message-ID", id)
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

// messageID builds a globally unique identifier for one message, which is the same whenever the
// same message is sent again.
//
// A server may have delivered what it did not confirm, and a mail client that sees a repeated
// Message-ID shows it once. For the same reason it is made from everything that the message
// says, with its times, and from the channel: a second Vantage that sends from the same domain
// numbers its alerts as well, and one that took another's identifier would silently not be
// displayed.
func messageID(ch Target, fromAddr string, ns []model.Notification) (string, error) {
	domain := "vantage"
	if at := strings.LastIndex(fromAddr, "@"); at >= 0 && at+1 < len(fromAddr) {
		domain = fromAddr[at+1:]
	}
	said, err := json.Marshal(ns)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(fmt.Appendf(said, "%d %s", ch.ID, fromAddr))
	return fmt.Sprintf("<vantage.%x@%s>", sum[:16], domain), nil
}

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
	var reply *textproto.Error
	if errors.As(err, &reply) {
		return reply.Code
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
