package notify

import (
	"bufio"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pratapdalai/vantage-nms/internal/model"
)

const (
	silence = "silence"
	hangUp  = "hang up"
)

// mailServer answers as it is told to: answer is given each line, and what it returns empty is
// answered as by a server that takes everything. The lines of a message are given to it as well,
// behind a bar, and not answered.
func mailServer(t *testing.T, answer func(line string) string) *net.TCPAddr {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	serve := func(conn net.Conn) {
		defer conn.Close()
		fmt.Fprint(conn, "220 test\r\n")
		data := false
		for in := bufio.NewScanner(conn); in.Scan(); {
			line := in.Text()
			if data && line != "." {
				answer("| " + line)
				continue
			}
			reply := answer(line)
			if reply == "" {
				verb, _, _ := strings.Cut(line, " ")
				reply = map[string]string{"EHLO": "250-test\r\n250 AUTH PLAIN", "AUTH": "235 ok", "DATA": "354 go on"}[verb]
				if reply == "" {
					reply = "250 ok"
				}
			}
			data = strings.HasPrefix(reply, "354")
			switch reply {
			case hangUp:
				return
			case silence:
				continue
			}
			fmt.Fprint(conn, reply+"\r\n")
		}
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go serve(conn)
		}
	}()
	return ln.Addr().(*net.TCPAddr)
}

func TestWhatAMailServerRefusesForNowIsTriedAgain(t *testing.T) {
	const a, b, c = "RCPT TO:<a@example.net>", "RCPT TO:<b@example.net>", "RCPT TO:<c@example.net>"
	for name, test := range map[string]struct {
		answers   map[string]string // by how the line begins
		want      model.DeliveryOutcome
		unreached bool
		says      string // in the error, or in what is noted about a delivery
		putOff    string
		maybe     bool
	}{
		"nothing wrong": {want: model.DeliverySent},

		"greylisted":                     {answers: map[string]string{"RCPT": "450 4.2.0 try again later"}, want: model.DeliveryRetrying, says: `450 "4.2.0 try again later"`},
		"one for now, the others not":    {answers: map[string]string{a: "550 no", b: "451 later", c: "550 no"}, want: model.DeliveryRetrying, says: "accepts no recipient at the moment"},
		"nobody is known there":          {answers: map[string]string{"RCPT": "550 no such user"}, want: model.DeliveryFailed, says: "every recipient was refused"},
		"one accepted":                   {answers: map[string]string{a: "450 later", c: "550 no"}, want: model.DeliverySent, says: "accepted 1 of 3 recipients; not yet, and tried again: a@example.net", putOff: "a@example.net"},
		"silent at a recipient":          {answers: map[string]string{a: silence}, want: model.DeliveryRetrying, says: "ended the conversation at the recipient a@"},
		"gone at the second recipient":   {answers: map[string]string{b: hangUp}, want: model.DeliveryRetrying, says: "ended the conversation at the recipient b@"},
		"leaves at the second recipient": {answers: map[string]string{b: "421 closing"}, want: model.DeliveryRetrying, says: "ended the conversation at the recipient b@"},

		"login wrong":         {answers: map[string]string{"AUTH": "535 5.7.8 bad credentials"}, want: model.DeliveryFailed, says: "rejected the login"},
		"login not now":       {answers: map[string]string{"AUTH": "454 4.7.0 temporary authentication failure"}, want: model.DeliveryRetrying, unreached: true, says: "could not be completed"},
		"silent at the login": {answers: map[string]string{"AUTH": silence}, want: model.DeliveryRetrying, unreached: true, says: "could not be completed"},
		"gone at the login":   {answers: map[string]string{"AUTH": hangUp}, want: model.DeliveryRetrying, unreached: true, says: "could not be completed"},

		"gone at the greeting": {answers: map[string]string{"EHLO": hangUp}, want: model.DeliveryRetrying, unreached: true, says: "did not return the greeting"},
		"sender refused":       {answers: map[string]string{"MAIL": "550 5.7.60 not allowed to send as this sender"}, want: model.DeliveryFailed, says: "did not accept the sender v@example.net"},
		"sender not now":       {answers: map[string]string{"MAIL": "451 later"}, want: model.DeliveryRetrying, says: "did not accept the sender"},
		"message refused":      {answers: map[string]string{"DATA": "554 no"}, want: model.DeliveryFailed, says: "did not accept the message"},
		"message not now":      {answers: map[string]string{"DATA": "451 later"}, want: model.DeliveryRetrying, says: "did not accept the message"},

		"content refused":             {answers: map[string]string{".": "554 rejected as spam"}, want: model.DeliveryFailed, says: `554 "rejected as spam"`},
		"content not now":             {answers: map[string]string{".": "451 later"}, want: model.DeliveryRetrying, says: "did not accept the message"},
		"leaves instead of a verdict": {answers: map[string]string{".": "421 closing"}, want: model.DeliveryRetrying, says: "did not accept the message"},
		"silent about the content":    {answers: map[string]string{".": silence}, want: model.DeliveryRetrying, maybe: true, says: "did not say whether"},
		"gone with the content":       {answers: map[string]string{".": hangUp}, want: model.DeliveryRetrying, maybe: true, says: "did not say whether"},

		"has no logins": {answers: map[string]string{"EHLO": "250 test"}, want: model.DeliveryFailed, says: "no AUTH support"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var recipients, unanswered atomic.Int32
			at := mailServer(t, func(line string) string {
				if strings.HasPrefix(line, "RCPT") {
					recipients.Add(1)
				}
				for begin, reply := range test.answers {
					if strings.HasPrefix(line, begin) {
						if reply == silence {
							unanswered.Add(1)
						}
						return reply
					}
				}
				return ""
			})
			// Long where nobody is silent, so that a slow computer does not count as silence.
			timeout := 30 * time.Second
			for _, reply := range test.answers {
				if reply == silence {
					timeout = 2 * time.Second
				}
			}
			r := emailSender{guard: testGuard(), timeout: timeout, verdictFor: timeout}.Send(t.Context(), Target{
				Kind: model.ChannelEmail, Secret: "the-password",
				Config: model.ChannelConfig{SMTPHost: "127.0.0.1", SMTPPort: at.Port, SMTPUser: "vantage", TLSMode: tlsNone,
					From: "v@example.net", To: []string{"a@example.net", "b@example.net", "c@example.net"}},
			}, []model.Notification{sampleAlert(model.SevMajor, "x")})

			said := r.Response
			if r.Err != nil {
				said = r.Err.Error()
			}
			if r.Outcome != test.want || r.Retryable != (test.want == model.DeliveryRetrying) || r.Unreached != test.unreached || !strings.Contains(said, test.says) ||
				r.MaybeDelivered != test.maybe || strings.Join(r.PutOff, " ") != test.putOff {
				t.Errorf("%+v", r)
			}
			if r.Outcome == model.DeliveryRetrying && strings.Contains(said, "rejected") {
				t.Errorf("says that something was rejected: %s", said)
			}
			if unanswered.Load() > 1 || test.answers[a] == silence && recipients.Load() != 1 {
				t.Errorf("went on asking a server that had fallen silent, about %d recipients", recipients.Load())
			}
		})
	}
}

// The mail library says goodbye after a failure, and waits for the answer.
func TestAServerThatFellSilentIsNotWaitedForAgain(t *testing.T) {
	ours, theirs := net.Pipe()
	t.Cleanup(func() { ours.Close(); theirs.Close() })
	c := &impatientConn{Conn: ours, timeout: time.Millisecond}
	if _, err := c.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal(err)
	}
	c.timeout = time.Hour
	again := make(chan error, 1)
	go func() { _, err := c.Read(make([]byte, 1)); again <- err }()
	select {
	case err := <-again:
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Error(err)
		}
	case <-time.After(20 * time.Second):
		t.Error("still waiting")
	}
}

func mailConfig(port int, to ...string) model.ChannelConfig {
	return model.ChannelConfig{SMTPHost: "127.0.0.1", SMTPPort: port, TLSMode: tlsNone, From: "v@example.net", To: to}
}

func TestAServerThatIsSlowAtEveryStepIsGivenUpInTheEnd(t *testing.T) {
	t.Parallel()
	at := mailServer(t, func(string) string { time.Sleep(300 * time.Millisecond); return "" })
	to := make([]string, 20)
	for i := range to {
		to[i] = fmt.Sprintf("r%d@example.net", i)
	}
	r := emailSender{guard: testGuard(), timeout: time.Minute, talkFor: 2 * time.Second}.Send(t.Context(),
		Target{Config: mailConfig(at.Port, to...)}, []model.Notification{sampleAlert(model.SevMajor, "x")})
	if r.Outcome != model.DeliveryRetrying || !r.Retryable || r.MaybeDelivered || !errors.Is(r.Err, errTooSlow) {
		t.Errorf("%+v", r)
	}
}

// A server that looks for viruses before it answers takes longer for that than for the rest,
// and has the message meanwhile.
func TestTheVerdictOnAMessageIsWaitedForLonger(t *testing.T) {
	t.Parallel()
	const timeout = 5 * time.Second
	at := mailServer(t, func(line string) string {
		if line == "." {
			time.Sleep(timeout + time.Second)
		}
		return ""
	})
	r := emailSender{guard: testGuard(), timeout: timeout, talkFor: timeout}.Send(t.Context(),
		Target{Config: mailConfig(at.Port, "a@example.net")}, []model.Notification{sampleAlert(model.SevMajor, "x")})
	if r.Outcome != model.DeliverySent {
		t.Errorf("%+v", r)
	}
}

func TestAMessageThatIsSentAgainKeepsItsIdentifier(t *testing.T) {
	n := sampleAlert(model.SevMajor, "x")
	later := n
	later.At = n.At.Add(time.Nanosecond)
	id := func(channel int64, n model.Notification) string {
		msg, err := buildMessage(Target{ID: channel, Config: mailConfig(25, "a@example.net")}, []model.Notification{n})
		if err != nil {
			t.Fatal(err)
		}
		_, after, _ := strings.Cut(string(msg), "\r\nMessage-ID: ")
		id, _, _ := strings.Cut(after, "\r\n")
		return id
	}
	if a, b := id(1, n), id(1, n); a != b || !strings.HasSuffix(a, "@example.net>") {
		t.Errorf("%q and then %q", a, b)
	}
	if id(1, n) == id(2, n) || id(1, n) == id(1, later) {
		t.Error("two different messages have the same identifier, and a mail program shows only one of them")
	}
}

// postOffice is a mail server that remembers who was sent what, and refuses for the moment
// whoever is named in busy.
type postOffice struct {
	mu    sync.Mutex
	busy  string
	to    []string // of the message under way
	asked map[string]int
	log   []string
}

func (p *postOffice) answer(line string) string {
	p.mu.Lock()
	defer p.mu.Unlock()
	if who, ok := strings.CutPrefix(line, "RCPT TO:<"); ok {
		who = who[:1]
		p.asked[who]++
		if who == p.busy {
			return "450 4.2.0 try again later"
		}
		p.to = append(p.to, who)
	}
	if strings.HasPrefix(line, "MAIL") {
		p.to = nil
	}
	if about, ok := strings.CutPrefix(line, "| Subject: [Vantage MAJOR] "); ok {
		p.log = append(p.log, strings.Join(p.to, "+")+" "+about)
	}
	return ""
}

func (p *postOffice) sent() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return strings.Join(p.log, ", ")
}

func (p *postOffice) turnAway(who string) { p.mu.Lock(); defer p.mu.Unlock(); p.busy = who }

func TestARecipientWhoWasPutOffGetsEverythingOnceAndInOrder(t *testing.T) {
	l := newLab(t)
	p := &postOffice{busy: "b", asked: map[string]int{}}
	l.exec(`UPDATE notify_channels SET kind = 'email', config = $2 WHERE id = $1`, l.channel, mailConfig(mailServer(t, p.answer).Port, "Asha <a@example.net>", "Bob <b@example.net>"))
	d := l.dispatcher("a")
	again := func() {
		t.Helper()
		l.exec(`UPDATE notify_outbox SET next_attempt_at = now() WHERE tenant_id = $1`, l.tenant)
		l.dispatch(d)
	}
	id := l.alert("")
	l.notify(model.NotifyAlertFire, id)
	l.dispatch(d)
	if got := one[string](l, `SELECT state || ' ' || attempts || ' ' || array_to_string(retry_to, ' ') || ' ' || (sent_at IS NOT NULL) FROM notify_outbox WHERE alert_id = $1`, id); got != "pending 1 b@example.net true" {
		t.Fatalf("the message is %q", got)
	}
	again()
	// The end comes. Those who know of the alert do not wait until the last one does.
	l.resolve(id)
	l.notify(model.NotifyAlertResolve, id)
	l.exec(`UPDATE notify_outbox SET next_attempt_at = now() + interval '1 hour' WHERE alert_id = $1 AND kind = 'alert.fire'`, id)
	l.dispatch(d)
	if got := p.sent(); got != "a MAJOR: alert 1, a Resolved: alert 1" || p.asked["a"] != 2 || p.asked["b"] != 2 {
		t.Fatalf("sent %q, having asked for %v", got, p.asked)
	}
	l.exec(`UPDATE notify_outbox SET next_attempt_at = now() WHERE alert_id = $1 AND kind = 'alert.resolve'`, id)
	l.dispatch(d) // the end still waits for the announcement, for the one who has neither
	if p.asked["b"] != 2 {
		t.Error("the end was sent to somebody who has not been told of the alert")
	}
	p.turnAway("")
	again()
	again()
	if got := p.sent(); got != "a MAJOR: alert 1, a Resolved: alert 1, b MAJOR: alert 1, b Resolved: alert 1" {
		t.Errorf("sent %q", got)
	}
	if got := l.all(id); got != "alert.fire sent, alert.resolve sent" {
		t.Errorf("recorded %q", got)
	}
}

func TestOneFullMailboxDoesNotMakeAMessageFail(t *testing.T) {
	for _, before := range []int{3, 4} { // with one more attempt after this one, and with none
		l := newLab(t)
		p := &postOffice{busy: "b", asked: map[string]int{}}
		l.exec(`UPDATE notify_channels SET kind = 'email', config = $2 WHERE id = $1`, l.channel, mailConfig(mailServer(t, p.answer).Port, "a@example.net", "b@example.net"))
		id := l.alert("")
		l.notify(model.NotifyAlertFire, id)
		l.exec(`UPDATE notify_outbox SET attempts = $2 WHERE tenant_id = $1`, l.tenant, before)
		l.resolve(id)
		l.notify(model.NotifyAlertResolve, id)
		l.exec(`UPDATE notify_outbox SET next_attempt_at = now() + interval '1 hour' WHERE tenant_id = $1 AND kind = 'alert.resolve'`, l.tenant)
		d := l.dispatcher("a")
		for range 2 {
			l.dispatch(d)
			l.exec(`UPDATE notify_outbox SET next_attempt_at = now() WHERE tenant_id = $1 AND kind = 'alert.fire'`, l.tenant)
		}
		if got := l.all(id); got != "alert.fire sent, alert.resolve pending" {
			t.Errorf("after %d attempts: recorded %q", before, got)
		}
		if n := one[int](l, `SELECT consec_failures FROM notify_channels WHERE id = $1`, l.channel); n != 0 {
			t.Errorf("after %d attempts: the channel counts %d failures, and everybody else had the message", before, n)
		}
		if n := one[int](l, `SELECT count(*) FROM notify_deliveries WHERE channel_id = $1 AND outcome = 'failed' AND error LIKE 'gave up after 5 attempts:%b@example.net%MAJOR: alert 1'`, l.channel); n != 1 {
			t.Errorf("after %d attempts: %d rows of the delivery log name who was missed", before, n)
		}
	}
}

// A mail server that cannot be reached is a failure of the channel, whoever the message is for.
func TestARelayThatIsGoneIsNotAFullMailbox(t *testing.T) {
	l := newLab(t)
	p := &postOffice{busy: "b", asked: map[string]int{}}
	at := mailServer(t, p.answer).Port
	config := func(port int) {
		t.Helper()
		l.exec(`UPDATE notify_channels SET kind = 'email', config = $2 WHERE id = $1`, l.channel, mailConfig(port, "a@example.net", "b@example.net"))
	}
	config(at)
	id := l.alert("")
	l.notify(model.NotifyAlertFire, id)
	d := l.dispatcher("a")
	l.dispatch(d)
	config(1)
	l.exec(`UPDATE notify_outbox SET next_attempt_at = now() WHERE tenant_id = $1`, l.tenant)
	l.dispatch(d)
	if n := one[int](l, `SELECT consec_failures FROM notify_channels WHERE id = $1`, l.channel); n != 1 {
		t.Errorf("the channel counts %d failures, want 1", n)
	}
}

// Who is taken off a channel is not sent what was still owed, and who is new not what is old.
func TestWhoGetsWhatWasPutOff(t *testing.T) {
	for _, c := range []struct {
		to, only, notYet []string
		now, later       string
	}{
		{to: []string{"a@x", "b@x"}, now: "[a@x b@x]", later: "[]"},
		{to: []string{"a@x", "Bob <B@x>", "new@x"}, only: []string{"b@x", "gone@x"}, now: "[Bob <B@x>]", later: "[]"},
		{to: []string{"a@x"}, only: []string{"gone@x"}, now: "[]", later: "[]"},
		{to: []string{"a@x", "b@x"}, notYet: []string{"b@x"}, now: "[a@x]", later: "[b@x]"},
		{to: []string{"a@x", "b@x", "c@x"}, only: []string{"b@x", "c@x"}, notYet: []string{"b@x"}, now: "[c@x]", later: "[b@x]"},
	} {
		now, later := recipients(c.to, c.only, c.notYet)
		if fmt.Sprint(now) != c.now || fmt.Sprint(later) != c.later {
			t.Errorf("%+v: now %v, later %v", c, now, later)
		}
	}
}

func TestAMessageForSomeIsNotMixedWithOneForAll(t *testing.T) {
	l := newLab(t)
	p := &postOffice{busy: "b", asked: map[string]int{}}
	l.exec(`UPDATE notify_channels SET kind = 'email', config = $2 WHERE id = $1`, l.channel, mailConfig(mailServer(t, p.answer).Port, "a@example.net", "b@example.net"))
	l.exec(`UPDATE notify_routes SET max_per_message = 20 WHERE id = $1`, l.route)
	d := l.dispatcher("a")
	first, second := l.alert(""), l.alert("")
	l.notify(model.NotifyAlertFire, first)
	l.dispatch(d)
	p.turnAway("")

	// One of these is for everybody, and the other not yet for the one who was put off.
	l.resolve(first)
	l.notify(model.NotifyAlertResolve, first)
	l.notify(model.NotifyAlertFire, second)
	l.dispatch(d)
	if got := p.sent(); got != "a MAJOR: alert 1, a+b MAJOR: alert 2, a Resolved: alert 1" {
		t.Fatalf("sent %q", got)
	}
	// What only he is owed comes in one message, and the news for everybody in another.
	l.notify(model.NotifyAlertFire, l.alert(""))
	l.exec(`UPDATE notify_outbox SET next_attempt_at = now() WHERE tenant_id = $1`, l.tenant)
	l.dispatch(d)
	if got := p.sent(); !strings.HasSuffix(got, ", b MAJOR: alert 1 and 1 more, a+b MAJOR: alert 3") {
		t.Errorf("sent %q", got)
	}
}
