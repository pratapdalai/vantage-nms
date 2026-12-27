package notify

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/pratapdalai/vantage-nms/internal/model"
	"github.com/pratapdalai/vantage-nms/internal/notifysim"
)

// The simulator listens on loopback, which the product's own guard refuses by default.
// Every test here therefore names it as an allowed host, which is also a check that the
// exception reaches the dialer -- an allow-list honoured only by the save-time check
// would let all of these fail at the socket.
func testGuard() Guard {
	return Guard{AllowPrivate: true, AllowHosts: []string{"127.0.0.1", "localhost"}}
}

func sampleAlert(sev model.Severity, title string) model.Notification {
	return model.Notification{
		Kind: model.NotifyAlertFire, Severity: sev,
		Title: title, Body: "Device: core-sw-1\nRule: Interface down",
		DeviceID: 7, DeviceHostname: "core-sw-1", DeviceIP: "10.0.0.1",
		SiteName: "London DC", IfName: "GigabitEthernet1/0/3",
		AlertID: 42, RuleName: "Interface down", Metric: "if_oper_status",
		At: time.Date(2026, 12, 27, 9, 30, 0, 0, time.UTC),
	}
}

// ---------------------------------------------------------------------------
// Webhook
// ---------------------------------------------------------------------------

func TestTheWebhookBodyIsTheShapeWePublish(t *testing.T) {
	rx, err := notifysim.NewReceiver()
	if err != nil {
		t.Fatal(err)
	}
	defer rx.Close()

	s := webhookSender{guard: testGuard(), timeout: 5 * time.Second}
	target := Target{
		Name: "automation", Kind: model.ChannelWebhook,
		Config: model.ChannelConfig{URL: rx.URL() + "/hook", Headers: map[string]string{"X-Team": "neteng"}},
		Secret: "Bearer s3cret-token-value",
	}

	res := s.Send(t.Context(), target, []model.Notification{sampleAlert(model.SevMajor, "MAJOR: link down")})
	if res.Outcome != model.DeliverySent {
		t.Fatalf("outcome %s, error %v", res.Outcome, res.Err)
	}

	got, ok := rx.Last()
	if !ok {
		t.Fatal("nothing arrived")
	}
	if got.Method != "POST" {
		t.Errorf("method %s, want POST", got.Method)
	}
	if got.ContentType != "application/json" {
		t.Errorf("content-type %q", got.ContentType)
	}
	if got.Auth != "Bearer s3cret-token-value" {
		t.Errorf("the sealed token did not arrive in the Authorization header: %q", got.Auth)
	}
	if got.Headers.Get("X-Team") != "neteng" {
		t.Error("a configured header did not arrive")
	}

	// These field names are an interface: anything consuming the webhook parses them,
	// so renaming one silently breaks somebody's automation at the moment they need it.
	for _, field := range []string{"version", "source", "kind", "severity", "count", "title", "notifications"} {
		if _, present := got.Parsed[field]; !present {
			t.Errorf("the published body is missing the %q field", field)
		}
	}
	if got.Parsed["severity"] != "major" {
		t.Errorf("severity %v, want major", got.Parsed["severity"])
	}
	if got.Parsed["kind"] != "alert.fire" {
		t.Errorf("kind %v, want alert.fire", got.Parsed["kind"])
	}
}

// TestADigestReportsTheWorstSeverityNotTheFirst is the bug this field exists to avoid:
// a critical fault arriving labelled "info" because something trivial got there first.
func TestADigestReportsTheWorstSeverityNotTheFirst(t *testing.T) {
	rx, err := notifysim.NewReceiver()
	if err != nil {
		t.Fatal(err)
	}
	defer rx.Close()

	s := webhookSender{guard: testGuard(), timeout: 5 * time.Second}
	target := Target{Kind: model.ChannelWebhook, Config: model.ChannelConfig{URL: rx.URL() + "/hook"}}

	batch := []model.Notification{
		sampleAlert(model.SevInfo, "INFO: something minor"),
		sampleAlert(model.SevCritical, "CRITICAL: core switch unreachable"),
		sampleAlert(model.SevWarning, "WARNING: cpu high"),
	}
	if res := s.Send(t.Context(), target, batch); res.Outcome != model.DeliverySent {
		t.Fatalf("outcome %s: %v", res.Outcome, res.Err)
	}

	got, _ := rx.Last()
	if got.Parsed["severity"] != "critical" {
		t.Errorf("a digest containing a critical alert reported severity %v; a consumer "+
			"routing on this field would route the batch as if nothing serious was in it",
			got.Parsed["severity"])
	}
	if n, _ := got.Parsed["count"].(float64); int(n) != 3 {
		t.Errorf("count %v, want 3", got.Parsed["count"])
	}
	if got.Parsed["kind"] != "alert.fire.digest" {
		t.Errorf("kind %v, want alert.fire.digest", got.Parsed["kind"])
	}
	// One request, not three. The whole point of grouping.
	if rx.Count() != 1 {
		t.Errorf("a batch of 3 produced %d requests; grouping collapses them into one", rx.Count())
	}
}

// TestTheRetryDecisionFollowsTheStatusCode is the classification that decides whether a
// broken endpoint is hammered for a week or reported once.
func TestTheRetryDecisionFollowsTheStatusCode(t *testing.T) {
	cases := []struct {
		status    int
		outcome   model.DeliveryOutcome
		retryable bool
		why       string
	}{
		{200, model.DeliverySent, false, "accepted"},
		{204, model.DeliverySent, false, "accepted with no content"},
		{400, model.DeliveryFailed, false, "the request is wrong and will be wrong next time"},
		{401, model.DeliveryFailed, false, "the credential is wrong; retrying locks accounts"},
		{404, model.DeliveryFailed, false, "the URL is wrong"},
		{408, model.DeliveryRetrying, true, "the far end timed out, by its own account"},
		{429, model.DeliveryRetrying, true, "rate limited: the documented instruction is to back off"},
		{500, model.DeliveryRetrying, true, "the far end broke"},
		{503, model.DeliveryRetrying, true, "the far end is unavailable"},
	}

	for _, c := range cases {
		rx, err := notifysim.NewReceiver()
		if err != nil {
			t.Fatal(err)
		}
		rx.SetBehaviour(notifysim.Behaviour{Status: c.status})

		s := webhookSender{guard: testGuard(), timeout: 5 * time.Second}
		target := Target{Kind: model.ChannelWebhook, Config: model.ChannelConfig{URL: rx.URL() + "/hook"}}
		res := s.Send(t.Context(), target, []model.Notification{sampleAlert(model.SevMajor, "x")})

		if res.Outcome != c.outcome {
			t.Errorf("%d (%s): outcome %s, want %s", c.status, c.why, res.Outcome, c.outcome)
		}
		if res.Retryable != c.retryable {
			t.Errorf("%d (%s): retryable %v, want %v", c.status, c.why, res.Retryable, c.retryable)
		}
		if res.StatusCode != c.status {
			t.Errorf("%d: status not recorded, got %d", c.status, res.StatusCode)
		}
		rx.Close()
	}
}

// TestAForbiddenHeaderIsRefusedAtSaveTime covers the one way this subsystem could leak a
// credential on its own: an Authorization header typed into the unsealed half of the
// configuration, which the API returns and the audit trail stores.
func TestAForbiddenHeaderIsRefusedAtSaveTime(t *testing.T) {
	s := webhookSender{guard: testGuard(), timeout: time.Second}
	for _, name := range []string{"Authorization", "authorization", "Cookie", "Host", "Content-Length"} {
		target := Target{
			Kind: model.ChannelWebhook,
			Config: model.ChannelConfig{
				URL:     "https://example.com/hook",
				Headers: map[string]string{name: "value"},
			},
		}
		if err := s.Validate(t.Context(), target); err == nil {
			t.Errorf("the %s header was accepted in a channel's unsealed configuration", name)
		}
	}
	// A header name with a newline in it is request splitting.
	target := Target{
		Kind: model.ChannelWebhook,
		Config: model.ChannelConfig{
			URL:     "https://example.com/hook",
			Headers: map[string]string{"X-Bad\r\nInjected": "value"},
		},
	}
	if err := s.Validate(t.Context(), target); err == nil {
		t.Error("a header name containing CRLF was accepted")
	}
}

// ---------------------------------------------------------------------------
// Slack
// ---------------------------------------------------------------------------

// TestSlackSaysTheSeverityInWordsNotOnlyInColour is the accessibility rule this
// product holds itself to: a colour bar that is the only severity cue is invisible to a
// reader who cannot distinguish the hues, and is the first thing a notification preview
// strips.
func TestSlackSaysTheSeverityInWordsNotOnlyInColour(t *testing.T) {
	rx, err := notifysim.NewReceiver()
	if err != nil {
		t.Fatal(err)
	}
	defer rx.Close()

	s := slackSender{guard: testGuard(), timeout: 5 * time.Second}
	target := Target{Kind: model.ChannelSlack, Secret: rx.URL() + "/services/T0/B0/xyzzy"}

	if res := s.Send(t.Context(), target,
		[]model.Notification{sampleAlert(model.SevCritical, "CRITICAL: core switch unreachable")}); res.Outcome != model.DeliverySent {
		t.Fatalf("outcome %s: %v", res.Outcome, res.Err)
	}

	got, _ := rx.Last()
	body := string(got.Body)
	if !strings.Contains(body, "CRITICAL") {
		t.Error("the message does not contain the severity as a word; colour would be the only cue")
	}
	if !strings.Contains(body, model.SeverityColour(model.SevCritical)) {
		t.Error("the severity colour is missing, so the accent is gone as well")
	}
	// text is the lock-screen preview and the screen-reader summary. It has to stand
	// alone, before any block is rendered.
	if txt, _ := got.Parsed["text"].(string); !strings.Contains(txt, "CRITICAL") {
		t.Errorf("the preview text %q does not name the severity", txt)
	}
}

// TestSlackEscapesDeviceSuppliedText matters because on a discovered estate a hostname
// is whatever the device's sysName says, which is to say whatever was configured on the
// device by whoever configured it.
func TestSlackEscapesDeviceSuppliedText(t *testing.T) {
	rx, err := notifysim.NewReceiver()
	if err != nil {
		t.Fatal(err)
	}
	defer rx.Close()

	s := slackSender{guard: testGuard(), timeout: 5 * time.Second}
	target := Target{Kind: model.ChannelSlack, Secret: rx.URL() + "/services/T0/B0/xyzzy"}

	n := sampleAlert(model.SevMajor, "MAJOR: <https://evil.example/pwn|click here> is down")
	n.DeviceHostname = "sw<script>&1"
	if res := s.Send(t.Context(), target, []model.Notification{n}); res.Outcome != model.DeliverySent {
		t.Fatalf("outcome %s: %v", res.Outcome, res.Err)
	}

	// Asserted on every DECODED string in the payload, not on the raw bytes. Go's JSON
	// encoder writes <, > and & as \u003c, \u003e and \u0026, so a raw-byte assertion
	// would be testing the encoder rather than slackEscape and would pass whether or not
	// the escaper ran. Walking the decoded tree also means a field added later is
	// covered without the test being updated -- which is how the preview fields came to
	// be missed in the first place.
	got := mustLast(t, rx)
	var decoded any
	if err := json.Unmarshal(got.Body, &decoded); err != nil {
		t.Fatalf("the payload is not JSON: %v", err)
	}
	rendered := strings.Join(allStrings(decoded), "\n")

	if strings.Contains(rendered, "<https://evil.example/pwn|click here>") {
		t.Error("an operator-supplied link survived into the Slack payload unescaped; " +
			"Slack would render it as a clickable link")
	}
	if strings.Contains(rendered, "sw<script>") {
		t.Error("a device hostname survived unescaped")
	}
	if !strings.Contains(rendered, "&lt;") || !strings.Contains(rendered, "&amp;") {
		t.Errorf("nothing was escaped, so slackEscape is not running: %s", rendered)
	}
}

// ---------------------------------------------------------------------------
// PagerDuty
// ---------------------------------------------------------------------------

// TestPagerDutyTriggerCarriesTheDocumentedContract checks the fields the vendor marks
// required, because a 400 here is terminal and means nobody is paged.
func TestPagerDutyTriggerCarriesTheDocumentedContract(t *testing.T) {
	rx, err := notifysim.NewReceiver()
	if err != nil {
		t.Fatal(err)
	}
	defer rx.Close()

	s := pagerDutySender{guard: testGuard(), timeout: 5 * time.Second}
	target := Target{
		Kind:   model.ChannelPagerDuty,
		Secret: "0123456789abcdef0123456789abcdef",
		Config: model.ChannelConfig{PagerDutyURL: rx.URL() + "/v2/enqueue"},
	}

	if res := s.Send(t.Context(), target,
		[]model.Notification{sampleAlert(model.SevMajor, "MAJOR: link down")}); res.Outcome != model.DeliverySent {
		t.Fatalf("outcome %s: %v", res.Outcome, res.Err)
	}

	got := mustLast(t, rx)
	if got.Parsed["routing_key"] != target.Secret {
		t.Error("the routing key did not arrive")
	}
	if got.Parsed["event_action"] != "trigger" {
		t.Errorf("event_action %v, want trigger", got.Parsed["event_action"])
	}
	if got.Parsed["dedup_key"] != "vantage-alert-42" {
		t.Errorf("dedup_key %v: it must be derived from the alert id so the resolve "+
			"closes this incident rather than opening a second", got.Parsed["dedup_key"])
	}
	payload, ok := got.Parsed["payload"].(map[string]any)
	if !ok {
		t.Fatal("a trigger arrived with no payload")
	}
	for _, required := range []string{"summary", "source", "severity"} {
		if v, present := payload[required]; !present || v == "" {
			t.Errorf("payload.%s is required by the documented contract and is %v", required, v)
		}
	}
	// Four levels, not five. "major" is not one of them, and sending it is a 400.
	if payload["severity"] != "error" {
		t.Errorf("payload.severity %v; major maps onto error, and only critical, error, "+
			"warning and info are accepted", payload["severity"])
	}
	// The mapping folds minor and warning together, so the real one is carried along.
	details, _ := payload["custom_details"].(map[string]any)
	if details["severity"] != "major" {
		t.Errorf("custom_details.severity %v, want the product's own severity", details["severity"])
	}
}

// TestPagerDutyResolveCarriesOnlyTheKey is the half that strands incidents open when it
// is wrong. A resolve with no dedup key is dropped silently by the vendor.
func TestPagerDutyResolveCarriesOnlyTheKey(t *testing.T) {
	rx, err := notifysim.NewReceiver()
	if err != nil {
		t.Fatal(err)
	}
	defer rx.Close()

	s := pagerDutySender{guard: testGuard(), timeout: 5 * time.Second}
	target := Target{
		Kind:   model.ChannelPagerDuty,
		Secret: "0123456789abcdef0123456789abcdef",
		Config: model.ChannelConfig{PagerDutyURL: rx.URL() + "/v2/enqueue"},
	}

	fire := sampleAlert(model.SevMajor, "MAJOR: link down")
	resolve := fire
	resolve.Kind = model.NotifyAlertResolve
	resolve.Title = "Resolved: link down"

	if res := s.Send(t.Context(), target, []model.Notification{fire}); res.Outcome != model.DeliverySent {
		t.Fatalf("fire: %v", res.Err)
	}
	fireKey := mustLast(t, rx).Parsed["dedup_key"]

	if res := s.Send(t.Context(), target, []model.Notification{resolve}); res.Outcome != model.DeliverySent {
		t.Fatalf("resolve: %v", res.Err)
	}
	got := mustLast(t, rx)

	if got.Parsed["event_action"] != "resolve" {
		t.Errorf("event_action %v, want resolve", got.Parsed["event_action"])
	}
	if got.Parsed["dedup_key"] != fireKey {
		t.Errorf("the resolve's dedup key (%v) differs from the trigger's (%v); the vendor "+
			"would leave the incident open for ever", got.Parsed["dedup_key"], fireKey)
	}
	if _, present := got.Parsed["payload"]; present {
		t.Error("a resolve carried a payload; the vendor ignores it and its presence is noise")
	}
}

// TestPagerDutyDoesNotDigest covers the decision in pagerduty.go: a digest reaching a
// paging vendor pages one person about one of its contents and silently loses the rest,
// none of which can then be acknowledged or resolved on their own.
func TestPagerDutyDoesNotDigest(t *testing.T) {
	rx, err := notifysim.NewReceiver()
	if err != nil {
		t.Fatal(err)
	}
	defer rx.Close()

	s := pagerDutySender{guard: testGuard(), timeout: 5 * time.Second}
	target := Target{
		Kind:   model.ChannelPagerDuty,
		Secret: "0123456789abcdef0123456789abcdef",
		Config: model.ChannelConfig{PagerDutyURL: rx.URL() + "/v2/enqueue"},
	}

	a := sampleAlert(model.SevMajor, "MAJOR: one")
	b := sampleAlert(model.SevCritical, "CRITICAL: two")
	b.AlertID = 43
	c := sampleAlert(model.SevMinor, "MINOR: three")
	c.AlertID = 44

	if res := s.Send(t.Context(), target, []model.Notification{a, b, c}); res.Outcome != model.DeliverySent {
		t.Fatalf("outcome %s: %v", res.Outcome, res.Err)
	}
	if rx.Count() != 3 {
		t.Fatalf("a batch of 3 produced %d events; a paging channel needs one incident each", rx.Count())
	}
	keys := map[string]bool{}
	for _, got := range rx.Received() {
		keys[got.Parsed["dedup_key"].(string)] = true
	}
	if len(keys) != 3 {
		t.Errorf("the three events share %d dedup keys; they would collapse into one incident", len(keys))
	}
}

// TestPagerDutySummaryIsCutOnRunes guards against a 400 -- which is terminal -- on a
// device whose name is not ASCII. A byte-wise cut leaves a partial UTF-8 sequence and
// the vendor rejects the whole event as malformed.
func TestPagerDutySummaryIsCutOnRunes(t *testing.T) {
	long := strings.Repeat("ü", 2000)
	out := truncateRunes(long, pagerDutySummaryMax)
	if r := []rune(out); len(r) > pagerDutySummaryMax {
		t.Errorf("summary is %d runes, over the documented limit of %d", len(r), pagerDutySummaryMax)
	}
	if !utf8Valid(out) {
		t.Error("the truncated summary is not valid UTF-8, which the vendor rejects as malformed JSON")
	}
	if short := truncateRunes("fine", 1024); short != "fine" {
		t.Errorf("a short summary was altered: %q", short)
	}
}

// TestPagerDutyRejectsAnApiTokenPastedAsARoutingKey catches the most common setup
// mistake, at save time rather than at 3am.
func TestPagerDutyRejectsAnApiTokenPastedAsARoutingKey(t *testing.T) {
	s := pagerDutySender{guard: testGuard(), timeout: time.Second}
	if err := s.Validate(t.Context(), Target{Kind: model.ChannelPagerDuty, Secret: "u+abc123"}); err == nil {
		t.Error("a short key was accepted as a routing key")
	}
	if err := s.Validate(t.Context(), Target{Kind: model.ChannelPagerDuty, Secret: ""}); err == nil {
		t.Error("an empty routing key was accepted")
	}
}

// ---------------------------------------------------------------------------
// Email
// ---------------------------------------------------------------------------

// TestStartTLSIsNotOpportunistic is the refusal email.go exists to make. A relay that
// will not upgrade must fail the delivery, not carry on and put the SMTP password on
// the wire in base64.
func TestStartTLSIsNotOpportunistic(t *testing.T) {
	sink, err := notifysim.NewSMTPSink(false) // does not advertise STARTTLS
	if err != nil {
		t.Fatal(err)
	}
	defer sink.Close()
	if err := sink.SelfTest(); err != nil {
		t.Fatalf("the fixture cannot accept mail at all, so this test proves nothing: %v", err)
	}

	s := emailSender{guard: testGuard(), timeout: 5 * time.Second}
	target := Target{
		Kind: model.ChannelEmail,
		Config: model.ChannelConfig{
			SMTPHost: sink.Host(), SMTPPort: sink.Port(),
			From: "vantage@example.com", To: []string{"neteng@example.com"},
			SMTPUser: "vantage", TLSMode: "starttls",
		},
		Secret: "the-smtp-password",
	}

	res := s.Send(t.Context(), target, []model.Notification{sampleAlert(model.SevMajor, "MAJOR: link down")})
	if res.Outcome == model.DeliverySent {
		t.Fatal("the message was delivered to a server that does not offer STARTTLS; " +
			"the password crossed the network in the clear")
	}
	if res.Err == nil || !strings.Contains(res.Err.Error(), "STARTTLS") {
		t.Errorf("the failure does not name STARTTLS, so the operator cannot tell why: %v", res.Err)
	}
	// The password must not reach anything that gets stored. The delivery log is
	// served by the API and printed in the UI, so an error string carrying the
	// credential would publish it to everyone who can read a delivery log.
	recorded := res.Response
	if res.Err != nil {
		recorded += " " + res.Err.Error()
	}
	if strings.Contains(recorded, "the-smtp-password") {
		t.Errorf("the SMTP password appears in what would be stored: %q", recorded)
	}
}

// TestMailArrivesWhenTlsIsExplicitlyNone is the other half: an operator who says they
// have no TLS is believed, and the message goes.
func TestMailArrivesWhenTlsIsExplicitlyNone(t *testing.T) {
	sink, err := notifysim.NewSMTPSink(false)
	if err != nil {
		t.Fatal(err)
	}
	defer sink.Close()

	s := emailSender{guard: testGuard(), timeout: 5 * time.Second}
	target := Target{
		Kind: model.ChannelEmail,
		Config: model.ChannelConfig{
			SMTPHost: sink.Host(), SMTPPort: sink.Port(),
			From: "vantage@example.com", To: []string{"neteng@example.com"},
			TLSMode: "none",
		},
	}
	res := s.Send(t.Context(), target, []model.Notification{sampleAlert(model.SevCritical, "CRITICAL: core down")})
	if res.Outcome != model.DeliverySent {
		t.Fatalf("outcome %s: %v", res.Outcome, res.Err)
	}
	if n := sink.WaitFor(1, 2*time.Second); n != 1 {
		t.Fatalf("the sink received %d messages, want 1", n)
	}

	m := sink.Mails()[0]
	if !strings.Contains(m.Subject(), "CRITICAL") {
		t.Errorf("subject %q does not carry the severity, so a mail filter has nothing to match", m.Subject())
	}
	// Both parts, because a terminal mail client is a first-class reader.
	if !strings.Contains(m.Data, "text/plain") || !strings.Contains(m.Data, "text/html") {
		t.Error("the message is not multipart/alternative with both a text and an HTML part")
	}
	// Stops a vacation responder replying to every alert and a ticket system opening a
	// case per message.
	if m.Header("Auto-Submitted") != "auto-generated" {
		t.Error("Auto-Submitted is missing; autoresponders will reply to every alert")
	}
}

// TestMailHeadersCannotBeInjected is the control for untrusted device names. A
// carriage return in a hostname would end the Subject header and begin a new one, and
// "Bcc:" is a header.
func TestMailHeadersCannotBeInjected(t *testing.T) {
	sink, err := notifysim.NewSMTPSink(false)
	if err != nil {
		t.Fatal(err)
	}
	defer sink.Close()

	s := emailSender{guard: testGuard(), timeout: 5 * time.Second}
	target := Target{
		Kind: model.ChannelEmail,
		Config: model.ChannelConfig{
			SMTPHost: sink.Host(), SMTPPort: sink.Port(),
			From: "vantage@example.com", To: []string{"neteng@example.com"},
			TLSMode: "none",
		},
	}

	n := sampleAlert(model.SevMajor, "MAJOR: down\r\nBcc: attacker@evil.example\r\nX-Injected: yes")
	if res := s.Send(t.Context(), target, []model.Notification{n}); res.Outcome != model.DeliverySent {
		t.Fatalf("outcome %s: %v", res.Outcome, res.Err)
	}
	if sink.WaitFor(1, 2*time.Second) != 1 {
		t.Fatal("no message arrived")
	}

	m := sink.Mails()[0]
	// The header block, not the whole message: the same text in the body is just text
	// an alert happened to contain, and asserting on the whole message would fail on
	// the harmless case and pass on nothing extra.
	headers := m.HeaderBlock()

	// An injected header is a header LINE, which is what "starts a new header" means.
	// The same words appearing inside the Subject VALUE are harmless: folding the
	// carriage return to a space is precisely the mitigation, and the result is one
	// header whose text happens to read oddly. Asserting on Contains would fail on the
	// mitigated case and catch nothing the line test misses.
	for _, line := range strings.Split(headers, "\r\n") {
		lower := strings.ToLower(line)
		for _, forbidden := range []string{"bcc:", "cc:", "x-injected:", "to:"} {
			if strings.HasPrefix(lower, forbidden) && forbidden != "to:" {
				t.Errorf("the alert summary injected a header line: %q", line)
			}
		}
	}
	// Exactly one recipient header, and exactly one recipient in the envelope.
	if n := countHeaderLines(headers, "To:"); n != 1 {
		t.Errorf("the message carries %d To headers", n)
	}
	if m.Header("X-Injected") != "" {
		t.Error("an arbitrary header was injected through the alert summary")
	}
	// The envelope is what actually decides delivery, so this is the assertion that
	// matters most: injection must not have added a recipient.
	if len(m.To) != 1 {
		t.Errorf("the message went to %v; injection added a recipient", m.To)
	}
	// The subject survived as ONE header, with the injected text folded into it.
	subject := m.Subject()
	if !strings.Contains(subject, "MAJOR: down") {
		t.Errorf("the subject lost its real content: %q", subject)
	}
	if n := countHeaderLines(headers, "Subject:"); n != 1 {
		t.Errorf("the message carries %d Subject headers", n)
	}
}

// countHeaderLines counts header LINES with this prefix, which is the only reading of
// "how many such headers are there".
// allStrings walks a decoded JSON value and returns every string in it, so an
// assertion covers fields the test does not name -- including ones added later.
func allStrings(v any) []string {
	switch t := v.(type) {
	case string:
		return []string{t}
	case []any:
		var out []string
		for _, e := range t {
			out = append(out, allStrings(e)...)
		}
		return out
	case map[string]any:
		var out []string
		for _, e := range t {
			out = append(out, allStrings(e)...)
		}
		return out
	}
	return nil
}

func countHeaderLines(block, prefix string) int {
	n := 0
	for _, line := range strings.Split(block, "\r\n") {
		if strings.HasPrefix(strings.ToLower(line), strings.ToLower(prefix)) {
			n++
		}
	}
	return n
}

// TestOneRefusedRecipientDoesNotStopTheRest covers the distribution list with a
// departed colleague on it, which is the normal case. Failing the whole delivery over
// one address means nobody is told anything.
func TestOneRefusedRecipientDoesNotStopTheRest(t *testing.T) {
	sink, err := notifysim.NewSMTPSink(false)
	if err != nil {
		t.Fatal(err)
	}
	defer sink.Close()

	s := emailSender{guard: testGuard(), timeout: 5 * time.Second}
	target := Target{
		Kind: model.ChannelEmail,
		Config: model.ChannelConfig{
			SMTPHost: sink.Host(), SMTPPort: sink.Port(),
			From:    "vantage@example.com",
			To:      []string{"refuse-me@example.com", "neteng@example.com"},
			TLSMode: "none",
		},
	}
	res := s.Send(t.Context(), target, []model.Notification{sampleAlert(model.SevMajor, "MAJOR: link down")})
	if res.Outcome != model.DeliverySent {
		t.Fatalf("outcome %s: %v", res.Outcome, res.Err)
	}
	// Delivered, but the shortfall is on the record rather than swallowed.
	if !strings.Contains(res.Response, "refused") {
		t.Errorf("the partial delivery was not recorded: %q", res.Response)
	}
	if sink.WaitFor(1, 2*time.Second) != 1 {
		t.Fatal("the surviving recipient got nothing")
	}
}

// ---------------------------------------------------------------------------
// Shared
// ---------------------------------------------------------------------------

// TestABlockedAddressIsNotRetried: the address will resolve the same way in thirty
// minutes, and retrying buries the one error that names the real problem.
func TestABlockedAddressIsNotRetried(t *testing.T) {
	strict := Guard{} // loopback refused, no exceptions
	s := webhookSender{guard: strict, timeout: 2 * time.Second}
	target := Target{
		Kind:   model.ChannelWebhook,
		Config: model.ChannelConfig{URL: "http://127.0.0.1:9/hook"},
	}
	res := s.Send(t.Context(), target, []model.Notification{sampleAlert(model.SevMajor, "x")})
	if res.Outcome != model.DeliveryBlocked {
		t.Fatalf("outcome %s, want blocked", res.Outcome)
	}
	if res.Retryable {
		t.Error("a blocked address was marked retryable")
	}
}

// TestAResponseBodyCannotPublishTheSecret covers the accident of an endpoint echoing
// the request back, including the URL -- which for Slack and PagerDuty is the credential.
// That body lands in the delivery log, which the API serves and the UI prints.
func TestAResponseBodyCannotPublishTheSecret(t *testing.T) {
	secret := "https://hooks.slack.test/services/T000/B000/AbCdEfGhIjKlMnOpQrStUvWx"
	echoed := "rejected request to " + secret + " because reasons"
	cleaned := scrub(echoed, secret)
	if strings.Contains(cleaned, secret) {
		t.Error("the secret survived scrubbing")
	}
	if strings.Contains(cleaned, "AbCdEfGhIjKlMnOpQrStUvWx") {
		t.Error("the credential's high-entropy tail survived scrubbing")
	}
	if !strings.Contains(cleaned, "[redacted]") {
		t.Error("nothing was redacted, so the scrubber did not run")
	}
	// A short string must not be mangled: replacing every short token would destroy
	// unrelated text and make the log unreadable.
	if got := scrub("the endpoint said no", "abc"); got != "the endpoint said no" {
		t.Errorf("a short secret mangled unrelated text: %q", got)
	}
}

func mustLast(t *testing.T, rx *notifysim.Receiver) notifysim.Received {
	t.Helper()
	got, ok := rx.Last()
	if !ok {
		t.Fatal("nothing arrived at the receiver")
	}
	return got
}

func utf8Valid(s string) bool {
	for _, r := range s {
		if r == '\uFFFD' {
			return false
		}
	}
	return true
}
