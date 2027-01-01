package notify

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/pratapdalai/vantage-nms/internal/model"
)

// TestTheBackoffDoublesAndStops: a message retried on a fixed short interval against a
// dead endpoint is a request every thirty seconds for ever, which the far end reads as
// an attack; one with no ceiling waits hours and delivers a page about an outage that
// is over.
func TestTheBackoffDoublesAndStops(t *testing.T) {
	c := Config{BaseBackoff: 30 * time.Second, MaxBackoff: 15 * time.Minute}
	want := []time.Duration{
		30 * time.Second, time.Minute, 2 * time.Minute, 4 * time.Minute,
		8 * time.Minute, 15 * time.Minute, 15 * time.Minute, 15 * time.Minute,
	}
	for i, w := range want {
		if got := c.backoffFor(i + 1); got != w {
			t.Errorf("attempt %d: backoff %s, want %s", i+1, got, w)
		}
	}
	// A zero base must not produce a zero wait, which would be a hot loop against
	// somebody else's server.
	if got := (Config{}).backoffFor(1); got <= 0 {
		t.Errorf("an unset backoff produced %s; that is a hot retry loop", got)
	}
}

// TestEverySeverityMapsOntoAPagerDutyLevel: the vendor accepts four strings and a fifth
// is a 400, which is terminal -- so an unmapped severity means nobody is paged.
func TestEverySeverityMapsOntoAPagerDutyLevel(t *testing.T) {
	accepted := map[string]bool{"critical": true, "error": true, "warning": true, "info": true}
	all := []model.Severity{
		model.SevInfo, model.SevWarning, model.SevMinor, model.SevMajor, model.SevCritical,
	}
	for _, s := range all {
		got := model.PagerDutySeverity(s)
		if !accepted[got] {
			t.Errorf("severity %q maps to %q, which the Events API rejects", s, got)
		}
	}
	// The ordering has to survive the lossy fold, or a critical fault arrives below a
	// warning in the vendor's own sorting.
	if model.PagerDutySeverity(model.SevCritical) != "critical" {
		t.Error("critical must map to critical")
	}
	if model.PagerDutySeverity(model.SevMajor) != "error" {
		t.Error("major must map to error, the level below critical")
	}
	// An unknown severity must not silently become critical and page somebody.
	if got := model.PagerDutySeverity(model.Severity("nonsense")); got != "info" {
		t.Errorf("an unrecognised severity mapped to %q; it must degrade downwards, not up", got)
	}
}

// TestARouteDeliversWhatItAskedFor covers the per-kind filter, including the one case
// that is deliberately exempt.
func TestARouteDeliversWhatItAskedFor(t *testing.T) {
	r := model.NotifyRoute{OnFire: true, OnResolve: false, OnAck: false, OnIncident: true}

	cases := map[model.NotifyKind]bool{
		model.NotifyAlertFire:       true,
		model.NotifyAlertResolve:    false,
		model.NotifyAlertAck:        false,
		model.NotifyIncidentOpen:    true,
		model.NotifyIncidentResolve: true,
		// A test is addressed to a channel by somebody who just asked for it. Filtering
		// it would teach the operator that the button is broken.
		model.NotifyTest: true,
	}
	for kind, want := range cases {
		if got := r.WantsKind(kind); got != want {
			t.Errorf("WantsKind(%s) = %v, want %v", kind, got, want)
		}
	}
}

// TestSeverityIsComparedByRankNotByName: a route set to major must also deliver
// critical. A string comparison would deliver neither, and the failure is silent.
func TestSeverityIsComparedByRankNotByName(t *testing.T) {
	floor := model.SevMajor
	if model.SevCritical.Rank() < floor.Rank() {
		t.Error("critical ranks below major, so a route set to major would drop it")
	}
	if model.SevMinor.Rank() >= floor.Rank() {
		t.Error("minor ranks at or above major")
	}
	// Ranks must be strictly ordered, or a floor is ambiguous.
	order := []model.Severity{
		model.SevInfo, model.SevWarning, model.SevMinor, model.SevMajor, model.SevCritical,
	}
	for i := 1; i < len(order); i++ {
		if order[i].Rank() <= order[i-1].Rank() {
			t.Errorf("%s does not rank above %s", order[i], order[i-1])
		}
	}
}

// TestAResolveMessageLeadsWithResolved: the reader is scanning a list, and the one
// thing they need from the message is that it is not a new fault.
func TestAResolveMessageLeadsWithResolved(t *testing.T) {
	a := model.Alert{
		ID: 1, Severity: model.SevMajor, Summary: "GigabitEthernet1/0/3 is down",
		StartsAt: time.Now(), LastSeenAt: time.Now(),
	}
	dev := model.Device{ID: 1, Hostname: "core-sw-1"}

	fire := renderAlert(model.NotifyAlertFire, a, dev, nil, "", "Interface down", "", "")
	if !strings.HasPrefix(fire.Title, "MAJOR") {
		t.Errorf("a fire does not lead with its severity: %q", fire.Title)
	}

	res := renderAlert(model.NotifyAlertResolve, a, dev, nil, "", "Interface down", "", "")
	if !strings.HasPrefix(res.Title, "Resolved") {
		t.Errorf("a resolve does not lead with Resolved: %q", res.Title)
	}

	ack := renderAlert(model.NotifyAlertAck, a, dev, nil, "", "Interface down", "", "dana@example.com")
	if !strings.Contains(ack.Title, "dana@example.com") {
		t.Errorf("an acknowledgement does not name who did it: %q", ack.Title)
	}
}

// How much hangs on a device decides how fast somebody gets up.
func TestAMessageSaysHowMuchIsBehindTheDevice(t *testing.T) {
	a := model.Alert{ID: 1, Summary: "core-sw-1 does not answer"}
	say := func(behind any) string {
		a.Enrichment = map[string]any{"devices_behind_this_one": behind}
		return renderAlert(model.NotifyAlertFire, a, model.Device{ID: 1, Hostname: "core-sw-1"}, nil, "", "", "", "").Body
	}
	if got := say(40.0); !strings.Contains(got, "Devices reached through this one: 40") {
		t.Errorf("the message does not say it:\n%s", got)
	}
	if got := say(0.0); strings.Contains(got, "reached through") {
		t.Errorf("the message speaks of no devices:\n%s", got)
	}
}

// TestATestMessageSaysItIsATest. Somebody will always send one during an incident, and
// a test that looks like a real alert teaches a room to distrust the channel.
func TestATestMessageSaysItIsATest(t *testing.T) {
	n := renderTest("network team Slack", "https://vantage.example.com", "dana@example.com",
		func() time.Time { return time.Now() })
	if !strings.Contains(strings.ToLower(n.Title), "test") {
		t.Errorf("the title does not say it is a test: %q", n.Title)
	}
	if !strings.Contains(strings.ToLower(n.Body), "no fault") {
		t.Errorf("the body does not say no fault was detected: %q", n.Body)
	}
	if n.Severity != model.SevInfo {
		t.Errorf("a test has severity %s; it must not be routable as a real fault", n.Severity)
	}
	if !strings.Contains(n.Body, "dana@example.com") {
		t.Error("the body does not name who asked for it")
	}
}

// TestTheDedupKeyDistinguishesAlertsFromIncidents. Sharing a key space would let an
// incident's resolve close an alert's paging incident, or the reverse.
func TestTheDedupKeyDistinguishesAlertsFromIncidents(t *testing.T) {
	alert := pagerDutyDedupKey(model.Notification{AlertID: 42})
	incident := pagerDutyDedupKey(model.Notification{IncidentID: 42})
	if alert == incident {
		t.Fatalf("alert 42 and incident 42 share the dedup key %q", alert)
	}
	if len([]rune(alert)) > pagerDutyDedupKeyMax {
		t.Errorf("the dedup key is over the documented 255-character limit")
	}
	// A notification naming neither still needs a key, or the vendor generates one and
	// the eventual resolve has nothing to close.
	if pagerDutyDedupKey(model.Notification{At: time.Now()}) == "" {
		t.Error("a notification with no subject produced an empty dedup key")
	}
}

// TestAPagingChannelChangesTheDefaultsNotTheMechanism documents the one place the
// channel kind is allowed to matter.
func TestAPagingChannelChangesTheDefaultsNotTheMechanism(t *testing.T) {
	if !model.ChannelPagerDuty.Paging() {
		t.Error("PagerDuty is not reported as a paging channel")
	}
	for _, k := range []model.ChannelKind{model.ChannelSlack, model.ChannelEmail, model.ChannelWebhook} {
		if k.Paging() {
			t.Errorf("%s is reported as a paging channel; it would lose its grouping window", k)
		}
	}
}

// TestEveryChannelKindHasASender: a kind the schema accepts and no sender can deliver
// is a channel that saves cleanly and never works.
func TestEveryChannelKindHasASender(t *testing.T) {
	d := &Dispatcher{senders: map[model.ChannelKind]Sender{}}
	guard := Guard{}
	d.senders[model.ChannelWebhook] = webhookSender{guard: guard}
	d.senders[model.ChannelSlack] = slackSender{guard: guard}
	d.senders[model.ChannelEmail] = emailSender{guard: guard}
	d.senders[model.ChannelPagerDuty] = pagerDutySender{guard: guard}

	for _, k := range model.ChannelKinds {
		s, ok := d.SenderFor(k)
		if !ok {
			t.Errorf("channel kind %q is offered by the model but has no sender", k)
			continue
		}
		if s.Kind() != k {
			t.Errorf("the sender registered for %q reports its kind as %q", k, s.Kind())
		}
	}
	if _, ok := d.SenderFor(model.ChannelKind("carrier-pigeon")); ok {
		t.Error("an unknown kind resolved to a sender")
	}
}

// TestTruncationMarksThatItCut, so a reader of a delivery log knows the endpoint said
// more than is shown rather than concluding that is all it said.
func TestTruncationMarksThatItCut(t *testing.T) {
	long := strings.Repeat("x", 1000)
	got := truncate(long, 100)
	if len(got) <= 100 {
		t.Error("the marker was not appended")
	}
	if !strings.Contains(got, "truncated") {
		t.Errorf("a cut value does not say it was cut: %q", got[len(got)-40:])
	}
	if short := truncate("fine", 100); short != "fine" {
		t.Errorf("a short value was altered: %q", short)
	}
}

// TestAWellFormedChannelOfEveryKindValidates is the test that was missing when the
// email sender shipped with a Validate that could never pass.
//
// Its Validate checked the SMTP host by writing smtp://host:port and handing it to the
// URL guard, which refuses any scheme that is not http or https -- so every email
// channel was refused at save time with a message about schemes, and no unit test
// noticed, because the email tests all called Send against a sink directly and never
// went through the form's own gate. The shape of the defect is what makes it worth a
// test: a kind the product offers, that a sender exists for, that cannot be configured.
func TestAWellFormedChannelOfEveryKindValidates(t *testing.T) {
	guard := testGuard()
	senders := map[model.ChannelKind]Sender{
		model.ChannelWebhook:   webhookSender{guard: guard},
		model.ChannelSlack:     slackSender{guard: guard},
		model.ChannelEmail:     emailSender{guard: guard},
		model.ChannelPagerDuty: pagerDutySender{guard: guard},
	}
	// One good configuration per kind, of the sort the UI's own form produces.
	good := map[model.ChannelKind]Target{
		model.ChannelWebhook: {
			Config: model.ChannelConfig{URL: "https://127.0.0.1/hook"},
		},
		model.ChannelSlack: {
			Secret: "https://127.0.0.1/services/T000/B000/XXXXXXXXXXXXXXXXXXXXXXXX",
		},
		model.ChannelEmail: {
			Config: model.ChannelConfig{
				SMTPHost: "127.0.0.1", SMTPPort: 25, TLSMode: "none",
				From: "vantage@example.net", To: []string{"noc@example.net"},
			},
		},
		model.ChannelPagerDuty: {
			Secret: "0123456789abcdef0123456789abcdef",
			Config: model.ChannelConfig{PagerDutyURL: "https://127.0.0.1/v2/enqueue"},
		},
	}

	for _, k := range model.ChannelKinds {
		cfg, ok := good[k]
		if !ok {
			t.Errorf("channel kind %q has no known-good configuration in this test; "+
				"a new kind needs one here or nothing proves it can be saved", k)
			continue
		}
		s, ok := senders[k]
		if !ok {
			t.Errorf("no sender for %q", k)
			continue
		}
		if err := s.Validate(context.Background(), cfg); err != nil {
			t.Errorf("a well-formed %s channel was refused at save time: %v", k, err)
		}
	}
}
