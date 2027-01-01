package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/pratapdalai/vantage-nms/internal/model"
)

// PagerDuty, through the Events API v2.
//
// This is the one channel that wakes somebody at 3am, and the contract has three edges
// that matter more than the payload shape.
//
// The dedup key is the whole integration. A trigger carrying a key PagerDuty has not
// seen opens an incident; a trigger carrying one it already has is folded into that
// incident instead of opening a second; a resolve carrying it closes it. Get the key
// wrong in the first direction and one flapping port opens two hundred incidents
// overnight. Get it wrong in the second and the resolve closes nothing, so the incident
// stays open until a human closes it by hand -- and the next real fault on that device
// is folded into the stale incident and nobody is paged at all. So the key is derived
// from the alert fingerprint, which is the same identity the deduplication upstream
// uses, and it is carried on the outbox row so a resolve enqueued hours later still
// knows it.
//
// A follow-up is only honoured from the routing key that sent the trigger. PagerDuty
// drops an acknowledge or resolve whose routing key differs from the one that opened
// the incident, silently. That makes rotating a channel's routing key while alerts are
// open a quiet way to strand every one of them open for ever, so the product warns
// about it at the point of rotation rather than letting the operator find out weeks
// later.
//
// And this is the one sender that does not batch. Every other channel collapses a
// burst into one message, because a room with four hundred messages in it is a muted
// room. A paging vendor is the opposite: its own grouping, escalation and suppression
// run per incident, and a digest arrives as one incident that says "and 46 others" --
// which pages one person about one thing and tells them nothing about the other
// forty-six, none of which can then be acknowledged or resolved independently. So a
// paging channel gets one event per notification and the grouping window defaults to
// zero for it.

const (
	// pagerDutyEnqueue is the documented endpoint. Routing keys are region-bound and a
	// key issued in one region is rejected in another, so the channel can override it
	// rather than this build having to enumerate the regions.
	pagerDutyEnqueue = "https://events.pagerduty.com/v2/enqueue"

	// The documented caps. Exceeding either is a 400, which is terminal, so the
	// payload is cut to fit rather than being sent to fail.
	pagerDutySummaryMax  = 1024
	pagerDutyDedupKeyMax = 255
)

type pagerDutySender struct {
	guard   Guard
	timeout time.Duration
}

func (pagerDutySender) Kind() model.ChannelKind { return model.ChannelPagerDuty }

type pdEvent struct {
	RoutingKey  string     `json:"routing_key"`
	EventAction string     `json:"event_action"`
	DedupKey    string     `json:"dedup_key,omitempty"`
	Client      string     `json:"client,omitempty"`
	ClientURL   string     `json:"client_url,omitempty"`
	Payload     *pdPayload `json:"payload,omitempty"`
	Links       []pdLink   `json:"links,omitempty"`
}

type pdPayload struct {
	Summary       string         `json:"summary"`
	Source        string         `json:"source"`
	Severity      string         `json:"severity"`
	Timestamp     string         `json:"timestamp,omitempty"`
	Component     string         `json:"component,omitempty"`
	Group         string         `json:"group,omitempty"`
	Class         string         `json:"class,omitempty"`
	CustomDetails map[string]any `json:"custom_details,omitempty"`
}

type pdLink struct {
	Href string `json:"href"`
	Text string `json:"text,omitempty"`
}

type pdResponse struct {
	Status   string `json:"status"`
	Message  string `json:"message"`
	DedupKey string `json:"dedup_key"`
}

func (s pagerDutySender) Validate(ctx context.Context, ch Target) error {
	key := strings.TrimSpace(ch.Secret)
	if key == "" {
		return errors.New("a PagerDuty channel needs the integration's routing key")
	}
	if len(key) < 20 {
		// Routing keys are 32 characters. A short one is almost always an API token
		// pasted by mistake, which would be accepted here and rejected at 3am.
		return errors.New("that does not look like a routing key: an Events API v2 " +
			"integration key is 32 characters, and an API token is not interchangeable with one")
	}
	return s.guard.CheckURL(ctx, s.endpoint(ch))
}

func (pagerDutySender) endpoint(ch Target) string {
	if u := strings.TrimSpace(ch.Config.PagerDutyURL); u != "" {
		return u
	}
	return pagerDutyEnqueue
}

// Send delivers the batch as one event each. See the file header for why this sender
// does not digest.
func (s pagerDutySender) Send(ctx context.Context, ch Target, ns []model.Notification) Result {
	if len(ns) == 0 {
		return Result{Outcome: model.DeliveryDropped, Err: errors.New("nothing to send")}
	}
	var last Result
	for _, n := range ns {
		last = s.sendOne(ctx, ch, n)
		if last.Outcome != model.DeliverySent {
			// Stop on the first failure and report it. The dispatcher will retry the
			// whole batch, and PagerDuty folds a repeated trigger into the incident the
			// first one opened, so re-sending the ones that already landed is not a
			// duplicate page -- which is exactly what the dedup key is for.
			return last
		}
	}
	return last
}

func (s pagerDutySender) sendOne(ctx context.Context, ch Target, n model.Notification) Result {
	action := "trigger"
	if n.Kind.Resolving() {
		action = "resolve"
	} else if n.Kind == model.NotifyAlertAck {
		action = "acknowledge"
	}

	res := s.sendEvent(ctx, ch, n, action, pagerDutyDedupKey(n))
	if n.WasWithheld && res.Outcome == model.DeliverySent {
		// The message that this alert was withheld opened an incident of its own. It is over
		// once the alert fires, and otherwise shares its fate. After the event above, which is
		// the one that matters; if this fails, both are sent again, and repeating the first
		// changes nothing.
		if action == "trigger" {
			action = "resolve"
		}
		withheld := n
		withheld.Kind = model.NotifyAlertWithheld
		res = s.sendEvent(ctx, ch, n, action, pagerDutyDedupKey(withheld))
	}
	return res
}

// sendEvent sends one event about the incident of this key.
func (s pagerDutySender) sendEvent(ctx context.Context, ch Target, n model.Notification, action, key string) Result {
	ev := pdEvent{
		RoutingKey:  ch.Secret,
		EventAction: action,
		DedupKey:    key,
	}

	// A resolve or acknowledge carries only the key. PagerDuty ignores a payload on
	// them, and a resolve that names no key is dropped without opening or closing
	// anything -- which is the silent failure this product must not have.
	if action == "trigger" {
		if n.Kind == model.NotifyTest {
			// A test must not open a real incident on a real service. It is sent as a
			// trigger so the operator sees it arrive, with a dedup key of its own and
			// info severity, which PagerDuty's own routing rules can filter.
			ev.DedupKey = "vantage-test-" + n.At.UTC().Format("20060102T150405Z")
		}
		source := n.DeviceHostname
		if source == "" {
			source = n.DeviceIP
		}
		if source == "" {
			source = "vantage"
		}
		ev.Client = "Vantage"
		ev.ClientURL = n.URL
		ev.Payload = &pdPayload{
			Summary:   truncateRunes(summaryFor(n), pagerDutySummaryMax),
			Source:    source,
			Severity:  model.PagerDutySeverity(n.Severity),
			Timestamp: n.At.UTC().Format(time.RFC3339),
			Component: n.IfName,
			Group:     n.SiteName,
			Class:     n.Metric,
			CustomDetails: map[string]any{
				// The real severity, because the mapping onto PagerDuty's four levels
				// folds minor and warning together and the distinction is still worth
				// having in front of whoever opens the incident.
				"severity":  string(n.Severity),
				"rule":      n.RuleName,
				"device":    n.DeviceHostname,
				"device_ip": n.DeviceIP,
				"detail":    n.Body,
			},
		}
		if n.RootCauseHostname != "" {
			ev.Payload.CustomDetails["probable_cause"] = n.RootCauseHostname
		}
		if n.AlertCount > 0 {
			ev.Payload.CustomDetails["alerts_collapsed"] = n.AlertCount
		}
		if n.SuppressedCount > 0 {
			ev.Payload.CustomDetails["alerts_withheld"] = n.SuppressedCount
		}
		if n.URL != "" {
			ev.Links = []pdLink{{Href: n.URL, Text: "Open in Vantage"}}
		}
	}

	buf, err := json.Marshal(ev)
	if err != nil {
		return Result{Outcome: model.DeliveryFailed, Err: err}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.endpoint(ch), bytes.NewReader(buf))
	if err != nil {
		return Result{Outcome: model.DeliveryFailed, Err: err}
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", userAgent)

	res := doHTTP(ctx, s.guard, s.timeout, req, ch)

	// PagerDuty answers 202 on acceptance, and the generic classifier already treats
	// that as sent. The response body is worth parsing anyway: a 202 whose status is
	// not "success" has been accepted and not acted on, and reporting that as delivered
	// would be the product asserting someone was paged when they were not.
	if res.Outcome == model.DeliverySent && res.Response != "" {
		var pr pdResponse
		if json.Unmarshal([]byte(res.Response), &pr) == nil && pr.Status != "" && pr.Status != "success" {
			res.Outcome = model.DeliveryRetrying
			res.Retryable = true
			res.Err = fmt.Errorf("PagerDuty accepted the event but reported status %q: %s",
				pr.Status, pr.Message)
		}
	}
	return res
}

// pagerDutyDedupKey is the identity PagerDuty groups on.
//
// Derived from the alert id rather than the fingerprint string for one reason: the
// fingerprint is a rule-and-target identity that persists across the alert's whole
// life, which sounds right and is wrong here. An alert that resolves and re-breaches is
// a new alert upstream, and PagerDuty opens a new incident for a trigger whose key was
// previously resolved -- so keying on the fingerprint would make the second fault
// re-open a conversation about the first. Keying on the alert id keeps one incident per
// alert, which is the same unit the rest of the product counts in.
//
// Except for the message that an alert is withheld. PagerDuty adds a trigger whose key it has
// open to that incident and pages nobody, so if the alert then fired nobody would hear of it.
func pagerDutyDedupKey(n model.Notification) string {
	var key string
	switch {
	case n.IncidentID > 0:
		key = fmt.Sprintf("vantage-incident-%d", n.IncidentID)
	case n.AlertID > 0 && n.Kind == model.NotifyAlertWithheld:
		key = fmt.Sprintf("vantage-alert-%d-withheld", n.AlertID) // store.KeepClaims knows this form
	case n.AlertID > 0:
		key = fmt.Sprintf("vantage-alert-%d", n.AlertID)
	default:
		key = "vantage-" + n.At.UTC().Format("20060102T150405Z")
	}
	return truncateRunes(key, pagerDutyDedupKeyMax)
}

func summaryFor(n model.Notification) string {
	s := n.Title
	if n.DeviceHostname != "" && !strings.Contains(s, n.DeviceHostname) {
		s += " — " + n.DeviceHostname
	}
	return s
}

// truncateRunes cuts to a rune count without splitting a character in half.
//
// The documented limits are in characters. Cutting on bytes would both overshoot the
// limit for multi-byte text and, worse, leave a partial UTF-8 sequence at the end,
// which PagerDuty rejects as malformed JSON -- a 400, which is terminal, so one device
// with a non-ASCII name in its description would stop paging anyone about it at all.
func truncateRunes(s string, max int) string {
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max-1]) + "…"
}
