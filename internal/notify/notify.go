// Package notify delivers what the alerting engine decided was worth telling a human.
//
// The engine upstream spends four mechanisms deciding that the answer to "is this worth
// waking someone for" is usually no: deduplication, sustain and hysteresis, dependency
// suppression and flap damping. The first thing to understand about this package is
// that it can undo all of them. A notification layer that faithfully relays every state
// transition takes an estate that generates one alert per outage and delivers four
// hundred messages, and the on-call engineer mutes the channel -- at which point the
// product has a working correlation engine and a customer who hears nothing.
//
// So the restraint is structural rather than configurable:
//
//   - Only a firing alert is delivered. A pending alert has not met its sustain
//     duration; a suppressed one was withheld on purpose. Neither gets an outbox row at
//     all, rather than getting one that is filtered later, because a row that exists is
//     a row some future code path can decide to send.
//   - A burst leaves as one message. Each route has a grouping window, and anything
//     that arrives inside it is delivered as a digest naming every subject. The window
//     defaults to a minute for chat and zero for paging, which is the difference
//     between the two media rather than a preference.
//   - A ceiling applies even when the window is zero, because the case that needs it is
//     the one where the window was set small on purpose and two thousand ports went
//     down anyway.
//   - An incident is preferred to the alerts inside it. One core switch failing arrives
//     as one message naming the switch.
//
// Delivery is an outbox rather than a call from the evaluator. Inline sending means a
// slow endpoint stalls rule evaluation for every other device in the estate, a crash
// between storing the alert and posting the webhook loses the page with nothing
// recording that it was owed, and nothing is retried. Here the evaluator records an
// obligation and returns; the dispatcher in this package delivers it, retries with
// backoff, and writes down what the far end said.
//
// The obligation is also reconciled, not merely appended. Enqueueing on the transition
// is the fast path; a sweep each cycle finds firing alerts that have no row on a route
// that wants them and enqueues those too. That covers the crash between the two writes,
// and -- more often -- the route somebody created after the alert had already fired.
//
// Three further things are true of every channel in here, and each is a decision rather
// than an implementation detail. A channel's target is credential material: a Slack
// webhook URL is not a location that needs a password, it is the password. An operator
// supplied URL is a server-side request forgery primitive aimed at the most privileged
// network position in the estate, which is what guard.go is about. And a channel must
// be testable before an incident, because the first time anyone finds out the URL is
// wrong must not be the night it is needed.
//
// What is deliberately absent: on-call rotations, escalation policies and quiet hours.
// Those are a paging product, PagerDuty and its competitors are that product, and the
// honest thing is to integrate with them rather than to ship a worse one. What this
// package owes them is a correct dedup key and a resolve that actually closes the
// incident, which is in pagerduty.go.
package notify

import (
	"context"
	"strings"
	"time"

	"github.com/pratapdalai/vantage-nms/internal/model"
)

// timeNow is injected so tests can fix the clock without sleeping.
type timeNow func() time.Time

// firstTime returns the first non-nil time, falling back to the last argument. Alerts
// carry several optional timestamps and a message should be stamped with the most
// specific one available -- fired-at for a fire, resolved-at for a resolve -- rather
// than with whenever the dispatcher got round to it.
func firstTime(opt *time.Time, fallback time.Time) time.Time {
	if opt != nil && !opt.IsZero() {
		return *opt
	}
	return fallback
}

// Result is what one delivery attempt achieved.
type Result struct {
	Outcome    model.DeliveryOutcome
	StatusCode int
	// Response is what the far end said, truncated. Kept because a 400 from a paging
	// vendor names the field that was wrong, and without it the operator is left with
	// "it did not work".
	Response string
	Err      error
	// Retryable distinguishes "try again in a while" from "this will never work". The
	// distinction is the difference between a transient outage and an endpoint that is
	// going to be retried every thirty minutes until somebody notices, so each channel
	// is required to decide it rather than defaulting.
	Retryable bool
	// Unreached goes with Retryable, and says that the endpoint never saw the message: there
	// was no connection, or it turned this server away first. The other messages that wait for
	// it would fare no better, so they are not tried one by one. An endpoint that took the
	// message and did not answer is not meant, because that may be due to the message.
	Unreached bool
	// MaybeDelivered goes with an outcome other than sent, and says that the endpoint was given
	// the whole message and the connection ended without an answer. Many deliver it all the
	// same. It is tried again, and yet whoever may have it is told when it is over.
	MaybeDelivered bool
	// PutOff goes with sent, and are the recipients that a mail server asked to try again later.
	PutOff []string
	// Refused goes with an outcome other than sent, and says that a mail server did all that was
	// asked of it, but would not take the message for any of the recipients.
	Refused bool
}

// Sender delivers one or more notifications to one channel.
//
// Notifications arrive as a slice because grouping is the normal case, not an
// extension: a sender is expected to render one message for the batch it is given. A
// sender that loops and sends one request per notification would reintroduce the flood
// the grouping window exists to prevent, so the batch is handed over whole and each
// sender decides how to say "and eleven others" in its own medium. PagerDuty is the one
// exception and says why in its own file.
type Sender interface {
	// Kind identifies which channel kind this sender serves.
	Kind() model.ChannelKind
	// Send delivers the batch. It returns a Result even on failure: the attempt is
	// recorded either way, and an error with no outcome would leave the delivery log
	// unable to say what happened.
	Send(ctx context.Context, ch Target, ns []model.Notification) Result
	// Validate checks a channel's configuration before it is saved, so that a
	// misconfiguration is reported in the form rather than discovered in a delivery log
	// during an outage.
	Validate(ctx context.Context, ch Target) error
}

// Target is a channel with its secret opened, as a sender needs it. It exists so that
// the plaintext lives in one shape, is built at the point of use and is not a field on
// anything that gets stored, logged or serialised.
type Target struct {
	ID     int64
	Name   string
	Kind   model.ChannelKind
	Config model.ChannelConfig

	// Secret is the opened credential: the webhook URL for Slack, the routing key for
	// PagerDuty, the password for SMTP, the bearer token for a webhook.
	Secret string

	// BaseURL is this product's own address, for deep links back into it.
	BaseURL string
}

// truncate caps a string for storage, marking that it was cut.
//
// Applied to every response body kept in the delivery log. An endpoint that answers an
// error with a megabyte of HTML should cost one row of a few hundred bytes, not a
// megabyte per retry per channel -- the delivery log is written most heavily exactly
// when something is wrong, which is the worst time to be storing whatever the far end
// felt like sending.
func truncate(s string, max int) string {
	s = strings.TrimSpace(s)
	if len(s) <= max {
		return s
	}
	return s[:max] + "… (truncated)"
}

// scrub removes anything secret-shaped from text that is about to be stored or logged.
//
// It exists for one specific accident: an endpoint that rejects a request by echoing
// the request back, including the URL it was sent to -- which for Slack and PagerDuty
// is the credential. That response body then lands in the delivery log, which the API
// serves and the UI prints, and the channel's secret has been published by the error
// path. Belt and braces over never putting the secret in the URL's visible parts, but
// the braces are cheap and the failure is unrecoverable.
func scrub(s string, secrets ...string) string {
	for _, sec := range secrets {
		if len(sec) < 8 {
			// Too short to be a credential worth masking and too short to replace
			// without mangling unrelated text.
			continue
		}
		s = strings.ReplaceAll(s, sec, "[redacted]")
		// A URL-bearing secret is often echoed back percent-encoded or with its path
		// split; the last path element is the high-entropy part and is worth masking
		// on its own.
		if i := strings.LastIndex(sec, "/"); i >= 0 && len(sec)-i > 8 {
			s = strings.ReplaceAll(s, sec[i+1:], "[redacted]")
		}
	}
	return s
}
