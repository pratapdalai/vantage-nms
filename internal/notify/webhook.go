package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptrace"
	"strings"
	"sync/atomic"
	"time"

	"github.com/pratapdalai/vantage-nms/internal/model"
)

// The generic webhook: a JSON POST to a URL the operator chooses.
//
// It carries more weight than it looks because of what is NOT in this package. Microsoft
// retired Office 365 connectors within Teams during 2026, which is what every
// monitoring product's "Teams channel" was built on, and the replacement -- a Power
// Automate workflow -- is reached by posting an Adaptive Card to a URL. Shipping a
// dedicated Teams sender would therefore mean shipping a dead one, and a product that
// advertises an integration that stopped working is worse than one that says "use the
// webhook and here is the body shape". So this is the Teams path, and the docs say so.
//
// The body is this product's own schema rather than any vendor's, and it is versioned.
// Anything consuming a webhook is parsing these field names, which makes them an
// interface: renaming one later breaks somebody's automation silently, at the moment
// they need it.

// webhookSender posts notifications as JSON.
type webhookSender struct {
	guard   Guard
	timeout time.Duration
}

func (webhookSender) Kind() model.ChannelKind { return model.ChannelWebhook }

// webhookBody is the published payload shape. Treated as an interface, not an internal
// detail: see the file header.
type webhookBody struct {
	// Version is sent so a consumer can branch rather than guess. It changes only when
	// a field is removed or re-meant; adding one does not move it.
	Version string `json:"version"`
	Source  string `json:"source"`
	// Kind is the single event kind when the batch holds one, or "digest" when it
	// holds several, so a consumer can switch on it without counting the array first.
	Kind string `json:"kind"`
	// Severity is the WORST severity in the batch. A digest that reported the first
	// item's severity would let a critical fault arrive labelled "info" because
	// something trivial got there first.
	Severity string `json:"severity"`
	Count    int    `json:"count"`
	// Title is the one line to show if the consumer shows only one line.
	Title         string               `json:"title"`
	SentAt        time.Time            `json:"sent_at"`
	Notifications []model.Notification `json:"notifications"`
}

func (s webhookSender) Validate(ctx context.Context, ch Target) error {
	u := strings.TrimSpace(ch.Config.URL)
	if u == "" {
		return errors.New("a webhook needs a URL")
	}
	if m := ch.Config.Method; m != "" && m != http.MethodPost && m != http.MethodPut {
		return fmt.Errorf("the method must be POST or PUT, not %q", m)
	}
	for k := range ch.Config.Headers {
		if err := checkHeaderName(k); err != nil {
			return err
		}
	}
	return s.guard.CheckURL(ctx, u)
}

// forbiddenHeaders are the ones a channel may not set from the non-secret half of its
// configuration.
//
// Authorization is the one that matters and the reason the list exists. The config
// object is stored unsealed, returned by the API and written to the audit trail, by
// design, so that an operator can see where a notification went. A credential typed
// into it would be published by all three of those -- so the product refuses it and
// points at auth_header, which puts the same value in the envelope instead. Refusing is
// better than sealing it silently: an operator who believes they configured a header
// and finds it missing files a bug, whereas one who is told why changes one field.
var forbiddenHeaders = map[string]string{
	"authorization":       "put the token in the channel's secret and name this header in auth_header, so it is sealed rather than stored in the clear",
	"proxy-authorization": "a proxy credential does not belong in a notification channel",
	"cookie":              "put the token in the channel's secret and name this header in auth_header",
	"host":                "rewriting Host would send this request to a different server than its URL names",
	"content-length":      "the transport sets this",
	"connection":          "this is a hop-by-hop header the transport owns",
	"transfer-encoding":   "this is a hop-by-hop header the transport owns",
}

func checkHeaderName(name string) error {
	lower := strings.ToLower(strings.TrimSpace(name))
	if lower == "" {
		return errors.New("a header with no name cannot be sent")
	}
	// A newline in a header name is request splitting. Go's own transport rejects it,
	// but it is refused here so the operator is told at save time by a message about
	// their configuration rather than at send time by a transport error.
	if strings.ContainsAny(name, "\r\n\x00") || strings.ContainsAny(lower, " \t") {
		return fmt.Errorf("the header name %q contains a character that is not allowed in one", name)
	}
	if why, bad := forbiddenHeaders[lower]; bad {
		return fmt.Errorf("the %s header cannot be set here: %s", name, why)
	}
	return nil
}

func (s webhookSender) Send(ctx context.Context, ch Target, ns []model.Notification) Result {
	if len(ns) == 0 {
		return Result{Outcome: model.DeliveryDropped, Err: errors.New("nothing to send")}
	}
	body := webhookBody{
		Version:       "1",
		Source:        "vantage",
		Kind:          batchKind(ns),
		Severity:      string(worstSeverity(ns)),
		Count:         len(ns),
		Title:         batchTitle(ns),
		SentAt:        time.Now().UTC(),
		Notifications: ns,
	}
	buf, err := json.Marshal(body)
	if err != nil {
		// Unreachable in practice, and terminal if it ever happens: retrying a payload
		// that cannot be encoded produces the same failure for ever.
		return Result{Outcome: model.DeliveryFailed, Err: err}
	}

	method := ch.Config.Method
	if method == "" {
		method = http.MethodPost
	}
	req, err := http.NewRequestWithContext(ctx, method, ch.Config.URL, bytes.NewReader(buf))
	if err != nil {
		return Result{Outcome: model.DeliveryFailed, Err: err}
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", userAgent)
	for k, v := range ch.Config.Headers {
		if checkHeaderName(k) == nil {
			req.Header.Set(k, sanitiseHeaderValue(v))
		}
	}
	if ch.Secret != "" {
		name := ch.Config.AuthHeader
		if name == "" {
			name = "Authorization"
		}
		if checkHeaderName(name) == nil || strings.EqualFold(name, "Authorization") {
			req.Header.Set(name, sanitiseHeaderValue(ch.Secret))
		}
	}

	return doHTTP(ctx, s.guard, s.timeout, req, ch)
}

// sanitiseHeaderValue strips the characters that would split a request into two.
func sanitiseHeaderValue(v string) string {
	return strings.NewReplacer("\r", "", "\n", "", "\x00", "").Replace(v)
}

const userAgent = "Vantage-NMS/1.0 (+notification)"

// doHTTP performs the request and classifies the answer. Shared by every HTTP-shaped
// sender so that the retry decision is made in one place.
func doHTTP(ctx context.Context, g Guard, timeout time.Duration, req *http.Request, ch Target) Result {
	client := g.HTTPClient(timeout, req.URL.Hostname())
	var connected, written atomic.Bool
	resp, err := client.Do(req.WithContext(httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		GotConn:      func(httptrace.GotConnInfo) { connected.Store(true) },
		WroteRequest: func(w httptrace.WroteRequestInfo) { written.Store(w.Err == nil) },
	})))
	if err != nil {
		// A refusal by the guard is not a transport failure and must not be retried:
		// the address will resolve the same way in thirty minutes, and the operator
		// needs to be sent to the channel's URL rather than to their network.
		if errors.Is(err, ErrBlocked) {
			return Result{
				Outcome:   model.DeliveryBlocked,
				Err:       err,
				Retryable: false,
			}
		}
		return Result{Outcome: model.DeliveryRetrying, Err: err, Retryable: true,
			Unreached: !connected.Load(), MaybeDelivered: written.Load()}
	}
	defer resp.Body.Close()

	// Read a bounded amount. An endpoint that answers an error with a megabyte of HTML
	// should not be able to spend this product's memory once per retry per channel.
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<10))
	text := scrub(truncate(string(raw), 512), ch.Secret, ch.Config.URL)

	switch {
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		return Result{Outcome: model.DeliverySent, StatusCode: resp.StatusCode, Response: text}
	case resp.StatusCode == http.StatusTooManyRequests,
		resp.StatusCode == http.StatusRequestTimeout,
		resp.StatusCode >= 500:
		// Transient by the far end's own account.
		return Result{
			Outcome: model.DeliveryRetrying, StatusCode: resp.StatusCode,
			Response: text, Retryable: true,
			Err: fmt.Errorf("the endpoint answered %s", resp.Status),
		}
	default:
		// 4xx other than 408 and 429: the request is wrong, and sending it again
		// unchanged produces the same answer. Retrying here is how a product ends up
		// hammering an endpoint every thirty minutes for a week over a typo.
		return Result{
			Outcome: model.DeliveryFailed, StatusCode: resp.StatusCode,
			Response: text, Retryable: false,
			Err: fmt.Errorf("the endpoint answered %s and will answer the same again", resp.Status),
		}
	}
}

// batchKind names what a batch is. A single-item batch reports its own kind so that a
// consumer can switch on it; a mixed one reports "digest" rather than the first item's
// kind, which would be a lie about the rest.
func batchKind(ns []model.Notification) string {
	if len(ns) == 1 {
		return string(ns[0].Kind)
	}
	first := ns[0].Kind
	for _, n := range ns[1:] {
		if n.Kind != first {
			return "digest"
		}
	}
	return string(first) + ".digest"
}

// worstSeverity is the highest rank in the batch. See webhookBody.Severity.
func worstSeverity(ns []model.Notification) model.Severity {
	worst := model.SevInfo
	for _, n := range ns {
		if n.Severity.Rank() > worst.Rank() {
			worst = n.Severity
		}
	}
	return worst
}

// batchTitle is the one line to show when only one line is shown.
func batchTitle(ns []model.Notification) string {
	if len(ns) == 1 {
		return ns[0].Title
	}
	// Named by the worst thing in it, with a count: an operator scanning a list needs
	// to know both how bad and how many, and "11 notifications" alone tells them
	// neither.
	worst := worstSeverity(ns)
	lead := ns[0]
	for _, n := range ns {
		if n.Severity == worst {
			lead = n
			break
		}
	}
	return fmt.Sprintf("%s and %d more", lead.Title, len(ns)-1)
}
