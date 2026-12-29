package notify

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"sync"
	"time"

	"github.com/pratapdalai/vantage-nms/internal/model"
	"github.com/pratapdalai/vantage-nms/internal/store"
	"github.com/pratapdalai/vantage-nms/internal/vault"
)

// ErrNoSender is returned for a channel kind this build cannot deliver to. It should be
// unreachable -- the schema constrains the column and the API validates the field -- but
// it is terminal rather than retryable if it ever happens, because retrying a kind that
// does not exist produces the same answer for ever.
var ErrNoSender = errors.New("no sender for this channel kind")

// ErrSealed is returned when a channel's secret cannot be opened because the vault has
// no key. Distinguished from a wrong secret, because the operator's next move differs:
// a sealed vault is a deployment problem affecting every channel at once, and telling
// them "the endpoint rejected the credential" would send them to the wrong place.
var ErrSealed = errors.New("the vault is sealed, so no channel credential can be opened")

// Report summarises one dispatch cycle.
type Report struct {
	Claimed    int           `json:"claimed"`
	Messages   int           `json:"messages"`
	Delivered  int           `json:"delivered"`
	Retried    int           `json:"retried"`
	Failed     int           `json:"failed"`
	Dropped    int           `json:"dropped"`
	Blocked    int           `json:"blocked"`
	Reconciled int           `json:"reconciled"`
	Duration   time.Duration `json:"duration"`
}

// Dispatcher delivers what the enqueuer recorded.
type Dispatcher struct {
	st       *store.Store
	vlt      *vault.Vault
	enq      *Enqueuer
	cfg      Config
	log      *slog.Logger
	tenantID int64
	worker   string

	senders map[model.ChannelKind]Sender

	mu         sync.Mutex
	lastReport Report
}

// NewDispatcher builds the delivery worker.
func NewDispatcher(st *store.Store, vlt *vault.Vault, enq *Enqueuer, tenantID int64,
	cfg Config, log *slog.Logger) *Dispatcher {

	guard := cfg.Guard()
	host, _ := os.Hostname()
	if host == "" {
		host = "collector"
	}
	return &Dispatcher{
		st: st, vlt: vlt, enq: enq, cfg: cfg, log: log, tenantID: tenantID,
		worker: fmt.Sprintf("%s/%d", host, os.Getpid()),
		senders: map[model.ChannelKind]Sender{
			model.ChannelWebhook:   webhookSender{guard: guard, timeout: cfg.HTTPTimeout},
			model.ChannelSlack:     slackSender{guard: guard, timeout: cfg.HTTPTimeout},
			model.ChannelPagerDuty: pagerDutySender{guard: guard, timeout: cfg.HTTPTimeout},
			model.ChannelEmail:     emailSender{guard: guard, timeout: cfg.SMTPTimeout},
		},
	}
}

// SenderFor exposes the sender for a kind, so the API can validate a channel's
// configuration with the same code that will later deliver to it. A form that accepts
// a configuration the dispatcher then rejects is worse than no validation.
func (d *Dispatcher) SenderFor(kind model.ChannelKind) (Sender, bool) {
	s, ok := d.senders[kind]
	return s, ok
}

// LastReport returns the most recent cycle summary.
func (d *Dispatcher) LastReport() Report {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.lastReport
}

// Run delivers on a timer until the context is cancelled.
func (d *Dispatcher) Run(ctx context.Context) {
	ticker := time.NewTicker(d.cfg.Tick)
	defer ticker.Stop()

	d.log.Info("notification dispatcher started",
		"tick", d.cfg.Tick, "workers", d.cfg.Workers,
		"max_attempts", d.cfg.MaxAttempts,
		"private_targets", d.cfg.AllowPrivateTargets)

	for {
		select {
		case <-ctx.Done():
			d.log.Info("notification dispatcher stopped")
			return
		case <-ticker.C:
			rep, err := d.DispatchOnce(ctx)
			if err != nil {
				d.log.Error("notification dispatch failed", "error", err)
				continue
			}
			d.mu.Lock()
			d.lastReport = rep
			d.mu.Unlock()
			if rep.Messages > 0 || rep.Failed > 0 || rep.Blocked > 0 {
				d.log.Info("notification cycle",
					"messages", rep.Messages, "notifications", rep.Claimed,
					"delivered", rep.Delivered, "retried", rep.Retried,
					"failed", rep.Failed, "blocked", rep.Blocked,
					"took", rep.Duration.Round(time.Millisecond))
			}
		}
	}
}

// DispatchOnce runs one cycle.
func (d *Dispatcher) DispatchOnce(ctx context.Context) (Report, error) {
	start := time.Now()
	var rep Report

	// A worker that died mid-delivery left its batch claimed. Nothing else will ever
	// pick those up, so they would be neither sent nor reported as failed -- the one
	// outcome a notification system must not produce.
	if n, err := d.st.ReleaseStaleClaims(ctx, d.cfg.StaleClaimAfter); err != nil {
		d.log.Error("cannot release stale notification claims", "error", err)
	} else if n > 0 {
		d.log.Warn("released notifications claimed by a worker that did not finish",
			"count", n, "older_than", d.cfg.StaleClaimAfter)
	}

	if n, err := d.st.DropForDisabledChannels(ctx, d.tenantID); err != nil {
		d.log.Error("cannot drop notifications for disabled channels", "error", err)
	} else if n > 0 {
		rep.Dropped += int(n)
	}

	rep.Reconciled = d.reconcile(ctx)

	channels, err := d.st.ChannelsWithWork(ctx, d.tenantID)
	if err != nil {
		return rep, err
	}
	if len(channels) == 0 {
		rep.Duration = time.Since(start)
		return rep, nil
	}

	workers := d.cfg.Workers
	if workers <= 0 {
		workers = 4
	}
	sem := make(chan struct{}, workers)
	var wg sync.WaitGroup
	var mu sync.Mutex

	for _, chID := range channels {
		wg.Add(1)
		go func(chID int64) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			sub := d.dispatchChannel(ctx, chID)
			mu.Lock()
			rep.Claimed += sub.Claimed
			rep.Messages += sub.Messages
			rep.Delivered += sub.Delivered
			rep.Retried += sub.Retried
			rep.Failed += sub.Failed
			rep.Dropped += sub.Dropped
			rep.Blocked += sub.Blocked
			mu.Unlock()
		}(chID)
	}
	wg.Wait()

	rep.Duration = time.Since(start)
	return rep, nil
}

// reconcile enqueues firing alerts that no route has a row for. See the store method
// for the three cases this covers.
func (d *Dispatcher) reconcile(ctx context.Context) int {
	pending, err := d.st.UnnotifiedFiringAlerts(ctx, d.tenantID, d.cfg.ReconcileWindow, 200)
	if err != nil {
		d.log.Error("cannot reconcile notifications against firing alerts", "error", err)
		return 0
	}
	if len(pending) == 0 {
		return 0
	}
	n := d.enq.ReconcileFiring(ctx, d.tenantID, pending)
	if n > 0 {
		d.log.Info("queued notifications for firing alerts that had none",
			"count", n,
			"why", "a route was enabled after they fired, or the collector restarted between writes")
	}
	return n
}

// dispatchChannel claims and delivers one channel's due messages.
func (d *Dispatcher) dispatchChannel(ctx context.Context, channelID int64) Report {
	var rep Report

	ch, err := d.st.GetChannel(ctx, d.tenantID, channelID)
	if err != nil {
		d.log.Error("cannot load a notification channel", "channel_id", channelID, "error", err)
		return rep
	}

	// Claim generously and partition below. The ceiling here is deliberately above any
	// single route's max_per_message: claiming per route would mean a channel with
	// eight routes makes eight claims a tick, and the point of claiming per channel is
	// that one endpoint gets one conversation.
	items, err := d.st.ClaimDue(ctx, d.tenantID, channelID, 200, d.worker)
	if err != nil {
		d.log.Error("cannot claim notifications", "channel", ch.Name, "error", err)
		return rep
	}
	if len(items) == 0 {
		return rep
	}
	rep.Claimed = len(items)

	if !ch.Enabled {
		// Disabled between the claim and now. Dropped, not failed.
		ids := idsOf(items)
		_ = d.st.MarkTerminal(ctx, ids, model.OutboxDropped,
			"the channel was disabled before this message was delivered")
		rep.Dropped = len(ids)
		return rep
	}

	if ch.Kind.Paging() {
		// The channel was something quieter when these were queued. See NotifyKind.Pages.
		page, quiet := items[:0:0], items[:0:0]
		for _, it := range items {
			if it.Kind.Pages() {
				page = append(page, it)
			} else {
				quiet = append(quiet, it)
			}
		}
		if ids := idsOf(quiet); len(ids) > 0 {
			_ = d.st.MarkTerminal(ctx, ids, model.OutboxDropped,
				"the channel now pages somebody, and this is not something to page anybody about")
			rep.Dropped += len(ids)
		}
		if items = page; len(items) == 0 {
			return rep
		}
	}

	sender, ok := d.senders[ch.Kind]
	if !ok {
		ids := idsOf(items)
		_ = d.st.MarkTerminal(ctx, ids, model.OutboxFailed, ErrNoSender.Error())
		d.record(ctx, ch, nil, len(ids), 1, model.DeliveryFailed, 0, ErrNoSender.Error(), "", 0)
		rep.Failed = len(ids)
		return rep
	}

	secret, err := d.st.OpenChannelSecret(ctx, d.tenantID, channelID, d.vlt)
	if err != nil {
		// Could not open the credential. Retried rather than failed: a sealed vault is
		// a deployment state that gets fixed, and giving up on every queued page
		// because the key was not mounted yet would discard exactly the messages the
		// operator most wants once it is.
		msg := ErrSealed.Error()
		if !errors.Is(err, vault.ErrSealed) {
			msg = fmt.Sprintf("the channel credential could not be opened: %v", err)
		}
		d.retryOrFail(ctx, ch, items, msg, &rep)
		return rep
	}

	target := Target{
		ID: ch.ID, Name: ch.Name, Kind: ch.Kind, Config: ch.Config,
		Secret: secret, BaseURL: d.cfg.BaseURL,
	}

	for _, batch := range d.partition(ctx, items) {
		rep.Messages++
		d.deliver(ctx, ch, sender, target, batch, &rep)
	}
	return rep
}

// partition splits a claim into the messages that will actually be sent.
//
// Grouped by route, because max_per_message is a route's statement about its own reader
// and two routes on one channel can disagree; then chunked by that ceiling. A paging
// channel is split to one notification per message, which is the decision explained in
// pagerduty.go -- a digest reaching a paging vendor pages one person about one of its
// contents and silently loses the rest.
func (d *Dispatcher) partition(ctx context.Context, items []model.OutboxItem) [][]model.OutboxItem {
	byRoute := map[int64][]model.OutboxItem{}
	order := []int64{}
	for _, it := range items {
		if _, seen := byRoute[it.RouteID]; !seen {
			order = append(order, it.RouteID)
		}
		byRoute[it.RouteID] = append(byRoute[it.RouteID], it)
	}

	var out [][]model.OutboxItem
	for _, routeID := range order {
		group := byRoute[routeID]
		max := 20
		if routeID > 0 {
			if r, err := d.st.GetRoute(ctx, d.tenantID, routeID); err == nil {
				if r.MaxPerMessage > 0 {
					max = r.MaxPerMessage
				}
				if r.ChannelKind.Paging() {
					max = 1
				}
			}
		} else {
			// Addressed rather than routed -- a test or a finished report. Each is one
			// message by definition: two tests batched into one request would answer
			// the question "did my channel work" with a message that does not look
			// like what a real notification looks like, and two reports in one message
			// would bury the second.
			max = 1
		}
		for i := 0; i < len(group); i += max {
			end := i + max
			if end > len(group) {
				end = len(group)
			}
			out = append(out, group[i:end])
		}
	}
	return out
}

// deliver sends one message and records what happened.
func (d *Dispatcher) deliver(ctx context.Context, ch model.Channel, sender Sender,
	target Target, batch []model.OutboxItem, rep *Report) {

	ns := make([]model.Notification, 0, len(batch))
	for _, it := range batch {
		ns = append(ns, it.Payload)
	}
	ids := idsOf(batch)
	attempt := batch[0].Attempts + 1

	start := time.Now()
	res := sender.Send(ctx, target, ns)
	elapsed := time.Since(start)

	errText := ""
	if res.Err != nil {
		errText = scrub(res.Err.Error(), target.Secret)
	}

	var outboxID *int64
	if len(batch) == 1 {
		id := batch[0].ID
		outboxID = &id
	}
	d.record(ctx, ch, outboxID, len(batch), attempt, res.Outcome,
		res.StatusCode, errText, res.Response, elapsed)

	switch res.Outcome {
	case model.DeliverySent:
		_ = d.st.MarkSent(ctx, ids)
		_ = d.st.RecordChannelAttempt(ctx, ch.ID, true, "")
		rep.Delivered += len(ids)

	case model.DeliveryBlocked:
		// The product refused to make the request. Terminal: the address will resolve
		// the same way on the next attempt, and retrying would bury the one error
		// message that names the real problem under identical copies of itself.
		_ = d.st.MarkTerminal(ctx, ids, model.OutboxFailed, errText)
		_ = d.st.RecordChannelAttempt(ctx, ch.ID, false, errText)
		rep.Blocked += len(ids)
		d.log.Warn("refused to deliver a notification to a forbidden address",
			"channel", ch.Name, "error", errText)

	case model.DeliveryDropped:
		_ = d.st.MarkTerminal(ctx, ids, model.OutboxDropped, errText)
		rep.Dropped += len(ids)

	case model.DeliveryFailed:
		_ = d.st.MarkTerminal(ctx, ids, model.OutboxFailed, errText)
		_ = d.st.RecordChannelAttempt(ctx, ch.ID, false, errText)
		rep.Failed += len(ids)

	default:
		if !res.Retryable {
			_ = d.st.MarkTerminal(ctx, ids, model.OutboxFailed, errText)
			_ = d.st.RecordChannelAttempt(ctx, ch.ID, false, errText)
			rep.Failed += len(ids)
			return
		}
		d.retryOrFail(ctx, ch, batch, errText, rep)
	}
}

// retryOrFail schedules another attempt, or gives up once the budget is spent.
func (d *Dispatcher) retryOrFail(ctx context.Context, ch model.Channel,
	batch []model.OutboxItem, errText string, rep *Report) {

	ids := idsOf(batch)
	attempt := batch[0].Attempts + 1
	maxAttempts := d.cfg.MaxAttempts
	if maxAttempts <= 0 {
		maxAttempts = 5
	}

	if attempt >= maxAttempts {
		// Giving up is recorded as a fact, with the count, so the operator reading the
		// delivery log knows this was a budget running out and not a single refusal.
		final := fmt.Sprintf("gave up after %d attempts: %s", attempt, errText)
		_ = d.st.MarkTerminal(ctx, ids, model.OutboxFailed, final)
		_ = d.st.RecordChannelAttempt(ctx, ch.ID, false, final)
		rep.Failed += len(ids)
		d.log.Error("a notification was never delivered",
			"channel", ch.Name, "attempts", attempt, "error", errText)
		return
	}

	next := time.Now().Add(d.cfg.backoffFor(attempt))
	_ = d.st.MarkRetry(ctx, ids, next, errText)
	_ = d.st.RecordChannelAttempt(ctx, ch.ID, false, errText)
	rep.Retried += len(ids)
}

// record writes one row to the delivery log.
func (d *Dispatcher) record(ctx context.Context, ch model.Channel, outboxID *int64,
	batched, attempt int, outcome model.DeliveryOutcome, status int,
	errText, response string, elapsed time.Duration) {

	if err := d.st.RecordDelivery(ctx, model.Delivery{
		TenantID: d.tenantID, OutboxID: outboxID, ChannelID: ch.ID,
		Attempt: attempt, Batched: batched,
		StartedAt: time.Now().Add(-elapsed), DurationMS: int(elapsed.Milliseconds()),
		Outcome: outcome, StatusCode: status,
		Error: errText, Response: response,
	}); err != nil {
		d.log.Error("cannot record a notification delivery", "channel", ch.Name, "error", err)
	}
}

func idsOf(items []model.OutboxItem) []int64 {
	out := make([]int64, 0, len(items))
	for _, it := range items {
		out = append(out, it.ID)
	}
	return out
}

// Enqueuer exposes the enqueuer, so the API can queue a test through exactly the path a
// real notification takes.
func (d *Dispatcher) Enqueuer() *Enqueuer { return d.enq }
