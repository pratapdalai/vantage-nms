package notify

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"slices"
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

	// How long after it has been told to stop the dispatcher may still wait for an endpoint,
	// and how long it may go on recording what became of a message.
	sendFor, recordFor time.Duration

	mu         sync.Mutex
	lastReport Report
	// unrecorded were delivered, and the database could not be told.
	unrecorded []int64
}

// Together with what else a stop waits for, these stay within the stop_grace_period in
// deploy/docker-compose.yml, after which the server is killed. The first is more than the
// usual timeouts of the senders, so that what is under way can normally be finished.
const (
	defaultSendFor   = 32 * time.Second
	defaultRecordFor = 40 * time.Second
)

// NewDispatcher builds the delivery worker.
func NewDispatcher(st *store.Store, vlt *vault.Vault, enq *Enqueuer, tenantID int64,
	cfg Config, log *slog.Logger) *Dispatcher {

	host, _ := os.Hostname()
	if host == "" {
		host = "collector"
	}
	return &Dispatcher{
		st: st, vlt: vlt, enq: enq, cfg: cfg, log: log, tenantID: tenantID,
		worker:  fmt.Sprintf("%s/%d", host, os.Getpid()),
		sendFor: defaultSendFor, recordFor: defaultRecordFor,
		senders: senders(cfg, cfg.Guard()),
	}
}

func senders(cfg Config, guard Guard) map[model.ChannelKind]Sender {
	return map[model.ChannelKind]Sender{
		model.ChannelWebhook:   webhookSender{guard: guard, timeout: cfg.HTTPTimeout},
		model.ChannelSlack:     slackSender{guard: guard, timeout: cfg.HTTPTimeout},
		model.ChannelPagerDuty: pagerDutySender{guard: guard, timeout: cfg.HTTPTimeout},
		model.ChannelEmail:     emailSender{guard: guard, timeout: cfg.SMTPTimeout},
	}
}

// CheckChannel checks a channel's configuration on a server that does not deliver. Where the
// channel points is left out: which addresses are allowed, and what a name resolves to, is
// for the servers that connect there, and they check it each time they do.
func CheckChannel(ctx context.Context, ch Target) error {
	s, ok := senders(Config{}, Guard{unchecked: true})[ch.Kind]
	if !ok {
		return ErrNoSender
	}
	return s.Validate(ctx, ch)
}

// SenderFor exposes the sender for a kind, so the API can validate a channel's
// configuration with the same code that will later deliver to it. A form that accepts
// a configuration the dispatcher then rejects is worse than no validation.
func (d *Dispatcher) SenderFor(kind model.ChannelKind) (Sender, bool) {
	s, ok := d.senders[kind]
	return s, ok
}

// SetNode has the dispatcher claim messages as this server. Called before it is started.
func (d *Dispatcher) SetNode(id string) { d.worker = id }

// LastReport returns the most recent cycle summary.
func (d *Dispatcher) LastReport() Report {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.lastReport
}

// outlast returns a context that ends some time after ctx does.
func outlast(ctx context.Context, by time.Duration) (context.Context, context.CancelFunc) {
	out, cancel := context.WithCancel(context.WithoutCancel(ctx))
	stop := context.AfterFunc(ctx, func() {
		select {
		case <-time.After(by):
			cancel()
		case <-out.Done():
		}
	})
	return out, func() { stop(); cancel() }
}

// Run delivers on a timer until the context is cancelled. Then it finishes the messages that
// are on their way, starts no others, and returns: whoever stops the server has to wait for
// that. A message whose delivery is not recorded is sent a second time by the next server.
func (d *Dispatcher) Run(ctx context.Context) {
	ticker := time.NewTicker(d.cfg.Tick)
	defer ticker.Stop()
	last, cancel := outlast(ctx, d.recordFor)
	defer cancel()

	d.log.Info("notification dispatcher started",
		"tick", d.cfg.Tick, "workers", d.cfg.Workers,
		"max_attempts", d.cfg.MaxAttempts,
		"private_targets", d.cfg.AllowPrivateTargets)

	for {
		select {
		case <-ctx.Done():
			for d.recordDelivered(last) != nil {
				select {
				case <-last.Done():
				case <-time.After(500 * time.Millisecond):
					continue
				}
				d.log.Error("some notifications were delivered and the database could not be told; they will be sent again",
					"count", len(d.unrecorded))
				break
			}
			d.log.Info("notification dispatcher stopped")
			return
		case <-ticker.C:
			if ctx.Err() != nil {
				continue
			}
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

// DispatchOnce runs one cycle. If ctx ends in the middle of it, the deliveries that have begun
// are finished and recorded, and no others are begun.
func (d *Dispatcher) DispatchOnce(ctx context.Context) (Report, error) {
	start := time.Now()
	var rep Report
	send, cancelSend := outlast(ctx, d.sendFor)
	defer cancelSend()
	record, cancelRecord := outlast(ctx, d.recordFor)
	defer cancelRecord()

	// Before stale claims are released, or these would be among them.
	if err := d.recordDelivered(record); err != nil {
		return rep, fmt.Errorf("record notifications that have been delivered: %w", err)
	}

	// A worker that died mid-delivery left its batch claimed. Nothing else will ever
	// pick those up, so they would be neither sent nor reported as failed -- the one
	// outcome a notification system must not produce.
	if n, err := d.st.ReleaseStaleClaims(ctx, d.cfg.StaleClaimAfter, d.worker); err != nil {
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

	if ctx.Err() != nil {
		return rep, nil
	}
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
			sub := d.dispatchChannel(ctx, send, record, chID)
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

// reconcile enqueues what no route has a row for and should: firing alerts, and what has
// ended or been acknowledged. See the store methods for the cases these cover.
func (d *Dispatcher) reconcile(ctx context.Context) int {
	total := 0
	pending, err := d.st.UnnotifiedFiringAlerts(ctx, d.tenantID, d.cfg.ReconcileWindow, 200)
	if err != nil {
		d.log.Error("cannot reconcile notifications against firing alerts", "error", err)
	} else if len(pending) > 0 {
		if n := d.enq.ReconcileFiring(ctx, d.tenantID, pending); n > 0 {
			total += n
			d.log.Info("queued notifications for firing alerts that had none",
				"count", n,
				"why", "a route was enabled after they fired, or the collector restarted between writes")
		}
	}

	untold, err := d.st.UntoldEndings(ctx, d.tenantID, d.cfg.ReconcileWindow, 200)
	if err != nil {
		d.log.Error("cannot look for alerts and incidents that ended without a message", "error", err)
		return total
	}
	if n := d.enq.ReconcileEndings(ctx, d.tenantID, untold); n > 0 {
		total += n
		d.log.Info("queued notifications for incidents, resolved alerts and acknowledgements that had none",
			"count", n,
			"why", "a server stopped between two writes, or the alerts were closed because their rule was changed")
	}
	return total
}

// markSent records a delivery, and does not take no for an answer: the endpoint has the
// message, and one that is not recorded as sent is sent again. If the database is away for
// longer, the next cycle begins with it.
func (d *Dispatcher) markSent(ctx context.Context, ids []int64) {
	var err error
	for wait := 100 * time.Millisecond; wait < 3*time.Second; wait *= 2 {
		c, cancel := context.WithTimeout(ctx, 5*time.Second)
		err = d.st.MarkSent(c, ids)
		cancel()
		if err == nil {
			return
		}
		select {
		case <-ctx.Done():
		case <-time.After(wait):
		}
	}
	d.log.Warn("cannot record that notifications were delivered; trying again before anything else is sent",
		"count", len(ids), "error", err)
	d.mu.Lock()
	d.unrecorded = append(d.unrecorded, ids...)
	d.mu.Unlock()
}

// recordDelivered records what markSent could not.
func (d *Dispatcher) recordDelivered(ctx context.Context) error {
	d.mu.Lock()
	ids := slices.Clone(d.unrecorded)
	d.mu.Unlock()
	if len(ids) == 0 {
		return nil
	}
	c, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := d.st.MarkSent(c, ids); err != nil {
		return err
	}
	d.mu.Lock()
	d.unrecorded = nil
	d.mu.Unlock()
	return nil
}

// dispatchChannel claims and delivers one channel's due messages, for as long as ctx lasts.
// The endpoint is waited for as long as send lasts, and the outcome written with record.
func (d *Dispatcher) dispatchChannel(ctx, send, record context.Context, channelID int64) Report {
	var rep Report
	if ctx.Err() != nil {
		return rep
	}

	ch, err := d.st.GetChannel(ctx, d.tenantID, channelID)
	if err != nil {
		d.log.Error("cannot load a notification channel", "channel_id", channelID, "error", err)
		return rep
	}

	// Claim generously and partition below. The ceiling here is deliberately above any
	// single route's max_per_message: claiming per route would mean a channel with
	// eight routes makes eight claims a tick, and the point of claiming per channel is
	// that one endpoint gets one conversation.
	items, err := d.st.ClaimDue(record, d.tenantID, channelID, 200, d.worker)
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
		_ = d.st.MarkTerminal(record, d.worker, ids, model.OutboxDropped,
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
			_ = d.st.MarkTerminal(record, d.worker, ids, model.OutboxDropped,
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
		_ = d.st.MarkTerminal(record, d.worker, ids, model.OutboxFailed, ErrNoSender.Error())
		d.record(record, ch, nil, len(ids), 1, model.DeliveryFailed, 0, ErrNoSender.Error(), "", 0)
		rep.Failed = len(ids)
		return rep
	}

	secret, err := d.st.OpenChannelSecret(record, d.tenantID, channelID, d.vlt)
	if err != nil {
		// Could not open the credential. Retried rather than failed: a sealed vault is
		// a deployment state that gets fixed, and giving up on every queued page
		// because the key was not mounted yet would discard exactly the messages the
		// operator most wants once it is.
		msg := ErrSealed.Error()
		if !errors.Is(err, vault.ErrSealed) {
			msg = fmt.Sprintf("the channel credential could not be opened: %v", err)
		}
		d.retryOrFail(record, ch, items, msg, &rep)
		return rep
	}

	target := Target{
		ID: ch.ID, Name: ch.Name, Kind: ch.Kind, Config: ch.Config,
		Secret: secret, BaseURL: d.cfg.BaseURL,
	}

	batches := d.partition(record, items)
	for i, batch := range batches {
		kept, err := d.st.KeepClaims(record, idsOf(batch), d.worker)
		if err != nil {
			// Left claimed, and given up as stale if nothing else happens to them.
			d.log.Error("cannot tell whether notifications are still to be sent from here", "channel", ch.Name, "error", err)
			return rep
		}
		batch = slices.DeleteFunc(batch, func(it model.OutboxItem) bool { return !kept[it.ID] })
		if ctx.Err() != nil {
			// Being stopped. Another server has them at once.
			if err := d.st.ReleaseClaims(record, d.worker, idsOf(slices.Concat(batches[i:]...))); err != nil {
				d.log.Warn("could not hand notifications over while stopping", "channel", ch.Name, "error", err)
			}
			return rep
		}
		if len(batch) == 0 {
			continue
		}
		rep.Messages++
		d.deliver(send, record, ch, sender, target, batch, &rep)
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
//
// What announces something goes before what follows up on it. Within one message that is the
// order to read it in, and between messages KeepClaims depends on it.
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
		slices.SortStableFunc(group, func(a, b model.OutboxItem) int { return turn(a.Kind) - turn(b.Kind) })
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

// turn is where a kind belongs among the messages about one alert.
func turn(k model.NotifyKind) int {
	switch {
	case k.Resolving():
		return 2
	case k == model.NotifyAlertAck:
		return 1
	}
	return 0
}

// deliver sends one message and records what happened, the first for as long as send lasts.
func (d *Dispatcher) deliver(send, ctx context.Context, ch model.Channel, sender Sender,
	target Target, batch []model.OutboxItem, rep *Report) {

	ns := make([]model.Notification, 0, len(batch))
	for _, it := range batch {
		ns = append(ns, it.Payload)
	}
	ids := idsOf(batch)
	attempt := batch[0].Attempts + 1

	start := time.Now()
	res := sender.Send(send, target, ns)
	elapsed := time.Since(start)

	cut := res.Outcome != model.DeliverySent && send.Err() != nil
	if cut {
		// Whatever the sender made of it, this was not the endpoint's answer.
		res.Outcome = model.DeliveryRetrying
		res.Err = fmt.Errorf("the server was stopped before the endpoint had answered: %w", res.Err)
	} else if res.Outcome == model.DeliverySent {
		// Before anything else that could fail or take time.
		d.markSent(ctx, ids)
	}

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

	if cut {
		if err := d.st.ReleaseClaims(ctx, d.worker, ids); err != nil {
			d.log.Warn("could not hand notifications over while stopping", "channel", ch.Name, "error", err)
		}
		rep.Retried += len(ids)
		return
	}

	switch res.Outcome {
	case model.DeliverySent:
		_ = d.st.RecordChannelAttempt(ctx, ch.ID, true, "")
		rep.Delivered += len(ids)

	case model.DeliveryBlocked:
		// The product refused to make the request. Terminal: the address will resolve
		// the same way on the next attempt, and retrying would bury the one error
		// message that names the real problem under identical copies of itself.
		_ = d.st.MarkTerminal(ctx, d.worker, ids, model.OutboxFailed, errText)
		_ = d.st.RecordChannelAttempt(ctx, ch.ID, false, errText)
		rep.Blocked += len(ids)
		d.log.Warn("refused to deliver a notification to a forbidden address",
			"channel", ch.Name, "error", errText)

	case model.DeliveryDropped:
		_ = d.st.MarkTerminal(ctx, d.worker, ids, model.OutboxDropped, errText)
		rep.Dropped += len(ids)

	case model.DeliveryFailed:
		_ = d.st.MarkTerminal(ctx, d.worker, ids, model.OutboxFailed, errText)
		_ = d.st.RecordChannelAttempt(ctx, ch.ID, false, errText)
		rep.Failed += len(ids)

	default:
		if !res.Retryable {
			_ = d.st.MarkTerminal(ctx, d.worker, ids, model.OutboxFailed, errText)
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

	maxAttempts := d.cfg.MaxAttempts
	if maxAttempts <= 0 {
		maxAttempts = 5
	}
	// Each by its own count. A message on its first attempt is not given up because it shared
	// a delivery with one on its last.
	if first := batch[0].Attempts; slices.ContainsFunc(batch, func(it model.OutboxItem) bool { return it.Attempts != first }) {
		byAttempts := map[int][]model.OutboxItem{}
		for _, it := range batch {
			byAttempts[it.Attempts] = append(byAttempts[it.Attempts], it)
		}
		for _, same := range byAttempts {
			d.retryOrFail(ctx, ch, same, errText, rep)
		}
		return
	}

	ids := idsOf(batch)
	attempt := batch[0].Attempts + 1

	if attempt >= maxAttempts {
		// Giving up is recorded as a fact, with the count, so the operator reading the
		// delivery log knows this was a budget running out and not a single refusal.
		final := fmt.Sprintf("gave up after %d attempts: %s", attempt, errText)
		_ = d.st.MarkTerminal(ctx, d.worker, ids, model.OutboxFailed, final)
		_ = d.st.RecordChannelAttempt(ctx, ch.ID, false, final)
		rep.Failed += len(ids)
		d.log.Error("a notification was never delivered",
			"channel", ch.Name, "attempts", attempt, "error", errText)
		return
	}

	next := time.Now().Add(d.cfg.backoffFor(attempt))
	_ = d.st.MarkRetry(ctx, d.worker, ids, next, errText)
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
