package notify

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"os"
	"slices"
	"strings"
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
	// How long a channel goes on beginning new messages before it lets others have its slot.
	turnFor time.Duration
	// slots is how many channels of a kind are delivered to at once. Each kind has its own: a
	// mail server that is slow is slow for every channel that uses it, and they must not take
	// the places of those that page somebody. It outlasts a cycle, as turns do.
	slots map[model.ChannelKind]chan struct{}

	mu         sync.Mutex
	lastReport Report
	// unrecorded were delivered, and the database could not be told.
	unrecorded []delivery
	// busy are the channels that have a turn, or wait for a slot to have it in.
	busy map[int64]bool
}

// delivery is a batch that has reached the endpoint.
type delivery struct {
	ids []int64
	// putOff are the mail recipients who do not have it, and why. It is tried again for them at
	// next.
	putOff []string
	why    string
	next   time.Time
}

// Together with what else a stop waits for, these stay within the stop_grace_period in
// deploy/docker-compose.yml, after which the server is killed. The first is more than the
// usual timeouts of the senders, so that what is under way can normally be finished.
const (
	defaultSendFor   = 32 * time.Second
	defaultRecordFor = 40 * time.Second
)

// Two messages to an endpoint that takes every one and answers none, or many to one that is
// merely slow.
const defaultTurnFor = 30 * time.Second

// NewDispatcher builds the delivery worker.
func NewDispatcher(st *store.Store, vlt *vault.Vault, enq *Enqueuer, tenantID int64,
	cfg Config, log *slog.Logger) *Dispatcher {

	host, _ := os.Hostname()
	if host == "" {
		host = "collector"
	}
	workers := cfg.Workers
	if workers <= 0 {
		workers = 4
	}
	slots := make(map[model.ChannelKind]chan struct{}, len(model.ChannelKinds))
	for _, kind := range model.ChannelKinds {
		slots[kind] = make(chan struct{}, workers)
	}
	return &Dispatcher{
		st: st, vlt: vlt, enq: enq, cfg: cfg, log: log, tenantID: tenantID,
		worker:  fmt.Sprintf("%s/%d", host, os.Getpid()),
		sendFor: defaultSendFor, recordFor: defaultRecordFor, turnFor: defaultTurnFor,
		slots: slots, busy: map[int64]bool{},
		senders: senders(cfg, cfg.Guard()),
	}
}

func senders(cfg Config, guard Guard) map[model.ChannelKind]Sender {
	// Without a limit, an endpoint that never answers would keep its place for ever.
	if cfg.HTTPTimeout <= 0 {
		cfg.HTTPTimeout = DefaultConfig().HTTPTimeout
	}
	if cfg.SMTPTimeout <= 0 {
		cfg.SMTPTimeout = DefaultConfig().SMTPTimeout
	}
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
//
// It does not wait for one cycle to end before it begins the next. If it did, an endpoint that
// does not answer would hold up the alerts for all the others.
func (d *Dispatcher) Run(ctx context.Context) {
	ticker := time.NewTicker(d.cfg.Tick)
	defer ticker.Stop()
	last, cancel := outlast(ctx, d.recordFor)
	defer cancel()
	var cycles sync.WaitGroup

	d.log.Info("notification dispatcher started",
		"tick", d.cfg.Tick, "workers_per_kind", cap(d.slots[model.ChannelEmail]),
		"max_attempts", d.cfg.MaxAttempts,
		"private_targets", d.cfg.AllowPrivateTargets)

	for {
		select {
		case <-ctx.Done():
			cycles.Wait()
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
			wait, err := d.begin(ctx)
			if err != nil {
				d.log.Error("notification dispatch failed", "error", err)
				continue
			}
			cycles.Go(func() { d.report(wait()) })
		}
	}
}

// report keeps and logs what a cycle has done.
func (d *Dispatcher) report(rep Report) {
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

// DispatchOnce runs one cycle and waits for its end. If ctx ends in the middle of it, the
// deliveries that have begun are finished and recorded, and no others are begun.
func (d *Dispatcher) DispatchOnce(ctx context.Context) (Report, error) {
	wait, err := d.begin(ctx)
	if err != nil {
		return Report{}, err
	}
	return wait(), nil
}

// begin starts one cycle: what has to be done before anything is sent, and then a turn for
// each channel that has something due and is not still having one. wait returns when those
// turns are over, and has to be called. It must not run twice at the same time: see prepare.
func (d *Dispatcher) begin(ctx context.Context) (wait func() Report, err error) {
	start := time.Now()
	var rep Report
	send, cancelSend := outlast(ctx, d.sendFor)
	record, cancelRecord := outlast(ctx, d.recordFor)
	end := func() { cancelSend(); cancelRecord() }

	channels, err := d.prepare(ctx, record, &rep)
	if err != nil {
		end()
		return nil, err
	}

	var turns sync.WaitGroup
	var mu sync.Mutex
	for _, ch := range channels {
		if !d.take(ch.ID) {
			continue
		}
		turns.Go(func() {
			defer d.leave(ch.ID)
			slots := d.slots[ch.Kind]
			select {
			case slots <- struct{}{}:
			case <-ctx.Done():
				return
			}
			defer func() { <-slots }()
			sub := d.dispatchChannel(ctx, send, record, ch.ID)
			mu.Lock()
			defer mu.Unlock()
			rep.Claimed += sub.Claimed
			rep.Messages += sub.Messages
			rep.Delivered += sub.Delivered
			rep.Retried += sub.Retried
			rep.Failed += sub.Failed
			rep.Dropped += sub.Dropped
			rep.Blocked += sub.Blocked
		})
	}
	return func() Report {
		turns.Wait()
		end()
		rep.Duration = time.Since(start)
		return rep
	}, nil
}

// take marks a channel as having its turn, unless it has one already. Two turns at once would
// send its messages in an order that nobody chose.
func (d *Dispatcher) take(channelID int64) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.busy[channelID] {
		return false
	}
	d.busy[channelID] = true
	return true
}

func (d *Dispatcher) leave(channelID int64) {
	d.mu.Lock()
	defer d.mu.Unlock()
	delete(d.busy, channelID)
}

// prepare does what comes before the deliveries of a cycle, and returns the channels that have
// something due.
func (d *Dispatcher) prepare(ctx, record context.Context, rep *Report) ([]store.DueChannel, error) {
	// Asked first. A channel whose turn is over by now has left behind what it could not
	// record, and that is recorded next. One that still has its turn keeps its claims. No other
	// turn begins before this returns, so what else is claimed here is left over.
	d.mu.Lock()
	busy := slices.AppendSeq([]int64{}, maps.Keys(d.busy))
	d.mu.Unlock()

	// Before stale claims are released, or these would be among them.
	if err := d.recordDelivered(record); err != nil {
		return nil, fmt.Errorf("record notifications that have been delivered: %w", err)
	}

	// A worker that died mid-delivery left its batch claimed. Nothing else will ever
	// pick those up, so they would be neither sent nor reported as failed -- the one
	// outcome a notification system must not produce.
	if n, err := d.st.ReleaseStaleClaims(ctx, d.tenantID, d.cfg.StaleClaimAfter, d.worker, busy); err != nil {
		d.log.Error("cannot release stale notification claims", "error", err)
	} else if n > 0 {
		d.log.Warn("released notifications that were claimed and neither sent nor given up",
			"count", n, "why", "the database was away in the middle of a delivery, or a worker did not finish")
	}

	if n, err := d.st.DropForDisabledChannels(ctx, d.tenantID); err != nil {
		d.log.Error("cannot drop notifications for disabled channels", "error", err)
	} else if n > 0 {
		rep.Dropped += int(n)
	}

	rep.Reconciled = d.reconcile(ctx)

	if ctx.Err() != nil {
		return nil, nil
	}
	return d.st.ChannelsWithWork(ctx, d.tenantID)
}

// reconcile enqueues what no route has a row for and should: firing alerts, withheld ones
// where a route asks for them, and what has ended or been acknowledged. See the store methods
// for the cases these cover.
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

	withheld, err := d.st.UntoldWithheldAlerts(ctx, d.tenantID, d.cfg.ReconcileWindow, 200)
	if err != nil {
		d.log.Error("cannot look for withheld alerts that a route asks for", "error", err)
	} else {
		total += d.enq.ReconcileWithheld(ctx, d.tenantID, withheld)
	}

	alone, err := d.enq.ReconcileEndingsAlone(ctx, d.tenantID, d.cfg.ReconcileWindow, 200)
	if err != nil {
		d.log.Error("cannot look for alerts that ended, for the routes that ask only for that", "error", err)
	}
	total += alone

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

// markDelivered records a delivery, and does not take no for an answer: the endpoint has the
// message, and one that is not recorded is sent again. If the database is away for longer, the
// next cycle begins with it.
func (d *Dispatcher) markDelivered(ctx context.Context, m delivery) {
	var err error
	for wait := 100 * time.Millisecond; wait < 3*time.Second; wait *= 2 {
		if err = d.mark(ctx, m); err == nil {
			return
		}
		select {
		case <-ctx.Done():
		case <-time.After(wait):
		}
	}
	d.log.Warn("cannot record that notifications were delivered; trying again before anything else is sent",
		"count", len(m.ids), "error", err)
	d.mu.Lock()
	d.unrecorded = append(d.unrecorded, m)
	d.mu.Unlock()
}

func (d *Dispatcher) mark(ctx context.Context, m delivery) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if len(m.putOff) == 0 {
		return d.st.MarkSent(ctx, m.ids)
	}
	return d.st.MarkPutOff(ctx, m.ids, m.putOff, m.next, m.why)
}

// recordDelivered records what markDelivered could not.
func (d *Dispatcher) recordDelivered(ctx context.Context) error {
	for {
		d.mu.Lock()
		if len(d.unrecorded) == 0 {
			d.mu.Unlock()
			return nil
		}
		m := d.unrecorded[0]
		d.mu.Unlock()
		if err := d.mark(ctx, m); err != nil {
			return err
		}
		// Only that one. A delivery that is under way may have added another one meanwhile,
		// always at the end.
		d.mu.Lock()
		d.unrecorded = d.unrecorded[1:]
		d.mu.Unlock()
	}
}

// dispatchChannel claims and delivers one channel's due messages, for as long as ctx lasts and
// its turn. The endpoint is waited for as long as send lasts, and the outcome written with
// record.
func (d *Dispatcher) dispatchChannel(ctx, send, record context.Context, channelID int64) (rep Report) {
	if ctx.Err() != nil {
		return rep
	}

	ch, err := d.st.GetChannel(ctx, d.tenantID, channelID)
	if err != nil {
		d.log.Error("cannot load a notification channel", "channel_id", channelID, "error", err)
		return rep
	}
	if !ch.Enabled {
		return rep // as of a moment ago, and the next cycle sees to what is waiting for it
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
		d.giveUp(record, ch, ids, model.OutboxFailed, ErrNoSender.Error())
		d.record(record, ch, items, model.DeliveryFailed, 0, ErrNoSender.Error(), "", 0)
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
		_ = d.st.RecordChannelAttempt(record, ch.ID, false, msg)
		d.recordUntried(record, ch, d.retryOrFail(record, ch, items, msg, &rep), msg)
		return rep
	}

	target := Target{
		ID: ch.ID, Name: ch.Name, Kind: ch.Kind, Config: ch.Config,
		Secret: secret, BaseURL: d.cfg.BaseURL,
	}

	batches := d.partition(record, items)
	began, unreached := time.Now(), ""
	var untried []model.OutboxItem
	defer func() { d.recordUntried(record, ch, untried, unreached) }()
	for ; len(batches) > 0; batches = batches[1:] {
		batch := batches[0]
		kept, err := d.st.KeepClaims(record, idsOf(batch), d.worker)
		if err != nil {
			// Left claimed, and the next cycle in which the database is there releases them.
			d.log.Error("cannot tell whether notifications are still to be sent from here", "channel", ch.Name, "error", err)
			return rep
		}
		batch = slices.DeleteFunc(batch, func(it model.OutboxItem) bool { _, ok := kept[it.ID]; return !ok })
		overdue := unreached == "" && rep.Messages > 0 && time.Since(began) >= d.turnFor
		if ctx.Err() != nil || overdue {
			// Being stopped, and another server has them at once. Or the endpoint is slow, and
			// the rest is due again in the next cycle, after others have had their turn.
			if err := d.st.ReleaseClaims(record, d.worker, idsOf(slices.Concat(batches...))); err != nil {
				d.log.Warn("could not hand back notifications that were not sent", "channel", ch.Name, "error", err)
			}
			return rep
		}
		if len(batch) == 0 {
			continue
		}
		if unreached != "" {
			// This one would only wait as long to learn the same. It counts as an attempt, or
			// one message in each cycle would find out for itself, and what waits for a dead
			// endpoint would take hours to be given up.
			untried = append(untried, d.retryOrFail(record, ch, batch, unreached, &rep)...)
			continue
		}
		// Where not all of it is for the same people, the others come right after this one.
		notYet := kept[batch[0].ID]
		var now, next []model.OutboxItem
		for _, it := range batch {
			if slices.Equal(kept[it.ID], notYet) {
				now = append(now, it)
			} else {
				next = append(next, it)
			}
		}
		rep.Messages++
		unreached = d.deliver(send, record, ch, sender, target, now, notYet, &rep)
		if len(next) > 0 {
			batches = slices.Insert(batches[1:], 0, now, next)
		}
	}
	return rep
}

// partition splits a claim into the messages that will actually be sent.
//
// Grouped by route, because max_per_message is a route's statement about its own reader
// and two routes on one channel can disagree; then chunked by that ceiling. What is owed only
// to recipients who were put off is a group of its own, or the others would get it again. A paging
// channel is split to one notification per message, which is the decision explained in
// pagerduty.go -- a digest reaching a paging vendor pages one person about one of its
// contents and silently loses the rest.
//
// What announces something goes before what follows up on it. Within one message that is the
// order to read it in, and between messages KeepClaims depends on it.
func (d *Dispatcher) partition(ctx context.Context, items []model.OutboxItem) [][]model.OutboxItem {
	type readers struct {
		route int64
		only  string
	}
	groups := map[readers][]model.OutboxItem{}
	order := []readers{}
	for _, it := range items {
		who := readers{it.RouteID, strings.Join(it.RetryTo, "\n")}
		if _, seen := groups[who]; !seen {
			order = append(order, who)
		}
		groups[who] = append(groups[who], it)
	}

	var out [][]model.OutboxItem
	for _, who := range order {
		routeID, group := who.route, groups[who]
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

// recipients splits the recipients of a mail channel into those a batch is to be sent to now,
// and those who still have to wait for it. only are the ones it is still owed to, or nil if
// that is everybody; whoever has been taken off the channel since is no longer among them.
func recipients(to, only, notYet []string) (now, later []string) {
	in := func(list []string, who string) bool {
		return slices.ContainsFunc(list, func(s string) bool { return strings.EqualFold(address(s), address(who)) })
	}
	for _, who := range to {
		switch {
		case only != nil && !in(only, who):
		case in(notYet, who):
			later = append(later, who)
		default:
			now = append(now, who)
		}
	}
	return now, later
}

// deliver sends one message and records what happened, the first for as long as send lasts. If
// it did not get as far as the message, it returns why. notYet are recipients who must not have
// it before something else.
func (d *Dispatcher) deliver(send, ctx context.Context, ch model.Channel, sender Sender,
	target Target, batch []model.OutboxItem, notYet []string, rep *Report) (unreached string) {

	ns := make([]model.Notification, 0, len(batch))
	for _, it := range batch {
		ns = append(ns, it.Payload)
	}
	ids := idsOf(batch)

	const waits = "some recipients have not been sent an earlier message yet that this one follows up on"
	var later []string
	if ch.Kind == model.ChannelEmail {
		target.Config.To, later = recipients(ch.Config.To, batch[0].RetryTo, notYet)
	}
	if len(target.Config.To) == 0 && (batch[0].RetryTo != nil || len(later) > 0) {
		// Nobody is left on the channel who does not have it, or nobody who may have it now.
		d.settle(ctx, ch, batch, later, waits, rep)
		return ""
	}

	start := time.Now()
	res := sender.Send(send, target, ns)
	elapsed := time.Since(start)

	errText := ""
	cut := res.Outcome != model.DeliverySent && send.Err() != nil
	if cut {
		// Whatever the sender made of it, this was not the endpoint's answer.
		res.Outcome = model.DeliveryRetrying
		res.Err = fmt.Errorf("the server was stopped before the endpoint had answered: %w", res.Err)
	}
	if res.Err != nil {
		errText = scrub(res.Err.Error(), target.Secret)
	}
	if res.Outcome == model.DeliverySent {
		// Before anything else that could fail or take time.
		d.settle(ctx, ch, batch, append(later, res.PutOff...), cmp.Or(res.Response, waits), rep)
	}
	if res.MaybeDelivered {
		if err := d.st.MarkMaybeSent(ctx, ids); err != nil {
			d.log.Error("cannot record that the endpoint may have a notification that it did not confirm", "channel", ch.Name, "error", err)
		}
	}

	d.record(ctx, ch, batch, res.Outcome, res.StatusCode, errText, res.Response, elapsed)

	if cut {
		if err := d.st.ReleaseClaims(ctx, d.worker, ids); err != nil {
			d.log.Warn("could not hand notifications over while stopping", "channel", ch.Name, "error", err)
		}
		rep.Retried += len(ids)
		return ""
	}
	// The others have had the message by then. One full mailbox does not make a channel one that
	// is failing, and the delivery log says who was missed.
	oneMailbox := res.Refused && batch[0].RetryTo != nil
	if res.Outcome != model.DeliveryDropped && !oneMailbox {
		// Once for a request, however many notifications were in it or are waiting for the next.
		_ = d.st.RecordChannelAttempt(ctx, ch.ID, res.Outcome == model.DeliverySent, errText)
	}

	switch {
	case res.Outcome == model.DeliverySent:

	case res.Outcome == model.DeliveryBlocked:
		// The product refused to make the request. Terminal: the address will resolve
		// the same way on the next attempt, and retrying would bury the one error
		// message that names the real problem under identical copies of itself.
		d.giveUp(ctx, ch, ids, model.OutboxFailed, errText)
		rep.Blocked += len(ids)
		d.log.Warn("refused to deliver a notification to a forbidden address",
			"channel", ch.Name, "error", errText)

	case res.Outcome == model.DeliveryDropped:
		d.giveUp(ctx, ch, ids, model.OutboxDropped, errText)
		rep.Dropped += len(ids)

	case res.Outcome == model.DeliveryFailed || !res.Retryable:
		d.giveUp(ctx, ch, ids, model.OutboxFailed, errText)
		rep.Failed += len(ids)

	default:
		d.retryOrFail(ctx, ch, batch, errText, rep)
		if res.Unreached {
			return errText
		}
	}
	return ""
}

// settle records that a batch was delivered, but not to the recipients in putOff. It is tried
// again for them, unless this was the last attempt.
func (d *Dispatcher) settle(ctx context.Context, ch model.Channel, batch []model.OutboxItem, putOff []string, why string, rep *Report) {
	rep.Delivered += len(batch)
	var over, again []model.OutboxItem
	attempt := 0
	for _, it := range batch {
		if len(putOff) == 0 || it.Attempts+1 >= d.cfg.attempts() {
			over = append(over, it)
		} else {
			again = append(again, it)
			attempt = max(attempt, it.Attempts+1)
		}
	}
	if len(again) > 0 {
		only := make([]string, len(putOff))
		for i, who := range putOff {
			only[i] = address(who)
		}
		d.markDelivered(ctx, delivery{ids: idsOf(again), putOff: only, why: why, next: time.Now().Add(d.cfg.backoffFor(attempt))})
	}
	if len(over) > 0 {
		d.markDelivered(ctx, delivery{ids: idsOf(over)})
		if len(putOff) > 0 {
			d.recordGivenUp(ctx, ch, over, "never accepted for "+strings.Join(putOff, ", ")+", and the other recipients have it")
		}
	}
}

// giveUp ends messages that will not be sent. What was to follow up on them has nothing to
// follow any more: an announcement that never arrived must not be the reason for a message
// that says it is over. A pager is told all the same. The request that failed may have
// reached it, and closing an incident that it does not have does no harm.
func (d *Dispatcher) giveUp(ctx context.Context, ch model.Channel, ids []int64, state model.OutboxState, errText string) {
	_ = d.st.MarkTerminal(ctx, d.worker, ids, state, errText)
	if !ch.Kind.Paging() {
		if err := d.st.DropFollowUps(ctx, ids); err != nil {
			d.log.Error("cannot drop what follows up on notifications that were not delivered", "channel", ch.Name, "error", err)
		}
	}
}

// recordUntried has the delivery log say in one row that messages were not sent, and counted as
// an attempt, because it was known beforehand that they would not arrive.
func (d *Dispatcher) recordUntried(ctx context.Context, ch model.Channel, items []model.OutboxItem, why string) {
	if len(items) > 0 {
		d.record(ctx, ch, items, model.DeliveryRetrying, 0, "not tried: "+why, "", 0)
	}
}

// retryOrFail schedules another attempt, or gives up once the budget is spent. It returns the
// messages that will be tried again.
func (d *Dispatcher) retryOrFail(ctx context.Context, ch model.Channel,
	batch []model.OutboxItem, errText string, rep *Report) (again []model.OutboxItem) {

	// Each by its own count. A message on its first attempt is not given up because it shared
	// a delivery with one on its last.
	byAttempts := map[int][]model.OutboxItem{}
	for _, it := range batch {
		byAttempts[it.Attempts+1] = append(byAttempts[it.Attempts+1], it)
	}
	for _, attempt := range slices.Sorted(maps.Keys(byAttempts)) {
		same := byAttempts[attempt]
		if attempt < d.cfg.attempts() {
			_ = d.st.MarkRetry(ctx, d.worker, idsOf(same), time.Now().Add(d.cfg.backoffFor(attempt)), errText)
			rep.Retried += len(same)
			again = append(again, same...)
			continue
		}
		// Giving up is recorded as a fact, with the count, so the operator reading the
		// delivery log knows this was a budget running out and not a single refusal.
		d.giveUp(ctx, ch, idsOf(same), model.OutboxFailed, fmt.Sprintf("gave up after %d attempts: %s", attempt, errText))
		d.recordGivenUp(ctx, ch, same, errText)
		rep.Failed += len(same)
		d.log.Error("a notification was never delivered",
			"channel", ch.Name, "count", len(same), "attempts", attempt, "error", errText)
	}
	return again
}

// recordGivenUp has the delivery log name what was lost. A page has a row of its own, so that
// it can be found.
func (d *Dispatcher) recordGivenUp(ctx context.Context, ch model.Channel, items []model.OutboxItem, why string) {
	size := len(items)
	if ch.Kind.Paging() {
		size = 1
	}
	for some := range slices.Chunk(items, size) {
		var titles []string
		for _, it := range some[:min(len(some), 5)] {
			titles = append(titles, it.Payload.Title)
		}
		if more := len(some) - len(titles); more > 0 {
			titles = append(titles, fmt.Sprintf("and %d more", more))
		}
		d.record(ctx, ch, some, model.DeliveryFailed, 0,
			fmt.Sprintf("gave up after %d attempts: %s. Lost: %s", some[0].Attempts+1, why, strings.Join(titles, "; ")), "", 0)
	}
}

// record writes one row to the delivery log.
func (d *Dispatcher) record(ctx context.Context, ch model.Channel, batch []model.OutboxItem,
	outcome model.DeliveryOutcome, status int, errText, response string, elapsed time.Duration) {

	row := model.Delivery{
		TenantID: d.tenantID, ChannelID: ch.ID,
		Attempt: batch[0].Attempts + 1, Batched: len(batch),
		StartedAt: time.Now().Add(-elapsed), DurationMS: int(elapsed.Milliseconds()),
		Outcome: outcome, StatusCode: status,
		Error: errText, Response: response,
	}
	if len(batch) == 1 {
		row.OutboxID = &batch[0].ID
	}
	if err := d.st.RecordDelivery(ctx, row); err != nil {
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
