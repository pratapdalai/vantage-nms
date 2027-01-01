// Package poller collects metrics from devices on a schedule.
package poller

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pratapdalai/vantage-nms/internal/config"
	"github.com/pratapdalai/vantage-nms/internal/drivers"
	"github.com/pratapdalai/vantage-nms/internal/icmpx"
	"github.com/pratapdalai/vantage-nms/internal/model"
	"github.com/pratapdalai/vantage-nms/internal/snmpx"
	"github.com/pratapdalai/vantage-nms/internal/store"
	"github.com/pratapdalai/vantage-nms/internal/vault"
)

// Stats is live poller health, exposed so operators can see whether collection is
// keeping up. Buyers explicitly ask for this and rarely get an answer
// (research/03-GAPS-AND-STRATEGY.md §9.12).
type Stats struct {
	CyclesRun        int64   `json:"cycles_run"`
	DevicesPolled    int64   `json:"devices_polled"`
	PollsFailed      int64   `json:"polls_failed"`
	SamplesWritten   int64   `json:"samples_written"`
	LastCycleDevices int64   `json:"last_cycle_devices"`
	LastCycleMillis  int64   `json:"last_cycle_ms"`
	AvgPollMillis    float64 `json:"avg_poll_ms"`
	CountersCached   int     `json:"counters_cached"`
	ICMPAvailable    bool    `json:"icmp_available"`
	// ICMPChecked is whether that has been tried. Until then it is only assumed.
	ICMPChecked bool `json:"icmp_checked"`
	Running     bool `json:"running"`
}

// Poller schedules and executes device polls.
type Poller struct {
	st   *store.Store
	vlt  *vault.Vault
	reg  *drivers.Registry
	ping *icmpx.Prober
	cfg  config.PollerConfig
	log  *slog.Logger

	counters *counterCache
	node     string
	sight    *sight
	aside    atomic.Bool // stepped aside, and not known to see the devices again
	noPing   sync.Once   // said that this process may not send any
	// measure asks a device for everything, and reach only whether it is there. Replaced in tests.
	measure func(context.Context, model.Device) (reading, error)
	reach   func(context.Context, model.Device) (bool, error)

	cyclesRun      atomic.Int64
	devicesPolled  atomic.Int64
	pollsFailed    atomic.Int64
	samplesWritten atomic.Int64
	lastCycleCount atomic.Int64
	lastCycleMs    atomic.Int64
	totalPollMs    atomic.Int64
	running        atomic.Bool
}

// New builds a poller.
func New(st *store.Store, vlt *vault.Vault, reg *drivers.Registry, ping *icmpx.Prober, cfg config.PollerConfig, log *slog.Logger) *Poller {
	p := &Poller{
		st: st, vlt: vlt, reg: reg, ping: ping, cfg: cfg, log: log,
		counters: newCounterCache(), sight: newSight(),
	}
	p.measure, p.reach = p.ask, p.answers
	return p
}

// SetNode has the poller take only this server's share of the devices. Called before it is
// started.
func (p *Poller) SetNode(id string) { p.node = id }

// Stats returns a snapshot of poller health.
func (p *Poller) Stats() Stats {
	polled := p.devicesPolled.Load()
	var avg float64
	if polled > 0 {
		avg = float64(p.totalPollMs.Load()) / float64(polled)
	}
	return Stats{
		CyclesRun:        p.cyclesRun.Load(),
		DevicesPolled:    polled,
		PollsFailed:      p.pollsFailed.Load(),
		SamplesWritten:   p.samplesWritten.Load(),
		LastCycleDevices: p.lastCycleCount.Load(),
		LastCycleMillis:  p.lastCycleMs.Load(),
		AvgPollMillis:    avg,
		CountersCached:   p.counters.size(),
		ICMPAvailable:    p.ping.Available(),
		ICMPChecked:      p.ping.Checked(),
		Running:          p.running.Load(),
	}
}

// Run drives the scheduler until the context is cancelled.
func (p *Poller) Run(ctx context.Context) {
	p.running.Store(true)
	defer p.running.Store(false)

	ticker := time.NewTicker(p.cfg.Interval)
	defer ticker.Stop()

	p.log.Info("poller started",
		"workers", p.cfg.Workers, "interval", p.cfg.Interval, "timeout", p.cfg.Timeout)

	for {
		select {
		case <-ctx.Done():
			p.log.Info("poller stopped")
			return
		case <-ticker.C:
			p.runCycle(ctx)
		}
	}
}

// runCycle claims every device whose poll interval has elapsed and polls them.
func (p *Poller) runCycle(ctx context.Context) {
	start := time.Now()
	p.cyclesRun.Add(1)

	listCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	devices, err := p.st.ListPollableDevices(listCtx, p.cfg.BatchSize, p.node)
	cancel()
	if err != nil {
		p.log.Error("cannot list pollable devices", "error", err)
		return
	}
	p.counters.prune(start)
	if len(devices) == 0 {
		// Another server may have come back since the devices were lost.
		if lost, of := p.sight.lost(time.Now()); mostOf(lost, of) && p.shared(ctx) {
			if _, _, err := p.stepAside(ctx, nil); err != nil && ctx.Err() == nil {
				p.log.Error("could not leave polling to another server", "error", err)
			}
		}
		p.lastCycleCount.Store(0)
		return
	}
	shared := p.shared(ctx)
	if shared && p.stillBlind(ctx) {
		p.lastCycleCount.Store(0)
		return
	}

	sem := make(chan struct{}, p.cfg.Workers)
	var wg sync.WaitGroup
	back := held{p: p, ctx: ctx, wg: &wg}

	for _, d := range devices {
		if ctx.Err() != nil || back.gone.Load() {
			break
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(dev model.Device) {
			defer wg.Done()
			defer func() { <-sem }()

			pollCtx, cancel := measuring(ctx, p.cfg.Timeout)
			defer cancel()

			t0 := time.Now()
			r, err := p.measure(pollCtx, dev)
			if ctx.Err() != nil {
				return // told to stop, and that is why nothing answered
			}
			if err != nil {
				// Nothing was learnt about the device. It is due again at the next tick.
				p.log.Warn("could not poll a device because of the database", "device", dev.Hostname, "error", err)
				return
			}
			if back.gone.Load() && !visible(r.status) {
				return // left to the others, like the rest
			}
			lost := p.sight.note(dev.ID, dev.Status, r.status, t0, time.Duration(dev.PollIntervalSec)*time.Second)
			if lost && shared {
				back.add(r)
			} else {
				p.record(ctx, r)
			}
			if r.err != nil {
				p.pollsFailed.Add(1)
				p.log.Debug("poll failed",
					"device", dev.Hostname, "ip", dev.MgmtIP.String(), "error", r.err)
			}
			p.devicesPolled.Add(1)
			p.totalPollMs.Add(time.Since(t0).Milliseconds())
		}(d)
	}

	wg.Wait()
	back.finish()

	p.lastCycleCount.Store(int64(len(devices)))
	p.lastCycleMs.Store(time.Since(start).Milliseconds())

	// A cycle that takes longer than the interval means collection is falling
	// behind, which silently degrades every downstream alert. Say so loudly.
	if elapsed := time.Since(start); elapsed > p.cfg.Interval*2 {
		p.log.Warn("poll cycle is falling behind",
			"devices", len(devices),
			"elapsed", elapsed.Round(time.Millisecond),
			"interval", p.cfg.Interval,
			"hint", "raise poller.workers or lengthen the device poll interval")
	}
}

// reading is what one poll of a device found out.
type reading struct {
	dev     model.Device
	samples []model.Sample
	status  model.DeviceStatus
	err     error // why it is not all that could be asked for
}

// record stores what a poll found out, and the status that follows from it.
func (p *Poller) record(ctx context.Context, r reading) {
	ctx, cancel := withDatabase(ctx)
	defer cancel()
	if len(r.samples) > 0 {
		n, err := p.st.WriteSamples(ctx, r.samples)
		if err != nil {
			p.log.Error("sample write failed", "device", r.dev.Hostname, "error", err)
		} else {
			p.samplesWritten.Add(n)
		}
	}
	if err := p.st.MarkPolled(ctx, r.dev.ID, r.status); err != nil {
		p.log.Error("could not mark a device polled", "device", r.dev.Hostname, "error", err)
	}
	if r.dev.CredentialID != nil {
		_ = p.st.TouchCredentialUse(ctx, *r.dev.CredentialID)
	}
}

type stopKey struct{}

// measuring limits how long a device may take to answer.
func measuring(ctx context.Context, limit time.Duration) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithValue(ctx, stopKey{}, ctx), limit)
}

// withDatabase is for work with the database in the middle of a poll or after it. It has time of
// its own: a device that is slow or silent can use up all there is for a poll, and what was
// found out about it is to be stored all the same. It ends when the server is told to stop.
func withDatabase(ctx context.Context) (context.Context, context.CancelFunc) {
	if stop, ok := ctx.Value(stopKey{}).(context.Context); ok {
		ctx = stop
	}
	return context.WithTimeout(ctx, 10*time.Second)
}

// ask collects one device's metrics and works out its status. An error means that the
// database did not let it, which says nothing about the device.
func (p *Poller) ask(ctx context.Context, dev model.Device) (reading, error) {
	now := time.Now()
	samples := make([]model.Sample, 0, 32)

	add := func(metric string, value float64, ifID *int64) {
		samples = append(samples, model.Sample{
			Time: now, TenantID: dev.TenantID, DeviceID: dev.ID,
			IfID: ifID, Metric: metric, Value: value,
		})
	}

	// --- ICMP ---------------------------------------------------------------
	icmpOK := false
	icmpTried := false
	if p.ping.Available() {
		icmpTried = true
		res, err := p.ping.Probe(ctx, dev.MgmtIP)
		switch {
		case err == nil:
			icmpOK = res.Reachable
			add(model.MetricICMPReachable, boolToFloat(res.Reachable), nil)
			add(model.MetricICMPLossPct, res.PacketLoss, nil)
			if res.Reachable {
				add(model.MetricICMPRTTms, float64(res.RTT.Microseconds())/1000.0, nil)
			}
		case err == icmpx.ErrUnavailable:
			// Privilege lost or never present; stop counting ICMP as evidence.
			icmpTried = false
			p.noPing.Do(func() {
				p.log.Warn("this process may not send pings",
					"effect", "devices are watched by SNMP alone; those without an SNMP credential are not watched "+
						"at all, alert rules about loss and round-trip time never fire, and a rule about ping goes by "+
						"whether the device answers over SNMP",
					"fix", "give the program cap_net_raw, or its group a place in net.ipv4.ping_group_range")
			})
		default:
			add(model.MetricICMPReachable, 0, nil)
			add(model.MetricICMPLossPct, 100, nil)
		}
	}

	// --- SNMP ---------------------------------------------------------------
	snmpOK := false
	var snmpErr error

	if dev.CredentialID != nil {
		client, err := p.dial(ctx, dev)
		if errors.Is(err, errDatabase) {
			return reading{}, err
		}
		if err != nil {
			snmpErr = err
		} else {
			defer client.Close()

			if sys, err := snmpx.CollectSystem(ctx, client); err == nil {
				snmpOK = true
				add(model.MetricSysUptime, sys.UptimeSecs, nil)
			} else {
				snmpErr = err
			}

			if snmpOK {
				drv := p.reg.Get(dev.Platform)
				for _, r := range drv.EvaluateMetrics(ctx, client) {
					add(r.Name, r.Value, nil)
				}
				if n, err := p.pollInterfaces(ctx, client, dev, now, &samples); err != nil {
					p.log.Debug("interface poll failed",
						"device", dev.Hostname, "error", err)
				} else {
					_ = n
				}
			}
		}
	} else {
		snmpErr = fmt.Errorf("no credential assigned")
	}

	// Record whether we could see inside the device, but only where we were meant to
	// be able to. An unmonitored device reports nothing rather than a false zero,
	// because a rule on this metric must mean "the agent stopped answering", never
	// "nobody ever gave it a credential".
	if dev.CredentialID != nil {
		add(model.MetricSNMPReachable, boolToFloat(snmpOK), nil)
	}

	status := statusFrom(icmpTried, icmpOK, dev.CredentialID != nil, snmpOK)
	add(model.MetricPollDurationMs, float64(time.Since(now).Milliseconds()), nil)

	if snmpOK {
		snmpErr = nil
	}
	return reading{dev: dev, samples: samples, status: status, err: snmpErr}, nil
}

// statusFrom works out from the answers what a device is.
//
// SNMP success is the strongest evidence of life. ICMP is treated as corroborating rather than
// authoritative, because plenty of estates filter ICMP to management interfaces while SNMP
// works perfectly well -- and calling such a device "down" would be a false alarm on every poll.
func statusFrom(pinged, pong, credential, snmp bool) model.DeviceStatus {
	switch {
	case snmp && pinged && !pong:
		return model.StatusDegraded
	case snmp:
		return model.StatusUp
	case pong:
		// Answers ping but not SNMP: alive, but we cannot see inside it.
		return model.StatusDegraded
	case pinged || credential:
		return model.StatusDown
	}
	// It has no credential and cannot be pinged from here. Nobody asked it anything, so there
	// is nothing to say about it.
	return model.StatusUnknown
}

// answers finds out whether a device is there, in as few packets as that takes. It goes by
// what ask goes by, and leaves nothing behind: no samples, and no counters that the next poll
// would work out a rate from.
func (p *Poller) answers(ctx context.Context, dev model.Device) (bool, error) {
	if p.ping.Available() {
		if res, err := p.ping.Probe(ctx, dev.MgmtIP); err == nil && res.Reachable {
			return true, nil
		}
	}
	if dev.CredentialID == nil {
		return false, nil
	}
	client, err := p.dial(ctx, dev)
	if errors.Is(err, errDatabase) {
		return false, err
	}
	if err != nil {
		return false, nil
	}
	defer client.Close()
	_, err = snmpx.CollectSystem(ctx, client)
	return err == nil, nil
}

// errDatabase marks a poll that failed on this side of the network.
var errDatabase = errors.New("the database did not answer")

// pollInterfaces collects the interface table and derives rates and utilisation.
func (p *Poller) pollInterfaces(ctx context.Context, client *snmpx.Client, dev model.Device, now time.Time, samples *[]model.Sample) (int, error) {
	rows, err := snmpx.CollectInterfaces(ctx, client)
	if err != nil {
		return 0, err
	}
	return len(rows), p.addInterfaces(ctx, dev, now, rows, samples)
}

// addInterfaces stores the interfaces and adds what was measured on them to the samples.
func (p *Poller) addInterfaces(ctx context.Context, dev model.Device, now time.Time, rows []snmpx.IfRow, samples *[]model.Sample) error {
	// Refresh the stored interface records so operational state changes are visible
	// and newly added ports start being monitored without a rediscovery.
	ifs := make([]model.Interface, 0, len(rows))
	for _, r := range rows {
		ifs = append(ifs, model.Interface{
			DeviceID:    dev.ID,
			TenantID:    dev.TenantID,
			IfIndex:     r.IfIndex,
			Name:        r.Name,
			Alias:       r.Alias,
			Description: r.Descr,
			IfType:      r.IfType,
			PhysAddr:    r.PhysAddr,
			SpeedBps:    r.SpeedBps,
			MTU:         r.MTU,
			AdminStatus: model.IfStatusFromMIB(r.AdminStatus),
			OperStatus:  model.IfStatusFromMIB(r.OperStatus),
			Monitored:   true,
		})
	}
	c, cancel := withDatabase(ctx)
	stored, err := p.st.UpsertInterfaces(c, dev.ID, dev.TenantID, ifs)
	cancel()
	if err != nil {
		return fmt.Errorf("upsert interfaces: %w", err)
	}

	add := func(metric string, value float64, ifID int64) {
		id := ifID
		*samples = append(*samples, model.Sample{
			Time: now, TenantID: dev.TenantID, DeviceID: dev.ID,
			IfID: &id, Metric: metric, Value: value,
		})
	}

	for _, r := range rows {
		si, ok := stored[r.IfIndex]
		if !ok {
			continue
		}
		ifID := si.ID

		add(model.MetricIfOperStatus, boolToFloat(si.OperStatus == model.IfUp), ifID)
		add(model.MetricIfInOctets, float64(r.InOctets), ifID)
		add(model.MetricIfOutOctets, float64(r.OutOctets), ifID)
		add(model.MetricIfInErrors, float64(r.InErrors), ifID)
		add(model.MetricIfOutErrors, float64(r.OutErrors), ifID)
		add(model.MetricIfInDiscards, float64(r.InDiscards), ifID)
		add(model.MetricIfOutDiscards, float64(r.OutDiscards), ifID)

		maxBytesPerSec := float64(r.SpeedBps) / 8.0
		// Another server may have polled this device since this one last did, for weeks.
		keep := max(15*time.Minute, 3*time.Duration(dev.PollIntervalSec)*time.Second)

		if bps, ok := p.counters.rate(keep, ifID, model.MetricIfInOctets, r.InOctets, now, r.HasHC, maxBytesPerSec); ok {
			inBps := bps * 8
			add(model.MetricIfInBps, inBps, ifID)
			if r.SpeedBps > 0 {
				add(model.MetricIfUtilInPct, clampPct(inBps/float64(r.SpeedBps)*100), ifID)
			}
		}
		if bps, ok := p.counters.rate(keep, ifID, model.MetricIfOutOctets, r.OutOctets, now, r.HasHC, maxBytesPerSec); ok {
			outBps := bps * 8
			add(model.MetricIfOutBps, outBps, ifID)
			if r.SpeedBps > 0 {
				add(model.MetricIfUtilOutPct, clampPct(outBps/float64(r.SpeedBps)*100), ifID)
			}
		}

		// Error and discard rates. These are the forms worth alerting on: the raw
		// counters are lifetime totals, so a threshold against one latches on and
		// never clears. ifInErrors and friends are Counter32, hence is64bit=false,
		// and there is no line-rate ceiling to sanity check an error rate against.
		for _, c := range []struct {
			counter, rate string
			value         uint64
		}{
			{model.MetricIfInErrors, model.MetricIfInErrorsPerS, uint64(r.InErrors)},
			{model.MetricIfOutErrors, model.MetricIfOutErrorsPerS, uint64(r.OutErrors)},
			{model.MetricIfInDiscards, model.MetricIfInDiscardsPerS, uint64(r.InDiscards)},
			{model.MetricIfOutDiscards, model.MetricIfOutDiscardsPerS, uint64(r.OutDiscards)},
		} {
			if perSec, ok := p.counters.rate(keep, ifID, c.counter, c.value, now, false, 0); ok {
				add(c.rate, perSec, ifID)
			}
		}
	}

	return nil
}

// dial opens an SNMP session using the device's assigned credential.
func (p *Poller) dial(ctx context.Context, dev model.Device) (*snmpx.Client, error) {
	// The device has been silent for all the time there was.
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("no time left: %w", err)
	}
	// Cut short by a device that has left little of that time, it would look as if it were the
	// database that does not answer.
	c, cancel := withDatabase(ctx)
	sealed, err := p.st.GetSealedCredential(c, dev.TenantID, *dev.CredentialID)
	cancel()
	if err != nil {
		if !errors.Is(err, store.ErrNotFound) && (store.Broken(err) || store.IsUnreachable(err)) {
			err = errors.Join(errDatabase, err)
		}
		return nil, fmt.Errorf("load credential: %w", err)
	}
	secret, err := p.vlt.Open(sealed.SecretEnc)
	if err != nil {
		return nil, fmt.Errorf("open credential: %w", err)
	}
	defer secret.Zero()

	var cred snmpx.Credential
	switch sealed.Kind {
	case model.CredSNMPv3:
		cred = snmpx.Credential{
			Version:   snmpx.V3,
			Username:  sealed.Username,
			AuthProto: secret.AuthProto,
			AuthPass:  secret.AuthPass,
			PrivProto: secret.PrivProto,
			PrivPass:  secret.PrivPass,
		}
	case model.CredSNMPv2c:
		cred = snmpx.Credential{Version: snmpx.V2c, Community: secret.Community}
	default:
		return nil, fmt.Errorf("credential %q is of kind %s, which cannot poll SNMP",
			sealed.Name, sealed.Kind)
	}

	return snmpx.Dial(cred, snmpx.Options{
		Target:  dev.MgmtIP,
		Timeout: p.cfg.Timeout / 3,
		Retries: 1,
	})
}

func boolToFloat(b bool) float64 {
	if b {
		return 1
	}
	return 0
}

func clampPct(v float64) float64 {
	if v < 0 {
		return 0
	}
	if v > 100 {
		return 100
	}
	return v
}
