// Package poller collects metrics from devices on a schedule.
package poller

import (
	"context"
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
	Running          bool    `json:"running"`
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
	return &Poller{
		st: st, vlt: vlt, reg: reg, ping: ping, cfg: cfg, log: log,
		counters: newCounterCache(),
	}
}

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

	devices, err := p.st.ListPollableDevices(ctx, p.cfg.BatchSize)
	if err != nil {
		p.log.Error("cannot list pollable devices", "error", err)
		return
	}
	if len(devices) == 0 {
		p.lastCycleCount.Store(0)
		return
	}

	sem := make(chan struct{}, p.cfg.Workers)
	var wg sync.WaitGroup

	for _, d := range devices {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(dev model.Device) {
			defer wg.Done()
			defer func() { <-sem }()

			pollCtx, cancel := context.WithTimeout(ctx, p.cfg.Timeout)
			defer cancel()

			t0 := time.Now()
			if err := p.PollDevice(pollCtx, dev); err != nil {
				p.pollsFailed.Add(1)
				p.log.Debug("poll failed",
					"device", dev.Hostname, "ip", dev.MgmtIP.String(), "error", err)
			}
			p.devicesPolled.Add(1)
			p.totalPollMs.Add(time.Since(t0).Milliseconds())
		}(d)
	}

	wg.Wait()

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

// PollDevice collects one device's metrics and updates its status.
func (p *Poller) PollDevice(ctx context.Context, dev model.Device) error {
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

	// --- Status -------------------------------------------------------------
	//
	// SNMP success is the strongest evidence of life. ICMP is treated as
	// corroborating rather than authoritative, because plenty of estates filter ICMP
	// to management interfaces while SNMP works perfectly well — and calling such a
	// device "down" would be a false alarm on every poll.
	status := model.StatusUnknown
	switch {
	case snmpOK:
		status = model.StatusUp
		if icmpTried && !icmpOK {
			status = model.StatusDegraded
		}
	case icmpTried && icmpOK:
		// Answers ping but not SNMP: alive, but we cannot see inside it.
		status = model.StatusDegraded
	case icmpTried && !icmpOK:
		status = model.StatusDown
	case !icmpTried && !snmpOK:
		status = model.StatusDown
	}

	add(model.MetricPollDurationMs, float64(time.Since(now).Milliseconds()), nil)

	if len(samples) > 0 {
		n, err := p.st.WriteSamples(ctx, samples)
		if err != nil {
			p.log.Error("sample write failed", "device", dev.Hostname, "error", err)
		} else {
			p.samplesWritten.Add(n)
		}
	}

	if err := p.st.MarkPolled(ctx, dev.ID, status); err != nil {
		return fmt.Errorf("mark polled: %w", err)
	}
	if dev.CredentialID != nil {
		_ = p.st.TouchCredentialUse(ctx, *dev.CredentialID)
	}

	if !snmpOK && snmpErr != nil {
		return snmpErr
	}
	return nil
}

// pollInterfaces collects the interface table and derives rates and utilisation.
func (p *Poller) pollInterfaces(ctx context.Context, client *snmpx.Client, dev model.Device, now time.Time, samples *[]model.Sample) (int, error) {
	rows, err := snmpx.CollectInterfaces(ctx, client)
	if err != nil {
		return 0, err
	}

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
	stored, err := p.st.UpsertInterfaces(ctx, dev.ID, dev.TenantID, ifs)
	if err != nil {
		return 0, fmt.Errorf("upsert interfaces: %w", err)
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

		if bps, ok := p.counters.rate(ifID, model.MetricIfInOctets, r.InOctets, now, r.HasHC, maxBytesPerSec); ok {
			inBps := bps * 8
			add(model.MetricIfInBps, inBps, ifID)
			if r.SpeedBps > 0 {
				add(model.MetricIfUtilInPct, clampPct(inBps/float64(r.SpeedBps)*100), ifID)
			}
		}
		if bps, ok := p.counters.rate(ifID, model.MetricIfOutOctets, r.OutOctets, now, r.HasHC, maxBytesPerSec); ok {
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
			if perSec, ok := p.counters.rate(ifID, c.counter, c.value, now, false, 0); ok {
				add(c.rate, perSec, ifID)
			}
		}
	}

	return len(rows), nil
}

// dial opens an SNMP session using the device's assigned credential.
func (p *Poller) dial(ctx context.Context, dev model.Device) (*snmpx.Client, error) {
	sealed, err := p.st.GetSealedCredential(ctx, dev.TenantID, *dev.CredentialID)
	if err != nil {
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
