package devconf

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pratapdalai/vantage-nms/internal/drivers"
	"github.com/pratapdalai/vantage-nms/internal/model"
	"github.com/pratapdalai/vantage-nms/internal/store"
	"github.com/pratapdalai/vantage-nms/internal/vault"
)

// The sweep: the loop that keeps every policy's verdicts current.
//
// The design problem is that the honest way to know whether a device complies is to
// read its configuration, and an estate has ten thousand of them, and a policy's
// answer changes about as often as a device is reconfigured -- which for most of the
// estate is a few times a year. Re-reading everything every few minutes would spend
// nearly all of its effort confirming what was already known.
//
// So a verdict is carried forward for as long as the four things it was reached from
// are unchanged: the policy (its revision), the configuration (its content hash), the
// platform the device was taken to be, which decides which rules apply, and the code that
// judged them (ComplianceEngineRev). A sweep reads the hashes, which is one indexed
// query, and reads configuration TEXT only for the devices where one of the four has
// moved. On a quiet estate that is none of them: the sweep costs a handful of queries per
// policy and WRITES nothing per device, so it can run often enough that a change made at
// 09:14 is judged by 09:20 rather than tomorrow.
//
// The one thing that changes a verdict without changing any of the four is time: a
// waiver reaching its expiry turns `waived` into `fail` with no edit to anything. That
// is why waivers are reconciled on every sweep, for every device, cache hit or not.

// ComplianceConfig controls the sweep.
type ComplianceConfig struct {
	Enabled bool `yaml:"enabled"`

	// SweepInterval is how often every enabled policy is reconciled against the estate.
	// Cheap by construction -- see above -- so the default is minutes, not hours.
	SweepInterval time.Duration `yaml:"sweep_interval"`

	// PollInterval is how often the loop looks for a policy somebody has just edited or
	// asked to have evaluated. Short, because a person is waiting for that one.
	PollInterval time.Duration `yaml:"poll_interval"`

	// Workers is how many configurations are evaluated at once. Evaluation is regular
	// expression matching and nothing else, so it is CPU, not I/O; the default leaves
	// most of a collector's cores to polling, which is the thing that must not be
	// starved. A verdict that arrives ninety seconds late is harmless and a missed poll
	// cycle is a hole in somebody's availability figure.
	Workers int `yaml:"workers"`

	// BatchSize is how many configurations are held in memory at once. A configuration
	// can be megabytes, so this, and not the size of the estate, bounds the sweep's
	// memory.
	BatchSize int `yaml:"batch_size"`

	// MaxConfigAge is how long a stored configuration can speak for its device after the
	// last capture that succeeded. Past it a pass is "not assessed": the rules hold on
	// what the device said then, and nobody has been able to ask it since. A violation
	// stays one, because the last thing known about the device is that it had it. A
	// device captured less often than this is given two of its own intervals.
	MaxConfigAge time.Duration `yaml:"max_config_age"`
}

// DefaultComplianceConfig is a sweep every ten minutes with modest concurrency.
func DefaultComplianceConfig() ComplianceConfig {
	return ComplianceConfig{
		Enabled:       true,
		SweepInterval: 10 * time.Minute,
		PollInterval:  5 * time.Second,
		Workers:       2,
		BatchSize:     100,
		MaxConfigAge:  7 * 24 * time.Hour,
	}
}

func (c ComplianceConfig) withDefaults() ComplianceConfig {
	d := DefaultComplianceConfig()
	if c.SweepInterval <= 0 {
		c.SweepInterval = d.SweepInterval
	}
	if c.SweepInterval < 30*time.Second {
		c.SweepInterval = 30 * time.Second
	}
	if c.PollInterval <= 0 {
		c.PollInterval = d.PollInterval
	}
	if c.PollInterval < time.Second {
		c.PollInterval = time.Second
	}
	if c.Workers <= 0 {
		c.Workers = d.Workers
	}
	if c.Workers > 16 {
		c.Workers = 16
	}
	if c.BatchSize <= 0 {
		c.BatchSize = d.BatchSize
	}
	if c.BatchSize > 1000 {
		c.BatchSize = 1000
	}
	if c.MaxConfigAge <= 0 {
		c.MaxConfigAge = d.MaxConfigAge
	}
	return c
}

// tooOld reports whether a configuration was last read too long ago for a pass on it to
// be a statement about the device.
func (c ComplianceConfig) tooOld(lc store.LatestConfig, now time.Time) bool {
	return now.Sub(lc.ReadAt) > max(c.MaxConfigAge, 2*lc.Every)
}

// ComplianceAnnouncer tells a policy's channel about violations nobody has been told
// about, and reports how many devices the message covered. Optional: with none wired in,
// a policy is still evaluated and still shown.
//
// It is handed the policy and nothing about what changed, and that is the design. Which
// violations are owed an announcement is recorded on the result rows themselves, so the
// answer is the same whichever collector asks and survives the one that found them --
// see store.AnnounceComplianceViolations.
type ComplianceAnnouncer interface {
	AnnounceCompliance(ctx context.Context, p model.CompliancePolicy,
		posture model.CompliancePosture) (int, error)
}

// ComplianceService evaluates policies.
type ComplianceService struct {
	masks *Remasker
	st    *store.Store
	vlt   *vault.Vault
	reg   *drivers.Registry
	log   *slog.Logger
	cfg   ComplianceConfig

	announcer ComplianceAnnouncer

	// One sweep at a time for each tenant in this process. Two collectors may still sweep
	// at once, and that is safe because every write is idempotent -- see
	// store/compliance.go. Per tenant and not one lock for all: with one, whoever wrote
	// the slowest policy decides how long everybody else waits for an answer.
	locks sync.Map // tenant id -> chan struct{} of capacity one
	// queued marks tenants with a requested sweep waiting for that lock. One waiter is
	// enough: what it will evaluate is read from the database once it starts.
	queued sync.Map

	// previews bounds how many previews run at once, across all tenants. A preview is the
	// one evaluation anybody can start as often as they can press a button.
	previews chan struct{}
	// sweeps bounds how many tenants are swept at once. Each holds a database connection
	// for the length of a policy while using others, so unbounded they could between them
	// take the whole pool and each wait for ever for one more.
	sweeps chan struct{}

	deviceBudget  time.Duration
	passBudget    time.Duration
	previewBudget time.Duration

	kick chan struct{}
	// changed is set when a configuration has just been stored, and makes the next pass
	// a full one instead of waiting out the interval. See ConfigChanged.
	changed atomic.Bool
	now     func() time.Time
}

// SetRemasker gives the sweep what it needs to bring a configuration whose masking is out
// of date up to date before judging it. Without one such a configuration is not judged.
func (s *ComplianceService) SetRemasker(m *Remasker) { s.masks = m }

// NewComplianceService builds the service.
func NewComplianceService(st *store.Store, vlt *vault.Vault, reg *drivers.Registry,
	cfg ComplianceConfig, log *slog.Logger) *ComplianceService {

	if log == nil {
		log = slog.Default()
	}
	return &ComplianceService{
		st:   st,
		vlt:  vlt,
		reg:  reg,
		log:  log,
		cfg:  cfg.withDefaults(),
		kick: make(chan struct{}, 1),
		now:  time.Now,

		previews:      make(chan struct{}, 2),
		sweeps:        make(chan struct{}, 4),
		deviceBudget:  deviceBudget,
		passBudget:    passBudget,
		previewBudget: previewBudget,
	}
}

// How long evaluation may take. A policy is something an operator typed, so its cost is
// something an operator chose, and it is paid by every other policy waiting behind it.
//
// All of these are far above anything a sensible policy costs: fifty ordinary rules over
// a thousand-line configuration is a few milliseconds. Reaching one means the patterns
// are the problem, and the devices not reached are reported as errors that say so --
// never as passes, and never by silently leaving the previous verdict standing.
const (
	// deviceBudget is for one policy on one configuration.
	deviceBudget = 5 * time.Second
	// passBudget is for one policy across the estate in one sweep. An errored verdict is
	// not carried forward, so the next sweep takes up where this one stopped.
	passBudget = 5 * time.Minute
	// previewBudget is inside the API's own request timeout, so a slow draft is answered
	// with what was learned and not with a dropped connection.
	previewBudget = 30 * time.Second
	// maxSlowDevices is how many configurations may exhaust deviceBudget before the rest
	// of the estate is not attempted. If three did, they all will.
	maxSlowDevices = 3
)

// lock takes a tenant's sweep lock, or gives up when ctx ends.
func (s *ComplianceService) lock(ctx context.Context, tenantID int64) (func(), error) {
	v, _ := s.locks.LoadOrStore(tenantID, make(chan struct{}, 1))
	ch := v.(chan struct{})
	select {
	case ch <- struct{}{}:
		return func() { <-ch }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// SweepRequested serves whatever has been asked for in a tenant, in the background. For a
// node whose scheduled loop is off: see api.complianceKick.
//
// A call made while another is already waiting to start does nothing, so saving a policy
// fifty times while a slow sweep runs leaves one evaluation to do and not fifty.
func (s *ComplianceService) SweepRequested(ctx context.Context, tenantID int64, trigger model.ComplianceTrigger) {
	if _, waiting := s.queued.LoadOrStore(tenantID, true); waiting {
		return
	}
	go func() {
		unlock, err := s.lock(ctx, tenantID)
		// Cleared before anything is read, so a request made from here on queues another.
		s.queued.Delete(tenantID)
		if err != nil {
			return
		}
		defer unlock()
		if _, err := s.sweepLocked(ctx, tenantID, trigger, true); err != nil {
			s.log.Warn("requested compliance evaluation failed", "tenant", tenantID, "error", err)
		}
	}()
}

// SetAnnouncer wires delivery in.
func (s *ComplianceService) SetAnnouncer(a ComplianceAnnouncer) { s.announcer = a }

// Enabled reports whether the scheduled sweep runs.
func (s *ComplianceService) Enabled() bool { return s.cfg.Enabled }

// Kick asks the loop to look for work now rather than at its next poll. It never
// blocks: a kick that arrives while one is already pending is the same request.
func (s *ComplianceService) Kick() {
	select {
	case s.kick <- struct{}{}:
	default:
	}
}

// ConfigChanged tells the loop that a configuration has just been stored.
//
// A full sweep is cheap by construction -- it compares hashes and reads text only where
// one has moved -- so the right response to "a device was just reconfigured" is simply
// to run one now. The alternative is that somebody removes an access list at 09:14 and
// the product forms an opinion about it at 09:24.
//
// Calls are coalesced. A nightly backup that stores four hundred changed configurations
// in ten minutes asks four hundred times and gets a sweep every changeDebounce, each of
// which judges everything stored since the last.
func (s *ComplianceService) ConfigChanged() {
	s.changed.Store(true)
	s.Kick()
}

// changeDebounce is the least time between sweeps prompted by configuration changes.
const changeDebounce = 30 * time.Second

// Run is the scheduler loop.
func (s *ComplianceService) Run(ctx context.Context) {
	if !s.cfg.Enabled {
		s.log.Info("compliance sweep disabled")
		return
	}
	s.log.Info("compliance sweep started",
		"sweep_interval", s.cfg.SweepInterval.String(), "workers", s.cfg.Workers)

	// Sweep once at startup rather than waiting out the first interval, for the same
	// reason the SLA evaluator does: a collector that has just been restarted is the
	// one most likely to be being watched.
	s.changed.Store(false)
	s.sweepAll(ctx, model.ComplianceScheduled, false)
	last := s.now()

	t := time.NewTicker(s.cfg.PollInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-s.kick:
		}
		since := s.now().Sub(last)
		switch {
		case since >= s.cfg.SweepInterval:
			s.changed.Store(false)
			s.sweepAll(ctx, model.ComplianceScheduled, false)
			last = s.now()
		case s.changed.Load() && since >= changeDebounce:
			// Cleared before the sweep and not after: a configuration stored while
			// this pass is running may or may not be seen by it, and must leave the
			// flag set so that the next pass certainly sees it.
			s.changed.Store(false)
			s.sweepAll(ctx, model.ComplianceOnChange, false)
			last = s.now()
		default:
			// Between full sweeps, serve only what somebody asked for.
			s.sweepAll(ctx, model.ComplianceOnSave, true)
		}
	}
}

// sweepAll runs a sweep for every tenant. One tenant failing does not stop the rest.
func (s *ComplianceService) sweepAll(ctx context.Context, trigger model.ComplianceTrigger, requestedOnly bool) {
	tenants, err := s.st.TenantIDs(ctx)
	if err != nil {
		s.log.Warn("could not list tenants for compliance", "error", err)
		return
	}
	for _, tenantID := range tenants {
		if ctx.Err() != nil {
			return
		}
		why := trigger
		if requestedOnly {
			pending, asked, err := s.st.ComplianceRequestsPending(ctx, tenantID)
			if err != nil || !pending {
				continue
			}
			why = asked
		}
		if _, err := s.Sweep(ctx, tenantID, why, requestedOnly); err != nil && ctx.Err() == nil {
			s.log.Warn("compliance sweep failed",
				"tenant", tenantID, "error", err)
		}
	}
}

// Sweep evaluates a tenant's enabled policies and returns what it did.
//
// With requestedOnly, only the policies somebody asked to have evaluated are touched,
// and those are re-derived from configuration text regardless of what is cached: a
// person pressed a button and is owed an answer that was computed after they pressed it.
func (s *ComplianceService) Sweep(ctx context.Context, tenantID int64,
	trigger model.ComplianceTrigger, requestedOnly bool) (model.ComplianceRun, error) {

	unlock, err := s.lock(ctx, tenantID)
	if err != nil {
		return model.ComplianceRun{TenantID: tenantID, Trigger: trigger}, err
	}
	defer unlock()
	return s.sweepLocked(ctx, tenantID, trigger, requestedOnly)
}

func (s *ComplianceService) sweepLocked(ctx context.Context, tenantID int64,
	trigger model.ComplianceTrigger, requestedOnly bool) (model.ComplianceRun, error) {

	select {
	case s.sweeps <- struct{}{}:
		defer func() { <-s.sweeps }()
	case <-ctx.Done():
		return model.ComplianceRun{TenantID: tenantID, Trigger: trigger}, ctx.Err()
	}

	started := s.now().UTC()
	run := model.ComplianceRun{TenantID: tenantID, Trigger: trigger, StartedAt: started}

	policies, err := s.st.EnabledCompliancePolicies(ctx, tenantID)
	if err != nil {
		return run, err
	}
	if requestedOnly {
		kept := policies[:0]
		for _, p := range policies {
			if p.EvaluateRequestedAt != nil {
				kept = append(kept, p)
			}
		}
		policies = kept
		if len(policies) == 0 {
			return run, nil
		}
	} else {
		// A full sweep is also where the results of disabled policies are cleared, in
		// case one was disabled by a route that did not do it.
		if _, err := s.st.ClearDisabledComplianceResults(ctx, tenantID); err != nil {
			s.log.Warn("could not clear results of disabled policies",
				"error", err)
		}
		if len(policies) == 0 {
			return run, nil
		}
	}

	id, err := s.st.StartComplianceRun(ctx, tenantID, trigger, started)
	if err != nil {
		return run, err
	}
	run.ID = id

	sw := &sweep{svc: s, tenantID: tenantID, run: &run,
		latest: map[model.ConfigKind]map[int64]store.LatestConfig{}, began: map[int64]model.CompliancePolicy{}}
	for _, p := range policies {
		sw.began[p.ID] = p
	}
	err = sw.loadDevices(ctx)
	if err == nil {
		for i := range policies {
			if ctx.Err() != nil {
				err = ctx.Err()
				break
			}
			// One policy failing does not stop the rest: a selector that no longer
			// resolves must not take the whole estate's posture down with it.
			if perr := sw.policy(ctx, policies[i].ID, requestedOnly); perr != nil {
				if ctx.Err() != nil {
					// Out of time, which is not this policy's failure, and a caller told
					// otherwise would report an evaluation that did not happen.
					err = ctx.Err()
					break
				}
				s.log.Warn("compliance policy could not be evaluated",
					"policy", policies[i].Name, "error", perr)
				// The run is served to every signed-in reader, and what went wrong here is
				// as likely as not a database error with a table's name in it. The reason
				// is in the log, which is where whoever can act on it will look.
				run.Error = appendDetail(run.Error, policies[i].Name+": could not be evaluated; the server log has the reason")
				continue
			}
			run.Policies++
		}
	}
	switch {
	case err == nil:
	case ctx.Err() != nil:
		run.Error = appendDetail(run.Error, "stopped before it had finished")
	default:
		run.Error = appendDetail(run.Error, "the sweep did not finish; the server log has the reason")
	}

	run.Devices = len(sw.devices)
	run.FinishedAt = s.now().UTC()
	run.DurationMS = int(run.FinishedAt.Sub(started) / time.Millisecond)
	// Recorded with a context of its own: a sweep cut short by shutdown should still
	// say that it ran and how far it got.
	fctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	if ferr := s.st.FinishComplianceRun(fctx, run); ferr != nil {
		s.log.Warn("could not record compliance run", "error", ferr)
	}

	if run.Evaluated > 0 || run.Changed > 0 || run.Error != "" {
		s.log.Info("compliance sweep finished",
			"tenant", tenantID, "trigger", string(trigger), "policies", run.Policies,
			"devices", run.Devices, "evaluated", run.Evaluated, "changed", run.Changed,
			"duration_ms", run.DurationMS, "error", run.Error)
	}
	return run, err
}

// sweep is the state of one pass over one tenant.
type sweep struct {
	svc      *ComplianceService
	tenantID int64
	run      *model.ComplianceRun

	devices []model.Device
	// latest caches the newest-version metadata per configuration kind, loaded the
	// first time a policy of that kind is met.
	latest map[model.ConfigKind]map[int64]store.LatestConfig

	// began is each policy as it stood before the devices were read. Only for telling what
	// has happened to it since; what is evaluated is read again under its lock.
	began map[int64]model.CompliancePolicy

	// key is the tenant's redaction key, fetched only if a policy needs it.
	key     []byte
	keyDone bool
}

func (sw *sweep) loadDevices(ctx context.Context) error {
	var devices []model.Device
	err := sw.svc.st.EachDevice(ctx, sw.tenantID, func(d model.Device) error {
		devices = append(devices, d)
		return nil
	})
	if err != nil {
		// What is held stays as it was. Part of an estate would be taken for all of it, and
		// the policies still to come would be recorded as gone over in full.
		return err
	}
	sw.devices = devices
	return nil
}

func (sw *sweep) latestFor(ctx context.Context, kind model.ConfigKind) (map[int64]store.LatestConfig, error) {
	if m, ok := sw.latest[kind]; ok {
		return m, nil
	}
	if sw.svc.masks != nil {
		// Judged on text masked under the current rules or not at all. Whatever cannot be
		// brought up to date is reported against the device, in evaluate.
		if err := sw.svc.masks.Latest(ctx, sw.tenantID, 0); err != nil && ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}
	m, err := sw.svc.st.LatestConfigs(ctx, sw.tenantID, kind)
	if err != nil {
		return nil, err
	}
	sw.latest[kind] = m
	return m, nil
}

// fingerprintKey returns the redaction key, or nil if it cannot be had.
//
// Nil is not papered over. The engine reports a credential rule that had no key as an
// error on every device, which is the truthful outcome: the check did not run.
func (sw *sweep) fingerprintKey(ctx context.Context) []byte {
	if sw.keyDone {
		return sw.key
	}
	sw.keyDone = true
	if sw.svc.vlt == nil {
		return nil
	}
	key, err := sw.svc.st.RedactionKey(ctx, sw.tenantID, sw.svc.vlt)
	if err != nil {
		sw.svc.log.Warn("redaction key unavailable; credential rules will report an error",
			"tenant", sw.tenantID, "error", err)
		return nil
	}
	sw.key = key
	return key
}

func needsKey(p model.CompliancePolicy) bool {
	for _, r := range p.Rules {
		if r.Kind == model.RuleWeakSecret {
			return true
		}
	}
	return false
}

// pending is a device whose verdict has to be re-derived.
type pending struct {
	dev    model.Device
	latest store.LatestConfig
	has    bool
	old    store.ComplianceResultKey
	had    bool
}

// policy evaluates one policy across the devices it covers, if no other collector is
// already doing so.
//
// A policy somebody asked to have evaluated is worth waiting for; a scheduled pass over
// one that is being evaluated this minute is not.
func (sw *sweep) policy(ctx context.Context, id int64, requested bool) error {
	ran, err := sw.svc.st.WithCompliancePolicyLock(ctx, id, requested, func() error {
		// Read again, and not taken from the list this sweep began with. By the time a
		// long sweep reaches its last policy that list is minutes old, and evaluating a
		// policy as it was then would report violations of rules that no longer exist.
		p, err := sw.svc.st.CompliancePolicyNow(ctx, sw.tenantID, id)
		if errors.Is(err, store.ErrNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		if !p.Enabled || (requested && p.EvaluateRequestedAt == nil) {
			return nil // switched off, or served by whoever held the lock before
		}
		return sw.policyLocked(ctx, p)
	})
	if err == nil && !ran {
		sw.svc.log.Debug("compliance policy is being evaluated by another collector", "policy_id", id)
	}
	return err
}

func (sw *sweep) policyLocked(ctx context.Context, p model.CompliancePolicy) error {
	s := sw.svc
	now := s.now().UTC()
	force := p.EvaluateRequestedAt != nil

	latest, err := sw.latestFor(ctx, p.Kind)
	if err != nil {
		return err
	}
	// Before the verdicts are read, so that what is read already agrees with it. A waiver
	// lapsing is a new violation in every sense that matters to whoever has to act on it,
	// and it is announced as one: this moves verdict_since, which is what makes the row
	// owed an announcement.
	moved, err := s.st.ReconcileComplianceWaivers(ctx, sw.tenantID, p.ID, nil)
	if err != nil {
		return err
	}
	sw.run.Changed += moved
	index, err := s.st.ComplianceResultIndex(ctx, p.ID)
	if err != nil {
		return err
	}

	// What this sweep knows of the estate was read when it began, and another collector may
	// have been through this policy since with something newer. Where the verdicts say so,
	// look again: judged on the older reading, a violation that has been fixed would be
	// put back and announced. The lock is held, so once is enough.
	if sw.behind(p, latest, index) {
		if err := sw.loadDevices(ctx); err != nil {
			return err
		}
		delete(sw.latest, p.Kind)
		if latest, err = sw.latestFor(ctx, p.Kind); err != nil {
			return err
		}
	}

	var (
		posture model.CompliancePosture
		outside []int64 // devices with a verdict the policy no longer covers
		repoint []int64
		todo    []pending
		// awaiting is how many devices in scope have never had a verdict from this
		// policy. It is recorded before the first is reached and as each batch lands, so
		// that a sweep stopped part-way leaves behind the number it did not get to.
		awaiting int
	)

	for _, d := range sw.devices {
		old, had := index[d.ID]
		if !p.Selector.IsEmpty() && !p.Selector.Matches(d) {
			if had {
				outside = append(outside, d.ID)
			}
			continue
		}
		if !had {
			awaiting++
		}
		lc, has := latest[d.ID]

		// An errored verdict is never carried forward. Its cause is as likely to be
		// the product's circumstances as the policy -- a vault that was sealed when
		// the sweep ran, a key that could not be opened -- and none of those show up
		// in a revision or a hash. Carrying it forward would leave a device marked
		// "check failed" long after whatever failed had been put right.
		current := had && !force &&
			old.Verdict != model.ComplianceError &&
			old.PolicyRevision == p.Revision &&
			old.EngineRev == ComplianceEngineRev &&
			old.Platform == d.Platform &&
			old.ConfigHash == lc.ContentHash &&
			// Time alone ends a pass, when the device has not been read for too long, and
			// a capture that finds nothing changed is what brings it back.
			!(old.Verdict == model.CompliancePass && s.cfg.tooOld(lc, now)) &&
			!(old.Verdict == model.ComplianceUnknown && has && !s.cfg.tooOld(lc, now))
		if !current {
			todo = append(todo, pending{dev: d, latest: lc, has: has, old: old, had: had})
			continue
		}

		// Carried forward, and nothing is written to say so.
		if has && old.ConfigVersionID != lc.VersionID {
			repoint = append(repoint, lc.VersionID)
		}
		posture.Add(old.Verdict)
	}

	if awaiting > 0 || p.Awaiting > 0 {
		if err := s.st.SetComplianceAwaiting(ctx, p, awaiting); err != nil {
			return err
		}
	}

	// Re-derive what is not current, a batch at a time so that memory is bounded by the
	// batch and not by the estate.
	cp := CompilePolicy(p)
	limit := &passLimit{budget: s.passBudget, deadline: time.Now().Add(s.passBudget)}
	var key []byte
	if needsKey(p) && len(todo) > 0 {
		key = sw.fingerprintKey(ctx)
	}
	for start := 0; start < len(todo); start += s.cfg.BatchSize {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		end := min(start+s.cfg.BatchSize, len(todo))
		batch := todo[start:end]

		results, err := sw.evaluate(ctx, cp, batch, nil, key, now, limit)
		if err != nil {
			return err
		}
		written, err := s.st.UpsertComplianceResults(ctx, sw.tenantID, ComplianceEngineRev, results)
		if err != nil {
			return err
		}
		reached := false
		for _, pd := range batch {
			verdict, ok := written[pd.dev.ID]
			if !ok {
				continue
			}
			posture.Add(verdict)
			sw.run.Evaluated++
			if !pd.had {
				awaiting--
				reached = true
			}
			if !pd.had || pd.old.Verdict != verdict {
				sw.run.Changed++
			}
		}
		if reached && end < len(todo) {
			if err := s.st.SetComplianceAwaiting(ctx, p, awaiting); err != nil {
				return err
			}
		}
		if len(written) < len(results) {
			// Either a device has been deleted since this sweep listed them, which is
			// nothing to stop for, or the policy has been edited or switched off, in which
			// case everything after this would be judged by rules nobody has any more. The
			// edit asked for an evaluation of its own.
			if same, err := sw.unchanged(ctx, p); err != nil || !same {
				return err
			}
		}
	}

	if err := s.st.RepointComplianceResults(ctx, p.ID, repoint); err != nil {
		return err
	}
	if _, err := s.st.PruneComplianceResults(ctx, p, outside); err != nil {
		return err
	}
	// Marked first: it is what establishes that the policy is still the one these figures
	// are about, and a day's history must not end on the figures of another.
	if same, err := s.st.MarkComplianceSwept(ctx, p, now); err != nil || !same {
		return err
	}
	if err := s.st.UpsertComplianceSnapshot(ctx, sw.tenantID, p.ID, now, posture); err != nil {
		return err
	}

	sw.run.Posture.Pass += posture.Pass
	sw.run.Posture.Fail += posture.Fail
	sw.run.Posture.Waived += posture.Waived
	sw.run.Posture.NotApplicable += posture.NotApplicable
	sw.run.Posture.Unknown += posture.Unknown
	sw.run.Posture.Errored += posture.Errored

	sw.announce(ctx, p, posture)
	return nil
}

// behind reports whether a policy's verdicts were reached with something newer than this
// sweep has. They were if somebody has gone over it since this sweep began, which is the
// only sign left by a device they took out of it. And if somebody has asked for it since,
// they are owed an answer from after they asked, whatever the verdicts say. They may have been if a verdict is about
// a later configuration, or a device that was then in scope or on another platform; any of
// those can also be this sweep being the first to see a change, in which case looking again
// costs two queries and finds the same.
func (sw *sweep) behind(p model.CompliancePolicy, latest map[int64]store.LatestConfig,
	index map[int64]store.ComplianceResultKey) bool {

	since := func(now, then *time.Time) bool {
		return now != nil && (then == nil || !now.Equal(*then))
	}
	began := sw.began[p.ID]
	if since(p.SweptAt, began.SweptAt) || since(p.EvaluateRequestedAt, began.EvaluateRequestedAt) {
		return true
	}
	seen := 0
	for _, d := range sw.devices {
		old, had := index[d.ID]
		if !had {
			continue
		}
		seen++
		if old.ConfigVersionID > latest[d.ID].VersionID || old.Platform != d.Platform ||
			(!p.Selector.IsEmpty() && !p.Selector.Matches(d)) {
			return true
		}
	}
	return seen < len(index) // a verdict on a device added since
}

// unchanged reports whether a policy is still the one this sweep is evaluating.
func (sw *sweep) unchanged(ctx context.Context, p model.CompliancePolicy) (bool, error) {
	now, err := sw.svc.st.CompliancePolicyNow(ctx, sw.tenantID, p.ID)
	if errors.Is(err, store.ErrNotFound) {
		return false, nil
	}
	return now.Enabled && now.Revision == p.Revision, err
}

// passLimit stops one policy from being evaluated without end. See the budgets above.
type passLimit struct {
	budget   time.Duration
	deadline time.Time
	slow     atomic.Int32
}

// spent says why the rest of the estate will not be attempted, or "" to carry on.
func (l *passLimit) spent(perDevice time.Duration) string {
	if l.slow.Load() >= maxSlowDevices {
		return fmt.Sprintf("not checked: this policy took longer than %s on each of %d other devices, "+
			"so the rest were not attempted. Its patterns are too expensive to run", perDevice, maxSlowDevices)
	}
	if time.Now().After(l.deadline) {
		return fmt.Sprintf("not checked: this policy had already been running for %s", l.budget)
	}
	return ""
}

// judge reaches one device's verdict, unless the policy has used up its time -- in which
// case the verdict is an error that says so. A device with nothing to read is judged
// regardless: "no configuration" costs nothing to say and is still true.
func (s *ComplianceService) judge(ctx context.Context, cp *CompiledPolicy, in ComplianceInput,
	now time.Time, limit *passLimit) model.ComplianceResult {

	if why := limit.spent(s.deviceBudget); why != "" && in.Redacted != "" {
		return model.ComplianceResult{
			PolicyID: cp.Policy.ID, PolicyName: cp.Policy.Name, Severity: cp.Policy.Severity,
			DeviceID: in.DeviceID, Hostname: in.Hostname, Platform: in.Platform,
			ConfigVersionID: in.VersionID, ConfigHash: in.ContentHash, ConfigCapturedAt: in.CapturedAt,
			Verdict: model.ComplianceError, Error: why, EvaluatedAt: now,
		}
	}
	began := time.Now()
	r := cp.EvaluateWithin(ctx, in, now, s.deviceBudget)
	if time.Since(began) >= s.deviceBudget {
		limit.slow.Add(1)
	}
	return r
}

// evaluate re-derives the verdicts for one batch of devices. It returns an error, and no
// results, if ctx ends part-way: a verdict reached by not looking is not a verdict.
func (sw *sweep) evaluate(ctx context.Context, cp *CompiledPolicy, batch []pending,
	waivers map[int64]model.ComplianceWaiver, key []byte, now time.Time, limit *passLimit) ([]model.ComplianceResult, error) {

	s := sw.svc
	p := cp.Policy

	// A platform with no separate startup configuration has nothing for a startup
	// policy to read, and never will. That is "not applicable", not "not assessed":
	// reporting every Juniper device as an unassessed gap in a policy about unsaved
	// changes would be a standing accusation against devices that cannot have any.
	noStartup := func(d model.Device) bool {
		if p.Kind != model.ConfigStartup || s.reg == nil {
			return false
		}
		drv := s.reg.Get(d.Platform)
		return drv != nil && drv.SupportsConfig() && !drv.HasStartupConfig()
	}

	// Text is fetched only for devices that have a version and a policy that could
	// apply to them; everything else is decided without it.
	var ids []int64
	for _, pd := range batch {
		if pd.has && !noStartup(pd.dev) && p.AppliesToPlatform(pd.dev.Platform) {
			ids = append(ids, pd.latest.VersionID)
		}
	}
	texts, err := s.st.ConfigTexts(ctx, sw.tenantID, ids)
	if err != nil {
		return nil, err
	}
	wanted := make(map[int64]bool, len(ids))
	for _, id := range ids {
		wanted[id] = true
	}

	results := make([]model.ComplianceResult, len(batch))
	work := func(i int) {
		pd := batch[i]
		in := ComplianceInput{
			DeviceID:       pd.dev.ID,
			Hostname:       pd.dev.Hostname,
			Platform:       pd.dev.Platform,
			FingerprintKey: key,
		}
		if pd.has {
			in.VersionID = pd.latest.VersionID
			in.ContentHash = pd.latest.ContentHash
			in.CapturedAt = pd.latest.CapturedAt
			in.Redacted = texts[pd.latest.VersionID]
		}

		var r model.ComplianceResult
		if noStartup(pd.dev) {
			r = model.ComplianceResult{
				PolicyID: p.ID, PolicyName: p.Name, DeviceID: pd.dev.ID, Hostname: pd.dev.Hostname,
				Platform: pd.dev.Platform, Severity: p.Severity, EvaluatedAt: now,
				Verdict: model.ComplianceNotApplicable, Skipped: len(p.Rules),
			}
		} else if _, readable := texts[pd.latest.VersionID]; pd.has && wanted[pd.latest.VersionID] && !readable {
			// "No configuration" would be untrue, and "pass" would be worse.
			r = model.ComplianceResult{
				PolicyID: p.ID, PolicyName: p.Name, DeviceID: pd.dev.ID, Hostname: pd.dev.Hostname,
				Platform: pd.dev.Platform, Severity: p.Severity, EvaluatedAt: now,
				ConfigVersionID: in.VersionID, ConfigHash: in.ContentHash, ConfigCapturedAt: in.CapturedAt,
				Verdict: model.ComplianceError,
				Error: "the stored configuration was masked under older rules and could not be masked again, " +
					"so it was not read; the server log says why",
			}
		} else {
			r = s.judge(ctx, cp, in, now, limit)
			if r.Verdict == model.CompliancePass && s.cfg.tooOld(pd.latest, now) {
				r.Verdict = model.ComplianceUnknown
				r.Error = "the stored configuration satisfies every rule, but it was last read from the device on " +
					pd.latest.ReadAt.UTC().Format("2 January 2006") + ", too long ago to speak for it now"
			}
		}
		r.PolicyRevision = p.Revision
		if w, ok := waivers[pd.dev.ID]; ok {
			ApplyWaiver(&r, w, now)
		}
		results[i] = r
	}

	workers := min(s.cfg.Workers, len(batch))
	if workers <= 1 {
		for i := range batch {
			work(i)
		}
		return finished(ctx, results)
	}
	var wg sync.WaitGroup
	next := make(chan int)
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range next {
				work(i)
			}
		}()
	}
	for i := range batch {
		next <- i
	}
	close(next)
	wg.Wait()
	return finished(ctx, results)
}

func finished(ctx context.Context, results []model.ComplianceResult) ([]model.ComplianceResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return results, nil
}

// announce tells the policy's channel about violations it has not been told about.
//
// One message per policy per sweep, however many devices. A template pushed to four
// hundred access switches that breaks a control on all of them is one fact, and four
// hundred messages about it would be the last thing that channel was ever read for.
//
// Called after every verdict of the policy has been written, and only then: what is owed
// an announcement is read from the rows, so announcing part-way through a policy would
// split one change into a message per batch.
func (sw *sweep) announce(ctx context.Context, p model.CompliancePolicy, posture model.CompliancePosture) {
	s := sw.svc
	// With nothing failing there is nothing to claim, and on a healthy estate that is
	// every policy on every sweep -- so this check is what keeps a quiet sweep from
	// spending two queries per policy to announce nothing.
	if s.announcer == nil || p.ChannelID == nil || posture.Fail == 0 {
		return
	}
	n, err := s.announcer.AnnounceCompliance(ctx, p, posture)
	if err != nil {
		// Logged, never returned. The verdicts are written; failing the sweep because a
		// message could not be queued would trade a late notification for stale data.
		// And late is all it is: the violations are still marked as unannounced, so the
		// next sweep tries again.
		s.log.Warn("could not announce compliance violations",
			"policy", p.Name, "error", err)
		return
	}
	if n > 0 {
		s.log.Info("compliance violations announced",
			"policy", p.Name, "devices", n)
	}
}

// ---------------------------------------------------------------------------
// Preview
// ---------------------------------------------------------------------------

// CompliancePreviewLimit bounds how many devices one preview reads.
//
// A preview runs inside an HTTP request, against configuration text, for a policy that
// may cover the estate. Unbounded, it is a way to ask the product to read ten thousand
// configurations because somebody is typing a regular expression. Bounded, it has to
// say so -- see CompliancePreview.Evaluated -- because a preview that silently looked at
// two hundred devices and reported "no violations" would be believed about all of them.
const CompliancePreviewLimit = 200

// compliancePreviewRows bounds the device rows a preview returns in full. The posture
// counts every device evaluated; only the rows are capped.
const compliancePreviewRows = 50

// CompliancePreview is what a draft policy would say, computed and not stored.
type CompliancePreview struct {
	// InScope is every device the selector covers. Evaluated is how many of those were
	// actually read, and is smaller whenever InScope exceeds the limit: the two are
	// reported side by side so the posture below is never mistaken for the estate's.
	InScope   int  `json:"in_scope"`
	Evaluated int  `json:"evaluated"`
	Sampled   bool `json:"sampled"`

	Posture model.CompliancePosture `json:"posture"`
	// Results are the devices worth looking at first -- violations, then errors, then
	// the unassessed -- with their findings and the lines those findings cite.
	Results []model.ComplianceResult `json:"results"`
	// Omitted is how many evaluated devices are counted in Posture and not listed.
	Omitted int `json:"omitted"`
}

// Preview evaluates a policy that has not been saved, or an edit that has not been.
//
// Nothing is written: no result, no run, no snapshot, no notification. The policy does
// not need an ID, and if it has one the waivers already granted under it are applied, so
// that the preview of an edit agrees with what saving the edit would show.
//
// When the scope is larger than the limit the devices read are spread evenly across it
// by hostname rather than taken from the top. Hostnames sort by site and role on most
// estates, so "the first two hundred" is one site's access switches, and a rule that is
// wrong for every core router would preview as correct.
func (s *ComplianceService) Preview(ctx context.Context, tenantID int64,
	p model.CompliancePolicy) (CompliancePreview, error) {

	var out CompliancePreview
	select {
	case s.previews <- struct{}{}:
		defer func() { <-s.previews }()
	case <-ctx.Done():
		return out, ctx.Err()
	}
	now := s.now().UTC()

	run := model.ComplianceRun{TenantID: tenantID}
	sw := &sweep{svc: s, tenantID: tenantID, run: &run,
		latest: map[model.ConfigKind]map[int64]store.LatestConfig{}}
	if err := sw.loadDevices(ctx); err != nil {
		return out, err
	}
	latest, err := sw.latestFor(ctx, p.Kind)
	if err != nil {
		return out, err
	}

	var scope []model.Device
	for _, d := range sw.devices {
		if p.Selector.IsEmpty() || p.Selector.Matches(d) {
			scope = append(scope, d)
		}
	}
	sort.Slice(scope, func(i, j int) bool {
		if scope[i].Hostname != scope[j].Hostname {
			return scope[i].Hostname < scope[j].Hostname
		}
		return scope[i].ID < scope[j].ID
	})
	out.InScope = len(scope)
	if len(scope) > CompliancePreviewLimit {
		picked := make([]model.Device, 0, CompliancePreviewLimit)
		for i := 0; i < CompliancePreviewLimit; i++ {
			picked = append(picked, scope[i*len(scope)/CompliancePreviewLimit])
		}
		scope = picked
		out.Sampled = true
	}
	out.Evaluated = len(scope)

	waivers := map[int64]model.ComplianceWaiver{}
	if p.ID > 0 {
		if waivers, err = s.st.LiveComplianceWaivers(ctx, p.ID, now); err != nil {
			return out, err
		}
	}

	cp := CompilePolicy(p)
	limit := &passLimit{budget: s.previewBudget, deadline: time.Now().Add(s.previewBudget)}
	var key []byte
	if needsKey(p) {
		key = sw.fingerprintKey(ctx)
	}
	var results []model.ComplianceResult
	for start := 0; start < len(scope); start += s.cfg.BatchSize {
		if ctx.Err() != nil {
			return out, ctx.Err()
		}
		end := min(start+s.cfg.BatchSize, len(scope))
		batch := make([]pending, 0, end-start)
		for _, d := range scope[start:end] {
			lc, has := latest[d.ID]
			batch = append(batch, pending{dev: d, latest: lc, has: has})
		}
		rs, err := sw.evaluate(ctx, cp, batch, waivers, key, now, limit)
		if err != nil {
			return out, err
		}
		for i := range rs {
			out.Posture.Add(rs[i].Verdict)
			AttachRemediation(&rs[i], p)
			rs[i].Kind = p.Kind // which of a device's configurations "none stored" is about
		}
		results = append(results, rs...)
	}
	out.Posture.EvaluatedAt = now

	sort.SliceStable(results, func(i, j int) bool {
		a, b := previewRank(results[i].Verdict), previewRank(results[j].Verdict)
		if a != b {
			return a < b
		}
		return results[i].Hostname < results[j].Hostname
	})
	if len(results) > compliancePreviewRows {
		out.Omitted = len(results) - compliancePreviewRows
		results = results[:compliancePreviewRows]
	}
	out.Results = results
	return out, nil
}

// previewRank orders a preview: what the author most needs to see comes first. The
// order matches the stored results list, so a draft and its saved form read alike.
func previewRank(v model.ComplianceVerdict) int {
	switch v {
	case model.ComplianceFail:
		return 0
	case model.ComplianceError:
		return 1
	case model.ComplianceUnknown:
		return 2
	case model.ComplianceWaived:
		return 3
	case model.CompliancePass:
		return 4
	}
	return 5
}

// ---------------------------------------------------------------------------
// Reading results back
// ---------------------------------------------------------------------------

// HydrateEvidence fills in the text of a result's citations from the stored rendering.
//
// The result holds line numbers only. They are turned back into lines here, at the
// moment somebody asks to see them, from the one copy of the text the product keeps --
// and only if that copy is still the one the numbers were counted in. If the stored
// rendering has changed since (its hash no longer matches), the numbers are left bare
// and the result is marked stale: quoting line 40 of a text in which line 40 is now
// something else would be manufacturing evidence.
func HydrateEvidence(r *model.ComplianceResult, text, hash string) {
	if r.ConfigVersionID == 0 || len(r.Findings) == 0 {
		return
	}
	if hash != r.ConfigHash {
		r.EvidenceStale = true
		return
	}
	lines := strings.Split(text, "\n")
	cfg := newConfigText(r.Platform, lines)
	for i := range r.Findings {
		ev := r.Findings[i].Evidence
		for j := range ev {
			n := ev[j].Line
			if n < 1 || n > len(lines) {
				continue
			}
			ev[j].Text = lines[n-1]
			ev[j].Section = cfg.section(n - 1)
		}
	}
}

// AttachRemediation copies each rule's remediation onto the findings that name it.
//
// Looked up at read time and not stored with the finding: it is the policy author's
// text, identical on every device, and a copy of it per device per rule would be most
// of the table.
func AttachRemediation(r *model.ComplianceResult, p model.CompliancePolicy) {
	byName := make(map[string]string, len(p.Rules))
	for _, rule := range p.Rules {
		byName[rule.Name] = rule.Remediation
	}
	for i := range r.Findings {
		if r.Findings[i].Verdict == model.ComplianceFail {
			r.Findings[i].Remediation = byName[r.Findings[i].Rule]
		}
	}
}
