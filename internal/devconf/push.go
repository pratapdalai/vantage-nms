package devconf

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/pratapdalai/vantage-nms/internal/drivers"
	"github.com/pratapdalai/vantage-nms/internal/model"
	"github.com/pratapdalai/vantage-nms/internal/store"
	"github.com/pratapdalai/vantage-nms/internal/vault"
)

// The orchestrator.
//
// The shape of one device's change, in the order it happens, because the order IS the
// safety argument and nothing else in this file makes sense without it:
//
//	 1. capture        read the device, store what is there. A device whose
//	                   configuration cannot be read cannot be rolled back, so it is not
//	                   written to. This is a precondition, not a courtesy.
//	 2. compare        the capture's hash against the hash the plan was made from. A
//	                   device that has changed since planning gets nothing: the plan
//	                   describes a device that no longer exists.
//	 3. arm + send     one session: enter configuration mode (arming the revert timer
//	                   where the platform has one), send the body, leave.
//	 4. DISCONNECT     deliberately. See below.
//	 5. reconnect      a NEW session, and the capture over it is the real test. An
//	                   access list on the VTY lines, a management address change, an SSH
//	                   transport change: none of them disturb a TCP connection that was
//	                   already open. Reading back down the session that made the change
//	                   would report success on a device nobody can ever reach again.
//	 6. verify         compare what the device holds with what was intended.
//	 7. confirm        only now, and only on evidence. Anything that went wrong between
//	                   3 and 6 leaves the timer to expire, and the device puts its own
//	                   configuration back without anybody having to reach it.
//	 8. save           last of all. Saving a change that turns out to be wrong removes
//	                   the last thing that would have fixed it, which is a power cycle:
//	                   on a device whose startup configuration is still good, somebody
//	                   with physical access can always get back.
//
// Three connections per device, where a careless implementation would use one. That is
// the cost of being able to say "the device is in the state you asked for" and mean it.

// PushConfig tunes the push worker.
type PushConfig struct {
	// Enabled turns the worker on. Off by default -- the only subsystem in this product
	// whose default is off for a reason other than resource cost. A monitoring tool
	// that can write to the estate the moment it is installed is a monitoring tool that
	// was installed without anybody deciding it should be able to.
	Enabled bool `yaml:"enabled"`

	// Tick is how often the worker looks for jobs to plan or apply.
	Tick time.Duration `yaml:"tick"`

	// Jobs is how many jobs one collector works on at once. Low: each job is already
	// internally concurrent, and two large jobs at once is a change window nobody
	// asked for.
	Jobs int `yaml:"jobs"`

	// Timeout bounds one device: capture, send, reconnect, verify, confirm, save.
	Timeout time.Duration `yaml:"timeout"`

	// MaxDevices caps one job's scope, below the hard limit in the model. An estate
	// with a reason to push to four hundred devices at once has one; the default
	// assumes it does not.
	MaxDevices int `yaml:"max_devices"`

	// AnnounceChannel is the notification channel a finished job is announced on, by
	// name. Empty means changes are not announced, which is a defensible choice for an
	// estate of one operator and a poor one for a team: the value of this line is that
	// the person who gets paged at 3am can see, in the same place, that somebody
	// changed forty switches at 22:40.
	AnnounceChannel string `yaml:"announce_channel"`

	// FourEyes requires that whoever applies a job is not whoever asked for it.
	// Off by default, because an estate run by one person cannot satisfy it and the
	// product should not be unusable by them; on, it is the strongest control in the
	// subsystem.
	FourEyes bool `yaml:"four_eyes"`
}

// DefaultPushConfig is off, serial and small.
func DefaultPushConfig() PushConfig {
	return PushConfig{
		Enabled:    false,
		Tick:       10 * time.Second,
		Jobs:       2,
		Timeout:    10 * time.Minute,
		MaxDevices: 100,
		FourEyes:   false,
	}
}

// PushAnnouncer is how a finished job reaches a notification channel. An interface
// rather than the notifier itself, so that the service can be built and tested on a
// node with notifications switched off.
type PushAnnouncer interface {
	AnnouncePush(ctx context.Context, channelID int64, job model.PushJob, tasks []model.PushTask) error
}

// PushService plans and applies configuration changes.
type PushService struct {
	st  *store.Store
	vlt *vault.Vault
	reg *drivers.Registry

	// backup is used to capture, because a capture is exactly what the backup
	// subsystem already does correctly: it opens its own fresh session, normalises,
	// redacts, seals and deduplicates. Reimplementing any of that here would be a
	// second answer to questions this product has already answered once.
	backup *Service

	cfg PushConfig
	ssh SSHOptions
	log *slog.Logger
	who string

	mu       sync.Mutex
	announce PushAnnouncer
}

// NewPush builds the service.
func NewPush(st *store.Store, vlt *vault.Vault, reg *drivers.Registry, backup *Service,
	cfg PushConfig, ssh SSHOptions, log *slog.Logger) *PushService {

	host, _ := os.Hostname()
	if host == "" {
		host = "collector"
	}
	if cfg.Tick <= 0 {
		cfg.Tick = 10 * time.Second
	}
	if cfg.Jobs <= 0 {
		cfg.Jobs = 2
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 10 * time.Minute
	}
	if cfg.MaxDevices <= 0 || cfg.MaxDevices > model.MaxPushDevices {
		cfg.MaxDevices = model.MaxPushDevices
	}
	if ssh.Port == 0 {
		ssh = DefaultSSHOptions()
	}
	return &PushService{
		st: st, vlt: vlt, reg: reg, backup: backup, cfg: cfg, ssh: ssh,
		log: log, who: fmt.Sprintf("%s/%d", host, os.Getpid()),
	}
}

// SetAnnouncer attaches the notifier.
func (s *PushService) SetAnnouncer(a PushAnnouncer) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.announce = a
}

func (s *PushService) announcer() PushAnnouncer {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.announce
}

// Enabled reports whether this node will act on jobs.
func (s *PushService) Enabled() bool { return s.cfg.Enabled }

// FourEyes reports whether an approver must differ from the requester.
func (s *PushService) FourEyes() bool { return s.cfg.FourEyes }

// MaxDevices is this node's cap on one job's scope.
func (s *PushService) MaxDevices() int { return s.cfg.MaxDevices }

// Who identifies this collector in a job's claim. The API passes it when it creates or
// approves a job it is about to run itself, so that this node's own worker loop does
// not pick the same job up and run it concurrently.
func (s *PushService) Who() string { return s.who }

// Run is the worker loop.
func (s *PushService) Run(ctx context.Context) {
	s.log.Info("configuration push is on",
		"four_eyes", s.cfg.FourEyes,
		"max_devices", s.cfg.MaxDevices,
		"note", "this node will write to network devices")

	// A collector that died holding a job leaves devices that may be sitting with a
	// revert timer running. Say so at startup, loudly, because nothing else in the
	// product would mention it and the window is minutes.
	if armed, err := s.st.ArmedPushTasks(ctx, 0); err == nil && len(armed) > 0 {
		s.log.Warn("devices are holding an unconfirmed change",
			"count", len(armed),
			"meaning", "a revert timer is running and these devices will put their own configuration back",
			"fix", "open the job and look at the devices listed on it")
	}
	if n, err := s.st.ReleaseStalePushClaims(ctx, 3*s.cfg.Timeout); err != nil {
		s.log.Error("release stale push claims", "error", err)
	} else if n > 0 {
		s.log.Info("requeued push jobs left claimed by a previous run", "count", n)
	}

	ticker := time.NewTicker(s.cfg.Tick)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.cycle(ctx)
		}
	}
}

func (s *PushService) cycle(ctx context.Context) {
	jobs, err := s.st.ClaimPushJobs(ctx, s.cfg.Jobs, s.who)
	if err != nil {
		s.log.Error("claim push jobs", "error", err)
		return
	}
	var wg sync.WaitGroup
	for _, j := range jobs {
		wg.Add(1)
		go func(j model.PushJob) {
			defer wg.Done()
			switch j.State {
			case model.PushJobPlanning:
				s.plan(ctx, j)
			case model.PushJobApplying:
				s.apply(ctx, j)
			}
		}(j)
	}
	wg.Wait()
}

// --- Planning -------------------------------------------------------------------

// Plan reads every device in scope and works out what would be sent to each.
//
// Exported so the API can plan a job synchronously for a single device, which is how
// the UI shows a plan without making the operator wait for a tick.
func (s *PushService) Plan(ctx context.Context, j model.PushJob) { s.plan(ctx, j) }

// Apply sends an approved job.
//
// Exported for the same reason Plan is: the API starts it on the request that approved
// it, so an operator sees devices begin to move rather than waiting for the next tick.
// The claim in the database is what stops this and the worker loop running the same job
// twice.
func (s *PushService) Apply(ctx context.Context, j model.PushJob) { s.apply(ctx, j) }

func (s *PushService) plan(ctx context.Context, j model.PushJob) {
	tasks, err := s.st.ListPushTasks(ctx, j.TenantID, j.ID)
	if err != nil {
		s.fail(ctx, j, fmt.Sprintf("read the job's devices: %v", err))
		return
	}
	if len(tasks) == 0 {
		s.fail(ctx, j, "no device in this job's scope is one this build can write to")
		return
	}

	// The body a snippet will send, resolved once. A template deleted between the job
	// being made and planned is a refusal rather than an empty push: see PushJobBody.
	var body string
	if j.Kind == model.PushSnippet {
		if body, err = s.st.PushJobBody(ctx, j.TenantID, j.ID, s.vlt); err != nil {
			s.fail(ctx, j, SafeError(err))
			return
		}
		// What the job carries is the rendering a reader sees. The values are sealed, and
		// they are what is sent.
		if j.Variables, err = s.st.PushJobVariables(ctx, j.TenantID, j.ID, s.vlt); err != nil {
			s.fail(ctx, j, SafeError(err))
			return
		}
	}

	// The target, for a restore. Read once -- it is the same bytes for every device in
	// the job, and a restore of one stored version onto forty devices is a thing people
	// do with a golden configuration.
	var target string
	if j.Kind == model.PushRestore {
		if j.SourceVersionID == nil {
			s.fail(ctx, j, "this restore names no stored configuration")
			return
		}
		if target, err = s.st.ConfigBody(ctx, j.TenantID, *j.SourceVersionID, s.vlt); err != nil {
			if errors.Is(err, store.ErrNoConfigBody) {
				s.fail(ctx, j, model.NoteSealed)
				return
			}
			s.fail(ctx, j, SafeError(err))
			return
		}
	}

	worst := model.RiskSafe
	planned := 0
	for _, t := range tasks {
		risk := s.planOne(ctx, j, t, body, target)
		worst = worst.Worse(risk)
		if risk != model.RiskRefused {
			planned++
		}
	}

	if err := s.st.SetPushJobRisk(ctx, j.TenantID, j.ID, worst); err != nil {
		s.log.Error("record job risk", "job", j.ID, "error", err)
	}

	// A job every one of whose devices was refused or had nothing to do never becomes
	// "planned": there is nothing to approve, and presenting an empty job as awaiting
	// approval invites somebody to approve nothing and believe they changed something.
	counts, err := s.st.PushTaskStateCounts(ctx, j.ID)
	if err != nil {
		s.log.Error("tally planned tasks", "job", j.ID, "error", err)
	}
	if counts[model.PushTaskPlanned] == 0 {
		state := model.PushJobApplied
		reason := ""
		switch {
		case counts[model.PushTaskBlocked] > 0:
			state = model.PushJobFailed
			reason = "every device was blocked; see each for the reason"
		case counts[model.PushTaskNoChange] == 0:
			state = model.PushJobFailed
			reason = "nothing could be planned for any device in scope"
		}
		if err := s.st.FinishPushJob(ctx, j.TenantID, j.ID, state, reason); err != nil {
			s.log.Error("finish an empty job", "job", j.ID, "error", err)
		}
		s.notify(ctx, j.TenantID, j.ID)
		return
	}

	// SetPushJobState clears the claim on its way to "planned", which matters here:
	// this job may have been claimed by the API before it called Plan, and a job left
	// claimed would never be applied by a worker loop again.
	if err := s.st.SetPushJobState(ctx, j.TenantID, j.ID, model.PushJobPlanned, ""); err != nil {
		s.log.Error("mark a job planned", "job", j.ID, "error", err)
	}
	s.log.Info("configuration change planned",
		"job", j.ID, "name", j.Name, "kind", string(j.Kind),
		"devices", len(tasks), "to_send", counts[model.PushTaskPlanned],
		"already_correct", counts[model.PushTaskNoChange],
		"blocked", counts[model.PushTaskBlocked], "risk", string(worst))
}

// jobKeyScope is one job's masking scope: the same on every device in it, so a value reads
// the same across the job, and different from every other job.
func jobKeyScope(id int64) string { return fmt.Sprintf("push-job:%d", id) }

// planOne plans one device, recording whatever it decides -- including a refusal.
func (s *PushService) planOne(ctx context.Context, j model.PushJob, t model.PushTask,
	body, target string) model.PushRisk {

	block := func(reason string) model.PushRisk {
		if err := s.st.SavePushTaskPlan(ctx, t.ID, model.PushTaskBlocked, "", "none",
			store.StoredPlan{}, store.StoredPlan{}, reason); err != nil {
			s.log.Error("record a blocked task", "task", t.ID, "error", err)
		}
		return model.RiskRefused
	}

	d := s.reg.Get(t.Platform)
	if d == nil || !d.SupportsPush() {
		return block(model.NoteNoPush)
	}
	if j.Kind == model.PushRestore && d.RestoreStrategy() == drivers.RestoreNone {
		return block(model.NoteNoStrategy)
	}

	// Read the device. Not the stored version from last night: a plan is a statement
	// about what WOULD be sent to the device as it is, and the only way to make that
	// statement is to look.
	cur, baseHash, preID, err := s.readCurrent(ctx, j.TenantID, t.DeviceID, d)
	if err != nil {
		return block(fmt.Sprintf("%s: %s", model.NoteUnreadable, SafeError(err)))
	}

	dev, err := s.deviceContext(ctx, j.TenantID, t.DeviceID)
	if err != nil {
		return block(fmt.Sprintf("read the device record: %s", SafeError(err)))
	}

	key, err := s.st.RedactionKey(ctx, j.TenantID, s.vlt)
	if err != nil {
		return block(fmt.Sprintf("read the redaction key: %s", SafeError(err)))
	}
	red := NewRedactor(key, d.Config.Redact)
	if j.Kind != model.PushRestore {
		// Every line of a snippet's plan, and of the rollback estimated from it, is text
		// the caller chose. See CallerTextKey.
		red = NewCallerRedactor(key, jobKeyScope(j.ID), d.Config.Redact)
	}

	var p Plan
	if j.Kind == model.PushRestore {
		p, err = PlanRestore(target, d, dev, cur, red, j.Options)
	} else {
		resolved, serr := Substitute(body, dev, j.Variables)
		if serr != nil {
			return block(serr.Error())
		}
		p, err = PlanSnippet(resolved, d, dev, cur, red, j.Options)
	}
	switch {
	case errors.Is(err, ErrNothingToDo):
		if werr := s.st.SavePushTaskPlan(ctx, t.ID, model.PushTaskNoChange,
			strategyOf(j, d), confirmOf(d, j.Options), store.StoredPlan{},
			store.StoredPlan{}, "the device already holds what was asked for"); werr != nil {
			s.log.Error("record a no-change task", "task", t.ID, "error", werr)
		}
		return model.RiskSafe
	case err != nil:
		return block(SafeError(err))
	}
	p.Display.BaseHash = baseHash

	// Refused is refused. The plan is still STORED, with its refusals named, because an
	// operator whose template contains "reload in 5" needs to see which line was the
	// problem rather than be told the job cannot run.
	state := model.PushTaskPlanned
	reason := ""
	if p.Display.Risk == model.RiskRefused {
		state = model.PushTaskBlocked
		reason = "this plan contains commands this product will not send: " +
			strings.Join(p.Display.Refusals, "; ")
	}

	sealedPlan, err := s.sealPlan(p.Body)
	if err != nil {
		return block(fmt.Sprintf("seal the plan: %s", SafeError(err)))
	}
	sealedPlan.Display = p.Display
	sealedPlan.BaseHash = baseHash

	sealedBack, err := s.sealPlan(p.RollbackBody)
	if err != nil {
		return block(fmt.Sprintf("seal the rollback: %s", SafeError(err)))
	}
	sealedBack.Display = p.Rollback

	if err := s.st.SavePushTaskPlan(ctx, t.ID, state, p.Display.Strategy,
		confirmOf(d, j.Options), sealedPlan, sealedBack, reason); err != nil {
		s.log.Error("record a plan", "task", t.ID, "error", err)
		return model.RiskRefused
	}
	// The pre-capture made during planning is recorded now: it is the configuration the
	// plan was computed from, and if the job is applied within the window where the
	// device has not moved, it is also the configuration to roll back to.
	if preID > 0 {
		if err := s.st.FinishPushTask(ctx, store.PushTaskResult{
			TaskID: t.ID, State: state, PreVersionID: &preID,
			Verification: Unverified("not applied yet"), Reason: reason,
		}); err != nil {
			s.log.Error("record the pre-change configuration", "task", t.ID, "error", err)
		}
	}
	return p.Display.Risk
}

// readCurrent captures the device and returns its configuration in the comparable form,
// the stored hash, and the version it is held as.
//
// The hash returned is the STORED content hash -- taken over the normalised, redacted
// text -- and not the hash of what Prepare computes here, which is over the unredacted
// form. They are different numbers over different text, and the stored one is the only
// one that can be compared with a later capture.
func (s *PushService) readCurrent(ctx context.Context, tenantID, deviceID int64,
	d *drivers.Driver) (Prepared, string, int64, error) {

	outcome := s.backup.CaptureNow(ctx, tenantID, deviceID, model.TriggerManual)
	switch outcome {
	case model.BackupStored, model.BackupUnchanged:
	default:
		return Prepared{}, "", 0, fmt.Errorf("the configuration could not be captured (%s)", outcome)
	}

	hash, _, id, err := s.st.LatestConfigHash(ctx, deviceID, model.ConfigRunning)
	if err != nil {
		return Prepared{}, "", 0, err
	}
	if id == 0 {
		return Prepared{}, "", 0, errors.New("no configuration is stored for this device")
	}
	raw, err := s.st.ConfigBody(ctx, tenantID, id, s.vlt)
	if err != nil {
		return Prepared{}, "", 0, err
	}
	// Unredacted: the planner diffs raw against raw, so that a plan which has to resend
	// a line containing a credential resends the credential and not its fingerprint.
	cur, err := Prepare(raw, d, nil)
	if err != nil {
		return Prepared{}, "", 0, err
	}
	return cur, hash, id, nil
}

func (s *PushService) deviceContext(ctx context.Context, tenantID, deviceID int64) (DeviceContext, error) {
	f, err := s.st.PushDeviceFactsFor(ctx, tenantID, deviceID)
	if err != nil {
		return DeviceContext{}, err
	}
	return DeviceContext{
		DeviceID: f.DeviceID, Hostname: f.Hostname,
		Platform: f.Platform, MgmtIP: f.MgmtIP,
		Site: f.Site, Role: f.Role,
	}, nil
}

func (s *PushService) sealPlan(lines []model.PushPlanLine) (store.StoredPlan, error) {
	if len(lines) == 0 {
		return store.StoredPlan{}, nil
	}
	raw, err := json.Marshal(lines)
	if err != nil {
		return store.StoredPlan{}, err
	}
	blob, keyID, err := s.vlt.Seal(vault.Secret{Token: string(raw)})
	if err != nil {
		return store.StoredPlan{}, err
	}
	return store.StoredPlan{Sealed: blob, KeyID: keyID}, nil
}

func strategyOf(j model.PushJob, d *drivers.Driver) string {
	if j.Kind == model.PushRestore {
		return d.RestoreStrategy()
	}
	return "snippet"
}

func confirmOf(d *drivers.Driver, o model.PushOptions) string {
	if d.ConfirmSupported() && o.Confirm {
		return drivers.ConfirmNative
	}
	return drivers.ConfirmNone
}

// --- Applying -------------------------------------------------------------------

func (s *PushService) apply(ctx context.Context, j model.PushJob) {
	pending, err := s.st.PendingPushTasks(ctx, j.ID)
	if err != nil {
		s.fail(ctx, j, fmt.Sprintf("read the job's devices: %v", err))
		return
	}
	if len(pending) == 0 {
		s.settle(ctx, j)
		return
	}

	// A fresh read of the target for a restore: the job may have sat in "planned" for a
	// week, and the stored version it names could have been pruned in the meantime.
	var target string
	if j.Kind == model.PushRestore && j.SourceVersionID != nil {
		if target, err = s.st.ConfigBody(ctx, j.TenantID, *j.SourceVersionID, s.vlt); err != nil {
			s.fail(ctx, j, fmt.Sprintf("%s: %s", model.NoteSealed, SafeError(err)))
			return
		}
	}

	conc := j.Options.Concurrency
	if conc < 1 {
		conc = 1
	}
	if conc > model.MaxPushConcurrency {
		conc = model.MaxPushConcurrency
	}

	stopped := false
	for i := 0; i < len(pending) && !stopped; i += conc {
		if ctx.Err() != nil {
			return
		}
		// A cancellation lands in the database, not in this goroutine, so it is checked
		// between batches rather than waited on.
		if cur, err := s.st.GetPushJob(ctx, j.TenantID, j.ID); err == nil &&
			cur.State == model.PushJobCancelled {
			s.settle(ctx, j)
			return
		}

		end := i + conc
		if end > len(pending) {
			end = len(pending)
		}
		batch := pending[i:end]

		results := make([]model.PushTaskState, len(batch))
		var wg sync.WaitGroup
		for k := range batch {
			wg.Add(1)
			go func(k int) {
				defer wg.Done()
				results[k] = s.applyOne(ctx, j, batch[k], target)
			}(k)
		}
		wg.Wait()

		for _, st := range results {
			if j.Options.StopOnError && !st.Succeeded() && st != model.PushTaskBlocked {
				stopped = true
			}
		}
		if stopped {
			break
		}

		// The canary pause. Counted from the database rather than from this loop, so
		// that a job resumed after a restart counts what has actually been applied
		// rather than what this process has seen.
		if j.Options.Canary > 0 && end < len(pending) {
			done, err := s.st.CountAppliedPushTasks(ctx, j.ID)
			if err == nil && done >= j.Options.Canary {
				if err := s.st.SetPushJobState(ctx, j.TenantID, j.ID, model.PushJobPaused, ""); err != nil {
					s.log.Error("pause a job", "job", j.ID, "error", err)
				}
				s.log.Info("configuration change paused after its canary devices",
					"job", j.ID, "applied", done, "remaining", len(pending)-end)
				s.notify(ctx, j.TenantID, j.ID)
				return
			}
		}
	}

	if stopped {
		n, err := s.st.SkipRemainingPushTasks(ctx, j.ID,
			"the job stopped at an earlier device that failed")
		if err != nil {
			s.log.Error("skip the rest of a job", "job", j.ID, "error", err)
		} else if n > 0 {
			s.log.Warn("configuration change stopped early",
				"job", j.ID, "not_attempted", n,
				"why", "a device failed and this job was set to stop on the first failure")
		}
	}
	s.settle(ctx, j)
}

// applyOne is one device, end to end.
func (s *PushService) applyOne(ctx context.Context, j model.PushJob, t model.PushTask,
	target string) model.PushTaskState {

	ctx, cancel := context.WithTimeout(ctx, s.cfg.Timeout)
	defer cancel()

	finish := func(r store.PushTaskResult) model.PushTaskState {
		r.TaskID = t.ID
		if err := s.st.FinishPushTask(ctx, r); err != nil {
			s.log.Error("record a push result", "task", t.ID, "error", err)
		}
		return r.State
	}

	d := s.reg.Get(t.Platform)
	if d == nil || !d.SupportsPush() {
		return finish(store.PushTaskResult{
			State: model.PushTaskBlocked, Reason: model.NoteNoPush,
			Verification: Unverified("nothing was sent"),
		})
	}

	if err := s.st.StartPushTask(ctx, t.ID); err != nil {
		s.log.Error("start a push task", "task", t.ID, "error", err)
	}

	// 1 and 2: read the device, and refuse if it has moved since the plan was made.
	cur, hash, preID, err := s.readCurrent(ctx, j.TenantID, t.DeviceID, d)
	if err != nil {
		return finish(store.PushTaskResult{
			State: model.PushTaskFailed,
			Error: fmt.Sprintf("%s: %s", model.NoteUnreadable, SafeError(err)),
			Verification: Unverified(
				"nothing was sent, because a device whose configuration cannot be read cannot be rolled back"),
		})
	}
	if t.Plan.BaseHash != "" && hash != t.Plan.BaseHash {
		// A hash is of the masked text, so it moves when the masking rules improve and
		// the device has not changed at all. The stored task is moved with it; this copy
		// of the task may be older than that.
		if now, herr := s.st.PushTaskBaseHash(ctx, t.ID); herr == nil {
			t.Plan.BaseHash = now
		}
	}
	if t.Plan.BaseHash != "" && hash != t.Plan.BaseHash {
		return finish(store.PushTaskResult{
			State: model.PushTaskStale, PreVersionID: &preID,
			Reason: "the device's configuration changed after this plan was made",
			Verification: Unverified(
				"nothing was sent: the plan describes a configuration the device no longer has"),
		})
	}

	lines, err := s.st.PushTaskPlanBody(ctx, t.ID, s.vlt)
	if err != nil {
		return finish(store.PushTaskResult{
			State: model.PushTaskBlocked, PreVersionID: &preID,
			Reason:       model.NoteSealed,
			Error:        SafeError(err),
			Verification: Unverified("nothing was sent"),
		})
	}

	intent := Plan{Body: lines, Display: t.Plan}
	if t.Plan.Strategy == drivers.RestoreReplace {
		if target == "" {
			return finish(store.PushTaskResult{
				State: model.PushTaskBlocked, PreVersionID: &preID,
				Reason: model.NoteSealed, Verification: Unverified("nothing was sent"),
			})
		}
		prepared, perr := Prepare(target, d, nil)
		if perr != nil {
			return finish(store.PushTaskResult{
				State: model.PushTaskBlocked, PreVersionID: &preID,
				Error: SafeError(perr), Verification: Unverified("nothing was sent"),
			})
		}
		intent.Payload = prepared.Raw
	}

	// Everything recorded from here on is masked with these. Made before anything is
	// sent, because a change whose record cannot be made safe to read is not started: the
	// alternative is to change the device and then have to choose between keeping a
	// transcript with credentials in it and keeping none.
	red, callerRed, scrub, err := s.maskers(ctx, j, d, intent)
	if err != nil {
		return finish(store.PushTaskResult{
			State: model.PushTaskBlocked, PreVersionID: &preID,
			Error:        "read the redaction key: " + SafeError(err),
			Verification: Unverified("nothing was sent"),
		})
	}

	// 3: one session, which arms the timer and sends the body.
	sess, sec, err := s.dial(ctx, j.TenantID, t.DeviceID)
	if err != nil {
		return finish(store.PushTaskResult{
			State: model.PushTaskFailed, PreVersionID: &preID,
			Error:        SafeError(err),
			Verification: Unverified("nothing was sent: the device could not be reached"),
		})
	}
	defer sec.Zero()

	ap, err := NewApplier(sess, d, SessionName(j.ID, t.ID), j.Options, scrub)
	if err != nil {
		sess.Close()
		return finish(store.PushTaskResult{
			State: model.PushTaskFailed, PreVersionID: &preID,
			Error: SafeError(err), Verification: Unverified("nothing was sent"),
		})
	}
	for _, c := range d.Config.Setup {
		sess.RunSetup(ctx, c)
	}
	if err := sess.Enable(ctx, sec.EnablePassword); err != nil {
		res := ap.Result()
		sess.Close()
		return finish(store.PushTaskResult{
			State: model.PushTaskFailed, PreVersionID: &preID,
			Error: sess.Err(err), Transcript: res.Transcript,
			Verification: Unverified("nothing was sent: the device refused privileged mode"),
		})
	}

	applyErr := ap.Apply(ctx, intent)
	res := ap.Result()
	var armedAt *time.Time
	if res.Armed {
		now := time.Now()
		armedAt = &now
	}

	// 4: disconnect, deliberately. Everything after this is asked over a connection
	// made AFTER the change, which is the only question worth asking.
	sess.Close()

	if applyErr != nil {
		state := model.PushTaskFailed
		what := "the device refused a command"
		if !errors.Is(applyErr, ErrCommandRefused) {
			what = "the session with the device failed"
		}
		note := what + " and nothing further was sent"
		if res.Dirty {
			note = what + " partway through, and on this platform " +
				"every line accepted before it is already live: this device is holding " +
				"part of a change nobody approved"
		}
		if res.Armed {
			// The timer is the remedy and it is already running. Left to expire rather
			// than aborted, because an abort over a connection the change may just have
			// broken is a promise the product cannot keep.
			state = model.PushTaskReverted
			note = what + "; the revert timer was left to expire, " +
				"so the device puts its own configuration back"
		}
		return finish(store.PushTaskResult{
			State: state, PreVersionID: &preID, ArmedAt: armedAt,
			Error: SafeError(applyErr), Transcript: res.Transcript,
			Verification: Unverified(note),
		})
	}

	if !j.Options.Verify {
		// Recorded as unverified, never as applied. An unverified push is a claim, and
		// six months from now somebody will want to know which of the two this was.
		return finish(store.PushTaskResult{
			State: model.PushTaskUnverified, PreVersionID: &preID, ArmedAt: armedAt,
			Transcript:   res.Transcript,
			Verification: Unverified("verification was turned off for this job"),
		})
	}

	// 5: a NEW connection, and the capture over it.
	postCur, _, postID, err := s.readCurrent(ctx, j.TenantID, t.DeviceID, d)
	if err != nil {
		state := model.PushTaskUnverified
		note := "the change was sent and the device could not then be read: what state " +
			"it is in is unknown, and this device needs a person"
		if res.Armed {
			state = model.PushTaskReverted
			note = "the change was sent and the device could not then be reached. The " +
				"revert timer was left to expire, so the device is putting its own " +
				"configuration back without anybody having to reach it."
			s.log.Warn("a device became unreachable after a change and is reverting itself",
				"job", j.ID, "device", t.Hostname,
				"minutes", j.Options.ConfirmMinutes)
		} else {
			s.log.Error("a device became unreachable after a change and cannot undo it",
				"job", j.ID, "device", t.Hostname,
				"meaning", "this platform has no revert timer",
				"fix", "the rollback for this device is stored on the task")
		}
		return finish(store.PushTaskResult{
			State: state, PreVersionID: &preID, ArmedAt: armedAt,
			Error: SafeError(err), Transcript: res.Transcript,
			Verification: Unverified(note),
		})
	}

	// 6: compare what the device holds with what was intended.
	var want []string
	if t.Plan.Strategy == drivers.RestoreReplace || t.Plan.Strategy == drivers.RestoreDiff {
		if prepared, perr := Prepare(target, d, nil); perr == nil {
			want = prepared.Lines
		}
	}
	ver := Verify(intent, want, cur.Lines, postCur, d)

	// The residual is masked before it is stored, and this is not a formality.
	//
	// Verify compares the intent against the configuration read back, so a residual
	// line is literally a command that was meant to be on the device and is not -- and
	// when the change set a community, a key or a password, that line is the credential
	// in clear. It is served to every reader of the job, so storing it raw would publish
	// through the verification card exactly what the plan, the transcript and the stored
	// configuration all go to some trouble to mask. Found by the harness, which greps
	// every response for the credential it pushed.
	//
	// A snippet's residual is masked as its plan was, for both reasons: the same command
	// reads the same on both cards, and the text is still the caller's.
	if len(ver.Residual) > 0 {
		masker := red
		if j.Kind != model.PushRestore {
			masker = callerRed
		}
		ver.Residual = redactLines(ver.Residual, masker, d.Config.Push.Negate)
	}

	// The exact rollback: the configuration before the change against the one after it.
	// Both are facts now, so the commands between them are a fact too -- a far stronger
	// artifact than the estimate made at planning time, and it costs one diff.
	var back *store.StoredPlan
	if backLines, moved, berr := diffPlan(postCur.Lines, cur.Lines, d); berr == nil && len(backLines) > 0 {
		if sealed, serr := s.sealPlan(backLines); serr == nil {
			disp := model.PushPlan{Strategy: t.Plan.Strategy,
				Lines: redactLines(backLines, red, d.Config.Push.Negate)}
			for _, l := range backLines {
				switch l.Op {
				case model.PlanAdd:
					disp.Adds++
				case model.PlanRemove:
					disp.Removes++
				}
			}
			disp.Risk, disp.Refusals = ClassifyPlan(disp.Lines)
			disp.Notes = []string{model.NoteExact}
			if moved {
				disp.Notes = []string{model.NoteDerived}
			}
			sealed.Display = disp
			back = &sealed
		}
	}

	// A configuration that does not say either way is no reason to put a change back.
	if ver.Checked && !ver.Matches {
		state := model.PushTaskDrifted
		if res.Armed {
			state = model.PushTaskReverted
			s.log.Warn("a change did not produce the intended configuration and is being reverted",
				"job", j.ID, "device", t.Hostname,
				"missing", ver.ResidualAdds, "unintended", ver.ResidualRemoves)
		}
		return finish(store.PushTaskResult{
			State: state, PreVersionID: &preID, PostVersionID: &postID,
			ArmedAt: armedAt, Transcript: res.Transcript, Verification: ver,
			Rollback: back,
			Reason:   "the configuration read back is not what was intended",
		})
	}

	// 7 and 8: confirm, then save, over a connection that has just proved the device is
	// reachable and in the intended state.
	confirmedAt, confErr := s.confirmAndSave(ctx, j, t, d, scrub, &res)
	if confErr != nil {
		// The change is good and the confirmation is not. On a platform with a timer
		// this is the worst outcome in the subsystem: a correct change is about to be
		// undone, and the product cannot stop it. Said plainly rather than buried.
		state := model.PushTaskApplied
		reason := "the change verified but could not be saved"
		if res.Armed {
			state = model.PushTaskReverted
			reason = "the change verified, but the revert timer could not be confirmed, " +
				"so the device will put its own configuration back"
			s.log.Error("a verified change could not be confirmed and will revert",
				"job", j.ID, "device", t.Hostname, "error", SafeError(confErr))
		}
		return finish(store.PushTaskResult{
			State: state, PreVersionID: &preID, PostVersionID: &postID,
			ArmedAt: armedAt, Transcript: res.Transcript, Verification: ver,
			Rollback: back, Error: SafeError(confErr), Reason: reason,
		})
	}

	return finish(store.PushTaskResult{
		State: model.PushTaskApplied, PreVersionID: &preID, PostVersionID: &postID,
		ArmedAt: armedAt, ConfirmedAt: confirmedAt,
		Transcript: res.Transcript, Verification: ver, Rollback: back,
	})
}

// maskers builds what masks the record of applying a plan: the redactor for text read off
// the device, the one for text the caller chose, and the scrubber for the transcript.
func (s *PushService) maskers(ctx context.Context, j model.PushJob, d *drivers.Driver,
	intent Plan) (device, caller *Redactor, scrub *scrubber, err error) {

	key, err := s.st.RedactionKey(ctx, j.TenantID, s.vlt)
	if err != nil {
		return nil, nil, nil, err
	}
	device = NewRedactor(key, d.Config.Redact)
	caller = NewCallerRedactor(key, jobKeyScope(j.ID), d.Config.Redact)
	red := caller
	if j.Kind == model.PushRestore {
		red = device
	}
	shown, values := redactPlanLines(intent.Body, red, d.Config.Push.Negate)
	if intent.Payload != "" {
		// A whole-configuration load sends the configuration and not the plan, and a
		// device may echo any of it.
		_, more := red.RedactSecrets(strings.Split(intent.Payload, "\n"))
		values = append(values, more...)
	}
	scrub, err = newScrubber(intent.Body, shown, values, d.Config.Redact)
	return device, caller, scrub, err
}

// confirmAndSave opens the last session: confirm the revert timer, then save.
func (s *PushService) confirmAndSave(ctx context.Context, j model.PushJob, t model.PushTask,
	d *drivers.Driver, scrub *scrubber, res *ApplyResult) (*time.Time, error) {

	needConfirm := res.Armed
	needSave := d.NeedsSave() && j.Options.Save
	if !needConfirm && !needSave {
		return nil, nil
	}
	// Bounded by a fraction of the revert timer: verification that overruns the timer
	// is worse than useless, because the device reverts underneath it and the product
	// reports a difference it caused itself.
	if needConfirm {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, confirmWindow(j.Options.ConfirmMinutes))
		defer cancel()
	}

	sess, sec, err := s.dial(ctx, j.TenantID, t.DeviceID)
	if err != nil {
		return nil, err
	}
	defer sec.Zero()
	defer sess.Close()

	ap, err := NewApplier(sess, d, SessionName(j.ID, t.ID), j.Options, scrub)
	if err != nil {
		return nil, err
	}
	for _, c := range d.Config.Setup {
		sess.RunSetup(ctx, c)
	}
	if err := sess.Enable(ctx, sec.EnablePassword); err != nil {
		return nil, fmt.Errorf("privileged mode: %s", sess.Err(err))
	}

	var confirmedAt *time.Time
	if needConfirm {
		// A platform that stages its changes needs configuration mode again to confirm
		// one: on Junos the confirming command IS "commit", and a commit outside
		// configuration mode is not a command.
		if d.Config.Push.Commit != "" {
			for _, c := range d.Config.Push.Enter {
				if err := ap.send(ctx, c); err != nil {
					res.Transcript += ap.Result().Transcript
					return nil, err
				}
			}
		}
		if err := ap.Confirm(ctx); err != nil {
			res.Transcript += ap.Result().Transcript
			return nil, err
		}
		for _, c := range d.Config.Push.Exit {
			if d.Config.Push.Commit != "" {
				ap.record(c, ap.runQuiet(ctx, c))
			}
		}
		now := time.Now()
		confirmedAt = &now
		res.Armed = false
	}

	if needSave {
		if err := ap.Save(ctx); err != nil {
			res.Transcript += ap.Result().Transcript
			return confirmedAt, err
		}
	}
	res.Transcript += ap.Result().Transcript
	return confirmedAt, nil
}

// dial opens a session to a device using its stored SSH credential.
func (s *PushService) dial(ctx context.Context, tenantID, deviceID int64) (*Session, vault.Secret, error) {
	t, err := s.st.ConfigTargetFor(ctx, tenantID, deviceID)
	if err != nil {
		return nil, vault.Secret{}, err
	}
	if t.CredentialID == nil {
		return nil, vault.Secret{}, ErrNoCredential
	}
	sealed, err := s.st.GetSealedCredential(ctx, tenantID, *t.CredentialID)
	if err != nil {
		return nil, vault.Secret{}, fmt.Errorf("read credential: %w", err)
	}
	if sealed.Kind != "ssh" {
		return nil, vault.Secret{}, fmt.Errorf(
			"the credential attached to this device is %q, and a configuration change needs an ssh credential",
			sealed.Kind)
	}
	sec, err := s.vlt.Open(sealed.SecretEnc)
	if err != nil {
		return nil, vault.Secret{}, fmt.Errorf("open credential: %w", err)
	}
	dialCtx, cancel := context.WithTimeout(ctx, s.ssh.ConnectTimeout+10*time.Second)
	defer cancel()
	sess, err := Dial(dialCtx, t.MgmtIP, sealed.Username, sec, deviceID, storeKeys{s.st}, s.ssh)
	if err != nil {
		sec.Zero()
		return nil, vault.Secret{}, err
	}
	return sess, sec, nil
}

// --- Finishing ------------------------------------------------------------------

// settle decides what a finished job is called, from what its devices actually did.
func (s *PushService) settle(ctx context.Context, j model.PushJob) {
	counts, err := s.st.PushTaskStateCounts(ctx, j.ID)
	if err != nil {
		s.log.Error("tally a finished job", "job", j.ID, "error", err)
		return
	}
	changed, failed, succeeded := 0, 0, 0
	for st, n := range counts {
		if st.Changed() {
			changed += n
		}
		if st.Succeeded() {
			succeeded += n
		}
		switch st {
		case model.PushTaskFailed, model.PushTaskStale, model.PushTaskDrifted,
			model.PushTaskUnverified, model.PushTaskReverted:
			failed += n
		}
	}

	// The naming matters more than it looks. "Partial" is reserved for the case that
	// needs a person: the estate is now in two states. A job where everything either
	// worked or was already correct is applied, even if some devices were blocked
	// before anything was sent -- a device nothing was sent to has not been left
	// half-changed.
	var state model.PushJobState
	switch {
	case failed > 0 && changed > 0:
		state = model.PushJobPartial
	case failed > 0:
		state = model.PushJobFailed
	case succeeded > 0:
		state = model.PushJobApplied
	case counts[model.PushTaskCancelled] > 0:
		state = model.PushJobCancelled
	default:
		state = model.PushJobFailed
	}

	if err := s.st.FinishPushJob(ctx, j.TenantID, j.ID, state, ""); err != nil {
		s.log.Error("finish a job", "job", j.ID, "error", err)
	}
	s.log.Info("configuration change finished",
		"job", j.ID, "name", j.Name, "state", string(state),
		"changed", changed, "already_correct", counts[model.PushTaskNoChange],
		"failed", failed, "blocked", counts[model.PushTaskBlocked],
		"skipped", counts[model.PushTaskSkipped])
	s.notify(ctx, j.TenantID, j.ID)
}

func (s *PushService) fail(ctx context.Context, j model.PushJob, reason string) {
	if err := s.st.SetPushJobState(ctx, j.TenantID, j.ID, model.PushJobFailed, reason); err != nil {
		s.log.Error("mark a job failed", "job", j.ID, "error", err)
	}
	s.log.Warn("configuration change could not be planned",
		"job", j.ID, "name", j.Name, "reason", reason)
	s.notify(ctx, j.TenantID, j.ID)
}

// notify hands a finished job to the announcer.
//
// Read back from the database rather than passed through, so the announcement carries
// the counts as they were finally written rather than as this goroutine remembers them.
func (s *PushService) notify(ctx context.Context, tenantID, jobID int64) {
	a := s.announcer()
	if a == nil {
		return
	}
	job, err := s.st.GetPushJob(ctx, tenantID, jobID)
	if err != nil {
		s.log.Error("read a job to announce it", "job", jobID, "error", err)
		return
	}
	tasks, err := s.st.ListPushTasks(ctx, tenantID, jobID)
	if err != nil {
		s.log.Error("read a job's devices to announce it", "job", jobID, "error", err)
		return
	}
	// Worst first: a notification about forty devices is read for the ones that went
	// wrong, and an operator should not have to scroll to find them.
	sort.SliceStable(tasks, func(i, k int) bool {
		return taskRank(tasks[i].State) < taskRank(tasks[k].State)
	})
	if s.cfg.AnnounceChannel == "" {
		return
	}
	channelID, err := s.st.ChannelIDByName(ctx, tenantID, s.cfg.AnnounceChannel)
	if err != nil {
		// Said once per job rather than suppressed: a product that silently fails to
		// announce changes is worse than one that does not announce them at all,
		// because the team has been told it will hear about them.
		s.log.Error("the channel configured for change announcements could not be found",
			"channel", s.cfg.AnnounceChannel, "job", jobID, "error", err)
		return
	}
	if err := a.AnnouncePush(ctx, channelID, job, tasks); err != nil {
		s.log.Error("announce a configuration change", "job", jobID, "error", err)
	}
}

func taskRank(s model.PushTaskState) int {
	switch s {
	case model.PushTaskUnverified:
		return 0 // nobody knows what state this device is in: read this one first
	case model.PushTaskDrifted:
		return 1
	case model.PushTaskFailed:
		return 2
	case model.PushTaskReverted:
		return 3
	case model.PushTaskStale:
		return 4
	case model.PushTaskBlocked:
		return 5
	case model.PushTaskSkipped, model.PushTaskCancelled:
		return 6
	case model.PushTaskApplied:
		return 7
	default:
		return 8
	}
}
