package devconf

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"os"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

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

// PushRules are what a server that applies changes holds them to. It tells them to the others,
// because a change can be approved on any of them.
type PushRules struct {
	FourEyes   bool `json:"four_eyes"`
	MaxDevices int  `json:"max_devices"`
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
	busy     map[int64]bool // jobs being worked on, whether by the loop or for the API
	stopping bool

	// patience is how long a database that does not answer is asked again, and again is how
	// long to wait in between.
	patience, again time.Duration
}

// NewPush builds the service.
func NewPush(st *store.Store, vlt *vault.Vault, reg *drivers.Registry, backup *Service,
	cfg PushConfig, ssh SSHOptions, log *slog.Logger) *PushService {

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
		log: log, who: thisProcess(), busy: map[int64]bool{},
		patience: cfg.Timeout / 2, again: 2 * time.Second,
	}
}

// thisProcess names a worker that has not been told which server it belongs to.
func thisProcess() string {
	host, _ := os.Hostname()
	if host == "" {
		host = "collector"
	}
	return fmt.Sprintf("%s/%d", host, os.Getpid())
}

// SetNode has the service claim work as this server. Called before it is started.
func (s *PushService) SetNode(id string) { s.who = id }

// SetNode has the service claim work as this server. Called before it is started.
func (s *Service) SetNode(id string) { s.who = id }

// Stop has the service begin no further device, and waits until those it is changing are
// done or ctx is. A device abandoned in the middle of a change is the one thing a restart
// must not leave behind.
func (s *PushService) Stop(ctx context.Context) {
	s.mu.Lock()
	s.stopping = true
	n := len(s.busy)
	s.mu.Unlock()
	if n > 0 {
		s.log.Info("finishing the devices that are being changed before stopping", "jobs", n)
	}
	for {
		s.mu.Lock()
		n = len(s.busy)
		s.mu.Unlock()
		if n == 0 {
			return
		}
		select {
		case <-ctx.Done():
			s.log.Error("stopping in the middle of a configuration change", "jobs", n,
				"meaning", "nobody can say what state the devices that were being changed are in")
			return
		case <-time.After(100 * time.Millisecond):
		}
	}
}

func (s *PushService) isStopping() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stopping
}

// turn waits until nobody else in this process works on a job, and marks it as being worked on.
// It returns false once the service is stopping.
//
// The claim in the database tells servers apart, and not two goroutines of one server. There can
// be two for a moment: a request that was held up on its way from claiming a job to working on it
// finds that the loop has given the claim up as left over and taken the job itself. Whoever
// comes second finds out from the database what is left to do.
func (s *PushService) turn(id int64) (done func(), ok bool) {
	for {
		s.mu.Lock()
		if s.stopping {
			s.mu.Unlock()
			return nil, false
		}
		if !s.busy[id] {
			s.busy[id] = true
			s.mu.Unlock()
			return func() {
				s.mu.Lock()
				defer s.mu.Unlock()
				delete(s.busy, id)
			}, true
		}
		s.mu.Unlock()
		time.Sleep(50 * time.Millisecond)
	}
}

// insist repeats a question to the database for as long as it does not answer: for a
// failover, that is, and not for ever. It gives up when the service is stopping, unless
// what is to be recorded has already happened to a device.
func (s *PushService) insist(ctx context.Context, happened bool, ask func(context.Context) error) error {
	until := time.Now().Add(s.patience)
	for {
		c, cancel := context.WithTimeout(ctx, 30*time.Second)
		err := ask(c)
		cancel()
		if err == nil || !store.Broken(err) ||
			ctx.Err() != nil || time.Now().After(until) || !happened && s.isStopping() {
			return err
		}
		s.log.Warn("the database does not answer in the middle of a configuration change; trying again", "error", err)
		select {
		case <-ctx.Done():
		case <-time.After(s.again):
		}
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

// Run is the worker loop. Where configuration push is switched off it takes up nothing, and
// only gives back what this server was asked to plan and could not finish.
func (s *PushService) Run(ctx context.Context) {
	if s.cfg.Enabled {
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
	if s.isStopping() {
		return
	}
	s.mu.Lock()
	busy := slices.AppendSeq([]int64{}, maps.Keys(s.busy))
	s.mu.Unlock()
	if n, err := s.st.ReleaseOwnPushClaims(ctx, s.who, busy); err != nil {
		s.log.Error("release leftover push claims", "error", err)
	} else if n > 0 {
		s.log.Warn("push jobs that were left unfinished can be taken up again", "count", n)
	}
	if !s.cfg.Enabled {
		return
	}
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
			case model.PushJobApplying, model.PushJobCancelled:
				// One that was cancelled after it had begun has nothing left to send, and
				// what became of it is still to be written down.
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
	done, ok := s.turn(j.ID)
	if !ok {
		return // another server plans it
	}
	defer done()
	ctx = store.WithPlanning(ctx, j.ID, s.who)
	// A plan that is broken off because the database is away is not a plan that failed: the
	// claim is given up in the next round, and the job planned from the start.
	var tasks []model.PushTask
	if err := s.insist(ctx, false, func(c context.Context) (err error) {
		tasks, err = s.st.ListPushTasks(c, j.TenantID, j.ID)
		return err
	}); err != nil {
		s.unread(ctx, j, "the job's devices", err)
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
		if err := s.insist(ctx, false, func(c context.Context) (err error) {
			if body, err = s.st.PushJobBody(c, j.TenantID, j.ID, s.vlt); err != nil {
				return err
			}
			// What the job carries is the rendering a reader sees. The values are sealed, and
			// they are what is sent.
			j.Variables, err = s.st.PushJobVariables(c, j.TenantID, j.ID, s.vlt)
			return err
		}); err != nil {
			s.unread(ctx, j, "what the job sends", err)
			return
		}
	}

	// The target, for a restore. Read once -- it is the same bytes for every device in
	// the job, and a restore of one stored version onto forty devices is a thing people
	// do with a golden configuration.
	var target string
	if j.Kind == model.PushRestore {
		var err error
		if target, err = s.target(ctx, j); err != nil {
			s.unread(ctx, j, "the configuration to restore", err)
			return
		}
	}

	worst := model.RiskSafe
	for _, t := range tasks {
		if s.isStopping() {
			// Reading a hundred devices takes longer than anybody waits for a server to
			// stop. Another one starts over, if there is one that does this.
			if !s.cfg.Enabled {
				s.fail(ctx, j, "the server was stopped while it was planning this; ask for the change again")
			}
			return
		}
		var state model.PushJobState
		var mine bool
		if err := s.insist(ctx, false, func(c context.Context) (err error) {
			state, mine, err = s.st.PushJobStanding(c, j.ID, s.who)
			return err
		}); err != nil {
			s.unread(ctx, j, "whether a job is still to be planned", err)
			return
		}
		if !mine || state != model.PushJobPlanning {
			s.log.Info("a job is no longer this server's to plan", "job", j.ID, "state", string(state))
			return
		}
		risk, err := s.planOne(ctx, j, t, body, target)
		if err != nil {
			// Not on to the next one: this device would be left out of the change without a word.
			s.unread(ctx, j, "or record the plan for "+t.Hostname, err)
			return
		}
		worst = worst.Worse(risk)
	}

	if err := s.insist(ctx, false, func(c context.Context) error {
		return s.st.SetPushJobRisk(c, j.TenantID, j.ID, worst)
	}); err != nil {
		s.unread(ctx, j, "or record the risk of a job", err)
		return // nobody may approve it without knowing that
	}

	// A job every one of whose devices was refused or had nothing to do never becomes
	// "planned": there is nothing to approve, and presenting an empty job as awaiting
	// approval invites somebody to approve nothing and believe they changed something.
	var counts map[model.PushTaskState]int
	if err := s.insist(ctx, false, func(c context.Context) (err error) {
		counts, err = s.st.PushTaskStateCounts(c, j.ID)
		return err
	}); err != nil {
		s.unread(ctx, j, "what was planned", err)
		return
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
		if err := s.insist(ctx, false, func(c context.Context) error {
			return s.st.FinishPushJob(c, j.TenantID, j.ID, state, reason)
		}); err != nil {
			s.log.Error("finish an empty job", "job", j.ID, "error", err)
			return
		}
		s.notify(ctx, j.TenantID, j.ID)
		return
	}

	// SetPushJobState clears the claim on its way to "planned", which matters here:
	// this job may have been claimed by the API before it called Plan, and a job left
	// claimed would never be applied by a worker loop again.
	if err := s.insist(ctx, false, func(c context.Context) error {
		return s.st.SetPushJobState(c, j.TenantID, j.ID, model.PushJobPlanned, "")
	}); err != nil {
		s.log.Error("mark a job planned", "job", j.ID, "error", err)
		return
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

// target reads what a restore restores.
func (s *PushService) target(ctx context.Context, j model.PushJob) (body string, err error) {
	if j.SourceVersionID == nil {
		return "", errSourceGone
	}
	err = s.insist(ctx, false, func(c context.Context) (err error) {
		body, err = s.st.ConfigBody(c, j.TenantID, *j.SourceVersionID, s.vlt)
		return err
	})
	return body, err
}

// errSourceGone is a job whose template or stored configuration is no longer there.
var errSourceGone = store.Refusal("what this change was made from is no longer stored; choose it again and ask for the change again")

// cannot says why a job can never go on, given an error from reading what it needs. It returns
// "" for one that says nothing about the job, because the database was away.
func cannot(err error) string {
	switch {
	case errors.Is(err, pgx.ErrNoRows), errors.Is(err, errSourceGone):
		return errSourceGone.Error()
	case errors.Is(err, store.ErrNoConfigBody):
		return SafeError(err)
	case store.Broken(err), errors.Is(err, store.ErrPushClaimLost):
		return ""
	}
	return SafeError(err)
}

// unread deals with a job that cannot be planned, or not now. One that the database will not
// have is ended, or it would be planned again and again for ever.
func (s *PushService) unread(ctx context.Context, j model.PushJob, what string, err error) {
	if why := cannot(err); why != "" {
		s.fail(ctx, j, why)
		return
	}
	s.log.Error("cannot read "+what+"; it is planned again later", "job", j.ID, "error", err)
}

// planOne plans one device, recording whatever it decides -- including a refusal. It returns
// how risky what would be sent is, and an error if the decision could not be recorded.
func (s *PushService) planOne(ctx context.Context, j model.PushJob, t model.PushTask,
	body, target string) (model.PushRisk, error) {

	save := func(ask func(context.Context) error) error { return s.insist(ctx, false, ask) }
	// A device that is left out adds nothing to the risk of the job. It is not a reason to
	// refuse the others either.
	block := func(reason string) (model.PushRisk, error) {
		return model.RiskSafe, save(func(c context.Context) error {
			return s.st.SavePushTaskPlan(c, t.ID, model.PushTaskBlocked, "", "none",
				store.StoredPlan{}, store.StoredPlan{}, reason)
		})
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
		return model.RiskSafe, save(func(c context.Context) error {
			return s.st.SavePushTaskPlan(c, t.ID, model.PushTaskNoChange,
				strategyOf(j, d), confirmOf(d, j.Options), store.StoredPlan{},
				store.StoredPlan{}, "the device already holds what was asked for")
		})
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

	if err := save(func(c context.Context) error {
		return s.st.SavePushTaskPlan(c, t.ID, state, p.Display.Strategy,
			confirmOf(d, j.Options), sealedPlan, sealedBack, reason)
	}); err != nil {
		return model.RiskSafe, err
	}
	// The pre-capture made during planning is recorded now: it is the configuration the
	// plan was computed from, and if the job is applied within the window where the
	// device has not moved, it is also the configuration to roll back to.
	if preID > 0 {
		if err := save(func(c context.Context) error {
			return s.st.FinishPushTask(c, store.PushTaskResult{
				TaskID: t.ID, State: state, PreVersionID: &preID,
				Verification: Unverified("not applied yet"), Reason: reason,
			})
		}); err != nil {
			return model.RiskSafe, err
		}
	}
	return p.Display.Risk, nil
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
	done, ok := s.turn(j.ID)
	if !ok {
		return // another server applies it
	}
	defer done()
	// A device that has been started on is finished, whoever is waiting for this server to stop.
	ctx = context.WithoutCancel(ctx)

	// Nothing before the first device is a reason to end the job, unless it can never go on. If
	// the database is away, the claim is given up in a later round and the job taken up again.
	later := func(what string, err error) {
		if errors.Is(err, store.ErrPushClaimLost) {
			s.log.Info("a job is not this server's to apply, or no longer", "job", j.ID)
			return
		}
		s.log.Error(what+"; the job is taken up again later", "job", j.ID, "error", err)
	}

	// This job is this server's and it has not begun, so what is marked as begun was begun by
	// a server that is gone.
	var orphans int64
	if err := s.insist(ctx, false, func(c context.Context) (err error) {
		orphans, err = s.st.AbandonedPushTasks(c, j.ID, s.who, model.NoteServerLost)
		return err
	}); err != nil {
		later("cannot look for devices left in the middle of a change", err)
		return
	}
	if orphans > 0 {
		s.log.Error("a server stopped in the middle of a configuration change",
			"job", j.ID, "devices", orphans,
			"meaning", "nobody can say what state these devices are in", "fix", "look at each of them")
	}

	if j.Options.StopOnError {
		// Whoever had the job before may have got as far as recording the failure, and no
		// further.
		var counts map[model.PushTaskState]int
		if err := s.insist(ctx, false, func(c context.Context) (err error) {
			counts, err = s.st.PushTaskStateCounts(c, j.ID)
			return err
		}); err != nil {
			later("cannot tell whether a device has failed", err)
			return
		}
		for st, n := range counts {
			if n > 0 && stops(st) {
				why := skipAfterFailure
				if orphans > 0 {
					why = "the job stopped at an earlier device whose state is not known"
				}
				s.settle(ctx, j, why, "")
				return
			}
		}
	}

	var pending []model.PushTask
	if err := s.insist(ctx, false, func(c context.Context) (err error) {
		pending, err = s.st.PendingPushTasks(c, j.ID)
		return err
	}); err != nil {
		later("cannot read the job's devices", err)
		return
	}

	// A fresh read of the target for a restore: the job may have sat in "planned" for a
	// week, and the stored version it names could have been pruned in the meantime.
	var target string
	if j.Kind == model.PushRestore && len(pending) > 0 {
		var err error
		if target, err = s.target(ctx, j); err != nil {
			if why := cannot(err); why != "" {
				s.settle(ctx, j, "the job could not go on: "+why, why)
			} else {
				later("cannot read the configuration to restore", err)
			}
			return
		}
	}

	conc := min(max(j.Options.Concurrency, 1), model.MaxPushConcurrency)
	for len(pending) > 0 {
		// A cancellation lands in the database, not in this goroutine, so it is checked
		// between batches rather than waited on.
		if !s.still(ctx, j) {
			return
		}
		if s.isStopping() {
			s.log.Info("leaving the rest of a configuration change to another server, or to the next start",
				"job", j.ID, "remaining", len(pending))
			return
		}
		size := min(conc, len(pending))
		if j.Options.Canary > 0 {
			room := s.canary(ctx, j, len(pending))
			if room == 0 {
				return
			}
			size = min(size, room)
		}
		batch := pending[:size]
		pending = pending[size:]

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

		// All of them are looked at first. One that failed counts also when another could not
		// be begun on.
		failed, begun := false, true
		for _, st := range results {
			if st == notStarted {
				begun = false
			} else if j.Options.StopOnError && stops(st) {
				failed = true
			}
		}
		if failed {
			s.settle(ctx, j, skipAfterFailure, "")
			return
		}
		if !begun {
			// Cancelled, taken over, or the database is away. Which of them decides
			// who says how this job ended.
			if s.still(ctx, j) {
				s.log.Error("could not begin on a device; the job is taken up again later", "job", j.ID)
			}
			return
		}
	}
	s.settle(ctx, j, "", "")
}

// skipAfterFailure is the reason on a device that a job never got to.
const skipAfterFailure = "the job stopped at an earlier device that failed"

// stops says whether a job that is to stop at the first device that fails stops at this one.
// Nothing was sent to one that was blocked, and it was known before the job was approved.
func stops(st model.PushTaskState) bool {
	switch st {
	case model.PushTaskFailed, model.PushTaskStale, model.PushTaskDrifted,
		model.PushTaskUnverified, model.PushTaskReverted:
		return true
	}
	return false
}

// canary says how many devices may be changed before the job has to pause, and pauses it if
// there are none. It returns 0 if the job does not go on here.
//
// It is asked of the database and before a batch, so that a server that takes the job over
// between the canary and the pause does not go on instead. And a batch is no larger than what is
// left of the canary, however many devices are changed at a time after it.
func (s *PushService) canary(ctx context.Context, j model.PushJob, remaining int) int {
	var changed int
	var passed, paused bool
	err := s.insist(ctx, false, func(c context.Context) (err error) {
		changed, passed, err = s.st.PushCanary(c, j.ID)
		return err
	})
	if err == nil {
		if passed {
			return remaining
		}
		if left := j.Options.Canary - changed; left > 0 {
			return left
		}
		err = s.insist(ctx, false, func(c context.Context) (err error) {
			paused, err = s.st.PausePushJob(c, j.ID, s.who)
			return err
		})
	}
	switch {
	case errors.Is(err, store.ErrPushClaimLost):
		// Cancelled a moment ago, most likely, and then it is this server that says how it ended.
		if s.still(ctx, j) {
			s.log.Error("could not pause a change after its first devices; the job is taken up again later", "job", j.ID)
		}
		return 0
	case err != nil:
		s.log.Error("cannot tell whether a change has to pause here; stopping", "job", j.ID, "error", err)
		return 0
	case !paused:
		return remaining // somebody has let it go on in the meantime
	}
	s.log.Info("configuration change paused after its canary devices",
		"job", j.ID, "applied", changed, "remaining", remaining)
	s.notify(ctx, j.TenantID, j.ID)
	return 0
}

// notStarted is the result for a device that nothing was done to and nothing recorded for.
const notStarted model.PushTaskState = ""

// still says whether a job is still being applied by this server. If it is not, what there is
// left to say about it is said here.
func (s *PushService) still(ctx context.Context, j model.PushJob) bool {
	var state model.PushJobState
	var mine bool
	err := s.insist(ctx, false, func(c context.Context) (err error) {
		state, mine, err = s.st.PushJobStanding(c, j.ID, s.who)
		return err
	})
	switch {
	case err != nil:
		s.log.Error("cannot ask whether a job is still to be applied; stopping here", "job", j.ID, "error", err)
		return false
	case state == "":
		s.log.Warn("a configuration change was deleted while it was being worked on", "job", j.ID)
		return false
	case mine && state == model.PushJobApplying:
		return true
	}
	// Cancelled, and then it is ended here. Or taken over by another server, which may have ended
	// it without knowing what became of the device that this one was changing.
	s.settle(ctx, j, "", "")
	return false
}

// applyOne is one device, end to end.
func (s *PushService) applyOne(ctx context.Context, j model.PushJob, t model.PushTask,
	target string) model.PushTaskState {

	outer := ctx
	finish := func(r store.PushTaskResult) model.PushTaskState {
		r.TaskID = t.ID
		if err := s.insist(outer, true, func(c context.Context) error { return s.st.FinishPushTask(c, r) }); err != nil {
			s.log.Error("record a push result", "task", t.ID, "error", err)
		}
		return r.State
	}

	if err := s.insist(ctx, false, func(c context.Context) error { return s.st.StartPushTask(c, t.ID, s.who) }); err != nil {
		s.log.Error("not touching a device", "task", t.ID, "device", t.Hostname, "error", err)
		// The mark may have been made and only the answer lost. Left there, it would be read as
		// a device in an unknown state.
		if err := s.insist(ctx, false, func(c context.Context) error { return s.st.LeavePushTask(c, t.ID, s.who) }); err != nil && !errors.Is(err, store.ErrPushClaimLost) {
			s.log.Warn("cannot make sure that a device is not marked as being changed", "task", t.ID, "error", err)
		}
		return notStarted
	}
	// From here, so that waiting for the database does not take away from the time for the device.
	ctx, cancel := context.WithTimeout(ctx, s.cfg.Timeout)
	defer cancel()

	d := s.reg.Get(t.Platform)
	if d == nil || !d.SupportsPush() {
		return finish(store.PushTaskResult{
			State: model.PushTaskBlocked, Reason: model.NoteNoPush,
			Verification: Unverified("nothing was sent"),
		})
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
		if err := s.insist(ctx, false, func(c context.Context) (err error) {
			t.Plan.BaseHash, err = s.st.PushTaskBaseHash(c, t.ID)
			return err
		}); err != nil {
			return finish(store.PushTaskResult{
				State: model.PushTaskFailed, PreVersionID: &preID,
				Error:        "read the plan: " + SafeError(err),
				Verification: Unverified("nothing was sent"),
			})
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

	var lines []model.PushPlanLine
	if err := s.insist(ctx, false, func(c context.Context) (err error) {
		lines, err = s.st.PushTaskPlanBody(c, t.ID, s.vlt)
		return err
	}); err != nil {
		if !errors.Is(err, store.ErrNoConfigBody) {
			return finish(store.PushTaskResult{
				State: model.PushTaskFailed, PreVersionID: &preID,
				Error:        "read the plan: " + SafeError(err),
				Verification: Unverified("nothing was sent"),
			})
		}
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

	// Reading the device takes long enough for somebody to cancel the job, or for another
	// server to be given it. This is the last moment at which nothing has been sent.
	if err := s.insist(ctx, false, func(c context.Context) error { return s.st.StartPushTask(c, t.ID, s.who) }); err != nil {
		sess.Close()
		return finish(s.notSent(ctx, j, &preID, err))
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

// notSent is the result for a device that was read and then left alone, because the job was no
// longer to be applied, or nobody could say whether it was.
func (s *PushService) notSent(ctx context.Context, j model.PushJob, preID *int64, err error) store.PushTaskResult {
	r := store.PushTaskResult{State: model.PushTaskFailed, PreVersionID: preID, Verification: Unverified("nothing was sent")}
	if !errors.Is(err, store.ErrPushClaimLost) {
		r.Error = "ask whether the change is still wanted: " + SafeError(err)
		return r
	}
	r.Reason = "another server had taken this change over, so this one sent nothing"
	var state model.PushJobState
	if err := s.insist(ctx, false, func(c context.Context) (err error) {
		state, _, err = s.st.PushJobStanding(c, j.ID, s.who)
		return err
	}); err == nil && state == model.PushJobCancelled {
		r.State, r.Reason = model.PushTaskCancelled, "the change was cancelled before anything was sent to this device"
	}
	return r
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

// settle ends a job, or says why it cannot.
//
// Nothing is being sent any more when it is called. skip is why the devices that were not begun
// on are left out, and errText why the job as a whole could not go on. If the database does not
// let it finish, the job is taken up again later and comes back here.
func (s *PushService) settle(ctx context.Context, j model.PushJob, skip, errText string) {
	var end store.PushSettlement
	if err := s.insist(ctx, true, func(c context.Context) (err error) {
		end, err = s.st.SettlePushJob(c, j.ID, s.who, store.PushEnding{Skip: skip, Error: errText, Name: outcome})
		return err
	}); err != nil {
		if errors.Is(err, store.ErrPushClaimLost) {
			s.log.Warn("a configuration change is no longer this server's; leaving it to the one that has it", "job", j.ID)
			return
		}
		s.log.Error("end a job", "job", j.ID, "error", err)
		return
	}
	if end.Lost > 0 {
		s.log.Error("what became of some devices could not be recorded", "job", j.ID, "devices", end.Lost,
			"fix", "look at each of them")
	}
	changed, failed := 0, 0
	for st, n := range end.Counts {
		if st.Changed() {
			changed += n
		}
		if stops(st) {
			failed += n
		}
	}
	s.log.Info("configuration change finished",
		"job", j.ID, "name", j.Name, "state", string(end.State),
		"changed", changed, "already_correct", end.Counts[model.PushTaskNoChange],
		"failed", failed, "blocked", end.Counts[model.PushTaskBlocked],
		"skipped", end.Counts[model.PushTaskSkipped], "counted_again", end.Before)
	s.notify(ctx, j.TenantID, j.ID)
}

// outcome is what a finished job is called, from what its devices actually did.
//
// The naming matters more than it looks. "Partial" is reserved for the case that
// needs a person: the estate is now in two states. A job where everything either
// worked or was already correct is applied, even if some devices were blocked
// before anything was sent -- a device nothing was sent to has not been left
// half-changed.
func outcome(counts map[model.PushTaskState]int) model.PushJobState {
	changed, failed, succeeded := 0, 0, 0
	for st, n := range counts {
		if st.Changed() {
			changed += n
		}
		if st.Succeeded() {
			succeeded += n
		}
		if stops(st) {
			failed += n
		}
	}
	leftOut := counts[model.PushTaskCancelled] + counts[model.PushTaskSkipped]
	switch {
	case changed > 0 && failed+leftOut > 0:
		return model.PushJobPartial
	case failed > 0:
		return model.PushJobFailed
	case counts[model.PushTaskCancelled] > 0:
		return model.PushJobCancelled
	case leftOut > 0:
		return model.PushJobFailed
	case succeeded > 0:
		return model.PushJobApplied
	}
	return model.PushJobFailed
}

// fail ends a job that cannot be planned.
func (s *PushService) fail(ctx context.Context, j model.PushJob, reason string) {
	if err := s.insist(ctx, true, func(c context.Context) error {
		return s.st.SetPushJobState(c, j.TenantID, j.ID, model.PushJobFailed, reason)
	}); err != nil {
		s.log.Error("mark a job failed", "job", j.ID, "reason", reason, "error", err)
		return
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
	if s.cfg.AnnounceChannel == "" {
		return
	}
	var job model.PushJob
	var tasks []model.PushTask
	if err := s.insist(ctx, false, func(c context.Context) (err error) {
		if job, err = s.st.GetPushJob(c, tenantID, jobID); err != nil {
			return err
		}
		tasks, err = s.st.ListPushTasks(c, tenantID, jobID)
		return err
	}); err != nil {
		s.log.Error("read a job to announce it", "job", jobID, "error", err)
		return
	}
	// Worst first: a notification about forty devices is read for the ones that went
	// wrong, and an operator should not have to scroll to find them.
	sort.SliceStable(tasks, func(i, k int) bool {
		return taskRank(tasks[i].State) < taskRank(tasks[k].State)
	})
	var channelID int64
	if err := s.insist(ctx, false, func(c context.Context) (err error) {
		channelID, err = s.st.ChannelIDByName(c, tenantID, s.cfg.AnnounceChannel)
		return err
	}); err != nil {
		// Said once per job rather than suppressed: a product that silently fails to
		// announce changes is worse than one that does not announce them at all,
		// because the team has been told it will hear about them.
		s.log.Error("the channel configured for change announcements could not be found",
			"channel", s.cfg.AnnounceChannel, "job", jobID, "error", err)
		return
	}
	if err := s.insist(ctx, false, func(c context.Context) error {
		return a.AnnouncePush(c, channelID, job, tasks)
	}); err != nil {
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
