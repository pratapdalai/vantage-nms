package devconf

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/pratapdalai/vantage-nms/internal/drivers"
	"github.com/pratapdalai/vantage-nms/internal/model"
	"github.com/pratapdalai/vantage-nms/internal/store"
	"github.com/pratapdalai/vantage-nms/internal/vault"
)

// Config tunes the backup worker.
type Config struct {
	Enabled bool `yaml:"enabled"`

	// Interval is the default per-device period between captures.
	Interval time.Duration `yaml:"interval"`
	// Workers is how many devices are captured concurrently. Low by default: a
	// configuration read holds an interactive session open for as long as the device
	// takes to print, and a hundred at once is a load the device's control plane
	// notices even when the collector does not.
	Workers int `yaml:"workers"`
	// BatchSize caps devices claimed per tick.
	BatchSize int `yaml:"batch_size"`
	// Tick is how often the scheduler looks for due devices.
	Tick time.Duration `yaml:"tick"`

	// AfterChangeDelay is how long to wait after a configuration-change notification
	// before capturing. Not zero: an operator in the middle of a change session
	// produces one notification per command, and capturing on the first of them stores
	// a half-finished configuration and then stores it again a minute later.
	AfterChangeDelay time.Duration `yaml:"after_change_delay"`
	// FollowChangeEvents turns the event-triggered path on. This is what makes the
	// subsystem feel immediate rather than nightly, and it is only possible because
	// the syslog listener already exists.
	FollowChangeEvents bool `yaml:"follow_change_events"`

	SSH SSHOptions `yaml:"ssh"`

	// RetryBackoff is how long to wait after a failure before trying again, so a
	// device that is refusing connections is not hammered every tick.
	RetryBackoff time.Duration `yaml:"retry_backoff"`
}

// DefaultConfig is a daily capture with a small amount of concurrency.
func DefaultConfig() Config {
	return Config{
		Enabled:            false,
		Interval:           24 * time.Hour,
		Workers:            4,
		BatchSize:          20,
		Tick:               30 * time.Second,
		AfterChangeDelay:   5 * time.Minute,
		FollowChangeEvents: true,
		RetryBackoff:       30 * time.Minute,
		SSH:                DefaultSSHOptions(),
	}
}

// access is everything that getting into a device takes, read from the database beforehand.
//
// A change is confirmed in a session of its own, minutes before the device undoes it. Whether
// that works must not depend on the database answering in just that moment.
type access struct {
	target   store.ConfigTarget
	d        *drivers.Driver
	username string
	secret   vault.Secret
	keys     heldKeys
	key      []byte // that secrets are masked with
	red      *Redactor
}

// heldKeys is the host key of the one device of an access. A key that was seen for the first time
// is held to from then on, and is written down by Service.keepKey.
type heldKeys struct {
	fingerprint, keyType string
	known, unwritten     bool
}

func (k *heldKeys) Lookup(context.Context, int64) (string, bool, error) {
	return k.fingerprint, k.known, nil
}

func (k *heldKeys) Record(_ context.Context, _ int64, fingerprint, keyType string) error {
	*k = heldKeys{fingerprint: fingerprint, keyType: keyType, known: true, unwritten: true}
	return nil
}

// dial opens a session.
func (l *access) dial(ctx context.Context, opts SSHOptions) (*Session, error) {
	ctx, cancel := context.WithTimeout(ctx, opts.ConnectTimeout+10*time.Second)
	defer cancel()
	return Dial(ctx, l.target.MgmtIP, l.username, l.secret, l.target.DeviceID, &l.keys, opts)
}

// asker puts a question to the database, once or for as long as it takes.
type asker func(ctx context.Context, question func(context.Context) error) error

func askOnce(ctx context.Context, question func(context.Context) error) error { return question(ctx) }

// Service captures configurations.
type Service struct {
	st   *store.Store
	vlt  *vault.Vault
	reg  *drivers.Registry
	cfg  Config
	log  *slog.Logger
	who  string
	tnt  int64
	last time.Time // high-water mark for the change-event scan

	// onStored is called after a capture stores a configuration that differs from the
	// last one. Optional, and deliberately knows nothing about who is listening: the
	// backup service reports that the estate changed, and what follows from that is not
	// its business.
	onStored func()

	// masks brings the last stored configuration up to date before a new one is compared
	// with it.
	masks *Remasker
}

// OnStored registers a function to call whenever a changed configuration is stored. It
// must return quickly and must not block: it runs on a capture worker.
func (s *Service) OnStored(fn func()) { s.onStored = fn }

// New builds the service.
func New(st *store.Store, vlt *vault.Vault, reg *drivers.Registry, tenantID int64,
	cfg Config, log *slog.Logger) *Service {

	if cfg.Workers <= 0 {
		cfg.Workers = 4
	}
	if cfg.BatchSize <= 0 {
		cfg.BatchSize = 20
	}
	if cfg.Tick <= 0 {
		cfg.Tick = 30 * time.Second
	}
	if cfg.Interval <= 0 {
		cfg.Interval = 24 * time.Hour
	}
	if cfg.SSH.Port == 0 {
		cfg.SSH = DefaultSSHOptions()
	}
	return &Service{
		st: st, vlt: vlt, reg: reg, cfg: cfg, tnt: tenantID,
		log: log, who: thisProcess(),
		last: time.Now(),

		masks: NewRemasker(st, vlt, reg, log),
	}
}

// SetRemasker shares one, so that what this service brings up to date is reported with
// everything else that is.
func (s *Service) SetRemasker(m *Remasker) { s.masks = m }

// Run is the scheduler loop.
func (s *Service) Run(ctx context.Context) {
	if s.cfg.SSH.HostKeyPolicy == HostKeyInsecure {
		s.log.Warn("SSH host key checking is disabled",
			"consequence", "a device that is impersonated will be trusted, and the credential to every device will be offered to it",
			"fix", "set backup.ssh.host_key_policy to tofu")
	}
	if s.cfg.SSH.LegacyAlgorithms {
		s.log.Warn("legacy SSH algorithms are enabled",
			"why", "needed to reach older equipment", "cost", "weaker key exchange and ciphers on every connection")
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

func (s *Service) cycle(ctx context.Context) {
	if _, err := s.st.EnsureConfigState(ctx, s.tnt, s.cfg.Interval); err != nil {
		s.log.Error("ensure backup state", "error", err)
	}
	if s.cfg.FollowChangeEvents {
		s.followChangeEvents(ctx)
	}

	if n, err := s.st.ReleaseOwnConfigClaims(ctx, s.who); err != nil {
		s.log.Error("release leftover claims", "error", err)
	} else if n > 0 {
		s.log.Warn("reading some devices again, because the outcome could not be recorded", "count", n)
	}
	targets, err := s.st.ClaimConfigBackups(ctx, s.tnt, s.cfg.BatchSize, s.who)
	if err != nil {
		s.log.Error("claim configuration backups", "error", err)
		return
	}
	if len(targets) == 0 {
		return
	}

	started := time.Now()
	sem := make(chan struct{}, s.cfg.Workers)
	done := make(chan model.BackupOutcome, len(targets))
	for _, t := range targets {
		sem <- struct{}{}
		go func(t store.ConfigTarget) {
			defer func() { <-sem }()
			done <- s.Capture(ctx, t)
		}(t)
	}
	counts := map[model.BackupOutcome]int{}
	for range targets {
		counts[<-done]++
	}
	s.log.Info("configuration backup cycle",
		"devices", len(targets),
		"stored", counts[model.BackupStored],
		"unchanged", counts[model.BackupUnchanged],
		"failed", counts[model.BackupFailed],
		"skipped", counts[model.BackupSkipped],
		"took", time.Since(started).Round(time.Millisecond))
}

// followChangeEvents brings forward the next capture for any device that has just
// announced a configuration change.
//
// This is the difference between a product that tells you at 2am what changed at 9am
// and one that tells you at 9:05. It costs one indexed query per tick.
func (s *Service) followChangeEvents(ctx context.Context) {
	tags := s.changeTags()
	if len(tags) == 0 {
		return
	}
	since := s.last
	s.last = time.Now()

	ids, err := s.st.DevicesWithRecentConfigChangeEvents(ctx, s.tnt, tags, since, 500)
	if err != nil {
		s.log.Error("scan for configuration-change notifications", "error", err)
		return
	}
	for _, id := range ids {
		if err := s.st.RequestBackup(ctx, s.tnt, id, s.cfg.AfterChangeDelay); err != nil {
			s.log.Error("bring a backup forward", "device_id", id, "error", err)
		}
	}
	if len(ids) > 0 {
		s.log.Info("devices announced a configuration change",
			"count", len(ids), "capturing_in", s.cfg.AfterChangeDelay)
	}
}

// changeTags is every syslog tag any loaded driver uses to announce a change.
func (s *Service) changeTags() []string {
	seen := map[string]bool{}
	out := make([]string, 0, 8)
	for _, d := range s.reg.All() {
		for _, t := range d.Config.ChangeEvent.Tags {
			if t != "" && !seen[t] {
				seen[t] = true
				out = append(out, t)
			}
		}
	}
	return out
}

// Capture backs up one device. It always records an outcome, including when it decides
// not to try: a device that was skipped and a device that was never looked at must not
// look the same on the page.
func (s *Service) Capture(ctx context.Context, t store.ConfigTarget) model.BackupOutcome {
	run := s.begin(t)
	outcome, err := s.capture(ctx, t, &run)
	s.finish(ctx, t, run, outcome, err)
	return outcome
}

func (s *Service) begin(t store.ConfigTarget) model.BackupRun {
	run := model.BackupRun{
		TenantID:  t.TenantID,
		DeviceID:  t.DeviceID,
		StartedAt: time.Now(),
		Trigger:   t.Trigger,
	}
	if run.Trigger == "" {
		run.Trigger = model.TriggerSchedule
	}
	return run
}

// finish records how a capture ended.
func (s *Service) finish(ctx context.Context, t store.ConfigTarget, run model.BackupRun,
	outcome model.BackupOutcome, err error) {

	run.Outcome = outcome
	run.FinishedAt = time.Now()
	if err != nil {
		run.Error = SafeError(err)
	}

	next := time.Now().Add(time.Duration(t.IntervalSec) * time.Second)
	if outcome == model.BackupFailed && s.cfg.RetryBackoff > 0 {
		if retry := time.Now().Add(s.cfg.RetryBackoff); retry.Before(next) {
			next = retry
		}
	}
	if outcome == model.BackupSkipped {
		// A device with no credential will still have none in thirty seconds. Waiting a
		// full interval stops the log filling with the same skip, and the operator is
		// told about it on the page rather than by repetition.
		next = time.Now().Add(time.Duration(t.IntervalSec) * time.Second)
	}

	if _, ferr := s.st.FinishBackup(ctx, run, next); ferr != nil {
		s.log.Error("record configuration backup", "device", t.Hostname, "error", ferr)
	}
	if err != nil && outcome == model.BackupFailed {
		s.log.Warn("configuration backup failed",
			"device", t.Hostname, "error", SafeError(err))
	}
}

func (s *Service) capture(ctx context.Context, t store.ConfigTarget, run *model.BackupRun) (model.BackupOutcome, error) {
	l, outcome, err := s.login(ctx, t, askOnce)
	if err != nil {
		return outcome, err
	}
	defer l.secret.Zero()
	_, _, outcome, err = s.take(ctx, l, run, askOnce)
	return outcome, err
}

// login reads what it takes to get into a device. The outcome goes with the error.
func (s *Service) login(ctx context.Context, t store.ConfigTarget, ask asker) (*access, model.BackupOutcome, error) {
	d := s.reg.Get(t.Platform)
	if d == nil || !d.SupportsConfig() {
		return nil, model.BackupSkipped, fmt.Errorf(
			"no configuration commands are defined for platform %q", t.Platform)
	}
	if t.CredentialID == nil {
		return nil, model.BackupSkipped, ErrNoCredential
	}

	var sealed store.SealedCredential
	if err := ask(ctx, func(c context.Context) (err error) {
		sealed, err = s.st.GetSealedCredential(c, t.TenantID, *t.CredentialID)
		return err
	}); err != nil {
		return nil, model.BackupFailed, fmt.Errorf("read credential: %w", err)
	}
	if sealed.Kind != "ssh" {
		// An SNMP community cannot open a shell. Reported as skipped because the device
		// is not broken -- it has the wrong sort of credential attached, which is a
		// setup problem and reads as one.
		return nil, model.BackupSkipped, fmt.Errorf(
			"the credential attached to this device is %q, and reading its configuration needs an ssh credential", sealed.Kind)
	}

	var key []byte
	if err := ask(ctx, func(c context.Context) (err error) {
		key, err = s.st.RedactionKey(c, t.TenantID, s.vlt)
		return err
	}); err != nil {
		return nil, model.BackupFailed, err
	}
	l := &access{target: t, d: d, username: sealed.Username, key: key, red: NewRedactor(key, d.Config.Redact)}
	if err := ask(ctx, func(c context.Context) (err error) {
		l.keys.fingerprint, l.keys.known, err = s.st.HostKeyLookup(c, t.DeviceID)
		return err
	}); err != nil {
		return nil, model.BackupFailed, fmt.Errorf("look up host key: %w", err)
	}
	var err error
	if l.secret, err = s.vlt.Open(sealed.SecretEnc); err != nil {
		return nil, model.BackupFailed, fmt.Errorf("open credential: %w", err)
	}
	return l, "", nil
}

// reading is what a device said its configuration is.
type reading struct {
	running Prepared
	startup *Prepared // nil if it has none, or none that can be read
	at      time.Time
}

// take reads a device and stores what it says, and returns the version it is stored as.
func (s *Service) take(ctx context.Context, l *access, run *model.BackupRun, ask asker) (reading, int64, model.BackupOutcome, error) {
	rd, outcome, err := s.look(ctx, l)
	// The key is proven by then, whatever became of the reading.
	if kerr := s.keepKey(ctx, l, ask); kerr != nil && err == nil {
		return rd, 0, model.BackupFailed, kerr
	}
	if err != nil {
		return rd, 0, outcome, err
	}
	id, outcome, err := s.keep(ctx, l, rd, run, ask)
	return rd, id, outcome, err
}

// keepKey writes down a host key that was seen for the first time.
func (s *Service) keepKey(ctx context.Context, l *access, ask asker) error {
	if !l.keys.unwritten {
		return nil
	}
	if err := ask(ctx, func(c context.Context) error {
		return s.st.HostKeyRecord(c, l.target.DeviceID, l.keys.fingerprint, l.keys.keyType)
	}); err != nil {
		return fmt.Errorf("record host key: %w", err)
	}
	l.keys.unwritten = false
	return nil
}

// look reads the configuration of a device. It does not need the database.
func (s *Service) look(ctx context.Context, l *access) (reading, model.BackupOutcome, error) {
	t, d := l.target, l.d
	sess, err := l.dial(ctx, s.cfg.SSH)
	if err != nil {
		if errors.Is(err, ErrHostKeyChanged) {
			// Record what was offered without trusting it, so an operator can compare
			// the two fingerprints and decide whether this was an RMA or an
			// interception. The connection stays refused either way.
			c, cancel := context.WithTimeout(ctx, 10*time.Second)
			if rerr := s.st.HostKeyReject(c, t.DeviceID, ""); rerr != nil {
				s.log.Error("record a rejected host key", "device", t.Hostname, "error", rerr)
			}
			cancel()
			s.log.Warn("refused to connect: the device's SSH host key has changed",
				"device", t.Hostname,
				"meaning", "the device was replaced or reimaged, or something is between the collector and it",
				"fix", "compare the fingerprints on the device page, then clear the recorded key if the change was expected")
		}
		if errors.Is(err, ErrNoCredential) {
			return reading{}, model.BackupSkipped, err
		}
		return reading{}, model.BackupFailed, err
	}
	defer sess.Close()

	cmdCtx, cancel := context.WithTimeout(ctx, s.cfg.SSH.CommandTimeout*3)
	defer cancel()

	for _, c := range d.Config.Setup {
		sess.RunSetup(cmdCtx, c)
	}
	if err := sess.Enable(cmdCtx, l.secret.EnablePassword); err != nil {
		return reading{}, model.BackupFailed, fmt.Errorf("%s", sess.Err(err))
	}

	rd := reading{at: time.Now()}
	if rd.running, err = s.fetch(cmdCtx, sess, d, l.red, d.Config.Running); err != nil {
		return reading{}, model.BackupFailed, fmt.Errorf("read the running configuration: %s", sess.Err(err))
	}

	if d.HasStartupConfig() {
		p, err := s.fetch(cmdCtx, sess, d, l.red, d.Config.Startup)
		switch {
		case err == nil:
			rd.startup = &p
		case errors.Is(err, ErrRefused), errors.Is(err, ErrTooShort):
			// A device that has never been saved returns an error or an empty answer
			// for its startup configuration. That is a finding about the device, not a
			// failure of the backup: the running configuration was captured and is what
			// matters. It is reported through `unsaved` rather than by failing.
			s.log.Debug("no readable startup configuration",
				"device", t.Hostname, "reason", SafeError(err))
		default:
			return reading{}, model.BackupFailed, fmt.Errorf("read the startup configuration: %s", sess.Err(err))
		}
	}
	return rd, "", nil
}

// keep stores a reading, and returns the version that the running configuration is held as.
func (s *Service) keep(ctx context.Context, l *access, rd reading, run *model.BackupRun, ask asker) (int64, model.BackupOutcome, error) {
	// Unsaved work: the device is running something it will lose on reload. Only
	// claimed where both configurations were read; on a platform with no startup
	// configuration it stays nil, which the UI renders as "not applicable" rather than
	// as saved.
	if rd.startup != nil {
		unsaved := rd.running.Hash != rd.startup.Hash
		run.Unsaved = &unsaved
	}

	// Each is one question, and can be asked again: what was stored by then is found to be
	// what is held.
	put := func(kind model.ConfigKind, p Prepared) (id int64, changed bool, err error) {
		err = ask(ctx, func(c context.Context) (err error) {
			id, changed, err = s.storeIfChanged(c, l.target, l.d, kind, p, rd.at)
			return err
		})
		return id, changed, err
	}
	storedAny := false
	runningID, changed, err := put(model.ConfigRunning, rd.running)
	if err != nil {
		return 0, model.BackupFailed, err
	}
	if changed {
		storedAny = true
		run.RunningVersionID = &runningID
	}
	if rd.startup != nil {
		startupID, schanged, err := put(model.ConfigStartup, *rd.startup)
		if err != nil {
			return 0, model.BackupFailed, err
		}
		if schanged {
			storedAny = true
			run.StartupVersionID = &startupID
		}
	}

	if storedAny {
		if s.onStored != nil {
			s.onStored()
		}
		return runningID, model.BackupStored, nil
	}
	return runningID, model.BackupUnchanged, nil
}

func (s *Service) fetch(ctx context.Context, sess *Session, d *drivers.Driver,
	red *Redactor, cmd string) (Prepared, error) {

	raw, err := sess.Run(ctx, cmd)
	if err != nil {
		return Prepared{}, err
	}
	return Prepare(raw, d, red)
}

// storeIfChanged writes a version only when the comparable text differs from the one
// already held.
//
// Without this an estate of a thousand devices on a daily schedule writes 365,000
// identical configurations a year, and the change list -- the thing somebody actually
// reads -- is 365,000 entries of nothing happening.
func (s *Service) storeIfChanged(ctx context.Context, t store.ConfigTarget,
	d *drivers.Driver, kind model.ConfigKind, p Prepared, at time.Time) (int64, bool, error) {

	// The hash is of the masked text. One made under older masking rules differs from this
	// capture's whether or not anything on the device has changed, and an upgrade would be
	// recorded as every device in the estate being reconfigured on the same night.
	if err := s.masks.Latest(ctx, t.TenantID, t.DeviceID); err != nil {
		s.log.Warn("the last stored configuration could not be masked again, so this capture is kept as a new version",
			"device", t.Hostname, "reason", SafeError(err))
	}
	prevHash, prevNo, prevID, err := s.st.LatestConfigHash(ctx, t.DeviceID, kind)
	if err != nil {
		return 0, false, err
	}
	if prevHash == p.Hash {
		return prevID, false, nil
	}

	sealed, keyID, err := s.vlt.Seal(vault.Secret{Token: p.Raw})
	if err != nil {
		return 0, false, store.Refusal("seal the configuration: " + err.Error())
	}

	nv := store.NewConfigVersion{
		TenantID:    t.TenantID,
		DeviceID:    t.DeviceID,
		Kind:        kind,
		Platform:    t.Platform,
		ContentHash: p.Hash,
		BodyEnc:     sealed,
		KeyID:       keyID,
		Redacted:    p.Text,
		Lines:       len(p.Lines),
		Bytes:       len(p.Raw),
		Secrets:     p.Secrets,
		Volatile:    p.Volatile,
		CapturedAt:  at,
	}

	// Line counts against the previous version, computed once here so the change list
	// does not have to diff every pair of versions to draw a row.
	if prevNo > 0 {
		if prevText, err := s.st.ConfigText(ctx, t.TenantID, prevID); err == nil {
			lines, _ := Diff(strings.Split(prevText, "\n"), p.Lines)
			nv.LinesAdded, nv.LinesRemoved = CountChanges(lines)
		}
	}

	// Attribution, for the running configuration only: a startup config changes because
	// somebody saved, and the notification names the change rather than the save.
	if kind == model.ConfigRunning && prevNo > 0 {
		s.attribute(ctx, t, d, &nv)
	}

	id, _, err := s.st.InsertConfigVersion(ctx, nv)
	if err != nil {
		return 0, false, fmt.Errorf("store the configuration: %w", err)
	}
	return id, true, nil
}

// attribute looks for the notification that announced this change and reads the author
// out of it.
func (s *Service) attribute(ctx context.Context, t store.ConfigTarget,
	d *drivers.Driver, nv *store.NewConfigVersion) {

	spec := d.Config.ChangeEvent
	if len(spec.Tags) == 0 || spec.Compiled() == nil {
		return
	}
	// Look back to the previous capture, and no further than a day: a change attributed
	// to a notification from last week is a guess dressed as a fact.
	from := time.Now().Add(-25 * time.Hour)
	if _, _, prevID, err := s.st.LatestConfigHash(ctx, t.DeviceID, model.ConfigRunning); err == nil && prevID > 0 {
		if prev, err := s.st.GetConfigVersion(ctx, t.TenantID, prevID); err == nil {
			if prev.CapturedAt.After(from) {
				from = prev.CapturedAt
			}
		}
	}

	cands, err := s.st.ConfigChangeEvents(ctx, t.TenantID, t.DeviceID, spec.Tags,
		from, time.Now(), 10)
	if err != nil {
		s.log.Error("look for a configuration-change notification",
			"device", t.Hostname, "error", err)
		return
	}
	for _, c := range cands {
		m := spec.Compiled().FindStringSubmatch(c.Message)
		if m == nil {
			continue
		}
		who, fromWhere := "", ""
		for i, name := range spec.Compiled().SubexpNames() {
			if i >= len(m) {
				break
			}
			switch name {
			case "who":
				who = m[i]
			case "from":
				fromWhere = m[i]
			}
		}
		if who == "" {
			continue
		}
		id := c.ID
		nv.ChangedBy = who
		nv.ChangedFrom = fromWhere
		nv.ChangeEventID = &id
		return
	}
	// Nothing claimed it. Left empty rather than filled in with "system": an absence of
	// evidence is reported as an absence, and "unattributed" is itself worth seeing --
	// a change nobody announced is the one to look at first.
}

// ScheduleEnabled reports whether the periodic sweep is running. An on-demand capture
// works either way, which matters because turning the schedule on across an estate is
// a decision an operator makes after trying it on one device.
func (s *Service) ScheduleEnabled() bool { return s.cfg.Enabled }

// CaptureNow backs up one device immediately, outside the scheduler.
//
// It does not take the claim the scheduler uses: an operator pressing "back up now"
// while the sweep happens to hold that device would otherwise get silence, and the
// worst case of two concurrent captures is one wasted session and a deduplicated
// write, because the version number is assigned inside the INSERT.
func (s *Service) CaptureNow(ctx context.Context, tenantID, deviceID int64, trigger string) model.BackupOutcome {
	t, err := s.st.ConfigTargetFor(ctx, tenantID, deviceID)
	if err != nil {
		s.log.Error("look up a device for an on-demand backup", "device_id", deviceID, "error", err)
		return model.BackupFailed
	}
	if !model.ValidTrigger(trigger) {
		trigger = model.TriggerManual
	}
	t.Trigger = trigger
	return s.Capture(ctx, t)
}
