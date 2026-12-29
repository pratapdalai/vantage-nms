package devconf

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"strings"
	"sync"
	"time"

	"github.com/pratapdalai/vantage-nms/internal/drivers"
	"github.com/pratapdalai/vantage-nms/internal/model"
	"github.com/pratapdalai/vantage-nms/internal/store"
	"github.com/pratapdalai/vantage-nms/internal/vault"
)

// Bringing what is already stored up to date with the masking rules.
//
// Improving the rules protects the next capture. It does nothing for the copies made
// under the old ones, which sit in a column every signed-in user can read, for as long as
// history is kept. So each stored rendering records the revision of the rules that made
// it, the store refuses to serve one that is behind, and this makes them again from the
// sealed originals.
//
// It is safe to run on every node at once. A rendering is a function of the original and
// the tenant's key, so two nodes doing the same row produce the same text, and only the
// first one's write takes effect.

// Remasker re-makes stored renderings.
type Remasker struct {
	st  *store.Store
	vlt *vault.Vault
	reg *drivers.Registry
	log *slog.Logger

	wake chan struct{}

	mu sync.Mutex
	// done is what has been re-made since it was last reported, by tenant.
	done map[int64]*remaskTally
	// stuck are rows this node could not do, by table, and when to try them again. They
	// stay withheld until then, or until somebody asks.
	stuck map[string]map[int64]time.Time
	// reported is when report last ran. Only used under the lock on the pass.
	reported time.Time
	// onChange is called when a device's newest configuration has been re-made, because
	// its hash has moved and whatever was derived from it has to be derived again.
	onChange func()
	// reload reads the driver files again. Nil where there is nothing to read.
	reload func() (*drivers.Registry, error)
	// cleaned is when event text was last gone over. Only used under the lock on the pass.
	cleaned time.Time
	// cleanFailed is when that last could not be finished.
	cleanFailed time.Time
}

// remaskTally is what is written to the audit log when a batch is finished.
type remaskTally struct {
	versions, templates, jobs, tasks, failed int
	events, alerts                           int
}

// NewRemasker builds one.
func NewRemasker(st *store.Store, vlt *vault.Vault, reg *drivers.Registry, log *slog.Logger) *Remasker {
	return &Remasker{
		st: st, vlt: vlt, reg: reg, log: log,
		wake:  make(chan struct{}, 1),
		done:  map[int64]*remaskTally{},
		stuck: map[string]map[int64]time.Time{},
	}
}

// OnChange registers a function to call when newest configurations have been re-made. It
// must not block.
func (m *Remasker) OnChange(fn func()) { m.onChange = fn }

// remaskEvery is how often a node looks for renderings that are behind. Nearly always
// there are none and the question is an index lookup; what it is waiting for is a
// collector running an older version, which stores renderings this one will not serve.
const remaskEvery = time.Minute

// stuckFor is how long a row that could not be done is left alone, where trying it again
// only fills the log: it is sealed under a key this node does not have, or has failed
// twice. The first time anything else goes wrong it is the database that went away for a
// moment, and stuckBriefly is enough.
const (
	stuckFor     = time.Hour
	stuckBriefly = time.Minute
)

// reportEvery is how often a long pass writes down what it has done so far.
const reportEvery = 5 * time.Minute

// Run works through what is behind at startup, and then keeps watch.
func (m *Remasker) Run(ctx context.Context) {
	ticker := time.NewTicker(remaskEvery)
	defer ticker.Stop()
	for {
		m.Pass(ctx)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		case <-m.wake:
			m.mu.Lock()
			m.stuck = map[string]map[int64]time.Time{}
			m.mu.Unlock()
		}
	}
}

// Wake asks for a pass now, trying again anything that failed before.
func (m *Remasker) Wake() {
	select {
	case m.wake <- struct{}{}:
	default:
	}
}

const remaskBatch = 200

// ErrPatternsOutdated is returned by a collector that has been asked for text masked with
// patterns it has not loaded.
var ErrPatternsOutdated = errors.New(
	"the masking patterns in the driver files have changed since this collector started, and it has to be restarted to use them")

// Pass re-makes everything that is behind and records what it did. One collector at a
// time does this; the others find the lock taken and look again later.
func (m *Remasker) Pass(ctx context.Context) {
	started := time.Now()
	alone, err := m.st.WithRemaskLock(ctx, func() {
		m.reported = started
		m.pass(ctx)
	})
	if err != nil && ctx.Err() == nil {
		m.log.Error("look for stored text to mask again", "error", err)
	}
	// Whether or not this one had the lock: it may have done some on demand. If it had,
	// whatever is left to report is from a collector that stopped before it could.
	m.report(ctx, time.Since(started), alone)
}

// progress reports what a long pass has done so far.
func (m *Remasker) progress(ctx context.Context) {
	if since := time.Since(m.reported); since >= reportEvery {
		m.reported = time.Now()
		m.report(ctx, since, false)
	}
}

func (m *Remasker) pass(ctx context.Context) {
	defer m.cleanEvents(ctx)
	// What each tenant is masked with is found once, and so is not being able to. A node
	// with the wrong key would otherwise fail on every row there is, one at a time.
	keys := map[int64][]byte{}
	ready := func(tenantID int64) []byte {
		key, known := keys[tenantID]
		if !known {
			var err error
			if key, err = m.tenantKey(ctx, tenantID); err != nil {
				m.failTenant(tenantID, err)
			}
			keys[tenantID] = key
		}
		return key
	}
	failed := func(err error) {
		if ctx.Err() == nil {
			m.log.Error("look for stored text to mask again", "error", err)
		}
	}

	// Every device's newest first: that is what the search, the compliance sweep and the
	// next capture read. Then the history, and then the changes.
	newest, err := m.st.StaleLatestVersions(ctx, 0, 0)
	if err != nil {
		failed(err)
		return
	}
	carry, moved := &rendered{}, false
	one := func(v store.StaleVersion) bool {
		key := ready(v.TenantID)
		if key == nil || m.isStuck("version", v.ID) {
			return false
		}
		if err := m.version(ctx, v, key, carry); err != nil {
			m.fail("version", v.TenantID, v.ID, v.Hostname, err)
			return false
		}
		return true
	}
	for _, v := range newest {
		if ctx.Err() != nil {
			return
		}
		moved = one(v) || moved
		m.progress(ctx)
	}
	if moved && m.onChange != nil {
		m.onChange()
	}

	var after *store.StaleVersion
	for {
		vs, err := m.st.StaleHistory(ctx, after, remaskBatch)
		if err != nil {
			failed(err)
			return
		}
		if len(vs) == 0 {
			break
		}
		for _, v := range vs {
			if ctx.Err() != nil {
				return
			}
			one(v)
			m.progress(ctx)
		}
		after = &vs[len(vs)-1]
	}

	for _, step := range []struct {
		what string
		do   func(context.Context, int64, int64) error
	}{{"template", m.Template}, {"job", m.Job}, {"task", m.Task}} {
		for below := int64(math.MaxInt64); ; {
			refs, err := m.st.StaleChangeRows(ctx, step.what, below, remaskBatch)
			if err != nil {
				failed(err)
				return
			}
			if len(refs) == 0 {
				break
			}
			for _, r := range refs {
				if ctx.Err() != nil {
					return
				}
				if ready(r.TenantID) == nil || m.isStuck(step.what, r.ID) {
					continue
				}
				if err := step.do(ctx, r.TenantID, r.ID); err != nil {
					m.fail(step.what, r.TenantID, r.ID, "", err)
				}
			}
			below = refs[len(refs)-1].ID
		}
	}
}

// cleanEvery is how often event text that arrived unmasked is looked for. Only a
// collector older than this one stores any, and readers are shown it masked regardless.
const cleanEvery = time.Hour

// cleanRetry is how long one that failed is left. It goes over every event there is.
const cleanRetry = 10 * time.Minute

func (m *Remasker) cleanEvents(ctx context.Context) {
	if ctx.Err() != nil || time.Since(m.cleanFailed) < cleanRetry {
		return
	}
	if time.Since(m.cleaned) < cleanEvery {
		if due, err := m.st.EventMaskingDue(ctx); err != nil || !due {
			return
		}
	}
	done, err := m.st.CleanEventText(ctx)
	if err != nil && ctx.Err() == nil {
		m.log.Error("mask the credentials in stored events", "error", err)
		m.cleanFailed = time.Now()
	}
	for tenantID, c := range done {
		m.note(tenantID, func(t *remaskTally) {
			t.events += c.Events
			t.alerts += c.Alerts + c.Queued
		})
	}
	if err == nil {
		m.cleaned = time.Now()
	}
}

// tenantKey returns what a tenant's text is masked under, or why this node may not mask
// it: it cannot open the key, or has not loaded the patterns that were asked for.
func (m *Remasker) tenantKey(ctx context.Context, tenantID int64) ([]byte, error) {
	if outdated, err := m.st.MaskingOutdated(ctx, tenantID); err != nil {
		return nil, err
	} else if outdated {
		return nil, ErrPatternsOutdated
	}
	return m.st.RedactionKey(ctx, tenantID, m.vlt)
}

// isStuck reports whether this node failed on a row lately.
func (m *Remasker) isStuck(what string, id int64) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return time.Now().Before(m.stuck[what][id])
}

// failTenant says once, and not again for a while, that this node can do nothing for a
// tenant.
func (m *Remasker) failTenant(tenantID int64, err error) {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) || m.isStuck("tenant", tenantID) {
		return
	}
	m.setStuck("tenant", tenantID, true)
	fix := "if the key-encryption key was replaced, restore the one that sealed it and restart"
	if errors.Is(err, ErrPatternsOutdated) {
		fix = "restart this collector"
	}
	m.log.Warn("this node cannot mask a tenant's stored text again; what is waiting is not shown until one that can has done it",
		"tenant", tenantID, "reason", SafeError(err), "fix", fix)
}

func (m *Remasker) setStuck(what string, id int64, lasting bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.stuck[what] == nil {
		m.stuck[what] = map[int64]time.Time{}
	}
	wait := stuckBriefly
	if last, again := m.stuck[what][id]; lasting || again && time.Since(last) < stuckFor {
		wait = stuckFor
	}
	m.stuck[what][id] = time.Now().Add(wait)
}

func (m *Remasker) fail(what string, tenantID, id int64, hostname string, err error) {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return
	}
	m.setStuck(what, id, errors.Is(err, store.ErrNoConfigBody))
	m.note(tenantID, func(t *remaskTally) { t.failed++ })
	m.log.Warn("stored text could not be masked again and will not be shown",
		"what", what, "id", id, "device", hostname, "reason", SafeError(err),
		"fix", "if the key-encryption key was replaced, restore the one that sealed it and restart")
}

// tally is called with the lock held.
func (m *Remasker) tally(tenantID int64) *remaskTally {
	t := m.done[tenantID]
	if t == nil {
		t = &remaskTally{}
		m.done[tenantID] = t
	}
	return t
}

func (m *Remasker) note(tenantID int64, fn func(*remaskTally)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	fn(m.tally(tenantID))
}

// maxNamedDevices caps the names in one audit row. The count beside them is not capped.
const maxNamedDevices = 200

// report writes one audit row per tenant for what has been done since the last one. With
// left, it also does so for what a collector that stopped had not reported.
//
// Which devices had shown a credential is the part that matters: hiding it from now on
// does not undo that somebody may have read it, and only an operator can change it. So
// that is kept in the database until it is reported, and not here.
func (m *Remasker) report(ctx context.Context, took time.Duration, left bool) {
	// Also when it is the end of ctx that brought us here.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	m.mu.Lock()
	done := m.done
	m.done = map[int64]*remaskTally{}
	m.mu.Unlock()

	if left {
		tenants, err := m.st.ExposedTenants(ctx)
		if err != nil {
			m.log.Error("look for credentials that had been readable", "error", err)
		}
		for _, id := range tenants {
			if done[id] == nil {
				done[id] = &remaskTally{}
			}
		}
	}
	for tenantID, t := range done {
		idle := t.versions+t.templates+t.jobs+t.tasks+t.events+t.alerts == 0
		x, err := m.st.ReportExposure(ctx, tenantID, func(x store.Exposure) *store.AuditEntry {
			if idle && len(x.Devices) == 0 && x.Changes == 0 {
				// Nothing but failures, and each was logged as it happened.
				return nil
			}
			return &store.AuditEntry{
				TenantID: tenantID, Actor: "system", Action: model.AuditConfigRemask,
				ObjectKind: "config",
				Detail: map[string]any{
					"rules_revision": model.RedactRev,
					"versions":       t.versions, "templates": t.templates,
					"jobs": t.jobs, "tasks": t.tasks, "failed": t.failed,
					"events": t.events, "alerts": t.alerts,
					"credentials_exposed": x.Credentials, "devices_exposed": len(x.Devices),
					"devices": append([]string{}, x.Devices[:min(len(x.Devices), maxNamedDevices)]...), "changes_exposed": x.Changes,
				},
			}
		})
		if err != nil {
			m.log.Error("record that stored text was masked again", "error", err)
		}
		if idle && len(x.Devices) == 0 && x.Changes == 0 {
			continue
		}
		m.log.Info("stored text masked again under the current rules",
			"versions", t.versions, "templates", t.templates, "jobs", t.jobs, "tasks", t.tasks,
			"events", t.events, "alerts", t.alerts, "failed", t.failed, "took", took.Round(time.Millisecond))
		if len(x.Devices) > 0 || x.Changes > 0 {
			m.log.Warn("credentials had been readable in stored configurations",
				"devices", len(x.Devices), "credentials", x.Credentials, "changes", x.Changes,
				"meaning", "earlier versions of this product did not recognise them, and anybody who could sign in could read them",
				"fix", "change them; the audit log names the devices")
		}
	}
}

// ConfigText returns a version's readable copy, making it again first if it is behind.
func (m *Remasker) ConfigText(ctx context.Context, tenantID, id int64) (string, error) {
	text, _, err := m.ConfigTextAndHash(ctx, tenantID, id)
	return text, err
}

// ConfigTextAndHash is ConfigText with the hash the version now has.
func (m *Remasker) ConfigTextAndHash(ctx context.Context, tenantID, id int64) (string, string, error) {
	text, hash, err := m.st.ConfigTextAndHash(ctx, tenantID, id)
	if !errors.Is(err, store.ErrNotMasked) {
		return text, hash, err
	}
	v, stale, serr := m.st.StaleVersion(ctx, tenantID, id)
	if serr != nil {
		return "", "", serr
	}
	if stale {
		key, merr := m.tenantKey(ctx, tenantID)
		if merr == nil {
			merr = m.version(ctx, v, key, &rendered{})
		}
		if merr != nil {
			return "", "", fmt.Errorf("%w: %v", store.ErrNotMasked, merr)
		}
	}
	return m.st.ConfigTextAndHash(ctx, tenantID, id)
}

// Latest brings the newest configurations of one device, or of the whole tenant when
// deviceID is zero, up to date. Whoever compares or judges the newest configuration calls
// it first: a comparison across a change of rules finds a difference in the masking and
// reports it as a change to the device.
//
// It does as many as it can and returns the last failure. Give it a deadline where
// somebody is waiting: right after an upgrade it may have a whole estate to do.
func (m *Remasker) Latest(ctx context.Context, tenantID, deviceID int64) error {
	vs, err := m.st.StaleLatestVersions(ctx, tenantID, deviceID)
	if err != nil {
		return err
	}
	if len(vs) == 0 {
		return nil
	}
	key, err := m.tenantKey(ctx, tenantID)
	if err != nil {
		m.failTenant(tenantID, err)
		return err
	}
	var failed error
	carry := &rendered{}
	for _, v := range vs {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		// One device is asked about when a capture of it is waiting to be compared, or a
		// change to be applied, and it is worth trying again for that.
		if deviceID == 0 && m.isStuck("version", v.ID) {
			failed = store.ErrNotMasked
			continue
		}
		if err := m.version(ctx, v, key, carry); err != nil {
			m.fail("version", v.TenantID, v.ID, v.Hostname, err)
			failed = err
		}
	}
	return failed
}

// prepareStored makes the comparable form of an original that was accepted once. Prepare
// can refuse a text -- too short, or reading like an error -- and a rule about what to
// accept from a device must not decide whether something already kept can be masked.
func prepareStored(raw string, d *drivers.Driver, red *Redactor) Prepared {
	if p, err := Prepare(raw, d, red); err == nil {
		return p
	}
	var p Prepared
	p.Raw = cleanTransport(raw)
	p.Lines, p.found = red.RedactSecrets(strings.Split(p.Raw, "\n"))
	p.Secrets = countSecrets(p.found)
	p.Text = strings.Join(p.Lines, "\n")
	p.Hash = hashText(p.Text)
	return p
}

// rendered is one version masked, kept because the version after it is compared with it
// and the next one to be done is usually this one.
type rendered struct {
	id  int64
	src store.ConfigVersionSource
	p   Prepared
}

// version makes one version's readable copy again. carry holds the version masked for
// comparison last time, and is left holding the one masked for comparison this time.
func (m *Remasker) version(ctx context.Context, v store.StaleVersion, key []byte, carry *rendered) error {
	render := func(id int64) (rendered, error) {
		if carry.id == id {
			return *carry, nil
		}
		src, err := m.st.ConfigVersionSource(ctx, v.TenantID, id, m.vlt)
		if err != nil {
			return rendered{}, err
		}
		d := m.reg.Get(src.Platform)
		p := prepareStored(src.Raw, d, NewRedactor(key, redactSpecsFor(m.reg, src.Platform)))
		if !src.Known && unmasks(src.Redacted, p.Text) {
			// What the device was when this was captured was not kept, and it was not what
			// it is now. Everybody's patterns, then.
			p = prepareStored(src.Raw, d, NewRedactor(key, AllRedactSpecs(m.reg)))
		}
		return rendered{id, src, p}, nil
	}

	this, err := render(v.ID)
	if err != nil {
		return err
	}
	src, p := this.src, this.p
	up := store.RemaskedVersion{
		ID: v.ID, TenantID: v.TenantID, DeviceID: v.DeviceID,
		OldHash: src.Hash, ContentHash: p.Hash, Redacted: p.Text,
		Lines: len(p.Lines), Secrets: p.Secrets, Volatile: p.Volatile,
	}
	if v.VersionNo > 1 {
		prev, err := m.st.ConfigVersionAt(ctx, v.TenantID, v.DeviceID, v.Kind, v.VersionNo-1)
		if err != nil {
			return err
		}
		if prev != nil {
			// From its original too, and not from its readable copy, which may be behind
			// as well. One that cannot be opened leaves the stored counts as they were.
			if before, err := render(prev.ID); err == nil {
				lines, _ := Diff(before.p.Lines, p.Lines)
				added, removed := CountChanges(lines)
				up.Changed = &[2]int{added, removed}
				*carry = before
			}
		}
	}

	up.Hostname, up.Exposed = v.Hostname, exposed(src.Redacted, p.found)
	wrote, err := m.st.SaveRemaskedVersion(ctx, up)
	if err != nil || !wrote {
		return err
	}
	m.note(v.TenantID, func(t *remaskTally) { t.versions++ })
	return nil
}

// unmasks reports whether a line that is masked in one rendering of a text is shown in
// another.
func unmasks(before, after string) bool {
	b, a := strings.Split(before, "\n"), strings.Split(after, "\n")
	if len(a) != len(b) {
		// What counts as volatile has changed as well, and there is no telling which line
		// is which.
		return strings.Count(after, maskPrefix) < strings.Count(before, maskPrefix)
	}
	for i := range b {
		if strings.Contains(b[i], maskPrefix) && !strings.Contains(a[i], maskPrefix) {
			return true
		}
	}
	return false
}

// exposed counts the different credentials that text shows in plain. text is a readable
// copy as it was stored, and found is what the current rules mask in the same original.
func exposed(text string, found []Secret) int {
	byFirst := map[string][]string{}
	for _, ln := range strings.Split(text, "\n") {
		w := firstWord(ln)
		byFirst[w] = append(byFirst[w], ln)
	}
	seen := map[string]bool{}
	for _, s := range found {
		if s.part || seen[s.Value] || len(s.Value) < minScrubbed {
			continue
		}
		// On a line like the one it is on now, or an ordinary word used as a community
		// would be found in half the descriptions on the device.
		for _, ln := range byFirst[s.first] {
			if replaceWhole(ln, s.Value, "") != ln {
				seen[s.Value] = true
				break
			}
		}
	}
	return len(seen)
}

// Template makes one template's readable copy again.
func (m *Remasker) Template(ctx context.Context, tenantID, id int64) error {
	if _, err := m.tenantKey(ctx, tenantID); err != nil {
		return err
	}
	wrote, err := m.st.RemaskTemplate(ctx, tenantID, id, m.vlt,
		func(src store.TemplateSource) (string, int, bool, error) {
			red, err := NewOneTimeRedactor(redactSpecsFor(m.reg, src.Platform))
			if err != nil {
				return "", 0, false, err
			}
			masked, found := red.RedactSecrets(splitBody(src.Raw))
			return strings.Join(masked, "\n"), countSecrets(found), exposed(src.Body, found) > 0, nil
		})
	if err != nil || !wrote {
		return err
	}
	m.note(tenantID, func(t *remaskTally) { t.templates++ })
	return nil
}

// Job makes one change's readable fields again.
func (m *Remasker) Job(ctx context.Context, tenantID, id int64) error {
	// The key is not used here. A node that cannot open it is the wrong one to be
	// sealing anything for this tenant.
	if _, err := m.tenantKey(ctx, tenantID); err != nil {
		return err
	}
	wrote, err := m.st.RemaskPushJob(ctx, tenantID, id, m.vlt,
		func(src store.PushJobSource) (store.MaskedPushJob, error) {
			var out store.MaskedPushJob
			vars, err := MaskVariables(m.reg, src.Raw, src.Variables)
			if err != nil {
				return out, err
			}
			for name, v := range vars {
				// Masked once is masked for good. What says a value is harmless is the
				// template around it, which somebody can have changed.
				if v == src.Variables[name] && LineHasSecret(src.Shown[name]) {
					vars[name] = src.Shown[name]
				}
				out.WasShown = out.WasShown || v != src.Variables[name] && !LineHasSecret(src.Shown[name])
			}
			out.Variables = vars
			if src.Own {
				if out.Body, _, err = MaskBody(m.reg, "", src.Raw); err != nil {
					return out, err
				}
			}
			scrub, err := newScrubber(nil, nil, nil, AllRedactSpecs(m.reg))
			if err != nil {
				return out, err
			}
			out.Error = scrub.message(src.Error)
			return out, nil
		})
	if err != nil || !wrote {
		return err
	}
	m.note(tenantID, func(t *remaskTally) { t.jobs++ })
	return nil
}

// Task makes one device's plan, rollback, verification and transcript again.
func (m *Remasker) Task(ctx context.Context, tenantID, id int64) error {
	key, err := m.tenantKey(ctx, tenantID)
	if err != nil {
		return err
	}
	wrote, err := m.st.RemaskPushTask(ctx, tenantID, id, m.vlt, func(t *store.PushTaskSource) (bool, error) {
		return remaskTask(t, key, m.reg)
	})
	if err != nil || !wrote {
		return err
	}
	m.note(tenantID, func(t *remaskTally) { t.tasks++ })
	return nil
}

// remaskTask masks a task's fields in place and reports whether any of them had shown a
// credential.
func remaskTask(t *store.PushTaskSource, key []byte, reg *drivers.Registry) (bool, error) {
	extra := redactSpecsFor(reg, t.Platform)
	negate := ""
	if d := reg.Get(t.Platform); d != nil {
		negate = d.Config.Push.Negate
	}
	device := NewRedactor(key, extra)
	red := device
	if t.JobKind != model.PushRestore {
		red = NewCallerRedactor(key, jobKeyScope(t.JobID), extra)
	}
	// Once a change has been applied its rollback is the difference between two
	// configurations read off the device, and is masked as they are. Until then it is the
	// caller's own lines, turned round.
	backRed := red
	for _, n := range t.Rollback.Notes {
		if n == model.NoteExact {
			backRed = device
		}
	}

	before := []string{t.Transcript, t.Error, t.Reason}
	for _, p := range []model.PushPlan{t.Plan, t.Rollback} {
		for _, l := range p.Lines {
			before = append(before, l.Text)
		}
		before = append(before, p.Refusals...)
	}
	for _, l := range t.Verification.Residual {
		before = append(before, l.Text)
	}

	planValues := remaskPlan(&t.Plan, t.PlanLines, red, negate)
	backValues := remaskPlan(&t.Rollback, t.RollbackLines, backRed, negate)
	values := append(append([]Secret{}, planValues...), backValues...)

	planShown, _ := redactPlanLines(t.PlanLines, red, negate)
	scrub, err := newScrubber(t.PlanLines, planShown, values, extra)
	if err != nil {
		return false, err
	}
	for i := range t.Verification.Residual {
		l := &t.Verification.Residual[i]
		if shown, ok := scrub.commands[strings.TrimSpace(l.Text)]; ok {
			l.Text = shown
		} else if one, _ := redactPlanLines([]model.PushPlanLine{*l}, red, negate); len(one) == 1 {
			*l = one[0]
		}
		l.Text = scrub.known(l.Text)
		l.Secret = LineHasSecret(l.Text)
	}
	t.Transcript = scrub.transcript(t.Transcript)
	t.Error = scrub.message(t.Error)
	t.Reason = scrub.message(t.Reason)

	return containsAny(before, values), nil
}

func containsAny(texts []string, values []Secret) bool {
	for _, v := range values {
		if v.part || len(v.Value) < minScrubbed {
			continue
		}
		for _, t := range texts {
			if replaceWhole(t, v.Value, "") != t {
				return true
			}
		}
	}
	return false
}

// remaskPlan masks a stored plan's lines from their originals, leaving everything else the
// plan recorded -- the counts, the risk, the notes -- as it was decided at the time.
func remaskPlan(p *model.PushPlan, raw []model.PushPlanLine, red *Redactor, negate string) []Secret {
	if len(p.Lines) == 0 && len(raw) == 0 {
		return nil
	}
	masked, found := redactPlanLines(raw, red, negate)

	// The stored rendering is the plan with this product's own commands around it, so the
	// two line up once those are set aside.
	var own []int
	for i, l := range p.Lines {
		if l.Op != model.PlanControl {
			own = append(own, i)
		}
	}
	var from []int
	for i, l := range masked {
		if l.Op != model.PlanControl {
			from = append(from, i)
		}
	}
	if len(raw) > 0 && len(own) == len(from) {
		for k, i := range own {
			src := masked[from[k]]
			p.Lines[i].Text, p.Lines[i].Section, p.Lines[i].Secret = src.Text, src.Section, src.Secret
		}
	} else {
		// No original, or one that no longer matches: what is shown is masked as it is.
		again, more := redactPlanLines(p.Lines, red, negate)
		p.Lines = again
		found = append(found, more...)
	}

	p.Secrets = 0
	var refusals []string
	for _, l := range p.Lines {
		if l.Secret {
			p.Secrets++
		}
		if l.Risk == model.RiskRefused && len(refusals) < 20 {
			refusals = append(refusals, strings.TrimSpace(l.Text))
		}
	}
	if len(p.Refusals) > 0 {
		p.Refusals = refusals
	}
	return found
}

// SetReload gives the remasker a way to read the driver files as they are on disk now.
func (m *Remasker) SetReload(fn func() (*drivers.Registry, error)) { m.reload = fn }

// Queue marks everything a tenant has stored as behind and starts on it. For after an
// operator has added a masking pattern to a driver file.
//
// It refuses while the files say something this process has not loaded. Adding the
// pattern and forgetting the restart is the likely mistake, and its result would be a
// history masked again without the pattern and reported as done.
func (m *Remasker) Queue(ctx context.Context, tenantID int64, audit *store.AuditEntry) (store.MaskingBacklog, error) {
	if m.reload != nil {
		reg, err := m.reload()
		if err != nil {
			return store.MaskingBacklog{}, fmt.Errorf("%w: they cannot be read: %v", ErrPatternsOutdated, err)
		}
		if MaskingRules(reg) != MaskingRules(m.reg) {
			return store.MaskingBacklog{}, ErrPatternsOutdated
		}
	}
	if outdated, err := m.st.MaskingOutdated(ctx, tenantID); err != nil {
		return store.MaskingBacklog{}, err
	} else if outdated {
		return store.MaskingBacklog{}, ErrPatternsOutdated
	}
	b, err := m.st.QueueRemask(ctx, tenantID, audit)
	if err == nil {
		m.Wake()
	}
	return b, err
}
