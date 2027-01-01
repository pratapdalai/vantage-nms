package model

import (
	"fmt"
	"strings"
	"time"
)

// Configuration push and restore: writing to the device.
//
// Everything before this subsystem read the network. This one changes it, and that
// single fact is what every decision in this file follows from.
//
// Five of them are worth stating plainly, because each is a place where the obvious
// implementation is wrong rather than merely crude.
//
//  1. Pasting a stored configuration into a device is NOT a restore. A configuration
//     CLI is additive: sending last month's running-config back does not remove the
//     lines added since, it merges with them, and the device ends in a state matching
//     neither. A restore is therefore either native -- the platform has a real
//     whole-configuration replace, and the result is exactly the stored version -- or
//     it is derived from a diff between what the device has NOW and the target, with
//     negations for what must go. The product says which of the two it did.
//
//  2. A plan is made against a specific configuration, and the device may move. The
//     plan records the hash of the capture it was computed from, and applying it
//     re-reads the device and refuses if that hash has changed. Optimistic concurrency,
//     against a network device: the alternative is a plan computed against Tuesday
//     being applied on Thursday to something else.
//
//  3. "The commands were accepted" is not "the change was made". Devices accept
//     configuration and decline to apply it, and they report a refusal in-band on the
//     same stream as everything else. So every command's reply is checked against the
//     platform's refusal markers, and afterwards the configuration is captured again
//     and compared with what was intended. A push reports success only when the device
//     can be seen to hold the intended configuration.
//
//  4. The change that locks you out is the one you cannot undo by hand. Where the
//     platform has a confirmed commit -- Junos, IOS-XE, EOS -- the change is applied
//     with a revert timer and confirmed only after the device has been seen to still
//     be reachable and the result verified. Where it has none, the plan says so in
//     those words, because an operator who knows will schedule differently.
//
//  5. A plan is rendered redacted and executed raw. The stored configuration holds
//     every credential on the device; the diff an operator reads holds keyed
//     fingerprints. Executing the redacted form would push the literal string
//     "[secret:password:a1b2c3]" into the device as somebody's password. So the plan is
//     sealed in both forms, the API only ever serves the redacted one, and a plan whose
//     raw body cannot be decrypted is refused rather than approximated.
//
// A sixth, about scope rather than safety: this is a configuration push tool, so it
// pushes configuration. A command that reboots, erases, reformats or repoints the boot
// image is refused at plan time whatever the operator typed. Those are not changes that
// can be verified, rolled back, or diffed, and a product that will send them has
// stopped being a configuration tool and become a remote-wipe tool with an audit log.

// PushKind is what a job is doing.
type PushKind string

const (
	// PushSnippet applies a set of configuration lines an operator wrote or stored as
	// a template. The common operational act: add a community, set an NTP server,
	// change a description across forty switches.
	PushSnippet PushKind = "snippet"
	// PushRestore makes a device match a stored version again. Far rarer, far more
	// dangerous, and the reason this subsystem had to wait for the diff engine.
	PushRestore PushKind = "restore"
)

// Valid reports whether k is a kind this build runs.
func (k PushKind) Valid() bool { return k == PushSnippet || k == PushRestore }

// Noun is how the kind is named in a sentence.
func (k PushKind) Noun() string {
	if k == PushRestore {
		return "restore"
	}
	return "push"
}

// PushJobState is where a whole job has got to.
type PushJobState string

const (
	// PushJobPlanning means the product is reading the devices and working out what it
	// would send. Nothing has been written.
	PushJobPlanning PushJobState = "planning"
	// PushJobPlanned means every device has a plan and the job is waiting to be
	// approved. This is the resting state, and it is where a job stays for as long as
	// nobody applies it: planning and applying are two acts on purpose.
	PushJobPlanned PushJobState = "planned"
	// PushJobApplying means it is running.
	PushJobApplying PushJobState = "applying"
	// PushJobPaused means the canary devices are done and the job is waiting for
	// somebody to look at them before the rest go.
	PushJobPaused PushJobState = "paused"
	// PushJobApplied means every device that was going to change did, and verified, unless
	// the job asked for nothing to be read back.
	PushJobApplied PushJobState = "applied"
	// PushJobPartial means some succeeded and some did not. Distinct from failed
	// because the estate is now in two states and that is the single most important
	// thing to tell somebody.
	PushJobPartial PushJobState = "partial"
	// PushJobFailed means nothing was applied.
	PushJobFailed PushJobState = "failed"
	// PushJobCancelled means somebody stopped it. A job cancelled while applying
	// becomes partial instead, because the devices already changed do not un-change.
	PushJobCancelled PushJobState = "cancelled"
)

// Valid reports whether s is a state this build stores.
func (s PushJobState) Valid() bool {
	switch s {
	case PushJobPlanning, PushJobPlanned, PushJobApplying, PushJobPaused,
		PushJobApplied, PushJobPartial, PushJobFailed, PushJobCancelled:
		return true
	}
	return false
}

// Terminal reports whether a job has finished moving.
func (s PushJobState) Terminal() bool {
	switch s {
	case PushJobApplied, PushJobPartial, PushJobFailed, PushJobCancelled:
		return true
	}
	return false
}

// Live reports whether the product is working on this job right now.
func (s PushJobState) Live() bool { return s == PushJobPlanning || s == PushJobApplying }

// PushTaskState is where one device has got to.
type PushTaskState string

const (
	PushTaskPending  PushTaskState = "pending"
	PushTaskPlanning PushTaskState = "planning"
	// PushTaskPlanned means there is something to send and it is ready.
	PushTaskPlanned PushTaskState = "planned"
	// PushTaskNoChange means the device already holds what was asked for. Recorded as
	// its own outcome rather than as success, because "we changed forty devices" and
	// "we changed twelve and thirty-eight already matched" are different reports and
	// only one of them is true.
	PushTaskNoChange PushTaskState = "no_change"
	// PushTaskBlocked means the product will not send this plan. The platform has no
	// restore strategy, the plan contains something refused outright, the device's
	// stored body cannot be decrypted. A refusal with a reason, which is why it is not
	// "failed".
	PushTaskBlocked  PushTaskState = "blocked"
	PushTaskApplying PushTaskState = "applying"
	// PushTaskApplied means the commands were accepted AND the configuration was read
	// back and matches. Nothing reaches this state on the strength of the device not
	// having complained.
	PushTaskApplied PushTaskState = "applied"
	// PushTaskUnverified means that something was sent and the product cannot say what
	// state the device is in: it could not be read afterwards, or it took part of the
	// change, or the session failed at the wrong moment. Deliberately not "applied": this
	// is the outcome that most needs a human, and rounding it up to success is how a
	// product loses the right to be believed.
	//
	// It is also what is recorded where nothing was to be read back, and then nothing has
	// gone wrong. PushVerification.Waived tells the two apart.
	PushTaskUnverified PushTaskState = "unverified"
	// PushTaskUnchecked is the second of those, in the counts that decide how a job goes on
	// and what it is called. No task is ever stored in it.
	PushTaskUnchecked PushTaskState = "unchecked"
	// PushTaskDrifted means the commands were accepted, the configuration was read
	// back, and it is not what was intended. The residual difference is stored.
	PushTaskDrifted PushTaskState = "drifted"
	// PushTaskReverted means a confirmed commit was armed and deliberately let go --
	// the verification failed, or the job was cancelled -- so the device put its own
	// configuration back.
	PushTaskReverted PushTaskState = "reverted"
	// PushTaskFailed means a command was refused, or the device could not be reached.
	PushTaskFailed PushTaskState = "failed"
	// PushTaskStale means the device's configuration changed between planning and
	// applying, so the plan no longer describes the device it was computed for.
	PushTaskStale PushTaskState = "stale"
	// PushTaskSkipped means the job stopped before reaching this device.
	PushTaskSkipped   PushTaskState = "skipped"
	PushTaskCancelled PushTaskState = "cancelled"
)

// Valid reports whether s is a task state this build stores.
func (s PushTaskState) Valid() bool {
	switch s {
	case PushTaskPending, PushTaskPlanning, PushTaskPlanned, PushTaskNoChange,
		PushTaskBlocked, PushTaskApplying, PushTaskApplied, PushTaskUnverified,
		PushTaskDrifted, PushTaskReverted, PushTaskFailed, PushTaskStale,
		PushTaskSkipped, PushTaskCancelled:
		return true
	}
	return false
}

// Changed reports whether the device was written to. Used to decide what a cancelled
// job becomes, and to answer "what did this touch" honestly: an unverified task
// changed the device even though nobody can say into what.
func (s PushTaskState) Changed() bool {
	switch s {
	case PushTaskApplied, PushTaskUnverified, PushTaskUnchecked, PushTaskDrifted, PushTaskReverted:
		return true
	}
	return false
}

// Succeeded reports whether this device ended where it was asked to be.
func (s PushTaskState) Succeeded() bool {
	return s == PushTaskApplied || s == PushTaskNoChange
}

// Terminal reports whether a task has finished moving.
func (s PushTaskState) Terminal() bool {
	switch s {
	case PushTaskNoChange, PushTaskBlocked, PushTaskApplied, PushTaskUnverified,
		PushTaskDrifted, PushTaskReverted, PushTaskFailed, PushTaskStale,
		PushTaskSkipped, PushTaskCancelled:
		return true
	}
	return false
}

// taskStateHelp is the sentence the UI shows beside an outcome. Written for somebody
// reading the job at 2am who did not plan it.
var taskStateHelp = map[PushTaskState]string{
	PushTaskPending:    "Waiting its turn.",
	PushTaskPlanning:   "Reading the device to work out what would be sent.",
	PushTaskPlanned:    "There is something to send, and it has not been sent.",
	PushTaskNoChange:   "The device already holds what was asked for. Nothing was sent.",
	PushTaskBlocked:    "The product refused to send this. The reason is on the task.",
	PushTaskApplying:   "Being sent now.",
	PushTaskApplied:    "Sent, and the configuration was read back and matches.",
	PushTaskUnverified: "Sent, or sent in part, and what state the device is in is not known. The reason is on the device — this one needs a person.",
	PushTaskUnchecked:  "Sent, and every command was accepted. The configuration was not read back, as asked, so nothing shows that it took effect.",
	PushTaskDrifted:    "Sent and accepted, but the configuration read back is not what was intended. The difference is below.",
	PushTaskReverted:   "A revert timer was armed and deliberately let expire, so the device put its own configuration back.",
	PushTaskFailed:     "A command was refused, or the device could not be reached.",
	PushTaskStale:      "The device's configuration changed after the plan was made, so the plan no longer describes it. Nothing was sent.",
	PushTaskSkipped:    "The job stopped before reaching this device.",
	PushTaskCancelled:  "Cancelled before it was sent.",
}

// Describe explains a task state in one sentence.
func (s PushTaskState) Describe() string {
	if h, ok := taskStateHelp[s]; ok {
		return h
	}
	return "An outcome this build does not have a description for."
}

// PushRisk is how much damage a plan could do.
//
// Classified from the plan's own lines, by rules compiled into Go rather than declared
// in a driver file. That is the same decision the redaction baseline made and for the
// same reason: no edit to a YAML file should be able to stop the product warning
// somebody that they are about to shut an interface.
type PushRisk string

const (
	// RiskSafe is a plan of ordinary configuration.
	RiskSafe PushRisk = "safe"
	// RiskSensitive is a plan that touches something the product itself depends on --
	// SNMP, syslog, the neighbour protocols -- or ordinary routing and naming. It will
	// go ahead; it is worth reading first.
	RiskSensitive PushRisk = "sensitive"
	// RiskDangerous is a plan that could take the device off the network or lock
	// everyone out of it: an interface shutdown, an access list on the management path,
	// a change to the accounts or the AAA configuration, the removal of a routing
	// protocol. It still goes ahead -- these are real changes that real people need to
	// make -- but nothing about the product will pretend it is routine.
	RiskDangerous PushRisk = "dangerous"
	// RiskRefused is a plan this product will not send at all. See the file comment:
	// reboot, erase, reformat, repoint the boot image. Not configuration.
	RiskRefused PushRisk = "refused"
)

var riskOrder = map[PushRisk]int{RiskSafe: 0, RiskSensitive: 1, RiskDangerous: 2, RiskRefused: 3}

// Worse returns whichever of the two risks is higher.
func (r PushRisk) Worse(other PushRisk) PushRisk {
	if riskOrder[other] > riskOrder[r] {
		return other
	}
	return r
}

// AtLeast reports whether r is as bad as floor or worse.
func (r PushRisk) AtLeast(floor PushRisk) bool { return riskOrder[r] >= riskOrder[floor] }

// Valid reports whether r is a classification this build assigns.
func (r PushRisk) Valid() bool {
	switch r {
	case RiskSafe, RiskSensitive, RiskDangerous, RiskRefused:
		return true
	}
	return false
}

var riskHelp = map[PushRisk]string{
	RiskSafe:      "Ordinary configuration. Nothing here is known to be able to take the device off the network.",
	RiskSensitive: "Touches routing, naming, or something this product depends on to monitor the device.",
	RiskDangerous: "Could take the device off the network or lock everyone out of it. Read every line.",
	RiskRefused:   "This product will not send it. Reboots, erases, reformats and boot-image changes are not configuration.",
}

// Describe explains a risk level in one sentence.
func (r PushRisk) Describe() string {
	if h, ok := riskHelp[r]; ok {
		return h
	}
	return "An unclassified change."
}

// AllPushRisks lists the levels in order, for the UI's legend.
func AllPushRisks() []PushRisk {
	return []PushRisk{RiskSafe, RiskSensitive, RiskDangerous, RiskRefused}
}

// Plan notes are the published vocabulary of what the product wants to say about a
// plan before anybody approves it.
//
// They are constants rather than free text for the same reason the projection notes in
// reporting are: these strings appear in the API, in the UI's banners, in the audit
// trail and in a harness, and a product whose warnings are composed per call site ends
// up warning in four slightly different wordings, one of which is wrong.
const (
	// NoteDerived is on every diff-driven plan. It is the most important note in the
	// list: it marks the difference between "the device will hold exactly this stored
	// version" and "the device will hold the product's reading of how to get there".
	NoteDerived = "the commands were derived from a diff, not taken from the stored file"
	// NoteExact is on a native replace. The stronger claim, and only made where the
	// platform really does make it.
	NoteExact = "the platform replaces its whole configuration atomically, so the result is exactly the stored version"
	// NoteNoConfirm is on every plan for a platform with no confirmed commit.
	NoteNoConfirm = "this platform cannot undo the change by itself: if it removes the collector's path to the device, nothing here can put it back"
	// NoteConfirmArmed says a revert timer will be armed.
	NoteConfirmArmed = "a revert timer will be armed, and the change confirmed only after the device is seen to still be reachable and the result verified"
	// NoteConfirmUnread is the same for a job that is not to read anything back.
	NoteConfirmUnread = "a revert timer will be armed, and the change confirmed once the device has answered a new connection, without reading back what it then holds"
	// NoteNotSaved is on a plan that will not be written to non-volatile storage.
	NoteNotSaved = "the change will not be saved, so it is lost at the next reload"
	// NoteManagement is the one that stops outages.
	NoteManagement = "this plan changes the configuration block that carries the address the collector reaches this device on"
	// NoteSecrets says the plan carries credentials, so the copy on screen is masked
	// and the copy sent is not.
	NoteSecrets = "this plan carries credentials: what is shown here is masked, and what is sent is not"
	// NoteOrdering is on a diff-driven plan of more than one section.
	NoteOrdering = "the order of sections is the product's reading of the diff, not the device's own"
	// NoteLeaving is on a restore that goes from inside a block to somewhere else.
	NoteLeaving = "exit is sent until the device's prompt says it has left a block, which can take fewer than are shown"
	// NoteNoStrategy is on a platform that has no generated restore.
	NoteNoStrategy = "this platform has no generated restore, so nothing can be planned from a stored version"
	// NoteUnreadable is on a device whose current configuration could not be read.
	NoteUnreadable = "the device's current configuration could not be read, so there is nothing to plan against"
	// NoteServerLost is on a device that a server was changing when it stopped.
	NoteServerLost = "the server applying this change stopped in the middle of it, so nobody can say what state the device is in. " +
		"If the platform has a revert timer and it was running, the device puts its own configuration back."
	// NoteConfirmLost is on a device that was told to keep a change and did not answer.
	NoteConfirmLost = "the session failed as the change was being confirmed, so nobody can say whether the device keeps the change " +
		"or puts its own configuration back when the revert timer runs out. Look at the device after that."
	// NoteNotChecked is why a device was not verified in a job that asked for that.
	NoteNotChecked = "verification was turned off for this job"
	// NoteLapsed is on a job that was approved and that no server went on with.
	NoteLapsed = "No server went on with this change in time, so what had not been sent by then was left out: " +
		"an approval does not hold for ever, and nothing is sent long after anybody expects it. Ask for the change again."
	// NoteNobodyPushes follows it where that is because no server applies changes.
	NoteNobodyPushes = "No running server applies changes: set push.enabled on at least one."
	// NoteLeftOut is on the devices of such a job that nothing was sent to.
	NoteLeftOut = "no server went on with the change in time, so nothing was sent to this device"
	// NoteTimerShort is on a plan whose lines are typed while the revert timer runs, and may take
	// longer than that.
	NoteTimerShort = "the revert timer starts before the first line is typed, and at a careful guess this plan takes more than half of it: " +
		"ask for the change with a longer timer, or the device puts its own configuration back before the change is complete"
	// NoteResultLost is on a device whose outcome could not be stored.
	NoteResultLost = "what became of this device could not be recorded, because the database did not answer. Look at the device."
	// NoteSealed is on a target version whose raw body cannot be decrypted.
	NoteSealed = "the stored configuration cannot be decrypted with the current key, so it cannot be sent"
	// NoteNoPush is on a platform this build will not write to.
	NoteNoPush = "this platform is not one this build writes to"
	// NoteMaintenance says the devices are inside a declared maintenance window.
	NoteMaintenance = "the devices are inside a declared maintenance window"
	// NoteNoMaintenance is the other half of that, and the useful one: a change outside
	// a window will page whoever is on call when the device bounces.
	NoteNoMaintenance = "no maintenance window is open for these devices, so anything that bounces will raise alerts and notify"
	// NoteLarge is on a plan big enough that nobody is going to read it line by line.
	NoteLarge = "this plan is large enough that reviewing it line by line is unlikely: consider restoring in sections"
	// NoteEmptySection is the honest admission about a derived removal whose section
	// header could not be determined.
	NoteEmptySection = "some removals could not be placed in a configuration block, so they are sent at the top level"
	// NoteUncheckable is why a change that was accepted is neither verified nor not.
	NoteUncheckable = "the device accepted every command, and its configuration does not show whether they took effect"
)

// PushPlanOp is what one line of a plan does.
type PushPlanOp string

const (
	// PlanSection enters a configuration block. Not a change in itself; it is what
	// makes the changes under it land in the right place.
	PlanSection PushPlanOp = "section"
	// PlanAdd sends a configuration line.
	PlanAdd PushPlanOp = "add"
	// PlanRemove negates one.
	PlanRemove PushPlanOp = "remove"
	// PlanControl is the product's own scaffolding: entering configuration mode,
	// committing, saving. Shown because an operator reading a plan should see every
	// byte that will be sent, including the parts the product chose.
	PlanControl PushPlanOp = "control"
)

// PushPlanLine is one line the product would send.
type PushPlanLine struct {
	Op PushPlanOp `json:"op"`
	// Text is the command. In anything the API serves this is the REDACTED form; the
	// raw form lives sealed and never leaves the collector.
	Text string `json:"text"`
	// Section is the configuration block this line sits in, for grouping on screen.
	Section string `json:"section,omitempty"`
	// Risk is this line's own classification, so a dangerous plan can be read for the
	// two lines that made it dangerous rather than in full.
	Risk PushRisk `json:"risk,omitempty"`
	// Why names the rule that classified it, in words. Empty on a safe line.
	Why string `json:"why,omitempty"`
	// Secret marks a line carrying a credential.
	Secret bool `json:"secret,omitempty"`

	// Around is where the line stood in the configuration it came from. It is raw text,
	// kept in the sealed copy of a plan and never in what a reader is given.
	Around *LineSurroundings `json:"around,omitempty"`
}

// LineSurroundings is what masking has to know about a line that has been taken out of
// its configuration. "community X;" is a password under "snmp" and a route tag under
// "policy-options", and one line of a private key is known by the lines before it.
type LineSurroundings struct {
	// Within is every enclosing block, outermost first.
	Within []string `json:"within,omitempty"`
	Named  string   `json:"named,omitempty"`
	// Prose marks a line of a banner, Prompted the answer to a password prompt, Wrapped
	// a value broken off from its command, and Block a line of a key or a certificate.
	Prose    bool        `json:"prose,omitempty"`
	Prompted bool        `json:"prompted,omitempty"`
	Wrapped  bool        `json:"wrapped,omitempty"`
	Block    SecretClass `json:"block,omitempty"`
}

// PushPlan is everything the product would do to one device.
type PushPlan struct {
	// Strategy is "replace", "diff" or "none" -- see drivers.RestoreStrategy. On a
	// snippet it is the operator's own lines, and the field reads "snippet".
	Strategy string `json:"strategy"`

	Lines []PushPlanLine `json:"lines"`

	Adds    int `json:"adds"`
	Removes int `json:"removes"`

	Risk PushRisk `json:"risk"`
	// Notes is the vocabulary above, in the order the product wants them read.
	Notes []string `json:"notes,omitempty"`

	// Refusals name, in full, the lines the product will not send. A blocked plan says
	// which line blocked it, because "refused" without the line is not actionable.
	Refusals []string `json:"refusals,omitempty"`

	// BaseHash is the comparable hash of the capture this plan was computed against.
	// Re-read at apply time; a mismatch makes the task stale rather than applying a
	// plan to a device it no longer describes.
	BaseHash string `json:"base_hash,omitempty"`

	// Secrets is how many lines carry credentials.
	Secrets int `json:"secrets"`

	// Truncated marks a plan longer than the cap. Stored and shown, never silently
	// trimmed: a plan missing its last four hundred lines would apply as a different
	// change from the one that was approved.
	Truncated bool `json:"truncated,omitempty"`
}

// Empty reports whether there is nothing to send.
func (p PushPlan) Empty() bool { return p.Adds == 0 && p.Removes == 0 }

// Summary is the one-line description of a plan.
func (p PushPlan) Summary() string {
	switch {
	case p.Empty():
		return "nothing to send"
	case p.Adds > 0 && p.Removes > 0:
		return fmt.Sprintf("%d to add, %d to remove", p.Adds, p.Removes)
	case p.Adds > 0:
		return fmt.Sprintf("%d to add", p.Adds)
	default:
		return fmt.Sprintf("%d to remove", p.Removes)
	}
}

// HasNote reports whether a note is on the plan.
func (p PushPlan) HasNote(note string) bool {
	for _, n := range p.Notes {
		if n == note {
			return true
		}
	}
	return false
}

// PushOptions are an operator's choices for a job. Every default here is the cautious
// one; a product whose defaults are convenient is a product that will one day be
// convenient about an estate of four hundred switches.
type PushOptions struct {
	// Confirm asks for a revert timer where the platform has one. Default true. A plan
	// against a platform without one carries NoteNoConfirm whatever this says, because
	// the option cannot create a capability the device does not have.
	Confirm bool `json:"confirm"`
	// ConfirmMinutes is how long the device waits before putting its own configuration
	// back. Five by default: long enough for the product to re-read and verify over a
	// slow link, short enough that a lost device is back before anyone is paged.
	ConfirmMinutes int `json:"confirm_minutes"`

	// Save writes the change to non-volatile storage after it verifies. Default true,
	// and deliberately AFTER verification: saving a change that turns out to be wrong
	// removes the last thing that would have fixed it, which is a power cycle.
	Save bool `json:"save"`

	// StopOnError stops the job at the first device that fails. Default true. The
	// alternative -- carrying on -- is right for a push of forty harmless descriptions
	// and wrong for everything else, and the wrong one must be chosen rather than
	// inherited.
	StopOnError bool `json:"stop_on_error"`

	// Canary pauses the job after this many devices have been applied, so somebody can
	// look at the network before the rest go. Zero means no pause.
	Canary int `json:"canary"`

	// Concurrency is how many devices are written to at once. One by default, and that
	// is not timidity: a configuration push holds an interactive session, changes
	// routing, and is verified by a second read. Twenty at once across an estate that
	// shares a path means the twentieth device is being changed through a network the
	// first nineteen just altered.
	Concurrency int `json:"concurrency"`

	// Verify re-reads the configuration afterwards and compares it with the intent.
	// Default true, and turning it off is recorded on the job: an unverified push is a
	// claim rather than a fact, and six months later somebody will want to know which
	// of the two this was. Without it a change is confirmed and saved once the device
	// has let the product in again.
	Verify bool `json:"verify"`
}

// DefaultPushOptions are the cautious ones.
func DefaultPushOptions() PushOptions {
	return PushOptions{
		Confirm:        true,
		ConfirmMinutes: 5,
		Save:           true,
		StopOnError:    true,
		Canary:         0,
		Concurrency:    1,
		Verify:         true,
	}
}

// Normalise clamps the options to what this build will act on.
func (o *PushOptions) Normalise() {
	if o.ConfirmMinutes < 1 {
		o.ConfirmMinutes = 1
	}
	if o.ConfirmMinutes > MaxConfirmMinutes {
		o.ConfirmMinutes = MaxConfirmMinutes
	}
	if o.Concurrency < 1 {
		o.Concurrency = 1
	}
	if o.Concurrency > MaxPushConcurrency {
		o.Concurrency = MaxPushConcurrency
	}
	if o.Canary < 0 {
		o.Canary = 0
	}
}

// Summary describes the options in the words the provenance card uses.
func (o PushOptions) Summary() []string {
	out := make([]string, 0, 6)
	if o.Confirm {
		out = append(out, fmt.Sprintf("revert timer of %d minute%s where the platform has one",
			o.ConfirmMinutes, plural(o.ConfirmMinutes)))
	} else {
		out = append(out, "no revert timer, by request")
	}
	if o.Verify {
		out = append(out, "configuration read back and compared afterwards")
	} else {
		out = append(out, "not verified afterwards, by request")
	}
	if o.Save && o.Verify {
		out = append(out, "saved after it verifies")
	} else if o.Save {
		out = append(out, "saved once the device has answered a new connection")
	} else {
		out = append(out, "not saved, so lost at the next reload")
	}
	if o.StopOnError {
		out = append(out, "stops at the first device that fails")
	} else {
		out = append(out, "carries on past a device that fails, by request")
	}
	if o.Canary > 0 {
		out = append(out, fmt.Sprintf("pauses after the first %d device%s", o.Canary, plural(o.Canary)))
	}
	out = append(out, fmt.Sprintf("%d device%s at a time", o.Concurrency, plural(o.Concurrency)))
	return out
}

func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}

// PushTemplate is a reusable set of configuration lines.
//
// Sealed like a configuration version, and for the same reason: a template that sets an
// SNMP community, a TACACS key or a local password is credential material the moment it
// is saved, and a product that stores it in a plain column has quietly built a second
// credential store with none of the first one's protections.
type PushTemplate struct {
	ID       int64  `json:"id"`
	TenantID int64  `json:"tenant_id"`
	Name     string `json:"name"`
	Notes    string `json:"notes,omitempty"`

	// Platform restricts the template to one platform, or is empty for any. Not a
	// safety feature so much as an honest one: "no shutdown" means the same thing
	// everywhere and "set system host-name" does not.
	Platform string `json:"platform,omitempty"`

	// Body is the REDACTED rendering. The raw body is sealed and never served.
	Body string `json:"body"`
	// Withheld reports that the body was masked under rules this build knows to be
	// incomplete and has not been masked again yet, so it is left out.
	Withheld bool `json:"withheld,omitempty"`

	Lines   int `json:"lines"`
	Secrets int `json:"secrets"`

	// Risk is the classification of the template's own lines, computed when it is
	// saved, so the list of templates can be read for the dangerous ones.
	Risk PushRisk `json:"risk"`

	// Variables are the placeholders the body uses, discovered when it is saved. An
	// operator filling in a job gets a field per variable rather than a free-text box
	// and a hope.
	Variables []string `json:"variables,omitempty"`

	CreatedBy string    `json:"created_by,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// PushJob is one operator's intent against a set of devices.
type PushJob struct {
	ID       int64    `json:"id"`
	TenantID int64    `json:"tenant_id"`
	Name     string   `json:"name"`
	Kind     PushKind `json:"kind"`

	State PushJobState `json:"state"`
	// Waiting reports a job that is approved and that no server is working on: the one it
	// was approved on applies no changes, or the one that had it is gone. Nothing is being
	// sent until a server that does takes it up.
	Waiting bool `json:"waiting,omitempty"`

	// TemplateID or SourceVersionID: a job is one or the other, never both, and the
	// schema enforces it. Empty once the template or the version has been deleted.
	TemplateID      *int64 `json:"template_id,omitempty"`
	SourceVersionID *int64 `json:"source_version_id,omitempty"`

	// TemplateName and SourceLabel are snapshots, kept so a job still reads correctly
	// after the template is edited or the version is pruned. The same discipline the
	// reporting subsystem settled on: a record of what was done must not be a view of
	// what is currently true.
	TemplateName string `json:"template_name,omitempty"`
	SourceLabel  string `json:"source_label,omitempty"`

	// Selector is the device scope as it was when the job was made.
	Selector Selector    `json:"selector"`
	Options  PushOptions `json:"options"`

	// Variables is a rendering of the values the operator supplied for the template's
	// placeholders, with any that lands where a credential goes masked. The values
	// themselves are sealed: store.PushJobVariables opens them for the planner.
	Variables map[string]string `json:"variables,omitempty"`
	// Withheld reports that the job's text was masked under rules this build knows to be
	// incomplete and has not been masked again yet, so it is left out.
	Withheld bool `json:"withheld,omitempty"`

	RequestedBy string    `json:"requested_by"`
	RequestedAt time.Time `json:"requested_at"`

	PlannedAt *time.Time `json:"planned_at,omitempty"`

	// ApprovedBy is who pressed apply. Separate from RequestedBy because the product
	// can be told to require that they differ -- four eyes on a change to production,
	// implemented with the roles that already exist.
	ApprovedBy string     `json:"approved_by,omitempty"`
	ApprovedAt *time.Time `json:"approved_at,omitempty"`

	StartedAt  *time.Time `json:"started_at,omitempty"`
	FinishedAt *time.Time `json:"finished_at,omitempty"`

	// Risk is the worst risk across every task, so a list of jobs can be read for the
	// one that matters.
	Risk PushRisk `json:"risk"`

	DevicesTotal    int `json:"devices_total"`
	DevicesChanged  int `json:"devices_changed"`
	DevicesNoChange int `json:"devices_no_change"`
	DevicesFailed   int `json:"devices_failed"`
	DevicesBlocked  int `json:"devices_blocked"`
	DevicesSkipped  int `json:"devices_skipped"`

	Error string `json:"error,omitempty"`
}

// Outcome is the one-line result of a finished job.
func (j PushJob) Outcome() string {
	unread := ""
	if !j.Options.Verify {
		unread = ", not read back, as asked"
	}
	switch j.State {
	case PushJobApplied:
		switch {
		case j.DevicesChanged == 0:
			return fmt.Sprintf("every device already matched (%d)", j.DevicesNoChange)
		case j.DevicesNoChange > 0:
			return fmt.Sprintf("%d changed, %d already matched", j.DevicesChanged, j.DevicesNoChange) + unread
		default:
			return fmt.Sprintf("%d changed", j.DevicesChanged) + unread
		}
	case PushJobPartial:
		out := fmt.Sprintf("%d changed", j.DevicesChanged)
		if j.DevicesFailed > 0 {
			out += fmt.Sprintf(", %d failed", j.DevicesFailed)
		}
		if j.DevicesSkipped > 0 {
			out += fmt.Sprintf(", %d not attempted", j.DevicesSkipped)
		}
		if j.DevicesFailed+j.DevicesSkipped == 0 {
			out += ", not all as intended"
		}
		return out
	case PushJobFailed:
		if j.DevicesBlocked > 0 && j.DevicesChanged == 0 {
			return fmt.Sprintf("nothing was sent: %d blocked", j.DevicesBlocked)
		}
		return "nothing was applied"
	case PushJobCancelled:
		return "cancelled"
	default:
		return string(j.State)
	}
}

// Pending reports whether this job still needs somebody to act.
func (j PushJob) Pending() bool { return j.State == PushJobPlanned || j.State == PushJobPaused }

// PushVerification is the comparison between what was intended and what the device
// holds afterwards. This is the product's evidence that it did what it said.
type PushVerification struct {
	// Checked is false where verification was turned off or the device could not be
	// read. The other fields mean nothing when it is false, which is why it exists
	// rather than being inferred from zero counts: "no difference" and "never looked"
	// are the two answers that must never look alike.
	Checked bool `json:"checked"`
	// Matches is the claim: the device now holds the intended configuration.
	Matches bool `json:"matches"`

	// Residual is what still differs, capped. On a restore this is the diff between
	// the device and the target version; on a snippet it is the lines that were sent
	// and cannot be found.
	Residual []PushPlanLine `json:"residual,omitempty"`

	ResidualAdds    int `json:"residual_adds"`
	ResidualRemoves int `json:"residual_removes"`

	// Unclear counts the lines of a snippet that the configuration says nothing about:
	// a setting that has its default value where defaults are not shown, a credential
	// the device keeps in a form of its own, a command that leaves no line behind.
	Unclear int `json:"unclear,omitempty"`

	// Reason is why verification could not be done, in words, when Checked is false.
	Reason string `json:"reason,omitempty"`

	// Waived reports a device that accepted the whole change, answered a new connection
	// after it, and was not read back because the job asked for that. Nothing went wrong
	// with it, which is what sets it apart from the other devices nobody verified.
	Waived bool `json:"waived,omitempty"`
}

// Verdict is the sentence a task's verification gets on screen.
func (v PushVerification) Verdict() string {
	switch {
	case !v.Checked && v.Reason != "":
		return v.Reason
	case !v.Checked:
		return "not verified"
	case v.Matches && v.Unclear > 0:
		return fmt.Sprintf("the device was read back and holds what could be checked; "+
			"for %d of the lines sent, its configuration does not say", v.Unclear)
	case v.Matches:
		return "the device was read back and holds the intended configuration"
	case v.ResidualAdds > 0 && v.ResidualRemoves > 0:
		return fmt.Sprintf("%d intended lines are missing and %d unintended lines are present",
			v.ResidualAdds, v.ResidualRemoves)
	case v.ResidualAdds > 0:
		return fmt.Sprintf("%d intended lines are missing", v.ResidualAdds)
	default:
		return fmt.Sprintf("%d unintended lines are present", v.ResidualRemoves)
	}
}

// PushTask is one device within a job.
type PushTask struct {
	ID       int64 `json:"id"`
	JobID    int64 `json:"job_id"`
	TenantID int64 `json:"tenant_id"`
	DeviceID int64 `json:"device_id"`

	// Hostname and Platform are snapshots taken when the job was planned, for the same
	// reason a report snapshots its subjects: a job that ran in March must still name
	// the device it ran against after somebody renames it in April.
	Hostname string `json:"hostname"`
	Platform string `json:"platform"`

	Seq   int           `json:"seq"`
	State PushTaskState `json:"state"`

	// Plan is the redacted rendering. The executable copy is sealed.
	Plan PushPlan `json:"plan"`

	// Rollback is what would undo this, computed at plan time from the same diff --
	// which is the only moment it can be computed honestly, because afterwards the
	// product would be deriving an undo from a state it has already changed.
	//
	// It is not applied automatically: on a platform with a confirmed commit the device
	// does the reverting, and on one without, an automatic rollback through a
	// connection the change may just have broken is a promise the product cannot keep.
	// It is stored, shown, and offered as a one-click new job.
	Rollback PushPlan `json:"rollback"`

	ConfirmMode string `json:"confirm_mode"`
	// ConfirmArmedAt records that a revert timer was started, and ConfirmUntil when it runs
	// out. Stored as the device is told to start it, because a collector that dies between
	// arming and confirming leaves a device that is about to put its own configuration back,
	// and the next operator needs to know that is what they are looking at. ConfirmUntil is
	// not known for a change that was made before it was recorded.
	ConfirmArmedAt *time.Time `json:"confirm_armed_at,omitempty"`
	ConfirmUntil   *time.Time `json:"confirm_until,omitempty"`
	ConfirmedAt    *time.Time `json:"confirmed_at,omitempty"`
	// TimerRunning says that this is so now: started, not confirmed, and not over yet.
	TimerRunning bool `json:"timer_running,omitempty"`

	// PreVersionID is the configuration captured immediately before the change, and it
	// is a precondition rather than a record: a device whose configuration cannot be
	// read cannot be rolled back, so it is not written to.
	PreVersionID  *int64 `json:"pre_version_id,omitempty"`
	PostVersionID *int64 `json:"post_version_id,omitempty"`

	Verification PushVerification `json:"verification"`

	// Transcript is what was sent and what came back, redacted, for diagnosis. The one
	// artifact that answers "what exactly did you do to my switch".
	Transcript string `json:"transcript,omitempty"`

	StartedAt  *time.Time `json:"started_at,omitempty"`
	FinishedAt *time.Time `json:"finished_at,omitempty"`

	Error string `json:"error,omitempty"`
	// Reason is why a task was blocked or skipped, in the vocabulary above.
	Reason string `json:"reason,omitempty"`
	// Withheld reports that what was planned, sent and answered was masked under rules this build knows to be
	// incomplete and has not been masked again yet, so it is left out.
	Withheld bool `json:"withheld,omitempty"`
}

// Unchecked reports a device that was not read back because that was asked for, and with
// which nothing went wrong.
func (t PushTask) Unchecked() bool { return t.State == PushTaskUnverified && t.Verification.Waived }

// NeedsAttention reports whether somebody has to do something about this device.
func (t PushTask) NeedsAttention() bool {
	return !t.State.Succeeded() && !t.Unchecked() && t.State != PushTaskSkipped && t.State != PushTaskCancelled
}

// Describe explains what became of this device in one sentence.
func (t PushTask) Describe() string {
	if t.Unchecked() {
		return PushTaskUnchecked.Describe()
	}
	return t.State.Describe()
}

// Caps on a push. Every one of these is a refusal rather than a truncation, except
// where the field says otherwise: a plan that was quietly shortened is a different
// change from the one somebody approved.
const (
	// MaxPlanLines caps one device's plan. A restore of a 9,000-line configuration onto
	// a device that has drifted a long way can produce a plan of thousands of commands,
	// and at that size a diff-driven restore is the wrong tool -- the honest answer is
	// a native replace or a console visit, and the product says so.
	MaxPlanLines = 4000
	// LargePlanLines is where NoteLarge appears. Not a limit: an admission that nobody
	// reads 500 commands line by line, so the product stops implying they will.
	LargePlanLines = 500
	// MaxTemplateBytes caps a stored template.
	MaxTemplateBytes = 256 << 10
	// MaxPushDevices caps one job's device count.
	MaxPushDevices = 500
	// MaxPushConcurrency caps how many devices are written to at once.
	MaxPushConcurrency = 16
	// MaxConfirmMinutes caps the revert timer. Two hours: beyond that the timer has
	// stopped being a safety net and become a scheduled outage.
	MaxConfirmMinutes = 120
	// MaxTranscriptBytes caps what is kept of a session.
	MaxTranscriptBytes = 128 << 10
	// MaxResidualLines caps a verification's stored difference.
	MaxResidualLines = 200
	// MaxPushVariables caps a template's placeholders.
	MaxPushVariables = 32
)

// PushVariableRe is the placeholder syntax a template uses. Deliberately not the Go
// template syntax: a configuration body is full of braces on Junos and full of dollars
// on anything with a password hash in it, and a syntax that collides with the content
// it is embedded in is a syntax that will one day substitute a hash.
//
// The form is {{name}}, name being letters, digits and underscores.
const PushVariablePattern = `\{\{([a-zA-Z][a-zA-Z0-9_]*)\}\}`

// BuiltinPushVariables are filled in from the device rather than by the operator. They
// are what make one template usable across an estate: a body that says
// "snmp-server location {{site}}" is one template, and forty copies of it are a
// maintenance problem.
var BuiltinPushVariables = map[string]string{
	"hostname": "The device's hostname, as this product holds it.",
	"mgmt_ip":  "The address the collector reaches the device on.",
	"site":     "The device's site.",
	"role":     "The device's role.",
	"platform": "The device's platform key.",
}

// IsBuiltinPushVariable reports whether a placeholder is filled in from the device.
func IsBuiltinPushVariable(name string) bool {
	_, ok := BuiltinPushVariables[name]
	return ok
}

// PushJobLabel is the name a job gets when the operator does not supply one.
func PushJobLabel(kind PushKind, subject string, n int) string {
	subject = strings.TrimSpace(subject)
	if subject == "" {
		subject = "configuration"
	}
	verb := kind.Noun()
	if verb != "" {
		verb = strings.ToUpper(verb[:1]) + verb[1:]
	}
	if n == 1 {
		return fmt.Sprintf("%s %s on one device", verb, subject)
	}
	return fmt.Sprintf("%s %s on %d devices", verb, subject, n)
}
