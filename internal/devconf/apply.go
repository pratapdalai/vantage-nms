package devconf

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/pratapdalai/vantage-nms/internal/drivers"
	"github.com/pratapdalai/vantage-nms/internal/model"
)

// Sending a plan to a device.
//
// Four properties, each of which is the answer to a way products in this space get it
// wrong.
//
//  1. Every command's reply is read and checked. Network CLIs report a refusal in-band,
//     on the same stream as everything else, and then carry on accepting the next
//     command. A pusher that writes forty lines and then looks for a prompt will have
//     the device refuse the third, accept the rest, and report success -- which is how
//     a half-applied configuration comes to be called a successful change. A refusal
//     stops the batch here.
//
//  2. The failure is characterised, not just reported. On Junos nothing has happened
//     until the commit, so a refused command leaves the device untouched. On IOS every
//     accepted line is already live, so a refused command leaves the device holding
//     part of a change nobody approved. Both are failures; only one of them needs
//     somebody to go and look, and the result says which it is.
//
//  3. Verification happens over a NEW connection. This is the one that matters most and
//     is easiest to get wrong. Reading the configuration back down the session that
//     made the change proves the device still has a TCP connection established before
//     the change -- which an access list applied to the VTY lines, a management address
//     change, or an SSH transport change will not disturb at all. The session would
//     report success on a device nobody can reach again. So the session that made the
//     change is closed, and a fresh one is opened to verify, because "can this device
//     still be managed" is the question and a new connection is the only thing that
//     asks it.
//
//  4. A revert timer is confirmed last, and only on evidence. The order is: arm, change,
//     close, reconnect, read back, compare -- and only then confirm. Anything that goes
//     wrong before the confirmation leaves the timer to expire, and the device puts its
//     own configuration back without anybody having to reach it.
//
//     The timer is only that for as long as it runs. What is sent after it has run out is
//     not undone by anything, so nothing is: neither a line of the change nor the command
//     that confirms it, which some platforms accept when there is nothing left to confirm.

// ErrCommandRefused is a device declining a configuration command.
var ErrCommandRefused = errors.New("the device refused a configuration command")

// heldBack is a command that was not sent, because it was too late for it or because it could
// not be recorded.
type heldBack struct{ why error }

func (h *heldBack) Error() string { return h.why.Error() }
func (h *heldBack) Unwrap() error { return h.why }

func wasHeldBack(err error) bool {
	var h *heldBack
	return errors.As(err, &h)
}

var (
	errTimerOver = errors.New("the device's revert timer was about to run out, or had")
	errTooLong   = errors.New("the time allowed for one device was over (push.timeout)")
)

// revertTimer is one that a device has been told to start. The device starts to count a moment
// after at, so it never puts its configuration back before over.
type revertTimer struct {
	at     time.Time // zero if there is none
	length time.Duration
}

func (r revertTimer) set() bool            { return !r.at.IsZero() }
func (r revertTimer) over() time.Time      { return r.at.Add(r.length) }
func (r revertTimer) spare() time.Duration { return min(r.length/10, 30*time.Second) }

// last is the last moment to send something. What is spared is for the answer.
func (r revertTimer) last() time.Time { return r.over().Add(-r.spare()) }

// ApplyResult is what happened in one configuration session.
type ApplyResult struct {
	// Transcript is what was sent and what came back, redacted, capped. The artifact
	// that answers "what exactly did you do to my switch".
	Transcript string

	// Sent is how many commands the device accepted.
	Sent int

	// Armed reports that a revert timer is running on the device. Carried out of here
	// so the caller knows that doing nothing is now a safe outcome, and that failing to
	// confirm is not a silent one.
	Armed bool

	// Timer is the revert timer. It is also set when the answer to the command that starts it
	// never came, and then it may be running.
	Timer revertTimer

	// Dirty reports that the device is holding part of a change, or may be. True when
	// something went wrong after the first command was accepted on a platform where lines
	// take effect as they are typed, and when nobody can say whether the first one was.
	// False when the very first command was refused, and on a platform where nothing
	// happens until a commit. The difference decides whether somebody has to go and look
	// at the device tonight, and whether it counts as one of the canary devices.
	Dirty bool

	// Unanswered reports that the command that makes a staged change live was sent and
	// that the session failed before the answer came. The device has all of the change or
	// none of it. Dirty is set as well.
	Unanswered bool
}

// Applier runs a plan against one open session.
type Applier struct {
	sess *Session
	d    *drivers.Driver

	// session is the configuration-session name on a platform that uses one, derived
	// from the job and task so that an abandoned session found on a device months later
	// can be traced back to what left it.
	session string

	opts model.PushOptions

	// scrub masks the configuration's own credentials in anything this session records or
	// reports. Always set: a session with no plan behind it still masks what it can
	// recognise.
	scrub *scrubber

	// now is the time of day. Not how long the program has been running, which on some systems
	// leaves out the time for which the computer was suspended.
	now func() time.Time
	// limit is when nothing more may be sent whatever the platform, or zero.
	limit time.Time
	// minute is one minute of a revert timer.
	minute time.Duration
	// arming is called right before the command that starts the revert timer. If it returns an
	// error, the command is not sent.
	arming func(context.Context, time.Duration) error

	timer   revertTimer
	entered string // the last command on the way into configuration mode
	tr      strings.Builder
	sent    int
	armed   bool
	dirty   bool
	lost    bool // the answer to a commit, see ApplyResult.Unanswered
	trimmed bool
}

// NewApplier prepares to send a plan. scrub masks what is recorded of it; nil means
// nothing is known about the plan, and only what can be recognised is masked.
func NewApplier(sess *Session, d *drivers.Driver, sessionName string, opts model.PushOptions,
	scrub *scrubber) (*Applier, error) {

	if scrub == nil {
		var err error
		if scrub, err = newScrubber(nil, nil, nil, d.Config.Redact); err != nil {
			return nil, err
		}
	}
	if sess != nil {
		sess.proceed = d.AsksToProceed
	}
	return &Applier{sess: sess, d: d, session: sessionName, opts: opts, scrub: scrub,
		now: wallClock, minute: time.Minute}, nil
}

func wallClock() time.Time { return time.Now().Round(0) }

// mayGoOn says whether there is time left to send something.
func (a *Applier) mayGoOn() error {
	switch now := a.now(); {
	case a.timer.set() && !now.Before(a.timer.last()):
		return &heldBack{errTimerOver}
	case !a.limit.IsZero() && !now.Before(a.limit):
		return &heldBack{errTooLong}
	}
	return nil
}

// arm sends what has the device start its revert timer. That it runs is noted before it is
// sent, here and by whoever has asked to be told: afterwards may be too late for both.
func (a *Applier) arm(ctx context.Context, send func() error) error {
	if err := a.mayGoOn(); err != nil {
		return err
	}
	length := time.Duration(max(a.opts.ConfirmMinutes, 1)) * a.minute
	if a.arming != nil {
		if err := a.arming(ctx, length); err != nil {
			return &heldBack{err}
		}
	}
	a.timer = revertTimer{at: a.now(), length: length}
	err := send()
	if errors.Is(err, ErrCommandRefused) || wasHeldBack(err) {
		a.timer = revertTimer{} // there is none
	}
	a.armed = err == nil
	return err
}

// within is a context that ends at a time of the clock.
func (a *Applier) within(ctx context.Context, until time.Time) (context.Context, context.CancelFunc) {
	return context.WithTimeout(ctx, until.Sub(a.now()))
}

// Confirming reports whether this applier will arm a revert timer.
func (a *Applier) Confirming() bool { return a.d.ConfirmSupported() && a.opts.Confirm }

// Result is what has happened so far.
func (a *Applier) Result() ApplyResult {
	return ApplyResult{
		Transcript: a.transcript(),
		Sent:       a.sent,
		Armed:      a.armed,
		Timer:      a.timer,
		Dirty:      a.dirty,
		Unanswered: a.lost,
	}
}

// Apply sends a plan: enters configuration mode, sends the body, arms the timer where
// there is one, and leaves configuration mode.
//
// It deliberately does NOT confirm or save. Both of those happen after the caller has
// reconnected and verified, which is the whole point of the design.
func (a *Applier) Apply(ctx context.Context, p Plan) error {
	push := a.d.Config.Push

	enter := push.Enter
	if a.Confirming() && len(push.ConfirmEnter) > 0 {
		enter = push.ConfirmEnter
	}
	into := func() error {
		for _, c := range enter {
			a.entered = substitute(c, a.opts, a.session)
			if err := a.send(ctx, a.entered); err != nil {
				return err
			}
		}
		return nil
	}
	// Past this point a refusal may leave the device holding part of a change, unless
	// the platform stages everything until a commit.
	stages := push.Commit != "" || a.Confirming()

	if a.Confirming() && len(push.ConfirmEnter) > 0 && push.ConfirmBegin == "" {
		// The timer is armed by the enter command itself: IOS-XE's
		// "configure terminal revert timer 5" opens configuration mode and starts the
		// clock in one command. A failure from here on must leave the timer running
		// rather than be tidied away, and a change that takes longer than the timer has
		// to stop: the device has undone the first part of it by then.
		//
		// Only when the driver has nothing else that arms it. A platform with a
		// confirm_begin -- Junos "commit confirmed 5", EOS "commit timer" -- arms on
		// the way OUT, and entering configuration mode there changes nothing on the
		// device. Recording it as armed at this point claimed a device was holding an
		// unconfirmed change when it was untouched, which put it in the loudest banner
		// in the product and reported a clean refusal as "reverted".
		if err := a.arm(ctx, into); err != nil {
			return err
		}
		var cancel context.CancelFunc
		ctx, cancel = a.within(ctx, a.timer.last())
		defer cancel()
	} else if err := into(); err != nil {
		return err
	}

	if err := a.body(ctx, p, stages); err != nil {
		return err
	}

	if a.Confirming() && push.ConfirmBegin != "" {
		// Junos arms on the way out: "commit confirmed 5" both applies the change and
		// starts the clock.
		if err := a.arm(ctx, func() error {
			return a.commit(ctx, substitute(push.ConfirmBegin, a.opts, a.session))
		}); err != nil {
			return err
		}
	} else if push.Commit != "" && !a.Confirming() {
		if err := a.commit(ctx, push.Commit); err != nil {
			return err
		}
	}

	for _, c := range push.Exit {
		// A failure to leave configuration mode politely does not change what was
		// applied, and reporting it as a failed push would be wrong. Recorded in the
		// transcript and otherwise ignored.
		a.record(c, a.runQuiet(ctx, c))
	}
	return nil
}

// commit sends the command that makes a staged change live.
//
// One that is refused has applied nothing, which is the cleanest failure in this
// subsystem: the device is exactly as it was. One whose answer never came may have applied
// everything.
func (a *Applier) commit(ctx context.Context, cmd string) error {
	err := a.send(ctx, cmd)
	if err != nil && !errors.Is(err, ErrCommandRefused) && !wasHeldBack(err) {
		a.lost, a.dirty = true, true
	}
	return err
}

// body sends the change itself, by whichever mechanism the strategy calls for.
func (a *Applier) body(ctx context.Context, p Plan, stages bool) error {
	push := a.d.Config.Push

	if p.Display.Strategy == drivers.RestoreReplace {
		// A whole-configuration load. The device is told to make itself equal to the
		// text, which is why this path sends the file rather than the plan: the plan
		// was the diff, and the diff was for the person approving it.
		// "load override terminal" answers with an instruction, not a prompt: the
		// device is now waiting for configuration and will not print a prompt again
		// until the load is ended. Reading until the prompt here waits for something
		// that is not coming, which cost this test thirty seconds before it failed.
		if err := a.sendLoose(ctx, push.ReplaceBegin); err != nil {
			return err
		}
		for _, ln := range strings.Split(p.Payload, "\n") {
			if err := a.mayGoOn(); err != nil {
				return err
			}
			if _, err := io.WriteString(a.sess.stdin, ln+"\n"); err != nil {
				return err
			}
			a.sent++
		}
		a.tr.WriteString(fmt.Sprintf("  [%d configuration lines loaded]\n",
			len(strings.Split(p.Payload, "\n"))))
		if push.ReplaceEnd != "" {
			// Ctrl-D ends a terminal load, and it is sent WITHOUT a newline -- a
			// newline after it is read by the CLI as the next command.
			if _, err := io.WriteString(a.sess.stdin, push.ReplaceEnd); err != nil {
				return err
			}
			reply, err := a.sess.readUntilPrompt(ctx, a.sess.opts.CommandTimeout)
			a.record("<end of load>", reply)
			if err == nil && a.sess.hungUp(reply) {
				err = errHungUp
			}
			if err != nil {
				return err
			}
			if a.d.IsCommandError(reply) {
				a.dirty = !stages
				return fmt.Errorf("%w: the device refused the configuration it was loaded with", ErrCommandRefused)
			}
		}
		return nil
	}

	// A plan this product made knows which blocks each command belongs in, and says so by
	// its indentation. One an operator typed may not be indented at all, and is sent as it
	// is written.
	planned := p.Display.Strategy == drivers.RestoreDiff
	if planned && a.sess.mode == "" {
		// What came was not the answer to the last command. The rest of it can be.
		if err := a.late(a.entered, a.sess.settle(ctx)); err != nil {
			return err
		}
	}
	top := a.sess.mode
	if planned && top == "" {
		return fmt.Errorf("%w: nothing was sent", ErrNoMode)
	}
	cmds := p.Commands()
	accepted := false
	for i := 0; i < len(cmds); i++ {
		var err error
		if planned && !isIndentedLine(cmds[i]) {
			err = a.leaveBlocks(ctx, top)
		}
		if err == nil {
			end := i
			if last, _, ok := textAt(cmds, i); ok {
				end = last
			}
			err = a.sendText(ctx, cmds[i:end+1])
			accepted = accepted || err == nil
			i = end
		}
		if err == nil && planned && a.sess.mode == "" {
			err = fmt.Errorf("%w after %s", ErrNoMode, a.showCommand(cmds[i]))
		}
		if err != nil {
			// Whatever went wrong, what was sent before it is on the device. If nothing was,
			// the device is as it was only if it said itself that it did not take this.
			said := errors.Is(err, ErrCommandRefused) && !errors.Is(err, errTextNotTaken) || wasHeldBack(err)
			a.dirty = !stages && (accepted || !said)
			return err
		}
	}
	return nil
}

// ErrNoMode is a device that is not, or not certainly, in configuration mode. What is sent
// to it then is not the change that was approved, whatever it does with it.
var ErrNoMode = errors.New("the device's prompt does not say that it is in configuration mode")

// maxLeaving is more blocks than any of these devices has one inside the other.
const maxLeaving = 12

// leaveBlocks sends "exit" until the device is where it was on entering configuration
// mode.
//
// A command is tried in the block the device is in before it is tried outside: "ip route"
// after a change inside a VRF is a route in that VRF. How many times to say "exit" cannot
// be known from the configuration, as on IOS it leads out of an address family into its
// router and out of an IP SLA probe all the way, and one too many leaves configuration
// mode. The prompt says where the device is.
func (a *Applier) leaveBlocks(ctx context.Context, top string) error {
	for n := 0; a.sess.mode != top; n++ {
		if a.sess.mode == "" {
			return fmt.Errorf("%w after %s", ErrNoMode, leaveCommand)
		}
		if n == maxLeaving {
			return fmt.Errorf("%w: %s -> still in (%s)", ErrCommandRefused, leaveCommand, a.sess.mode)
		}
		was := a.sess.mode
		if err := a.send(ctx, leaveCommand); err != nil {
			return err
		}
		if a.sess.mode == was && !a.sess.answered {
			// Perhaps that was the prompt from before. Said once more without knowing,
			// exit leads out of configuration mode.
			if err := a.late(leaveCommand, a.sess.readLate(ctx, a.sess.opts.CommandTimeout, leaveCommand)); err != nil {
				return err
			}
			if a.sess.mode == was && !a.sess.answered {
				return fmt.Errorf("%w: it did not answer to %s", ErrNoMode, leaveCommand)
			}
		}
	}
	return nil
}

// late is for what a device said about a command after it seemed to have answered.
func (a *Applier) late(cmd, said string) error {
	reply := trimEcho(said, cmd, a.sess.prompt)
	if strings.TrimSpace(reply) == "" {
		return nil
	}
	a.record(cmd, reply)
	if a.d.IsCommandError(reply) {
		return a.refused(cmd, reply)
	}
	return nil
}

// Confirm makes an armed change permanent. Called only after a fresh connection has
// read the configuration back and found what was intended.
//
// The answer has to come before the timer is over as well. After that nobody can say which of
// the two the device did first.
func (a *Applier) Confirm(ctx context.Context) error {
	if !a.Confirming() {
		return nil
	}
	if a.timer.set() {
		var cancel context.CancelFunc
		ctx, cancel = a.within(ctx, a.timer.over())
		defer cancel()
	}
	if err := a.send(ctx, substitute(a.d.Config.Push.ConfirmCommit, a.opts, a.session)); err != nil {
		return err
	}
	if a.timer.set() && !a.now().Before(a.timer.over()) {
		return errors.New("the device's revert timer had run out by the time it answered")
	}
	a.armed, a.timer = false, revertTimer{}
	return nil
}

// Abort gives up an armed change now rather than waiting for the timer.
//
// Errors are recorded and swallowed: the timer is the guarantee, and a device that will
// not take an abort will still revert on its own. Returning the error would make the
// caller report a failure to undo, when in fact the undo is simply going to take a few
// minutes longer.
func (a *Applier) Abort(ctx context.Context) {
	if !a.Confirming() || a.d.Config.Push.ConfirmAbort == "" {
		return
	}
	a.record("<abort>", a.runQuiet(ctx, substitute(a.d.Config.Push.ConfirmAbort, a.opts, a.session)))
}

// Save writes the change to non-volatile storage.
//
// After verification, never before. Saving a change that turns out to be wrong removes
// the last thing that would have fixed it, which is a power cycle: on a device whose
// startup configuration is still good, somebody with physical access can always get
// back. Saving first throws that away.
func (a *Applier) Save(ctx context.Context) error {
	push := a.d.Config.Push
	if push.Save == "" || !a.opts.Save {
		return nil
	}
	if err := a.send(ctx, push.Save); err != nil {
		return err
	}
	if push.SaveConfirm != "" {
		a.record(push.SaveConfirm, a.runQuiet(ctx, push.SaveConfirm))
	}
	return nil
}

// send runs one command and refuses to continue if the device objected.
func (a *Applier) send(ctx context.Context, cmd string) error {
	return a.sendText(ctx, []string{cmd})
}

// sendText is send for a command that goes on over several lines, such as a banner. The
// device prints no prompt until it has seen the end of it.
func (a *Applier) sendText(ctx context.Context, text []string) error {
	if err := a.mayGoOn(); err != nil {
		return err
	}
	reply, err := a.sess.RunText(ctx, text)
	if errors.Is(err, errTextNotTaken) {
		a.record(text[0], reply)
		if a.d.IsCommandError(reply) {
			return a.refused(text[0], reply)
		}
		return fmt.Errorf("%w: %s: %w", ErrCommandRefused, a.showCommand(text[0]), err)
	}
	last := len(text) - 1
	for _, ln := range text[:last] {
		a.record(ln, "")
	}
	a.record(text[last], reply)
	if err != nil {
		return fmt.Errorf("%s: %s", a.showCommand(text[0]), a.sess.Err(err))
	}
	if a.d.IsCommandError(reply) {
		return a.refused(text[0], reply)
	}
	a.sent += len(text)
	return nil
}

// refused is the error for a command the device would not take. It is stored on the task
// and shown to whoever opens it, so it quotes the command as the plan does.
func (a *Applier) refused(cmd, reply string) error {
	return fmt.Errorf("%w: %s -> %s", ErrCommandRefused, a.showCommand(cmd),
		firstLine(a.showReply(reply)))
}

// sendLoose sends a command that does not return to a prompt, and reads until the
// device falls silent instead. Used for the command that opens a terminal load.
func (a *Applier) sendLoose(ctx context.Context, cmd string) error {
	if err := a.mayGoOn(); err != nil {
		return err
	}
	if _, err := io.WriteString(a.sess.stdin, cmd+"\n"); err != nil {
		return err
	}
	reply, err := a.sess.readUntilQuiet(ctx, 30*time.Second)
	a.record(cmd, reply)
	if err != nil && reply == "" {
		return fmt.Errorf("%s: %s", a.showCommand(cmd), a.sess.Err(err))
	}
	if a.d.IsCommandError(reply) {
		return a.refused(cmd, reply)
	}
	a.sent++
	return nil
}

// runQuiet sends a command whose reply does not decide anything.
func (a *Applier) runQuiet(ctx context.Context, cmd string) string {
	reply, _ := a.sess.Run(ctx, cmd)
	return reply
}

// record appends to the transcript, redacting as it goes.
//
// Redacted here rather than on the way out, so that the raw credential is never held in
// a growing buffer that an error path might log. The cap is a cap on what is KEPT, and
// the fact that it was reached is kept too: a transcript that silently stops is one
// somebody will read as the session having stopped.
func (a *Applier) record(cmd, reply string) {
	if a.tr.Len() > model.MaxTranscriptBytes {
		a.trimmed = true
		return
	}
	a.tr.WriteString("> ")
	a.tr.WriteString(a.showCommand(cmd))
	a.tr.WriteString("\n")
	for _, ln := range strings.Split(strings.TrimRight(a.showReply(reply), "\n"), "\n") {
		if strings.TrimSpace(ln) == "" {
			continue
		}
		a.tr.WriteString("  ")
		a.tr.WriteString(ln)
		a.tr.WriteString("\n")
	}
}

// showCommand and showReply are a command and an answer as they may be stored.
//
// Two different sets of credentials have to come out: the one this session logged in
// with, and the ones in the configuration being sent. For a long time only the first did,
// under a comment that said both. Every credential a change carried was printed in the
// transcript of having sent it, and in the error if the device refused it.
func (a *Applier) showCommand(cmd string) string { return a.mask(a.scrub.command(cmd)) }

func (a *Applier) showReply(reply string) string { return a.mask(a.scrub.text(reply)) }

// mask removes the session's own credentials from a line bound for the transcript.
//
// This is the credential the collector authenticated with, which the device may echo
// back -- an enable password typed at a prompt is echoed by several platforms. It is
// NOT the same job as the scrubber, which masks the secrets inside the configuration;
// leaving either out puts a password in a column somebody can read.
func (a *Applier) mask(s string) string {
	if a.sess == nil {
		return s
	}
	for _, sec := range a.sess.secrets {
		if len(sec) >= 3 {
			s = strings.ReplaceAll(s, sec, "[redacted]")
		}
	}
	return s
}

func (a *Applier) transcript() string {
	s := a.tr.String()
	if a.trimmed {
		s += fmt.Sprintf("\n[transcript truncated at %d bytes]\n", model.MaxTranscriptBytes)
	}
	return s
}

func firstLine(s string) string {
	for _, ln := range strings.Split(s, "\n") {
		if t := strings.TrimSpace(ln); t != "" {
			return t
		}
	}
	return "(no reply)"
}

// SessionName is the configuration-session name used on a platform that has them.
//
// Derived from the job and task rather than random, so that a session left behind on a
// device -- by a collector that died between arming and confirming -- names the job
// that left it. "vantage-41-903" is a thing somebody can look up; a UUID is not.
func SessionName(jobID, taskID int64) string {
	return fmt.Sprintf("vantage-%d-%d", jobID, taskID)
}

// Verify compares what the device holds now with what was intended.
//
// Two different questions, depending on what was asked for:
//
//   - A restore has a target, so the question is whether the device now equals it, and
//     the answer is a diff. This is the strong case: the product can state what still
//     differs, line by line.
//
//   - A snippet has no target configuration, only lines that were sent. The question is
//     whether each of them can now be found. Weaker, and honestly weaker: a snippet
//     whose lines are all present may still have had side effects nobody asked for, and
//     the product does not claim otherwise.
//
// before is what the device held before the change, nil if that is not known. A device
// seldom shows a command exactly as it was typed, and what has changed since tells a line
// that was written down in another way from one that was ignored.
func Verify(intent Plan, target, before []string, after Prepared, d *drivers.Driver) model.PushVerification {
	v := model.PushVerification{Checked: true}

	if len(target) > 0 {
		// The restore case. What only separates blocks from one another is not compared:
		// no command puts it there.
		held, heldAt := sendable(after.Lines, d)
		wanted, wantedAt := sendable(target, d)
		edits, _ := Diff(held, wanted)
		aroundAfter := surroundings(after.Lines, d.Config.Redact)
		aroundTarget := surroundings(target, d.Config.Redact)
		for _, e := range edits {
			switch e.Op {
			case model.DiffAdd:
				// Present in the target, missing from the device: an intended line that
				// did not land.
				v.ResidualAdds++
				if len(v.Residual) < model.MaxResidualLines {
					v.Residual = append(v.Residual, model.PushPlanLine{
						Op: model.PlanAdd, Text: e.Text, Around: aroundTarget[wantedAt[e.NewNo-1]],
					})
				}
			case model.DiffRemove:
				v.ResidualRemoves++
				if len(v.Residual) < model.MaxResidualLines {
					v.Residual = append(v.Residual, model.PushPlanLine{
						Op: model.PlanRemove, Text: e.Text, Around: aroundAfter[heldAt[e.OldNo-1]],
					})
				}
			}
		}
		v.Matches = v.ResidualAdds == 0 && v.ResidualRemoves == 0
		return v
	}

	// The snippet case: every line that was meant to be added should be findable IN THE
	// BLOCK IT WAS MEANT FOR, and what was meant to go should be gone from it. What the
	// snippet itself took back later is not looked for: "no ip access-list X" followed by
	// the list again is how a list is replaced, and the list being there is the point.
	lines, checked := intent.Body, 0
	differs := func(op model.PushPlanOp, text string, around *model.LineSurroundings) {
		if len(v.Residual) < model.MaxResidualLines {
			v.Residual = append(v.Residual, model.PushPlanLine{Op: op, Text: text, Around: around})
		}
	}
	for i, p := range place(lines, held{lines: after.Lines, before: before}, d, NewRedactor(nil, d.Config.Redact)) {
		switch {
		case p.overtaken || p.standing == standsAside:
			continue
		case p.standing == standsUnclear:
			v.Unclear++
			continue
		case p.removal && p.standing == standsThere:
			v.ResidualRemoves++
			differs(model.PlanRemove, p.subject, lines[i].Around)
		case !p.removal && p.standing == standsMissing:
			v.ResidualAdds++
			differs(model.PlanAdd, lines[i].Text, lines[i].Around)
		}
		checked++
	}
	if checked == 0 && v.Unclear > 0 {
		// Every command was accepted, and the configuration does not show whether they
		// did anything. That is not a difference, and not agreement either.
		return model.PushVerification{Unclear: v.Unclear, Reason: model.NoteUncheckable}
	}
	v.Matches = v.ResidualAdds == 0 && v.ResidualRemoves == 0
	return v
}

// Unverified builds the verification of a push nobody could check, with the reason in
// words. Separate from the zero value on purpose: a verification that was never run and
// one that found no difference must never render alike.
func Unverified(reason string) model.PushVerification {
	return model.PushVerification{Checked: false, Reason: reason}
}
