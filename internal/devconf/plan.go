package devconf

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/pratapdalai/vantage-nms/internal/drivers"
	"github.com/pratapdalai/vantage-nms/internal/model"
)

// Turning an intention into commands.
//
// The whole subsystem rests on one observation, and it is worth stating again where the
// code that acts on it lives: a configuration CLI is ADDITIVE. Sending a stored
// running-config back to a device does not restore it. It merges. Lines added since the
// backup stay, because nothing told the device to remove them, and the device ends up
// in a state that matches neither the backup nor what it had before the paste.
//
// So a restore is planned, not pasted:
//
//	current configuration  --+
//	                         |--> diff --> removals (negated) + additions, by section
//	target version  ---------+
//
// and the removals are the half that every naive implementation leaves out.
//
// Three details in here are the difference between a plan that works and a plan that
// looks like it works:
//
//  1. A removed BLOCK is removed as a block. If the target has no "interface
//     GigabitEthernet1/0/25" and the device does, the plan is one line -- "no interface
//     GigabitEthernet1/0/25" -- and not that line's children negated one at a time
//     inside a block that is about to cease existing.
//
//  2. Within a block, removals go before additions. "no ip address 10.0.0.1 ..." then
//     "ip address 10.0.0.2 ..." is a renumber; the other order is a device with two
//     addresses or an error, depending on the platform.
//
//  3. A change is made inside its block. A plan that says "no description uplink"
//     without first saying "interface GigabitEthernet1/0/3" is a plan that removes the
//     global description, or more likely is refused -- and on the platforms where it is
//     refused, that is the lucky outcome.
//
// Everything a plan cannot be sure about is said out loud rather than smoothed over.
// The ordering of sections relative to each other is the product's reading of a diff
// and is marked as such; a derived plan is marked as derived; a native replace is
// marked as exact, because on that path the claim really is stronger.

// ErrNoStrategy is returned when the platform has no way to be restored.
var ErrNoStrategy = errors.New("this platform has no generated restore")

// ErrPlanTooLarge is returned rather than a shortened plan. A plan missing its last
// four hundred commands is a different change from the one that was approved, and the
// approval is the only thing standing between a template and four hundred devices.
var ErrPlanTooLarge = errors.New("the plan is larger than this build will send")

// ErrNothingToDo is returned when the device already holds what was asked for. Not an
// error in the ordinary sense -- the caller turns it into the "no change" outcome --
// but distinguished from an empty plan so that nothing can accidentally apply one.
var ErrNothingToDo = errors.New("the device already holds what was asked for")

// Plan is a planned change in the two forms the product needs, for the same reason a
// captured configuration has two: one is executed and one is read.
type Plan struct {
	// Body is the commands, raw. Sealed, never served, and on the diff and snippet
	// strategies it is what the executor sends.
	Body []model.PushPlanLine

	// Payload is the whole configuration to load, raw, and only on the replace
	// strategy. On that path the device is told to make itself equal to this text in
	// one operation, so the text rather than the commands is what goes.
	Payload string

	// Display is the redacted rendering: what the API serves and what somebody
	// approves. Its line texts are masked, its counts are the same, and its Notes are
	// the whole published vocabulary of what the product wants said about this plan.
	Display model.PushPlan

	// Rollback is the same thing in reverse, in its display form. On a restore it is
	// exact -- both sides are known, so reversing the diff is reversing a fact. On a
	// snippet it is an estimate, and it says so.
	Rollback model.PushPlan
	// RollbackBody is the raw form of the above.
	RollbackBody []model.PushPlanLine
}

// Commands returns the raw command list for the strategies that send commands.
func (p Plan) Commands() []string {
	out := make([]string, 0, len(p.Body))
	for _, l := range p.Body {
		if l.Op == model.PlanControl {
			// The executor builds control flow from the driver spec; these are carried
			// in the plan so that what is approved accounts for every byte that will be
			// sent, and skipped here so that nothing is sent twice. plan_test.go holds
			// the two in step.
			continue
		}
		out = append(out, l.Text)
	}
	return out
}

// DeviceContext is what the planner knows about the device it is planning for. Small on
// purpose: everything here is either needed to substitute a variable or needed to
// notice that the plan touches the way the product reaches the device.
type DeviceContext struct {
	DeviceID int64
	Hostname string
	Platform string
	MgmtIP   string
	Site     string
	Role     string
}

// PlanSnippet plans an operator's own configuration lines.
//
// The lines are sent as written. That is a deliberate limit on how clever this is: an
// operator who typed "switchport mode trunk" under an interface meant that, and a
// product that reordered, deduplicated or "corrected" it would be guessing at an
// intention it has in front of it in plain text.
//
// What it does do is work out which of the lines are already there. A snippet whose
// every line the device already holds is reported as no change rather than sent, which
// across forty devices is the difference between "12 changed, 28 already correct" and
// forty configuration sessions and a change record nobody can read.
func PlanSnippet(body string, d *drivers.Driver, dev DeviceContext,
	current Prepared, red *Redactor, opts model.PushOptions) (Plan, error) {

	if !d.SupportsPush() {
		return Plan{}, fmt.Errorf("%w: %s", ErrNoStrategy, model.NoteNoPush)
	}

	raw := splitBody(body)
	if len(raw) == 0 {
		return Plan{}, ErrNothingToDo
	}

	around := surroundings(raw, d.Config.Redact)
	lines := make([]model.PushPlanLine, len(raw))
	for i, text := range raw {
		lines[i] = model.PushPlanLine{Text: text, Around: around[i]}
		if isIndentedLine(text) {
			lines[i].Section = model.SectionOf(raw, i)
		}
	}
	if red == nil {
		red = NewRedactor(nil, d.Config.Redact)
	}
	at := place(lines, heldForPlanning(current.Lines, red), d, red)
	needed := 0
	for i := range lines {
		lines[i].Op = at[i].op
		// A line already present changes nothing, but it is still sent: entering
		// "interface GigabitEthernet1/0/3" on a device that already has that interface
		// is how the following lines reach it. Only the counting treats it as a no-op.
		//
		// One with a credential in it is never counted as present. Whoever may write a
		// change may not read the device's credentials, and "nothing to do" would tell
		// them that the one they typed is the one it has: a guess answered, without a
		// change being made or approved.
		if at[i].standing != standsAside && (!at[i].already || at[i].secret) {
			needed++
		}
	}
	if needed == 0 {
		return Plan{}, ErrNothingToDo
	}

	// The rollback for a snippet is an estimate and is labelled as one. Negating what
	// was added undoes an addition; it cannot restore a VALUE the snippet overwrote,
	// because the planner would have to know which existing line each new one replaced
	// and a configuration line does not carry that. The exact rollback is computed
	// after the push, from the configuration captured before it against the one
	// captured after -- which is the only moment both are facts.
	back := undo(lines, at, d)

	return finish(plan{
		strategy:  "snippet",
		body:      lines,
		rollback:  back,
		exactBack: false,
		baseHash:  current.Hash,
	}, d, dev, current, red, opts)
}

// undo estimates the commands that take a snippet back, last change first, each inside the
// blocks it was made in. What the device already had is left out, except where leaving it
// out would say what a credential is: see PlanSnippet.
func undo(lines []model.PushPlanLine, at []placed, d *drivers.Driver) []model.PushPlanLine {
	neg := d.Config.Push.Negate
	var back []model.PushPlanLine
	emit := func(l model.PushPlanLine, op model.PushPlanOp, text string) {
		back = append(back, model.PushPlanLine{Op: op, Text: text, Section: l.Section, Around: l.Around})
	}
	kept := func(p placed) bool { return p.already && !p.secret }

	if d.Config.Push.Syntax == drivers.SyntaxBlocks {
		// The blocks have to open and close, so they stay as they are.
		undone := false
		for i, l := range lines {
			switch words := strings.Fields(l.Text); {
			case at[i].part:
			case at[i].op == model.PlanSection:
				emit(l, model.PlanSection, l.Text)
			case at[i].op == model.PlanAdd && !kept(at[i]) && len(words) > 1 && words[0] == "set":
				undone = true
				emit(l, model.PlanRemove, l.Text[:indentOf(l.Text)]+"unset "+words[1])
			}
		}
		if !undone {
			return nil
		}
		return back
	}

	var in []int // the blocks the last command was put in
	for i := len(lines) - 1; i >= 0; i-- {
		l, p := lines[i], at[i]
		if p.part || p.op == model.PlanSection || !p.removal && kept(p) {
			continue
		}
		if verb, _, _ := strings.Cut(denegate(strings.TrimSpace(l.Text), neg), " "); verb == "default" {
			continue // what it cleared is in the version before, and no command brings it back
		}
		if d.Config.Push.Syntax == drivers.SyntaxStatements {
			// Written out from the top, so "edit" and "top" are not needed again.
			if p.undo != "" {
				op := model.PlanRemove
				if p.removal {
					op = model.PlanAdd
				}
				back = append(back, model.PushPlanLine{Op: op, Text: p.undo, Around: &model.LineSurroundings{}})
			}
			continue
		}
		if slices.ContainsFunc(p.blocks, func(h int) bool { return at[h].op == model.PlanAdd && !kept(at[h]) }) {
			continue // it goes with the block it is in
		}
		if !slices.Equal(in, p.blocks) {
			for _, h := range p.blocks {
				emit(lines[h], model.PlanSection, lines[h].Text)
			}
			in = p.blocks
		}
		switch {
		case p.removal:
			emit(l, model.PlanAdd, denegate(l.Text, neg))
		case p.undo != "":
			emit(l, model.PlanRemove, p.undo)
		default:
			emit(l, model.PlanRemove, negate(l.Text, neg))
		}
	}
	return back
}

// PlanRestore plans making a device match a stored version again.
func PlanRestore(targetRaw string, d *drivers.Driver, dev DeviceContext,
	current Prepared, red *Redactor, opts model.PushOptions) (Plan, error) {

	switch d.RestoreStrategy() {
	case drivers.RestoreNone:
		return Plan{}, fmt.Errorf("%w: %s", ErrNoStrategy, model.NoteNoStrategy)

	case drivers.RestoreReplace:
		// The platform can be told to make itself equal to the stored text, atomically.
		// The plan still SHOWS the diff, because that is what a person needs in order
		// to approve it, but the thing that is sent is the file -- and the claim the
		// product then makes is the stronger one: not "these commands should get you
		// there" but "the device will hold exactly this".
		target, err := Prepare(targetRaw, d, nil)
		if err != nil {
			return Plan{}, fmt.Errorf("read the stored configuration: %w", err)
		}
		shown, _, err := diffPlan(current.Lines, target.Lines, d)
		if err != nil {
			return Plan{}, err
		}
		if len(shown) == 0 {
			return Plan{}, ErrNothingToDo
		}
		return finish(plan{
			strategy:  drivers.RestoreReplace,
			body:      shown,
			payload:   target.Raw,
			rollback:  mustReverse(target.Lines, current.Lines, d),
			exactBack: true,
			baseHash:  current.Hash,
		}, d, dev, current, red, opts)

	default: // drivers.RestoreDiff
		target, err := Prepare(targetRaw, d, nil)
		if err != nil {
			return Plan{}, fmt.Errorf("read the stored configuration: %w", err)
		}
		body, _, err := diffPlan(current.Lines, target.Lines, d)
		if err != nil {
			return Plan{}, err
		}
		if len(body) == 0 {
			return Plan{}, ErrNothingToDo
		}
		return finish(plan{
			strategy:  drivers.RestoreDiff,
			body:      body,
			rollback:  mustReverse(target.Lines, current.Lines, d),
			exactBack: true,
			baseHash:  current.Hash,
		}, d, dev, current, red, opts)
	}
}

// PlanBetween derives the commands that would turn one configuration into another.
//
// Exported because the exact rollback is computed with it after a push has happened:
// the configuration captured before the change against the one captured after is two
// facts, and the commands between them are therefore a fact too. That is a far stronger
// artifact than anything the planner could produce beforehand, and it costs one call.
func PlanBetween(fromLines, toLines []string, d *drivers.Driver) ([]model.PushPlanLine, error) {
	lines, _, err := diffPlan(fromLines, toLines, d)
	return lines, err
}

func mustReverse(fromLines, toLines []string, d *drivers.Driver) []model.PushPlanLine {
	lines, _, err := diffPlan(fromLines, toLines, d)
	if err != nil {
		// A rollback that could not be computed is reported as absent rather than as
		// empty: an empty rollback reads as "nothing to undo", which on a change that
		// has just been made to a production device is the most misleading thing the
		// page could say.
		return nil
	}
	return lines
}

// plan is the planner's working value before the display forms are built.
type plan struct {
	strategy  string
	body      []model.PushPlanLine
	payload   string
	rollback  []model.PushPlanLine
	exactBack bool
	baseHash  string
}

// diffPlan is the core: the commands that turn fromLines into toLines.
func diffPlan(fromLines, toLines []string, d *drivers.Driver) ([]model.PushPlanLine, bool, error) {
	neg := d.Config.Push.Negate
	if neg == "" {
		neg = "no "
	}

	edits, truncated := Diff(fromLines, toLines)
	aroundFrom := surroundings(fromLines, d.Config.Redact)
	aroundTo := surroundings(toLines, d.Config.Redact)

	// A block that is gone in its entirety is removed as a block, and its children are
	// not negated one by one inside something that is about to stop existing. Finding
	// them first is what makes the grouping below able to drop them.
	removedBlocks := map[string]bool{}
	addedBlocks := map[string]bool{}
	for _, e := range edits {
		switch e.Op {
		case model.DiffRemove:
			if !isIndentedLine(e.Text) && e.OldNo > 0 && blockHasChildren(fromLines, e.OldNo-1) {
				removedBlocks[sectionName(e.Text)] = true
			}
		case model.DiffAdd:
			if !isIndentedLine(e.Text) && e.NewNo > 0 && blockHasChildren(toLines, e.NewNo-1) {
				addedBlocks[sectionName(e.Text)] = true
			}
		}
	}

	type group struct {
		section string
		// header is set when the block itself is being created, so the section line is
		// an addition rather than navigation.
		header  string
		around  *model.LineSurroundings
		removes []model.PushPlanLine
		adds    []model.PushPlanLine
	}
	var order []string
	groups := map[string]*group{}
	at := func(section string) *group {
		g, ok := groups[section]
		if !ok {
			g = &group{section: section}
			groups[section] = g
			order = append(order, section)
		}
		return g
	}

	for _, e := range edits {
		if e.Op == model.DiffEqual {
			continue
		}
		var section string
		var opener *model.LineSurroundings
		switch e.Op {
		case model.DiffAdd:
			section = model.SectionOf(toLines, e.NewNo-1)
			opener = aroundTo[sectionStart(toLines, e.NewNo-1)]
		case model.DiffRemove:
			section = model.SectionOf(fromLines, e.OldNo-1)
			opener = aroundFrom[sectionStart(fromLines, e.OldNo-1)]
		}
		if !isIndentedLine(e.Text) {
			// An unindented line belongs to the top level, not to the block it opens.
			section = ""
		}

		switch e.Op {
		case model.DiffRemove:
			if section != "" && removedBlocks[section] {
				continue // the whole block is being removed; see above
			}
			if !isIndentedLine(e.Text) && blockHasChildren(fromLines, e.OldNo-1) {
				// The block header itself. One negation removes the block and
				// everything under it.
				g := at("")
				g.removes = append(g.removes, model.PushPlanLine{
					Op: model.PlanRemove, Text: negate(e.Text, neg), Around: aroundFrom[e.OldNo-1],
				})
				continue
			}
			g := at(section)
			if g.around == nil {
				g.around = opener
			}
			g.removes = append(g.removes, model.PushPlanLine{
				Op: model.PlanRemove, Section: section, Text: negate(e.Text, neg), Around: aroundFrom[e.OldNo-1],
			})

		case model.DiffAdd:
			if !isIndentedLine(e.Text) && blockHasChildren(toLines, e.NewNo-1) {
				// The block header of a block being created. Recorded as the group's
				// header so the children land inside it.
				g := at(sectionName(e.Text))
				g.header, g.around = e.Text, aroundTo[e.NewNo-1]
				continue
			}
			g := at(section)
			if g.around == nil {
				g.around = opener
			}
			g.adds = append(g.adds, model.PushPlanLine{
				Op: model.PlanAdd, Section: section, Text: e.Text, Around: aroundTo[e.NewNo-1],
			})
		}
	}

	var out []model.PushPlanLine
	for _, name := range order {
		g := groups[name]
		if len(g.removes) == 0 && len(g.adds) == 0 && g.header == "" {
			continue
		}
		switch {
		case g.header != "":
			out = append(out, model.PushPlanLine{
				Op: model.PlanSection, Text: g.header, Section: name, Around: g.around,
			})
		case name != "":
			// Navigation into an existing block, so that the changes under it land
			// there. Sent, but not counted as a change.
			out = append(out, model.PushPlanLine{
				Op: model.PlanSection, Text: name, Section: name, Around: g.around,
			})
		}
		// Removals before additions, within the block. See the file comment: the other
		// order renumbers an interface by giving it two addresses.
		out = append(out, g.removes...)
		out = append(out, g.adds...)
	}

	if len(out) > model.MaxPlanLines {
		return nil, truncated, fmt.Errorf("%w: %d commands, limit %d",
			ErrPlanTooLarge, len(out), model.MaxPlanLines)
	}
	return out, truncated, nil
}

// finish builds the display forms, classifies the risk and attaches the notes.
func finish(p plan, d *drivers.Driver, dev DeviceContext, current Prepared,
	red *Redactor, opts model.PushOptions) (Plan, error) {

	out := Plan{Body: p.body, Payload: p.payload, RollbackBody: p.rollback}

	// Scaffolding, shown rather than hidden. An operator approving a change should see
	// every byte that will be sent, including the parts the product chose: which
	// commands open configuration mode, whether a revert timer is armed, whether the
	// result is saved. The executor builds the same sequence from the same driver
	// fields and skips these; plan_test.go asserts the two agree.
	pre, post := scaffolding(d, opts)

	disp := model.PushPlan{Strategy: p.strategy, BaseHash: p.baseHash}
	disp.Lines = append(disp.Lines, pre...)
	disp.Lines = append(disp.Lines, redactLines(p.body, red, d.Config.Push.Negate)...)
	disp.Lines = append(disp.Lines, post...)

	for _, l := range p.body {
		switch l.Op {
		case model.PlanAdd:
			disp.Adds++
		case model.PlanRemove:
			disp.Removes++
		}
	}
	for _, l := range disp.Lines {
		if l.Secret {
			disp.Secrets++
		}
	}

	risk, refused := ClassifyPlan(disp.Lines)
	disp.Risk = risk
	disp.Refusals = refused

	// --- The notes ---------------------------------------------------------
	//
	// Ordered by what an operator needs first, not by how the plan was built. The two
	// that come before everything else are the two that change whether somebody should
	// press the button at all: can the device undo this by itself, and does this plan
	// touch the way the product reaches it.
	switch p.strategy {
	case drivers.RestoreReplace:
		disp.Notes = append(disp.Notes, model.NoteExact)
	case drivers.RestoreDiff:
		disp.Notes = append(disp.Notes, model.NoteDerived)
	}

	if d.ConfirmSupported() && opts.Confirm {
		disp.Notes = append(disp.Notes, model.NoteConfirmArmed)
	} else {
		disp.Notes = append(disp.Notes, model.NoteNoConfirm)
	}

	if secs := ManagementSections(current.Lines, dev.MgmtIP); len(secs) > 0 {
		touched := map[string]bool{}
		for _, s := range secs {
			touched[s] = true
		}
		// Asked of the commands and not of their rendering, where a masked word would
		// make a section unrecognisable.
		for _, l := range p.body {
			if touched[l.Section] || touched[sectionName(l.Text)] {
				disp.Notes = append(disp.Notes, model.NoteManagement)
				disp.Risk = disp.Risk.Worse(model.RiskDangerous)
				break
			}
		}
	}

	if disp.Secrets > 0 {
		disp.Notes = append(disp.Notes, model.NoteSecrets)
	}
	if d.NeedsSave() && !opts.Save {
		disp.Notes = append(disp.Notes, model.NoteNotSaved)
	}
	if p.strategy == drivers.RestoreDiff && countSections(p.body) > 1 {
		disp.Notes = append(disp.Notes, model.NoteOrdering)
	}
	if n := disp.Adds + disp.Removes; n >= model.LargePlanLines {
		disp.Notes = append(disp.Notes, model.NoteLarge)
	}
	if hasOrphanRemoval(p.body) {
		disp.Notes = append(disp.Notes, model.NoteEmptySection)
	}

	out.Display = disp

	// The rollback, in the same two forms. Its own risk is classified too: an undo can
	// be more dangerous than the change it reverses, and an operator deciding whether
	// to keep a change should be able to see the cost of not keeping it.
	if len(p.rollback) > 0 {
		rb := model.PushPlan{Strategy: p.strategy,
			Lines: redactLines(p.rollback, red, d.Config.Push.Negate)}
		for _, l := range p.rollback {
			switch l.Op {
			case model.PlanAdd:
				rb.Adds++
			case model.PlanRemove:
				rb.Removes++
			}
		}
		rb.Risk, rb.Refusals = ClassifyPlan(rb.Lines)
		for _, l := range rb.Lines {
			if l.Secret {
				rb.Secrets++
			}
		}
		if p.exactBack {
			rb.Notes = []string{model.NoteExact}
		} else {
			rb.Notes = []string{model.NoteDerived}
		}
		out.Rollback = rb
	}

	return out, nil
}

// scaffolding is the control sequence the executor will wrap the body in, rendered for
// display with the placeholders already substituted.
func scaffolding(d *drivers.Driver, opts model.PushOptions) (pre, post []model.PushPlanLine) {
	p := d.Config.Push
	confirming := d.ConfirmSupported() && opts.Confirm

	enter := p.Enter
	if confirming && len(p.ConfirmEnter) > 0 {
		enter = p.ConfirmEnter
	}
	for _, c := range enter {
		pre = append(pre, model.PushPlanLine{Op: model.PlanControl, Text: substitute(c, opts, "")})
	}
	if confirming && p.ConfirmBegin != "" {
		post = append(post, model.PushPlanLine{
			Op: model.PlanControl, Text: substitute(p.ConfirmBegin, opts, "")})
	}
	if p.Commit != "" && !confirming {
		post = append(post, model.PushPlanLine{Op: model.PlanControl, Text: p.Commit})
	}
	for _, c := range p.Exit {
		post = append(post, model.PushPlanLine{Op: model.PlanControl, Text: c})
	}
	if confirming {
		post = append(post, model.PushPlanLine{
			Op:   model.PlanControl,
			Text: substitute(p.ConfirmCommit, opts, ""),
			Why:  "sent only after the device is seen to still be reachable and the result verified",
		})
	}
	if p.Save != "" && opts.Save {
		post = append(post, model.PushPlanLine{
			Op: model.PlanControl, Text: p.Save,
			Why: "sent after it verifies, so that a change which turns out to be wrong is still undone by a power cycle",
		})
	}
	return pre, post
}

// substitute fills the placeholders a push spec may carry.
func substitute(cmd string, opts model.PushOptions, session string) string {
	mins := opts.ConfirmMinutes
	if mins < 1 {
		mins = 1
	}
	r := strings.NewReplacer(
		"{minutes}", fmt.Sprint(mins),
		"{hhmmss}", fmt.Sprintf("%02d:%02d:00", mins/60, mins%60),
		"{session}", session,
	)
	return r.Replace(cmd)
}

// redactLines masks every line of a plan for display.
//
// Run over the plan rather than carried through from the capture, because the two do
// not correspond line for line: a block redaction collapses several hundred lines of
// certificate into one token, so an index into the redacted configuration is not an
// index into the raw one. Redacting the plan itself is both simpler and exactly right.
func redactLines(in []model.PushPlanLine, red *Redactor, negate string) []model.PushPlanLine {
	out, _ := redactPlanLines(in, red, negate)
	return out
}

// redactPlanLines is redactLines, returning what was masked as well.
func redactPlanLines(in []model.PushPlanLine, red *Redactor, negate string) ([]model.PushPlanLine, []Secret) {
	out := make([]model.PushPlanLine, len(in))
	copy(out, in)
	whole := true
	for i := range out {
		out[i].Around = nil
		whole = whole && in[i].Around != nil
	}
	if red == nil {
		return out, nil
	}
	// The negation is taken off before matching and put back afterwards.
	//
	// Many credentials are recognised by the command they are in, and a command is
	// recognised by how its line starts, so "no snmp-server community s3cr3t RO" has to
	// be read without its "no". That is not a corner case: the rollback for a snippet is
	// built by negating every line it added, so a change that set a community, a key or a
	// password produced a rollback plan carrying it in clear, rendered to every reader of
	// the job. Found by the harness, which pushes a known credential and greps every
	// response for it.
	//
	// The indentation stays where it is. It is what says that " key 4471" is inside a
	// RADIUS server, where 4471 is the credential, and not inside a key chain, where it
	// is a number.
	texts := make([]string, len(in))
	within := make([]string, len(in))
	at := make([]int, len(in))
	for i, l := range in {
		texts[i], within[i], at[i] = l.Text, l.Section, -1
		if negate == "" {
			continue
		}
		trimmed := strings.TrimLeft(l.Text, " \t")
		if strings.HasPrefix(trimmed, negate) {
			at[i] = len(l.Text) - len(trimmed)
			texts[i] = l.Text[:at[i]] + strings.TrimPrefix(trimmed, negate)
		}
	}
	var (
		masked []string
		found  []Secret
	)
	if whole {
		for i, text := range texts {
			shown, secrets := red.redactIn(text, contextOf(in[i].Around, text))
			for k := range secrets {
				secrets[k].Line, secrets[k].first = i, firstWord(text)
			}
			masked, found = append(masked, shown), append(found, secrets...)
		}
	} else {
		// A plan stored before lines carried their surroundings.
		masked, found = red.redactWithin(texts, within)
	}
	// Redact returns one line per input for line rules; a block rule can shorten the
	// slice, and a plan line is not a block, so a length change means something
	// unexpected and the safe response is to show none of it rather than to mismatch
	// texts with operations.
	if len(masked) != len(in) {
		for i := range out {
			out[i].Text = "[redacted]"
			out[i].Section = ""
			out[i].Secret = true
		}
		return out, found
	}
	// A block can be named by a credential: "community <string> {" opens one. Where the
	// line that opens it is in the plan too, it has just been masked, knowing what it is
	// inside of; its name alone does not say that.
	sections := map[string]string{}
	for i, shown := range masked {
		if LineHasSecret(shown) {
			sections[sectionName(texts[i])] = sectionName(shown)
		}
	}
	for i := range out {
		if at[i] >= 0 {
			masked[i] = masked[i][:at[i]] + negate + masked[i][at[i]:]
		}
		out[i].Text = masked[i]
		out[i].Secret = LineHasSecret(out[i].Text)

		if sec := in[i].Section; sec != "" {
			shown, ok := sections[sec]
			if !ok && in[i].Around != nil {
				// Where it is not, the line knows what its block was inside of.
				within := in[i].Around.Within
				for k := range within {
					if sectionName(within[k]) == strings.ToLower(sec) {
						masked, _ := red.redactIn(sec, lineContext{
							parents: append(within[:k:k], within[k+1:]...), text: sec})
						ok, shown = LineHasSecret(masked), masked
						break
					}
				}
			}
			if !ok {
				// Its brace was taken off, and is part of how it is recognised.
				if shown, _ = red.redactLine(sec); shown == sec {
					shown, _ = red.redactLine(sec + " {")
					shown = strings.TrimSuffix(shown, " {")
				}
				sections[sec] = shown
			}
			out[i].Section = shown
		}
	}
	return out, found
}

// --- Variables ----------------------------------------------------------------

var pushVarRe = regexp.MustCompile(model.PushVariablePattern)

// PushVariables lists the placeholders a body uses, in alphabetical order so that two
// reads of the same template produce the same list.
func PushVariables(body string) []string {
	seen := map[string]bool{}
	for _, m := range pushVarRe.FindAllStringSubmatch(body, -1) {
		seen[m[1]] = true
	}
	out := make([]string, 0, len(seen))
	for k := range seen {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// ErrUnresolved names a placeholder nothing filled in.
//
// A refusal rather than an empty substitution, and this is one of the sharper edges in
// the subsystem: "snmp-server community {{community}} RO" with the placeholder left
// empty becomes "snmp-server community RO", which a device accepts, creating a
// community called "RO" that is readable by anyone who guesses it. An unresolved
// variable is a bug in the job, and the job is refused.
type ErrUnresolved struct{ Name string }

func (e ErrUnresolved) Error() string {
	return fmt.Sprintf("the template uses {{%s}} and nothing supplied a value for it", e.Name)
}

// Substitute fills a template body from the device and the operator's values.
func Substitute(body string, dev DeviceContext, vars map[string]string) (string, error) {
	builtin := map[string]string{
		"hostname": dev.Hostname,
		"mgmt_ip":  dev.MgmtIP,
		"site":     dev.Site,
		"role":     dev.Role,
		"platform": dev.Platform,
	}
	var bad error
	out := pushVarRe.ReplaceAllStringFunc(body, func(m string) string {
		name := pushVarRe.FindStringSubmatch(m)[1]
		if v, ok := vars[name]; ok && v != "" {
			return v
		}
		if v, ok := builtin[name]; ok && v != "" {
			return v
		}
		if bad == nil {
			bad = ErrUnresolved{Name: name}
		}
		return m
	})
	if bad != nil {
		return "", bad
	}
	// Copied off a screen, where the credentials are masked. A device would take the
	// token for the credential, and nobody could then log in to be told why.
	if secretSpanRe.MatchString(out) || copiedMaskRe.MatchString(out) {
		return "", ErrMaskedText
	}
	return out, nil
}

// copiedMaskRe is the other things this product shows in place of a credential.
var copiedMaskRe = regexp.MustCompile(`\[(?:redacted|masked|message withheld: [^\]]*)\]`)

// ErrMaskedText is returned for a body or a value holding one of this product's own
// tokens where a credential belongs.
var ErrMaskedText = errors.New(
	"this text holds a masked credential, such as [secret:...] or [redacted], which was copied from a screen and is not what a device needs; put the credential itself in its place")

// --- Small helpers --------------------------------------------------------------

func splitBody(body string) []string {
	body = strings.ReplaceAll(body, "\r\n", "\n")
	body = strings.ReplaceAll(body, "\r", "\n")
	var out []string
	for _, ln := range strings.Split(body, "\n") {
		if strings.TrimSpace(ln) == "" {
			continue
		}
		out = append(out, strings.TrimRight(ln, " \t"))
	}
	return out
}

func isIndentedLine(s string) bool { return s != "" && (s[0] == ' ' || s[0] == '\t') }

// sectionStart is the line that opens the block SectionOf names.
func sectionStart(lines []string, i int) int {
	for i > 0 && (isIndentedLine(lines[i]) || strings.TrimSpace(lines[i]) == "") {
		i--
	}
	return i
}

// sectionName is a block header reduced to the name a child's SectionOf would return,
// so the two can be compared.
func sectionName(s string) string {
	return strings.TrimSpace(strings.TrimRight(strings.TrimRight(s, " \t"), "{"))
}

// blockHasChildren reports whether the line at idx opens a block with anything in it.
// A bare unindented line -- "ip routing", "hostname sw1" -- is a command, not a block,
// and negating it is the whole change rather than the removal of a section.
func blockHasChildren(lines []string, idx int) bool {
	if idx < 0 || idx >= len(lines) {
		return false
	}
	for i := idx + 1; i < len(lines); i++ {
		if strings.TrimSpace(lines[i]) == "" {
			continue
		}
		return isIndentedLine(lines[i])
	}
	return false
}

func negate(line, prefix string) string {
	if prefix == "" {
		prefix = "no "
	}
	trimmed := strings.TrimLeft(line, " \t")
	indent := line[:len(line)-len(trimmed)]
	return indent + prefix + trimmed
}

func denegate(line, prefix string) string {
	if prefix == "" {
		prefix = "no "
	}
	trimmed := strings.TrimLeft(line, " \t")
	indent := line[:len(line)-len(trimmed)]
	return indent + strings.TrimPrefix(trimmed, prefix)
}

func isNegation(line, prefix string) bool {
	if prefix == "" {
		prefix = "no "
	}
	return strings.HasPrefix(strings.TrimLeft(line, " \t"), prefix)
}

func countSections(lines []model.PushPlanLine) int {
	n := 0
	for _, l := range lines {
		if l.Op == model.PlanSection {
			n++
		}
	}
	return n
}

// hasOrphanRemoval reports whether any removal of an indented line ended up with no
// block to sit in. It happens on a configuration whose first lines are indented -- a
// capture that lost its header, usually -- and the honest thing is to say the line was
// sent at the top level rather than to drop it.
func hasOrphanRemoval(lines []model.PushPlanLine) bool {
	for _, l := range lines {
		if l.Op == model.PlanRemove && l.Section == "" && isIndentedLine(l.Text) {
			return true
		}
	}
	return false
}
