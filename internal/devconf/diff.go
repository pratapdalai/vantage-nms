package devconf

import (
	"regexp"
	"sort"
	"strings"

	"github.com/pratapdalai/vantage-nms/internal/model"
)

// The diff is a patience diff rather than a plain Myers diff, for two reasons.
//
// The first is bounded cost. Myers is O(ND) in time and, with a stored trace, O(D²) in
// space; a 20,000-line configuration that has been replaced wholesale has a D of
// 40,000, and the trace for that is gigabytes. Patience is O(N log N) on the common
// case and degrades to "this block was replaced" rather than to an allocation failure.
//
// The second is that it produces better hunks on configuration text, which is what an
// operator actually reads. Patience anchors on lines that occur exactly once on both
// sides. In a configuration those lines are the block headers -- "interface
// GigabitEthernet1/0/3", "router bgp 65001" -- so a change inside one interface is
// reported inside that interface, instead of as a plausible-looking alignment against
// an identical "  shutdown" line forty interfaces away. Myers produces the shortest
// diff; patience produces the one that is true about where the change was.

// maxPatienceDepth bounds the recursion. Reaching it means the two sides share almost
// no unique lines at any level, at which point "this region was replaced" is both the
// honest answer and the cheap one.
const maxPatienceDepth = 40

// Diff compares two prepared configurations line by line.
func Diff(oldLines, newLines []string) ([]model.DiffLine, bool) {
	out := make([]model.DiffLine, 0, 64)
	truncated := false
	diffInto(oldLines, newLines, 0, 0, &out, 0, &truncated)
	return out, truncated
}

func diffInto(a, b []string, aOff, bOff int, out *[]model.DiffLine, depth int, truncated *bool) {
	// Common prefix. On a real configuration change this alone removes almost
	// everything: one line differs in nine thousand.
	i := 0
	for i < len(a) && i < len(b) && a[i] == b[i] {
		emit(out, model.DiffEqual, aOff+i+1, bOff+i+1, a[i])
		i++
	}
	a, b = a[i:], b[i:]
	aOff, bOff = aOff+i, bOff+i

	// Common suffix, held back until the middle has been emitted.
	j := 0
	for j < len(a) && j < len(b) && a[len(a)-1-j] == b[len(b)-1-j] {
		j++
	}
	suffix := a[len(a)-j:]
	suffixAOff, suffixBOff := aOff+len(a)-j, bOff+len(b)-j
	a, b = a[:len(a)-j], b[:len(b)-j]

	switch {
	case len(a) == 0 && len(b) == 0:
		// nothing in the middle
	case len(a) == 0:
		for k, ln := range b {
			emit(out, model.DiffAdd, 0, bOff+k+1, ln)
		}
	case len(b) == 0:
		for k, ln := range a {
			emit(out, model.DiffRemove, aOff+k+1, 0, ln)
		}
	default:
		anchors := uniqueCommon(a, b)
		if len(anchors) == 0 || depth >= maxPatienceDepth {
			if depth >= maxPatienceDepth {
				*truncated = true
			}
			// No line occurs exactly once on both sides, so there is nothing
			// trustworthy to align on. Report the region as replaced: removals then
			// additions, in order, which is what it is.
			for k, ln := range a {
				emit(out, model.DiffRemove, aOff+k+1, 0, ln)
			}
			for k, ln := range b {
				emit(out, model.DiffAdd, 0, bOff+k+1, ln)
			}
		} else {
			prevA, prevB := 0, 0
			for _, an := range anchors {
				diffInto(a[prevA:an.aIdx], b[prevB:an.bIdx],
					aOff+prevA, bOff+prevB, out, depth+1, truncated)
				emit(out, model.DiffEqual, aOff+an.aIdx+1, bOff+an.bIdx+1, a[an.aIdx])
				prevA, prevB = an.aIdx+1, an.bIdx+1
			}
			diffInto(a[prevA:], b[prevB:], aOff+prevA, bOff+prevB, out, depth+1, truncated)
		}
	}

	for k, ln := range suffix {
		emit(out, model.DiffEqual, suffixAOff+k+1, suffixBOff+k+1, ln)
	}
}

func emit(out *[]model.DiffLine, op model.DiffOp, oldNo, newNo int, text string) {
	*out = append(*out, model.DiffLine{
		Op: op, OldNo: oldNo, NewNo: newNo, Text: text,
		Secret: op != model.DiffEqual && LineHasSecret(text),
	})
}

type anchor struct{ aIdx, bIdx int }

// uniqueCommon finds the lines that occur exactly once in each side, matches them up,
// and keeps the longest increasing subsequence of those matches -- the largest set
// that can be aligned without crossing.
func uniqueCommon(a, b []string) []anchor {
	countA := make(map[string]int, len(a))
	posA := make(map[string]int, len(a))
	for i, ln := range a {
		if strings.TrimSpace(ln) == "" {
			continue
		}
		countA[ln]++
		posA[ln] = i
	}
	countB := make(map[string]int, len(b))
	posB := make(map[string]int, len(b))
	for i, ln := range b {
		if strings.TrimSpace(ln) == "" {
			continue
		}
		countB[ln]++
		posB[ln] = i
	}

	cands := make([]anchor, 0, 16)
	for ln, n := range countA {
		if n != 1 || countB[ln] != 1 {
			continue
		}
		cands = append(cands, anchor{aIdx: posA[ln], bIdx: posB[ln]})
	}
	if len(cands) == 0 {
		return nil
	}
	sort.Slice(cands, func(i, j int) bool { return cands[i].aIdx < cands[j].aIdx })
	return longestIncreasing(cands)
}

// longestIncreasing keeps the longest subsequence whose bIdx also increases. Patch
// theory aside, this is what stops two anchors from crossing: a block that moved must
// be reported as removed from one place and added in another, not as a diff that
// reads backwards.
func longestIncreasing(cands []anchor) []anchor {
	if len(cands) == 0 {
		return nil
	}
	tails := make([]int, 0, len(cands)) // index into cands of each pile's top
	prev := make([]int, len(cands))     // back-pointer
	for i := range prev {
		prev[i] = -1
	}
	for i, c := range cands {
		lo, hi := 0, len(tails)
		for lo < hi {
			mid := (lo + hi) / 2
			if cands[tails[mid]].bIdx < c.bIdx {
				lo = mid + 1
			} else {
				hi = mid
			}
		}
		if lo > 0 {
			prev[i] = tails[lo-1]
		}
		if lo == len(tails) {
			tails = append(tails, i)
		} else {
			tails[lo] = i
		}
	}
	out := make([]anchor, 0, len(tails))
	for k := tails[len(tails)-1]; k >= 0; k = prev[k] {
		out = append(out, cands[k])
	}
	for l, r := 0, len(out)-1; l < r; l, r = l+1, r-1 {
		out[l], out[r] = out[r], out[l]
	}
	return out
}

// Hunks groups a line diff into the blocks a reader is shown: each run of changes with
// DiffContext lines of unchanged configuration either side, merged where those windows
// overlap.
func Hunks(lines []model.DiffLine, oldLines []string) ([]model.DiffHunk, bool) {
	changed := make([]int, 0, 32)
	for i, l := range lines {
		if l.Op != model.DiffEqual {
			changed = append(changed, i)
		}
	}
	if len(changed) == 0 {
		return nil, false
	}

	type span struct{ from, to int }
	spans := make([]span, 0, 16)
	for _, idx := range changed {
		from := idx - model.DiffContext
		if from < 0 {
			from = 0
		}
		to := idx + model.DiffContext
		if to > len(lines)-1 {
			to = len(lines) - 1
		}
		if n := len(spans); n > 0 && from <= spans[n-1].to+1 {
			if to > spans[n-1].to {
				spans[n-1].to = to
			}
			continue
		}
		spans = append(spans, span{from, to})
	}

	truncated := false
	if len(spans) > model.MaxDiffHunks {
		spans = spans[:model.MaxDiffHunks]
		truncated = true
	}

	hunks := make([]model.DiffHunk, 0, len(spans))
	total := 0
	for _, sp := range spans {
		h := model.DiffHunk{Lines: lines[sp.from : sp.to+1]}
		for _, l := range h.Lines {
			switch {
			case l.OldNo > 0 && h.OldStart == 0:
				h.OldStart = l.OldNo
			}
			if l.NewNo > 0 && h.NewStart == 0 {
				h.NewStart = l.NewNo
			}
			if l.OldNo > 0 {
				h.OldCount++
			}
			if l.NewNo > 0 {
				h.NewCount++
			}
		}
		h.Section = sectionForHunk(h.Lines, oldLines)

		// Clip rather than drop. A single wholesale replacement is one enormous hunk,
		// and breaking out of the loop before appending it would return a diff with no
		// hunks at all while reporting thousands of changed lines -- which reads as a
		// bug in the product rather than as a diff too large to draw.
		if room := model.MaxDiffLines - total; len(h.Lines) > room {
			if room <= 0 {
				truncated = true
				break
			}
			h.Lines = h.Lines[:room]
			truncated = true
		}
		total += len(h.Lines)
		hunks = append(hunks, h)
		if truncated {
			break
		}
	}
	return hunks, truncated
}

// sectionForHunk names the configuration block a hunk's CHANGE sits in.
//
// Anchoring on the hunk's first line instead gets this wrong in the ordinary case: a
// hunk carries three lines of context before the change, so a change inside
// GigabitEthernet1/0/3 would be reported against 1/0/2, and somebody would go and look
// at the wrong port.
func sectionForHunk(lines []model.DiffLine, oldLines []string) string {
	for i, l := range lines {
		if l.Op == model.DiffEqual {
			continue
		}
		if l.OldNo > 0 {
			return model.SectionOf(oldLines, l.OldNo-1)
		}
		// A pure addition has no old-side number of its own, so walk back to the
		// nearest line that does: the block it was added into.
		for j := i - 1; j >= 0; j-- {
			if lines[j].OldNo > 0 {
				return model.SectionOf(oldLines, lines[j].OldNo-1)
			}
		}
		return ""
	}
	return ""
}

var secretSpanRe = regexp.MustCompile(`\[secret:[a-z]+:[0-9a-f]{6}\]`)

// SecretsChanged counts credentials whose value differs between the two sides.
//
// This is the one question a redacted diff cannot otherwise answer, and it is a
// question worth answering: "the RADIUS key was rotated last night" is exactly the
// change an operator needs to see, and a product that masks secrets to a constant
// makes it invisible. Because the mask is a keyed fingerprint of the value, an
// unchanged secret renders identically on both sides and a rotated one does not.
//
// A rotation counts once, not twice: the old token disappearing and the new one
// arriving are one event.
func SecretsChanged(lines []model.DiffLine) int {
	removed := map[string]int{}
	added := map[string]int{}
	for _, l := range lines {
		switch l.Op {
		case model.DiffRemove:
			for _, t := range secretSpanRe.FindAllString(l.Text, -1) {
				removed[t]++
			}
		case model.DiffAdd:
			for _, t := range secretSpanRe.FindAllString(l.Text, -1) {
				added[t]++
			}
		}
	}
	gone, arrived := 0, 0
	for t, n := range removed {
		if d := n - added[t]; d > 0 {
			gone += d
		}
	}
	for t, n := range added {
		if d := n - removed[t]; d > 0 {
			arrived += d
		}
	}
	if gone > arrived {
		return gone
	}
	return arrived
}

// CountChanges returns how many lines were added and removed.
func CountChanges(lines []model.DiffLine) (added, removed int) {
	for _, l := range lines {
		switch l.Op {
		case model.DiffAdd:
			added++
		case model.DiffRemove:
			removed++
		}
	}
	return added, removed
}
