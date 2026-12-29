package devconf

import (
	"regexp/syntax"
	"strings"
)

// Asking what a pattern can match at the edges of a line.
//
// Three facts about stored text decide whether a pattern can match any of it: a line
// inside a block starts with whitespace, a block header does not, and no line ends with
// any, because trailing whitespace is stripped before a configuration is stored. Whether
// a pattern respects them cannot be read off its first few characters --
// `^(transport|exec)`, `(?:^telnet)` and `^telnet|^ssh` all begin the same way in effect
// and in no other sense -- so this walks the parsed expression instead.

// reach is what following a pattern to the edge of a line established: whether some way
// through it can match there, and whether some alternative its author wrote cannot.
type reach struct{ can, cannot bool }

func (r reach) or(o reach) reach { return reach{r.can || o.can, r.cannot || o.cannot} }

// edgeWalk follows a pattern from one edge of the line inwards until it has to consume a
// character, and asks accept about that character.
type edgeWalk struct {
	accept func(rune) bool
	back   bool // from the end of the line rather than the start
	steps  int
}

// maxEdgeSteps bounds the walk. A pattern that exceeds it gets no opinion, which here
// means "it can match": silence is the safe way for a warning to be wrong.
const maxEdgeSteps = 10000

func (w *edgeWalk) walk(re *syntax.Regexp, anchored bool, next func(bool) reach) reach {
	if w.steps++; w.steps > maxEdgeSteps {
		return reach{can: true}
	}
	takes := func(ok bool) reach {
		// Until the pattern is pinned to the edge it can match somewhere inside it.
		if !anchored || ok {
			return reach{can: true}
		}
		return reach{cannot: true}
	}
	switch re.Op {
	case syntax.OpLiteral:
		if len(re.Rune) == 0 {
			return next(anchored)
		}
		if w.back {
			return takes(w.accept(re.Rune[len(re.Rune)-1]))
		}
		return takes(w.accept(re.Rune[0]))
	case syntax.OpCharClass:
		return takes(w.acceptsAny(re.Rune))
	case syntax.OpAnyChar, syntax.OpAnyCharNotNL:
		return takes(true)
	case syntax.OpBeginLine, syntax.OpBeginText:
		return next(anchored || !w.back)
	case syntax.OpEndLine, syntax.OpEndText:
		return next(anchored || w.back)
	case syntax.OpCapture:
		return w.walk(re.Sub[0], anchored, next)
	case syntax.OpStar, syntax.OpQuest:
		return w.optional(re.Sub[0], anchored, next)
	case syntax.OpRepeat:
		if re.Min == 0 {
			return w.optional(re.Sub[0], anchored, next)
		}
		return w.walk(re.Sub[0], anchored, next)
	case syntax.OpPlus:
		return w.walk(re.Sub[0], anchored, next)
	case syntax.OpAlternate:
		var r reach
		for _, s := range re.Sub {
			r = r.or(w.walk(s, anchored, next))
		}
		return r
	case syntax.OpConcat:
		return w.sequence(re.Sub, anchored, next)
	case syntax.OpNoMatch:
		return reach{cannot: true}
	default: // empty match and word boundaries take up no room
		return next(anchored)
	}
}

// optional is something the author allowed to be absent, which is not an alternative
// they wrote: `^\s*telnet` works on an indented line, and that one way of reading it
// would not is no fault.
func (w *edgeWalk) optional(re *syntax.Regexp, anchored bool, next func(bool) reach) reach {
	r := w.walk(re, anchored, next).or(next(anchored))
	if r.can {
		r.cannot = false
	}
	return r
}

func (w *edgeWalk) sequence(subs []*syntax.Regexp, anchored bool, next func(bool) reach) reach {
	if len(subs) == 0 {
		return next(anchored)
	}
	first, rest := subs[0], subs[1:]
	if w.back {
		first, rest = subs[len(subs)-1], subs[:len(subs)-1]
	}
	return w.walk(first, anchored, func(a bool) reach { return w.sequence(rest, a, next) })
}

// acceptsAny reports whether a class, given as pairs of bounds, holds a character that
// accept allows. The only characters accept distinguishes are blanks, so trying each
// blank and one bound either side of them settles it.
func (w *edgeWalk) acceptsAny(class []rune) bool {
	for i := 0; i+1 < len(class); i += 2 {
		for _, r := range []rune{class[i], class[i+1], ' ', '\t', '!', '\n'} {
			if r >= class[i] && r <= class[i+1] && w.accept(r) {
				return true
			}
		}
	}
	return false
}

func isBlank(r rune) bool  { return r == ' ' || r == '\t' }
func notBlank(r rune) bool { return !isBlank(r) && r != '\n' && r != '\r' && r != '\f' && r != '\v' }

// edge reports how a pattern meets one edge of a line whose outermost character accept
// describes.
func edge(pattern string, back bool, accept func(rune) bool) reach {
	re, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return reach{can: true} // refused when the policy is saved
	}
	w := &edgeWalk{accept: accept, back: back}
	r := w.walk(re, false, func(bool) reach { return reach{can: true} })
	if w.steps > maxEdgeSteps {
		return reach{can: true}
	}
	return r
}

// wantsNewline reports whether a pattern holds a literal line break, which no single
// line can satisfy.
func wantsNewline(re *syntax.Regexp) bool {
	switch re.Op {
	case syntax.OpLiteral:
		return strings.ContainsRune(string(re.Rune), '\n')
	case syntax.OpStar, syntax.OpQuest:
		return false
	case syntax.OpAlternate:
		for _, s := range re.Sub {
			if !wantsNewline(s) {
				return false
			}
		}
		return len(re.Sub) > 0
	case syntax.OpRepeat:
		if re.Min == 0 {
			return false
		}
	}
	for _, s := range re.Sub {
		if wantsNewline(s) {
			return true
		}
	}
	return false
}
