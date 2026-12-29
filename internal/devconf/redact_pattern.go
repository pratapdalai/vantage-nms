package devconf

import (
	"regexp"
	"regexp/syntax"
	"sort"
	"strings"
)

// Making the masker fast enough to be run over years of history.
//
// Something like a hundred expressions look at every line, and nearly every line is an
// interface address or an access-list entry that none of them could match. Go's regexp
// finds that out by walking the line once per expression. A pattern here first asks a
// cheaper question: does the line contain the text that every match of this expression
// has to contain?
//
// What that text is comes from the expression itself, and is not written beside it. A
// list kept by hand would be one more place for a credential to be missed, silently, by
// whoever changes the expression and not the list.

// pattern is an expression with what any match of it must contain.
type pattern struct {
	re *regexp.Regexp
	// needs is a list of alternatives: a line has to contain, for each clause, at least
	// one of its strings. All are lower case.
	needs [][]string
}

func mustPattern(expr string) *pattern { return newPattern(regexp.MustCompile(expr)) }

func newPattern(re *regexp.Regexp) *pattern {
	if re == nil {
		return nil
	}
	p := &pattern{re: re}
	if tree, err := syntax.Parse(re.String(), syntax.Perl); err == nil {
		p.needs = required(tree)
		// The most telling first: the longest text, and then the fewest alternatives.
		sort.SliceStable(p.needs, func(i, j int) bool {
			a, b := p.needs[i], p.needs[j]
			if x, y := shortest(a), shortest(b); x != y {
				return x > y
			}
			return len(a) < len(b)
		})
	}
	return p
}

// required returns what any match of re contains. An empty result says nothing is known,
// and never that nothing is needed.
func required(re *syntax.Regexp) [][]string {
	switch re.Op {
	case syntax.OpLiteral:
		return [][]string{{strings.ToLower(string(re.Rune))}}
	case syntax.OpCharClass:
		// "[#>]" is two one-letter alternatives. Beyond ASCII does not matter, because a
		// line that is not all ASCII is not asked.
		seen := map[string]bool{}
		for i := 0; i+1 < len(re.Rune); i += 2 {
			for r := re.Rune[i]; r <= re.Rune[i+1] && r < 0x80; r++ {
				seen[strings.ToLower(string(r))] = true
				if len(seen) > 4 {
					return nil
				}
			}
		}
		if len(seen) == 0 {
			return nil
		}
		return [][]string{keysOf(seen)}
	case syntax.OpCapture, syntax.OpPlus:
		return required(re.Sub[0])
	case syntax.OpRepeat:
		if re.Min >= 1 {
			return required(re.Sub[0])
		}
	case syntax.OpConcat:
		var out [][]string
		for _, sub := range re.Sub {
			out = append(out, required(sub)...)
		}
		return out
	case syntax.OpAlternate:
		// One clause that is true whichever branch matched: the best of each.
		any := map[string]bool{}
		for _, sub := range re.Sub {
			var best []string
			for _, c := range required(sub) {
				if best == nil || shortest(c) > shortest(best) {
					best = c
				}
			}
			if best == nil {
				return nil
			}
			for _, s := range best {
				any[s] = true
			}
		}
		return [][]string{keysOf(any)}
	}
	return nil
}

func shortest(clause []string) int {
	n := len(clause[0])
	for _, s := range clause {
		n = min(n, len(s))
	}
	return n
}

// keysOf lists a set, without any string that another one is part of: a line that
// contains the longer contains the shorter.
func keysOf(set map[string]bool) []string {
	var out []string
	for s := range set {
		redundant := false
		for t := range set {
			redundant = redundant || s != t && strings.Contains(s, t)
		}
		if !redundant {
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

// folded is a line in lower case, for asking what it contains.
type folded struct {
	low string
	// plain is false for a line with anything but ASCII in it, where case is not a
	// matter of bytes. Those are given to every expression.
	plain bool
}

func fold(line string) folded {
	upper := false
	for i := 0; i < len(line); i++ {
		switch c := line[i]; {
		case c >= 0x80:
			return folded{}
		case 'A' <= c && c <= 'Z':
			upper = true
		}
	}
	if upper {
		line = strings.ToLower(line)
	}
	return folded{line, true}
}

// possible reports whether p could match the line f was made from.
func (p *pattern) possible(f folded) bool {
	if !f.plain {
		return true
	}
clauses:
	for _, clause := range p.needs {
		for _, s := range clause {
			if strings.Contains(f.low, s) {
				continue clauses
			}
		}
		return false
	}
	return true
}

func (p *pattern) MatchString(s string) bool {
	return p.possible(fold(s)) && p.re.MatchString(s)
}

func (p *pattern) FindStringIndex(s string) []int {
	if !p.possible(fold(s)) {
		return nil
	}
	return p.re.FindStringIndex(s)
}

func (p *pattern) FindStringSubmatch(s string) []string {
	if !p.possible(fold(s)) {
		return nil
	}
	return p.re.FindStringSubmatch(s)
}

func (p *pattern) FindStringSubmatchIndex(s string) []int {
	if !p.possible(fold(s)) {
		return nil
	}
	return p.re.FindStringSubmatchIndex(s)
}

func (p *pattern) FindAllStringIndex(s string, n int) [][]int {
	if !p.possible(fold(s)) {
		return nil
	}
	return p.re.FindAllStringIndex(s, n)
}

func (p *pattern) FindAllStringSubmatchIndex(s string, n int) [][]int {
	return p.findAllIn(s, fold(s), n)
}

// findAllIn is FindAllStringSubmatchIndex for a line already folded.
func (p *pattern) findAllIn(s string, f folded, n int) [][]int {
	if !p.possible(f) {
		return nil
	}
	return p.re.FindAllStringSubmatchIndex(s, n)
}
