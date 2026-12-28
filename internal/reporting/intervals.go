package reporting

import (
	"sort"
	"time"
)

// Interval arithmetic, which is where availability attribution is decided.
//
// Every figure in an availability report is a statement about overlapping stretches of
// time: a device was unreachable from 02:14 to 06:31, a maintenance window ran from
// 02:00 to 04:00, its upstream was down from 02:14 to 05:00. Turning those into "this
// device's own downtime was 91 minutes" is set arithmetic, and getting it approximately
// right is not an option -- an off-by-one-overlap here is a wrong number in a document
// somebody signs.
//
// All of it is on half-open intervals [Start, End), which is what makes adjacent
// stretches join cleanly instead of either double-counting or losing the boundary
// second between them.

// Interval is a half-open stretch of time.
type Interval struct {
	Start time.Time
	End   time.Time
}

// Duration is how long the interval lasts, never negative.
func (iv Interval) Duration() time.Duration {
	if !iv.End.After(iv.Start) {
		return 0
	}
	return iv.End.Sub(iv.Start)
}

// Empty reports whether the interval covers no time at all.
func (iv Interval) Empty() bool { return iv.Duration() == 0 }

// Clip trims an interval to a window, returning whether anything is left.
func (iv Interval) Clip(start, end time.Time) (Interval, bool) {
	if iv.Start.Before(start) {
		iv.Start = start
	}
	if iv.End.After(end) {
		iv.End = end
	}
	return iv, !iv.Empty()
}

// Normalise sorts a set of intervals and merges every overlap and abutment into one
// stretch each.
//
// Required before any other operation here, and the reason is not tidiness: the inputs
// genuinely overlap. Two maintenance windows can cover the same device at the same time
// -- one for the site and one for the device -- and counting the overlap twice would
// subtract more planned work from a month than the month contains, which produces an
// availability figure above a hundred per cent. That is the single most trust-destroying
// number a monitoring product can print.
func Normalise(in []Interval) []Interval {
	if len(in) < 2 {
		return dropEmpty(in)
	}
	src := dropEmpty(in)
	if len(src) < 2 {
		return src
	}
	sort.Slice(src, func(i, j int) bool { return src[i].Start.Before(src[j].Start) })

	out := []Interval{src[0]}
	for _, iv := range src[1:] {
		last := &out[len(out)-1]
		// Abutting counts as overlapping: [02:00, 03:00) and [03:00, 04:00) are two
		// hours of one thing, and reporting them as two outages of one hour each would
		// double the outage count and halve the longest outage -- both of which are
		// figures somebody reads.
		if !iv.Start.After(last.End) {
			if iv.End.After(last.End) {
				last.End = iv.End
			}
			continue
		}
		out = append(out, iv)
	}
	return out
}

func dropEmpty(in []Interval) []Interval {
	out := make([]Interval, 0, len(in))
	for _, iv := range in {
		if !iv.Empty() {
			out = append(out, iv)
		}
	}
	return out
}

// Intersect returns the stretches covered by both sets.
//
// Both sides are normalised first, so the result is itself normalised and the caller
// can total it without worrying about double counting.
func Intersect(a, b []Interval) []Interval {
	a, b = Normalise(a), Normalise(b)
	var out []Interval
	i, j := 0, 0
	for i < len(a) && j < len(b) {
		start := a[i].Start
		if b[j].Start.After(start) {
			start = b[j].Start
		}
		end := a[i].End
		if b[j].End.Before(end) {
			end = b[j].End
		}
		if end.After(start) {
			out = append(out, Interval{Start: start, End: end})
		}
		// Advance whichever ends first: the one that ends later may still overlap the
		// next interval on the other side.
		if a[i].End.Before(b[j].End) {
			i++
		} else {
			j++
		}
	}
	return out
}

// Subtract returns the parts of a that b does not cover.
//
// This is what separates a device's own downtime from the downtime that belongs to
// somebody else. Order matters and the asymmetry is the point: an outage minus the
// maintenance window that covers part of it leaves the part nobody declared.
func Subtract(a, b []Interval) []Interval {
	a, b = Normalise(a), Normalise(b)
	var out []Interval
	for _, iv := range a {
		cur := iv
		for _, cut := range b {
			if !cut.End.After(cur.Start) || !cut.Start.Before(cur.End) {
				continue // no overlap
			}
			if !cut.Start.After(cur.Start) && !cut.End.Before(cur.End) {
				cur = Interval{} // entirely covered
				break
			}
			if !cut.Start.After(cur.Start) {
				cur.Start = cut.End // trimmed at the front
				continue
			}
			if !cut.End.Before(cur.End) {
				cur.End = cut.Start // trimmed at the back
				continue
			}
			// A hole in the middle: keep the head here and carry the tail on.
			out = append(out, Interval{Start: cur.Start, End: cut.Start})
			cur = Interval{Start: cut.End, End: cur.End}
		}
		if !cur.Empty() {
			out = append(out, cur)
		}
	}
	return Normalise(out)
}

// Total is how much time a set of intervals covers.
//
// It normalises first rather than trusting the caller, because the one place a double
// count would appear is in a total, and the cost of the extra sort is nothing against
// the cost of the mistake.
func Total(in []Interval) time.Duration {
	var sum time.Duration
	for _, iv := range Normalise(in) {
		sum += iv.Duration()
	}
	return sum
}

// Longest is the single longest interval in a set, which is usually the only outage
// anybody remembers.
func Longest(in []Interval) time.Duration {
	var worst time.Duration
	for _, iv := range Normalise(in) {
		if d := iv.Duration(); d > worst {
			worst = d
		}
	}
	return worst
}
