package reporting

import (
	"testing"
	"time"
)

// Interval arithmetic is where attribution is decided, so it is tested against the
// cases that produce wrong numbers rather than against the cases that produce any
// number at all.

func at(min int) time.Time {
	return time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC).Add(time.Duration(min) * time.Minute)
}

func iv(startMin, endMin int) Interval {
	return Interval{Start: at(startMin), End: at(endMin)}
}

func mins(d time.Duration) int { return int(d / time.Minute) }

func TestOverlappingIntervalsAreNeverCountedTwice(t *testing.T) {
	// Two maintenance windows covering the same device at the same time is an ordinary
	// configuration -- one for the site, one for the device. Counting the overlap twice
	// subtracts more planned work from a month than the month contains, and the figure
	// that falls out the far end is an availability above a hundred per cent.
	windows := []Interval{iv(0, 60), iv(30, 90)}
	if got := mins(Total(windows)); got != 90 {
		t.Errorf("two overlapping hours totalled %d minutes, want 90", got)
	}
	merged := Normalise(windows)
	if len(merged) != 1 {
		t.Fatalf("overlapping intervals merged into %d, want 1", len(merged))
	}
}

func TestAbuttingIntervalsAreOneStretch(t *testing.T) {
	// [02:00, 03:00) and [03:00, 04:00) are two hours of one outage. Reported as two,
	// the outage count doubles and the longest outage halves -- both figures somebody
	// reads and quotes.
	merged := Normalise([]Interval{iv(120, 180), iv(180, 240)})
	if len(merged) != 1 {
		t.Fatalf("abutting intervals produced %d stretches, want 1", len(merged))
	}
	if got := mins(merged[0].Duration()); got != 120 {
		t.Errorf("the merged stretch is %d minutes, want 120", got)
	}
}

func TestIntersectFindsOnlyTheSharedTime(t *testing.T) {
	outage := []Interval{iv(0, 120)}
	window := []Interval{iv(60, 240)}
	got := Intersect(outage, window)
	if len(got) != 1 || mins(got[0].Duration()) != 60 {
		t.Fatalf("intersection = %v, want one hour from 60 to 120", got)
	}
	if !got[0].Start.Equal(at(60)) || !got[0].End.Equal(at(120)) {
		t.Errorf("intersection is [%v, %v), want [60, 120)", got[0].Start, got[0].End)
	}
}

func TestIntersectIsEmptyWhenNothingIsShared(t *testing.T) {
	// Abutting, not overlapping: a maintenance window that ended exactly when the
	// outage began did not cover any of it.
	if got := Intersect([]Interval{iv(60, 120)}, []Interval{iv(0, 60)}); len(got) != 0 {
		t.Errorf("abutting intervals intersected into %v, want nothing", got)
	}
}

func TestSubtractHandlesEveryShapeOfOverlap(t *testing.T) {
	cases := []struct {
		name  string
		a, b  []Interval
		want  int // total minutes left
		parts int // how many stretches
	}{
		{"nothing removed", []Interval{iv(0, 60)}, []Interval{iv(120, 180)}, 60, 1},
		{"trimmed at the front", []Interval{iv(0, 60)}, []Interval{iv(0, 20)}, 40, 1},
		{"trimmed at the back", []Interval{iv(0, 60)}, []Interval{iv(40, 60)}, 40, 1},
		{"a hole in the middle", []Interval{iv(0, 60)}, []Interval{iv(20, 40)}, 40, 2},
		{"covered entirely", []Interval{iv(0, 60)}, []Interval{iv(0, 60)}, 0, 0},
		{"covered by a wider cut", []Interval{iv(10, 50)}, []Interval{iv(0, 60)}, 0, 0},
		{"two holes", []Interval{iv(0, 90)}, []Interval{iv(20, 30), iv(60, 70)}, 70, 3},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := Subtract(c.a, c.b)
			if mins(Total(got)) != c.want {
				t.Errorf("%d minutes left, want %d (%v)", mins(Total(got)), c.want, got)
			}
			if len(got) != c.parts {
				t.Errorf("left %d stretches, want %d (%v)", len(got), c.parts, got)
			}
		})
	}
}

func TestSubtractDoesNotDependOnInputOrder(t *testing.T) {
	// The cuts arrive from a database in whatever order the query gave them, and a
	// subtraction that only works on sorted input is a bug waiting for an ORDER BY to
	// be dropped from a query somebody is optimising.
	a := []Interval{iv(0, 90)}
	forward := Subtract(a, []Interval{iv(20, 30), iv(60, 70)})
	backward := Subtract(a, []Interval{iv(60, 70), iv(20, 30)})
	if mins(Total(forward)) != mins(Total(backward)) {
		t.Errorf("order changed the answer: %d vs %d minutes",
			mins(Total(forward)), mins(Total(backward)))
	}
}

func TestClipKeepsIntervalsInsideTheWindow(t *testing.T) {
	// An alert that started in October and resolved in December must contribute only
	// November to November's report. Without this a monthly figure moves depending on
	// how long a fault continued after the month ended.
	clipped, ok := iv(-600, 600).Clip(at(0), at(300))
	if !ok {
		t.Fatal("an interval spanning the whole window was clipped to nothing")
	}
	if !clipped.Start.Equal(at(0)) || !clipped.End.Equal(at(300)) {
		t.Errorf("clipped to [%v, %v), want the window exactly", clipped.Start, clipped.End)
	}
	if _, ok := iv(-600, -300).Clip(at(0), at(300)); ok {
		t.Error("an interval wholly before the window survived clipping")
	}
}

func TestLongestIsTheWorstSingleOutage(t *testing.T) {
	got := Longest([]Interval{iv(0, 10), iv(100, 145), iv(200, 215)})
	if mins(got) != 45 {
		t.Errorf("longest = %d minutes, want 45", mins(got))
	}
}

func TestAnEmptyIntervalIsNotAnOutage(t *testing.T) {
	// A zero-length interval reaches here when a window's start equals its end, which
	// is what an operator who opened and immediately cancelled one leaves behind.
	// Counting it would add an outage of no duration to the count -- a row saying a
	// device failed once for no time at all.
	if got := Normalise([]Interval{{Start: at(10), End: at(10)}}); len(got) != 0 {
		t.Errorf("a zero-length interval survived normalisation: %v", got)
	}
	if got := Longest([]Interval{{Start: at(10), End: at(10)}}); got != 0 {
		t.Errorf("a zero-length interval has length %v", got)
	}
}

func TestAnInvertedIntervalCountsAsNothing(t *testing.T) {
	// End before start cannot happen from the bucket query, but can from a maintenance
	// window somebody edited into that state. It must contribute no time rather than
	// negative time: a negative duration in a subtraction would produce availability
	// above a hundred per cent.
	bad := Interval{Start: at(60), End: at(0)}
	if bad.Duration() != 0 {
		t.Errorf("an inverted interval has duration %v, want 0", bad.Duration())
	}
	if got := Total([]Interval{bad}); got != 0 {
		t.Errorf("an inverted interval totalled %v", got)
	}
}
