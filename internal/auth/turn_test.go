package auth

import (
	"context"
	"errors"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func newQueue(wait time.Duration) *queue {
	return &queue{atOnce: 4, each: 2, queued: 40, wait: wait, held: map[string]int{}}
}

func mustTake(t *testing.T, q *queue, who string) *Turn {
	t.Helper()
	turn, err := q.take(context.Background(), who)
	if err != nil {
		t.Fatalf("%s: %v", who, err)
	}
	return turn
}

func TestTurnsAreLimited(t *testing.T) {
	q := newQueue(time.Hour)
	var now, most, asked atomic.Int64
	var all sync.WaitGroup
	for i := range 36 {
		all.Go(func() {
			asked.Add(1)
			turn, err := q.take(context.Background(), string(rune('a'+i%12)))
			if err != nil {
				t.Error(err)
				return
			}
			n := now.Add(1)
			for m := most.Load(); n > m && !most.CompareAndSwap(m, n); m = most.Load() {
			}
			time.Sleep(time.Millisecond)
			now.Add(-1)
			turn.Done()
			turn.Done()
		})
	}
	all.Wait()
	if m := most.Load(); m > 4 {
		t.Errorf("%d at once", m)
	}
	if q.busy != 0 || len(q.held) != 0 || len(q.waiting) != 0 {
		t.Errorf("left behind: %+v", q)
	}
}

func TestOneClientDoesNotHaveEveryTurn(t *testing.T) {
	q := newQueue(50 * time.Millisecond)
	a := mustTake(t, q, "greedy")
	mustTake(t, q, "greedy")
	if _, err := q.take(context.Background(), "greedy"); !errors.Is(err, ErrBusy) {
		t.Fatalf("got %v, want to be told that it is busy", err)
	}
	// Others are not behind the one that has to wait.
	q.wait = time.Hour
	third := make(chan *Turn)
	go func() { turn, _ := q.take(context.Background(), "greedy"); third <- turn }()
	for queued := 0; queued == 0; time.Sleep(time.Millisecond) {
		q.mu.Lock()
		queued = len(q.waiting)
		q.mu.Unlock()
	}
	mustTake(t, q, "someone").Done()
	a.Done()
	(<-third).Done()
}

func TestTheQueueHasAnEnd(t *testing.T) {
	q := newQueue(time.Hour)
	mustTake(t, q, "greedy")
	mustTake(t, q, "greedy")
	ctx, stop := context.WithCancel(context.Background())
	var left sync.WaitGroup
	for range 10 {
		left.Go(func() {
			if _, err := q.take(ctx, "greedy"); !errors.Is(err, context.Canceled) {
				t.Errorf("got %v", err)
			}
		})
	}
	for queued := 0; queued < 10; time.Sleep(time.Millisecond) {
		q.mu.Lock()
		queued = len(q.waiting)
		q.mu.Unlock()
	}
	if _, err := q.take(ctx, "greedy"); !errors.Is(err, ErrBusy) {
		t.Errorf("got %v, want no more room", err)
	}
	mustTake(t, q, "someone").Done()
	stop()
	left.Wait()
	if len(q.waiting) != 0 {
		t.Errorf("%d are still waiting", len(q.waiting))
	}
}

// What is measured is the work and not the time, which on a busy computer says nothing.
func TestAnAccountWithoutAPasswordCostsTheSame(t *testing.T) {
	hash, err := HashPassword("correct-horse-battery-staple")
	if err != nil {
		t.Fatal(err)
	}
	alloc := func(encoded string) uint64 {
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		verifyPassword("something-else", encoded)
		runtime.ReadMemStats(&after)
		return after.TotalAlloc - before.TotalAlloc
	}
	want := alloc(hash)
	for _, h := range []string{"", "x"} {
		if got := alloc(h); got < want*9/10 || got > want*11/10 {
			t.Errorf("with the hash %q: %d bytes, and %d with a real one", h, got, want)
		}
	}
}
