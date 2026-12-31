package auth

import (
	"context"
	"errors"
	"slices"
	"sync"
	"time"
)

// Each password that is hashed or checked takes 64 MiB while it lasts. Anybody can ask for one
// by trying to sign in, so without a limit a few hundred requests at once take all the memory
// that the rest of the product runs on.
const (
	turnsAtOnce = 4
	// turnsEach is what one client can have of them, so that one that keeps asking does not
	// keep everybody else out.
	turnsEach   = turnsAtOnce / 2
	turnsQueued = 256
	turnWait    = 5 * time.Second
)

// ErrBusy is returned when a password could not be looked at in time. It says nothing about
// the password.
var ErrBusy = errors.New("too many passwords are being checked at the moment")

var turns = &queue{atOnce: turnsAtOnce, each: turnsEach, queued: turnsQueued, wait: turnWait, held: map[string]int{}}

// queue hands out turns in the order they were asked for, passing over clients that already
// have as many as one may have.
type queue struct {
	atOnce, each, queued int
	wait                 time.Duration

	mu      sync.Mutex
	busy    int
	held    map[string]int
	waiting []*waiter
}

type waiter struct {
	who   string
	ready chan struct{}
}

// Turn is the right to hash or check passwords, one after the other.
type Turn struct {
	q    *queue
	who  string
	once sync.Once
}

// TakeTurn waits for a turn for a client, for a few seconds at most.
func TakeTurn(ctx context.Context, who string) (*Turn, error) { return turns.take(ctx, who) }

func (q *queue) take(ctx context.Context, who string) (*Turn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	w := &waiter{who: who, ready: make(chan struct{})}
	q.mu.Lock()
	mine := 0
	for _, o := range q.waiting {
		if o.who == who {
			mine++
		}
	}
	// Room is left for others here as well.
	if len(q.waiting) >= q.queued || mine >= q.queued/4 {
		q.mu.Unlock()
		return nil, ErrBusy
	}
	q.waiting = append(q.waiting, w)
	q.next()
	q.mu.Unlock()

	limit := time.NewTimer(q.wait)
	defer limit.Stop()
	var err error
	select {
	case <-w.ready:
		return &Turn{q: q, who: who}, nil
	case <-ctx.Done():
		err = ctx.Err()
	case <-limit.C:
		err = ErrBusy
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	if i := slices.Index(q.waiting, w); i >= 0 {
		q.waiting = slices.Delete(q.waiting, i, i+1)
		return nil, err
	}
	// It was given one in the same moment.
	return &Turn{q: q, who: who}, nil
}

// next gives out what is free. The lock is held.
func (q *queue) next() {
	for i := 0; i < len(q.waiting) && q.busy < q.atOnce; {
		w := q.waiting[i]
		if q.held[w.who] >= q.each {
			i++
			continue
		}
		q.busy++
		q.held[w.who]++
		q.waiting = slices.Delete(q.waiting, i, i+1)
		close(w.ready)
	}
}

// Done gives the turn back. It may be called more than once.
func (t *Turn) Done() {
	t.once.Do(func() {
		t.q.mu.Lock()
		defer t.q.mu.Unlock()
		t.q.busy--
		if t.q.held[t.who]--; t.q.held[t.who] == 0 {
			delete(t.q.held, t.who)
		}
		t.q.next()
	})
}

// Hash derives an Argon2id hash in the standard encoded form.
func (t *Turn) Hash(password string) (string, error) { return hashPassword(password) }

// Verify checks a password against an encoded hash in constant time.
//
// An empty or unreadable hash takes as long as any other. Otherwise the time an answer takes
// would tell which accounts exist, and which of them have a password.
func (t *Turn) Verify(password, encoded string) bool { return verifyPassword(password, encoded) }
