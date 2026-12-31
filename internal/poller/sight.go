package poller

import (
	"context"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pratapdalai/vantage-nms/internal/model"
)

const (
	asideFor        = 5 * time.Minute
	asideMinLost    = 5
	asideMinPercent = 60
	// asideProbes is how many devices are tried to tell a device that went down from a server
	// that has lost its network.
	asideProbes = 8
)

// sight remembers which of its devices this server could see and which it has lost.
//
// With two servers, one that has lost its own network sees half the devices go down, which is
// neither what has happened nor enough of them for alerting to say so. Devices come due at
// different times, so what one cycle loses says little about how many are lost. Whenever one
// is lost, some that were seen a moment ago are tried, see stepAside.
type sight struct {
	mu      sync.Mutex
	devices map[int64]seen
}

type seen struct {
	lost bool
	keep time.Time // how long this says anything
}

func newSight() *sight { return &sight{devices: map[int64]seen{}} }

// note records what a poll said about a device. before is what was stored about it. It returns
// whether this server has lost the device: it could be seen until now, here or by another
// server. A device that was down all along says nothing about this server.
func (s *sight) note(id int64, before, now model.DeviceStatus, at time.Time, interval time.Duration) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	keep := at.Add(max(5*time.Minute, 3*interval))
	if visible(now) {
		s.devices[id] = seen{keep: keep}
		return false
	}
	if _, known := s.devices[id]; !known && !visible(before) {
		return false
	}
	s.devices[id] = seen{lost: true, keep: keep}
	return true
}

func visible(s model.DeviceStatus) bool {
	return s == model.StatusUp || s == model.StatusDegraded
}

// lost returns the devices this server has lost sight of, and how many it knows about.
func (s *sight) lost(at time.Time) (ids []int64, of int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ids = []int64{}
	for id, d := range s.devices {
		switch {
		case at.After(d.keep):
			delete(s.devices, id)
			continue
		case d.lost:
			ids = append(ids, id)
		}
		of++
	}
	slices.Sort(ids)
	return ids, of
}

// mostOf is whether so many devices are lost that it looks like this server's own network,
// for when there is nothing to try that would say.
func mostOf(lost []int64, of int) bool {
	return len(lost) >= asideMinLost && len(lost)*100 >= of*asideMinPercent
}

func (s *sight) forget() {
	s.mu.Lock()
	defer s.mu.Unlock()
	clear(s.devices)
}

// shared says whether another server polls as well. If the database does not say, it is taken
// to: a lost device is then looked into for a moment longer, and nothing worse.
func (p *Poller) shared(ctx context.Context) bool {
	if p.node == "" {
		return false
	}
	yes, err := p.st.OtherPollers(ctx, p.node)
	if err != nil && ctx.Err() == nil {
		p.log.Error("cannot tell whether other servers poll", "error", err)
	}
	return yes || err != nil
}

// stepAside leaves this server's devices to the others if it is this server that cannot see
// them, and says whether it did. batch are devices it has just lost and not said so yet.
//
// To find out, it tries a few devices that were seen a moment ago, by whichever server. If the
// devices really are down, others still answer, at once, or the next server finds it out: there
// is always one left that polls. If there is nothing to try, as when all servers have just been
// started, it goes by how many are lost, and sure is false if those are not enough to tell.
func (p *Poller) stepAside(ctx context.Context, batch []reading) (left, sure bool, err error) {
	lost, of := p.sight.lost(time.Now())
	for _, r := range batch {
		if !slices.Contains(lost, r.dev.ID) {
			lost = append(lost, r.dev.ID)
		}
	}
	silent, asked, err := p.look(ctx, lost)
	if err != nil {
		return false, false, err
	}
	reason := fmt.Sprintf("%d of %d devices that were seen a moment ago do not answer it, which is more likely to be its own network than all of them", silent, asked)
	switch {
	case asked == 0 && mostOf(lost, of):
		reason = fmt.Sprintf("it lost sight of %d of %d devices, which is more likely to be its own network than all of them", len(lost), of)
	case asked == 0:
		return false, false, nil
	case silent*100 < asked*asideMinPercent:
		return false, true, nil
	}
	done, err := p.st.StepAside(ctx, p.node, reason, asideFor, lost)
	if err != nil || !done { // not done: nobody else is there any more
		return false, err == nil, err
	}
	p.log.Warn("leaving polling to the other servers for a while", "for", asideFor, "why", reason)
	// Or a site that really is down would have this server step aside for ever.
	p.sight.forget()
	p.aside.Store(true)
	return true, true, nil
}

// look tries a few devices that were seen a moment ago, by this server or another, and that
// are not in except. It stores nothing. It returns how many were silent of how many there is
// an answer about, and does not wait for the rest once enough of them have answered.
func (p *Poller) look(ctx context.Context, except []int64) (silent, asked int, err error) {
	try, err := p.st.RecentlySeenDevices(ctx, except, asideProbes)
	if err != nil {
		return 0, 0, err
	}
	c, cancel := measuring(ctx, p.cfg.Timeout)
	defer cancel()
	type answer struct {
		seen bool
		err  error
	}
	answers := make(chan answer, len(try))
	for _, d := range try {
		go func() {
			seen, err := p.reach(c, d)
			answers <- answer{seen, err}
		}()
	}
	for left := len(try); left > 0; left-- {
		var a answer
		select {
		case a = <-answers:
		case <-c.Done(): // silent for as long as a poll may take
		}
		if ctx.Err() != nil {
			return 0, 0, ctx.Err() // told to stop, and that is why nothing answered
		}
		switch {
		case a.err != nil:
			err = a.err // about the database, and says nothing about the device
			continue
		case !a.seen:
			silent++
		}
		asked++
		if (silent+left-1)*100 < len(try)*asideMinPercent {
			return silent, asked, nil
		}
	}
	if asked > 0 {
		err = nil
	}
	return silent, asked, err
}

// stillBlind tries a few devices after this server has stepped aside and its time is up. If
// most of them do not answer it steps aside again.
func (p *Poller) stillBlind(ctx context.Context) bool {
	if !p.aside.Load() {
		return false
	}
	silent, asked, err := p.look(ctx, []int64{})
	if err != nil {
		if ctx.Err() == nil {
			p.log.Error("cannot tell whether this server sees the devices again", "error", err)
		}
		return false // whatever it loses now is looked into again
	}
	if asked == 0 {
		return false // the others see nothing either
	}
	if silent*100 >= asked*asideMinPercent {
		done, err := p.st.StepAside(ctx, p.node,
			fmt.Sprintf("%d of %d devices that others can see still do not answer it", silent, asked), asideFor, []int64{})
		if err != nil {
			p.log.Error("could not leave polling to another server", "error", err)
			return false
		}
		if done {
			p.log.Warn("still cannot see the devices; leaving polling to the other servers", "for", asideFor)
			return true
		}
	}
	p.aside.Store(false)
	return false
}

// held are the results of a cycle that say a device went down, kept back until it is clear
// that it is not this server.
//
// They are settled while the cycle goes on, by one goroutine at a time. That one either stores
// them or steps aside, so it cannot do the first after the second and mark a device as polled
// that has just been left to another server.
type held struct {
	p    *Poller
	ctx  context.Context
	wg   *sync.WaitGroup // of the cycle
	gone atomic.Bool     // stepped aside

	mu   sync.Mutex
	busy bool
	last bool // nothing more is coming
	list []reading
}

func (h *held) add(r reading) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.list = append(h.list, r)
	if !h.busy {
		h.busy = true
		h.wg.Go(h.settle)
	}
}

// finish settles, at the end of the cycle, what there was nothing to tell by until then.
func (h *held) finish() {
	h.mu.Lock()
	h.last = true
	h.mu.Unlock()
	if !h.gone.Load() {
		h.settle()
	}
}

// settle works out what the results mean, for as long as there are any. Those that come in
// while it does wait for the next round: the devices that answered in this one may have done
// so just before the network went.
func (h *held) settle() {
	p, ctx := h.p, h.ctx
	for {
		h.mu.Lock()
		batch := h.list
		h.list = nil
		if len(batch) == 0 {
			h.busy = false
			h.mu.Unlock()
			return
		}
		h.mu.Unlock()

		left, sure, err := p.stepAside(ctx, batch)
		h.mu.Lock()
		if err == nil && !sure && !h.last {
			// The next one that is lost may tell, or a device that is seen until then.
			more := len(h.list) > 0
			h.list = append(batch, h.list...)
			h.busy = more
			h.mu.Unlock()
			if more {
				continue
			}
			return
		}
		h.mu.Unlock()
		switch {
		// Nothing has been stored in either case, so the devices are still due: here at the
		// next tick, or for whoever polls them after this server has stopped.
		case ctx.Err() != nil:
			return
		case err != nil:
			p.log.Error("devices do not answer, and it could not be found out whether that is this server's own network; "+
				"they are polled again at the next tick", "devices", len(batch), "error", err)
			continue
		case left:
			h.gone.Store(true)
			return
		}
		for _, r := range batch {
			p.record(ctx, r)
		}
	}
}
