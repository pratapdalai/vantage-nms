// Package icmpx performs ICMP reachability and latency probes.
//
// ICMP requires a raw socket, which needs root or cap_net_raw on Linux and Administrator on
// Windows. Without one, Linux can still send pings through a socket of another kind, for the
// groups in the net.ipv4.ping_group_range sysctl. Docker allows that to everybody in its
// containers. Rather than demanding privilege, the prober tries the one and then the other: if
// neither can be opened it reports Unavailable, and the poller falls back to treating a successful SNMP
// exchange as proof of reachability. Requiring root to monitor anything is a
// deployment-friction problem, and deployment friction is the second-worst complaint
// about every incumbent (research/01-COMPETITIVE-LANDSCAPE.md §H.9).
package icmpx

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"time"

	probing "github.com/prometheus-community/pro-bing"
)

// ErrUnavailable means ICMP probing is not possible in this environment.
var ErrUnavailable = errors.New("icmp: this process may not send pings (it needs cap_net_raw)")

// Result is the outcome of a probe.
type Result struct {
	Reachable  bool
	PacketLoss float64 // percent, 0..100
	RTT        time.Duration
	MinRTT     time.Duration
	MaxRTT     time.Duration
	Sent       int
	Received   int
}

// Options configures a probe.
type Options struct {
	// Count is how many echo requests to send. More than one is necessary to
	// measure loss at all; three is the usual compromise between accuracy and load.
	Count int
	// Interval between packets.
	Interval time.Duration
	// Timeout bounds the whole probe.
	Timeout time.Duration
	// Privileged tries a raw socket first, and an unprivileged one if that is not allowed. On
	// Windows a raw socket is the only one that works.
	Privileged bool
}

// DefaultOptions returns sensible probe settings.
func DefaultOptions() Options {
	return Options{
		Count:      3,
		Interval:   200 * time.Millisecond,
		Timeout:    3 * time.Second,
		Privileged: true,
	}
}

// Prober runs ICMP probes and remembers whether the environment permits them.
type Prober struct {
	opts Options

	// send does one probe. Replaced in tests.
	send func(ctx context.Context, target netip.Addr, raw bool) (Result, error)

	mu          sync.RWMutex
	raw         bool
	unavailable bool
	checked     bool
}

// New returns a Prober.
func New(opts Options) *Prober {
	if opts.Count <= 0 {
		opts.Count = 3
	}
	if opts.Interval <= 0 {
		opts.Interval = 200 * time.Millisecond
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 3 * time.Second
	}
	p := &Prober{opts: opts, raw: opts.Privileged}
	p.send = p.ping
	return p
}

// Available reports whether ICMP probing has been found to work. It is only
// meaningful after at least one probe attempt.
func (p *Prober) Available() bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return !p.unavailable
}

// Checked reports whether availability has been determined yet.
func (p *Prober) Checked() bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.checked
}

// Probe pings a target.
func (p *Prober) Probe(ctx context.Context, target netip.Addr) (Result, error) {
	for {
		p.mu.RLock()
		raw, skip := p.raw, p.unavailable
		p.mu.RUnlock()
		if skip {
			return Result{}, ErrUnavailable
		}
		res, err := p.send(ctx, target, raw)
		p.mu.Lock()
		if !isPermissionError(err) {
			p.checked = p.checked || err == nil
			p.mu.Unlock()
			return res, err
		}
		// A socket that cannot be opened is about this computer and not about the device, so it
		// is remembered, and the other devices do not find out again. Another probe may have
		// gone on to the second kind of socket meanwhile; that one is not to be ruled out
		// because the first failed here.
		if p.raw == raw {
			p.unavailable = !raw
			p.checked = p.unavailable
			p.raw = false
		}
		p.mu.Unlock()
	}
}

// ping sends the packets of one probe and waits for the answers.
func (p *Prober) ping(ctx context.Context, target netip.Addr, raw bool) (Result, error) {
	var res Result
	pinger := probing.New(target.String())
	pinger.SetPrivileged(raw)
	pinger.Count = p.opts.Count
	pinger.Interval = p.opts.Interval
	pinger.Timeout = p.opts.Timeout
	if target.Is6() {
		pinger.SetNetwork("ip6")
	} else {
		pinger.SetNetwork("ip4")
	}

	runCtx, cancel := context.WithTimeout(ctx, p.opts.Timeout+time.Second)
	defer cancel()

	done := make(chan error, 1)
	go func() { done <- pinger.Run() }()

	select {
	case <-runCtx.Done():
		pinger.Stop()
		return res, runCtx.Err()
	case err := <-done:
		if err != nil {
			return res, err
		}
	}

	st := pinger.Statistics()
	res.Sent = st.PacketsSent
	res.Received = st.PacketsRecv
	res.PacketLoss = st.PacketLoss
	res.RTT = st.AvgRtt
	res.MinRTT = st.MinRtt
	res.MaxRTT = st.MaxRtt
	res.Reachable = st.PacketsRecv > 0
	return res, nil
}

// isPermissionError recognises the various ways the OS says "you are not root".
func isPermissionError(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	// A firewall on this computer that blocks one address answers with the same words, but to
	// the packet and not to the opening of the socket.
	if containsFold(msg, "sendto") || containsFold(msg, "sendmsg") {
		return false
	}
	for _, frag := range []string{
		"operation not permitted",
		"socket: permission denied",
		"must be root",
		"access is denied",
		"An attempt was made to access a socket in a way forbidden",
		"raw socket",
	} {
		if containsFold(msg, frag) {
			return true
		}
	}
	return false
}

func containsFold(s, sub string) bool {
	if len(sub) > len(s) {
		return false
	}
	ls, lsub := toLower(s), toLower(sub)
	for i := 0; i+len(lsub) <= len(ls); i++ {
		if ls[i:i+len(lsub)] == lsub {
			return true
		}
	}
	return false
}

func toLower(s string) string {
	b := []byte(s)
	for i := range b {
		if b[i] >= 'A' && b[i] <= 'Z' {
			b[i] += 'a' - 'A'
		}
	}
	return string(b)
}
