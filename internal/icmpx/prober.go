// Package icmpx performs ICMP reachability and latency probes.
//
// ICMP requires a raw socket, which needs root on Linux (or the
// net.ipv4.ping_group_range sysctl) and Administrator on Windows. Rather than
// demanding privilege, the prober degrades: if a raw socket cannot be opened it
// reports Unavailable, and the poller falls back to treating a successful SNMP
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
var ErrUnavailable = errors.New("icmp: raw socket unavailable (needs elevated privileges)")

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
	// Privileged selects a raw socket rather than an unprivileged UDP ping. On
	// Windows a raw socket is the only option that works.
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

	mu          sync.RWMutex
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
	return &Prober{opts: opts}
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
	var res Result

	p.mu.RLock()
	skip := p.unavailable
	p.mu.RUnlock()
	if skip {
		return res, ErrUnavailable
	}

	pinger := probing.New(target.String())
	pinger.SetPrivileged(p.opts.Privileged)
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
			// A socket-creation failure is environmental, not per-device: record it
			// once so every subsequent device does not pay the same timeout.
			if isPermissionError(err) {
				p.mu.Lock()
				p.unavailable = true
				p.checked = true
				p.mu.Unlock()
				return res, ErrUnavailable
			}
			return res, err
		}
	}

	p.mu.Lock()
	p.checked = true
	p.mu.Unlock()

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
