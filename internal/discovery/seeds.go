package discovery

import (
	"fmt"
	"net/netip"
	"strings"
)

// ExpandSeeds turns seed specifications into concrete probe targets.
//
// Accepted forms:
//
//	10.0.0.1            a single address
//	10.0.0.0/24         a CIDR block
//	10.0.0.10-10.0.0.50 an inclusive range
//	10.0.0.10-50        an inclusive range, last octet shorthand
//
// For IPv4 prefixes of /30 or wider the network and broadcast addresses are skipped,
// since probing them wastes time and can provoke complaints from security monitoring.
//
// The cap matters: a mistyped /8 is 16.7 million probes, which would hammer the
// network and look indistinguishable from a scan. Refusing loudly beats launching it.
// ExpandOptions bounds and permits what a seed list may expand to.
type ExpandOptions struct {
	// Max caps the number of targets. Zero means 65536.
	Max int
	// AllowLoopback permits 127.0.0.0/8, which is off by default.
	AllowLoopback bool
}

func ExpandSeeds(seeds []string, opts ExpandOptions) ([]netip.Addr, error) {
	max := opts.Max
	if max <= 0 {
		max = 65536
	}
	seen := make(map[netip.Addr]struct{})
	var out []netip.Addr
	skipped := 0

	appendAddr := func(a netip.Addr) error {
		if !a.IsValid() || a.IsUnspecified() || a.IsMulticast() {
			skipped++
			return nil
		}
		// Loopback is excluded by default because discovering 127.0.0.1 is nearly
		// always a typo, and a collector polling itself tells nobody anything. It is
		// allowed on request, because a lab or demo estate of simulated agents lives
		// on loopback, and silently refusing to probe it looked for a while like the
		// simulator was broken rather than the guard doing its job.
		if a.IsLoopback() && !opts.AllowLoopback {
			skipped++
			return nil
		}
		if _, dup := seen[a]; dup {
			return nil
		}
		if len(out) >= max {
			return fmt.Errorf("seed expansion exceeds the %d-target limit; "+
				"narrow the ranges or raise discovery.max_targets", max)
		}
		seen[a] = struct{}{}
		out = append(out, a)
		return nil
	}

	for _, raw := range seeds {
		spec := strings.TrimSpace(raw)
		if spec == "" {
			continue
		}

		switch {
		case strings.Contains(spec, "/"):
			p, err := netip.ParsePrefix(spec)
			if err != nil {
				return nil, fmt.Errorf("seed %q: %w", spec, err)
			}
			p = p.Masked()

			if p.Addr().Is4() && p.Bits() < 31 {
				total := 1 << uint(32-p.Bits())
				if total-2 > max {
					return nil, fmt.Errorf("seed %q expands to %d addresses, over the %d-target limit",
						spec, total-2, max)
				}
			}

			addr := p.Addr()
			last := lastInPrefix(p)
			skipEdges := addr.Is4() && p.Bits() < 31

			for cur := addr; ; cur = cur.Next() {
				isNetwork := cur == addr
				isBroadcast := cur == last
				if !(skipEdges && (isNetwork || isBroadcast)) {
					if err := appendAddr(cur); err != nil {
						return nil, err
					}
				}
				if cur == last {
					break
				}
			}

		case strings.Contains(spec, "-"):
			lo, hi, err := parseRange(spec)
			if err != nil {
				return nil, err
			}
			for cur := lo; ; cur = cur.Next() {
				if err := appendAddr(cur); err != nil {
					return nil, err
				}
				if cur == hi {
					break
				}
				if !cur.Less(hi) {
					break
				}
			}

		default:
			a, err := netip.ParseAddr(spec)
			if err != nil {
				return nil, fmt.Errorf("seed %q: %w", spec, err)
			}
			if err := appendAddr(a); err != nil {
				return nil, err
			}
		}
	}

	// Say why nothing is left. "No probeable addresses" with no reason sends people
	// hunting for a fault in the collector when the answer is that their seed was
	// filtered on purpose.
	if len(out) == 0 && skipped > 0 {
		return nil, fmt.Errorf(
			"all %d address(es) in those seeds were skipped as loopback, "+
				"unspecified or multicast; set discovery.allow_loopback to probe "+
				"127.0.0.0/8 (a simulated or lab estate)", skipped)
	}

	return out, nil
}

func parseRange(spec string) (netip.Addr, netip.Addr, error) {
	parts := strings.SplitN(spec, "-", 2)
	loStr := strings.TrimSpace(parts[0])
	hiStr := strings.TrimSpace(parts[1])

	lo, err := netip.ParseAddr(loStr)
	if err != nil {
		return netip.Addr{}, netip.Addr{}, fmt.Errorf("seed %q: %w", spec, err)
	}

	// Shorthand: 10.0.0.10-50 means the final octet runs to 50.
	if !strings.Contains(hiStr, ".") && !strings.Contains(hiStr, ":") {
		dot := strings.LastIndex(loStr, ".")
		if dot < 0 {
			return netip.Addr{}, netip.Addr{}, fmt.Errorf("seed %q: cannot interpret range end %q", spec, hiStr)
		}
		hiStr = loStr[:dot+1] + hiStr
	}

	hi, err := netip.ParseAddr(hiStr)
	if err != nil {
		return netip.Addr{}, netip.Addr{}, fmt.Errorf("seed %q: %w", spec, err)
	}
	if hi.Less(lo) {
		return netip.Addr{}, netip.Addr{}, fmt.Errorf("seed %q: range end precedes its start", spec)
	}
	if lo.Is4() != hi.Is4() {
		return netip.Addr{}, netip.Addr{}, fmt.Errorf("seed %q: mixed address families", spec)
	}
	return lo, hi, nil
}

// lastInPrefix returns the final address of a prefix.
func lastInPrefix(p netip.Prefix) netip.Addr {
	if p.Addr().Is4() {
		b := p.Addr().As4()
		hostBits := 32 - p.Bits()
		var v uint32
		for i := 0; i < 4; i++ {
			v = v<<8 | uint32(b[i])
		}
		if hostBits >= 32 {
			v = ^uint32(0)
		} else {
			v |= (1 << uint(hostBits)) - 1
		}
		var out [4]byte
		for i := 3; i >= 0; i-- {
			out[i] = byte(v)
			v >>= 8
		}
		return netip.AddrFrom4(out)
	}

	b := p.Addr().As16()
	hostBits := 128 - p.Bits()
	for i := 15; i >= 0 && hostBits > 0; i-- {
		n := hostBits
		if n > 8 {
			n = 8
		}
		b[i] |= byte((1 << uint(n)) - 1)
		hostBits -= n
	}
	return netip.AddrFrom16(b)
}
