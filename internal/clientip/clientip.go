// Package clientip finds out who sent a request when there may be proxies in between.
//
// A proxy passes on the address it was called from in a header, and anybody can send that
// header. So it is believed only from the addresses that whoever runs the server has named,
// and only as far back as those go: each proxy vouches for the one that called it and for
// nothing that one said.
package clientip

import (
	"fmt"
	"net/http"
	"net/netip"
	"strings"
)

// Proxies are the addresses whose forwarding headers are believed. The zero value is nobody.
type Proxies struct{ ranges []netip.Prefix }

// Parse reads the server.trusted_proxies setting: addresses and CIDR ranges.
func Parse(list []string) (Proxies, error) {
	var p Proxies
	for _, raw := range list {
		r, err := parseRange(strings.TrimSpace(raw))
		if err != nil {
			return Proxies{}, fmt.Errorf("server.trusted_proxies: %q %w", raw, err)
		}
		p.ranges = append(p.ranges, r)
	}
	return p, nil
}

func parseRange(s string) (netip.Prefix, error) {
	var none netip.Prefix
	if strings.Contains(s, "%") {
		return none, fmt.Errorf("names a network interface; leave out the %% and what follows it")
	}
	if !strings.Contains(s, "/") {
		a, err := netip.ParseAddr(s)
		if err != nil {
			return none, fmt.Errorf("is not an IP address or a range such as 10.0.0.0/24 (names are not looked up)")
		}
		a = a.Unmap()
		return netip.PrefixFrom(a, a.BitLen()), nil
	}
	r, err := netip.ParsePrefix(s)
	if err != nil {
		return none, fmt.Errorf("is not a range such as 10.0.0.0/24 or 2001:db8::/64")
	}
	if a := r.Addr(); a.Is4In6() && r.Bits() >= 96 {
		r = netip.PrefixFrom(a.Unmap(), r.Bits()-96)
	}
	if r != r.Masked() {
		// Either could be meant, and the range trusts many more.
		return none, fmt.Errorf("is the address of one machine with the size of a range; write %s for the one, or %s for the range",
			r.Addr(), r.Masked())
	}
	if r.Bits() == 0 {
		return none, fmt.Errorf("would believe everybody, and then anybody could choose the address they are recorded under; " +
			"name the addresses of the proxies")
	}
	return r, nil
}

// Any says whether there are any.
func (p Proxies) Any() bool { return len(p.ranges) > 0 }

// Trusted says whether an address belongs to one of them.
func (p Proxies) Trusted(a netip.Addr) bool {
	for _, r := range p.ranges {
		if r.Contains(a) {
			return true
		}
	}
	return false
}

// Client is what is known about where a request came from.
type Client struct {
	// Addr is the sender. Invalid if the connection has no IP address, as in a test.
	Addr netip.Addr
	// Peer is who the connection is from: the sender, or the last proxy.
	Peer netip.Addr
	// HTTPS is whether a trusted proxy said that the sender used it.
	HTTPS bool
	// Ignored names a forwarding header that was there and was not used, for the log.
	Ignored string
}

// String is the address, or empty.
func (c Client) String() string {
	if !c.Addr.IsValid() {
		return ""
	}
	return c.Addr.String()
}

// Of works out who sent a request.
//
// X-Forwarded-For is read from its end, where the proxy nearest to this server wrote. Trusted
// proxies are stepped over and the first other address is the sender. What stands before it
// was sent by them, and could be anything.
func (p Proxies) Of(r *http.Request) Client {
	peer, _ := parseHop(r.RemoteAddr)
	c := Client{Addr: peer, Peer: peer}
	if !peer.IsValid() || !p.Trusted(peer) {
		c.Ignored = present(r, "X-Forwarded-For", "X-Forwarded-Proto", "X-Real-Ip", "Forwarded", "True-Client-Ip")
		return c
	}
	lines := r.Header.Values("X-Forwarded-For")
	if len(lines) == 0 {
		c.Ignored = present(r, "X-Real-Ip", "Forwarded", "True-Client-Ip")
	}
	c.Addr = p.sender(peer, lines)
	// In a chain, the one nearest to the browser is the first.
	proto, _, _ := strings.Cut(r.Header.Get("X-Forwarded-Proto"), ",")
	c.HTTPS = strings.EqualFold(strings.TrimSpace(proto), "https")
	return c
}

func (p Proxies) sender(peer netip.Addr, lines []string) netip.Addr {
	last := peer
	// Several lines of one header are one list, in the order they came in.
	for i := len(lines) - 1; i >= 0; i-- {
		for rest, more := lines[i], true; more; {
			var hop string
			if at := strings.LastIndexByte(rest, ','); at >= 0 {
				rest, hop = rest[:at], rest[at+1:]
			} else {
				hop, more = rest, false
			}
			if hop = strings.TrimSpace(hop); hop == "" {
				continue
			}
			a, ok := parseHop(hop)
			if !ok {
				// A trusted proxy did not know, or wrote something unreadable. It is itself the
				// last thing known, and what stands before is not vouched for by anybody.
				return last
			}
			if last = a; !p.Trusted(a) {
				return a
			}
		}
	}
	return last
}

// Site is what counts as one place when something is limited for each address. An IPv6 host has
// at least a /64 to itself, and could come from another address every time.
func Site(a netip.Addr) string {
	a = a.WithZone("").Unmap()
	if a.Is6() {
		p, _ := a.Prefix(64)
		return p.String()
	}
	return a.String()
}

func present(r *http.Request, names ...string) string {
	for _, n := range names {
		if len(r.Header.Values(n)) > 0 {
			return n
		}
	}
	return ""
}

// parseHop reads an address with or without a port, in any of the ways proxies write one:
// 192.0.2.1, 192.0.2.1:80, 2001:db8::1, [2001:db8::1], [2001:db8::1]:80, with a zone or not.
func parseHop(s string) (netip.Addr, bool) {
	s = strings.Trim(s, `"`)
	a, err := netip.ParseAddr(s)
	if err != nil {
		if inner, ok := strings.CutPrefix(s, "["); ok && strings.HasSuffix(inner, "]") {
			a, err = netip.ParseAddr(strings.TrimSuffix(inner, "]"))
			if err == nil && !a.Is6() {
				return netip.Addr{}, false
			}
		} else {
			var ap netip.AddrPort
			ap, err = netip.ParseAddrPort(s)
			a = ap.Addr()
		}
	}
	if err != nil {
		return netip.Addr{}, false
	}
	// A zone only means something on the machine that wrote it, and an IPv4 address is the
	// same one however it is written.
	return a.WithZone("").Unmap(), true
}
