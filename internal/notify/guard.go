package notify

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"syscall"
	"time"
)

// A webhook target is an address an operator types and this server then connects to,
// which makes it a server-side request forgery primitive. In most products that is a
// moderate finding. In this one it is not, and the reason is worth stating plainly: a
// network monitoring server is deliberately placed where it can reach the management
// plane of every device in the estate. It holds a route to the out-of-band network,
// its source address is on the management ACL of each switch, and it is usually
// permitted through the firewall rules that stop everything else. An authenticated
// administrator cannot normally reach a core switch's HTTP interface from their laptop.
// Pointed through this product, they can -- and so can anyone who steals their session.
//
// So the guard below is not a URL syntax check. It is a check on the IP actually being
// connected to, run from the dialer's Control hook, which is the last moment before the
// socket is opened and the only place immune to a name that resolved to something
// acceptable when it was saved and to 127.0.0.1 when it was dialled. Every connection
// goes through it, including each hop of a redirect chain, because each hop dials.
//
// Two tiers, and the difference between them is whether an operator could ever have a
// legitimate reason:
//
//   - Refused unless the host is named in allow_hosts, whatever else is set: loopback, link-local, the
//     unspecified address, multicast and broadcast, and the IPv6 transition ranges
//     that embed one of those inside an address that does not look like one. Nothing
//     an operator wants to be notified by lives there. 169.254.169.254 in particular is
//     the cloud instance metadata endpoint, which hands out credentials to whoever asks
//     from the instance -- and this product is the instance.
//   - Refused by default, allowed by one setting: the private ranges. An internal chat
//     server or an automation endpoint on 10.0.0.0/8 is an ordinary thing for an
//     on-premises deployment to notify, so refusing it outright would be wrong. The
//     error names the setting, because a default that blocks a legitimate target is
//     only survivable if it says how to unblock it.
//
// The IPv4-mapped form is unmapped before any test. ::ffff:127.0.0.1 is loopback, and
// a check that reads it as a plain IPv6 address says it is not.

// ErrBlocked is returned when the product refuses to make a request. It is distinct
// from any transport error because it indicts the configuration, not the network: an
// operator who sees it needs to be sent to the channel's URL, not to their firewall.
var ErrBlocked = errors.New("blocked")

// Guard decides which addresses this server may be made to connect to.
type Guard struct {
	// AllowPrivate permits RFC 1918, carrier-grade NAT and unique-local addresses. It
	// never permits the always-refused tier.
	AllowPrivate bool
	// AllowHosts is an exact-match escape hatch for a hostname whose address would
	// otherwise be refused, for the deployment whose notification endpoint genuinely
	// is on the loopback interface of the same host. Matched on the URL's hostname
	// before resolution, so it is a statement about a name the operator typed, not
	// about wherever that name points this minute.
	AllowHosts []string

	// bypassed is set only on the copy of a guard that is handed to a dialer for a
	// connection whose target host the operator named in AllowHosts. It lifts BOTH
	// tiers, which is the whole point of the list: a hatch that only lifted the private
	// tier would still refuse the loopback endpoint it was written for, and the
	// operator would have named a host to no effect.
	//
	// It is a field on an unexported copy, not a method argument, because the dialer's
	// Control hook sees only an address. The safety that makes this acceptable is that
	// it is keyed on a name the operator typed and that redirects are refused outright
	// while it is set -- see HTTPClient.
	bypassed bool

	// unchecked is set only by CheckChannel, on a guard that never dials. It leaves out where
	// a host is, and nothing else.
	unchecked bool
}

// blockReason returns why an address is refused, or "" if it is allowed.
func (g Guard) blockReason(ip netip.Addr) string {
	if g.bypassed {
		return ""
	}
	// An IPv4 address carried inside IPv6 is the same address. Unmap before every test
	// below, or ::ffff:127.0.0.1 passes a loopback check that reads it as IPv6.
	ip = ip.Unmap()

	// The transition ranges embed an IPv4 address in an IPv6 one. A literal that looks
	// like an ordinary global address can therefore name the loopback interface, so the
	// embedded address is extracted and judged on its own terms.
	if inner, ok := embeddedV4(ip); ok {
		if why := g.blockReason(inner); why != "" {
			return why + " (embedded in an IPv6 transition address)"
		}
	}

	switch {
	case !ip.IsValid():
		return "the address could not be parsed"
	case ip.IsUnspecified():
		// 0.0.0.0 and :: are not destinations. On Linux, connecting to 0.0.0.0 reaches
		// the loopback interface, which is the thing two lines down.
		return "the unspecified address reaches this host"
	case ip.IsLoopback():
		return "a loopback address reaches this server itself"
	case ip.IsLinkLocalUnicast():
		// 169.254.0.0/16 and fe80::/10. This is where cloud instance metadata lives.
		return "a link-local address reaches instance metadata and the local segment"
	case ip.IsLinkLocalMulticast(), ip.IsInterfaceLocalMulticast(), ip.IsMulticast():
		return "a multicast address is not a notification endpoint"
	case isBroadcast(ip):
		return "the broadcast address is not a notification endpoint"
	case isThisNetwork(ip):
		// 0.0.0.0/8. Treated as local by most stacks.
		return "0.0.0.0/8 is not routable off this host"
	}

	if ip.IsPrivate() || isCGNAT(ip) {
		if g.AllowPrivate {
			return ""
		}
		return "a private address is refused by default; set notify.allow_private_targets " +
			"to true if this endpoint really is on the internal network"
	}
	return ""
}

// embeddedV4 extracts the IPv4 address carried inside an IPv6 transition address.
//
// Three encodings do this, and all three are reachable from a URL an operator can type:
// NAT64 (64:ff9b::/96) puts the four bytes in the low word, 6to4 (2002::/16) puts them
// immediately after the prefix, and Teredo (2001::/32) stores the server address in
// bytes 4-7. Without this, 2002:7f00:1:: is a global unicast address that connects to
// 127.0.0.1.
func embeddedV4(ip netip.Addr) (netip.Addr, bool) {
	if !ip.Is6() || ip.Is4In6() {
		return netip.Addr{}, false
	}
	b := ip.As16()
	switch {
	case b[0] == 0x00 && b[1] == 0x64 && b[2] == 0xff && b[3] == 0x9b:
		// NAT64 well-known prefix 64:ff9b::/96.
		return netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]}), true
	case b[0] == 0x20 && b[1] == 0x02:
		// 6to4 2002::/16.
		return netip.AddrFrom4([4]byte{b[2], b[3], b[4], b[5]}), true
	case b[0] == 0x20 && b[1] == 0x01 && b[2] == 0x00 && b[3] == 0x00:
		// Teredo 2001::/32: the server address sits in bytes 4-7.
		return netip.AddrFrom4([4]byte{b[4], b[5], b[6], b[7]}), true
	}
	return netip.Addr{}, false
}

func isBroadcast(ip netip.Addr) bool {
	return ip.Is4() && ip.As4() == [4]byte{255, 255, 255, 255}
}

func isThisNetwork(ip netip.Addr) bool {
	return ip.Is4() && ip.As4()[0] == 0
}

// isCGNAT reports 100.64.0.0/10, which netip.Addr.IsPrivate does not cover because it
// is shared carrier space rather than private space. It reaches the same places on a
// deployment behind one, so it is judged the same way.
func isCGNAT(ip netip.Addr) bool {
	if !ip.Is4() {
		return false
	}
	b := ip.As4()
	return b[0] == 100 && b[1] >= 64 && b[1] <= 127
}

// CheckAddr judges an already-resolved "host:port". This is the enforcement point.
func (g Guard) CheckAddr(address string) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		// Fail closed. An address this code cannot read is not one it may connect to.
		return fmt.Errorf("%w: cannot read the address %q", ErrBlocked, address)
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		// Control is called after resolution, so a non-literal here means something
		// unexpected happened. Fail closed for the same reason.
		return fmt.Errorf("%w: %q is not a resolved address", ErrBlocked, host)
	}
	if why := g.blockReason(ip); why != "" {
		return fmt.Errorf("%w: %s is refused because %s", ErrBlocked, ip, why)
	}
	return nil
}

// CheckURL judges a URL before it is used, by resolving its host and testing every
// address the name returns.
//
// This runs at save time so that an operator typing a bad target is told in the form
// rather than discovering it in a delivery log during an outage. It is a courtesy, not
// the control: a name can resolve differently a second later, and only CheckAddr, from
// the dialer, decides what is actually connected to. Every address is tested rather
// than the first, because a name that returns one public and one loopback address would
// otherwise pass here and be refused at dial time at random.
func (g Guard) CheckURL(ctx context.Context, raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("the URL could not be parsed: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("%w: the scheme must be http or https, not %q", ErrBlocked, u.Scheme)
	}
	host := u.Hostname()
	if host == "" {
		return fmt.Errorf("%w: the URL names no host", ErrBlocked)
	}
	return g.CheckHost(ctx, host)
}

// CheckHost is CheckURL without a URL, for a target that is a host and a port rather
// than an address: an SMTP relay. It exists because the first version of this guard had
// only CheckURL, and the email sender reached it by writing smtp://host:port -- which
// the scheme check above refused, so no email channel could be saved at all. A protocol
// that is not HTTP is not a reason to skip the check; it is a reason for the check to
// take a host.
func (g Guard) CheckHost(ctx context.Context, host string) error {
	host = strings.TrimSpace(host)
	if host == "" {
		return fmt.Errorf("%w: no host was given", ErrBlocked)
	}
	if g.unchecked {
		return nil
	}
	if g.hostAllowed(host) {
		// Named by the operator, which lifts both tiers here exactly as it does at the
		// dialer. The two have to agree or the form accepts what the socket refuses.
		return nil
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if why := g.blockReason(ip); why != "" {
			return fmt.Errorf("%w: %s is refused because %s", ErrBlocked, ip, why)
		}
		return nil
	}
	resolver := &net.Resolver{}
	ips, err := resolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		// A name that does not resolve is not blocked; it is wrong, and saying so is
		// more useful than implying the product refused it on principle.
		return fmt.Errorf("%s did not resolve: %w", host, err)
	}
	for _, ip := range ips {
		if why := g.blockReason(ip); why != "" {
			return fmt.Errorf("%w: %s resolves to %s, which is refused because %s",
				ErrBlocked, host, ip, why)
		}
	}
	return nil
}

func (g Guard) hostAllowed(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for _, h := range g.AllowHosts {
		if strings.ToLower(strings.TrimSpace(h)) == host {
			return true
		}
	}
	return false
}

// HTTPClient returns a client whose every connection -- including each hop of a
// redirect chain, because each hop dials -- is checked by this guard.
func (g Guard) HTTPClient(timeout time.Duration, allowHost string) *http.Client {
	effective := g
	bypass := allowHost != "" && g.hostAllowed(allowHost)
	if bypass {
		// The operator named this host as an exception, so the dial-time check has to
		// honour it too; otherwise the exception would pass CheckURL and be refused by
		// the dialer, which is worse than not offering one at all.
		effective.bypassed = true
	}
	dialer := &net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 30 * time.Second,
		Control: func(network, address string, _ syscall.RawConn) error {
			switch network {
			case "tcp", "tcp4", "tcp6":
			default:
				return fmt.Errorf("%w: %s is not a permitted network", ErrBlocked, network)
			}
			return effective.CheckAddr(address)
		},
	}
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			DialContext:           dialer.DialContext,
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: timeout,
			MaxIdleConns:          8,
			IdleConnTimeout:       60 * time.Second,
			// A notification body is small and a response body is read truncated, so
			// nothing here benefits from compression negotiation that an endpoint
			// could use to inflate the reply.
			DisableCompression: true,
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if bypass {
				// While the guard is lifted for a named host, a redirect is refused
				// outright. The exception is a statement about one host the operator
				// typed; following a redirect would let that host decide where the
				// lifted guard points next, which is the whole protection handed back.
				return fmt.Errorf("%w: refused to follow a redirect from %s, because the "+
					"address guard is lifted for it by name", ErrBlocked, via[0].URL.Host)
			}
			if len(via) >= 3 {
				return fmt.Errorf("stopped after %d redirects", len(via))
			}
			// A redirect from https to http would send the next request, and any token
			// in its headers, in the clear. The far end asking for that is reason to
			// stop rather than to comply.
			if via[0].URL.Scheme == "https" && req.URL.Scheme == "http" {
				return fmt.Errorf("%w: refused a redirect from https to http", ErrBlocked)
			}
			return nil
		},
	}
}

// SMTPDialer is the same check for a protocol that is not HTTP.
//
// It takes the host for the same reason HTTPClient does: without it the allow-list
// could not be honoured for mail at all, and a deployment whose relay is on this host
// -- which is the commonest shape there is, since a local relay is how most servers
// send mail -- would have no way to permit it.
func (g Guard) SMTPDialer(timeout time.Duration, allowHost string) *net.Dialer {
	effective := g
	if allowHost != "" && g.hostAllowed(allowHost) {
		effective.bypassed = true
	}
	return &net.Dialer{
		Timeout: timeout,
		Control: func(_ string, address string, _ syscall.RawConn) error {
			return effective.CheckAddr(address)
		},
	}
}
