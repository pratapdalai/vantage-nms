package api

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"

	"github.com/pratapdalai/vantage-nms/internal/clientip"
)

const clientKey ctxKey = "client"

// strangers remembers whom the log has told about, so that a proxy that nobody has named is
// reported once and not with every request. Not for more than a few: anybody can send the
// headers, and the first to do so may not be the proxy.
type strangers struct {
	mu   sync.Mutex
	seen map[netip.Addr]bool
}

const maxStrangers = 10

func (s *strangers) first(a netip.Addr) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.seen[a] || len(s.seen) >= maxStrangers {
		return false
	}
	if s.seen == nil {
		s.seen = map[netip.Addr]bool{}
	}
	s.seen[a] = true
	return true
}

// findClient works out who sent a request, once, for everything after it.
func (s *Server) findClient(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c := s.d.TrustedProxies.Of(r)
		if c.Ignored != "" && s.told.first(c.Peer) {
			if s.d.TrustedProxies.Trusted(c.Peer) {
				s.d.Log.Warn("a trusted proxy does not say who sent a request in the header that is read",
					"proxy", c.Peer.String(), "sent", c.Ignored,
					"consequence", "everybody who comes through it is recorded under its address and shares one limit on "+
						"wrong passwords, so somebody else's wrong ones can make an administrator wait",
					"fix", "have the proxy set X-Forwarded-For")
			} else {
				s.d.Log.Warn("a request came with a header that only a proxy should send, and its sender is not a trusted one",
					"sender", c.Peer.String(), "header", c.Ignored,
					"consequence", "the header is ignored: everybody who comes through this address is recorded under it and "+
						"shares one limit on wrong passwords, so somebody else's wrong ones can make an administrator wait; "+
						"and cookies are not marked Secure on its word, only if the public address is an https one",
					"fix", "if this is your load balancer or reverse proxy, add its address to server.trusted_proxies "+
						"(VANTAGE_SERVER_TRUSTED_PROXIES); if it is not, somebody is making up an address")
			}
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), clientKey, c)))
	})
}

// clientOf is who sent a request.
func clientOf(r *http.Request) clientip.Client {
	if c, ok := r.Context().Value(clientKey).(clientip.Client); ok {
		return c
	}
	return clientip.Proxies{}.Of(r)
}

// clientIP is the address to record for a request, empty where there is none.
func clientIP(r *http.Request) string { return clientOf(r).String() }

// saidHTTPS is whether a request is known to have been made over TLS.
func saidHTTPS(r *http.Request) bool { return r.TLS != nil || clientOf(r).HTTPS }

// isHTTPS is whether the browser reached this product over TLS, here or at the proxy in
// front. Where the proxy does not say, or is not trusted to, the public address does: if that
// is an https one and this is the host the browser asked for, it can only have come that way.
func isHTTPS(r *http.Request, publicURL string) bool {
	return saidHTTPS(r) || (strings.HasPrefix(publicURL, "https://") && atPublicURL(r, publicURL))
}

// atPublicURL is whether a request was made to the public address. The port that goes without
// saying may be said or not.
func atPublicURL(r *http.Request, publicURL string) bool {
	u, err := url.Parse(publicURL)
	if err != nil || u.Host == "" {
		return false
	}
	port := "80"
	if u.Scheme == "https" {
		port = "443"
	}
	split := func(hostport string) (string, string) {
		h, p, err := net.SplitHostPort(hostport)
		if err != nil {
			h = strings.Trim(hostport, "[]")
		}
		if p == "" {
			p = port
		}
		return strings.ToLower(strings.TrimSuffix(h, ".")), p
	}
	h1, p1 := split(u.Host)
	h2, p2 := split(r.Host)
	return h1 == h2 && p1 == p2
}
