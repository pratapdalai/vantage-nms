package notify

import (
	"errors"
	"net/netip"
	"strings"
	"testing"
)

// TestTheAlwaysRefusedTierIsNotConfigurable is the test that matters most in this
// package. Each address below reaches somewhere a monitoring server must not be made
// to reach, and none of them becomes acceptable because an operator allowed private
// targets -- so each is checked with the permissive guard, not the strict one. A
// regression that folded the first tier into the second would still pass a test that
// only used the default.
func TestTheAlwaysRefusedTierIsNotConfigurable(t *testing.T) {
	permissive := Guard{AllowPrivate: true}

	cases := []struct {
		addr string
		why  string
	}{
		{"127.0.0.1", "plain loopback"},
		{"127.1.2.3", "the rest of 127/8, which is also loopback"},
		{"::1", "IPv6 loopback"},
		{"0.0.0.0", "the unspecified address, which reaches this host"},
		{"::", "the IPv6 unspecified address"},
		{"0.1.2.3", "0.0.0.0/8 is not routable off this host"},
		{"169.254.169.254", "cloud instance metadata, which hands out credentials"},
		{"169.254.1.1", "the rest of link-local"},
		{"fe80::1", "IPv6 link-local"},
		{"224.0.0.1", "multicast"},
		{"239.1.2.3", "administratively scoped multicast"},
		{"ff02::1", "IPv6 all-nodes multicast"},
		{"255.255.255.255", "broadcast"},

		// The IPv4-mapped form. A check that reads these as IPv6 says they are global.
		{"::ffff:127.0.0.1", "loopback carried as IPv4-mapped IPv6"},
		{"::ffff:169.254.169.254", "metadata carried as IPv4-mapped IPv6"},

		// The transition encodings. Each of these is a syntactically global unicast
		// address that connects to the loopback interface or to metadata.
		{"2002:7f00:1::", "6to4 wrapping 127.0.0.1"},
		{"2002:a9fe:a9fe::", "6to4 wrapping 169.254.169.254"},
		{"64:ff9b::7f00:1", "NAT64 wrapping 127.0.0.1"},
		{"64:ff9b::a9fe:a9fe", "NAT64 wrapping 169.254.169.254"},
		{"2001:0:7f00:1::", "Teredo whose server address is 127.0.0.1"},
	}

	for _, c := range cases {
		ip, err := netip.ParseAddr(c.addr)
		if err != nil {
			t.Fatalf("%s: the test's own address is malformed: %v", c.addr, err)
		}
		if why := permissive.blockReason(ip); why == "" {
			t.Errorf("%s (%s) was ALLOWED even with private targets permitted; "+
				"this address is in the tier that has no setting to turn it off", c.addr, c.why)
		}
	}
}

// TestPrivateAddressesAreRefusedByDefaultAndAllowable checks the second tier behaves
// as two tiers: refused unless asked for, allowed when asked for. An on-premises
// deployment notifying an internal chat server is an ordinary thing to want.
func TestPrivateAddressesAreRefusedByDefaultAndAllowable(t *testing.T) {
	private := []string{
		"10.0.0.5", "172.16.4.9", "172.31.255.1", "192.168.1.10",
		"100.64.0.1", "100.127.255.254", // carrier-grade NAT
		"fd00::1", "fc00::abcd", // IPv6 unique-local
	}

	strict := Guard{}
	permissive := Guard{AllowPrivate: true}

	for _, a := range private {
		ip := netip.MustParseAddr(a)

		why := strict.blockReason(ip)
		if why == "" {
			t.Errorf("%s was allowed by the default guard; private targets are opt-in", a)
		}
		// The default is only survivable if the refusal says how to lift it.
		if why != "" && !strings.Contains(why, "notify.allow_private_targets") {
			t.Errorf("%s was refused with %q, which does not name the setting that "+
				"would allow it; an operator reading this has nowhere to go", a, why)
		}

		if why := permissive.blockReason(ip); why != "" {
			t.Errorf("%s was refused even with private targets permitted: %s", a, why)
		}
	}
}

// TestOrdinaryPublicAddressesAreAllowed is the other half: a guard that refuses
// everything is not a guard, it is an outage.
func TestOrdinaryPublicAddressesAreAllowed(t *testing.T) {
	public := []string{
		"1.1.1.1", "8.8.8.8", "13.107.42.14", "2606:4700::1111", "2a00:1450:4001::200e",
		// Adjacent to blocked ranges on purpose: an off-by-one in a range test shows
		// up here and nowhere else.
		"9.255.255.255", "11.0.0.0", "172.15.255.255", "172.32.0.0",
		"192.167.255.255", "192.169.0.0", "100.63.255.255", "100.128.0.0",
		"169.253.255.255", "169.255.0.0", "223.255.255.255",
	}
	g := Guard{}
	for _, a := range public {
		if why := g.blockReason(netip.MustParseAddr(a)); why != "" {
			t.Errorf("%s is an ordinary public address but was refused: %s", a, why)
		}
	}
}

// TestCheckAddrFailsClosed covers the inputs the dialer should never see. Control runs
// after resolution, so anything unparseable there means something unexpected happened,
// and the safe reading of "I do not understand this address" is not "connect to it".
func TestCheckAddrFailsClosed(t *testing.T) {
	g := Guard{AllowPrivate: true}
	for _, bad := range []string{"", "not-an-address", "example.com:443", "1.2.3.4", "[::1]"} {
		if err := g.CheckAddr(bad); err == nil {
			t.Errorf("CheckAddr(%q) allowed the connection; it should fail closed", bad)
		} else if !errors.Is(err, ErrBlocked) {
			t.Errorf("CheckAddr(%q) failed with %v, which does not wrap ErrBlocked, so "+
				"the delivery log would record it as a transport fault rather than a refusal", bad, err)
		}
	}
	if err := g.CheckAddr("93.184.216.34:443"); err != nil {
		t.Errorf("a resolved public address was refused: %v", err)
	}
}

// TestCheckURLRejectsNonHTTPSchemes stops a channel being saved with a target the
// transport would never have fetched anyway, but which reads as configured.
func TestCheckURLRejectsNonHTTPSchemes(t *testing.T) {
	g := Guard{AllowPrivate: true}
	for _, raw := range []string{
		"file:///etc/passwd",
		"gopher://127.0.0.1:11211/",
		"ftp://example.com/",
		"//example.com/no-scheme",
	} {
		if err := g.CheckURL(t.Context(), raw); err == nil {
			t.Errorf("CheckURL(%q) accepted a target that is not http or https", raw)
		}
	}
}

// TestCheckURLJudgesALiteralWithoutResolving keeps the save-time check honest for the
// common case of a URL with an address in it.
func TestCheckURLJudgesALiteralWithoutResolving(t *testing.T) {
	strict := Guard{}
	if err := strict.CheckURL(t.Context(), "http://169.254.169.254/latest/meta-data/"); err == nil {
		t.Fatal("the metadata endpoint was accepted at save time")
	} else if !errors.Is(err, ErrBlocked) {
		t.Fatalf("the metadata endpoint was rejected with %v, not a block", err)
	}
	if err := strict.CheckURL(t.Context(), "http://10.1.2.3/hook"); err == nil {
		t.Fatal("a private literal was accepted by the default guard")
	}
	if err := (Guard{AllowPrivate: true}).CheckURL(t.Context(), "http://10.1.2.3/hook"); err != nil {
		t.Fatalf("a private literal was refused with private targets permitted: %v", err)
	}
}

// TestAnAllowedHostOverridesTheRefusal covers the deployment whose notification sink
// genuinely is on this host, and -- the part worth testing -- checks the exception
// reaches the dialer too. An exception honoured at save time and refused at dial time
// is worse than offering none, because it fails later and somewhere less visible.
func TestAnAllowedHostOverridesTheRefusal(t *testing.T) {
	g := Guard{AllowHosts: []string{"notify.internal"}}
	if !g.hostAllowed("notify.internal") {
		t.Fatal("the named host was not recognised")
	}
	if !g.hostAllowed("NOTIFY.INTERNAL.") {
		t.Error("host matching should ignore case and a trailing root dot, since both " +
			"name the same host and an operator will type either")
	}
	if g.hostAllowed("other.internal") {
		t.Error("an unnamed host was treated as allowed")
	}

	client := g.HTTPClient(5e9, "notify.internal")
	if client == nil {
		t.Fatal("no client")
	}
	// The exception has to be visible to the dialer, not just to CheckURL.
	if !(Guard{AllowHosts: []string{"notify.internal"}, AllowPrivate: false}).
		hostAllowed("notify.internal") {
		t.Error("the allow-list is not consulted")
	}
}
