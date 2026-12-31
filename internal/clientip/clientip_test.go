package clientip

import (
	"net/http"
	"net/netip"
	"strings"
	"testing"
)

func TestParse(t *testing.T) {
	for _, good := range [][]string{
		nil, {"10.0.0.1"}, {" 10.0.0.0/8 "}, {"2001:db8::1", "2001:db8:1::/48"}, {"::ffff:10.0.0.1"}, {"::ffff:10.0.0.0/104"},
	} {
		if _, err := Parse(good); err != nil {
			t.Errorf("%q: %v", good, err)
		}
	}
	for bad, says := range map[string]string{
		"":               "not an IP address",
		"haproxy":        "names are not looked up",
		"10.0.0.1:8080":  "not an IP address",
		"10.0.0":         "not an IP address",
		"10.0.0.0/33":    "not a range",
		"10.0.0.5/24":    "10.0.0.0/24 for the range",
		"0.0.0.0/0":      "everybody",
		"::/0":           "everybody",
		"::ffff:0:0/96":  "everybody",
		"fe80::1%eth0":   "network interface",
		"10.0.0.1,::1":   "not an IP address",
		"fe80::%eth0/64": "network interface",
	} {
		_, err := Parse([]string{"192.0.2.1", bad})
		if err == nil || !strings.Contains(err.Error(), says) || !strings.Contains(err.Error(), "server.trusted_proxies") {
			t.Errorf("%q: got %v, want it to say %q", bad, err, says)
		}
	}
}

func TestOf(t *testing.T) {
	trusted, err := Parse([]string{"10.0.0.0/24", "2001:db8:f::/64", "fe80::1"})
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		peer    string
		xff     []string
		proto   string
		real    string
		want    string
		https   bool
		ignored string
	}{
		"nothing in between":                    {peer: "192.0.2.7:5000", want: "192.0.2.7"},
		"the same over IPv6":                    {peer: "[2001:db8::5]:5000", want: "2001:db8::5"},
		"with a zone":                           {peer: "[fe80::9%eth0]:5000", want: "fe80::9"},
		"IPv4 on an IPv6 socket":                {peer: "[::ffff:192.0.2.7]:5000", want: "192.0.2.7"},
		"forged":                                {peer: "192.0.2.7:5000", xff: []string{"10.9.9.9"}, proto: "https", want: "192.0.2.7", ignored: "X-Forwarded-For"},
		"forged in the other header":            {peer: "192.0.2.7:5000", real: "10.9.9.9", want: "192.0.2.7", ignored: "X-Real-Ip"},
		"through a proxy":                       {peer: "10.0.0.2:5000", xff: []string{"192.0.2.7"}, proto: "https", want: "192.0.2.7", https: true},
		"through a proxy on an IPv6 socket":     {peer: "[::ffff:10.0.0.2]:5000", xff: []string{"192.0.2.7"}, want: "192.0.2.7"},
		"through a link-local proxy":            {peer: "[fe80::1%eth0]:5000", xff: []string{"192.0.2.7"}, want: "192.0.2.7"},
		"forged, and the proxy appended":        {peer: "10.0.0.2:5000", xff: []string{"10.0.0.9, 1.2.3.4, 192.0.2.7"}, want: "192.0.2.7"},
		"forged, and it added a line":           {peer: "10.0.0.2:5000", xff: []string{"1.2.3.4", "192.0.2.7"}, want: "192.0.2.7"},
		"through two proxies":                   {peer: "10.0.0.2:5000", xff: []string{"1.2.3.4, 192.0.2.7", "10.0.0.3"}, want: "192.0.2.7"},
		"garbage that the sender sent":          {peer: "10.0.0.2:5000", xff: []string{"<script>,192.0.2.7"}, want: "192.0.2.7"},
		"garbage from the proxy":                {peer: "10.0.0.2:5000", xff: []string{"1.2.3.4, unknown"}, want: "10.0.0.2"},
		"garbage from the second one":           {peer: "10.0.0.2:5000", xff: []string{"1.2.3.4, unknown, 10.0.0.3"}, want: "10.0.0.3"},
		"empty entries":                         {peer: "10.0.0.2:5000", xff: []string{"", "192.0.2.7,, ", ","}, want: "192.0.2.7"},
		"with a port":                           {peer: "10.0.0.2:5000", xff: []string{"192.0.2.7:41000"}, want: "192.0.2.7"},
		"IPv6":                                  {peer: "10.0.0.2:5000", xff: []string{"2001:db8::5"}, want: "2001:db8::5"},
		"IPv6 in brackets":                      {peer: "10.0.0.2:5000", xff: []string{"[2001:db8::5]"}, want: "2001:db8::5"},
		"IPv6 with a port":                      {peer: "10.0.0.2:5000", xff: []string{"[2001:db8::5]:41000"}, want: "2001:db8::5"},
		"IPv6 with a zone":                      {peer: "10.0.0.2:5000", xff: []string{"fe80::5%eth1"}, want: "fe80::5"},
		"a mapped address":                      {peer: "10.0.0.2:5000", xff: []string{"::ffff:192.0.2.7"}, want: "192.0.2.7"},
		"a mapped address of a proxy":           {peer: "10.0.0.2:5000", xff: []string{"192.0.2.7, ::ffff:10.0.0.3"}, want: "192.0.2.7"},
		"IPv4 in brackets":                      {peer: "10.0.0.2:5000", xff: []string{"[192.0.2.7]"}, want: "10.0.0.2"},
		"only proxies":                          {peer: "10.0.0.2:5000", xff: []string{"10.0.0.4, 10.0.0.3"}, want: "10.0.0.4"},
		"a proxy that says nothing":             {peer: "10.0.0.2:5000", want: "10.0.0.2"},
		"a proxy with only the other header":    {peer: "10.0.0.2:5000", real: "192.0.2.7", want: "10.0.0.2", ignored: "X-Real-Ip"},
		"plain HTTP at the proxy":               {peer: "10.0.0.2:5000", xff: []string{"192.0.2.7"}, proto: "http", want: "192.0.2.7"},
		"TLS at the first of two proxies":       {peer: "10.0.0.2:5000", xff: []string{"192.0.2.7, 10.0.0.3"}, proto: "HTTPS, http", want: "192.0.2.7", https: true},
		"a connection that has no address":      {peer: "pipe", xff: []string{"192.0.2.7"}, want: "", ignored: "X-Forwarded-For"},
		"next to the range, and not trusted":    {peer: "10.0.1.2:5000", xff: []string{"192.0.2.7"}, want: "10.0.1.2", ignored: "X-Forwarded-For"},
		"an IPv6 proxy":                         {peer: "[2001:db8:f::2]:5000", xff: []string{"192.0.2.7"}, want: "192.0.2.7"},
		"a proxy that passes on the other two":  {peer: "10.0.0.2:5000", xff: []string{"192.0.2.7"}, real: "1.2.3.4", want: "192.0.2.7"},
		"a quoted address, as in the other one": {peer: "10.0.0.2:5000", xff: []string{`"[2001:db8::5]:80"`}, want: "2001:db8::5"},
	} {
		r := &http.Request{RemoteAddr: c.peer, Header: http.Header{}}
		for _, l := range c.xff {
			r.Header.Add("X-Forwarded-For", l)
		}
		if c.proto != "" {
			r.Header.Set("X-Forwarded-Proto", c.proto)
		}
		if c.real != "" {
			r.Header.Set("X-Real-IP", c.real)
		}
		got := trusted.Of(r)
		if got.String() != c.want || got.HTTPS != c.https || got.Ignored != c.ignored {
			t.Errorf("%s: got %q https=%v ignored=%q, want %q https=%v ignored=%q",
				name, got, got.HTTPS, got.Ignored, c.want, c.https, c.ignored)
		}
		// Without the setting nobody is believed.
		r.Header.Set("X-Forwarded-Proto", "https")
		if got := (Proxies{}).Of(r); got.Addr != got.Peer || got.HTTPS || got.Ignored == "" {
			t.Errorf("%s: with nobody trusted, got %+v", name, got)
		}
	}
}

func TestSite(t *testing.T) {
	for in, want := range map[string]string{
		"192.0.2.1": "192.0.2.1", "::ffff:192.0.2.1": "192.0.2.1",
		"2001:db8:1:2:3:4:5:6": "2001:db8:1:2::/64", "fe80::1%eth0": "fe80::/64",
	} {
		if got := Site(netip.MustParseAddr(in)); got != want {
			t.Errorf("%s: got %s, want %s", in, got, want)
		}
	}
	if Site(netip.Addr{}) == "" {
		t.Error("no name for a connection without an address")
	}
}
