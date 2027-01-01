package cluster

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/pratapdalai/vantage-nms/internal/store"
)

func TestProblems(t *testing.T) {
	start := time.Now()
	mk := func(name string, edit func(*store.ClusterNode)) store.ClusterNode {
		n := store.ClusterNode{ID: name + "/1", Name: name, Alive: true, Version: "1", KeyID: "k", SessionID: "s",
			StartedAt: start, Roles: []string{"poller", "alerting"}, Status: json.RawMessage(`{"poller":{"icmp_available":true,"icmp_checked":true}}`)}
		if edit != nil {
			edit(&n)
		}
		return n
	}
	pings := func(available, checked bool) json.RawMessage {
		return json.RawMessage(fmt.Sprintf(`{"poller":{"icmp_available":%t,"icmp_checked":%t}}`, available, checked))
	}
	as := func(roles ...string) func(*store.ClusterNode) {
		return func(n *store.ClusterNode) { n.Roles = roles }
	}
	lost := func(name string, roles ...string) store.ClusterNode {
		return mk(name, func(n *store.ClusterNode) { n.Alive, n.SeenAgo, n.Roles = false, 3*time.Minute, roles })
	}
	print := func(kv ...string) func(*store.ClusterNode) {
		return func(n *store.ClusterNode) {
			n.Fingerprints = map[string]string{}
			for i := 0; i < len(kv); i += 2 {
				n.Fingerprints[kv[i]] = kv[i+1]
			}
		}
	}
	all := []string{"poller", "alerting", "syslog", "trap", "flow"}
	stopped := start
	held := []store.LeaseView{{Name: LeaseAlerting, Held: true}}
	for name, c := range map[string]struct {
		nodes  []store.ClusterNode
		leases []store.LeaseView
		want   string // what each problem has to contain, in order
	}{
		"one server":  {[]store.ClusterNode{mk("a", nil)}, held, ""},
		"two servers": {[]store.ClusterNode{mk("a", nil), mk("b", nil)}, held, ""},
		"a listener is lost": {[]store.ClusterNode{mk("a", as(all...)), lost("b", all...)}, held,
			"Its work has been taken over. Devices that send syslog messages, SNMP traps or flow data to its own address are not heard."},
		"nobody sends notifications any more": {[]store.ClusterNode{mk("a", nil), lost("b", "poller", "notify")}, held,
			"b has not been heard from for 3 minutes. No running server does this now: sending notifications. Start it again, or set notify.enabled on another server. The rest of its work has been taken over."},
		"nobody polls any more": {[]store.ClusterNode{mk("a", as("alerting")), lost("b", "poller")}, held,
			"b has not been heard from for 3 minutes. No running server does this now: polling devices. Start it again, or set poller.enabled on another server."},
		"somebody else has taken it up": {[]store.ClusterNode{mk("a", nil), lost("b", "poller", "notify"), mk("c", as("notify"))}, held,
			"Its work has been taken over."},
		"started again without it": {[]store.ClusterNode{lost("b", "poller", "notify"), mk("b", nil)}, held, ""},
		// What it did was handed over before it stopped, and nobody is to be reminded of it.
		"retired in good order": {[]store.ClusterNode{mk("a", nil), mk("b", func(n *store.ClusterNode) {
			n.Alive, n.StoppedAt, n.Roles = false, &stopped, []string{"notify", "syslog"}
		})}, held, ""},
		"never had a listener": {[]store.ClusterNode{mk("a", nil)}, held, ""},
		"other drivers": {[]store.ClusterNode{mk("a", print("drivers", "1")), mk("b", print("drivers", "2")), mk("c", print("drivers", "1"))}, held,
			"The device drivers are not the same on b as on a and c."},
		"three opinions": {[]store.ClusterNode{mk("a", print("retention", "1")), mk("b", print("retention", "2")), mk("c", print("retention", "3")), mk("d", print("retention", "1"))}, held,
			"The retention settings are not the same on these servers: b; c; a and d."},
		"two things": {[]store.ClusterNode{mk("a", print("notify", "1", "messages", "1", "alerting", "1")),
			mk("b", print("notify", "1", "messages", "2", "alerting", "2"))}, held,
			"The alerting settings are not the same on a as on b.|The settings notify.base_url and cluster.announce_channel are not the same on a as on b."},
		// It only answers requests, and never uses its own.
		"settings that it does not use": {[]store.ClusterNode{mk("a", print("alerting", "1")), mk("b", func(n *store.ClusterNode) {
			n.Roles, n.Fingerprints = []string{"poller"}, map[string]string{"alerting": "2"}
		})}, held, ""},
		"other drivers in another version": {[]store.ClusterNode{mk("a", print("drivers", "1")), mk("b", func(n *store.ClusterNode) {
			n.Version, n.Fingerprints = "2", map[string]string{"drivers": "2"}
		})}, held, "different versions"},
		"one that publishes nothing": {[]store.ClusterNode{mk("a", print("drivers", "1")), mk("b", nil)}, held, ""},
		"one lost": {[]store.ClusterNode{mk("a", nil), mk("b", func(n *store.ClusterNode) { n.Alive, n.SeenAgo = false, 3*time.Minute })}, held,
			"b has not been heard from for 3 minutes"},
		"one lost and nobody else": {[]store.ClusterNode{mk("b", func(n *store.ClusterNode) { n.Alive, n.SeenAgo = false, 3*time.Minute })}, nil,
			"b has not been heard from for 3 minutes."},
		"one lost twice": {[]store.ClusterNode{mk("a", nil), mk("b", func(n *store.ClusterNode) { n.Alive = false }), mk("b", func(n *store.ClusterNode) { n.Alive = false })}, held,
			"b has not been heard from"},
		"stopped after it was lost once": {[]store.ClusterNode{mk("a", nil), mk("b", func(n *store.ClusterNode) { n.Alive = false; n.StoppedAt = &stopped }),
			mk("b", func(n *store.ClusterNode) { n.Alive = false })}, held, ""},
		"lost and started again": {[]store.ClusterNode{mk("b", func(n *store.ClusterNode) { n.Alive = false }), mk("b", nil)}, held, ""},
		"stopped":                {[]store.ClusterNode{mk("a", nil), mk("b", func(n *store.ClusterNode) { n.Alive = false; n.StoppedAt = &stopped })}, held, ""},
		"no poller": {[]store.ClusterNode{mk("a", func(n *store.ClusterNode) { n.Roles = []string{"alerting"} })}, held,
			"No running server polls"},
		"no alerting": {[]store.ClusterNode{mk("a", func(n *store.ClusterNode) { n.Roles = []string{"poller"} })}, nil,
			"No running server evaluates alerts"},
		"between two": {[]store.ClusterNode{mk("a", nil)}, []store.LeaseView{{Name: LeaseAlerting}}, "No server is evaluating alerts at this moment"},
		"everything differs": {[]store.ClusterNode{mk("a", nil), mk("b", func(n *store.ClusterNode) {
			n.Version, n.KeyID, n.SessionID, n.ClockOffset, n.Status = "2", "x", "y", -90*time.Second, pings(false, true)
		})}, held, "different versions|different key files|different secrets|The clock of b is 90 seconds behind|Some servers can ping"},
		"one has not pinged yet": {[]store.ClusterNode{mk("a", func(n *store.ClusterNode) { n.Status = pings(false, true) }),
			mk("b", func(n *store.ClusterNode) { n.Status = pings(true, false) })}, held, ""},
		"same name": {[]store.ClusterNode{mk("a", nil), mk("a", nil)}, held, "2 running servers are called a"},
		"aside": {[]store.ClusterNode{mk("a", nil), mk("b", func(n *store.ClusterNode) {
			n.PollingOffUntil, n.PollingOffReason = &stopped, "it lost sight"
		})}, held, "b has left polling to the others for now: it lost sight"},
		"none at all": {nil, nil, ""},
	} {
		got := Problems(c.nodes, c.leases)
		var want []string
		if c.want != "" {
			want = strings.Split(c.want, "|")
		}
		if len(got) != len(want) {
			t.Errorf("%s: %+v, want %d problems", name, got, len(want))
			continue
		}
		for i, w := range want {
			if !strings.Contains(got[i].Text, w) {
				t.Errorf("%s: %q does not say %q", name, got[i].Text, w)
			}
		}
	}
}

// What nobody does stays an error, however long ago the server that did it was lost.
func TestALostServerIsARemarkOnlyWhereNothingIsMissing(t *testing.T) {
	ago := func(d time.Duration, roles ...string) []store.ClusterNode {
		return []store.ClusterNode{
			{Name: "a", ID: "a/1", Alive: true, Roles: []string{"poller", "alerting"}},
			{Name: "b", ID: "b/1", SeenAgo: d, Roles: roles},
		}
	}
	for _, c := range []struct {
		nodes []store.ClusterNode
		want  string
	}{
		{ago(time.Hour, "poller"), "error"},
		{ago(24*time.Hour, "poller"), "warning"},
		{ago(24*time.Hour, "poller", "notify"), "error"},
	} {
		if got := Problems(c.nodes, nil); len(got) != 1 || got[0].Level != c.want {
			t.Errorf("%+v, want one %s", got, c.want)
		}
	}
}

// An error is shown on every page, which is too much for a backup at another interval.
func TestWhichDifferencesAreErrors(t *testing.T) {
	for key, want := range map[string]string{"drivers": "error", "retention": "error", "backup": "warning"} {
		mk := func(name, print string) store.ClusterNode {
			return store.ClusterNode{ID: name, Name: name, Alive: true, Roles: []string{"poller", "alerting", "backup"},
				Fingerprints: map[string]string{key: print}}
		}
		if got := Problems([]store.ClusterNode{mk("a", "1"), mk("b", "2")}, nil); len(got) != 1 || got[0].Level != want {
			t.Errorf("%s: %+v, want one %s", key, got, want)
		}
	}
}

func TestValidate(t *testing.T) {
	if err := DefaultConfig().Validate(); err != nil {
		t.Error(err)
	}
	for _, edit := range []func(*Config){
		func(c *Config) { c.Heartbeat = 0 },
		func(c *Config) { c.DeadAfter = 2 * c.Heartbeat },
		func(c *Config) { c.ShutdownDelay = -1 },
		func(c *Config) { c.ShutdownDelay = time.Hour },
		func(c *Config) { c.NodeName = "a/b" },
	} {
		c := DefaultConfig()
		edit(&c)
		if c.Validate() == nil {
			t.Errorf("accepted: %+v", c)
		}
	}
}
