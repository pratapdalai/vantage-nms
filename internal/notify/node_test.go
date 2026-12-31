package notify

import (
	"strings"
	"testing"
	"time"

	"github.com/pratapdalai/vantage-nms/internal/store"
)

func TestALostServerIsDescribedAsItIs(t *testing.T) {
	seen := time.Date(2026, 3, 1, 4, 5, 6, 0, time.UTC)
	body := func(did, running string) string {
		return renderNode(store.NodeNotice{Name: "a", LastSeen: seen, Roles: strings.Fields(did), Running: strings.Fields(running)},
			"https://nms/", time.Now).Body
	}
	const begin = "It was last heard from at 2026-03-01 04:05:06 UTC. "
	const fewer = " Until it is back there is one server fewer to take over if another is lost."
	for _, c := range []struct{ did, running, want string }{
		{"poller alerting", "poller alerting", begin + "Its work has been taken over." + fewer},
		{"poller syslog", "poller syslog", begin + "Its work has been taken over. Devices that send syslog messages to its own address are not heard." + fewer},
		{"poller notify", "poller", begin + "No running server does this now: sending notifications. Start it again, or set notify.enabled on another server. The rest of its work has been taken over."},
		{"", "poller", strings.TrimSpace(begin) + fewer},
	} {
		if got := body(c.did, c.running); got != c.want {
			t.Errorf("%q, others do %q:\n got %s\nwant %s", c.did, c.running, got, c.want)
		}
	}
}
