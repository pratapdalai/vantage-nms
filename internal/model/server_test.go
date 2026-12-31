package model

import (
	"strings"
	"testing"
)

func TestLeftBehind(t *testing.T) {
	const all = "poller alerting discovery notify reporting backup push compliance syslog trap flow"
	for name, c := range map[string]struct{ did, running, want string }{
		"everything has been taken over": {"poller alerting", all, "Its work has been taken over."},
		"requests only":                  {"", all, ""},
		"unknown work":                   {"something new", all, ""},
		"nobody sends notifications": {"poller notify", "poller alerting",
			"No running server does this now: sending notifications. Start it again, or set notify.enabled on another server. The rest of its work has been taken over."},
		"nothing has been taken over": {"notify reporting backup", "poller",
			"No running server does this now: sending notifications, running scheduled reports and service levels and backing up configurations. Start it again, or set notify.enabled, reporting.enabled and backup.enabled on another server."},
		// Another one listens as well, and on an address of its own.
		"a listener": {"poller syslog trap flow", all,
			"Its work has been taken over. Devices that send syslog messages, SNMP traps or flow data to its own address are not heard."},
		"the only listener": {"syslog", "poller",
			"No running server does this now: receiving syslog messages. Start it again, or set syslog.enabled on another server. Devices that send syslog messages to its own address are not heard."},
		"nothing but a listener": {"trap", all, "Devices that send SNMP traps to its own address are not heard."},
	} {
		if got := LeftBehind(strings.Fields(c.did), strings.Fields(c.running)).String(); got != c.want {
			t.Errorf("%s:\n got %s\nwant %s", name, got, c.want)
		}
	}
}
