package cluster

import (
	"slices"
	"strings"

	"github.com/pratapdalai/vantage-nms/internal/model"
	"github.com/pratapdalai/vantage-nms/internal/store"
)

// Agreement is a group of things that have to be the same on every server, because it would
// otherwise depend on which of them happens to do the work what comes out.
//
// What only says how a server does its share is left out: how many workers it has, how often
// it looks, how long it waits. Two servers of different sizes are right to differ in that. So
// are the listeners, because each device sends to one of them.
type Agreement struct {
	// Key is what the fingerprint is published under.
	Key string
	// Work is the kind of work the group matters for, and only servers set up for it are
	// compared. Empty where it matters on every one.
	Work string
	// What begins the sentence that says that they differ. Why says what comes of it and how to
	// end it.
	What, Why string
	// Minor is a difference that costs no data and hides no fault.
	Minor bool
}

// Agreements are the groups. The fingerprints are made in config.Fingerprints, except for the
// drivers, which are no setting.
var Agreements = []Agreement{
	{Key: "drivers", What: "The device drivers are",
		Why: "How a device is polled, backed up and masked depends on which server does it. Start all of them with the same files in -driver-dir."},
	{Key: "retention", What: "The retention settings are",
		Why: "Old data is deleted by one server for all, and by its own settings, so the shortest decide. Give everything under retention, and flow.keep_per_hour, the same value on all of them."},
	{Key: "alerting", Work: model.WorkAlerting, What: "The alerting settings are",
		Why: "The same fault is judged differently once another server takes this over. Compare data_window, dependency_suppression, flap_window, flap_threshold and collector_scope under alerting."},
	{Key: "notify", Work: model.WorkNotify, What: "The notification settings are",
		Why: "Whether a message is delivered depends on which server takes it. Compare allow_private_targets, allow_hosts, max_attempts, base_backoff, max_backoff and reconcile_window under notify."},
	{Key: "messages", What: "The settings notify.base_url and cluster.announce_channel are",
		Why: "Links in messages lead to different places or nowhere, or nobody is told when a server is lost."},
	{Key: "backup", Work: model.WorkBackup, Minor: true, What: "The backup settings are",
		Why: "How often a device is backed up depends on which server did it last. Compare interval, retry_backoff, after_change_delay and follow_change_events under backup."},
	{Key: "ssh", What: "The settings for logging in to devices are",
		Why: "One server accepts a device that another one refuses. Compare port, host_key_policy and legacy_algorithms under backup.ssh."},
	{Key: "compliance", Minor: true, What: "The setting compliance.max_config_age is",
		Why: "The same device is judged differently by each server."},
	{Key: "push", Work: model.WorkPush, What: "The rules for configuration changes are",
		Why: "The strictest apply as long as every server is running. Compare four_eyes, max_devices and announce_channel under push."},
	{Key: "push_timeout", What: "The setting push.timeout is",
		Why: "A change can be taken from a server that is still working on the device. Give it the same value on all of them, also on those that do not apply changes."},
	{Key: "sso", Minor: true, What: "The settings for signing in through a provider are",
		Why: "Signing in works on one server and not on another. Compare sso.allow_hosts and the contents of the file in sso.ca_file."},
	{Key: "proxies", Minor: true, What: "The setting server.trusted_proxies is",
		Why: "Whether the audit log and the limits on failed sign-ins know who sent a request depends on which server it goes to. Name every load balancer on all of them."},
}

// disagreements says which groups differ, and between whom.
func disagreements(alive []store.ClusterNode) []Problem {
	// Another version has other drivers built in, and can have other settings. That is said
	// already, and it ends with the upgrade.
	for _, n := range alive {
		if n.Version != alive[0].Version {
			return nil
		}
	}
	var out []Problem
	for _, a := range Agreements {
		names := map[string][]string{}
		for _, n := range alive {
			if print := n.Fingerprints[a.Key]; print != "" && (a.Work == "" || n.Has(a.Work)) {
				if !slices.Contains(names[print], n.Name) {
					names[print] = append(names[print], n.Name)
				}
			}
		}
		if len(names) < 2 {
			continue
		}
		// Those that most of them agree with come last. Of two that differ nobody knows which
		// one is right, and the order is the same each time all the same.
		var sets [][]string
		for _, s := range names {
			slices.Sort(s)
			sets = append(sets, s)
		}
		slices.SortFunc(sets, func(x, y []string) int {
			if len(x) != len(y) {
				return len(x) - len(y)
			}
			return strings.Compare(x[0], y[0])
		})
		text := a.What + " not the same on " + model.InWords(sets[0], "and") + " as on " + model.InWords(sets[1], "and") + "."
		if len(sets) > 2 {
			var each []string
			for _, s := range sets {
				each = append(each, model.InWords(s, "and"))
			}
			text = a.What + " not the same on these servers: " + strings.Join(each, "; ") + "."
		}
		level := "error"
		if a.Minor {
			level = "warning"
		}
		out = append(out, Problem{Level: level, Text: text + " " + a.Why})
	}
	return out
}
