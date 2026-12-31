package config

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"slices"
	"strings"
)

// Fingerprints are of the settings that have to be the same on every server that shares a
// database, by the group they are in. cluster.Agreements says what each group is about, and why
// other settings are in none.
//
// They are stored where the other servers read them, so nothing secret goes in, not even
// hashed: a short password can be found from its hash by trying.
func (c Config) Fingerprints() (map[string]string, error) {
	out := map[string]string{}
	group := func(key string, values ...any) {
		h := sha256.New()
		for _, v := range values {
			fmt.Fprintf(h, "%q\n", fmt.Sprint(v))
		}
		out[key] = hex.EncodeToString(h.Sum(nil))
	}

	r := c.Retention
	// Not partitions_ahead: making tomorrow's table early changes nothing.
	group("retention", r.RawDays, r.EventDays, r.FlowDays, r.FlowHourDays, c.Flow.KeepPerHour, r.ConfigVersions,
		r.ConfigDays, r.BackupRunDays, r.NotifyDays, r.ReportDays, r.PushDays, r.ComplianceRunDays)

	a := c.Alerting
	group("alerting", a.DataWindow, a.DependencySuppression, a.FlapWindow, a.FlapThreshold, a.CollectorScope)

	n := c.Notify
	group("notify", n.AllowPrivateTargets, hosts(n.AllowHosts), n.MaxAttempts, n.BaseBackoff, n.MaxBackoff, n.ReconcileWindow)
	group("messages", strings.TrimRight(n.BaseURL, "/"), c.Cluster.AnnounceChannel)

	b := c.Backup
	group("backup", b.Interval, b.RetryBackoff, b.AfterChangeDelay, b.FollowChangeEvents)
	group("ssh", b.SSH.Port, b.SSH.HostKeyPolicy, b.SSH.LegacyAlgorithms)
	group("compliance", c.Compliance.MaxConfigAge)
	group("push", c.Push.FourEyes, c.Push.MaxDevices, c.Push.AnnounceChannel)
	group("push_timeout", c.Push.Timeout)

	// The file can be in another place on each server. What is in it counts.
	var authorities []byte
	if c.SSO.CAFile != "" {
		var err error
		if authorities, err = os.ReadFile(c.SSO.CAFile); err != nil {
			return nil, fmt.Errorf("sso.ca_file: %w", err)
		}
	}
	group("sso", hosts(c.SSO.AllowHosts), strings.Join(strings.Fields(string(authorities)), " "))
	group("proxies", hosts(c.Server.TrustedProxies))
	return out, nil
}

// hosts is a list of host names in which neither the order nor capitals matter.
func hosts(list []string) []string {
	out := []string{}
	for _, h := range list {
		if h = strings.ToLower(strings.TrimSpace(h)); h != "" {
			out = append(out, h)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}
