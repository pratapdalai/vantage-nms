package model

import (
	"sort"
	"strconv"
)

// The metric catalog: what a rule may be written against, and what each metric means.
//
// It exists because the alert rule editor had its own hand-written copy of this list
// and the copy had drifted. It offered four metrics the collector did not write --
// if.oper_up, if.in_errors_per_s, if.out_errors_per_s and if.in_discards_per_s -- so
// a rule built through the UI for "interface operationally up" could never fire, and
// nothing anywhere said so. (The three rates have since been made real, because the
// editor was right that they were the metrics worth alerting on; if.oper_up never
// existed and the real name is if.oper_status.) It
// also omitted every metric a device driver contributes, which contradicts the rule
// that device support is data: a YAML driver adding a metric should make that metric
// targetable without a release of the front end.
//
// So the catalog is served by the API, assembled from these core entries plus the
// loaded drivers' own specs, and the editor renders whatever it is given.

// MetricKind says what shape a metric's values have, which decides whether a plain
// threshold means anything against it.
type MetricKind string

const (
	// KindGauge is a value that moves up and down: a percentage, a rate, a latency.
	// Thresholds work.
	KindGauge MetricKind = "gauge"
	// KindState is 1 or 0. A threshold is legal but the only useful comparisons are
	// equality against one or the other.
	KindState MetricKind = "state"
	// KindCounter is a lifetime total that only ever increases. A threshold against
	// one latches on and never clears, because the value cannot come back down. The
	// editor refuses to recommend these and says why.
	KindCounter MetricKind = "counter"
)

// MetricInfo describes one metric for whoever is writing a rule against it.
type MetricInfo struct {
	Name   string     `json:"name"`
	Label  string     `json:"label"`
	Target TargetKind `json:"target"`
	Kind   MetricKind `json:"kind"`
	Unit   string     `json:"unit,omitempty"`
	// Help is shown under the metric when it is chosen. It says what the number is,
	// not what the field is called.
	Help string `json:"help,omitempty"`
	// Thresholdable is false for a metric a plain comparison cannot sensibly be
	// written against.
	Thresholdable bool `json:"thresholdable"`
	// RateOf names the counter a rate was derived from, so the editor can steer
	// someone off the counter and onto the rate.
	RateOf string `json:"rate_of,omitempty"`
	// PreferInstead names the metric to use when this one is not thresholdable.
	PreferInstead string `json:"prefer_instead,omitempty"`
	// Reachability marks the metrics that mean "we cannot see this device" rather
	// than "this device is unhealthy".
	Reachability bool `json:"reachability"`
	// FromDriver is set for a metric contributed by a device driver rather than by
	// the collector itself; the value is the driver key.
	FromDriver string `json:"from_driver,omitempty"`
	// SuggestedComparison and SuggestedThreshold seed a new rule so the first draft
	// is a sane one rather than whatever the form defaulted to.
	SuggestedComparison Comparison `json:"suggested_comparison,omitempty"`
	SuggestedThreshold  float64    `json:"suggested_threshold,omitempty"`
}

var coreMetrics = []MetricInfo{
	{
		Name: MetricICMPReachable, Label: "ICMP reachability", Target: TargetDevice,
		Kind: KindState, Unit: "up/down", Thresholdable: true, Reachability: true,
		Help:                "1 when the device answered a ping, 0 when it did not.",
		SuggestedComparison: CmpLT, SuggestedThreshold: 1,
	},
	{
		Name: MetricSNMPReachable, Label: "SNMP reachability", Target: TargetDevice,
		Kind: KindState, Unit: "up/down", Thresholdable: true, Reachability: true,
		Help:                "1 when the device answered an SNMP poll. Goes to 0 for a rotated community or a tightened management ACL, not only for a dead device.",
		SuggestedComparison: CmpLT, SuggestedThreshold: 1,
	},
	{
		Name: MetricICMPRTTms, Label: "ICMP round-trip time", Target: TargetDevice,
		Kind: KindGauge, Unit: "ms", Thresholdable: true,
		Help:                "Round-trip latency to the management address, from this collector.",
		SuggestedComparison: CmpGT, SuggestedThreshold: 250,
	},
	{
		Name: MetricICMPLossPct, Label: "ICMP packet loss", Target: TargetDevice,
		Kind: KindGauge, Unit: "%", Thresholdable: true, Reachability: true,
		Help:                "Share of probes in the last poll that went unanswered.",
		SuggestedComparison: CmpGT, SuggestedThreshold: 20,
	},
	{
		Name: MetricSysUptime, Label: "System uptime", Target: TargetDevice,
		Kind: KindGauge, Unit: "s", Thresholdable: true,
		Help:                "Seconds since the device last restarted. Alert below a small number to catch a reload; this is the one condition that cannot flap, so it needs no hold-down.",
		SuggestedComparison: CmpLT, SuggestedThreshold: 300,
	},
	{
		Name: MetricPollDurationMs, Label: "Poll duration", Target: TargetDevice,
		Kind: KindGauge, Unit: "ms", Thresholdable: true,
		Help:                "How long this collector took to poll the device. Rising times mean a loaded device or a loaded collector.",
		SuggestedComparison: CmpGT, SuggestedThreshold: 5000,
	},

	{
		Name: MetricIfOperStatus, Label: "Interface operational status", Target: TargetInterface,
		Kind: KindState, Unit: "up/down", Thresholdable: true,
		Help:                "1 when the port is up. Administratively shut ports are never evaluated, whatever the scope says.",
		SuggestedComparison: CmpLT, SuggestedThreshold: 1,
	},
	{
		Name: MetricIfUtilInPct, Label: "Inbound utilisation", Target: TargetInterface,
		Kind: KindGauge, Unit: "%", Thresholdable: true,
		Help:                "Inbound bits per second as a share of the port's speed. Needs a speed to be known.",
		SuggestedComparison: CmpGT, SuggestedThreshold: 85,
	},
	{
		Name: MetricIfUtilOutPct, Label: "Outbound utilisation", Target: TargetInterface,
		Kind: KindGauge, Unit: "%", Thresholdable: true,
		Help:                "Outbound bits per second as a share of the port's speed.",
		SuggestedComparison: CmpGT, SuggestedThreshold: 85,
	},
	{
		Name: MetricIfInBps, Label: "Inbound throughput", Target: TargetInterface,
		Kind: KindGauge, Unit: "bps", Thresholdable: true, RateOf: MetricIfInOctets,
		Help:                "Absolute inbound rate. Prefer utilisation unless the ports differ in speed.",
		SuggestedComparison: CmpGT, SuggestedThreshold: 1e9,
	},
	{
		Name: MetricIfOutBps, Label: "Outbound throughput", Target: TargetInterface,
		Kind: KindGauge, Unit: "bps", Thresholdable: true, RateOf: MetricIfOutOctets,
		Help:                "Absolute outbound rate.",
		SuggestedComparison: CmpGT, SuggestedThreshold: 1e9,
	},
	{
		Name: MetricIfInErrorsPerS, Label: "Inbound errors per second", Target: TargetInterface,
		Kind: KindGauge, Unit: "/s", Thresholdable: true, RateOf: MetricIfInErrors,
		Help:                "Input errors arriving per second. One per second on a physical port is already worth a look.",
		SuggestedComparison: CmpGT, SuggestedThreshold: 1,
	},
	{
		Name: MetricIfOutErrorsPerS, Label: "Outbound errors per second", Target: TargetInterface,
		Kind: KindGauge, Unit: "/s", Thresholdable: true, RateOf: MetricIfOutErrors,
		Help:                "Output errors per second, usually congestion or a duplex mismatch.",
		SuggestedComparison: CmpGT, SuggestedThreshold: 1,
	},
	{
		Name: MetricIfInDiscardsPerS, Label: "Inbound discards per second", Target: TargetInterface,
		Kind: KindGauge, Unit: "/s", Thresholdable: true, RateOf: MetricIfInDiscards,
		Help:                "Frames dropped on receive per second.",
		SuggestedComparison: CmpGT, SuggestedThreshold: 5,
	},
	{
		Name: MetricIfOutDiscardsPerS, Label: "Outbound discards per second", Target: TargetInterface,
		Kind: KindGauge, Unit: "/s", Thresholdable: true, RateOf: MetricIfOutDiscards,
		Help:                "Frames dropped on transmit per second — the usual sign of a congested uplink.",
		SuggestedComparison: CmpGT, SuggestedThreshold: 5,
	},

	// The raw counters. Recorded because they are what the device reported, offered
	// here so the editor can explain why they are the wrong thing to threshold
	// rather than silently leaving them out of a list that claims to be complete.
	{
		Name: MetricIfInErrors, Label: "Inbound errors (lifetime counter)", Target: TargetInterface,
		Kind: KindCounter, Unit: "errors", Thresholdable: false,
		PreferInstead: MetricIfInErrorsPerS,
		Help:          "Total since the counter last reset. It only goes up, so a threshold against it fires once and never clears.",
	},
	{
		Name: MetricIfOutErrors, Label: "Outbound errors (lifetime counter)", Target: TargetInterface,
		Kind: KindCounter, Unit: "errors", Thresholdable: false,
		PreferInstead: MetricIfOutErrorsPerS,
		Help:          "Total since the counter last reset.",
	},
	{
		Name: MetricIfInDiscards, Label: "Inbound discards (lifetime counter)", Target: TargetInterface,
		Kind: KindCounter, Unit: "frames", Thresholdable: false,
		PreferInstead: MetricIfInDiscardsPerS,
		Help:          "Total since the counter last reset.",
	},
	{
		Name: MetricIfOutDiscards, Label: "Outbound discards (lifetime counter)", Target: TargetInterface,
		Kind: KindCounter, Unit: "frames", Thresholdable: false,
		PreferInstead: MetricIfOutDiscardsPerS,
		Help:          "Total since the counter last reset.",
	},
	{
		Name: MetricIfInOctets, Label: "Inbound octets (lifetime counter)", Target: TargetInterface,
		Kind: KindCounter, Unit: "octets", Thresholdable: false,
		PreferInstead: MetricIfInBps,
		Help:          "Total since the counter last reset.",
	},
	{
		Name: MetricIfOutOctets, Label: "Outbound octets (lifetime counter)", Target: TargetInterface,
		Kind: KindCounter, Unit: "octets", Thresholdable: false,
		PreferInstead: MetricIfOutBps,
		Help:          "Total since the counter last reset.",
	},
}

// driverMetricDefaults describes the metrics drivers commonly supply. A driver metric
// not listed here is still offered, as a device gauge with no help text: an unknown
// metric from a YAML file the operator wrote is a metric they understand better than
// this catalog does.
var driverMetricDefaults = map[string]MetricInfo{
	MetricCPUPct: {
		Label: "CPU utilisation", Kind: KindGauge, Unit: "%", Thresholdable: true,
		Help:                "Processor load as the device reports it. Vendors disagree about the averaging window.",
		SuggestedComparison: CmpGT, SuggestedThreshold: 85,
	},
	MetricMemPct: {
		Label: "Memory utilisation", Kind: KindGauge, Unit: "%", Thresholdable: true,
		Help:                "Used memory as a share of the total.",
		SuggestedComparison: CmpGT, SuggestedThreshold: 90,
	},
	"session.count": {
		Label: "Session count", Kind: KindGauge, Unit: "sessions", Thresholdable: true,
		Help:                "Concurrent sessions held by a firewall. Compare against the platform's documented ceiling.",
		SuggestedComparison: CmpGT, SuggestedThreshold: 100000,
	},
}

// MetricCatalog returns the core metrics plus one entry per distinct driver-supplied
// metric name, sorted by target then label so the editor's list is stable.
//
// driverMetrics maps a metric name to the driver keys that produce it.
func MetricCatalog(driverMetrics map[string][]string) []MetricInfo {
	out := make([]MetricInfo, 0, len(coreMetrics)+len(driverMetrics))
	known := map[string]bool{}
	for _, m := range coreMetrics {
		out = append(out, m)
		known[m.Name] = true
	}

	names := make([]string, 0, len(driverMetrics))
	for name := range driverMetrics {
		names = append(names, name)
	}
	sort.Strings(names)

	for _, name := range names {
		if known[name] {
			continue
		}
		info, described := driverMetricDefaults[name]
		if !described {
			info = MetricInfo{
				Kind: KindGauge, Thresholdable: true,
				SuggestedComparison: CmpGT,
				Help:                "Supplied by a device driver.",
			}
		}
		info.Name = name
		if info.Label == "" {
			info.Label = name
		}
		info.Target = TargetDevice
		drivers := driverMetrics[name]
		sort.Strings(drivers)
		if len(drivers) > 0 {
			info.FromDriver = drivers[0]
			if len(drivers) > 1 {
				info.FromDriver = drivers[0] + " and " + pluralDrivers(len(drivers)-1)
			}
		}
		out = append(out, info)
	}

	sort.Slice(out, func(i, j int) bool {
		if out[i].Target != out[j].Target {
			return out[i].Target < out[j].Target
		}
		// Counters sink to the bottom of their group: they are listed to be explained,
		// not to be chosen.
		if (out[i].Kind == KindCounter) != (out[j].Kind == KindCounter) {
			return out[j].Kind == KindCounter
		}
		return out[i].Label < out[j].Label
	})
	return out
}

func pluralDrivers(n int) string {
	if n == 1 {
		return "1 other driver"
	}
	return strconv.Itoa(n) + " other drivers"
}

// LookupMetric finds a catalog entry. Unknown metrics report themselves as unknown
// rather than being rejected: a rule written against a metric this build does not
// describe is still a rule, and hiding it would be worse than showing a bare name.
func LookupMetric(catalog []MetricInfo, name string) (MetricInfo, bool) {
	for _, m := range catalog {
		if m.Name == name {
			return m, true
		}
	}
	return MetricInfo{Name: name, Label: name, Kind: KindGauge, Thresholdable: true}, false
}
