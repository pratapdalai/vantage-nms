package alerting

import (
	"testing"
	"time"

	"github.com/pratapdalai/vantage-nms/internal/config"
	"github.com/pratapdalai/vantage-nms/internal/model"
	"github.com/pratapdalai/vantage-nms/internal/store"
)

func defaultScopeConfig() config.CollectorScopeConfig {
	return config.CollectorScopeConfig{
		Enabled:        true,
		MinUnexplained: 3,
		MinDevices:     5,
		MinPercent:     60,
		SNMPWindow:     10 * time.Minute,
	}
}

// The thresholds are the safety property. Each case below is a real operational
// situation, and the ones that must NOT fire matter more than the ones that must:
// a false positive withholds alerts an operator was entitled to see.
func TestCollectorScopeTriggered(t *testing.T) {
	cfg := defaultScopeConfig()

	cases := []struct {
		name string
		ev   store.VisibilityEvidence
		want bool
	}{
		{
			"quiet estate",
			store.VisibilityEvidence{Monitored: 40, Unseen: 0, Unexplained: 0},
			false,
		},
		{
			// A core outage: everything below it is unseen, but the dependency graph
			// accounts for all of it. This is the case the product already answers
			// well, and the one most likely to be wrongly swallowed by this rule.
			"core outage, every victim explained",
			store.VisibilityEvidence{Monitored: 40, Unseen: 38, Unexplained: 1},
			false,
		},
		{
			// One site dark behind its own root. Unexplained is 1 (the site root).
			"one site behind its own root",
			store.VisibilityEvidence{Monitored: 100, Unseen: 20, Unexplained: 1},
			false,
		},
		{
			// Two unrelated devices with dead agents. Noisy, but two alerts is the
			// honest answer; a collector theory is not warranted.
			"two independent failures",
			store.VisibilityEvidence{Monitored: 40, Unseen: 2, Unexplained: 2},
			false,
		},
		{
			// Enough unexplained devices, but they are a minority of the estate, so
			// the collector is demonstrably still reaching most of it.
			"many unexplained but most of the estate still visible",
			store.VisibilityEvidence{Monitored: 100, Unseen: 20, Unexplained: 20},
			false,
		},
		{
			// A three-device lab. 100% unseen, but below MinDevices: too small for
			// "most of the estate" to mean anything.
			"estate too small to generalise from",
			store.VisibilityEvidence{Monitored: 3, Unseen: 3, Unexplained: 3},
			false,
		},
		{
			// Credential rotation or a management ACL: hosts still ping, agents all
			// stop answering, nothing is down, nothing upstream explains any of it.
			"estate-wide SNMP loss",
			store.VisibilityEvidence{Monitored: 11, Unseen: 11, Unexplained: 11},
			true,
		},
		{
			// Total loss spanning several independent roots: each root is its own
			// unexplained failure, which is exactly what an uncorrelated NMS pages
			// once per root for.
			"loss spanning multiple roots",
			store.VisibilityEvidence{Monitored: 50, Unseen: 50, Unexplained: 4},
			true,
		},
		{
			// Exactly on the percentage boundary. Stated as a test because integer
			// arithmetic at the boundary is the kind of thing that drifts.
			"exactly at the percentage floor",
			store.VisibilityEvidence{Monitored: 10, Unseen: 6, Unexplained: 6},
			true,
		},
		{
			"one device under the percentage floor",
			store.VisibilityEvidence{Monitored: 10, Unseen: 5, Unexplained: 5},
			false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := collectorScopeTriggered(tc.ev, cfg); got != tc.want {
				t.Errorf("collectorScopeTriggered(%+v) = %v, want %v", tc.ev, got, tc.want)
			}
		})
	}
}

// Disabling the feature must disable it completely, not merely raise the bar.
func TestCollectorScopeDisabled(t *testing.T) {
	e := &Engine{cfg: config.AlertingConfig{CollectorScope: config.CollectorScopeConfig{Enabled: false}}}
	if a, err := e.assessCollectorScope(nil, 1); err != nil || a.Active || a.Unknown {
		t.Error("assessment must be inactive when the feature is disabled")
	}
}

// Only metrics whose absence is consistent with lost visibility may be withheld. A
// threshold breach on CPU or interface errors came from a sample that arrived, which
// is itself proof the collector could see the device.
func TestReachabilityMetricsCoverAbsenceOnly(t *testing.T) {
	mustQualify := []string{
		model.MetricICMPReachable,
		model.MetricICMPLossPct,
		model.MetricSNMPReachable,
	}
	for _, m := range mustQualify {
		if !model.ReachabilityMetrics[m] {
			t.Errorf("%s measures whether the device answered and must qualify", m)
		}
	}

	mustNotQualify := []string{
		model.MetricICMPRTTms,
		model.MetricCPUPct,
		model.MetricMemPct,
		model.MetricIfInErrors,
		model.MetricIfInBps,
	}
	for _, m := range mustNotQualify {
		if model.ReachabilityMetrics[m] {
			t.Errorf("%s only exists because a sample arrived, so lost visibility cannot explain it", m)
		}
	}
}
