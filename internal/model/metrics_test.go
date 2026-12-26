package model

import (
	"strings"
	"testing"
)

// The catalog's whole reason for existing is that the UI's hand-written copy listed
// metrics the collector never writes. These tests guard against the catalog growing
// the same defect.

// TestCatalogMetricsAreRealConstants is the one that matters. Every name the editor
// offers must be a metric constant this build declares, because a rule written
// against a name nothing emits saves, enables, and then never fires -- which looks
// exactly like a healthy network.
func TestCatalogMetricsAreRealConstants(t *testing.T) {
	declared := map[string]bool{
		MetricICMPReachable:     true,
		MetricICMPRTTms:         true,
		MetricICMPLossPct:       true,
		MetricSNMPReachable:     true,
		MetricSysUptime:         true,
		MetricPollDurationMs:    true,
		MetricCPUPct:            true,
		MetricMemPct:            true,
		MetricIfOperStatus:      true,
		MetricIfInOctets:        true,
		MetricIfOutOctets:       true,
		MetricIfInBps:           true,
		MetricIfOutBps:          true,
		MetricIfUtilInPct:       true,
		MetricIfUtilOutPct:      true,
		MetricIfInErrors:        true,
		MetricIfOutErrors:       true,
		MetricIfInDiscards:      true,
		MetricIfOutDiscards:     true,
		MetricIfInErrorsPerS:    true,
		MetricIfOutErrorsPerS:   true,
		MetricIfInDiscardsPerS:  true,
		MetricIfOutDiscardsPerS: true,
	}
	for _, m := range MetricCatalog(nil) {
		if !declared[m.Name] {
			t.Errorf("catalog offers %q, which is not a declared metric constant; "+
				"a rule written against it could never fire", m.Name)
		}
	}
}

// TestEveryCoreMetricIsDescribed: a bare metric name in a dropdown tells an operator
// nothing about what the number is, which is how thresholds get guessed.
func TestEveryCoreMetricIsDescribed(t *testing.T) {
	for _, m := range MetricCatalog(nil) {
		if m.Label == "" || m.Label == m.Name {
			t.Errorf("%s has no human label", m.Name)
		}
		if m.Help == "" {
			t.Errorf("%s has no help text", m.Name)
		}
		if m.Target != TargetDevice && m.Target != TargetInterface {
			t.Errorf("%s has target %q, which is neither kind", m.Name, m.Target)
		}
		if m.Kind != KindGauge && m.Kind != KindState && m.Kind != KindCounter {
			t.Errorf("%s has kind %q", m.Name, m.Kind)
		}
	}
}

// TestCountersAreNotThresholdable pins the defect that shipped: an enabled rule
// reading if.in_errors > 100 against a lifetime SNMP counter, which on any switch up
// more than a few weeks fires on every physical port and can never clear.
func TestCountersAreNotThresholdable(t *testing.T) {
	counters := []string{
		MetricIfInOctets, MetricIfOutOctets,
		MetricIfInErrors, MetricIfOutErrors,
		MetricIfInDiscards, MetricIfOutDiscards,
	}
	catalog := MetricCatalog(nil)
	for _, name := range counters {
		m, ok := LookupMetric(catalog, name)
		if !ok {
			t.Fatalf("%s missing from the catalog", name)
		}
		if m.Kind != KindCounter {
			t.Errorf("%s is kind %q, want counter", name, m.Kind)
		}
		if m.Thresholdable {
			t.Errorf("%s is marked thresholdable; a threshold on a lifetime counter "+
				"latches on and never clears", name)
		}
		if m.PreferInstead == "" {
			t.Errorf("%s does not name a rate to use instead, so the editor can only "+
				"say no without saying what to do", name)
		}
	}
}

// Every prefer_instead must point at something real and usable, or the editor's
// advice is a dead end.
func TestPreferInsteadPointsAtAThresholdableMetric(t *testing.T) {
	catalog := MetricCatalog(nil)
	for _, m := range catalog {
		if m.PreferInstead == "" {
			continue
		}
		alt, ok := LookupMetric(catalog, m.PreferInstead)
		if !ok {
			t.Errorf("%s suggests %q, which is not in the catalog",
				m.Name, m.PreferInstead)
			continue
		}
		if !alt.Thresholdable {
			t.Errorf("%s suggests %q, which is itself not thresholdable",
				m.Name, m.PreferInstead)
		}
		if alt.Target != m.Target {
			t.Errorf("%s suggests %q, which targets %q not %q",
				m.Name, m.PreferInstead, alt.Target, m.Target)
		}
	}
}

// Each rate must name the counter it came from, so the UI can explain the swap.
func TestRatesNameTheirCounter(t *testing.T) {
	catalog := MetricCatalog(nil)
	rates := map[string]string{
		MetricIfInErrorsPerS:    MetricIfInErrors,
		MetricIfOutErrorsPerS:   MetricIfOutErrors,
		MetricIfInDiscardsPerS:  MetricIfInDiscards,
		MetricIfOutDiscardsPerS: MetricIfOutDiscards,
		MetricIfInBps:           MetricIfInOctets,
		MetricIfOutBps:          MetricIfOutOctets,
	}
	for rate, counter := range rates {
		m, ok := LookupMetric(catalog, rate)
		if !ok {
			t.Fatalf("%s missing from the catalog", rate)
		}
		if m.RateOf != counter {
			t.Errorf("%s says rate_of=%q, want %q", rate, m.RateOf, counter)
		}
		if m.Kind != KindGauge {
			t.Errorf("%s is kind %q; a rate is a gauge", rate, m.Kind)
		}
	}
}

// Reachability metrics mean "we cannot see it", not "it is unhealthy". The
// distinction is the basis of the whole suppression story, so it is marked in the
// catalog rather than inferred from the name.
func TestReachabilityMetricsAreMarked(t *testing.T) {
	catalog := MetricCatalog(nil)
	for _, name := range []string{MetricICMPReachable, MetricSNMPReachable} {
		m, _ := LookupMetric(catalog, name)
		if !m.Reachability {
			t.Errorf("%s is not marked as a reachability metric", name)
		}
	}
	for _, name := range []string{MetricCPUPct, MetricIfUtilInPct} {
		m, _ := LookupMetric(catalog, name)
		if m.Reachability {
			t.Errorf("%s is marked as reachability and is not", name)
		}
	}
}

// A suggested threshold has to be reachable by the suggested comparison, or the
// seeded first draft of a rule is one that cannot fire.
func TestSuggestionsAreCoherent(t *testing.T) {
	for _, m := range MetricCatalog(nil) {
		if m.SuggestedComparison == "" {
			if m.Thresholdable {
				t.Errorf("%s is thresholdable but seeds no comparison", m.Name)
			}
			continue
		}
		switch m.SuggestedComparison {
		case CmpGT, CmpGTE, CmpLT, CmpLTE, CmpEQ, CmpNEQ:
		default:
			t.Errorf("%s seeds comparison %q", m.Name, m.SuggestedComparison)
		}
		if strings.HasSuffix(m.Unit, "%") || m.Unit == "percent" {
			if m.SuggestedThreshold < 0 || m.SuggestedThreshold > 100 {
				t.Errorf("%s seeds %v for a percentage", m.Name, m.SuggestedThreshold)
			}
		}
	}
}

// A driver's metrics must become targetable without a front-end release: that is the
// rule that device support is data.
func TestDriverMetricsEnterTheCatalog(t *testing.T) {
	catalog := MetricCatalog(map[string][]string{
		"cpu.util_pct":  {"cisco-ios"}, // already core: must not duplicate
		"session.count": {"palo-panos", "fortinet-fortios"},
		"psu.failed":    {"juniper-junos"},
	})

	seen := map[string]int{}
	for _, m := range catalog {
		seen[m.Name]++
	}
	if seen["cpu.util_pct"] != 1 {
		t.Errorf("cpu.util_pct appears %d times; a driver must not duplicate a core "+
			"metric", seen["cpu.util_pct"])
	}

	sessions, ok := LookupMetric(catalog, "session.count")
	if !ok {
		t.Fatal("session.count did not enter the catalog")
	}
	if !strings.Contains(sessions.FromDriver, "fortinet-fortios") {
		t.Errorf("session.count attributes %q; drivers are sorted so the attribution "+
			"is stable", sessions.FromDriver)
	}
	if !strings.Contains(sessions.FromDriver, "other driver") {
		t.Errorf("session.count has two drivers but says %q", sessions.FromDriver)
	}

	// An undescribed driver metric still has to be usable.
	psu, ok := LookupMetric(catalog, "psu.failed")
	if !ok {
		t.Fatal("psu.failed did not enter the catalog")
	}
	if !psu.Thresholdable || psu.Label == "" || psu.Help == "" {
		t.Errorf("an undescribed driver metric came through unusable: %+v", psu)
	}
	if psu.FromDriver != "juniper-junos" {
		t.Errorf("psu.failed attributes %q", psu.FromDriver)
	}
}

// Counters sort last within their target group: they are listed to be explained, not
// to be chosen.
func TestCountersSortLast(t *testing.T) {
	var lastCounterIdx = map[TargetKind]int{}
	var firstGaugeAfterCounter = map[TargetKind]string{}
	for i, m := range MetricCatalog(nil) {
		if m.Kind == KindCounter {
			lastCounterIdx[m.Target] = i
		} else if idx, ok := lastCounterIdx[m.Target]; ok && i > idx {
			if _, already := firstGaugeAfterCounter[m.Target]; !already {
				firstGaugeAfterCounter[m.Target] = m.Name
			}
		}
	}
	for target, name := range firstGaugeAfterCounter {
		t.Errorf("%s (%s) is listed after a counter", name, target)
	}
}

// An unknown metric must stay readable. A rule written by an older build, or by the
// API directly, is still a rule; hiding it would be worse than showing a bare name.
func TestUnknownMetricDegradesReadably(t *testing.T) {
	m, ok := LookupMetric(MetricCatalog(nil), "vendor.secret_sauce")
	if ok {
		t.Fatal("an invented metric reported itself as known")
	}
	if m.Name != "vendor.secret_sauce" || m.Label != "vendor.secret_sauce" {
		t.Errorf("unknown metric came back as %+v", m)
	}
}
