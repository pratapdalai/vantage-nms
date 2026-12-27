package api

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/pratapdalai/vantage-nms/internal/model"
	"github.com/pratapdalai/vantage-nms/internal/store"
)

// A rule is a standing instruction to interrupt a human being at 3am. These tests
// cover the editor's judgement about a draft -- what it refuses outright, and what it
// warns about but still allows, because an operator who means to write an unusual
// rule is usually right about their own network.

func goodRule() model.AlertRule {
	// icmp.rtt_ms rather than cpu.util_pct: CPU OIDs are vendor-specific, so CPU is a
	// driver-supplied metric and is absent from a catalog built with no drivers
	// loaded. That absence is correct -- see TestMetricsAreOnlyOfferedWhenADriverSuppliesThem.
	return model.AlertRule{
		Name:          "Latency high",
		TargetKind:    model.TargetDevice,
		Metric:        model.MetricICMPRTTms,
		Comparison:    model.CmpGT,
		Threshold:     200,
		ForDuration:   5 * time.Minute,
		ClearDuration: 5 * time.Minute,
		Severity:      model.SevMajor,
	}
}

func healthyImpact() store.RuleImpact {
	return store.RuleImpact{Estate: 40, Matched: 40, Reporting: 40, Breaching: 0}
}

func warnFor(t *testing.T, rule model.AlertRule, impact store.RuleImpact, overlaps int) []ruleWarning {
	t.Helper()
	catalog := model.MetricCatalog(nil)
	info, known := model.LookupMetric(catalog, rule.Metric)
	return ruleWarnings(rule, info, known, impact, overlaps)
}

func find(ws []ruleWarning, level, field string) (ruleWarning, bool) {
	for _, w := range ws {
		if w.Level == level && w.Field == field {
			return w, true
		}
	}
	return ruleWarning{}, false
}

func fieldsAt(ws []ruleWarning, level string) []string {
	var out []string
	for _, w := range ws {
		if w.Level == level {
			out = append(out, w.Field)
		}
	}
	return out
}

// A well-formed rule over a healthy estate should say nothing. If the editor cries
// wolf on good rules, operators stop reading it, and then it cannot warn them about
// the bad ones.
func TestAGoodRuleWarnsAboutNothing(t *testing.T) {
	if ws := warnFor(t, goodRule(), healthyImpact(), 0); len(ws) != 0 {
		t.Errorf("a sound rule produced %d warnings: %+v", len(ws), ws)
	}
}

// The shipped defect, as a test: if.in_errors is a lifetime SNMP counter. A threshold
// against it latches on and never clears.
func TestCounterMetricIsBlocked(t *testing.T) {
	rule := goodRule()
	rule.TargetKind = model.TargetInterface
	rule.Metric = model.MetricIfInErrors
	rule.Threshold = 100

	ws := warnFor(t, rule, healthyImpact(), 0)
	w, ok := find(ws, "blocker", "metric")
	if !ok {
		t.Fatalf("a threshold on a lifetime counter was not blocked: %+v", ws)
	}
	// The blocker must name the way out, not merely refuse.
	if !strings.Contains(w.Text, model.MetricIfInErrorsPerS) {
		t.Errorf("the blocker refuses without naming the rate to use instead: %q", w.Text)
	}
}

func TestEveryCounterMetricIsBlocked(t *testing.T) {
	for _, m := range model.MetricCatalog(nil) {
		if m.Kind != model.KindCounter {
			continue
		}
		rule := goodRule()
		rule.TargetKind = m.Target
		rule.Metric = m.Name
		if _, ok := find(warnFor(t, rule, healthyImpact(), 0), "blocker", "metric"); !ok {
			t.Errorf("a threshold on the counter %s was allowed", m.Name)
		}
	}
}

// A metric this build never records cannot be alerted on, and the rule would look
// perfectly healthy while doing nothing at all.
func TestUnknownMetricIsBlocked(t *testing.T) {
	rule := goodRule()
	rule.Metric = "vendor.secret_sauce"
	if _, ok := find(warnFor(t, rule, healthyImpact(), 0), "blocker", "metric"); !ok {
		t.Error("a rule against a metric nothing emits was not blocked")
	}
}

// Catalogued but never reported: the dangerous middle case. The rule saves, enables,
// and sits silent. This is a warning rather than a blocker because the device that
// would report it may simply not be discovered yet.
func TestCataloguedButUnreportedMetricWarns(t *testing.T) {
	impact := store.RuleImpact{Estate: 40, Matched: 40, Reporting: 0}
	w, ok := find(warnFor(t, goodRule(), impact, 0), "warning", "metric")
	if !ok {
		t.Fatal("a metric no target reports produced no warning")
	}
	if !strings.Contains(strings.ToLower(w.Text), "silent") {
		t.Errorf("the warning does not say the rule will be silent: %q", w.Text)
	}
	if _, blocked := find(warnFor(t, goodRule(), impact, 0), "blocker", "metric"); blocked {
		t.Error("an unreported metric was blocked; the device may not be discovered yet")
	}
}

// Nothing in scope reports it AND nothing is in scope: say the scope is empty, which
// is the actual problem, and do not also claim the metric is unreported.
func TestEmptyScopeIsNotAlsoReportedAsAMissingMetric(t *testing.T) {
	impact := store.RuleImpact{Estate: 40, Matched: 0, Reporting: 0}
	ws := warnFor(t, goodRule(), impact, 0)
	if _, ok := find(ws, "warning", "selector"); !ok {
		t.Error("a scope matching nothing produced no warning")
	}
	if _, ok := find(ws, "warning", "metric"); ok {
		t.Error("an empty scope was also blamed on the metric; two warnings for one fault")
	}
}

// The hold-down rule the product applies to itself.
func TestMissingHoldDownWarns(t *testing.T) {
	rule := goodRule()
	rule.ForDuration = 0
	rule.ClearDuration = 0
	ws := warnFor(t, rule, healthyImpact(), 0)
	if _, ok := find(ws, "warning", "for_duration"); !ok {
		t.Error("no hold-down produced no warning")
	}
	if _, ok := find(ws, "warning", "clear_duration"); !ok {
		t.Error("no clear delay produced no warning")
	}
}

// Uptime only ever rises, so the condition crosses once and cannot flap. A hold-down
// there would only delay the notification of a reboot.
func TestUptimeIsExemptFromTheHoldDownAdvice(t *testing.T) {
	rule := goodRule()
	rule.Metric = model.MetricSysUptime
	rule.Comparison = model.CmpLT
	rule.Threshold = 300
	rule.ForDuration = 0
	rule.ClearDuration = 0
	if fields := fieldsAt(warnFor(t, rule, healthyImpact(), 0), "warning"); len(fields) != 0 {
		t.Errorf("a reboot rule was told to add a hold-down: %v", fields)
	}
}

// Critical should mean somebody gets out of bed.
func TestCriticalOverTheWholeEstateWarns(t *testing.T) {
	rule := goodRule()
	rule.Severity = model.SevCritical
	impact := healthyImpact()
	impact.MatchesEverything = true
	if _, ok := find(warnFor(t, rule, impact, 0), "warning", "selector"); !ok {
		t.Error("a critical rule over the entire estate produced no warning")
	}

	// The same scope at a lower severity is an ordinary thing to want.
	if _, ok := find(warnFor(t, goodRule(), impact, 0), "warning", "selector"); ok {
		t.Error("a major rule over the whole estate was warned about")
	}
}

// The sentence the endpoint exists to produce: the cost of saving, before it is paid.
func TestBreachingCountIsStatedInFull(t *testing.T) {
	impact := healthyImpact()
	impact.Breaching = 412

	rule := goodRule()
	rule.TargetKind = model.TargetInterface
	rule.Metric = model.MetricIfUtilInPct

	w, ok := find(warnFor(t, rule, impact, 0), "warning", "threshold")
	if !ok {
		t.Fatal("412 targets already past the threshold produced no warning")
	}
	if !strings.Contains(w.Text, "412 interfaces are past") {
		t.Errorf("the count does not read as a sentence: %q", w.Text)
	}

	// One target is information, not a warning: it is often exactly the fault being
	// written about.
	impact.Breaching = 1
	w, ok = find(warnFor(t, rule, impact, 0), "info", "threshold")
	if !ok {
		t.Fatalf("a single breaching target was not reported as info: %+v",
			warnFor(t, rule, impact, 0))
	}
	if !strings.Contains(w.Text, "1 interface is past") {
		t.Errorf("singular reads wrong: %q", w.Text)
	}
}

func TestBreachingCountNamesTheRightNoun(t *testing.T) {
	impact := healthyImpact()
	impact.Breaching = 3
	w, _ := find(warnFor(t, goodRule(), impact, 0), "warning", "threshold")
	if !strings.Contains(w.Text, "3 devices") {
		t.Errorf("a device rule counted something else: %q", w.Text)
	}
}

// Two rules over one condition means two alerts for it -- the exact alert fatigue the
// product claims to fix.
func TestOverlappingRulesWarn(t *testing.T) {
	w, ok := find(warnFor(t, goodRule(), healthyImpact(), 2), "warning", "metric")
	if !ok {
		t.Fatal("two overlapping rules produced no warning")
	}
	if !strings.Contains(w.Text, "2 existing enabled rules already cover") {
		t.Errorf("overlap warning reads wrong: %q", w.Text)
	}

	w, _ = find(warnFor(t, goodRule(), healthyImpact(), 1), "warning", "metric")
	if !strings.Contains(w.Text, "1 existing enabled rule already covers") {
		t.Errorf("singular overlap reads wrong: %q", w.Text)
	}
}

// Every warning must be attributable to a field the editor can highlight, and must be
// a sentence an operator can act on.
func TestWarningsAreWellFormed(t *testing.T) {
	fields := map[string]bool{
		"metric": true, "threshold": true, "selector": true,
		"for_duration": true, "clear_duration": true, "severity": true,
	}
	cases := []struct {
		rule   model.AlertRule
		impact store.RuleImpact
		over   int
	}{
		{goodRule(), store.RuleImpact{}, 3},
		{func() model.AlertRule {
			r := goodRule()
			r.Metric = model.MetricIfInOctets
			r.ForDuration = 0
			r.ClearDuration = 0
			return r
		}(), store.RuleImpact{Matched: 9, Reporting: 9, Breaching: 9, MatchesEverything: true}, 1},
		{func() model.AlertRule {
			r := goodRule()
			r.Metric = "nope.nothing"
			r.Severity = model.SevCritical
			return r
		}(), store.RuleImpact{Matched: 2, Reporting: 0, MatchesEverything: true}, 0},
	}
	for i, c := range cases {
		for _, w := range warnFor(t, c.rule, c.impact, c.over) {
			if w.Level != "blocker" && w.Level != "warning" && w.Level != "info" {
				t.Errorf("case %d: level %q", i, w.Level)
			}
			if !fields[w.Field] {
				t.Errorf("case %d: field %q is not one the editor can highlight", i, w.Field)
			}
			if len(w.Text) < 20 || !strings.HasSuffix(strings.TrimSpace(w.Text), ".") {
				t.Errorf("case %d: %q is not a sentence", i, w.Text)
			}
		}
	}
}

// toRule is shared by the save and the preview on purpose: if they parsed a draft
// differently, the editor would show the impact of a rule other than the one about to
// be stored, and that would be believed.
func TestToRuleRejectsWhatCannotBeEvaluated(t *testing.T) {
	base := func() ruleRequest {
		return ruleRequest{
			Name: "x", TargetKind: "device", Metric: model.MetricICMPRTTms,
			Comparison: "gt", Threshold: 90, Severity: "major",
		}
	}
	cases := []struct {
		name  string
		mutil func(*ruleRequest)
		want  string
	}{
		{"blank name", func(r *ruleRequest) { r.Name = "   " }, "required"},
		{"no metric", func(r *ruleRequest) { r.Metric = "" }, "required"},
		{"bad target", func(r *ruleRequest) { r.TargetKind = "circuit" }, "target_kind"},
		{"bad comparison", func(r *ruleRequest) { r.Comparison = "approx" }, "comparison"},
		{"bad severity", func(r *ruleRequest) { r.Severity = "apocalyptic" }, "severity"},
		{"negative hold-down", func(r *ruleRequest) { r.ForDurationSec = -1 }, "negative"},
		{"week-long hold-down", func(r *ruleRequest) { r.ForDurationSec = 604800 }, "24 hours"},
		{"week-long clear", func(r *ruleRequest) { r.ClearDurationSec = 604800 }, "24 hours"},
	}
	for _, c := range cases {
		req := base()
		c.mutil(&req)
		_, err := req.toRule(1)
		if err == nil {
			t.Errorf("%s was accepted", c.name)
			continue
		}
		if !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: error %q does not mention %q", c.name, err, c.want)
		}
	}
}

func TestToRuleNormalises(t *testing.T) {
	req := ruleRequest{
		Name: "  CPU high  ", Description: "  watch it  ", TargetKind: "device",
		Metric: model.MetricCPUPct, Comparison: "gte", Threshold: 90, Severity: "minor",
		ForDurationSec: 300, ClearDurationSec: 600,
	}
	rule, err := req.toRule(7)
	if err != nil {
		t.Fatal(err)
	}
	if rule.Name != "CPU high" || rule.Description != "watch it" {
		t.Errorf("whitespace survived: %q / %q", rule.Name, rule.Description)
	}
	if rule.TenantID != 7 {
		t.Errorf("tenant %d", rule.TenantID)
	}
	if rule.ForDuration != 5*time.Minute || rule.ClearDuration != 10*time.Minute {
		t.Errorf("durations %v / %v", rule.ForDuration, rule.ClearDuration)
	}
	// Omitting "enabled" means enabled: a rule you took the trouble to write is one
	// you meant to turn on.
	if !rule.Enabled {
		t.Error("a rule with no explicit enabled flag came back disabled")
	}
	off := false
	req.Enabled = &off
	if rule, _ := req.toRule(7); rule.Enabled {
		t.Error("an explicitly disabled rule came back enabled")
	}
}

// A metric is offered only while something can actually produce it. CPU and memory
// come from vendor-specific OIDs, so they enter the catalog with the driver that
// reads them -- and a CPU rule on an estate whose loaded drivers read no CPU really
// cannot fire, so saying so is right rather than pedantic.
func TestMetricsAreOnlyOfferedWhenADriverSuppliesThem(t *testing.T) {
	bare := goodRule()
	bare.Metric = model.MetricCPUPct
	if _, ok := find(warnFor(t, bare, healthyImpact(), 0), "blocker", "metric"); !ok {
		t.Error("a CPU rule was accepted with no driver loaded that reads CPU")
	}

	withDriver := model.MetricCatalog(map[string][]string{model.MetricCPUPct: {"cisco-ios"}})
	info, known := model.LookupMetric(withDriver, model.MetricCPUPct)
	if !known {
		t.Fatal("cpu.util_pct stayed unknown with a driver that supplies it")
	}
	ws := ruleWarnings(bare, info, known, healthyImpact(), 0)
	if len(ws) != 0 {
		t.Errorf("the same rule still complained once CPU was available: %+v", ws)
	}
}

// TestRuleReadAndWriteShapesAgree is the regression test for the worst defect this
// editor work uncovered.
//
// model.AlertRule carries time.Duration, which marshals to nanoseconds, while
// ruleRequest reads for_duration_sec. The UI read a rule, changed one field and wrote
// it back -- sending for_duration: 300000000000 into a field nothing was listening to
// -- so every rule saved or even toggled through the UI was stored with no hold-down
// and no clear delay. A threshold with neither is a flap generator, which is the one
// thing this product promises it never ships.
//
// Every field a client can write must come back under the same name, or the next
// round-trip disarms something.
func TestRuleReadAndWriteShapesAgree(t *testing.T) {
	writable := jsonKeys(t, ruleRequest{})
	readable := jsonKeys(t, ruleView{})

	for key := range writable {
		if !readable[key] {
			t.Errorf("a client can write %q but never reads it back, so a read-modify-write "+
				"round-trip silently resets it", key)
		}
	}

	// The reverse direction is allowed to differ -- id, tenant_id and the timestamps
	// are the server's to set -- but only for those.
	serverOwned := map[string]bool{
		"id": true, "tenant_id": true, "created_at": true, "updated_at": true,
		// Derived from the rule for display. A client cannot set it, and writing one
		// back is harmless because nothing reads it on the way in.
		"explains": true,
	}
	// The same property at the level a client actually meets it. The decoder rejects
	// unknown fields, so a rule read from the API and written straight back must not
	// be refused as malformed -- which is what happened the first time event rules
	// added a derived field to the read shape, and the only symptom was "malformed
	// request body" with nothing saying which field.
	t.Run("the write side accepts the read side verbatim", func(t *testing.T) {
		emitted, err := json.Marshal(ruleViewOf(model.AlertRule{
			Kind: model.RuleEvent, TargetKind: model.TargetInterface,
			Metric: model.MetricEventCount, Comparison: model.CmpGTE, Threshold: 3,
			Severity: model.SevMajor,
			Event: &model.EventSpec{
				Match:  model.EventMatch{TrapOIDs: []string{"1.3.6.1.6.3.1.1.5.3"}},
				Window: 10 * time.Minute, Clear: model.ClearWindow,
			},
		}))
		if err != nil {
			t.Fatal(err)
		}
		dec := json.NewDecoder(bytes.NewReader(emitted))
		dec.DisallowUnknownFields()
		var back ruleRequest
		if err := dec.Decode(&back); err != nil {
			t.Fatalf("the API will not accept its own output: %v\n%s", err, emitted)
		}
	})

	for key := range readable {
		if !writable[key] && !serverOwned[key] {
			t.Errorf("%q is returned but cannot be written; either expose it for writing "+
				"or stop returning it", key)
		}
	}
}

// And the values themselves must survive the trip, in the unit the field name claims.
func TestRuleRoundTripsThroughTheWireShapes(t *testing.T) {
	original := model.AlertRule{
		ID: 12, TenantID: 1, Name: "Core CPU sustained high",
		Description: "Check for a control-plane loop.", Enabled: true,
		TargetKind: model.TargetDevice, Metric: model.MetricICMPRTTms,
		Comparison: model.CmpGT, Threshold: 200,
		ForDuration: 5 * time.Minute, ClearDuration: 10 * time.Minute,
		Severity: model.SevMajor,
		Selector: model.Selector{Roles: []model.DeviceRole{model.RoleCore}, PhysicalOnly: true},
	}

	// Serialise as the API does, decode as a client would, send it straight back.
	var req ruleRequest
	blob, err := json.Marshal(ruleViewOf(original))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(blob, &req); err != nil {
		t.Fatal(err)
	}
	back, err := req.toRule(original.TenantID)
	if err != nil {
		t.Fatalf("a rule this API itself emitted was rejected on the way back in: %v", err)
	}

	if back.ForDuration != original.ForDuration {
		t.Errorf("hold-down came back as %v, was %v", back.ForDuration, original.ForDuration)
	}
	if back.ClearDuration != original.ClearDuration {
		t.Errorf("clear delay came back as %v, was %v", back.ClearDuration, original.ClearDuration)
	}
	if back.Name != original.Name || back.Description != original.Description {
		t.Errorf("text came back as %q / %q", back.Name, back.Description)
	}
	if back.Metric != original.Metric || back.Comparison != original.Comparison ||
		back.Threshold != original.Threshold {
		t.Errorf("the condition came back as %s %s %v",
			back.Metric, back.Comparison, back.Threshold)
	}
	if back.TargetKind != original.TargetKind || back.Severity != original.Severity {
		t.Errorf("kind/severity came back as %s / %s", back.TargetKind, back.Severity)
	}
	if !back.Enabled {
		t.Error("an enabled rule came back disabled")
	}
	if !reflect.DeepEqual(back.Selector, original.Selector) {
		t.Errorf("selector came back as %+v, was %+v", back.Selector, original.Selector)
	}
}

// jsonKeys reports the JSON object keys a struct marshals to, one level deep.
func jsonKeys(t *testing.T, v any) map[string]bool {
	t.Helper()
	blob, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(blob, &m); err != nil {
		t.Fatal(err)
	}
	keys := map[string]bool{}
	for k := range m {
		keys[k] = true
	}
	return keys
}
