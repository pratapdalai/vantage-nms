package model

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// The posture is the one compliance type whose JSON is not simply its fields, so what
// it serves is pinned here.

func postureJSON(t *testing.T, p CompliancePosture) map[string]any {
	t.Helper()
	raw, err := json.Marshal(p)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("unmarshal %s: %v", raw, err)
	}
	return out
}

func TestPostureServesItsDerivedFigures(t *testing.T) {
	got := postureJSON(t, CompliancePosture{Pass: 6, Fail: 2, Waived: 2, NotApplicable: 3, Unknown: 1})

	for k, want := range map[string]float64{
		"pass": 6, "fail": 2, "waived": 2, "not_applicable": 3, "unknown": 1, "errored": 0,
		"assessed": 10, "in_scope": 14,
		// Eight of ten assessed: a waived device counts as compliant.
		"compliant_pct": 80,
	} {
		if v, ok := got[k].(float64); !ok || v != want {
			t.Errorf("%s = %v, want %v", k, got[k], want)
		}
	}
	if got["certified"] != true {
		t.Errorf("certified = %v, want true (13 of 14 in scope were assessed or not applicable)", got["certified"])
	}
	if got["verdict"] != string(ComplianceFail) {
		t.Errorf("verdict = %v, want fail", got["verdict"])
	}
}

func TestPostureWithholdsThePercentageWhenTooLittleWasAssessed(t *testing.T) {
	// One device assessed and compliant, nine never read. "100% compliant" is the
	// figure this must not serve -- to a page, or to a script that never looks at
	// `certified`.
	got := postureJSON(t, CompliancePosture{Pass: 1, Unknown: 9})

	if got["certified"] != false {
		t.Fatalf("certified = %v, want false", got["certified"])
	}
	v, present := got["compliant_pct"]
	if !present {
		t.Fatal("compliant_pct is absent; it must be present and null so a reader can tell withheld from forgotten")
	}
	if v != nil {
		t.Errorf("compliant_pct = %v, want null", v)
	}
	// The counts are still there. Withholding the figure is not withholding the facts.
	if got["pass"].(float64) != 1 || got["unknown"].(float64) != 9 {
		t.Errorf("counts = %v", got)
	}
}

// The rows a sweep has written so far are not the devices a policy covers. Every one of
// them may be compliant and the policy still have nine hundred to look at.
func TestAnUnfinishedEvaluationIsNotCertified(t *testing.T) {
	for name, c := range map[string]struct {
		p       CompliancePosture
		scope   float64
		pct     any
		verdict ComplianceVerdict
	}{
		"cut short":                    {CompliancePosture{Pass: 100, Pending: 199}, 299, nil, ComplianceUnknown},
		"cut short, with a violation":  {CompliancePosture{Pass: 99, Fail: 1, Pending: 199}, 299, nil, ComplianceFail},
		"nothing applied so far":       {CompliancePosture{NotApplicable: 5, Pending: 20}, 25, nil, ComplianceUnknown},
		"one device added this minute": {CompliancePosture{Pass: 99, Pending: 1}, 100, 100.0, CompliancePass},
		"rules changed":                {CompliancePosture{Pass: 100, Superseded: true}, 100, nil, ComplianceUnknown},
	} {
		got := postureJSON(t, c.p)
		if got["in_scope"] != c.scope || got["compliant_pct"] != c.pct || got["verdict"] != string(c.verdict) {
			t.Errorf("%s: in_scope %v, compliant_pct %v, verdict %v; want %v, %v, %v", name,
				got["in_scope"], got["compliant_pct"], got["verdict"], c.scope, c.pct, c.verdict)
		}
	}
}

func TestAnEmptyPostureServesNoPercentage(t *testing.T) {
	got := postureJSON(t, CompliancePosture{})
	if got["compliant_pct"] != nil {
		t.Errorf("compliant_pct = %v for a posture with nothing in it", got["compliant_pct"])
	}
	if got["certified"] != false {
		t.Errorf("an empty posture served certified = %v", got["certified"])
	}
}

func TestThePercentageIsFlooredSoOnlyAHundredReadsAHundred(t *testing.T) {
	// 24,999 of 25,000 is 99.996%. Rounded, that prints as 100.00 and one failing
	// device disappears from the headline.
	got := postureJSON(t, CompliancePosture{Pass: 24999, Fail: 1})
	if v := got["compliant_pct"].(float64); v != 99.99 {
		t.Errorf("compliant_pct = %v, want 99.99", v)
	}
	got = postureJSON(t, CompliancePosture{Pass: 25000})
	if v := got["compliant_pct"].(float64); v != 100 {
		t.Errorf("compliant_pct = %v, want 100", v)
	}
}

func TestThePercentageIsExactForEveryWholeNumberOfAHundred(t *testing.T) {
	// The trap in flooring: 57 of 100 is 56.99999999999999 as a binary fraction, so a
	// floor applied to the floating-point percentage serves 56.99. Every count of a
	// hundred devices has to come out as itself.
	for pass := 0; pass <= 100; pass++ {
		got := postureJSON(t, CompliancePosture{Pass: pass, Fail: 100 - pass})
		if v := got["compliant_pct"].(float64); v != float64(pass) {
			t.Errorf("%d of 100 compliant was served as %v", pass, v)
		}
	}
	// And thirds, which have no exact form at all: floored, never rounded up.
	got := postureJSON(t, CompliancePosture{Pass: 2, Fail: 1})
	if v := got["compliant_pct"].(float64); v != 66.66 {
		t.Errorf("2 of 3 compliant was served as %v, want 66.66", v)
	}
}

func TestAPostureThatWasNeverEvaluatedDoesNotClaimTheYearOne(t *testing.T) {
	raw, _ := json.Marshal(CompliancePosture{Pass: 1})
	if strings.Contains(string(raw), "evaluated_at") {
		t.Errorf("a zero evaluation time was served: %s", raw)
	}
	at := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	raw, _ = json.Marshal(CompliancePosture{Pass: 1, EvaluatedAt: at})
	if !strings.Contains(string(raw), `"evaluated_at":"2026-03-01T12:00:00Z"`) {
		t.Errorf("a real evaluation time was not served: %s", raw)
	}
}

func TestAPostureReadsBackFromItsOwnJSON(t *testing.T) {
	// The derived fields are output only. Reading the JSON back must give the counts
	// and must not choke on the extra keys.
	in := CompliancePosture{Pass: 3, Fail: 1, Waived: 1, NotApplicable: 2, Unknown: 4, Errored: 5}
	raw, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	var out CompliancePosture
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("unmarshal %s: %v", raw, err)
	}
	if out != in {
		t.Errorf("read back %+v, wrote %+v", out, in)
	}
}

func TestAPostureInsideAnotherTypeIsServedTheSameWay(t *testing.T) {
	// A pointer, a value and a field must all go through the same rendering, or a list
	// view and a detail view disagree about the same policy.
	ps := CompliancePosture{Pass: 1, Unknown: 9}
	raw, err := json.Marshal(struct {
		Value   CompliancePosture  `json:"value"`
		Pointer *CompliancePosture `json:"pointer"`
		Run     ComplianceRun      `json:"run"`
	}{Value: ps, Pointer: &ps, Run: ComplianceRun{Posture: ps}})
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(raw), `"compliant_pct":null`); n != 3 {
		t.Errorf("the derived figures appear %d times in three postures: %s", n, raw)
	}
}

func TestAResultWithNoWaiverOrConfigurationServesNoZeroTimes(t *testing.T) {
	raw, err := json.Marshal(ComplianceResult{
		PolicyID: 1, DeviceID: 2, Verdict: ComplianceUnknown,
		EvaluatedAt: time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC),
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "0001-01-01") {
		t.Errorf("a zero time was served as a date: %s", raw)
	}
	for _, k := range []string{"config_captured_at", "waiver_expires", "verdict_since"} {
		if strings.Contains(string(raw), k) {
			t.Errorf("%s was served for a result that has none: %s", k, raw)
		}
	}
}
