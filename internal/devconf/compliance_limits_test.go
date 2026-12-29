package devconf

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/pratapdalai/vantage-nms/internal/model"
)

// The most expensive pattern that is allowed: as many live states as the cap permits, on
// text that keeps them all alive.
const costlyPattern = `(?:.?){490}~`

func costlyInput(lines int) ComplianceInput {
	return ComplianceInput{DeviceID: 1, Hostname: "sw1", Platform: "iosxe",
		Redacted: strings.Repeat(strings.Repeat("a", 60)+"\n", lines)}
}

func TestAPatternIsPricedByWhatItCompilesTo(t *testing.T) {
	rule := func(p string) error {
		return model.ComplianceRule{Name: "r", Kind: model.RuleForbidden, Pattern: p}.Validate(0)
	}
	if err := rule(costlyPattern); err != nil {
		t.Fatalf("the pattern these tests rely on is not allowed, so they test nothing: %v", err)
	}
	// Forty-one nested repeats in under five hundred characters. The length says it is
	// fine.
	bomb := strings.Repeat(`(?:.?){1000}`, 41) + "~"
	if len(bomb) > model.MaxCompliancePattern {
		t.Fatalf("the bomb is %d characters and would be refused for its length", len(bomb))
	}
	err := rule(bomb)
	if err == nil || !strings.Contains(err.Error(), "too expensive") {
		t.Errorf("a pattern that expands to tens of thousands of steps was accepted: %v", err)
	}
	block := model.ComplianceRule{Name: "r", Kind: model.RuleBlockForbidden, Pattern: "x", Within: bomb}
	if err := block.Validate(0); err == nil {
		t.Error("the same pattern was accepted as a block header")
	}
	// Ordinary patterns, and one written without much care.
	for _, p := range []string{
		`(?i)^\s*(ntp|sntp) server (vrf \S+ )?(10\.1\.1\.1|10\.1\.1\.2|time\.example\.com)`,
		`^description .{1,240}$`,
	} {
		if err := rule(p); err != nil {
			t.Errorf("%s: %v", p, err)
		}
	}
}

func TestAnEvaluationThatRunsOutOfTimeIsAnErrorAndNotAPass(t *testing.T) {
	// Long enough for the cheap rule in front to finish on a machine with other work, and far
	// short of what the costly one needs.
	const budget = 600 * time.Millisecond
	for _, r := range []model.ComplianceRule{
		{Name: "slow", Kind: model.RuleForbidden, Pattern: costlyPattern},
		{Name: "slow", Kind: model.RuleRequired, Pattern: costlyPattern},
		{Name: "slow", Kind: model.RuleBlockForbidden, Within: costlyPattern, Pattern: "x"},
	} {
		p := model.CompliancePolicy{Name: "p", Kind: model.ConfigRunning, Rules: []model.ComplianceRule{
			{Name: "first", Kind: model.RuleForbidden, Pattern: "zzz"}, r,
			{Name: "never reached", Kind: model.RuleForbidden, Pattern: "zzz"},
		}}
		began := time.Now()
		got := CompilePolicy(p).EvaluateWithin(context.Background(), costlyInput(200000), evalTime, budget)
		if took := time.Since(began); took > budget+3*time.Second {
			t.Errorf("%s: a budget of %s was overrun: %s", r.Kind, budget, took)
		}
		if got.Verdict != model.ComplianceError {
			t.Errorf("%s: verdict %q on a configuration that was not fully read", r.Kind, got.Verdict)
		}
		if !strings.Contains(got.Error, "slow: the checks had not finished") {
			t.Errorf("%s: the error does not name the rule it stopped in: %q", r.Kind, got.Error)
		}
		if n := len(got.Findings); n != 2 || got.Findings[0].Verdict != model.CompliancePass {
			t.Errorf("%s: %d findings %+v; want the rule that finished and the one that did not", r.Kind, n, got.Findings)
		}
	}
}

func TestAnEvaluationStopsWhenItsCallerHasGone(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	began := time.Now()
	CompilePolicy(model.CompliancePolicy{Kind: model.ConfigRunning, Rules: []model.ComplianceRule{
		{Name: "slow", Kind: model.RuleForbidden, Pattern: costlyPattern},
	}}).EvaluateWithin(ctx, costlyInput(20000), evalTime, 0)
	if took := time.Since(began); took > 3*time.Second {
		t.Errorf("still evaluating %s after the request had ended", took)
	}
}

// evaluateBatch judges n devices as a sweep would, with no database: every device is
// handed its text directly.
func evaluateBatch(ctx context.Context, svc *ComplianceService, p model.CompliancePolicy, n int,
	limit *passLimit) ([]model.ComplianceResult, error) {

	cp := CompilePolicy(p)
	in := costlyInput(20000)
	results := make([]model.ComplianceResult, n)
	for i := range results {
		results[i] = svc.judge(ctx, cp, in, evalTime, limit)
	}
	return finished(ctx, results)
}

func TestAPolicyThatIsTooSlowDoesNotGetToTryEveryDevice(t *testing.T) {
	svc := &ComplianceService{deviceBudget: 40 * time.Millisecond}
	p := model.CompliancePolicy{Name: "p", Kind: model.ConfigRunning, Rules: []model.ComplianceRule{
		{Name: "slow", Kind: model.RuleForbidden, Pattern: costlyPattern},
	}}
	began := time.Now()
	rs, err := evaluateBatch(context.Background(), svc, p, 500,
		&passLimit{budget: time.Minute, deadline: time.Now().Add(time.Minute)})
	if err != nil {
		t.Fatal(err)
	}
	if took := time.Since(began); took > 5*time.Second {
		t.Errorf("five hundred devices took %s: the policy was run on all of them", took)
	}
	for i, r := range rs {
		if r.Verdict != model.ComplianceError {
			t.Fatalf("device %d was given %q without being checked", i, r.Verdict)
		}
	}
	if !strings.Contains(rs[499].Error, "3 other devices") {
		t.Errorf("the last device is not told why it was not checked: %q", rs[499].Error)
	}
	// And the estate's time runs out even if no single device is slow enough to notice.
	rs, _ = evaluateBatch(context.Background(), svc, p, 1, &passLimit{budget: time.Minute, deadline: time.Now().Add(-time.Second)})
	if rs[0].Verdict != model.ComplianceError || !strings.Contains(rs[0].Error, "already been running") {
		t.Errorf("a device after the deadline got %q %q", rs[0].Verdict, rs[0].Error)
	}
	// A device with nothing to read costs nothing, and "no configuration" is still the
	// true answer about it.
	none := svc.judge(context.Background(), CompilePolicy(p), ComplianceInput{Platform: "iosxe"}, evalTime,
		&passLimit{deadline: time.Now().Add(-time.Second)})
	if none.Verdict != model.ComplianceUnknown {
		t.Errorf("a device with no configuration got %q", none.Verdict)
	}
}

func TestACancelledBatchReturnsNoVerdicts(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	rs, err := finished(ctx, make([]model.ComplianceResult, 3))
	if err == nil || rs != nil {
		t.Errorf("a sweep that was stopped returned %d verdicts to be stored: %v", len(rs), err)
	}
}

func TestOneSweepAtATimeForEachTenant(t *testing.T) {
	svc := NewComplianceService(nil, nil, nil, ComplianceConfig{}, nil)
	unlock, err := svc.lock(context.Background(), 1)
	if err != nil {
		t.Fatal(err)
	}
	other, err := svc.lock(context.Background(), 2)
	if err != nil {
		t.Fatal(err)
	}
	other()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, err := svc.lock(ctx, 1); err == nil {
		t.Error("a second sweep of the same tenant started beside the first")
	}
	unlock()
	again, err := svc.lock(context.Background(), 1)
	if err != nil {
		t.Fatal(err)
	}
	again()
}
