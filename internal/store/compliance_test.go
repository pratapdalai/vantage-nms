package store

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/pratapdalai/vantage-nms/internal/model"
)

// A finding as the engine returns it: citations that carry the configuration line they
// matched. These are the tests that what reaches the database does not.

const leakLine = "snmp-server host 10.0.0.9 S3cretCommunity"
const leakSection = "line vty 0 4"

func engineFindings() []model.ComplianceFinding {
	return []model.ComplianceFinding{
		{
			Rule: "No trap hosts", Kind: model.RuleForbidden, Verdict: model.ComplianceFail,
			Detail: "2 lines present", Matches: 2, Remediation: "no snmp-server host",
			Evidence: []model.ConfigCitation{
				{Line: 12, Text: leakLine, Section: leakSection},
				{Line: 40, Text: " transport input telnet", Section: leakSection},
			},
		},
		{Rule: "Has hostname", Kind: model.RuleRequired, Verdict: model.CompliancePass},
	}
}

func TestStoredFindingsCarryNoConfigurationText(t *testing.T) {
	raw, err := encodeFindings(engineFindings())
	if err != nil {
		t.Fatal(err)
	}
	stored := string(raw)

	for _, forbidden := range []string{leakLine, "S3cretCommunity", leakSection, "transport input telnet"} {
		if strings.Contains(stored, forbidden) {
			t.Errorf("stored findings contain configuration text %q:\n%s", forbidden, stored)
		}
	}
	// Remediation is the policy author's text, the same on every device, and is looked
	// up on read rather than copied into every row.
	if strings.Contains(stored, "no snmp-server host") {
		t.Errorf("stored findings carry the rule's remediation:\n%s", stored)
	}
}

func TestStoredFindingsUseOnlyTheKeysTheSchemaPermits(t *testing.T) {
	// The same closed list as compliance_results_findings_chk in migration 0018. A key
	// added to storedFinding and not to that CHECK fails every write; this fails first,
	// and says why.
	permitted := map[string]bool{
		"rule": true, "kind": true, "verdict": true, "detail": true, "matches": true, "lines": true,
	}
	raw, err := encodeFindings(engineFindings())
	if err != nil {
		t.Fatal(err)
	}
	var rows []map[string]json.RawMessage
	if err := json.Unmarshal(raw, &rows); err != nil {
		t.Fatal(err)
	}
	for _, row := range rows {
		for k := range row {
			if !permitted[k] {
				t.Errorf("stored finding has key %q, which the schema refuses", k)
			}
		}
		if lines, ok := row["lines"]; ok {
			var ns []int
			if err := json.Unmarshal(lines, &ns); err != nil {
				t.Errorf("lines is not a list of numbers: %s", lines)
			}
		}
	}
}

func TestFindingsRoundTripAsLineNumbers(t *testing.T) {
	raw, err := encodeFindings(engineFindings())
	if err != nil {
		t.Fatal(err)
	}
	got, err := decodeFindings(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("findings = %d, want 2", len(got))
	}
	f := got[0]
	if f.Rule != "No trap hosts" || f.Verdict != model.ComplianceFail || f.Matches != 2 || f.Detail != "2 lines present" {
		t.Errorf("the finding did not survive: %+v", f)
	}
	if len(f.Evidence) != 2 || f.Evidence[0].Line != 12 || f.Evidence[1].Line != 40 {
		t.Fatalf("evidence = %+v, want lines 12 and 40", f.Evidence)
	}
	for _, c := range f.Evidence {
		if c.Text != "" || c.Section != "" {
			t.Errorf("a citation came back from storage with text: %+v", c)
		}
	}
	// A passing finding with nothing to cite stays that way.
	if len(got[1].Evidence) != 0 {
		t.Errorf("a finding with no evidence acquired some: %+v", got[1].Evidence)
	}
}

func TestACitationWithNoLineNumberIsNotStored(t *testing.T) {
	// Line 0 is "no line" -- the zero value -- and storing it would produce a citation
	// that points at nothing and is hydrated as nothing.
	raw, err := encodeFindings([]model.ComplianceFinding{{
		Rule: "r", Kind: model.RuleForbidden, Verdict: model.ComplianceFail,
		Evidence: []model.ConfigCitation{{Line: 0, Text: "x"}, {Line: 7, Text: "y"}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	got, _ := decodeFindings(raw)
	if len(got[0].Evidence) != 1 || got[0].Evidence[0].Line != 7 {
		t.Fatalf("evidence = %+v, want only line 7", got[0].Evidence)
	}
}

func TestEmptyFindingsDecodeToNothing(t *testing.T) {
	for _, raw := range [][]byte{nil, []byte(""), []byte("[]")} {
		got, err := decodeFindings(raw)
		if err != nil || len(got) != 0 {
			t.Errorf("decodeFindings(%q) = %v, %v", raw, got, err)
		}
	}
}
