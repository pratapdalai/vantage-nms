package devconf

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/pratapdalai/vantage-nms/internal/drivers"
	"github.com/pratapdalai/vantage-nms/internal/model"
)

// A plan is made of lines that have been taken out of their configuration, and what makes
// one a credential is often several levels above it. Everything here is recognised in the
// whole configuration, and has to be in the plan, the rollback and the verification too.
func TestAPlanMasksWhatItsConfigurationWould(t *testing.T) {
	reg, err := drivers.Load("")
	if err != nil {
		t.Fatal(err)
	}
	const was, now = "OldLantern8", "FreshMaple9"
	for _, c := range []struct{ name, platform, config string }{
		{"a community in a Junos group", "juniper_junos",
			"system {\n    host-name x;\n}\ngroups {\n    G {\n        snmp {\n            community SECRET;\n        }\n    }\n}\n"},
		{"a community that opens a block", "juniper_junos",
			"system {\n    host-name x;\n}\nsnmp {\n    community SECRET {\n        authorization read-only;\n    }\n}\n"},
		{"a gateway protocol's password", "cisco_nxos",
			"version 9.3(5)\nhostname x\ninterface Vlan1\n  hsrp 1\n    authentication SECRET\n    ip 10.0.0.1\n"},
		{"a FortiOS community", "fortinet_fortios",
			"config system global\n    set hostname x\nend\nconfig system snmp community\n    edit 1\n        set name \"SECRET\"\n    next\nend\n"},
		{"the answer to a password prompt", "cisco_ios",
			"version 15.2\nhostname x\nevent manager applet A\n action 1.0 cli command \"copy run scp:\" pattern \"assword\"\n action 2.0 cli command \"SECRET\"\n"},
		{"one line of a private key", "cisco_iosxe",
			"version 17.3\nhostname x\ncrypto pki import TP pem\n-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\nSECRET\n-----END RSA PRIVATE KEY-----\nline vty 0 4\n"},
	} {
		t.Run(c.name, func(t *testing.T) {
			d := reg.Get(c.platform)
			red := newTestRedactor()
			from := strings.ReplaceAll(c.config, "SECRET", was)
			to := strings.ReplaceAll(c.config, "SECRET", now)
			cur, err := Prepare(from, d, nil)
			if err != nil {
				t.Fatal(err)
			}
			body, err := PlanBetween(cur.Lines, mustPrepare(t, to, d).Lines, d)
			if err != nil || len(body) == 0 {
				t.Fatalf("no plan: %v", err)
			}
			raw, _ := json.Marshal(body)
			if !strings.Contains(string(raw), now) {
				t.Fatalf("the plan does not send the new value: %s", raw)
			}
			shown, values := redactPlanLines(body, red, d.Config.Push.Negate)
			holdBack(t, "the plan", shown, was, now)
			if len(values) == 0 {
				t.Error("nothing for the transcript to be cleaned of")
			}

			// Sealed, stored, and masked again by a later build.
			var kept []model.PushPlanLine
			if err := json.Unmarshal(raw, &kept); err != nil {
				t.Fatal(err)
			}
			again, _ := redactPlanLines(kept, red, d.Config.Push.Negate)
			holdBack(t, "the plan masked again", again, was, now)

			// The device kept its old value.
			v := Verify(Plan{Body: body}, mustPrepare(t, to, d).Lines, nil, cur, d)
			if v.Matches || len(v.Residual) == 0 {
				t.Fatalf("the difference was not seen: %+v", v)
			}
			holdBack(t, "the verification", redactLines(v.Residual, red, d.Config.Push.Negate), was, now)
		})
	}
}

func TestASnippetsVerificationIsMaskedInItsBlock(t *testing.T) {
	reg, _ := drivers.Load("")
	d := reg.Get("fortinet_fortios")
	cur := mustPrepare(t, "config system global\n    set hostname x\nend\nconfig system interface\nend\n", d)
	plan, err := PlanSnippet("config system snmp community\n    edit 1\n        set name FreshMaple9\n    next\nend", d,
		DeviceContext{Hostname: "x"}, cur, newTestRedactor(), model.PushOptions{})
	if err != nil {
		t.Fatal(err)
	}
	holdBack(t, "the plan", plan.Display.Lines, "FreshMaple9")
	holdBack(t, "the rollback", plan.Rollback.Lines, "FreshMaple9")
	v := Verify(plan, nil, nil, cur, d)
	if len(v.Residual) == 0 {
		t.Fatal("nothing left over, so this shows nothing")
	}
	holdBack(t, "the verification", redactLines(v.Residual, newTestRedactor(), d.Config.Push.Negate), "FreshMaple9")
}

func TestABlockNamedByACredentialIsMaskedAsASection(t *testing.T) {
	in := []model.PushPlanLine{{Op: model.PlanAdd, Text: "    authorization read-write;", Section: "community FreshMaple9"}}
	out, _ := redactPlanLines(in, newTestRedactor(), "delete ")
	holdBack(t, "the section", out, "FreshMaple9")
	if out[0].Section == "" || strings.HasSuffix(out[0].Section, "{") {
		t.Errorf("the section reads %q", out[0].Section)
	}
}

// A plan stored before lines carried their surroundings has only its outermost block.
func TestAnOlderPlanIsMaskedOnTheSafeSide(t *testing.T) {
	out, _ := redactPlanLines([]model.PushPlanLine{
		{Op: model.PlanRemove, Text: "            delete community OldLantern8;", Section: "groups"},
		{Op: model.PlanAdd, Text: "            community FreshMaple9;", Section: "groups"},
		{Op: model.PlanAdd, Text: "    authentication FreshMaple9", Section: "interface Vlan1"},
	}, newTestRedactor(), "delete ")
	holdBack(t, "the plan", out, "OldLantern8", "FreshMaple9")
}

func TestAMaskedCredentialIsNeverSentToADevice(t *testing.T) {
	dev := DeviceContext{Hostname: "x"}
	const token = "[secret:password:ab12cd]"
	if out, err := Substitute("snmp-server community {{x}} RO", dev, map[string]string{"x": token}); err != ErrMaskedText || out != "" {
		t.Errorf("as a value: %q %v", out, err)
	}
	if out, err := Substitute("enable secret "+token, dev, nil); err != ErrMaskedText || out != "" {
		t.Errorf("in the body: %q %v", out, err)
	}
	if out, err := Substitute("banner motd ^C[secret: ask the desk]^C", dev, nil); err != nil || out == "" {
		t.Errorf("words that only look like one: %v", err)
	}
}

func TestMaskingRulesFollowTheDriverFiles(t *testing.T) {
	reg, _ := drivers.Load("")
	if got := redactSpecsFor(reg, "a_platform_whose_file_is_gone"); len(got) == 0 || len(got) != len(AllRedactSpecs(reg)) {
		t.Errorf("a platform nobody knows is masked with %d of %d patterns", len(got), len(AllRedactSpecs(reg)))
	}
	if got := redactSpecsFor(reg, "juniper_junos"); len(got) != len(reg.Get("juniper_junos").Config.Redact) {
		t.Error("a known platform is masked with somebody else's patterns")
	}
	before := MaskingRules(reg)
	if again, _ := drivers.Load(""); MaskingRules(again) != before {
		t.Error("the same files give two answers")
	}
	d := reg.Get("cisco_ios")
	d.Config.Redact = append(d.Config.Redact, drivers.RedactSpec{Pattern: `vault-blob (\S+)`})
	if MaskingRules(reg) == before {
		t.Error("a new pattern changes nothing")
	}
}

func mustPrepare(t *testing.T, raw string, d *drivers.Driver) Prepared {
	t.Helper()
	p, err := Prepare(raw, d, nil)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func holdBack(t *testing.T, where string, lines []model.PushPlanLine, secrets ...string) {
	t.Helper()
	raw, err := json.Marshal(lines)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), `"around"`) {
		t.Errorf("%s carries its raw surroundings: %s", where, raw)
	}
	for _, s := range secrets {
		if strings.Contains(string(raw), s) {
			t.Errorf("%s: %q can be read: %s", where, s, raw)
		}
	}
}
