package notify

import (
	"strings"
	"testing"
	"time"

	"github.com/pratapdalai/vantage-nms/internal/model"
)

func TestAComplianceMessageIsNeverAsLoudAsAnOutage(t *testing.T) {
	want := map[model.ComplianceSeverity]model.Severity{
		model.ComplianceCritical: model.SevMajor,
		model.ComplianceHigh:     model.SevMinor,
		model.ComplianceMedium:   model.SevWarning,
		model.ComplianceLow:      model.SevInfo,
		"nonsense":               model.SevInfo,
	}
	for in, sev := range want {
		n := renderCompliance(model.CompliancePolicy{Severity: in}, []string{"a"}, model.CompliancePosture{}, "", time.Now)
		if n.Severity != sev {
			t.Errorf("a %s violation is announced as %s, want %s", in, n.Severity, sev)
		}
	}
}

func TestAComplianceMessageNamesDevicesAndCountsTheRest(t *testing.T) {
	var hosts []string
	for i := range maxNamedDevices + 3 {
		hosts = append(hosts, "sw"+string(rune('a'+i%26)))
	}
	p := model.CompliancePolicy{ID: 7, Name: "Baseline", Severity: model.ComplianceHigh, Standard: "CIS 1.2"}
	n := renderCompliance(p, hosts, model.CompliancePosture{Pass: 4, Fail: 40, Waived: 1, Unknown: 2, Errored: 1}, "https://nms.example/", time.Now)

	for _, s := range []string{"CIS 1.2", "and 3 more", "40 in violation, 4 compliant, 1 waived, of 45 devices",
		"Not assessed: 3 devices", "https://nms.example/compliance/7"} {
		if !strings.Contains(n.Body, s) {
			t.Errorf("the message does not say %q:\n%s", s, n.Body)
		}
	}
	if n.ComplianceCount != len(hosts) || len(n.ComplianceDevices) != maxNamedDevices {
		t.Errorf("counted %d and named %d", n.ComplianceCount, len(n.ComplianceDevices))
	}
	one := renderCompliance(p, hosts[:1], model.CompliancePosture{Fail: 1}, "", time.Now)
	if !strings.Contains(one.Title, "1 device in violation") || strings.Contains(one.Body, "Not assessed") || strings.Contains(one.Body, "more") {
		t.Errorf("one device: %q\n%s", one.Title, one.Body)
	}
}

func TestOnlyFaultsAndTestsMayPage(t *testing.T) {
	for kind, want := range map[model.NotifyKind]bool{
		model.NotifyAlertFire: true, model.NotifyAlertResolve: true, model.NotifyAlertAck: true,
		model.NotifyIncidentOpen: true, model.NotifyIncidentResolve: true, model.NotifyTest: true,
		model.NotifyReportReady: false, model.NotifyPushFinished: false,
		model.NotifySLABreach: false, model.NotifySLARisk: false, model.NotifyComplianceViolation: false,
	} {
		if kind.Pages() != want {
			t.Errorf("%s may page = %v, want %v", kind, kind.Pages(), want)
		}
	}
}
