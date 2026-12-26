package alerting

import (
	"net/netip"
	"testing"

	"github.com/pratapdalai/vantage-nms/internal/model"
)

func dev(id int64, role model.DeviceRole, platform string, siteID *int64, labels map[string]string) model.Device {
	return model.Device{
		ID: id, Hostname: "sw" + string(rune('0'+id)), MgmtIP: netip.MustParseAddr("10.0.0.1"),
		Role: role, Platform: platform, SiteID: siteID, Labels: labels,
	}
}

func TestMatchesDevice(t *testing.T) {
	site1 := int64(1)
	site2 := int64(2)
	d := dev(7, model.RoleCore, "cisco_nxos", &site1, map[string]string{"env": "prod"})

	cases := []struct {
		name string
		sel  model.Selector
		want bool
	}{
		{"empty selector matches everything", model.Selector{}, true},
		{"matching device id", model.Selector{DeviceIDs: []int64{7}}, true},
		{"non-matching device id", model.Selector{DeviceIDs: []int64{8}}, false},
		{"matching site", model.Selector{SiteIDs: []int64{site1}}, true},
		{"non-matching site", model.Selector{SiteIDs: []int64{site2}}, false},
		{"matching platform", model.Selector{Platforms: []string{"cisco_nxos"}}, true},
		{"non-matching platform", model.Selector{Platforms: []string{"arista_eos"}}, false},
		{"matching role", model.Selector{Roles: []model.DeviceRole{model.RoleCore}}, true},
		{"non-matching role", model.Selector{Roles: []model.DeviceRole{model.RoleAccess}}, false},
		{"matching label", model.Selector{Labels: map[string]string{"env": "prod"}}, true},
		{"non-matching label", model.Selector{Labels: map[string]string{"env": "dev"}}, false},
		{
			"all criteria must hold",
			model.Selector{
				Platforms: []string{"cisco_nxos"},
				Roles:     []model.DeviceRole{model.RoleAccess},
			},
			false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := matchesDevice(tc.sel, d); got != tc.want {
				t.Errorf("matchesDevice() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestMatchesDeviceWithNoSiteAgainstSiteSelector(t *testing.T) {
	d := dev(1, model.RoleAccess, "cisco_ios", nil, nil)
	if matchesDevice(model.Selector{SiteIDs: []int64{1}}, d) {
		t.Error("a device with no site must not match a site-scoped selector")
	}
}

func TestMatchesInterface(t *testing.T) {
	physical := model.Interface{
		ID: 1, IfType: 6, Monitored: true,
		AdminStatus: model.IfUp, OperStatus: model.IfDown,
	}
	logical := model.Interface{
		ID: 2, IfType: 53, Monitored: true,
		AdminStatus: model.IfUp, OperStatus: model.IfDown,
	}
	shut := model.Interface{
		ID: 3, IfType: 6, Monitored: true,
		AdminStatus: model.IfDown, OperStatus: model.IfDown,
	}
	unmonitored := model.Interface{
		ID: 4, IfType: 6, Monitored: false,
		AdminStatus: model.IfUp, OperStatus: model.IfDown,
	}

	if !matchesInterface(model.Selector{PhysicalOnly: true}, physical) {
		t.Error("a physical, monitored, admin-up port should match")
	}
	// Alerting on an SVI as well as the port carrying it reports one fault twice.
	if matchesInterface(model.Selector{PhysicalOnly: true}, logical) {
		t.Error("a logical interface must not match a physical-only selector")
	}
	// A shut port is shut deliberately; alerting is reporting the operator's own
	// change back to them.
	if matchesInterface(model.Selector{}, shut) {
		t.Error("an administratively shut port must never alert")
	}
	if matchesInterface(model.Selector{}, unmonitored) {
		t.Error("an unmonitored interface must not alert")
	}
}

func TestFingerprintIsStableAndDistinct(t *testing.T) {
	iface := &model.Interface{ID: 42}
	other := &model.Interface{ID: 43}

	a := Fingerprint(1, 10, nil)
	if a != Fingerprint(1, 10, nil) {
		t.Error("fingerprint must be stable across calls")
	}
	if a == Fingerprint(2, 10, nil) {
		t.Error("different rules must yield different fingerprints")
	}
	if a == Fingerprint(1, 11, nil) {
		t.Error("different devices must yield different fingerprints")
	}
	if a == Fingerprint(1, 10, iface) {
		t.Error("a device alert and an interface alert must differ")
	}
	if Fingerprint(1, 10, iface) == Fingerprint(1, 10, other) {
		t.Error("different interfaces must yield different fingerprints")
	}
}

func TestComparisonEval(t *testing.T) {
	cases := []struct {
		cmp       model.Comparison
		observed  float64
		threshold float64
		want      bool
	}{
		{model.CmpGT, 91, 90, true},
		{model.CmpGT, 90, 90, false},
		{model.CmpGTE, 90, 90, true},
		{model.CmpLT, 0, 1, true},
		{model.CmpLT, 1, 1, false},
		{model.CmpLTE, 1, 1, true},
		{model.CmpEQ, 5, 5, true},
		{model.CmpNEQ, 5, 6, true},
	}
	for _, tc := range cases {
		if got := tc.cmp.Eval(tc.observed, tc.threshold); got != tc.want {
			t.Errorf("%s.Eval(%v, %v) = %v, want %v",
				tc.cmp, tc.observed, tc.threshold, got, tc.want)
		}
	}
}

func TestFormatValue(t *testing.T) {
	cases := []struct {
		metric string
		value  float64
		want   string
	}{
		{"cpu.util_pct", 93.4, "93.4%"},
		{"icmp.rtt_ms", 12.34, "12.3 ms"},
		{"if.in_bps", 2_500_000_000, "2.50 Gbps"},
		{"if.in_bps", 2_500_000, "2.50 Mbps"},
		{"if.in_bps", 2500, "2.50 Kbps"},
		{"if.in_bps", 250, "250 bps"},
		{model.MetricICMPReachable, 0, "down"},
		{model.MetricICMPReachable, 1, "up"},
		{model.MetricIfOperStatus, 0, "down"},
		{"if.in_errors", 1234, "1234"},
	}
	for _, tc := range cases {
		if got := formatValue(tc.metric, tc.value); got != tc.want {
			t.Errorf("formatValue(%q, %v) = %q, want %q", tc.metric, tc.value, got, tc.want)
		}
	}
}

func TestSeverityRankOrdering(t *testing.T) {
	order := []model.Severity{
		model.SevInfo, model.SevWarning, model.SevMinor, model.SevMajor, model.SevCritical,
	}
	for i := 1; i < len(order); i++ {
		if order[i].Rank() <= order[i-1].Rank() {
			t.Errorf("%s should rank above %s", order[i], order[i-1])
		}
	}
}
