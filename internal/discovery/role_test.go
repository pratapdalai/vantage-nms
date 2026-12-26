package discovery

import (
	"testing"

	"github.com/pratapdalai/vantage-nms/internal/drivers"
	"github.com/pratapdalai/vantage-nms/internal/model"
)

// TestInferRoleRealSysDescr pins role inference to the exact strings these platforms
// put on the wire, captured from the simulated estate in internal/snmpsim. The bug
// this guards against was not a missing pattern but a wrong one: "cat9k" was mapped to
// core, and CAT9K_IOSXE is in the sysDescr of every Catalyst 9000 including access
// switches, so discovery labelled a whole access layer "core" and topology.pickRoots
// then rooted the dependency tree on it.
func TestInferRoleRealSysDescr(t *testing.T) {
	cases := []struct {
		name     string
		driver   string
		sysDescr string
		model    string
		want     model.DeviceRole
	}{
		{
			name:     "nexus 9000 top of rack",
			driver:   "cisco_nxos",
			sysDescr: "Cisco NX-OS(tm) n9000, Software (n9000-dk9), Version 9.3(5), RELEASE SOFTWARE Copyright (c) 2002-2020 by Cisco Systems, Inc.",
			model:    "N9K-C93180YC-EX",
			want:     model.RoleDistribution,
		},
		{
			name:     "catalyst 9300 access switch",
			driver:   "cisco_iosxe",
			sysDescr: "Cisco IOS Software [Amsterdam], Catalyst L3 Switch Software (CAT9K_IOSXE), Version 17.3.3, RELEASE SOFTWARE (fc7)",
			model:    "C9300-48P",
			want:     model.RoleAccess,
		},
		{
			// Same image family, same sysDescr shape, different tier. This pair is the
			// whole point: only the model number separates them.
			name:     "catalyst 9500 core switch",
			driver:   "cisco_iosxe",
			sysDescr: "Cisco IOS Software [Amsterdam], Catalyst L3 Switch Software (CAT9K_IOSXE), Version 17.3.3, RELEASE SOFTWARE (fc7)",
			model:    "C9500-48Y4C",
			want:     model.RoleCore,
		},
		{
			name:     "catalyst 2960 access switch",
			driver:   "cisco_ios",
			sysDescr: "Cisco IOS Software, C2960 Software (C2960-LANBASEK9-M), Version 15.0(2)SE11, RELEASE SOFTWARE (fc3)",
			model:    "WS-C2960X-48FPD-L",
			want:     model.RoleAccess,
		},
		{
			name:     "arista 7050 top of rack",
			driver:   "arista_eos",
			sysDescr: "Arista Networks EOS version 4.27.3M running on an Arista Networks DCS-7050SX3-48YC8",
			model:    "DCS-7050SX3-48YC8",
			want:     model.RoleAccess,
		},
		{
			name:     "juniper mx wan router",
			driver:   "juniper_junos",
			sysDescr: "Juniper Networks, Inc. mx480 internet router, kernel JUNOS 21.4R3-S4.9, Build date: 2022-10-14",
			model:    "mx480",
			want:     model.RoleWANEdge,
		},
		{
			name:     "fortigate firewall",
			driver:   "fortinet_fortios",
			sysDescr: "FortiGate-100F v7.2.5,build1517,230606 (GA.M)",
			model:    "FortiGate-100F",
			want:     model.RoleFirewall,
		},
		{
			// A wireless controller runs IOS-XE and says so. Without the wireless arm
			// running before the switch tiers it would be read as a Catalyst switch.
			name:     "catalyst 9800 wireless controller",
			driver:   "cisco_iosxe",
			sysDescr: "Cisco IOS Software [Amsterdam], C9800 Software (C9800-universalk9_wlc), Version 17.3.3",
			model:    "C9800-40-K9",
			want:     model.RoleWireless,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := inferRole(&drivers.Driver{Key: tc.driver}, tc.sysDescr, tc.model)
			if got != tc.want {
				t.Fatalf("inferRole(%s) = %q, want %q", tc.model, got, tc.want)
			}
		})
	}
}

// TestInferRoleIgnoresImageFamily states the rule directly: a platform-family or image
// string shared by every tier must not decide a tier on its own.
func TestInferRoleIgnoresImageFamily(t *testing.T) {
	for _, hay := range []string{
		"Cisco IOS Software, Catalyst L3 Switch Software (CAT9K_IOSXE), Version 17.9.4",
		"Cisco NX-OS(tm) n9000, Software (n9000-dk9)",
	} {
		// With no model number to go on there is no evidence of a tier, so the only
		// honest answers are unknown or a non-tier role -- never core.
		if got := inferRole(&drivers.Driver{Key: ""}, hay, ""); got == model.RoleCore {
			t.Fatalf("inferRole(%q) = core from a family string alone", hay)
		}
	}
}
