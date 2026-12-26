package drivers

import "testing"

// Real sysDescr strings from each platform. The Cisco cases are the important ones:
// IOS-XE, NX-OS and classic IOS all sit under enterprise 9, and classic IOS's
// sysDescr pattern ("cisco ios software") also appears in IOS-XE's, so the priority
// ordering has to resolve it correctly or every Catalyst 9000 is mislabelled.
func TestIdentify(t *testing.T) {
	reg, err := Load("")
	if err != nil {
		t.Fatalf("load drivers: %v", err)
	}

	cases := []struct {
		name        string
		sysObjectID string
		sysDescr    string
		wantKey     string
		wantVersion string
	}{
		{
			name:        "Catalyst 9300 IOS-XE",
			sysObjectID: "1.3.6.1.4.1.9.1.2494",
			sysDescr: "Cisco IOS Software [Amsterdam], Catalyst L3 Switch Software " +
				"(CAT9K_IOSXE), Version 17.3.3, RELEASE SOFTWARE (fc7)",
			wantKey:     "cisco_iosxe",
			wantVersion: "17.3.3",
		},
		{
			name:        "Nexus 9000 NX-OS",
			sysObjectID: "1.3.6.1.4.1.9.12.3.1.3.1084",
			sysDescr: "Cisco NX-OS(tm) n9000, Software (n9000-dk9), Version 9.3(5), " +
				"RELEASE SOFTWARE Copyright (c) 2002-2020 by Cisco Systems, Inc.",
			wantKey:     "cisco_nxos",
			wantVersion: "9.3(5)",
		},
		{
			name:        "Catalyst 2960 classic IOS",
			sysObjectID: "1.3.6.1.4.1.9.1.1208",
			sysDescr: "Cisco IOS Software, C2960 Software (C2960-LANBASEK9-M), " +
				"Version 15.0(2)SE11, RELEASE SOFTWARE (fc3)",
			wantKey:     "cisco_ios",
			wantVersion: "15.0(2)SE11",
		},
		{
			name:        "Arista 7050SX3",
			sysObjectID: "1.3.6.1.4.1.30065.1.3011.7050",
			sysDescr:    "Arista Networks EOS version 4.27.3M running on an Arista Networks DCS-7050SX3-48YC8",
			wantKey:     "arista_eos",
			wantVersion: "4.27.3M",
		},
		{
			name:        "Juniper MX480",
			sysObjectID: "1.3.6.1.4.1.2636.1.1.1.2.29",
			sysDescr:    "Juniper Networks, Inc. mx480 internet router, kernel JUNOS 21.4R3-S4.9, Build date: 2022-10-14",
			wantKey:     "juniper_junos",
			wantVersion: "21.4R3-S4.9",
		},
		{
			name:        "FortiGate 100F",
			sysObjectID: "1.3.6.1.4.1.12356.101.1.10001",
			sysDescr:    "FortiGate-100F v7.2.5,build1517,230606 (GA.M)",
			wantKey:     "fortinet_fortios",
			wantVersion: "7.2.5",
		},
		{
			name:        "Unknown vendor falls back to generic",
			sysObjectID: "1.3.6.1.4.1.99999.1.1",
			sysDescr:    "SomeVendor Widget OS",
			wantKey:     "generic",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := reg.Identify(tc.sysObjectID, tc.sysDescr)
			if d.Key != tc.wantKey {
				t.Errorf("Identify() = %q, want %q", d.Key, tc.wantKey)
			}
			if tc.wantVersion != "" {
				if got := d.ExtractOSVersion(tc.sysDescr); got != tc.wantVersion {
					t.Errorf("ExtractOSVersion() = %q, want %q", got, tc.wantVersion)
				}
			}
		})
	}
}

func TestNormaliseIfName(t *testing.T) {
	reg, err := Load("")
	if err != nil {
		t.Fatalf("load drivers: %v", err)
	}

	cases := []struct {
		driver string
		in     string
		want   string
	}{
		// CDP and LLDP report abbreviated port names; the inventory stores full ones.
		{"cisco_iosxe", "Gi1/0/24", "GigabitEthernet1/0/24"},
		{"cisco_iosxe", "Te1/1/1", "TenGigabitEthernet1/1/1"},
		{"cisco_iosxe", "Po10", "Port-channel10"},
		// An already-expanded name must be left untouched.
		{"cisco_iosxe", "GigabitEthernet1/0/24", "GigabitEthernet1/0/24"},
		{"cisco_nxos", "Eth1/5", "Ethernet1/5"},
		{"arista_eos", "Et49/1", "Ethernet49/1"},
		// Junos names are already canonical.
		{"juniper_junos", "ge-0/0/1", "ge-0/0/1"},
	}

	for _, tc := range cases {
		d := reg.Get(tc.driver)
		if got := d.NormaliseIfName(tc.in); got != tc.want {
			t.Errorf("%s.NormaliseIfName(%q) = %q, want %q", tc.driver, tc.in, got, tc.want)
		}
	}
}

func TestEveryDriverLoadsAndHasIdentity(t *testing.T) {
	reg, err := Load("")
	if err != nil {
		t.Fatalf("load drivers: %v", err)
	}
	if reg.Len() < 7 {
		t.Fatalf("expected at least 7 drivers, got %d", reg.Len())
	}
	for _, d := range reg.All() {
		if d.Vendor == "" || d.DisplayName == "" {
			t.Errorf("driver %s is missing vendor or display name", d.Key)
		}
		for _, m := range d.Metrics {
			switch m.Kind {
			case KindScalar, KindTableMax, KindTableAvg, KindTableFirst:
				if m.OID == "" {
					t.Errorf("driver %s metric %s: kind %s needs an oid", d.Key, m.Name, m.Kind)
				}
			case KindRatioPct:
				if m.UsedOID == "" || m.FreeOID == "" {
					t.Errorf("driver %s metric %s: ratio_pct needs used_oid and free_oid", d.Key, m.Name)
				}
			default:
				t.Errorf("driver %s metric %s: unknown kind %q", d.Key, m.Name, m.Kind)
			}
		}
	}
}
