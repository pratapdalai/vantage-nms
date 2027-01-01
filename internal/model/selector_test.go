package model

import "testing"

func device(id int64, role DeviceRole, platform string, site *int64, labels map[string]string) Device {
	return Device{ID: id, Role: role, Platform: platform, SiteID: site, Labels: labels}
}

// The empty selector is the trap. It means "everything", which is right for a shipped
// alert rule and catastrophic for a maintenance window, so both the matcher and the
// IsEmpty guard that callers lean on are pinned here.
func TestSelectorIsEmpty(t *testing.T) {
	site := int64(1)
	cases := []struct {
		name string
		sel  Selector
		want bool
	}{
		{"nothing set", Selector{}, true},
		{"device ids", Selector{DeviceIDs: []int64{1}}, false},
		{"site ids", Selector{SiteIDs: []int64{site}}, false},
		{"platforms", Selector{Platforms: []string{"cisco_ios"}}, false},
		{"roles", Selector{Roles: []DeviceRole{RoleCore}}, false},
		{"labels", Selector{Labels: map[string]string{"env": "prod"}}, false},
		{
			// PhysicalOnly narrows which interfaces a rule looks at and says nothing
			// about which devices are covered, so it must not count as a constraint.
			"physical_only alone is still estate-wide",
			Selector{PhysicalOnly: true},
			true,
		},
		{
			"empty slices are not constraints",
			Selector{DeviceIDs: []int64{}, Platforms: []string{}, Labels: map[string]string{}},
			true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.sel.IsEmpty(); got != tc.want {
				t.Errorf("IsEmpty() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestSelectorMatchesEverythingWhenEmpty(t *testing.T) {
	if !(Selector{}).Matches(device(1, RoleAccess, "cisco_ios", nil, nil)) {
		t.Error("an empty selector must match every device")
	}
}

// All criteria must hold together. A selector read as "any of these" would silence far
// more than its author intended.
func TestSelectorCriteriaAreConjunctive(t *testing.T) {
	site := int64(3)
	d := device(7, RoleCore, "cisco_nxos", &site, map[string]string{"env": "prod"})

	if (Selector{Platforms: []string{"cisco_nxos"}, Roles: []DeviceRole{RoleAccess}}).Matches(d) {
		t.Error("a device matching only one of two criteria must not match")
	}
	if !(Selector{Platforms: []string{"cisco_nxos"}, Roles: []DeviceRole{RoleCore}}).Matches(d) {
		t.Error("a device matching both criteria must match")
	}
	if (Selector{SiteIDs: []int64{4}}).Matches(d) {
		t.Error("a device in another site must not match")
	}
	if (Selector{Labels: map[string]string{"env": "dev"}}).Matches(d) {
		t.Error("a device with a different label value must not match")
	}
	if (Selector{SiteIDs: []int64{3}}).Matches(device(8, RoleAccess, "cisco_ios", nil, nil)) {
		t.Error("a device with no site must not match a site-scoped selector")
	}
}

// A type of 0 is what is stored when the device was not asked for it yet, or when that part of
// its answer was lost. It says nothing about the port, and must not take it out of a rule.
func TestATypeThatIsNotKnownDoesNotTakeAPortOutOfARule(t *testing.T) {
	sel := Selector{PhysicalOnly: true}
	for _, c := range []struct {
		iftype                 int
		sampled, pushed, plain bool
	}{{0, false, true, true}, {6, true, true, true}, {53, false, false, true}} {
		i := Interface{IfType: c.iftype, Monitored: true, AdminStatus: IfUp}
		if got := sel.MatchesInterface(i); got != c.sampled {
			t.Errorf("type %d, a sample: %v", c.iftype, got)
		}
		if got := sel.MatchesPushedInterface(i); got != c.pushed {
			t.Errorf("type %d, an event: %v", c.iftype, got)
		}
		if got := (Selector{}).MatchesInterface(i); got != c.plain {
			t.Errorf("type %d, a rule for all ports: %v", c.iftype, got)
		}
	}
}
