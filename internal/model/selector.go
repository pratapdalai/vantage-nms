package model

// Matches reports whether a selector covers a device.
//
// This lives on the model rather than inside the alerting engine because two places
// now ask the question: the engine, when deciding whether to withhold an alert, and
// the API, when showing an operator which devices a maintenance window will silence
// before they save it. A preview that disagrees with the engine is worse than no
// preview at all -- it would be a promise the product then breaks -- so there is one
// implementation and both callers use it.
//
// An empty selector matches everything, which is what makes the shipped default rules
// apply estate-wide without configuration. For a maintenance window that same default
// means "silence the entire estate", so callers that can act destructively on the
// result are expected to say so plainly; see Selector.IsEmpty.
func (sel Selector) Matches(dev Device) bool {
	if len(sel.DeviceIDs) > 0 && !containsInt64(sel.DeviceIDs, dev.ID) {
		return false
	}
	if len(sel.SiteIDs) > 0 {
		if dev.SiteID == nil || !containsInt64(sel.SiteIDs, *dev.SiteID) {
			return false
		}
	}
	if len(sel.Platforms) > 0 && !containsString(sel.Platforms, dev.Platform) {
		return false
	}
	if len(sel.Roles) > 0 {
		found := false
		for _, r := range sel.Roles {
			if r == dev.Role {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	for k, v := range sel.Labels {
		if dev.Labels[k] != v {
			return false
		}
	}
	return true
}

// IsEmpty reports whether the selector constrains nothing, and therefore matches the
// whole estate. PhysicalOnly is excluded deliberately: it narrows which interfaces a
// rule looks at and says nothing about which devices are covered.
func (sel Selector) IsEmpty() bool {
	return len(sel.DeviceIDs) == 0 &&
		len(sel.SiteIDs) == 0 &&
		len(sel.Platforms) == 0 &&
		len(sel.Roles) == 0 &&
		len(sel.Labels) == 0
}

func containsInt64(xs []int64, v int64) bool {
	for _, x := range xs {
		if x == v {
			return true
		}
	}
	return false
}

func containsString(xs []string, v string) bool {
	for _, x := range xs {
		if x == v {
			return true
		}
	}
	return false
}

// MatchesInterface applies the interface-specific parts of a selector.
//
// PhysicalOnly exists because alerting on every logical interface is a leading source
// of noise: a VLAN SVI going down is almost always a consequence of the physical port
// that carried it, and alerting on both reports one fault twice.
//
// It lives here, beside Matches, for the same reason Matches does: the alerting
// engine and the rule preview have to give the same answer. A preview that counted
// admin-shut ports would promise alerts the engine then declines to raise, and the
// operator would conclude the suppression is broken.
func (sel Selector) MatchesInterface(iface Interface) bool {
	if sel.PhysicalOnly && !iface.IsPhysical() {
		return false
	}
	if !iface.Monitored {
		return false
	}
	// An administratively shut port is shut on purpose; alerting that it is down is
	// reporting the operator's own decision back to them.
	if iface.AdminStatus != IfUp {
		return false
	}
	return true
}

// MatchesPushedInterface applies a selector to an interface that an event named, as
// opposed to one the collector sampled.
//
// It differs from MatchesInterface in what it does about things that are not known, and the
// difference is a hole this product had: the test above excludes anything whose admin status is not known to be
// up. For a metric rule that is right -- the sample arrived by polling, so the status
// was polled alongside it, and "not up" means somebody shut the port.
//
// For an event it is wrong, and wrong in the worst direction. A device that has just
// sent a linkDown about one of its ports is telling us something regardless of
// whether we have got round to polling that port's admin status. Requiring a known-up
// status meant an interface this product had in inventory but had not yet polled was
// silently skipped, while an interface it had never heard of raised an alert against
// the device. The port the collector knows a little about was treated worse than the
// one it knows nothing about, and nothing anywhere said so.
//
// So only a known admin-down excludes. Unknown is not a decision anybody made.
//
// The same goes for the type. 0 is no type that exists: it says that the device was not asked
// yet, or that this part of its answer was lost, and not that the port is a logical one.
func (sel Selector) MatchesPushedInterface(iface Interface) bool {
	if sel.PhysicalOnly && iface.IfType != 0 && !iface.IsPhysical() {
		return false
	}
	if !iface.Monitored {
		return false
	}
	if iface.AdminStatus == IfDown {
		return false
	}
	return true
}
