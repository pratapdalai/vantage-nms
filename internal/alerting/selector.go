package alerting

import "github.com/pratapdalai/vantage-nms/internal/model"

// matchesDevice is kept as a one-line alias rather than inlined at the call sites, so
// that the engine reads the same way it did when it owned the implementation. The
// implementation moved to the model because the API needs the identical answer when
// previewing what a maintenance window will silence.
func matchesDevice(sel model.Selector, dev model.Device) bool {
	return sel.Matches(dev)
}

// matchesInterface is an alias for the same reason matchesDevice is: the
// implementation moved to the model so the rule preview can give the identical
// answer, and the engine reads as it did when it owned it.
func matchesInterface(sel model.Selector, iface model.Interface) bool {
	return sel.MatchesInterface(iface)
}

// matchesPushedInterface is the event path's equivalent of matchesInterface. The
// reason the two differ is documented on the model method.
func matchesPushedInterface(sel model.Selector, iface model.Interface) bool {
	return sel.MatchesPushedInterface(iface)
}
