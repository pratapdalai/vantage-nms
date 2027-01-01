package alerting

import (
	"context"

	"github.com/pratapdalai/vantage-nms/internal/model"
)

// Notifier is told about the alert transitions a human may want to hear about.
//
// It is an interface declared here, rather than this package importing the notify
// package, for a reason that is about more than import cycles. The engine's job is to
// decide what is true about the estate and record it; telling anyone is a consequence of
// that, not a part of it. Keeping the dependency pointing this way means the engine can
// be read, tested and reasoned about without notifications existing at all -- and, more
// practically, that a notification subsystem failing cannot stop an alert being stored.
// The implementations here never return errors for the same reason: an endpoint being
// unreachable is not grounds for abandoning an evaluation cycle halfway through.
//
// Only transitions are reported, never steady states. The engine calls these at the
// moment something CHANGES -- a pending alert becoming firing, a firing one resolving --
// and not on every cycle in which an alert remains firing. An implementation that
// treated "still firing" as news would deliver one message per alert per cycle for the
// duration of an outage, which at the default interval is a message a minute per broken
// port.
//
// That an alert is withheld is not reported here. A route can ask to hear of it, and hardly any
// does, while the engine withholds hundreds in the one cycle in which something upstream fails.
// They are found in the database by the servers that deliver: see store.UntoldWithheldAlerts.
type Notifier interface {
	// NotifyAlert reports one alert transition. actor is the person responsible when
	// there is one, which is only the case for an acknowledgement.
	NotifyAlert(ctx context.Context, kind model.NotifyKind, a model.Alert,
		dev model.Device, iface *model.Interface, ruleName, actor string)
	// NotifyIncident reports an incident opening or resolving.
	NotifyIncident(ctx context.Context, kind model.NotifyKind, inc model.Incident)
}

// noopNotifier is what the engine holds when notifications are off, so that every call
// site can call unconditionally. The alternative is a nil check at each of them, and the
// one that gets forgotten is a silent gap in paging rather than a crash.
type noopNotifier struct{}

func (noopNotifier) NotifyAlert(context.Context, model.NotifyKind, model.Alert,
	model.Device, *model.Interface, string, string) {
}
func (noopNotifier) NotifyIncident(context.Context, model.NotifyKind, model.Incident) {}

// SetNotifier attaches a notifier. Called once at start-up, before Run.
func (e *Engine) SetNotifier(n Notifier) {
	if n == nil {
		n = noopNotifier{}
	}
	e.notifier = n
}

// notify returns the notifier, never nil.
func (e *Engine) notify() Notifier {
	if e.notifier == nil {
		return noopNotifier{}
	}
	return e.notifier
}
