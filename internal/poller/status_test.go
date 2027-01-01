package poller

import (
	"testing"

	"github.com/pratapdalai/vantage-nms/internal/model"
)

func TestStatusFromTheAnswers(t *testing.T) {
	for _, c := range []struct {
		pinged, pong, credential, snmp bool
		want                           model.DeviceStatus
	}{
		{pinged: true, pong: true, credential: true, snmp: true, want: model.StatusUp},
		{pinged: true, pong: false, credential: true, snmp: true, want: model.StatusDegraded},
		{pinged: false, credential: true, snmp: true, want: model.StatusUp},
		{pinged: true, pong: true, credential: true, want: model.StatusDegraded},
		{pinged: true, pong: true, want: model.StatusDegraded},
		{pinged: true, credential: true, want: model.StatusDown},
		{pinged: true, want: model.StatusDown},
		{credential: true, want: model.StatusDown},
		// Nothing was asked: a server that may not ping, and a device without a credential.
		{want: model.StatusUnknown},
	} {
		if got := statusFrom(c.pinged, c.pong, c.credential, c.snmp); got != c.want {
			t.Errorf("%+v: got %s", c, got)
		}
	}
}
