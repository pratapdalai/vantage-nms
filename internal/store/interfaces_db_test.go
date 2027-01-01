package store

import (
	"testing"

	"github.com/pratapdalai/vantage-nms/internal/model"
)

// The walk of a table can lose one column. A port that is taken for a logical one because of that
// leaves every rule and report about real ports.
func TestAPollThatLosesTheTypeOfAPortKeepsTheKnownOne(t *testing.T) {
	l := newFlowLab(t)
	device := l.id(`INSERT INTO devices (tenant_id, hostname, mgmt_ip) VALUES ($1, 'sw1', '10.0.0.1') RETURNING id`, l.tenant)
	for _, c := range []struct{ polled, want int }{{0, 0}, {6, 6}, {0, 6}, {53, 53}} {
		got, err := l.UpsertInterfaces(t.Context(), device, l.tenant, []model.Interface{{IfIndex: 1, Name: "Gi0/1", IfType: c.polled}})
		if err != nil {
			t.Fatal(err)
		}
		if got[1].IfType != c.want {
			t.Errorf("a poll says that the type is %d, and it is stored as %d, want %d", c.polled, got[1].IfType, c.want)
		}
	}
}
