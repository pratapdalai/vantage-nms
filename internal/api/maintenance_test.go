package api

import (
	"testing"
	"time"

	"github.com/pratapdalai/vantage-nms/internal/model"
)

// A maintenance window is the one control whose purpose is to stop the product telling
// you things. Every case here is a way of switching monitoring off by accident, which
// is the failure nobody notices until the outage it hid.
func TestMaintenanceRequestValidate(t *testing.T) {
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	scoped := model.Selector{Roles: []model.DeviceRole{model.RoleAccess}}

	cases := []struct {
		name    string
		req     maintenanceRequest
		wantErr bool
	}{
		{
			"a scoped two-hour window",
			maintenanceRequest{Name: "Switch upgrade", Selector: scoped,
				StartsAt: now, EndsAt: now.Add(2 * time.Hour)},
			false,
		},
		{
			"no name",
			maintenanceRequest{Selector: scoped, StartsAt: now, EndsAt: now.Add(time.Hour)},
			true,
		},
		{
			"a name of only spaces",
			maintenanceRequest{Name: "   ", Selector: scoped, StartsAt: now, EndsAt: now.Add(time.Hour)},
			true,
		},
		{
			"no end",
			maintenanceRequest{Name: "Forever", Selector: scoped, StartsAt: now},
			true,
		},
		{
			"ending before it starts",
			maintenanceRequest{Name: "Backwards", Selector: scoped,
				StartsAt: now, EndsAt: now.Add(-time.Hour)},
			true,
		},
		{
			// Accepting this would create a window that suppresses nothing and sits in
			// the list looking as if it does.
			"wholly in the past",
			maintenanceRequest{Name: "Last week", Selector: scoped,
				StartsAt: now.Add(-48 * time.Hour), EndsAt: now.Add(-24 * time.Hour)},
			true,
		},
		{
			// How monitoring gets switched off and forgotten.
			"running for a decade",
			maintenanceRequest{Name: "Indefinite", Selector: scoped,
				StartsAt: now, EndsAt: now.AddDate(10, 0, 0)},
			true,
		},
		{
			// An empty selector matches every device. For an alert rule that is a
			// sensible default; for a maintenance window it is "stop monitoring the
			// network", so it has to be said out loud.
			"estate-wide without saying so",
			maintenanceRequest{Name: "Datacentre move", StartsAt: now, EndsAt: now.Add(time.Hour)},
			true,
		},
		{
			"estate-wide, confirmed",
			maintenanceRequest{Name: "Datacentre move", StartsAt: now,
				EndsAt: now.Add(time.Hour), ConfirmEstateWide: true},
			false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := tc.req
			msg := req.validate(now)
			if tc.wantErr && msg == "" {
				t.Error("expected a rejection, got none")
			}
			if !tc.wantErr && msg != "" {
				t.Errorf("expected acceptance, got %q", msg)
			}
		})
	}
}

// An omitted start means "now", so that scheduling a window for immediate work does not
// require the caller to send a timestamp it would only get slightly wrong.
func TestMaintenanceStartDefaultsToNow(t *testing.T) {
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	req := maintenanceRequest{
		Name:     "Right now",
		Selector: model.Selector{DeviceIDs: []int64{4}},
		EndsAt:   now.Add(30 * time.Minute),
	}
	if msg := req.validate(now); msg != "" {
		t.Fatalf("unexpected rejection: %s", msg)
	}
	if !req.StartsAt.Equal(now) {
		t.Errorf("StartsAt = %v, want %v", req.StartsAt, now)
	}
}
