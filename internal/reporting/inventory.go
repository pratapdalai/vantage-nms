package reporting

import (
	"time"

	"github.com/pratapdalai/vantage-nms/internal/model"
)

// Inventory: what is out there, and what is actually watching it.
//
// The columns are the ones an audit asks for -- model, serial number, software version
// -- because that is what an inventory report is used for outside the NOC, and a list
// of hostnames is not an asset register. The monitoring columns are there for a
// different reason: the most valuable finding an inventory report can produce is a
// device that is in the estate, marked as monitored, and has produced no measurement at
// all during the period. Every other report in this product would describe that device
// as perfectly healthy, because the absence of bad news reads as good news. Here it is
// the first row.

// InventoryInput is one device and what is known about its monitoring.
type InventoryInput struct {
	Device     model.Device
	Interfaces int
	LastSample time.Time
	Window     Interval
}

// Inventory is one row of an inventory report.
type Inventory struct {
	Silent bool
}

// InventoryRow renders a device into a stored report row.
func InventoryRow(in InventoryInput, siteName string) (model.ReportRow, Inventory) {
	inv := Inventory{
		// Monitored, and nothing to show for it. Not simply "no samples": a device
		// nobody asked to monitor having no samples is correct behaviour, and flagging
		// it would bury the real finding under every decommissioned box in the table.
		Silent: in.Device.Monitored && in.LastSample.IsZero(),
	}

	metrics := map[string]any{
		model.ColStatus:       string(in.Device.Status),
		model.ColPlatform:     in.Device.Platform,
		model.ColMgmtIP:       in.Device.MgmtIP.String(),
		model.ColInterfaces:   in.Interfaces,
		model.ColPollInterval: in.Device.PollIntervalSec,
		model.ColMonitored:    yesNo(in.Device.Monitored),
		model.ColModel:        in.Device.Model,
		model.ColSerial:       in.Device.SerialNumber,
		model.ColOSVersion:    in.Device.OSVersion,
		model.ColFirstSeen:    in.Device.FirstSeen.UTC().Format(time.RFC3339),
	}
	if !in.LastSample.IsZero() {
		metrics[model.ColLastSeen] = in.LastSample.UTC().Format(time.RFC3339)
	}
	metrics[model.ColSilent] = inv.Silent

	id := in.Device.ID
	// Silent devices first, then everything else by name -- the store orders by sort
	// key and then by subject, so a single key of zero leaves the rest alphabetical,
	// which is the order somebody reading an asset list expects.
	sortKey := 0.0
	if inv.Silent {
		sortKey = -1
	}
	return model.ReportRow{
		DeviceID: &id,
		Subject:  in.Device.Hostname,
		Detail:   in.Device.Vendor,
		SiteName: siteName,
		Role:     string(in.Device.Role),
		SortKey:  sortKey,
		Metrics:  metrics,
	}, inv
}

// InventorySummary counts what the estate is made of.
func InventorySummary(devices []model.Device, silent, interfaces int) map[string]any {
	byPlatform := map[string]int{}
	byRole := map[string]int{}
	byStatus := map[string]int{}
	monitored := 0
	noSerial := 0
	for _, d := range devices {
		byPlatform[d.Platform]++
		byRole[string(d.Role)]++
		byStatus[string(d.Status)]++
		if d.Monitored {
			monitored++
		}
		if d.SerialNumber == "" {
			noSerial++
		}
	}
	return map[string]any{
		"devices":     len(devices),
		"monitored":   monitored,
		"interfaces":  interfaces,
		"silent":      silent,
		"no_serial":   noSerial,
		"by_platform": byPlatform,
		"by_role":     byRole,
		"by_status":   byStatus,
	}
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}
