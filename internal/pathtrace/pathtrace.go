// Package pathtrace computes the forwarding path between two addresses from stored
// routing state, without sending a single packet.
//
// This is the capability that makes the platform more than a metric collector, and
// the reason it works where traceroute does not: it needs no source host on the path,
// crosses segments the collector cannot originate traffic on, works when ICMP is
// filtered, and can answer the question for a path that is currently broken — which
// is precisely when someone asks.
//
// Accuracy is bounded by the freshness and completeness of the collected tables, so
// every result carries the age of the data it was computed from and says explicitly
// where it stopped and why. A path tracer that silently guesses is worse than none.
package pathtrace

import (
	"context"
	"fmt"
	"net/netip"
	"time"

	"github.com/pratapdalai/vantage-nms/internal/model"
	"github.com/pratapdalai/vantage-nms/internal/store"
)

// HopKind classifies what happened at a hop.
type HopKind string

const (
	// HopForward: the device has a route and forwards to a known next device.
	HopForward HopKind = "forward"
	// HopDelivered: the destination is on a subnet this device is attached to.
	HopDelivered HopKind = "delivered"
	// HopNoRoute: the device has no route to the destination.
	HopNoRoute HopKind = "no_route"
	// HopUnknownNextHop: a route exists, but its next hop is not a device we manage,
	// so the path leaves the modelled network here.
	HopUnknownNextHop HopKind = "unknown_next_hop"
	// HopLoop: the path revisited a device, which indicates a genuine routing loop
	// or inconsistent collected state.
	HopLoop HopKind = "loop"
)

// Hop is one step along a computed path.
type Hop struct {
	Index    int    `json:"index"`
	DeviceID int64  `json:"device_id"`
	Hostname string `json:"hostname"`
	MgmtIP   string `json:"mgmt_ip"`
	Platform string `json:"platform"`
	Role     string `json:"role"`
	// Status is the device's current health, so a path can be shown with the broken
	// hop highlighted.
	Status string `json:"status"`

	Kind HopKind `json:"kind"`

	// InInterface is where the packet arrives, where it could be determined.
	InInterface string `json:"in_interface,omitempty"`
	// OutInterface is the egress port chosen by the route lookup.
	OutInterface string `json:"out_interface,omitempty"`
	OutIfID      *int64 `json:"out_if_id,omitempty"`
	// OutInterfaceStatus reveals the common failure: a route exists but its egress
	// port is down.
	OutInterfaceStatus string `json:"out_interface_status,omitempty"`

	MatchedPrefix string `json:"matched_prefix,omitempty"`
	NextHop       string `json:"next_hop,omitempty"`
	Protocol      string `json:"protocol,omitempty"`

	// RouteAge is how stale the routing data behind this decision is.
	RouteAgeSeconds float64 `json:"route_age_seconds,omitempty"`

	Note string `json:"note,omitempty"`
}

// Result is a computed path.
type Result struct {
	Source      string `json:"source"`
	Destination string `json:"destination"`
	VRF         string `json:"vrf"`

	Hops []Hop `json:"hops"`

	// Complete reports whether the path reached the destination.
	Complete bool `json:"complete"`
	// Outcome explains the ending in one line, including when it is a failure.
	Outcome string `json:"outcome"`

	// BrokenAtHop indexes the first hop where the path cannot work right now, if any.
	BrokenAtHop *int `json:"broken_at_hop,omitempty"`

	ComputedAt time.Time `json:"computed_at"`
	// OldestRouteSeconds is the staleness of the most out-of-date table used.
	OldestRouteSeconds float64 `json:"oldest_route_seconds"`
}

// maxHops bounds the walk. Any real enterprise path is far shorter; exceeding this
// means the collected state is inconsistent.
const maxHops = 32

// Tracer computes paths.
type Tracer struct {
	st *store.Store
}

// New returns a Tracer.
func New(st *store.Store) *Tracer { return &Tracer{st: st} }

// Trace computes the path from src to dst.
//
// startDeviceID may be 0, in which case the device owning the source address is used;
// if no device owns it, the device attached to the source's subnet is used instead,
// which is the normal case when tracing from a user PC or server.
func (t *Tracer) Trace(ctx context.Context, tenantID int64, src, dst netip.Addr, vrf string, startDeviceID int64) (Result, error) {
	res := Result{
		Source:      src.String(),
		Destination: dst.String(),
		VRF:         orDefault(vrf),
		ComputedAt:  time.Now(),
	}

	current, err := t.resolveStart(ctx, tenantID, src, startDeviceID)
	if err != nil {
		res.Outcome = err.Error()
		return res, nil
	}

	visited := map[int64]bool{}
	inInterface := ""

	for i := 0; i < maxHops; i++ {
		dev, err := t.st.GetDevice(ctx, tenantID, current)
		if err != nil {
			res.Outcome = fmt.Sprintf("hop %d references device %d, which is no longer in inventory", i, current)
			return res, nil
		}

		hop := Hop{
			Index:       i,
			DeviceID:    dev.ID,
			Hostname:    dev.Hostname,
			MgmtIP:      dev.MgmtIP.String(),
			Platform:    dev.Platform,
			Role:        string(dev.Role),
			Status:      string(dev.Status),
			InInterface: inInterface,
		}

		if visited[current] {
			hop.Kind = HopLoop
			hop.Note = "this device has already appeared in the path"
			res.Hops = append(res.Hops, hop)
			res.Outcome = fmt.Sprintf("routing loop detected at %s", dev.Hostname)
			idx := i
			res.BrokenAtHop = &idx
			return res, nil
		}
		visited[current] = true

		// Is the destination directly attached here?
		attached, attachedIf, err := t.destinationAttached(ctx, tenantID, dev.ID, dst)
		if err != nil {
			return res, err
		}
		if attached {
			hop.Kind = HopDelivered
			hop.OutInterface = attachedIf
			hop.Note = fmt.Sprintf("%s is on a subnet attached to this device", dst)
			res.Hops = append(res.Hops, hop)
			res.Complete = true
			res.Outcome = fmt.Sprintf("destination reached at %s in %d hop(s)", dev.Hostname, i+1)
			return res, nil
		}

		route, err := t.st.LookupRoute(ctx, dev.ID, res.VRF, dst)
		if err == store.ErrNotFound {
			hop.Kind = HopNoRoute
			hop.Note = fmt.Sprintf("no route to %s in VRF %s", dst, res.VRF)
			res.Hops = append(res.Hops, hop)
			res.Outcome = fmt.Sprintf("path stops at %s: no route to %s", dev.Hostname, dst)
			idx := i
			res.BrokenAtHop = &idx
			return res, nil
		}
		if err != nil {
			return res, fmt.Errorf("route lookup on %s: %w", dev.Hostname, err)
		}

		age := time.Since(route.UpdatedAt).Seconds()
		hop.RouteAgeSeconds = age
		if age > res.OldestRouteSeconds {
			res.OldestRouteSeconds = age
		}
		hop.MatchedPrefix = route.Prefix.String()
		hop.Protocol = route.Protocol
		if route.NextHop.IsValid() && !route.NextHop.IsUnspecified() {
			hop.NextHop = route.NextHop.String()
		}

		// Annotate the egress interface and, critically, whether it is actually up.
		if route.OutIfIdx > 0 {
			if ifc, ok := t.interfaceByIndex(ctx, tenantID, dev.ID, route.OutIfIdx); ok {
				hop.OutInterface = ifc.Name
				id := ifc.ID
				hop.OutIfID = &id
				hop.OutInterfaceStatus = string(ifc.OperStatus)
				if ifc.OperStatus != model.IfUp && res.BrokenAtHop == nil {
					idx := i
					res.BrokenAtHop = &idx
					hop.Note = fmt.Sprintf("egress interface %s is %s", ifc.Name, ifc.OperStatus)
				}
			}
		}

		// Where does the next hop lead?
		if !route.NextHop.IsValid() || route.NextHop.IsUnspecified() {
			// A connected route with no next hop means the destination should have
			// been attached, which contradicts the check above: the interface
			// addresses and the route table disagree.
			hop.Kind = HopUnknownNextHop
			if hop.Note == "" {
				hop.Note = "route has no next hop; it is directly connected but the destination is not in inventory"
			}
			res.Hops = append(res.Hops, hop)
			res.Outcome = fmt.Sprintf(
				"path reaches %s, which forwards %s out %s to a directly connected segment",
				dev.Hostname, dst, hop.OutInterface)
			return res, nil
		}

		nextDevID, nextIfID, err := t.st.FindDeviceOwningAddress(ctx, tenantID, route.NextHop)
		if err == store.ErrNotFound {
			hop.Kind = HopUnknownNextHop
			if hop.Note == "" {
				hop.Note = fmt.Sprintf("next hop %s is not a managed device", route.NextHop)
			}
			res.Hops = append(res.Hops, hop)
			res.Outcome = fmt.Sprintf(
				"path leaves the modelled network at %s via next hop %s",
				dev.Hostname, route.NextHop)
			return res, nil
		}
		if err != nil {
			return res, fmt.Errorf("resolve next hop %s: %w", route.NextHop, err)
		}

		hop.Kind = HopForward
		res.Hops = append(res.Hops, hop)

		if ifc, err := t.st.GetInterface(ctx, tenantID, nextIfID); err == nil {
			inInterface = ifc.Name
		} else {
			inInterface = ""
		}
		current = nextDevID
	}

	res.Outcome = fmt.Sprintf("path exceeded %d hops and was abandoned; collected routing state is likely inconsistent", maxHops)
	return res, nil
}

// resolveStart decides which device the path begins at.
func (t *Tracer) resolveStart(ctx context.Context, tenantID int64, src netip.Addr, startDeviceID int64) (int64, error) {
	if startDeviceID > 0 {
		if _, err := t.st.GetDevice(ctx, tenantID, startDeviceID); err != nil {
			return 0, fmt.Errorf("start device %d is not in inventory", startDeviceID)
		}
		return startDeviceID, nil
	}

	// The source may be a managed device itself.
	if devID, _, err := t.st.FindDeviceOwningAddress(ctx, tenantID, src); err == nil {
		return devID, nil
	}

	// Otherwise find the device whose interface subnet contains the source — the
	// first-hop gateway for a host.
	for _, bits := range []int{24, 25, 26, 27, 28, 22, 23, 20, 16} {
		p := netip.PrefixFrom(src, bits)
		if !p.IsValid() {
			continue
		}
		ids, err := t.st.FindDevicesOnSubnet(ctx, tenantID, p.Masked())
		if err != nil {
			return 0, err
		}
		if len(ids) > 0 {
			return ids[0], nil
		}
	}

	return 0, fmt.Errorf(
		"cannot determine a starting device for %s: it is not a managed device and no "+
			"managed interface shares its subnet; specify a start device explicitly", src)
}

// destinationAttached reports whether dst lies on a subnet configured on the device.
func (t *Tracer) destinationAttached(ctx context.Context, tenantID, deviceID int64, dst netip.Addr) (bool, string, error) {
	ifs, err := t.st.ListInterfaces(ctx, tenantID, deviceID)
	if err != nil {
		return false, "", err
	}
	for _, i := range ifs {
		for _, p := range i.Addresses {
			if p.Contains(dst) {
				return true, i.Name, nil
			}
		}
	}
	return false, "", nil
}

// interfaceByIndex finds an interface by its SNMP ifIndex.
func (t *Tracer) interfaceByIndex(ctx context.Context, tenantID, deviceID int64, ifIndex int) (model.Interface, bool) {
	ifs, err := t.st.ListInterfaces(ctx, tenantID, deviceID)
	if err != nil {
		return model.Interface{}, false
	}
	for _, i := range ifs {
		if i.IfIndex == ifIndex {
			return i, true
		}
	}
	return model.Interface{}, false
}

func orDefault(vrf string) string {
	if vrf == "" {
		return "default"
	}
	return vrf
}
