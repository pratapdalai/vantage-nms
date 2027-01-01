package api

import (
	"net/http"
	"net/netip"
	"strconv"
	"time"

	"github.com/pratapdalai/vantage-nms/internal/model"
	"github.com/pratapdalai/vantage-nms/internal/store"
)

func (s *Server) handleListDevices(w http.ResponseWriter, r *http.Request) {
	f := store.DeviceFilter{
		SiteID:   queryInt64Ptr(r, "site_id"),
		Platform: r.URL.Query().Get("platform"),
		Role:     r.URL.Query().Get("role"),
		Status:   r.URL.Query().Get("status"),
		Search:   r.URL.Query().Get("q"),
		Limit:    queryInt(r, "limit", 200),
		Offset:   queryInt(r, "offset", 0),
	}
	if v := r.URL.Query().Get("monitored"); v != "" {
		b := queryBool(r, "monitored")
		f.Monitored = &b
	}

	devices, total, err := s.d.Store.ListDevices(r.Context(), tenantOf(r), f)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	if devices == nil {
		devices = []model.Device{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"devices": devices,
		"total":   total,
		"limit":   f.Limit,
		"offset":  f.Offset,
	})
}

func (s *Server) handleGetDevice(w http.ResponseWriter, r *http.Request) {
	id, err := pathInt64(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid device id")
		return
	}
	dev, err := s.d.Store.GetDevice(r.Context(), tenantOf(r), id)
	if err != nil {
		writeStoreError(w, err)
		return
	}

	// Attach the dependency context, because "what is behind this device" is the
	// first thing anyone looking at a device wants to know.
	resp := map[string]any{"device": dev}
	if dep, err := s.d.Store.GetDependency(r.Context(), id); err == nil {
		resp["dependency"] = dep
		if dep.ParentDeviceID != nil {
			if parent, err := s.d.Store.GetDevice(r.Context(), tenantOf(r), *dep.ParentDeviceID); err == nil {
				resp["upstream"] = map[string]any{
					"id": parent.ID, "hostname": parent.Hostname, "status": parent.Status,
				}
			}
		}
	}
	if dev.Status == model.StatusUnreachable {
		if up, found, err := s.d.Store.FailedAncestor(r.Context(), id); err == nil && found {
			// Which is not always the device directly above.
			resp["root_cause"] = map[string]any{"id": up.RootID, "hostname": up.RootHostname}
		}
	}
	if drv := s.d.Drivers.Get(dev.Platform); drv != nil {
		resp["driver"] = map[string]any{
			"key":                drv.Key,
			"display_name":       drv.DisplayName,
			"vendor":             drv.Vendor,
			"neighbor_protocols": drv.Discovery.NeighborProtocols,
			"route_table":        drv.Discovery.RouteTable,
		}
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleDeviceInterfaces(w http.ResponseWriter, r *http.Request) {
	id, err := pathInt64(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid device id")
		return
	}
	ifs, err := s.d.Store.ListInterfaces(r.Context(), tenantOf(r), id)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	if ifs == nil {
		ifs = []model.Interface{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"interfaces": ifs})
}

func (s *Server) handleUpdateDevice(w http.ResponseWriter, r *http.Request) {
	id, err := pathInt64(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid device id")
		return
	}
	var body map[string]any
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "malformed request body")
		return
	}
	if err := s.d.Store.UpdateDeviceFields(r.Context(), tenantOf(r), id, body); err != nil {
		writeStoreError(w, err)
		return
	}
	_ = s.d.Store.Audit(r.Context(), store.AuditEntry{
		TenantID: tenantOf(r), Actor: actorOf(r), Action: model.AuditDeviceUpdate,
		ObjectKind: "device", ObjectID: chiID(r), Detail: body, SourceIP: clientIP(r),
	})

	dev, err := s.d.Store.GetDevice(r.Context(), tenantOf(r), id)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"device": dev})
}

func (s *Server) handleDeleteDevice(w http.ResponseWriter, r *http.Request) {
	id, err := pathInt64(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid device id")
		return
	}
	last := s.d.Enqueuer.LastWord(r.Context(), tenantOf(r),
		"This alert was closed because the device was deleted from Vantage, which does not watch it any more.", actorOf(r))
	if err := s.d.Store.DeleteDevice(r.Context(), tenantOf(r), id, last); err != nil {
		writeStoreError(w, err)
		return
	}
	_ = s.d.Store.Audit(r.Context(), store.AuditEntry{
		TenantID: tenantOf(r), Actor: actorOf(r), Action: model.AuditDeviceDelete,
		ObjectKind: "device", ObjectID: chiID(r), SourceIP: clientIP(r),
	})
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func (s *Server) handleDeviceDependency(w http.ResponseWriter, r *http.Request) {
	id, err := pathInt64(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid device id")
		return
	}
	dep, err := s.d.Store.GetDependency(r.Context(), id)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	resp := map[string]any{"dependency": dep}
	if up, found, err := s.d.Store.FailedAncestor(r.Context(), id); err == nil && found {
		// Both ends of the chain: the hop immediately above, and the device actually
		// at fault. They differ whenever the outage is more than one level deep.
		resp["failed_ancestor"] = map[string]any{
			"id": up.NearestID, "hostname": up.NearestHostname,
		}
		resp["root_cause"] = map[string]any{
			"id": up.RootID, "hostname": up.RootHostname, "hops": up.Hops,
		}
	}
	// A device that answers all the same has its own faults reported.
	_, failed := resp["failed_ancestor"]
	dev, err := s.d.Store.GetDevice(r.Context(), tenantOf(r), id)
	resp["would_suppress"] = failed && err == nil &&
		(dev.Status == model.StatusDown || dev.Status == model.StatusUnreachable)
	writeJSON(w, http.StatusOK, resp)
}

// ---------------------------------------------------------------------------
// Metrics
// ---------------------------------------------------------------------------

func (s *Server) handleDeviceMetrics(w http.ResponseWriter, r *http.Request) {
	id, err := pathInt64(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid device id")
		return
	}
	s.serveSeries(w, r, id, nil)
}

func (s *Server) handleInterfaceMetrics(w http.ResponseWriter, r *http.Request) {
	ifID, err := pathInt64(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid interface id")
		return
	}
	iface, err := s.d.Store.GetInterface(r.Context(), tenantOf(r), ifID)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	s.serveSeries(w, r, iface.DeviceID, &ifID)
}

func (s *Server) serveSeries(w http.ResponseWriter, r *http.Request, deviceID int64, ifID *int64) {
	metric := r.URL.Query().Get("metric")
	if metric == "" {
		writeError(w, http.StatusBadRequest, "the metric parameter is required")
		return
	}

	to := time.Now()
	from := to.Add(-queryDuration(r, "range", 6*time.Hour))
	if v := r.URL.Query().Get("from"); v != "" {
		if t, err := time.Parse(time.RFC3339, v); err == nil {
			from = t
		}
	}
	if v := r.URL.Query().Get("to"); v != "" {
		if t, err := time.Parse(time.RFC3339, v); err == nil {
			to = t
		}
	}

	points, err := s.d.Store.QueryRange(r.Context(), store.QueryRangeOpts{
		DeviceID: deviceID,
		IfID:     ifID,
		Metric:   metric,
		From:     from,
		To:       to,
		Buckets:  queryInt(r, "buckets", 300),
	})
	if err != nil {
		writeStoreError(w, err)
		return
	}
	if points == nil {
		points = []store.SeriesPoint{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"metric": metric,
		"from":   from,
		"to":     to,
		"points": points,
	})
}

// ---------------------------------------------------------------------------
// Topology
// ---------------------------------------------------------------------------

type topoNode struct {
	ID              int64  `json:"id"`
	Hostname        string `json:"hostname"`
	MgmtIP          string `json:"mgmt_ip"`
	Platform        string `json:"platform"`
	Vendor          string `json:"vendor"`
	Model           string `json:"model,omitempty"`
	Role            string `json:"role"`
	Status          string `json:"status"`
	SiteID          *int64 `json:"site_id,omitempty"`
	Depth           int    `json:"depth"`
	DownstreamCount int    `json:"downstream_count"`
	ParentID        *int64 `json:"parent_id,omitempty"`
	IsRoot          bool   `json:"is_root"`
	OpenAlerts      int    `json:"open_alerts"`
}

type topoEdge struct {
	ID           int64   `json:"id"`
	Source       int64   `json:"source"`
	Target       int64   `json:"target"`
	SourceIf     string  `json:"source_if,omitempty"`
	TargetIf     string  `json:"target_if,omitempty"`
	Layer        string  `json:"layer"`
	DiscoveredBy string  `json:"discovered_by"`
	Confidence   float64 `json:"confidence"`
	// Degraded marks a link with an interface that is not up, so the map can show
	// where the topology is currently broken rather than only how it is wired.
	Degraded bool `json:"degraded"`
}

func (s *Server) handleTopology(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	tenantID := tenantOf(r)

	// This endpoint feeds a drawn map, so unlike the dependency rebuild it is allowed
	// to cap: nobody can read a diagram of fifty thousand nodes, and shipping one would
	// only stall the browser. What it is not allowed to do is cap quietly, which is
	// what a bare page limit did -- the map simply ended, with no way to tell a small
	// estate from a truncated one. The totals below let the UI say so.
	devices, deviceTotal, err := s.d.Store.ListDevices(ctx, tenantID,
		store.DeviceFilter{Limit: store.MaxDevicePage})
	if err != nil {
		writeStoreError(w, err)
		return
	}
	links, err := s.d.Store.ListLinks(ctx, tenantID)
	if err != nil {
		writeStoreError(w, err)
		return
	}

	// Interface names and states, for edge labelling.
	//
	// Only the ports actually on a drawn edge are wanted, so collect those ids first
	// and keep nothing else. This used to call ListInterfaces once per device -- two
	// queries each -- and retain every port in the estate in order to label at most two
	// per link.
	wanted := make(map[int64]bool, len(links)*2)
	for _, l := range links {
		if l.AIfID != nil {
			wanted[*l.AIfID] = true
		}
		if l.BIfID != nil {
			wanted[*l.BIfID] = true
		}
	}

	ifNameByID := make(map[int64]string, len(wanted))
	ifUp := make(map[int64]bool, len(wanted))
	if len(wanted) > 0 {
		// Labels are cosmetic: if this fails the map still draws, with unlabelled
		// edges, rather than returning an error for the sake of a caption.
		if err := s.d.Store.EachInterface(ctx, tenantID, func(i model.Interface) error {
			if wanted[i.ID] {
				ifNameByID[i.ID] = i.Name
				ifUp[i.ID] = i.OperStatus == model.IfUp
			}
			return nil
		}); err != nil {
			s.d.Log.Warn("topology edge labels unavailable",
				"tenant", tenantID, "error", err)
		}
	}

	// Only unsuppressed alerts earn a badge on the map. Badging every victim would
	// paint the whole topology red during a single core failure and bury the one node
	// an engineer needs to walk to.
	alertCounts := map[int64]int{}
	if alerts, _, err := s.d.Store.ListAlerts(ctx, tenantID, store.AlertFilter{
		State: "open", Suppressed: boolPtr(false), Limit: 500,
	}); err == nil {
		for _, a := range alerts {
			alertCounts[a.DeviceID]++
		}
	}

	nodes := make([]topoNode, 0, len(devices))
	for _, d := range devices {
		n := topoNode{
			ID: d.ID, Hostname: d.Hostname, MgmtIP: d.MgmtIP.String(),
			Platform: d.Platform, Vendor: d.Vendor, Model: d.Model,
			Role: string(d.Role), Status: string(d.Status), SiteID: d.SiteID,
			OpenAlerts: alertCounts[d.ID],
		}
		if dep, err := s.d.Store.GetDependency(ctx, d.ID); err == nil {
			n.Depth = dep.Depth
			n.DownstreamCount = dep.DownstreamCount
			n.ParentID = dep.ParentDeviceID
			n.IsRoot = dep.ParentDeviceID == nil
		}
		nodes = append(nodes, n)
	}

	edges := make([]topoEdge, 0, len(links))
	for _, l := range links {
		e := topoEdge{
			ID: l.ID, Source: l.ADeviceID, Target: l.BDeviceID,
			Layer: string(l.Layer), DiscoveredBy: string(l.Source),
			Confidence: l.Confidence,
		}
		if l.AIfID != nil {
			e.SourceIf = ifNameByID[*l.AIfID]
			if up, ok := ifUp[*l.AIfID]; ok && !up {
				e.Degraded = true
			}
		}
		if l.BIfID != nil {
			e.TargetIf = ifNameByID[*l.BIfID]
			if up, ok := ifUp[*l.BIfID]; ok && !up {
				e.Degraded = true
			}
		}
		edges = append(edges, e)
	}

	roots, _ := s.d.Store.ListTopologyRoots(ctx, tenantID)
	writeJSON(w, http.StatusOK, map[string]any{
		"nodes":          nodes,
		"edges":          edges,
		"explicit_roots": roots,
		// device_total is the size of the estate, node_limit the most this endpoint
		// will draw, and truncated says plainly that the two differ. Suppression and
		// the dependency tree are unaffected by this cap; only the picture is.
		"device_total": deviceTotal,
		"node_limit":   store.MaxDevicePage,
		"truncated":    deviceTotal > len(devices),
	})
}

func (s *Server) handleRebuildTopology(w http.ResponseWriter, r *http.Request) {
	links, deps, err := s.d.Topology.Rebuild(r.Context(), tenantOf(r))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	_ = s.d.Store.Audit(r.Context(), store.AuditEntry{
		TenantID: tenantOf(r), Actor: actorOf(r), Action: model.AuditTopoRebuild,
		Detail: map[string]any{"links": links, "dependencies": deps}, SourceIP: clientIP(r),
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"links_resolved":        links,
		"dependencies_computed": deps,
	})
}

type setRootsRequest struct {
	DeviceIDs []int64 `json:"device_ids"`
}

func (s *Server) handleSetRoots(w http.ResponseWriter, r *http.Request) {
	var req setRootsRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "malformed request body")
		return
	}
	if err := s.d.Store.SetTopologyRoots(r.Context(), tenantOf(r), req.DeviceIDs); err != nil {
		writeStoreError(w, err)
		return
	}
	// Roots determine the whole dependency tree, so recompute immediately rather
	// than leaving suppression stale until the next discovery run.
	links, deps, err := s.d.Topology.Rebuild(r.Context(), tenantOf(r))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	_ = s.d.Store.Audit(r.Context(), store.AuditEntry{
		TenantID: tenantOf(r), Actor: actorOf(r), Action: model.AuditTopoSetRoots,
		Detail: map[string]any{"device_ids": req.DeviceIDs}, SourceIP: clientIP(r),
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"roots": req.DeviceIDs, "links_resolved": links, "dependencies_computed": deps,
	})
}

// ---------------------------------------------------------------------------
// Path trace
// ---------------------------------------------------------------------------

func (s *Server) handlePathTrace(w http.ResponseWriter, r *http.Request) {
	srcStr := r.URL.Query().Get("src")
	dstStr := r.URL.Query().Get("dst")
	if srcStr == "" || dstStr == "" {
		writeError(w, http.StatusBadRequest, "src and dst parameters are required")
		return
	}
	src, err := netip.ParseAddr(srcStr)
	if err != nil {
		writeError(w, http.StatusBadRequest, "src is not a valid IP address")
		return
	}
	dst, err := netip.ParseAddr(dstStr)
	if err != nil {
		writeError(w, http.StatusBadRequest, "dst is not a valid IP address")
		return
	}

	var startDevice int64
	if p := queryInt64Ptr(r, "start_device_id"); p != nil {
		startDevice = *p
	}

	res, err := s.d.Tracer.Trace(r.Context(), tenantOf(r), src, dst,
		r.URL.Query().Get("vrf"), startDevice)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// chiID renders the {id} path parameter for audit records.
func chiID(r *http.Request) string {
	id, err := pathInt64(r, "id")
	if err != nil {
		return ""
	}
	return strconv.FormatInt(id, 10)
}
