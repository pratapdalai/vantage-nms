package api

import (
	"errors"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/pratapdalai/vantage-nms/internal/model"
	"github.com/pratapdalai/vantage-nms/internal/store"
)

// eventView is the wire shape of an event.
//
// Spelled out rather than marshalling model.Event directly, for the reason the rule
// editor learned the hard way: a model struct marshals its Go types, and a client
// reading a field it cannot write back -- or writing one nothing reads -- is a defect
// that only shows up as data quietly going missing. Events are read-only over the
// API, so the risk here is smaller, but the shape is still stated once.
type eventView struct {
	ID           int64  `json:"id"`
	Time         string `json:"time"`
	ReceivedAt   string `json:"received_at"`
	ClockSkewSec int    `json:"clock_skew_sec"`

	Kind     string `json:"kind"`
	SourceIP string `json:"source_ip"`
	DeviceID *int64 `json:"device_id,omitempty"`
	Hostname string `json:"hostname,omitempty"`

	Facility     int    `json:"facility"`
	FacilityName string `json:"facility_name"`
	SeverityNum  int    `json:"severity_num"`
	SeverityWord string `json:"severity_word"`
	Severity     string `json:"severity"`

	AppName string `json:"app_name,omitempty"`
	ProcID  string `json:"proc_id,omitempty"`
	MsgID   string `json:"msg_id,omitempty"`

	Message   string `json:"message"`
	Summary   string `json:"summary"`
	Truncated bool   `json:"truncated,omitempty"`

	TrapOID  string         `json:"trap_oid,omitempty"`
	TrapName string         `json:"trap_name,omitempty"`
	Varbinds map[string]any `json:"varbinds,omitempty"`
}

func eventViewOf(e model.Event) eventView {
	return eventView{
		ID:           e.ID,
		Time:         e.Time.UTC().Format(time.RFC3339Nano),
		ReceivedAt:   e.ReceivedAt.UTC().Format(time.RFC3339Nano),
		ClockSkewSec: e.ClockSkewSec,
		Kind:         string(e.Kind),
		SourceIP:     e.SourceIP.String(),
		DeviceID:     e.DeviceID,
		Hostname:     e.Hostname,
		Facility:     e.Facility,
		FacilityName: model.SyslogFacilityName(e.Facility),
		SeverityNum:  e.SeverityNum,
		SeverityWord: model.SyslogSeverityName(e.SeverityNum),
		Severity:     string(e.Severity),
		AppName:      e.AppName,
		ProcID:       e.ProcID,
		MsgID:        e.MsgID,
		Message:      e.Message,
		Summary:      e.EventSummary(),
		Truncated:    e.Truncated,
		TrapOID:      e.TrapOID,
		TrapName:     e.TrapName,
		Varbinds:     e.Varbinds,
	}
}

// handleListEvents serves the event stream.
func (s *Server) handleListEvents(w http.ResponseWriter, r *http.Request) {
	f := model.EventFilter{
		Search:  strings.TrimSpace(r.URL.Query().Get("q")),
		TrapOID: strings.TrimSpace(r.URL.Query().Get("trap_oid")),
		Limit:   queryInt(r, "limit", 100),
		Offset:  queryInt(r, "offset", 0),
	}

	window := queryDuration(r, "window", 24*time.Hour)
	if window <= 0 {
		window = 24 * time.Hour
	}
	// A hard ceiling on the window, not because a longer one is wrong, but because
	// the table is partitioned by day: a year-long window is a 365-partition scan,
	// and a client that sends one by accident should get a bounded answer rather
	// than taking the database with it.
	if window > 90*24*time.Hour {
		window = 90 * 24 * time.Hour
	}
	f.Since = time.Now().Add(-window)

	if v := strings.TrimSpace(r.URL.Query().Get("device_id")); v != "" {
		if id, err := strconv.ParseInt(v, 10, 64); err == nil {
			f.DeviceIDs = []int64{id}
		}
	}
	for _, k := range splitCSV(r.URL.Query().Get("kind")) {
		if kind := model.EventKind(k); kind.Valid() {
			f.Kinds = append(f.Kinds, kind)
		}
	}
	for _, v := range splitCSV(r.URL.Query().Get("facility")) {
		if n, err := strconv.Atoi(v); err == nil && n >= -1 && n <= 23 {
			f.Facilities = append(f.Facilities, n)
		}
	}
	if v := strings.TrimSpace(r.URL.Query().Get("min_severity")); v != "" {
		// Accepts either the number or the keyword. The keyword is what an operator
		// thinks in, and the number is what an integration sends.
		n, ok := parseSyslogSeverity(v)
		if !ok {
			writeError(w, http.StatusBadRequest, "min_severity must be 0-7 or a syslog keyword such as 'error'")
			return
		}
		f.MinSeverityNum = &n
	}
	if v := strings.TrimSpace(r.URL.Query().Get("source_ip")); v != "" {
		ip, err := netip.ParseAddr(v)
		if err != nil {
			writeError(w, http.StatusBadRequest, "source_ip must be an IP address")
			return
		}
		f.SourceIP = &ip
	}
	if r.URL.Query().Get("unresolved") == "true" {
		f.Unresolved = true
	}

	events, total, err := s.d.Store.ListEvents(r.Context(), tenantOf(r), f)
	if err != nil {
		writeStoreError(w, err)
		return
	}

	views := make([]eventView, 0, len(events))
	for _, e := range events {
		views = append(views, eventViewOf(e))
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"events": views,
		"total":  total,
		"limit":  f.Limit,
		"offset": f.Offset,
	})
}

// parseSyslogSeverity accepts "3" or "error".
func parseSyslogSeverity(v string) (int, bool) {
	if n, err := strconv.Atoi(v); err == nil {
		if n < 0 || n > 7 {
			return 0, false
		}
		return n, true
	}
	for n := 0; n <= 7; n++ {
		if strings.EqualFold(v, model.SyslogSeverityName(n)) {
			return n, true
		}
	}
	// Two spellings the RFC does not use but operators do.
	switch strings.ToLower(v) {
	case "err":
		return model.SyslogError, true
	case "warn":
		return model.SyslogWarning, true
	case "emerg":
		return model.SyslogEmergency, true
	}
	return 0, false
}

func splitCSV(v string) []string {
	var out []string
	for _, part := range strings.Split(v, ",") {
		if p := strings.TrimSpace(part); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// handleEventHistogram serves the event volume chart.
func (s *Server) handleEventHistogram(w http.ResponseWriter, r *http.Request) {
	window := queryDuration(r, "window", 24*time.Hour)
	if window <= 0 || window > 30*24*time.Hour {
		window = 24 * time.Hour
	}
	bucket := queryDuration(r, "bucket", 0)
	if bucket <= 0 {
		// Aim for roughly sixty buckets whatever the window, so the chart has a
		// usable resolution without the client having to know the arithmetic.
		bucket = window / 60
	}
	if bucket < time.Minute {
		bucket = time.Minute
	}

	buckets, err := s.d.Store.EventHistogram(r.Context(), tenantOf(r),
		time.Now().Add(-window), bucket)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"buckets":    buckets,
		"bucket_sec": int(bucket / time.Second),
		"window_sec": int(window / time.Second),
	})
}

// eventSourceView is the wire shape of a sender.
type eventSourceView struct {
	SourceIP        string `json:"source_ip"`
	State           string `json:"state"`
	DeviceID        *int64 `json:"device_id,omitempty"`
	Hostname        string `json:"hostname,omitempty"`
	ClaimedHostname string `json:"claimed_hostname,omitempty"`
	FirstSeen       string `json:"first_seen"`
	LastSeen        string `json:"last_seen"`
	EventCount      int64  `json:"event_count"`
	DroppedCount    int64  `json:"dropped_count"`
}

// handleListEventSources serves the sender list, including the review queue.
func (s *Server) handleListEventSources(w http.ResponseWriter, r *http.Request) {
	state := model.EventSourceState(strings.TrimSpace(r.URL.Query().Get("state")))
	switch state {
	case "", model.SourceResolved, model.SourceUnknown, model.SourceIgnored:
	default:
		writeError(w, http.StatusBadRequest, "state must be resolved, unknown or ignored")
		return
	}

	sources, err := s.d.Store.ListEventSources(r.Context(), tenantOf(r), state,
		queryInt(r, "limit", 200))
	if err != nil {
		writeStoreError(w, err)
		return
	}

	views := make([]eventSourceView, 0, len(sources))
	for _, src := range sources {
		views = append(views, eventSourceView{
			SourceIP:        src.SourceIP.String(),
			State:           string(src.State),
			DeviceID:        src.DeviceID,
			Hostname:        src.Hostname,
			ClaimedHostname: src.ClaimedHostname,
			FirstSeen:       src.FirstSeen.UTC().Format(time.RFC3339),
			LastSeen:        src.LastSeen.UTC().Format(time.RFC3339),
			EventCount:      src.EventCount,
			DroppedCount:    src.DroppedCount,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"sources": views})
}

// sourceDecision is the request to adopt or ignore a sender.
type sourceDecision struct {
	SourceIP string `json:"source_ip"`
	State    string `json:"state"`
	DeviceID *int64 `json:"device_id,omitempty"`
}

// handleDecideEventSource records an operator's decision about an unknown sender.
//
// Adopting a sender onto a device does not retrospectively re-attribute the events
// already stored against that address. Those arrived before anyone knew whose they
// were, and rewriting them would make the record claim the product knew something it
// did not -- which is the same reason an ended maintenance window cannot be edited.
func (s *Server) handleDecideEventSource(w http.ResponseWriter, r *http.Request) {
	var req sourceDecision
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	ip, err := netip.ParseAddr(strings.TrimSpace(req.SourceIP))
	if err != nil {
		writeError(w, http.StatusBadRequest, "source_ip must be an IP address")
		return
	}

	state := model.EventSourceState(strings.TrimSpace(req.State))
	switch state {
	case model.SourceResolved:
		if req.DeviceID == nil || *req.DeviceID <= 0 {
			writeError(w, http.StatusBadRequest, "adopting a source requires the device_id it belongs to")
			return
		}
		// Verify the device exists and belongs to this tenant before pointing a
		// sender at it: a dangling device_id would make every future event from this
		// address resolve to nothing, which looks identical to the sender going away.
		if _, err := s.d.Store.GetDevice(r.Context(), tenantOf(r), *req.DeviceID); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				writeError(w, http.StatusBadRequest, "no such device")
				return
			}
			writeStoreError(w, err)
			return
		}
	case model.SourceIgnored:
		// Ignoring discards future events from the address. It is reversible, and
		// the dropped count keeps accruing so the decision stays visible.
		req.DeviceID = nil
	case model.SourceUnknown:
		// Putting a source back in the review queue, which is how an operator undoes
		// an ignore.
		req.DeviceID = nil
	default:
		writeError(w, http.StatusBadRequest, "state must be resolved, ignored or unknown")
		return
	}

	if err := s.d.Store.SetEventSourceState(r.Context(), tenantOf(r), ip, state, req.DeviceID); err != nil {
		writeStoreError(w, err)
		return
	}

	_ = s.d.Store.Audit(r.Context(), store.AuditEntry{
		TenantID: tenantOf(r), Actor: actorOf(r), Action: model.AuditEventSourceDecide,
		ObjectKind: "event_source", ObjectID: ip.String(),
		Detail: map[string]any{
			"state":     string(state),
			"device_id": req.DeviceID,
		},
		SourceIP: clientIP(r),
	})
	writeJSON(w, http.StatusOK, map[string]any{"source_ip": ip.String(), "state": string(state)})
}

// handleIngestHealth reports what the listeners have done, including what they refused.
//
// This endpoint exists because a UDP listener's failures are otherwise invisible:
// there is no sender to return an error to, and a discarded datagram leaves no trace.
// An operator asking "are we receiving syslog" needs to be able to distinguish three
// states that all look like an empty event list -- nothing is being sent, the
// listener is not running, and everything being sent is refused.
// handleTrapCatalog publishes the notifications this build can name, so the rule
// editor can offer "linkDown" instead of asking for an OID from memory.
//
// The syslog facility and severity vocabularies ride along, for the same reason: the
// syslog severity scale runs backwards, and an editor that shows a bare number invites
// somebody to type 3 meaning "third worst" when 3 means error.
func (s *Server) handleTrapCatalog(w http.ResponseWriter, r *http.Request) {
	sevs := make([]map[string]any, 0, 8)
	for n := 0; n <= 7; n++ {
		sevs = append(sevs, map[string]any{
			"num": n, "name": model.SyslogSeverityName(n),
		})
	}
	facs := make([]map[string]any, 0, 24)
	for n := 0; n <= 23; n++ {
		facs = append(facs, map[string]any{
			"num": n, "name": model.SyslogFacilityName(n),
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"traps":      model.TrapCatalog(),
		"severities": sevs,
		"facilities": facs,
		// Said here so no client has to rediscover it. The scale is inverted, which is
		// the single most common way an event rule ends up meaning the opposite of
		// what was intended.
		"severity_note": "The syslog scale runs backwards: 0 is emergency and 7 is debug. " +
			"A rule matches at or WORSE than the severity chosen.",
	})
}

func (s *Server) handleIngestHealth(w http.ResponseWriter, r *http.Request) {
	stats, err := s.d.Store.ListenerHealth(r.Context(), tenantOf(r))
	if err != nil {
		writeStoreError(w, err)
		return
	}

	servers := s.servers(r)
	out := map[string]any{
		"listeners": stats,
		"enabled":   servers.do(model.WorkSyslog, model.WorkTrap),
	}
	var all Queue
	used := 0
	servers.status(func(_ string, st serverStatus) {
		if q := st.Events; q != nil && q.Capacity > 0 {
			all.Depth, all.Capacity = all.Depth+q.Depth, all.Capacity+q.Capacity
			used = max(used, q.Depth*100/q.Capacity)
		}
	})
	if all.Capacity > 0 {
		out["queue_depth"] = all.Depth
		out["queue_capacity"] = all.Capacity
		// The leading indicator: a queue that is persistently non-empty means the
		// writer is losing a race with the listeners, and the next thing to happen
		// is dropped events. Of several servers the worst one, because room in the
		// queue of another is of no use to it.
		out["queue_used_pct"] = used
	}
	writeJSON(w, http.StatusOK, out)
}
