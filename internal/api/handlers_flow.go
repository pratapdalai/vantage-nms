package api

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/pratapdalai/vantage-nms/internal/model"
	"github.com/pratapdalai/vantage-nms/internal/store"
)

type flowExporterView struct {
	SourceIP         string `json:"source_ip"`
	State            string `json:"state"`
	DeviceID         *int64 `json:"device_id,omitempty"`
	Hostname         string `json:"hostname,omitempty"`
	Decided          bool   `json:"decided"`
	Format           string `json:"format,omitempty"`
	AgentIP          string `json:"agent_ip,omitempty"`
	Sampling         int64  `json:"sampling"`
	SamplingOverride int64  `json:"sampling_override"`
	ClockSkewSec     int64  `json:"clock_skew_sec"`
	Held             int64  `json:"held"`
	FirstSeen        string `json:"first_seen"`
	LastSeen         string `json:"last_seen"`
	Silent           bool   `json:"silent"`

	model.FlowCounts
	LostPct float64 `json:"lost_pct"`
	// Notes are what somebody should know before believing the figures.
	Notes []flowNote `json:"notes"`
}

type flowNote struct {
	Text string `json:"text"`
	// Attention is a note that somebody can and should do something about.
	Attention bool `json:"attention"`
}

// flowSilentAfter is longer than any exporter with traffic to report takes between two
// datagrams.
const flowSilentAfter = 15 * time.Minute

// writeFlowError adds the one failure that whoever asked can do something about.
func writeFlowError(w http.ResponseWriter, err error) {
	if errors.Is(err, store.ErrFlowBusy) {
		writeError(w, http.StatusServiceUnavailable, store.ErrFlowBusy.Error()+": try again in a moment, or choose a shorter time")
		return
	}
	if errors.Is(err, context.DeadlineExceeded) {
		writeError(w, http.StatusServiceUnavailable, "that is too much traffic to go through at once: "+
			"choose a shorter time, or a device")
		return
	}
	writeStoreError(w, err)
}

// flowNotes says in words what is wrong with what an exporter sends.
func flowNotes(e model.FlowExporter, silent bool) []flowNote {
	notes := []flowNote{}
	add := func(format string, a ...any) { notes = append(notes, flowNote{fmt.Sprintf(format, a...), true}) }
	mention := func(format string, a ...any) { notes = append(notes, flowNote{fmt.Sprintf(format, a...), false}) }
	switch e.State {
	case model.SourceUnknown:
		add("No device in inventory has this address, or more than one has, so what it sends is not stored.")
	case model.SourceIgnored:
		mention("Ignored: what it sends is counted and thrown away.")
	case model.SourceResolved:
		if silent {
			add("Nothing has arrived for a while.")
		}
		if e.Unscaled > 0 && e.SamplingOverride > 0 {
			mention("%d records from before the rate was set have figures that are too small.", e.Unscaled)
		} else if e.Unscaled > 0 && e.Sampling > 1 {
			mention("%d records arrived before it had said that it samples. Their figures are too small.", e.Unscaled)
		} else if e.Unscaled > 0 {
			add("%d records name a sampler that the device has not described. Their figures are too small. "+
				"Have it export its sampler table, or set the rate here.", e.Unscaled)
		} else if e.Sampling == 0 && e.SamplingOverride == 0 && e.Records > 0 {
			mention("It does not say whether it samples. If it does, set the rate here, or its figures are too small.")
		}
		if e.Held > 0 {
			mention("%d sets of records wait for a description the device has yet to send. That is normal for some "+
				"minutes after this server or the export has started.", e.Held)
		}
		if e.Undescribed > 0 {
			add("%d sets of records were given up on, because the device never described them.", e.Undescribed)
		}
		if p := e.LostPct(); p >= 0.1 {
			add("%.1f%% of what it numbered did not arrive.", p)
		}
		if n := e.Limited + e.Dropped; n > 0 {
			add("%d datagrams were lost here: they arrived faster than they could be read, or could not be stored.", n)
		}
		if e.Malformed > 0 {
			add("%d datagrams were damaged or in another format.", e.Malformed)
		}
		if e.ClockSkewSec > 60 || e.ClockSkewSec < -60 {
			add("Its clock is %s off. Flow data does not depend on it; its log messages do.",
				model.ShortDuration(time.Duration(max(e.ClockSkewSec, -e.ClockSkewSec))*time.Second))
		}
	}
	return notes
}

// handleFlowStatus reports what sends flow data here and what becomes of it.
func (s *Server) handleFlowStatus(w http.ResponseWriter, r *http.Request) {
	window := min(queryDuration(r, "window", 24*time.Hour), 30*24*time.Hour)
	now := time.Now()
	exporters, err := s.d.Store.ListFlowExporters(r.Context(), tenantOf(r), now.Add(-window))
	if err != nil {
		writeStoreError(w, err)
		return
	}
	views := make([]flowExporterView, 0, len(exporters))
	for _, e := range exporters {
		v := flowExporterView{
			SourceIP: e.SourceIP.String(), State: string(e.State), DeviceID: e.DeviceID, Hostname: e.Hostname,
			Decided: e.Decided, Format: e.Format, Sampling: e.Sampling, SamplingOverride: e.SamplingOverride,
			ClockSkewSec: e.ClockSkewSec, Held: e.Held,
			FirstSeen: e.FirstSeen.UTC().Format(time.RFC3339), LastSeen: e.LastSeen.UTC().Format(time.RFC3339),
			Silent: now.Sub(e.LastSeen) > flowSilentAfter, FlowCounts: e.FlowCounts,
			LostPct: math.Round(e.LostPct()*100) / 100,
		}
		if e.AgentIP.IsValid() {
			v.AgentIP = e.AgentIP.String()
		}
		v.Notes = flowNotes(e, v.Silent)
		views = append(views, v)
	}
	minutesFrom, err := s.d.Store.FlowMinutesFrom(r.Context(), tenantOf(r))
	if err != nil {
		writeStoreError(w, err)
		return
	}
	servers := s.servers(r)
	out := map[string]any{
		"enabled": servers.do(model.WorkFlow), "exporters": views, "dimensions": model.FlowDimensions,
		"minute_days": s.d.FlowDays, "hour_days": s.d.FlowHourDays, "window_sec": int(window / time.Second),
	}
	if !minutesFrom.IsZero() {
		// Before that there is traffic that is only known by the hour.
		out["minutes_from"] = minutesFrom.Format(time.RFC3339)
	}
	var all *Queue
	servers.status(func(name string, st serverStatus) {
		q := st.Flow
		if q == nil {
			return
		}
		if all == nil {
			all = &Queue{Listening: []string{}}
		}
		all.Depth, all.Capacity = all.Depth+q.Depth, all.Capacity+q.Capacity
		for _, a := range q.Listening {
			if servers.others {
				a = name + " " + a
			}
			all.Listening = append(all.Listening, a)
		}
	})
	if all != nil {
		out["listening"], out["queue_depth"], out["queue_capacity"] = all.Listening, all.Depth, all.Capacity
	}
	writeJSON(w, http.StatusOK, out)
}

// flowFilter reads what a request selects. It refuses what it does not understand: a
// filter that is left out by mistake answers another question, with a straight face.
func flowFilter(r *http.Request, now time.Time) (model.FlowFilter, error) {
	q := r.URL.Query()
	f := model.FlowFilter{To: now}
	window := time.Hour
	if v := q.Get("window"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d < time.Minute || d > 366*24*time.Hour {
			return f, errors.New("window must be a duration from 1m to a year, such as 6h")
		}
		window = d
	}
	if v := q.Get("to"); v != "" {
		at, err := time.Parse(time.RFC3339, v)
		if err != nil {
			return f, errors.New("to must be a time such as 2026-01-31T14:00:00Z")
		}
		f.To = at
	}
	f.From = f.To.Add(-window)
	if v := q.Get("from"); v != "" {
		at, err := time.Parse(time.RFC3339, v)
		if err != nil {
			return f, errors.New("from must be a time such as 2026-01-31T14:00:00Z")
		}
		f.From = at
	}
	if span := f.To.Sub(f.From); span <= 0 || span > 366*24*time.Hour {
		return f, errors.New("from must be before to, by a year at most")
	}

	number := func(name string, lo, hi int64) (*int64, error) {
		v := strings.TrimSpace(q.Get(name))
		if v == "" {
			return nil, nil
		}
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < lo || n > hi {
			return nil, fmt.Errorf("%s must be a number from %d to %d", name, lo, hi)
		}
		return &n, nil
	}
	var err error
	if f.DeviceID, err = number("device_id", 1, math.MaxInt64); err != nil {
		return f, err
	}
	if f.IfIndex, err = number("if_index", 0, math.MaxUint32); err != nil {
		return f, err
	}
	if f.IfIndex != nil && f.DeviceID == nil {
		return f, errors.New("if_index needs the device_id it belongs to")
	}
	switch f.Side = q.Get("side"); f.Side {
	case "", "in", "out":
	default:
		return f, errors.New("side must be in or out")
	}
	port, err := number("port", 0, 65535)
	if err != nil {
		return f, err
	}
	proto, err := number("proto", 0, 255)
	if err != nil {
		return f, err
	}
	if port != nil {
		n := int(*port)
		f.Port = &n
	}
	if proto != nil {
		n := int(*proto)
		f.Proto = &n
	}
	for name, dst := range map[string]**netip.Prefix{"src": &f.Src, "dst": &f.Dst, "host": &f.Host} {
		v := strings.TrimSpace(q.Get(name))
		if v == "" {
			continue
		}
		p, err := parseNetwork(v)
		if err != nil {
			return f, fmt.Errorf("%s must be an address or a network such as 10.1.0.0/16", name)
		}
		*dst = &p
	}
	return f, nil
}

func parseNetwork(v string) (netip.Prefix, error) {
	if strings.Contains(v, "/") {
		p, err := netip.ParsePrefix(v)
		return p.Masked(), err
	}
	a, err := netip.ParseAddr(v)
	if err != nil || a.Zone() != "" {
		return netip.Prefix{}, errors.New("not an address")
	}
	return netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen()), nil
}

type flowLine struct {
	Key   string `json:"key"`
	Label string `json:"label"`
	Note  string `json:"note,omitempty"`

	// What to filter by to look at only this.
	Filter map[string]string `json:"filter,omitempty"`

	Bytes   int64   `json:"bytes"`
	Packets int64   `json:"packets"`
	Flows   int64   `json:"flows"`
	Bps     float64 `json:"bps"`
	Pct     float64 `json:"pct"`

	// Bits a second, one for each of the answer's times.
	Series []float64 `json:"series"`
}

// handleFlowBreakdown answers what traffic there was, by one of the dimensions.
func (s *Server) handleFlowBreakdown(w http.ResponseWriter, r *http.Request) {
	now := time.Now()
	f, err := flowFilter(r, now)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	by := model.FlowDimension(r.URL.Query().Get("by"))
	if by == "" {
		by = model.FlowByApplication
	}
	info, ok := by.Info()
	if !ok {
		writeError(w, http.StatusBadRequest, "by must be one of the dimensions that /flow/status lists")
		return
	}
	if info.NeedsDevice && f.DeviceID == nil {
		writeError(w, http.StatusBadRequest, "choose a device to break its traffic down by interface; /flow/interfaces lists the busiest of all devices")
		return
	}
	limit := min(max(queryInt(r, "limit", 10), 1), 100)
	points := min(max(queryInt(r, "points", 120), 1), 500)

	detail, err := s.d.Store.FlowMinutesFrom(r.Context(), tenantOf(r))
	if err != nil {
		writeStoreError(w, err)
		return
	}
	ans, err := s.d.Store.FlowBreakdown(r.Context(), tenantOf(r), f, by, limit, points, detail)
	if err != nil {
		writeFlowError(w, err)
		return
	}

	labels, err := s.flowLabels(r, by, ans.Top)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	n := int((ans.To.Sub(ans.From) + ans.Step - 1) / ans.Step)
	times := make([]string, n)
	// The last interval can be shorter than the others, and the one going on is.
	seconds := make([]float64, n)
	for i := range times {
		at := ans.From.Add(time.Duration(i) * ans.Step)
		times[i] = at.Format(time.RFC3339)
		end := at.Add(ans.Step)
		for _, limit := range []time.Time{ans.To, now} {
			if limit.Before(end) {
				end = limit
			}
		}
		seconds[i] = max(end.Sub(at).Seconds(), 1)
	}
	series := map[string][]float64{"": make([]float64, n)}
	for _, t := range ans.Top {
		series[t.Key] = make([]float64, n)
	}
	for _, p := range ans.Points {
		i := int(p.Time.Sub(ans.From) / ans.Step)
		if line := series[p.Key]; line != nil && i >= 0 && i < n {
			line[i] = math.Round(float64(p.Bytes) * 8 / seconds[i])
		}
	}
	end := ans.To
	if now.Before(end) {
		end = now
	}
	span := max(end.Sub(ans.From).Seconds(), 1)
	line := func(t store.FlowTop, label string) flowLine {
		l := flowLine{Key: t.Key, Label: label, Bytes: t.Bytes, Packets: t.Packets, Flows: t.Flows, Bps: float64(t.Bytes) * 8 / span}
		if ans.Total.Bytes > 0 {
			l.Pct = float64(t.Bytes) * 100 / float64(ans.Total.Bytes)
		}
		return l
	}
	top := make([]flowLine, 0, len(ans.Top))
	for i, t := range ans.Top {
		l := line(t, labels[i].label)
		l.Note, l.Filter, l.Series = labels[i].note, labels[i].filter, series[t.Key]
		top = append(top, l)
	}
	total := line(ans.Total, "All traffic")
	total.Series = series[""]
	notes := []string{}
	if f.DeviceID == nil {
		all, sampling, err := s.d.Store.CountFlowExporters(r.Context(), tenantOf(r), ans.From)
		if err != nil {
			writeStoreError(w, err)
			return
		}
		if sampling > 0 && all > 1 {
			notes = append(notes, fmt.Sprintf("%d of %d devices look at only some of their packets. A short conversation that "+
				"crosses several devices can be caught by different ones at different times, and is then counted more than "+
				"once here. Figures for one device or interface do not have this problem.", sampling, all))
		}
	}
	resolution := "minute"
	if ans.Hourly {
		resolution = "hour"
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"by": by, "from": ans.From.Format(time.RFC3339), "to": ans.To.Format(time.RFC3339),
		"step_sec": int(ans.Step / time.Second), "resolution": resolution, "times": times,
		"total": total, "top": top, "not_kept_apart": line(ans.Folded, "Too small to keep apart"),
		// Not in the total, and the most that could be missing from it.
		"unplaced": map[string]int64{"bytes": ans.Unplaced.Bytes, "packets": ans.Unplaced.Packets},
		"notes":    notes,
	})
}

type flowLabel struct {
	label, note string
	filter      map[string]string
}

// flowLabels turns the keys of a breakdown into words.
func (s *Server) flowLabels(r *http.Request, by model.FlowDimension, top []store.FlowTop) ([]flowLabel, error) {
	parts := make([][]string, len(top))
	var (
		addrs   []netip.Addr
		devices []int64
	)
	for i, t := range top {
		parts[i] = strings.Split(t.Key, "|")
		switch by {
		case model.FlowBySource, model.FlowByDestination, model.FlowByHost:
			addrs = appendAddr(addrs, parts[i][0])
		case model.FlowByConversation:
			addrs = appendAddr(appendAddr(addrs, parts[i][0]), parts[i][1])
		case model.FlowByDevice, model.FlowByInInterface, model.FlowByOutInterface:
			id, _ := strconv.ParseInt(parts[i][0], 10, 64)
			devices = append(devices, id)
		}
	}
	hosts, err := s.d.Store.NameAddresses(r.Context(), tenantOf(r), addrs)
	if err != nil {
		return nil, err
	}
	names, err := s.d.Store.NameFlowDevices(r.Context(), tenantOf(r), devices)
	if err != nil {
		return nil, err
	}
	hostOf := func(v string) string {
		a, _ := netip.ParseAddr(v)
		return hosts[a]
	}
	num := func(v string) int64 {
		n, _ := strconv.ParseInt(v, 10, 64)
		return n
	}
	app := func(proto, port string) string { return model.AppName(uint8(num(proto)), uint16(num(port))) }

	out := make([]flowLabel, len(top))
	for i, p := range parts {
		l := &out[i]
		l.label = p[0]
		switch by {
		case model.FlowBySource:
			l.note, l.filter = hostOf(p[0]), map[string]string{"src": p[0]}
		case model.FlowByDestination:
			l.note, l.filter = hostOf(p[0]), map[string]string{"dst": p[0]}
		case model.FlowByHost:
			l.note, l.filter = hostOf(p[0]), map[string]string{"host": p[0]}
		case model.FlowByConversation:
			l.label = p[0] + " → " + p[1]
			l.note = app(p[2], p[3])
			l.filter = map[string]string{"src": p[0], "dst": p[1], "proto": p[2], "port": p[3]}
		case model.FlowByApplication:
			l.label = app(p[0], p[1])
			l.filter = map[string]string{"proto": p[0], "port": p[1]}
			if model.AppIsNamed(uint8(num(p[0])), uint16(num(p[1]))) {
				l.note = model.ProtocolName(uint8(num(p[0]))) + " " + p[1]
			}
		case model.FlowByProtocol:
			l.label, l.filter = model.ProtocolName(uint8(num(p[0]))), map[string]string{"proto": p[0]}
		case model.FlowByDSCP:
			l.label = model.DSCPName(uint8(num(p[0])))
		case model.FlowByDevice, model.FlowByInInterface, model.FlowByOutInterface:
			id := num(p[0])
			host := names.Devices[id]
			if host == "" {
				host = "device " + p[0] + ", since removed"
			}
			l.label, l.filter = host, map[string]string{"device_id": p[0]}
			if by == model.FlowByDevice {
				break
			}
			l.filter["if_index"], l.filter["side"] = p[1], "in"
			if by == model.FlowByOutInterface {
				l.filter["side"] = "out"
			}
			switch name := names.Interfaces[[2]int64{id, num(p[1])}]; {
			case num(p[1]) == 0:
				l.label += ", interface not stated"
			case name != "":
				l.label += " " + name
			default:
				l.label += " interface " + p[1]
			}
		case model.FlowBySourceAS, model.FlowByDestAS:
			l.label = "AS " + p[0]
			if p[0] == "0" {
				l.label = "Not known to the exporter"
			}
		}
	}
	return out, nil
}

func appendAddr(to []netip.Addr, v string) []netip.Addr {
	if a, err := netip.ParseAddr(v); err == nil && !slices.Contains(to, a) {
		return append(to, a)
	}
	return to
}

type flowRecordView struct {
	First    string `json:"first"`
	Last     string `json:"last"`
	DeviceID int64  `json:"device_id"`
	Device   string `json:"device"`
	InIf     uint32 `json:"in_if"`
	InName   string `json:"in_name,omitempty"`
	OutIf    uint32 `json:"out_if"`
	OutName  string `json:"out_name,omitempty"`
	Observed string `json:"observed"`

	Src     string `json:"src"`
	Dst     string `json:"dst"`
	SrcPort uint16 `json:"src_port"`
	DstPort uint16 `json:"dst_port"`
	Proto   string `json:"proto"`
	App     string `json:"app"`
	DSCP    string `json:"dscp"`
	Flags   string `json:"tcp_flags,omitempty"`

	Bytes   int64 `json:"bytes"`
	Packets int64 `json:"packets"`
	Flows   int64 `json:"flows"`
}

func tcpFlags(f uint8) string {
	var on []string
	for i, n := range []string{"FIN", "SYN", "RST", "PSH", "ACK", "URG", "ECE", "CWR"} {
		if f&(1<<i) != 0 {
			on = append(on, n)
		}
	}
	return strings.Join(on, " ")
}

// handleFlowRecords lists the conversations themselves.
func (s *Server) handleFlowRecords(w http.ResponseWriter, r *http.Request) {
	f, err := flowFilter(r, time.Now())
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if f.To.Sub(f.From) > 24*time.Hour {
		writeError(w, http.StatusBadRequest, "conversations can be listed for a day at a time")
		return
	}
	limit := min(max(queryInt(r, "limit", 100), 1), 1000)
	// One more than asked for tells whether there are any more.
	rows, err := s.d.Store.ListFlowRecords(r.Context(), tenantOf(r), f, limit+1)
	if err != nil {
		writeFlowError(w, err)
		return
	}
	more := len(rows) > limit
	rows = rows[:min(len(rows), limit)]
	var ids []int64
	for _, row := range rows {
		if !slices.Contains(ids, row.DeviceID) {
			ids = append(ids, row.DeviceID)
		}
	}
	names, err := s.d.Store.NameFlowDevices(r.Context(), tenantOf(r), ids)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	views := make([]flowRecordView, 0, len(rows))
	for _, row := range rows {
		v := flowRecordView{
			First: row.Time.UTC().Format(time.RFC3339), Last: row.LastTime.UTC().Format(time.RFC3339),
			DeviceID: row.DeviceID, Device: names.Devices[row.DeviceID],
			InIf: row.InIf, InName: names.Interfaces[[2]int64{row.DeviceID, int64(row.InIf)}],
			OutIf: row.OutIf, OutName: names.Interfaces[[2]int64{row.DeviceID, int64(row.OutIf)}],
			Observed: "coming in",
			Src:      row.Src.String(), Dst: row.Dst.String(), SrcPort: row.SrcPort, DstPort: row.DstPort,
			Proto: model.ProtocolName(row.Proto), App: model.AppName(row.Proto, row.AppPort),
			DSCP: model.DSCPName(row.TOS >> 2), Bytes: row.Bytes, Packets: row.Packets, Flows: row.Flows,
		}
		if row.Egress {
			v.Observed = "going out"
		}
		if row.Proto == 6 {
			v.Flags = tcpFlags(row.TCPFlags)
		}
		views = append(views, v)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"from": f.From.UTC().Format(time.RFC3339), "to": f.To.UTC().Format(time.RFC3339), "records": views, "more": more,
	})
}

type flowInterfaceView struct {
	store.FlowInterface
	// How much of what the interface counted the flow data accounts for, in per cent. Nil
	// where it was not polled, or carried next to nothing.
	InExplainedPct  *float64 `json:"in_explained_pct"`
	OutExplainedPct *float64 `json:"out_explained_pct"`
}

// explained compares the two, where there is enough to compare. On an idle link a few
// routing messages are half the traffic, and the percentage means nothing.
func explained(flow float64, counted *float64) *float64 {
	if counted == nil || *counted < 10000 {
		return nil
	}
	p := math.Round(flow*1000 / *counted) / 10
	return &p
}

// handleFlowInterfaces lists interfaces, and checks the flow data against their counters.
func (s *Server) handleFlowInterfaces(w http.ResponseWriter, r *http.Request) {
	now := time.Now()
	f, err := flowFilter(r, now)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if f.To.Sub(f.From) > 24*time.Hour {
		writeError(w, http.StatusBadRequest, "interfaces can be compared for a day at a time")
		return
	}
	if f.ByAddress() || f.IfIndex != nil || f.Port != nil || f.Proto != nil || f.Side != "" {
		writeError(w, http.StatusBadRequest, "counters count everything, so interfaces can only be compared by device_id and time")
		return
	}
	ifs, err := s.d.Store.FlowInterfaces(r.Context(), tenantOf(r), f, min(max(queryInt(r, "limit", 50), 1), 500))
	if err != nil {
		writeFlowError(w, err)
		return
	}
	views := make([]flowInterfaceView, 0, len(ifs.Seen))
	for _, i := range ifs.Seen {
		views = append(views, flowInterfaceView{i, explained(i.InBps, i.InCountedBps), explained(i.OutBps, i.OutCountedBps)})
	}
	unseen := ifs.Unseen
	if unseen == nil {
		unseen = []store.FlowInterface{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"from": ifs.From.Format(time.RFC3339), "to": ifs.To.Format(time.RFC3339), "interfaces": views, "unseen": unseen,
	})
}

type flowDecision struct {
	SourceIP string `json:"source_ip"`
	// State is resolved with a DeviceID, ignored, unknown to undo either, or empty to change
	// only the sampling rate.
	State    string `json:"state"`
	DeviceID *int64 `json:"device_id"`
	// Sampling is one packet in how many the device looks at, 0 to believe the device.
	Sampling *int64 `json:"sampling"`
}

// handleDecideFlowExporter records whose an address is, or that it is to be ignored, or the
// rate its figures are to be multiplied by. None of it changes what is stored already.
func (s *Server) handleDecideFlowExporter(w http.ResponseWriter, r *http.Request) {
	var req flowDecision
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	ip, err := netip.ParseAddr(strings.TrimSpace(req.SourceIP))
	if err != nil {
		writeError(w, http.StatusBadRequest, "source_ip must be an IP address")
		return
	}
	if req.Sampling != nil && (*req.Sampling < 0 || *req.Sampling > 1<<24) {
		writeError(w, http.StatusBadRequest, "sampling is one packet in how many: from 1 to 16777216, or 0 to use what the device says")
		return
	}
	state := model.EventSourceState(req.State)
	switch state {
	case model.SourceResolved:
		if req.DeviceID == nil {
			writeError(w, http.StatusBadRequest, "device_id is required")
			return
		}
		if _, err := s.d.Store.GetDevice(r.Context(), tenantOf(r), *req.DeviceID); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				writeError(w, http.StatusBadRequest, "no such device")
				return
			}
			writeStoreError(w, err)
			return
		}
	case model.SourceIgnored, model.SourceUnknown:
		req.DeviceID = nil
	case "":
		if req.Sampling == nil {
			writeError(w, http.StatusBadRequest, "nothing to change: give a state or a sampling rate")
			return
		}
		req.DeviceID = nil
	default:
		writeError(w, http.StatusBadRequest, "state must be resolved, ignored or unknown")
		return
	}
	before, err := s.d.Store.DecideFlowExporter(r.Context(), tenantOf(r), ip.Unmap(), state, req.DeviceID, req.Sampling)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	// Only what was changed, and what it was before: every figure stored from now on is
	// multiplied by the rate, and nothing else says by what until now.
	detail := map[string]any{}
	if state != "" {
		detail["state"], detail["previous_state"] = req.State, before.State
		if req.DeviceID != nil {
			detail["device_id"] = *req.DeviceID
		}
		if before.DeviceID != nil {
			detail["previous_device_id"] = *before.DeviceID
		}
	}
	if req.Sampling != nil {
		detail["sampling"], detail["previous_sampling"] = *req.Sampling, before.Sampling
	}
	_ = s.d.Store.Audit(r.Context(), store.AuditEntry{
		TenantID: tenantOf(r), Actor: actorOf(r), Action: model.AuditFlowExporterDecide,
		ObjectKind: "flow_exporter", ObjectID: ip.Unmap().String(), Detail: detail, SourceIP: clientIP(r),
	})
	if s.d.Flows != nil {
		s.d.Flows.Reload()
	}
	writeJSON(w, http.StatusOK, map[string]any{"source_ip": ip.Unmap().String(), "state": req.State})
}
