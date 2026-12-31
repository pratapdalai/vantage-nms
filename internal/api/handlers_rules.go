package api

import (
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/pratapdalai/vantage-nms/internal/model"
	"github.com/pratapdalai/vantage-nms/internal/store"
)

// The rule editor's two supporting endpoints: what can be alerted on, and what a
// draft rule would actually do.
//
// Neither is decoration. An alert rule is a standing instruction to interrupt
// somebody, and the product's whole argument is that incumbents let people write
// those blind. The catalog stops a rule being written against a metric that does not
// exist; the preview stops one being written against four hundred targets that are
// already past the threshold.

// driverMetricIndex maps metric name to the driver keys that produce it.
func (s *Server) driverMetricIndex() map[string][]string {
	index := map[string][]string{}
	if s.d.Drivers == nil {
		return index
	}
	for _, d := range s.d.Drivers.All() {
		for _, m := range d.Metrics {
			index[m.Name] = append(index[m.Name], d.Key)
		}
	}
	return index
}

// handleMetricCatalog publishes what a rule may be written against.
//
// It is served rather than hard-coded in the UI because the UI's own copy had drifted:
// it offered four metrics the collector has never written, so a rule created through
// it for "interface operationally up" could never fire. It also left out every metric
// a device driver contributes, which breaks the rule that device support is data —
// adding a platform in YAML should make its metrics targetable without a UI release.
func (s *Server) handleMetricCatalog(w http.ResponseWriter, r *http.Request) {
	catalog := model.MetricCatalog(s.driverMetricIndex())

	// Which metrics this installation has actually produced. A metric that is in the
	// catalog but absent here is one this estate does not report -- usually because
	// no device driver for the hardware present supplies it -- and a rule written
	// against it will sit silent forever while looking perfectly healthy.
	seen, err := s.d.Store.MetricNamesSeen(r.Context(), tenantOf(r), 7*24*time.Hour)
	if err != nil {
		writeStoreError(w, err)
		return
	}

	type entry struct {
		model.MetricInfo
		Seen bool `json:"seen"`
	}
	out := make([]entry, 0, len(catalog))
	for _, m := range catalog {
		out = append(out, entry{MetricInfo: m, Seen: seen[m.Name]})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"metrics":     out,
		"seen_window": "7d",
	})
}

// ruleWarning is something the editor should say before the rule is saved.
//
// Warnings are advice and do not block saving. The product refuses only what is
// incoherent -- an unknown metric, a comparison it cannot evaluate -- because an
// operator who means to write an unusual rule is usually right about their own
// network, and a tool that argues with them gets worked around rather than corrected.
type ruleWarning struct {
	// Level is "blocker" for something that cannot work at all, "warning" for
	// something that will work and probably should not.
	Level string `json:"level"`
	Field string `json:"field"`
	Text  string `json:"text"`
}

type rulePreviewResponse struct {
	Impact   store.RuleImpact    `json:"impact"`
	Backtest *store.RuleBacktest `json:"backtest,omitempty"`
	Warnings []ruleWarning       `json:"warnings"`
	Overlaps []overlapView       `json:"overlaps"`
	Metric   model.MetricInfo    `json:"metric"`

	// EventImpact replaces Impact for an event rule: the questions are different
	// enough that reusing one shape would mean half its fields were always zero and
	// the reader could not tell which half.
	EventImpact *store.EventRuleImpact `json:"event_impact,omitempty"`
}

type overlapView struct {
	ID        int64   `json:"id"`
	Name      string  `json:"name"`
	Threshold float64 `json:"threshold"`
	Severity  string  `json:"severity"`
}

func (s *Server) handlePreviewRule(w http.ResponseWriter, r *http.Request) {
	var req ruleRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "malformed request body")
		return
	}
	rule, err := req.toRule(tenantOf(r))
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	if rule.Kind == model.RuleEvent {
		s.previewEventRule(w, r, rule)
		return
	}

	catalog := model.MetricCatalog(s.driverMetricIndex())
	info, known := model.LookupMetric(catalog, rule.Metric)

	impact, err := s.d.Store.PreviewRule(r.Context(), tenantOf(r), rule, 15*time.Minute, 20)
	if err != nil {
		writeStoreError(w, err)
		return
	}

	overlaps, err := s.d.Store.OverlappingRules(r.Context(), tenantOf(r), rule)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	views := make([]overlapView, 0, len(overlaps))
	for _, o := range overlaps {
		views = append(views, overlapView{
			ID: o.ID, Name: o.Name, Threshold: o.Threshold, Severity: string(o.Severity),
		})
	}

	resp := rulePreviewResponse{
		Impact:   impact,
		Metric:   info,
		Overlaps: views,
		Warnings: ruleWarnings(rule, info, known, impact, len(overlaps)),
	}

	// The backtest is the expensive half, so it is opt-in: the editor asks for it
	// when the draft settles, not on every keystroke.
	if window := queryDuration(r, "backtest", 0); window > 0 {
		if window > 30*24*time.Hour {
			window = 30 * 24 * time.Hour
		}
		// The devices the scope matches, not the handful in the display sample. The
		// sample is capped at twenty rows for the table; replaying only those would
		// report an episode count for a twentieth of a large rule as though it were
		// the answer for the whole thing.
		bt, err := s.d.Store.BacktestRule(r.Context(), tenantOf(r), rule, window,
			impact.MatchedDevices, impact.MatchedDeviceCount)
		if err != nil {
			writeStoreError(w, err)
			return
		}
		resp.Backtest = &bt
	}

	writeJSON(w, http.StatusOK, resp)
}

// previewEventRule replays a draft event rule over recent history.
//
// The backtest is not optional here, the way it is for a metric rule. A threshold rule
// can be judged from the current state of the estate -- how many devices are past it
// right now -- but an event rule has no current state: a window with nothing in it
// looks exactly like a rule that matches nothing, and both look exactly like a product
// no device has been pointed at. The only way to tell those apart is to look at what
// arrived, so the preview always does.
func (s *Server) previewEventRule(w http.ResponseWriter, r *http.Request, rule model.AlertRule) {
	window := queryDuration(r, "backtest", 24*time.Hour)
	if window > 30*24*time.Hour {
		window = 30 * 24 * time.Hour
	}
	if window < time.Hour {
		window = time.Hour
	}

	// Asked of the engine that will run it, not of Go's. A pattern that compiles in
	// one and not the other would otherwise be saved, enabled, and silently
	// unevaluable -- failing once per cycle in a log line nobody reads.
	if rule.Event != nil {
		if err := s.d.Store.ValidateEventPattern(r.Context(), rule.Event.Match.Pattern); err != nil {
			writeJSON(w, http.StatusOK, rulePreviewResponse{
				Warnings: []ruleWarning{{Level: "blocker", Field: "pattern", Text: err.Error()}},
				Overlaps: []overlapView{},
			})
			return
		}
	}

	impact, err := s.d.Store.PreviewEventRule(r.Context(), tenantOf(r), rule, window, 8)
	if err != nil {
		writeStoreError(w, err)
		return
	}

	// Scope impact comes from the same code the metric preview uses, so "this selector
	// matches eleven devices" means the same thing on both forms.
	scope, err := s.d.Store.PreviewRule(r.Context(), tenantOf(r), rule, 15*time.Minute, 20)
	if err != nil {
		writeStoreError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, rulePreviewResponse{
		Impact:      scope,
		EventImpact: &impact,
		Overlaps:    []overlapView{},
		Warnings:    eventRuleWarnings(rule, impact, scope, s.servers(r).do(model.WorkSyslog, model.WorkTrap)),
	})
}

// eventRuleWarnings is the editor's judgement about a draft event rule.
//
// Every sentence here answers a question an operator would otherwise find out the
// answer to by being paged, or by not being paged.
func eventRuleWarnings(rule model.AlertRule, imp store.EventRuleImpact, scope store.RuleImpact, listening bool) []ruleWarning {
	var out []ruleWarning
	warn := func(level, field, text string) {
		out = append(out, ruleWarning{Level: level, Field: field, Text: text})
	}

	// The one that outranks the rest: a rule over an event stream nobody is feeding.
	if !listening {
		warn("blocker", "match",
			"No listener is running, so this product receives no events and this rule "+
				"can never fire. Enable syslog or trap reception first.")
	}

	switch {
	case imp.NoEventsAtAll:
		warn("warning", "match",
			"No events at all were received in the last "+imp.Window+
				", so there is nothing to judge this rule against yet.")
	case imp.MatchedEvents == 0:
		warn("warning", "match",
			"This match selected none of the events received in the last "+imp.Window+
				". A rule that matches nothing looks exactly like a healthy network.")
	}

	// Matching plenty and firing never is the failure this catches: the events are
	// arriving from an address no device in inventory claims.
	if imp.MatchedEvents > 0 && imp.UnattributedMatches == imp.MatchedEvents {
		warn("blocker", "match",
			count(imp.MatchedEvents, "matching event", "matching events")+" arrived, but "+
				"every one came from an address no device claims. An event that cannot "+
				"name a device cannot raise an alert — adopt the sender on the Events "+
				"page first.")
	} else if imp.UnattributedMatches > 0 {
		warn("warning", "match",
			count(imp.UnattributedMatches, "matching event", "matching events")+
				" came from an address no device claims and could not have raised an "+
				"alert. The rest could.")
	}

	if imp.WouldFire > 0 {
		noun := "alert"
		if imp.WouldFire != 1 {
			noun = "alerts"
		}
		level := "info"
		if imp.WouldFire > 20 {
			level = "warning"
		}
		warn(level, "occurrences",
			"Over the last "+imp.Window+" this rule would have opened "+
				strconv.Itoa(imp.WouldFire)+" "+noun+", across "+
				count(imp.Groups, "target", "targets")+".")
	}

	// A single occurrence over a long window is the shape that surprises people: it
	// fires on the first event and then holds the alert open for the whole window.
	if rule.Occurrences() == 1 && rule.Event != nil && rule.Event.Clear == model.ClearWindow &&
		rule.Event.Window > time.Hour {
		warn("warning", "window",
			"One occurrence with a "+model.CompactDuration(rule.Event.Window)+
				" window means the alert stays open for "+
				model.CompactDuration(rule.Event.Window)+" after a single event, then "+
				"closes itself. If the condition needs a person to close it, use "+
				"manual clearing and say so.")
	}

	if rule.Event != nil && rule.Event.Clear == model.ClearWindow {
		warn("info", "clear_mode",
			"This alert closes when the matching events stop arriving. That is the "+
				"noise stopping, not the fault being fixed — the alert list will say so.")
	}
	if rule.Event != nil && rule.Event.Clear == model.ClearManual {
		warn("warning", "clear_mode",
			"Nothing will close this alert but a person. That is right for something "+
				"irreversible, and it fills the alert list if it is not.")
	}

	// Interface grouping with nothing to group on. This is the one mistake that
	// produces a rule which fires, looks correct, and merges every port on a device
	// into one alert.
	if rule.GroupsByInterface() && rule.Event != nil {
		trapOnly := len(rule.Event.Match.TrapOIDs) > 0
		hasCapture := strings.Contains(rule.Event.Match.Pattern, "(")
		if !trapOnly && !hasCapture {
			warn("warning", "target_kind",
				"Per-interface grouping needs the event to say which interface. A trap "+
					"carries its ifIndex; a log line does not, so put a capture group "+
					"round the port name in the pattern — otherwise every port on a "+
					"device becomes one alert.")
		}
	}

	// The mistake this product shipped in its own starter rules, so the editor now
	// names it. A Cisco mnemonic is the syslog tag: the parser puts %SYS-5-CONFIG_I in
	// app_name and the message begins after it. A pattern written over the message
	// therefore cannot see the mnemonic, and the rule looks perfectly reasonable while
	// being unable to fire on any IOS device in existence.
	if rule.Event != nil && ciscoMnemonic.MatchString(rule.Event.Match.Pattern) {
		warn("warning", "pattern",
			"That looks like a Cisco mnemonic, and the mnemonic is the syslog tag "+
				"rather than part of the message — the message text begins after it. "+
				"Match it with the tag field instead, which is an exact comparison "+
				"rather than a regular expression over every event in the window.")
	}

	if scope.Matched == 0 {
		warn("warning", "selector",
			"This scope matches no device right now, so the rule will never fire.")
	} else if scope.MatchesEverything && rule.Severity == model.SevCritical {
		warn("warning", "selector",
			"A critical rule over the whole estate. Critical should mean somebody gets "+
				"out of bed; check the scope is really that wide.")
	}

	return out
}

// ciscoMnemonic recognises the %FACILITY-SEVERITY-MNEMONIC form.
var ciscoMnemonic = regexp.MustCompile(`%[A-Z][A-Z0-9_]*-[0-7]-[A-Z][A-Z0-9_]*`)

// ruleWarnings is the editor's judgement, in one place so the same reasoning backs
// the preview panel and anything else that later wants it.
func ruleWarnings(rule model.AlertRule, info model.MetricInfo, known bool, impact store.RuleImpact, overlaps int) []ruleWarning {
	var out []ruleWarning
	warn := func(level, field, text string) {
		out = append(out, ruleWarning{Level: level, Field: field, Text: text})
	}

	if !known {
		warn("blocker", "metric",
			"Nothing in this build records that metric, so the rule can never fire.")
	}
	if info.Kind == model.KindCounter {
		pref := info.PreferInstead
		if pref == "" {
			pref = "a rate"
		}
		warn("blocker", "metric",
			"That is a lifetime counter: it only ever goes up, so once the rule fires it "+
				"can never clear. Use "+pref+" instead.")
	}
	if known && !impactHasData(impact) && impact.Matched > 0 {
		warn("warning", "metric",
			"None of the targets in scope has reported this metric recently. The rule "+
				"will sit silent, and a silent rule looks exactly like a healthy network.")
	}

	// The hold-down rule the product applies to itself. sys.uptime_sec is the one
	// exception: uptime only rises, so the condition crosses once and cannot flap,
	// and a hold-down would just delay the notification of a reboot.
	if rule.ForDuration == 0 && rule.Metric != model.MetricSysUptime {
		warn("warning", "for_duration",
			"With no hold-down, one bad sample pages someone. Every rule this product "+
				"ships has one, because a threshold without it is a flap generator.")
	}
	if rule.ClearDuration == 0 && rule.Metric != model.MetricSysUptime {
		warn("warning", "clear_duration",
			"With no clear delay, a value sitting on the threshold opens and closes an "+
				"alert every cycle.")
	}

	if impact.Matched == 0 {
		warn("warning", "selector",
			"This scope matches nothing right now, so the rule will never fire.")
	} else if impact.MatchesEverything && rule.Severity == model.SevCritical {
		warn("warning", "selector",
			"A critical rule over the whole estate. Critical should mean somebody gets "+
				"out of bed; check the scope is really that wide.")
	}

	// The number that matters most, said plainly. This is the sentence the whole
	// endpoint exists to produce: the cost of saving, before it is paid.
	if impact.Breaching > 0 {
		singular, plural := "device", "devices"
		if rule.TargetKind == model.TargetInterface {
			singular, plural = "interface", "interfaces"
		}
		level := "warning"
		verb := "are"
		if impact.Breaching == 1 {
			level = "info"
			verb = "is"
		}
		warn(level, "threshold", count(impact.Breaching, singular, plural)+" "+verb+
			" past this threshold right now. Saving this rule opens that many alerts "+
			"once the hold-down elapses.")
	}

	if overlaps > 0 {
		verb := "covers"
		if overlaps != 1 {
			verb = "cover"
		}
		warn("warning", "metric",
			count(overlaps, "existing enabled rule", "existing enabled rules")+" already "+
				verb+" some of these targets on the same metric. Two rules over one "+
				"condition means two alerts for it.")
	}
	return out
}

func impactHasData(i store.RuleImpact) bool { return i.Reporting > 0 }

// count renders "1 interface" / "4 interfaces" -- said in full because these
// sentences are the whole point of the preview and "1 interface(s)" reads as a
// machine talking.
func count(n int, singular, plural string) string {
	if n == 1 {
		return "1 " + singular
	}
	return strconv.Itoa(n) + " " + plural
}
