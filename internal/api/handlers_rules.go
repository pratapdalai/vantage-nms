package api

import (
	"net/http"
	"strconv"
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
