package store

import (
	"context"
	"fmt"
	"sort"
	"time"

	"github.com/pratapdalai/vantage-nms/internal/model"
)

// Answering "what will this rule do" before it is saved.
//
// An alert rule is a standing instruction to interrupt somebody. Writing one against
// a live estate with no idea how many targets it covers or how many are already past
// the threshold is how an operator ships the 3 a.m. storm they were trying to prevent
// — and this product's whole argument is that incumbents let exactly that happen.
// The maintenance window editor already refuses to let a window be saved without
// showing what it will silence; this is the same obligation pointing the other way.

// RuleTarget is one device or interface a draft rule would cover.
type RuleTarget struct {
	DeviceID      int64  `json:"device_id"`
	Hostname      string `json:"hostname"`
	IfID          *int64 `json:"if_id,omitempty"`
	InterfaceName string `json:"interface_name,omitempty"`
	Role          string `json:"role,omitempty"`
	// Value is the newest sample, absent when the target has never reported this
	// metric. That absence is itself a finding: a rule over targets with no data is a
	// rule that will never fire, and it looks identical to one that is simply quiet.
	Value    *float64 `json:"value,omitempty"`
	Breaches bool     `json:"breaches"`
}

// RuleImpact is the answer the editor shows while a rule is being written.
type RuleImpact struct {
	// Estate is every device (or interface) that exists; Matched is how many the
	// scope selects.
	Estate  int `json:"estate"`
	Matched int `json:"matched"`
	// Reporting is how many matched targets have produced this metric recently.
	Reporting int `json:"reporting"`
	// Breaching is how many of those are past the threshold right now. After the
	// hold-down, that is how many alerts this rule opens.
	Breaching int `json:"breaching"`
	// Sample is a capped list, breaching targets first, so the preview shows the
	// cases that matter rather than the first few rows of the inventory.
	Sample            []RuleTarget `json:"sample"`
	MatchesEverything bool         `json:"matches_everything"`

	// MatchedDevices are the devices the scope selects -- for an interface rule, the
	// devices the matched interfaces live on. It is what the backtest replays, and it
	// is deliberately not the same list as Sample: Sample is capped at twenty rows
	// for display, and replaying only those twenty would report an episode count for
	// a fraction of the estate as though it were the answer for all of it.
	//
	// Capped at maxBacktestDevices. Count says how many there really were, so the
	// replay can say what share of the rule it actually covered instead of implying
	// it covered the lot.
	MatchedDevices     []int64 `json:"-"`
	MatchedDeviceCount int     `json:"matched_devices"`
}

// PreviewRule evaluates a draft rule against the estate as it stands.
//
// It walks the inventory and applies the rule's own selector rather than translating
// the scope into SQL, for the same reason the maintenance preview does: two
// implementations of "what does this match" eventually disagree, and the shape of
// that bug is a preview the product then does not honour.
func (s *Store) PreviewRule(ctx context.Context, tenantID int64, rule model.AlertRule, window time.Duration, sample int) (RuleImpact, error) {
	if sample <= 0 {
		sample = 20
	}
	if window <= 0 {
		window = 15 * time.Minute
	}

	var res RuleImpact
	res.MatchesEverything = rule.Selector.IsEmpty()

	// Device names, for targets that are interfaces as well as for devices.
	type devInfo struct {
		hostname string
		role     string
		matched  bool
	}
	devices := map[int64]devInfo{}

	if err := s.EachDevice(ctx, tenantID, func(d model.Device) error {
		matched := rule.Selector.Matches(d)
		devices[d.ID] = devInfo{hostname: d.Hostname, role: string(d.Role), matched: matched}
		if rule.TargetKind == model.TargetDevice {
			res.Estate++
			if matched {
				res.Matched++
			}
		}
		return nil
	}); err != nil {
		return res, err
	}

	// Newest value per target, in one query rather than one per target.
	latest := map[int64]LatestSample{}
	if rule.TargetKind == model.TargetDevice {
		rows, err := s.LatestDeviceMetricAll(ctx, tenantID, rule.Metric, window)
		if err != nil {
			return res, err
		}
		for _, r := range rows {
			latest[r.DeviceID] = r
		}
	} else {
		rows, err := s.LatestInterfaceMetric(ctx, tenantID, rule.Metric, window)
		if err != nil {
			return res, err
		}
		for _, r := range rows {
			if r.IfID != nil {
				latest[*r.IfID] = r
			}
		}
	}

	var breaching, quiet []RuleTarget
	matchedDevices := map[int64]bool{}

	record := func(t RuleTarget, has bool) {
		if !has {
			if len(quiet) < sample {
				quiet = append(quiet, t)
			}
			return
		}
		res.Reporting++
		if t.Breaches {
			res.Breaching++
			if len(breaching) < sample {
				breaching = append(breaching, t)
			}
			return
		}
		if len(quiet) < sample {
			quiet = append(quiet, t)
		}
	}

	if rule.TargetKind == model.TargetDevice {
		for id, d := range devices {
			if !d.matched {
				continue
			}
			matchedDevices[id] = true
			t := RuleTarget{DeviceID: id, Hostname: d.hostname, Role: d.role}
			ls, has := latest[id]
			if has {
				v := ls.Value
				t.Value = &v
				t.Breaches = rule.Comparison.Eval(v, rule.Threshold)
			}
			record(t, has)
		}
	} else {
		if err := s.EachInterface(ctx, tenantID, func(i model.Interface) error {
			res.Estate++
			d, known := devices[i.DeviceID]
			// An interface whose device the scope excludes is out of scope too: the
			// selector on an interface rule constrains the devices it runs over.
			if !known || !d.matched {
				return nil
			}
			// The engine's own test, not a copy of part of it: it also declines
			// unmonitored ports and administratively shut ones, and a preview that
			// counted those would promise alerts the engine never raises.
			if !rule.Selector.MatchesInterface(i) {
				return nil
			}
			res.Matched++
			matchedDevices[i.DeviceID] = true

			ifID := i.ID
			t := RuleTarget{
				DeviceID: i.DeviceID, Hostname: d.hostname, Role: d.role,
				IfID: &ifID, InterfaceName: i.Name,
			}
			ls, has := latest[i.ID]
			if has {
				v := ls.Value
				t.Value = &v
				t.Breaches = rule.Comparison.Eval(v, rule.Threshold)
			}
			record(t, has)
			return nil
		}); err != nil {
			return res, err
		}
	}

	res.MatchedDeviceCount = len(matchedDevices)
	for id := range matchedDevices {
		if len(res.MatchedDevices) >= maxBacktestDevices {
			break
		}
		res.MatchedDevices = append(res.MatchedDevices, id)
	}
	sort.Slice(res.MatchedDevices, func(i, j int) bool {
		return res.MatchedDevices[i] < res.MatchedDevices[j]
	})

	// Breaching first: those are the alerts this rule opens, and they are what the
	// person writing it needs to look at.
	res.Sample = breaching
	for _, t := range quiet {
		if len(res.Sample) >= sample {
			break
		}
		res.Sample = append(res.Sample, t)
	}
	return res, nil
}

// RuleBacktest is how often a draft rule would have fired over a past window.
type RuleBacktest struct {
	WindowHours int `json:"window_hours"`
	// Episodes is the number of distinct runs of breaching samples that lasted at
	// least the hold-down. That is the count of alerts, not the count of bad samples:
	// one seven-hour outage polled every thirty seconds is 840 bad samples and one
	// alert, and reporting the former would overstate the noise by three orders of
	// magnitude.
	Episodes int `json:"episodes"`
	// Targets is how many distinct devices or interfaces contributed an episode.
	Targets int `json:"targets"`
	// BreachingSamples and TotalSamples give the shape behind the episode count.
	BreachingSamples int `json:"breaching_samples"`
	TotalSamples     int `json:"total_samples"`
	// Busiest names the target with the most episodes, which is usually either the
	// real problem or the reason the threshold is wrong.
	Busiest         string `json:"busiest,omitempty"`
	BusiestEpisodes int    `json:"busiest_episodes,omitempty"`
	// Truncated is set when the window held more samples than the backtest would
	// read, so the numbers are a floor rather than an answer.
	Truncated bool `json:"truncated"`
	// DevicesReplayed and DevicesMatched say how much of the rule was actually
	// re-evaluated. They are separate because they can differ, and a replay that
	// covered a fifth of the estate while reporting its episode count as the answer
	// would understate the rule by exactly the factor nobody would think to apply.
	DevicesReplayed int `json:"devices_replayed"`
	DevicesMatched  int `json:"devices_matched"`
}

// maxBacktestSamples bounds the scan. A year of thirty-second data over a thousand
// interfaces is not something an editor keystroke should ask the database for.
const maxBacktestSamples = 2_000_000

// maxBacktestDevices bounds how much of the estate one replay covers. A rule over
// every interface of a thousand switches is not something an editor keystroke should
// ask the database to re-evaluate in full; the replay says how many devices it got
// through, so a partial answer is read as one.
const maxBacktestDevices = 250

// BacktestRule counts how many times a draft rule would have fired over a window.
//
// The counting is the whole point. Anyone can count samples past a threshold; that
// number is useless, because it scales with the poll interval rather than with how
// often somebody would have been interrupted. This finds runs of consecutive
// breaching samples per target and counts the ones that lasted at least the
// hold-down — which is what the alerting engine would have done.
func (s *Store) BacktestRule(ctx context.Context, tenantID int64, rule model.AlertRule, window time.Duration, deviceIDs []int64, matchedDevices int) (RuleBacktest, error) {
	res := RuleBacktest{
		WindowHours:     int(window.Hours()),
		DevicesReplayed: len(deviceIDs),
		DevicesMatched:  matchedDevices,
	}
	if len(deviceIDs) == 0 {
		return res, nil
	}

	cmp, err := sqlComparison(rule.Comparison)
	if err != nil {
		return res, err
	}

	ifClause := "if_id IS NULL"
	targetExpr := "device_id::text"
	if rule.TargetKind == model.TargetInterface {
		ifClause = "if_id IS NOT NULL"
		targetExpr = "if_id::text"
	}

	// Gaps and islands. The difference between a row's position within its target and
	// its position within that target's runs of equal "breaching" is constant for the
	// length of one run, so grouping by it collapses each run to a row.
	q := fmt.Sprintf(`
		WITH samples AS (
			SELECT %s AS target, device_id, if_id, time,
			       (value %s $4) AS breaching
			FROM metrics
			WHERE tenant_id = $1 AND metric = $2 AND %s
			  AND device_id = ANY($5)
			  AND time > now() - $3::interval
			ORDER BY target, time
			LIMIT %d
		),
		runs AS (
			SELECT target, breaching, time,
			       row_number() OVER (PARTITION BY target ORDER BY time)
			     - row_number() OVER (PARTITION BY target, breaching ORDER BY time) AS run
			FROM samples
		),
		episodes AS (
			SELECT target,
			       min(time) AS started,
			       max(time) AS ended,
			       count(*)  AS samples
			FROM runs WHERE breaching
			GROUP BY target, run
		),
		qualifying AS (
			SELECT target FROM episodes
			WHERE ended - started >= $6::interval
		)
		SELECT
			(SELECT count(*) FROM qualifying),
			(SELECT count(DISTINCT target) FROM qualifying),
			(SELECT count(*) FROM samples WHERE breaching),
			(SELECT count(*) FROM samples),
			COALESCE((SELECT target FROM qualifying GROUP BY target ORDER BY count(*) DESC, target LIMIT 1), ''),
			COALESCE((SELECT count(*) FROM qualifying GROUP BY target ORDER BY count(*) DESC, target LIMIT 1), 0)`,
		targetExpr, cmp, ifClause, maxBacktestSamples)

	var busiestTarget string
	err = s.pool.QueryRow(ctx, q,
		tenantID, rule.Metric, window.String(), rule.Threshold, deviceIDs,
		rule.ForDuration.String(),
	).Scan(&res.Episodes, &res.Targets, &res.BreachingSamples, &res.TotalSamples,
		&busiestTarget, &res.BusiestEpisodes)
	if err != nil {
		return res, err
	}
	res.Truncated = res.TotalSamples >= maxBacktestSamples

	if busiestTarget != "" {
		res.Busiest = s.nameBacktestTarget(ctx, tenantID, rule.TargetKind, busiestTarget)
	}
	return res, nil
}

// nameBacktestTarget turns the id the query grouped by back into something readable.
// An operator handed "if_id 4812" has been given the lookup this product exists to do.
func (s *Store) nameBacktestTarget(ctx context.Context, tenantID int64, kind model.TargetKind, id string) string {
	var name string
	var err error
	if kind == model.TargetInterface {
		err = s.pool.QueryRow(ctx, `
			SELECT d.hostname || ' ' || i.name
			FROM interfaces i JOIN devices d ON d.id = i.device_id
			WHERE i.tenant_id = $1 AND i.id = $2::bigint`, tenantID, id).Scan(&name)
	} else {
		err = s.pool.QueryRow(ctx,
			`SELECT hostname FROM devices WHERE tenant_id = $1 AND id = $2::bigint`,
			tenantID, id).Scan(&name)
	}
	if err != nil {
		return ""
	}
	return name
}

// sqlComparison maps a rule's comparison to an operator. It is a whitelist returning
// a constant, never the caller's string, because the result is concatenated into SQL.
func sqlComparison(c model.Comparison) (string, error) {
	switch c {
	case model.CmpGT:
		return ">", nil
	case model.CmpGTE:
		return ">=", nil
	case model.CmpLT:
		return "<", nil
	case model.CmpLTE:
		return "<=", nil
	case model.CmpEQ:
		return "=", nil
	case model.CmpNEQ:
		return "<>", nil
	}
	return "", fmt.Errorf("unknown comparison %q", c)
}

// OverlappingRules finds enabled rules on the same metric whose scope intersects a
// draft's, so the editor can say "you already have a rule for this".
//
// Two rules on one metric with overlapping scopes mean two alerts for one condition,
// which is the noise this product exists to remove — and it is the easiest mistake to
// make, because the rule you are duplicating is usually one you wrote months ago.
func (s *Store) OverlappingRules(ctx context.Context, tenantID int64, draft model.AlertRule) ([]model.AlertRule, error) {
	all, err := s.ListAlertRules(ctx, tenantID, true)
	if err != nil {
		return nil, err
	}

	// Which devices the draft covers, so overlap is decided on actual membership
	// rather than on whether two selectors look alike.
	draftDevices := map[int64]bool{}
	if err := s.EachDevice(ctx, tenantID, func(d model.Device) error {
		if draft.Selector.Matches(d) {
			draftDevices[d.ID] = true
		}
		return nil
	}); err != nil {
		return nil, err
	}

	var candidates []model.AlertRule
	for _, other := range all {
		if other.ID == draft.ID || other.Metric != draft.Metric ||
			other.TargetKind != draft.TargetKind {
			continue
		}
		candidates = append(candidates, other)
	}
	if len(candidates) == 0 {
		return nil, nil
	}

	// One pass over the estate testing every candidate, rather than a pass per
	// candidate: the walk is the expensive part, and this runs on a keystroke.
	intersects := make([]bool, len(candidates))
	if err := s.EachDevice(ctx, tenantID, func(d model.Device) error {
		if !draftDevices[d.ID] {
			return nil
		}
		for i, other := range candidates {
			if !intersects[i] && other.Selector.Matches(d) {
				intersects[i] = true
			}
		}
		return nil
	}); err != nil {
		return nil, err
	}

	var out []model.AlertRule
	for i, other := range candidates {
		if intersects[i] {
			out = append(out, other)
		}
	}
	return out, nil
}
