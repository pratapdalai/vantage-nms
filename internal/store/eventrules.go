package store

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/pratapdalai/vantage-nms/internal/model"
)

// Event-rule evaluation.
//
// One query answers every clearing mode, because the three modes differ only in which
// of its columns they read. Splitting it per mode would have meant three scans of the
// same partitions in the same cycle.
//
// Two decisions are enforced here rather than left to the caller:
//
//   - An event whose sender resolved to no device cannot raise an alert. The listener
//     keeps such events and the Events page lists them, because an address that is not
//     in inventory yet is a real sender and discarding it hides the device nobody has
//     onboarded. But an alert names a device, and the only identity an event carries
//     is the datagram's source address. Letting an unattributed event page someone
//     would mean anybody who can reach the listener can raise an alert against
//     whatever they like -- which is the whole attack this product should not ship.
//
//   - The match is evaluated in the database. The alternative is reading every event
//     in the window across the wire to discard most of them in Go, every cycle, for
//     every rule.

// EventRuleGroup is one grouping key's state for one rule.
type EventRuleGroup struct {
	model.EventGroup

	// LastMatch is the newest matching event over the whole lookback, not just the
	// window. It is what a clearing event has to be newer than.
	LastMatch *time.Time
	// LastClear is the newest clearing event over the lookback. Nil unless the rule
	// clears on a match.
	LastClear *time.Time
	// Received is when the newest matching event arrived here, by our own clock.
	Received time.Time
	// Closed is when a person last closed an alert of the group. What had arrived by then does not
	// count any more. Nil if nobody did lately.
	Closed *time.Time
}

// Cleared reports whether a clearing event has arrived since the last matching one.
//
// The comparison is between two event timestamps, never between an event and the time
// a cycle ran. A linkUp that arrives three seconds after its linkDown, two seconds
// before the next evaluation, has still cleared the fault -- and comparing it against
// the cycle clock would decide it had not, leaving an alert open forever over a port
// that came back immediately.
func (g EventRuleGroup) Cleared() bool {
	if g.LastClear == nil {
		return false
	}
	return g.LastMatch == nil || g.LastClear.After(*g.LastMatch)
}

// EventRuleWindow is the time span one evaluation looks at.
type EventRuleWindow struct {
	// WindowStart bounds the occurrence count.
	WindowStart time.Time
	// LookbackStart bounds the search for the newest matching and clearing events. It
	// reaches further back than the window so an alert held open by a clearing mode
	// can still be closed by an event that arrives long after the window emptied.
	LookbackStart time.Time
}

// MaxEventLookback caps how far back an evaluation will search for a clearing event.
// An alert left open for longer than this by a rule that clears on a match is not
// going to be closed by one, and scanning a quarter of the retention period every
// cycle to keep asking is not worth the answer.
const MaxEventLookback = 7 * 24 * time.Hour

// EventWindowFor builds the span to evaluate a rule over, given when the oldest alert was opened
// that still has to be judged. The first of its events can have been sent a whole window before
// that. They are what the alert is about, so they have to be found for as long as it is open.
func EventWindowFor(rule model.AlertRule, now time.Time, oldestOpen *time.Time) EventRuleWindow {
	w := EventRuleWindow{}
	if rule.Event != nil {
		w.WindowStart = now.Add(-rule.Event.Window)
	} else {
		w.WindowStart = now
	}
	w.LookbackStart = w.WindowStart

	// Only the modes that hold an alert open past its window need history.
	if rule.Event != nil && rule.Event.Clear != model.ClearWindow && oldestOpen != nil {
		if first := oldestOpen.Add(-rule.Event.Window); first.Before(w.LookbackStart) {
			w.LookbackStart = first
		}
	}
	if floor := now.Add(-MaxEventLookback); w.LookbackStart.Before(floor) {
		w.LookbackStart = floor
	}
	return w
}

// sqlBuilder accumulates placeholders so a condition can be assembled without each
// fragment having to know its own argument number.
type sqlBuilder struct {
	args []any
}

func (b *sqlBuilder) arg(v any) string {
	b.args = append(b.args, v)
	return "$" + strconv.Itoa(len(b.args))
}

// eventMatchSQL renders a match as a boolean expression over the alias "e".
//
// Fields are ANDed and values within a field ORed, which is what makes a match
// readable: every clause narrows, and none of them can widen another.
func eventMatchSQL(b *sqlBuilder, m model.EventMatch) string {
	var conds []string

	if len(m.Kinds) > 0 {
		kinds := make([]string, 0, len(m.Kinds))
		for _, k := range m.Kinds {
			kinds = append(kinds, string(k))
		}
		conds = append(conds, "e.kind = ANY("+b.arg(kinds)+")")
	}
	if m.MinSeverityNum != nil {
		// The syslog scale is inverted: 0 is emergency and 7 is debug, so "at or
		// worse than" is <=. Getting this backwards returns debug messages to a rule
		// written for errors, which is the quietest possible way for an event rule to
		// be wrong.
		conds = append(conds, "e.severity_num <= "+b.arg(*m.MinSeverityNum))
	}
	if len(m.Facilities) > 0 {
		conds = append(conds, "e.facility = ANY("+b.arg(m.Facilities)+")")
	}
	if len(m.TrapOIDs) > 0 {
		var exact []string
		var prefixes []string
		for _, oid := range m.TrapOIDs {
			if trimmed, ok := strings.CutSuffix(oid, ".*"); ok {
				// Safe as a LIKE pattern only because the OID was validated to digits
				// and dots: there is no %, _ or backslash left in it to widen the
				// match with.
				prefixes = append(prefixes, "e.trap_oid LIKE "+b.arg(trimmed+".%"))
				// A subtree selector should also match the subtree's own root.
				exact = append(exact, trimmed)
				continue
			}
			exact = append(exact, oid)
		}
		or := make([]string, 0, len(prefixes)+1)
		if len(exact) > 0 {
			or = append(or, "e.trap_oid = ANY("+b.arg(exact)+")")
		}
		or = append(or, prefixes...)
		conds = append(conds, "("+strings.Join(or, " OR ")+")")
	}
	if len(m.AppNames) > 0 {
		conds = append(conds, "e.app_name = ANY("+b.arg(m.AppNames)+")")
	}
	if p := strings.TrimSpace(m.Pattern); p != "" {
		conds = append(conds, "e.message ~ "+b.arg(p))
	}

	if len(conds) == 0 {
		// Unreachable through the API, which refuses an unnarrowed match, but a rule
		// could be written straight into the table. FALSE rather than TRUE: a rule
		// that matches nothing is inert, and one that matches everything pages the
		// whole estate on the next datagram.
		return "FALSE"
	}
	return "(" + strings.Join(conds, " AND ") + ")"
}

// hasCaptureGroup reports whether a pattern has a capturing group, which is what
// decides whether its first group can serve as a grouping key.
//
// PostgreSQL's substring(text FROM pattern) returns the first capturing group when
// there is one and the whole match when there is not -- so using it blindly would key
// a group on the matched text itself, and two messages that differ only in their
// timestamps would become two alerts.
func hasCaptureGroup(pattern string) bool {
	for i := 0; i < len(pattern); i++ {
		switch pattern[i] {
		case '\\':
			i++ // escaped character, whatever it is
		case '[':
			// Inside a bracket expression a parenthesis is literal.
			for i++; i < len(pattern); i++ {
				if pattern[i] == '\\' {
					i++
					continue
				}
				if pattern[i] == ']' {
					break
				}
			}
		case '(':
			// (?: and (?= and friends are non-capturing.
			if i+1 < len(pattern) && pattern[i+1] == '?' {
				continue
			}
			return true
		}
	}
	return false
}

// eventKeySQL renders the grouping key for a rule.
//
// A device-level rule has no key: one alert per device. An interface-level rule needs
// to tell one port from another, and there are exactly two places that information
// honestly exists:
//
//   - The ifIndex varbind of a trap, which the receiver lifts out under a readable
//     name. This is authoritative: the agent said which interface it meant.
//   - The first capture group of the message pattern, for syslog, which has no
//     structured interface field at all. The operator writing the rule says where the
//     port name is in their equipment's message format, which is the only way to know
//     -- and better than the product guessing, because a guess attributes an alert to
//     the wrong port and nobody can see that it did.
//
// Nothing here tries to infer an interface from message text on its own.
func eventKeySQL(b *sqlBuilder, rule model.AlertRule) string {
	if !rule.GroupsByInterface() {
		return "''::text"
	}
	ifIndex := "e.varbinds->>'if_index'"
	if rule.Event == nil || !hasCaptureGroup(rule.Event.Match.Pattern) {
		return ifIndex
	}
	return "COALESCE(NULLIF(substring(e.message FROM " +
		b.arg(strings.TrimSpace(rule.Event.Match.Pattern)) + "), ''), " + ifIndex + ")"
}

// EvaluateEventRule returns each grouping key's state for one event rule.
//
// The caller filters by selector: this query deliberately does not join devices. The
// metric path works the same way, and for the same reason -- scope is decided against
// the inventory the engine already holds in memory for the cycle, so a rule's scope
// and an alert's enrichment cannot disagree about what a device is.
//
// Where an alert outlives its events, those that arrived before a person closed the last alert
// of the group are not counted again. They would raise the same alert once more in the next
// cycle, and page for it, for as long as they are in the window. Compared by when they arrived
// and not by when they say they were sent. A rule that clears by its window goes on counting:
// there, an alert that comes back says that the condition still holds.
func (s *Store) EvaluateEventRule(ctx context.Context, tenantID int64, rule model.AlertRule, win EventRuleWindow) ([]EventRuleGroup, error) {
	if rule.Kind != model.RuleEvent || rule.Event == nil {
		return nil, errors.New("not an event rule")
	}

	b := &sqlBuilder{}
	tenantArg := b.arg(tenantID)
	lookbackArg := b.arg(win.LookbackStart)
	windowArg := b.arg(win.WindowStart)

	matchExpr := eventMatchSQL(b, rule.Event.Match)
	clearExpr := "FALSE"
	if rule.Event.Clear == model.ClearMatch && rule.Event.ClearMatch != nil {
		clearExpr = eventMatchSQL(b, *rule.Event.ClearMatch)
	}
	keyExpr := eventKeySQL(b, rule)
	holds := b.arg(rule.Event.Clear == model.ClearMatch || rule.Event.Clear == model.ClearManual)
	ruleArg := b.arg(rule.ID)

	// FILTER rather than three queries. is_match and is_clear are computed once per
	// row; the window count, the newest match and the newest clear are three
	// aggregates over the same scan.
	q := `
		WITH closed AS (
			-- What follows the rule and the device in a fingerprint is the key.
			SELECT device_id, max(resolved_at) AS at,
			       substr(fingerprint, length(format('r%s:d%s:k', rule_id, device_id)) + 1) AS gkey
			  FROM alerts
			 WHERE ` + holds + ` AND rule_id = ` + ruleArg + ` AND closed_by IS NOT NULL
			   -- A sender whose clock is ahead keeps its events in the window for longer.
			   AND resolved_at >= ` + lookbackArg + `::timestamptz - interval '7 days'
			 GROUP BY device_id, 3
		), seen AS (
			SELECT
				e.device_id,
				e.received_at,
				` + keyExpr + ` AS gkey,
				e.time,
				e.id,
				COALESCE(NULLIF(e.message, ''), NULLIF(e.trap_name, ''), e.trap_oid) AS text,
				` + matchExpr + ` AS is_match,
				` + clearExpr + ` AS is_clear
			FROM events e
			WHERE e.tenant_id = ` + tenantArg + `
			  AND e.time >= ` + lookbackArg + `
			  -- An event nobody in inventory claims cannot name a device, and an
			  -- alert must name one. See the note at the top of this file.
			  AND e.device_id IS NOT NULL
		), scanned AS (
			SELECT s.device_id, s.gkey, s.time, s.id, s.text, s.is_clear, s.received_at, c.at AS closed,
			       s.is_match AND (c.at IS NULL OR s.received_at > c.at) AS is_match
			  FROM seen s
			  LEFT JOIN closed c ON c.device_id = s.device_id AND c.gkey = COALESCE(s.gkey, '')
			 WHERE s.is_match OR s.is_clear
		)
		SELECT
			device_id,
			COALESCE(gkey, '') AS gkey,
			count(*) FILTER (WHERE is_match AND time >= ` + windowArg + `)      AS win_count,
			min(time) FILTER (WHERE is_match AND time >= ` + windowArg + `)     AS win_first,
			max(time) FILTER (WHERE is_match AND time >= ` + windowArg + `)     AS win_last,
			max(time) FILTER (WHERE is_match)                                   AS last_match,
			max(time) FILTER (WHERE is_clear)                                   AS last_clear,
			-- The newest, also if the window is empty by now: whether the key is masked
			-- depends on the text, and an alert is found again by its key.
			(array_agg(id ORDER BY time DESC) FILTER (WHERE is_match))[1]       AS sample_id,
			(array_agg(text ORDER BY time DESC) FILTER (WHERE is_match))[1]     AS sample_text,
			max(received_at) FILTER (WHERE is_match)                            AS received,
			max(closed)                                                         AS closed
		FROM scanned
		WHERE is_match OR is_clear
		GROUP BY device_id, COALESCE(gkey, '')`

	rows, err := s.pool.Query(ctx, q, b.args...)
	if err != nil {
		return nil, eventRuleError(err, rule)
	}
	defer rows.Close()

	var out []EventRuleGroup
	for rows.Next() {
		var g EventRuleGroup
		var first, last, lastMatch, lastClear, received *time.Time
		var sampleID *int64
		var sampleText *string
		if err := rows.Scan(&g.DeviceID, &g.Key, &g.Count, &first, &last,
			&lastMatch, &lastClear, &sampleID, &sampleText, &received, &g.Closed); err != nil {
			return nil, err
		}
		if received != nil {
			g.Received = *received
		}
		if first != nil {
			g.First = *first
		}
		if last != nil {
			g.Last = *last
		}
		if sampleID != nil {
			g.SampleID = *sampleID
		}
		if sampleText != nil {
			g.SampleText = s.maskEvent(*sampleText)
			g.Key = maskedKey(g.Key, *sampleText, g.SampleText)
		}
		g.LastMatch = lastMatch
		g.LastClear = lastClear
		out = append(out, g)
	}
	return out, rows.Err()
}

// eventRuleError turns a database error into one that says which rule caused it.
//
// The pattern is the usual culprit: PostgreSQL's regular expressions are not Go's, so
// a pattern that compiled in the API can still be rejected here. Naming the rule
// matters because this runs inside the alerting loop, where the only trace is a log
// line, and "invalid regular expression" with no rule name sends somebody reading all
// of them.
func eventRuleError(err error, rule model.AlertRule) error {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "2201B" { // invalid_regular_expression
		return fmt.Errorf("rule %q: pattern is not valid in PostgreSQL: %s",
			rule.Name, pgErr.Message)
	}
	return err
}

// ValidateEventPattern checks a pattern in the engine that will evaluate it.
//
// Go's regexp is close to PostgreSQL's but not the same, so a pattern can pass the
// model's cheap check and still fail at evaluation -- inside the alerting loop, every
// cycle, where the only symptom is a warning in the log and a rule that silently never
// fires. Asking the database is the only way to be sure, and it costs one round trip
// at save time.
func (s *Store) ValidateEventPattern(ctx context.Context, pattern string) error {
	if strings.TrimSpace(pattern) == "" {
		return nil
	}
	var ok bool
	// A literal subject, so this tests the pattern and nothing else.
	err := s.pool.QueryRow(ctx, `SELECT 'vantage-pattern-probe' ~ $1`, pattern).Scan(&ok)
	if err == nil {
		return nil
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "2201B" {
		return fmt.Errorf("pattern is not a valid regular expression: %s", pgErr.Message)
	}
	return err
}

// EventRuleImpact is what an event rule would have done, for the editor to show before
// the rule is saved.
type EventRuleImpact struct {
	// MatchedEvents is how many events the match selected over the backtest window.
	MatchedEvents int `json:"matched_events"`
	// MatchedDevices is how many distinct devices sent them.
	MatchedDevices int `json:"matched_devices"`
	// Groups is how many alert-identities those events fall into: devices, or
	// interfaces, depending on the rule.
	Groups int `json:"groups"`
	// WouldFire is how many times the rule would have opened an alert over the
	// window, counted as episodes rather than as events. A port that flapped for an
	// hour is one alert, not sixty.
	WouldFire int `json:"would_fire"`
	// Window is the backtest span, echoed so the numbers cannot be read against the
	// wrong one.
	Window string `json:"window"`
	// NoEventsAtAll distinguishes "this rule matches nothing" from "nothing has been
	// received", which look identical in every number above and mean opposite things.
	NoEventsAtAll bool `json:"no_events_at_all"`
	// UnattributedMatches counts matching events whose sender resolved to no device.
	// They cannot raise an alert, and an operator writing a rule that only such
	// events satisfy would otherwise see a rule that matches plenty and fires never.
	UnattributedMatches int `json:"unattributed_matches"`
	// Samples are a few of the matching events, so the editor can show what the rule
	// is actually selecting rather than only how much of it.
	Samples []EventRuleSample `json:"samples"`
}

// EventRuleSample is one matching event, as the preview shows it.
type EventRuleSample struct {
	Time     time.Time `json:"time"`
	Hostname string    `json:"hostname"`
	Key      string    `json:"key,omitempty"`
	Text     string    `json:"text"`
}

// PreviewEventRule replays a draft event rule over recent history.
//
// The firing count is episodes, not events, and it is computed the same way the rule
// engine would reach it: an episode begins at the occurrence that first satisfies the
// threshold inside a trailing window, and the next one cannot begin until the window
// has emptied. Counting matching events instead would tell an operator a rule fires
// four thousand times when it fires twice, and a preview that exaggerates by three
// orders of magnitude is one nobody reads twice.
func (s *Store) PreviewEventRule(ctx context.Context, tenantID int64, rule model.AlertRule, window time.Duration, sampleLimit int) (EventRuleImpact, error) {
	imp := EventRuleImpact{Window: model.CompactDuration(window)}
	if rule.Kind != model.RuleEvent || rule.Event == nil {
		return imp, errors.New("not an event rule")
	}
	if sampleLimit <= 0 {
		sampleLimit = 10
	}
	since := time.Now().Add(-window)

	// Whether anything at all arrived in the window, which is the difference between
	// a rule that selects nothing and a product nobody has pointed a device at.
	var anyEvents bool
	if err := s.pool.QueryRow(ctx,
		`SELECT EXISTS (SELECT 1 FROM events WHERE tenant_id=$1 AND time >= $2)`,
		tenantID, since).Scan(&anyEvents); err != nil {
		return imp, err
	}
	imp.NoEventsAtAll = !anyEvents

	b := &sqlBuilder{}
	tenantArg := b.arg(tenantID)
	sinceArg := b.arg(since)
	matchExpr := eventMatchSQL(b, rule.Event.Match)
	keyExpr := eventKeySQL(b, rule)
	occArg := b.arg(rule.Occurrences())
	// As a string cast to interval, not as a Go duration: the offset in a RANGE frame
	// has to be a constant expression the planner can read, and "600 seconds" is one
	// in any PostgreSQL version this product supports.
	winArg := "(" + b.arg(strconv.Itoa(int(rule.Event.Window/time.Second))+" seconds") + ")::interval"

	// matched: every event the rule selects, attributed or not.
	// attributed: the ones that could actually raise an alert.
	// episodes: a window-trailing count per group, then a transition count.
	q := `
		WITH matched AS (
			SELECT e.device_id, e.time, e.id, e.hostname,
			       ` + keyExpr + ` AS gkey,
			       COALESCE(NULLIF(e.message,''), NULLIF(e.trap_name,''), e.trap_oid) AS text
			FROM events e
			WHERE e.tenant_id = ` + tenantArg + `
			  AND e.time >= ` + sinceArg + `
			  AND ` + s.maskedOnly() + `
			  AND ` + matchExpr + `
		),
		attributed AS (
			SELECT device_id, time, COALESCE(gkey,'') AS gkey FROM matched
			WHERE device_id IS NOT NULL
		),
		windowed AS (
			SELECT device_id, gkey, time,
			       count(*) OVER (
			           PARTITION BY device_id, gkey
			           ORDER BY time
			           RANGE BETWEEN ` + winArg + ` PRECEDING AND CURRENT ROW
			       ) AS in_window
			FROM attributed
		),
		flagged AS (
			SELECT device_id, gkey, time,
			       in_window >= ` + occArg + ` AS satisfied,
			       lag(in_window >= ` + occArg + `, 1, FALSE)
			           OVER (PARTITION BY device_id, gkey ORDER BY time) AS was_satisfied
			FROM windowed
		)
		SELECT
			(SELECT count(*) FROM matched),
			(SELECT count(DISTINCT device_id) FROM matched WHERE device_id IS NOT NULL),
			(SELECT count(*) FROM matched WHERE device_id IS NULL),
			(SELECT count(*) FROM (SELECT DISTINCT device_id, gkey FROM attributed) g),
			(SELECT count(*) FROM flagged WHERE satisfied AND NOT was_satisfied)`

	err := s.pool.QueryRow(ctx, q, b.args...).Scan(
		&imp.MatchedEvents, &imp.MatchedDevices, &imp.UnattributedMatches,
		&imp.Groups, &imp.WouldFire)
	if err != nil {
		return imp, eventRuleError(err, rule)
	}

	samples, err := s.eventRuleSamples(ctx, tenantID, rule, since, sampleLimit)
	if err != nil {
		return imp, err
	}
	imp.Samples = samples
	return imp, nil
}

// eventRuleSamples returns a few matching events for the preview.
func (s *Store) eventRuleSamples(ctx context.Context, tenantID int64, rule model.AlertRule, since time.Time, limit int) ([]EventRuleSample, error) {
	b := &sqlBuilder{}
	tenantArg := b.arg(tenantID)
	sinceArg := b.arg(since)
	matchExpr := eventMatchSQL(b, rule.Event.Match)
	keyExpr := eventKeySQL(b, rule)
	limitArg := b.arg(limit)

	q := `
		SELECT e.time,
		       COALESCE(NULLIF(e.hostname,''), host(e.source_ip)) AS who,
		       COALESCE(` + keyExpr + `, '') AS gkey,
		       COALESCE(NULLIF(e.message,''), NULLIF(e.trap_name,''), e.trap_oid) AS text
		FROM events e
		WHERE e.tenant_id = ` + tenantArg + `
		  AND e.time >= ` + sinceArg + `
		  AND ` + s.maskedOnly() + `
		  AND ` + matchExpr + `
		ORDER BY e.time DESC
		LIMIT ` + limitArg

	rows, err := s.pool.Query(ctx, q, b.args...)
	if err != nil {
		return nil, eventRuleError(err, rule)
	}
	defer rows.Close()

	out := []EventRuleSample{}
	for rows.Next() {
		var sm EventRuleSample
		if err := rows.Scan(&sm.Time, &sm.Hostname, &sm.Key, &sm.Text); err != nil {
			return nil, err
		}
		text := sm.Text
		sm.Text = s.maskEvent(text)
		sm.Key = maskedKey(sm.Key, text, sm.Text)
		out = append(out, sm)
	}
	return out, rows.Err()
}

// OpenAlertsForRule lists a rule's unresolved alerts, keyed by fingerprint.
//
// The engine reads them once for each rule and looks its targets up among them. That is one
// query for a rule, where one for each target would be hundreds of thousands in a large
// estate with nothing wrong. It also shows which of them no target led to any more: an event
// whose window has emptied, an interface that has been shut, a device that is not watched.
func (s *Store) OpenAlertsForRule(ctx context.Context, tenantID, ruleID int64) (map[string]model.Alert, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT `+alertCols+` FROM alerts a
		 WHERE a.tenant_id=$1 AND a.rule_id=$2 AND a.resolved_at IS NULL`,
		tenantID, ruleID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := map[string]model.Alert{}
	for rows.Next() {
		a, err := s.scanAlert(rows)
		if err != nil {
			return nil, err
		}
		out[a.Fingerprint] = a
	}
	return out, rows.Err()
}

// CloseAlert resolves one alert on an operator's instruction.
//
// It exists for the rules that clear manually, where nothing will ever arrive to say
// the condition has ended -- a configuration was written, a device rebooted. Those
// alerts would otherwise stay open forever, which within a week makes the alert list
// useless and is the reason products that cannot close an event alert end up with
// operators who ignore the whole page.
//
// Acknowledging is not this. An acknowledged alert is one a person has seen and is
// still true; a closed one is a person saying it is over.
func (s *Store) CloseAlert(ctx context.Context, tenantID, id int64, who string) error {
	tag, err := s.pool.Exec(ctx, `
		UPDATE alerts SET
			state       = 'resolved',
			resolved_at = now(),
			acked_by    = COALESCE(acked_by, $3),
			acked_at    = COALESCE(acked_at, now()),
			-- A hand-closed alert is by definition one somebody acted on, which is
			-- what the rule-quality report measures. Leaving it null would count a
			-- rule whose alerts are all closed by hand as a rule nobody ever acts on,
			-- and propose retiring it.
			actioned    = COALESCE(actioned, TRUE),
			-- Not to be told from acked_by, which stays when something else ends the alert.
			-- EvaluateEventRule goes by it: what a person has closed is dealt with.
			closed_by   = $3,
			ended_because = 'Closed by ' || $3 || '.'
		WHERE tenant_id=$1 AND id=$2 AND resolved_at IS NULL`, tenantID, id, who)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}
