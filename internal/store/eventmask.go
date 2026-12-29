package store

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/pratapdalai/vantage-nms/internal/model"
)

// Credentials in event text.
//
// A device that logs its configuration commands logs the credentials in them. The text
// is masked here, on its way into and out of the events table, and not by whoever sends
// or reads it: the event stream, the preview of a rule, the summary of an alert and the
// message that goes to a chat channel all come from this table, and each of them would
// otherwise be one more place to remember.

// trapCommunityOID is snmpTrapCommunity, which a relay adds to a trap it has converted
// to say which community the original was sent with (RFC 3584).
const trapCommunityOID = "1.3.6.1.6.3.18.1.4"

// withheldValue stands where a value is known to be a credential by its name alone.
const withheldValue = "[redacted]"

// SetEventMask gives the store the function that masks event text. Without one, text is
// stored and returned as it is, except for what is a credential by its OID.
func (s *Store) SetEventMask(fn func(string) string) { s.eventMask = fn }

func (s *Store) maskEvent(text string) string {
	if s.eventMask == nil {
		return text
	}
	return s.eventMask(text)
}

// maskTagged masks a message together with the tag it was sent under. The first word of a
// sentence can be taken for a tag, and the rest of it means nothing without that word.
func (s *Store) maskTagged(app, msg string) (string, string) {
	if s.eventMask == nil {
		return app, msg
	}
	if app == "" {
		return "", s.eventMask(msg)
	}
	sep := ": "
	if strings.HasPrefix(msg, "//") {
		sep = ":"
	}
	whole := app + sep + msg
	masked := s.eventMask(whole)
	if masked == whole {
		return app, msg
	}
	at := 0
	for n := strings.Count(app, sep); n >= 0; n-- {
		i := strings.Index(masked[at:], sep)
		if i < 0 {
			return "", masked
		}
		if at += i; n > 0 {
			at += len(sep)
		}
	}
	return masked[:at], masked[at+len(sep):]
}

// maskField is for what should be a number or a name, and is whatever the sender put there.
func (s *Store) maskField(v string) string {
	if !strings.ContainsAny(v, " =:") {
		return v
	}
	return s.maskEvent(v)
}

// maskedKey is what an event was grouped by, unless masking the event hides it: a rule can
// be written to capture the word after "community".
func maskedKey(key, text, masked string) string {
	if key != "" && strings.Contains(text, key) && !strings.Contains(masked, key) {
		return withheldValue
	}
	return key
}

// maskedOnly is a condition for the events whose stored text has been masked.
func (s *Store) maskedOnly() string {
	if s.eventMask == nil {
		return "TRUE"
	}
	rev := strconv.Itoa(model.RedactRev)
	return "(e.redact_rev >= " + rev + " OR e.id <= COALESCE((SELECT through_id FROM event_masking WHERE rev >= " + rev + "), 0))"
}

// maskVarbinds returns vb with credentials masked, and whether anything was. vb itself is
// not changed: the listener still holds it.
func (s *Store) maskVarbinds(vb map[string]any) (map[string]any, bool) {
	out, changed := vb, false
	for name, v := range vb {
		text, ok := v.(string)
		if !ok {
			continue
		}
		masked := text
		if name == trapCommunityOID || strings.HasPrefix(name, trapCommunityOID+".") {
			masked = withheldValue
		} else {
			masked = s.maskEvent(text)
		}
		if masked == text {
			continue
		}
		if !changed {
			out, changed = make(map[string]any, len(vb)), true
			for k, x := range vb {
				out[k] = x
			}
		}
		out[name] = masked
	}
	return out, changed
}

// CleanedEvents is what CleanEventText found and masked, for one tenant.
type CleanedEvents struct {
	Events int
	Alerts int
	Queued int
	// Devices are the ones whose messages held a credential.
	Devices map[string]bool
}

// CleanEventText masks the events, alerts and queued notifications that were stored
// before event text was masked. It looks at every one of them, once: asking the database
// for the ones that look as though they hold a credential would be quicker, and would
// leave for good whatever the question forgot.
func (s *Store) CleanEventText(ctx context.Context) (map[int64]*CleanedEvents, error) {
	done := map[int64]*CleanedEvents{}
	if s.eventMask == nil {
		return done, nil
	}
	// A collector that has not loaded the patterns an operator asked for would go over
	// everything without them and record that it was done.
	var outdated bool
	if err := s.pool.QueryRow(ctx, `
		SELECT EXISTS (SELECT 1 FROM config_masking_requests WHERE rules <> $1 AND requested_at > $2)`,
		s.masking.rules, s.masking.since).Scan(&outdated); err != nil || outdated {
		return done, err
	}
	of := func(tenantID int64) *CleanedEvents {
		if done[tenantID] == nil {
			done[tenantID] = &CleanedEvents{Devices: map[string]bool{}}
		}
		return done[tenantID]
	}
	if err := s.cleanEvents(ctx, of); err != nil {
		return done, err
	}
	if err := s.cleanAlerts(ctx, of); err != nil {
		return done, err
	}
	return done, s.cleanOutbox(ctx, of)
}

// EventMaskingDue reports whether every stored event has to be looked at: the rules have
// improved, or an operator has asked.
func (s *Store) EventMaskingDue(ctx context.Context) (bool, error) {
	var rev int
	err := s.pool.QueryRow(ctx, `SELECT rev FROM event_masking`).Scan(&rev)
	return rev < model.RedactRev, err
}

// eventOverlap is how many ids behind the newest a look starts from: a batch that took
// its ids before the last look may have been committed after it.
const eventOverlap = 20_000

func (s *Store) cleanEvents(ctx context.Context, of func(int64) *CleanedEvents) error {
	var (
		rev, asked  int
		from, until int64
		looked      *time.Time
		now         time.Time
	)
	if err := s.pool.QueryRow(ctx, `
		SELECT rev, asked, through_id, looked_at, now(),
		       COALESCE((SELECT last_value FROM pg_sequences
		                  WHERE format('%I.%I', schemaname, sequencename) = pg_get_serial_sequence('events', 'id')), 0)
		  FROM event_masking`).Scan(&rev, &asked, &from, &looked, &now, &until); err != nil {
		return fmt.Errorf("how far events have been masked: %w", err)
	}
	since := time.Time{}
	if rev < model.RedactRev || looked == nil {
		from = 0
	} else {
		from = max(0, from-eventOverlap)
		// Lets the database leave out the partitions that cannot hold anything new. An
		// event's time is the device's and may be a day out, but not a week.
		since = looked.Add(-7 * 24 * time.Hour)
	}

	rows, err := s.pool.Query(ctx, `
		SELECT id, time, tenant_id, COALESCE(NULLIF(hostname, ''), host(source_ip)), app_name, proc_id, msg_id, message, varbinds
		  FROM events
		 WHERE id > $1 AND id <= $2 AND time >= $3
		   AND (message <> '' OR varbinds <> '{}' OR app_name <> '')`, from, until, since)
	if err != nil {
		return fmt.Errorf("events to mask: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var (
			id, tenantID int64
			at           time.Time
			who, msg     string
			app, proc    string
			msgID        string
			raw          []byte
			vb           map[string]any
			vbMasked     bool
		)
		if err := rows.Scan(&id, &at, &tenantID, &who, &app, &proc, &msgID, &msg, &raw); err != nil {
			return err
		}
		appMasked, masked := s.maskTagged(app, msg)
		procMasked, idMasked := s.maskField(proc), s.maskField(msgID)
		if len(raw) > 2 && decodeJSON(raw, &vb) == nil {
			if vb, vbMasked = s.maskVarbinds(vb); vbMasked {
				if raw, err = json.Marshal(vb); err != nil {
					return err
				}
			}
		}
		if masked == msg && appMasked == app && procMasked == proc && idMasked == msgID && !vbMasked {
			continue
		}
		if _, err := s.pool.Exec(ctx, `UPDATE events SET message = $3, varbinds = $4, app_name = $5, proc_id = $6, msg_id = $7
			WHERE time = $1 AND id = $2`, at, id, masked, raw, appMasked, procMasked, idMasked); err != nil {
			return fmt.Errorf("mask an event: %w", err)
		}
		c := of(tenantID)
		c.Events++
		if !c.Devices[who] {
			c.Devices[who] = true
			if err := noteExposure(ctx, s.pool, tenantID, who, 1); err != nil {
				return err
			}
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	_, err = s.pool.Exec(ctx, `UPDATE event_masking SET rev = $1, through_id = $2, looked_at = $4 WHERE asked = $3`,
		model.RedactRev, until, asked, now)
	return err
}

func (s *Store) cleanAlerts(ctx context.Context, of func(int64) *CleanedEvents) error {
	rows, err := s.pool.Query(ctx, `
		SELECT id, tenant_id, summary, enrichment FROM alerts
		 WHERE enrichment ? 'sample'`)
	if err != nil {
		return fmt.Errorf("alerts to mask: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var (
			id, tenantID int64
			summary      string
			raw          []byte
			enr          map[string]any
		)
		if err := rows.Scan(&id, &tenantID, &summary, &raw); err != nil {
			return err
		}
		if err := decodeJSON(raw, &enr); err != nil {
			continue
		}
		masked := s.maskEvent(summary)
		enr, changed := s.maskVarbinds(enr)
		if masked == summary && !changed {
			continue
		}
		now, err := json.Marshal(enr)
		if err != nil {
			return err
		}
		// Unless the alert has moved on since it was read: the next look has it.
		if _, err := s.pool.Exec(ctx, `UPDATE alerts SET summary = $2, enrichment = $3
			WHERE id = $1 AND summary = $4 AND enrichment = $5`, id, masked, now, summary, raw); err != nil {
			return fmt.Errorf("mask an alert: %w", err)
		}
		of(tenantID).Alerts++
	}
	return rows.Err()
}

// cleanOutbox does the messages that quote an alert. One that has been sent is history;
// one that has not is about to be.
func (s *Store) cleanOutbox(ctx context.Context, of func(int64) *CleanedEvents) error {
	rows, err := s.pool.Query(ctx, `
		SELECT id, tenant_id, payload FROM notify_outbox
		 WHERE kind LIKE 'alert.%'`) // and not by alert_id, which goes when the alert does
	if err != nil {
		return fmt.Errorf("notifications to mask: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var (
			id, tenantID int64
			raw          []byte
			payload      any
		)
		if err := rows.Scan(&id, &tenantID, &raw); err != nil {
			return err
		}
		if err := decodeJSON(raw, &payload); err != nil {
			continue
		}
		payload, changed := s.maskJSON(payload)
		if !changed {
			continue
		}
		if raw, err = json.Marshal(payload); err != nil {
			return err
		}
		if _, err := s.pool.Exec(ctx, `UPDATE notify_outbox SET payload = $2 WHERE id = $1`, id, raw); err != nil {
			return fmt.Errorf("mask a notification: %w", err)
		}
		of(tenantID).Queued++
	}
	return rows.Err()
}

// decodeJSON is json.Unmarshal for something about to be written back: a 64-bit counter in
// it has to come out as it went in, and a float64 cannot hold one.
func decodeJSON(raw []byte, into any) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	return d.Decode(into)
}

// maskAlert masks an alert that quotes an event, on its way out. What an older collector
// stores is not looked at in the table for up to an hour.
func (s *Store) maskAlert(a *model.Alert) {
	if _, quotes := a.Enrichment["sample"]; !quotes || s.eventMask == nil {
		return
	}
	a.Summary = s.maskEvent(a.Summary)
	a.Enrichment, _ = s.maskVarbinds(a.Enrichment)
}

// maskJSON masks every string in a decoded JSON value.
func (s *Store) maskJSON(v any) (any, bool) {
	changed := false
	switch x := v.(type) {
	case string:
		masked := s.maskEvent(x)
		return masked, masked != x
	case []any:
		for i := range x {
			var c bool
			x[i], c = s.maskJSON(x[i])
			changed = changed || c
		}
	case map[string]any:
		for k := range x {
			var c bool
			x[k], c = s.maskJSON(x[k])
			changed = changed || c
		}
	}
	return v, changed
}
