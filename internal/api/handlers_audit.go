package api

import (
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/pratapdalai/vantage-nms/internal/model"
	"github.com/pratapdalai/vantage-nms/internal/store"
)

// The audit trail's reader is not the person who wrote it. They are looking into
// something that already happened, often under time pressure, often to decide whether
// to trust what the rest of the product told them. So the surface here is built around
// the three questions actually asked of a trail -- what happened to this thing, what
// did this person do, and what happened in this window -- rather than around the table.

// auditClassification hands the store the action groups it filters by. The store does
// not import model, so which actions count as security- or suppression-related arrives
// as data and stays defined in exactly one place.
func auditClassification() store.AuditClassification {
	var c store.AuditClassification
	for _, a := range model.AuditCatalog() {
		if a.Security {
			c.Security = append(c.Security, a.Code)
		}
		if a.Silences {
			c.Silencing = append(c.Silencing, a.Code)
		}
	}
	return c
}

// parseAuditFilter turns query parameters into a filter, rejecting anything that could
// not match rather than returning an empty page.
//
// That distinction is the whole point. An empty audit page reads as "this did not
// happen", which is a conclusion -- and handing someone that conclusion because they
// misspelled a filter value is the worst thing this screen can do. A filter naming an
// action the product cannot emit is a typo, not a finding, and it is reported as one.
func parseAuditFilter(r *http.Request, now time.Time) (store.AuditFilter, error) {
	q := r.URL.Query()
	f := store.AuditFilter{
		Actor:      strings.TrimSpace(q.Get("actor")),
		ObjectKind: strings.TrimSpace(q.Get("object_kind")),
		ObjectID:   strings.TrimSpace(q.Get("object_id")),
		Query:      strings.TrimSpace(q.Get("q")),
		Security:   queryBoolPtr(r, "security"),
		Silences:   queryBoolPtr(r, "silences"),
		Limit:      queryInt(r, "limit", 100),
	}

	if a := strings.TrimSpace(q.Get("action")); a != "" {
		if !model.KnownAuditAction(a) {
			return f, fmt.Errorf("unknown action %q", a)
		}
		f.Actions = []string{a}
	}
	if c := strings.TrimSpace(q.Get("category")); c != "" {
		if !model.KnownAuditCategory(c) {
			return f, fmt.Errorf("unknown category %q", c)
		}
		in := model.AuditActionsIn(c)
		if len(f.Actions) > 0 {
			// Both given: the action must be in the category, or the two filters
			// contradict and would silently return nothing.
			if !containsString(in, f.Actions[0]) {
				return f, fmt.Errorf("action %q is not in category %q", f.Actions[0], c)
			}
		} else {
			f.Actions = in
		}
	}

	// window is the ordinary case ("the last 7 days"); since/until override it when the
	// reader has an exact period, which is what a compliance request looks like.
	if w := strings.TrimSpace(q.Get("window")); w != "" {
		d, err := time.ParseDuration(w)
		if err != nil || d <= 0 {
			return f, fmt.Errorf("invalid window %q", w)
		}
		f.Since = now.Add(-d)
	}
	var err error
	if f.Since, err = overrideTime(q.Get("since"), f.Since); err != nil {
		return f, fmt.Errorf("invalid since: %w", err)
	}
	if f.Until, err = overrideTime(q.Get("until"), f.Until); err != nil {
		return f, fmt.Errorf("invalid until: %w", err)
	}
	if !f.Since.IsZero() && !f.Until.IsZero() && !f.Until.After(f.Since) {
		return f, errors.New("until must be after since")
	}

	if cur := strings.TrimSpace(q.Get("cursor")); cur != "" {
		at, id, err := decodeAuditCursor(cur)
		if err != nil {
			return f, err
		}
		f.CursorAt, f.CursorID = at, id
	}
	return f, nil
}

func overrideTime(raw string, cur time.Time) (time.Time, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return cur, nil
	}
	t, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return cur, errors.New("expected an RFC3339 timestamp")
	}
	return t, nil
}

func containsString(hay []string, needle string) bool {
	for _, h := range hay {
		if h == needle {
			return true
		}
	}
	return false
}

// The cursor addresses a row by (at, id). It is encoded as one opaque-looking string so
// the client passes back what it was given instead of reassembling it, which is how
// paging bugs that skip rows get introduced.
func encodeAuditCursor(at time.Time, id int64) string {
	return fmt.Sprintf("%d.%d", at.UTC().UnixMicro(), id)
}

func decodeAuditCursor(s string) (time.Time, int64, error) {
	micro, idStr, ok := strings.Cut(s, ".")
	if !ok {
		return time.Time{}, 0, errors.New("malformed cursor")
	}
	m, err := strconv.ParseInt(micro, 10, 64)
	if err != nil {
		return time.Time{}, 0, errors.New("malformed cursor")
	}
	id, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil {
		return time.Time{}, 0, errors.New("malformed cursor")
	}
	return time.UnixMicro(m).UTC(), id, nil
}

// auditEntryView decorates a stored row with the catalog's reading of it, so the client
// does not have to carry a copy of the vocabulary.
type auditEntryView struct {
	store.AuditEntry
	Label    string `json:"label"`
	Category string `json:"category"`
	Security bool   `json:"security"`
	Silences bool   `json:"silences"`
	// Known is false for a code this build does not recognise. The row is still
	// returned -- a row written by a newer build is precisely the row an investigation
	// wants -- and the client marks it rather than hiding it.
	Known bool `json:"known"`
}

func decorateAudit(entries []store.AuditEntry) []auditEntryView {
	out := make([]auditEntryView, 0, len(entries))
	for _, e := range entries {
		info, known := model.LookupAuditAction(e.Action)
		out = append(out, auditEntryView{
			AuditEntry: e,
			Label:      info.Label,
			Category:   info.Category,
			Security:   info.Security,
			Silences:   info.Silences,
			Known:      known,
		})
	}
	return out
}

func (s *Server) handleAudit(w http.ResponseWriter, r *http.Request) {
	f, err := parseAuditFilter(r, time.Now())
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	page, err := s.d.Store.ListAuditPage(r.Context(), tenantOf(r), f, auditClassification())
	if err != nil {
		writeStoreError(w, err)
		return
	}
	resp := map[string]any{
		"entries":  decorateAudit(page.Entries),
		"has_more": page.HasMore,
	}
	if page.HasMore {
		resp["next_cursor"] = encodeAuditCursor(page.NextAt, page.NextID)
	}
	writeJSON(w, http.StatusOK, resp)
}

// handleAuditCatalog publishes the vocabulary: every action the product can record,
// whether or not it has happened here yet.
func (s *Server) handleAuditCatalog(w http.ResponseWriter, r *http.Request) {
	catalog := model.AuditCatalog()
	seen := map[string]bool{}
	var categories []string
	for _, a := range catalog {
		if !seen[a.Category] {
			seen[a.Category] = true
			categories = append(categories, a.Category)
		}
	}
	sort.Strings(categories)
	writeJSON(w, http.StatusOK, map[string]any{
		"actions":    catalog,
		"categories": categories,
	})
}

// handleAuditActivity returns per-day counts for the window above the table.
func (s *Server) handleAuditActivity(w http.ResponseWriter, r *http.Request) {
	days := queryInt(r, "days", 30)
	if days < 1 || days > 365 {
		writeError(w, http.StatusBadRequest, "days must be between 1 and 365")
		return
	}
	since := time.Now().AddDate(0, 0, -days).Truncate(24 * time.Hour)
	buckets, err := s.d.Store.AuditActivityByDay(r.Context(), tenantOf(r), since)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	if buckets == nil {
		buckets = []store.AuditActivity{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"buckets": buckets, "days": days})
}

// handleAuditObject returns one object's history, oldest first.
func (s *Server) handleAuditObject(w http.ResponseWriter, r *http.Request) {
	kind := strings.TrimSpace(r.URL.Query().Get("object_kind"))
	id := strings.TrimSpace(r.URL.Query().Get("object_id"))
	if kind == "" || id == "" {
		writeError(w, http.StatusBadRequest, "object_kind and object_id are both required")
		return
	}
	entries, err := s.d.Store.AuditObjectHistory(r.Context(), tenantOf(r), kind, id, queryInt(r, "limit", 200))
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"entries": decorateAudit(entries)})
}

// ---------------------------------------------------------------------------
// Export
// ---------------------------------------------------------------------------

// csvSafe neutralises spreadsheet formula injection.
//
// An audit export exists to be opened in a spreadsheet by someone outside the NOC, and
// much of what it contains was typed by a user: device hostnames, maintenance window
// names, discovery seeds. Excel and Sheets treat a cell beginning =, +, - or @ as a
// formula, so a device named =cmd|'/c calc'!A1 becomes code when the auditor opens the
// file. Prefixing with an apostrophe means the cell no longer begins with a formula
// character, so nothing is evaluated. On CSV import the apostrophe stays visible as a
// literal character rather than being absorbed as a text marker the way a typed one is
// -- a visible apostrophe on four rows is the right trade against arbitrary evaluation.
func csvSafe(s string) string {
	if s == "" {
		return s
	}
	switch s[0] {
	case '=', '+', '-', '@', '\t', '\r':
		return "'" + s
	}
	return s
}

// handleAuditExport writes the filtered trail as CSV.
//
// It exports what the reader is looking at, not the whole table: an export that ignores
// the filters forces the recipient to redo the search in a spreadsheet, and an export
// of an unbounded table is a denial of service wearing a download icon.
func (s *Server) handleAuditExport(w http.ResponseWriter, r *http.Request) {
	f, err := parseAuditFilter(r, time.Now())
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	// The cursor is meaningless for an export and the limit is raised, but it is still
	// bounded: this is a report, not a backup. Whoever needs the entire trail should be
	// taking a database dump, which is also the only form of it that can be shown to be
	// complete.
	f.CursorAt, f.CursorID = time.Time{}, 0
	f.Limit = queryInt(r, "limit", 5000)
	if f.Limit > 50000 {
		f.Limit = 50000
	}

	var all []store.AuditEntry
	class := auditClassification()
	for len(all) < f.Limit {
		pageFilter := f
		pageFilter.Limit = 500
		if n := f.Limit - len(all); n < 500 {
			pageFilter.Limit = n
		}
		page, err := s.d.Store.ListAuditPage(r.Context(), tenantOf(r), pageFilter, class)
		if err != nil {
			writeStoreError(w, err)
			return
		}
		all = append(all, page.Entries...)
		if !page.HasMore {
			break
		}
		f.CursorAt, f.CursorID = page.NextAt, page.NextID
	}

	stamp := time.Now().UTC().Format("20060102-150405")
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition",
		fmt.Sprintf("attachment; filename=\"vantage-audit-%s.csv\"", stamp))
	// The export is a point-in-time extract of an append-only log; caching it would
	// hand a later reader an answer to an earlier question.
	w.Header().Set("Cache-Control", "no-store")

	cw := csv.NewWriter(w)
	defer cw.Flush()

	_ = cw.Write([]string{
		"id", "at_utc", "actor", "action", "action_label", "category",
		"security", "silences_reporting", "object_kind", "object_id", "source_ip", "detail",
	})
	for _, e := range all {
		info, _ := model.LookupAuditAction(e.Action)
		detail := ""
		if len(e.Detail) > 0 {
			if b, err := json.Marshal(e.Detail); err == nil {
				detail = string(b)
			}
		}
		_ = cw.Write([]string{
			strconv.FormatInt(e.ID, 10),
			e.At.UTC().Format(time.RFC3339),
			csvSafe(e.Actor),
			csvSafe(e.Action),
			csvSafe(info.Label),
			info.Category,
			strconv.FormatBool(info.Security),
			strconv.FormatBool(info.Silences),
			csvSafe(e.ObjectKind),
			csvSafe(e.ObjectID),
			csvSafe(e.SourceIP),
			csvSafe(detail),
		})
	}
}
