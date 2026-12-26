package api

import (
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/pratapdalai/vantage-nms/internal/model"
)

// A filter that cannot match must be refused, because an empty audit page is not a
// neutral result: it is read as "this did not happen".
func TestParseAuditFilterRejectsUnmatchableFilters(t *testing.T) {
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)

	cases := []struct {
		name  string
		query string
		want  string
	}{
		{"unknown action", "action=maintenance.ended", "unknown action"},
		{"unknown category", "category=netflow", "unknown category"},
		{"action outside category", "action=auth.login&category=devices", "not in category"},
		{"until before since", "since=2026-12-26T00:00:00Z&until=2026-12-25T00:00:00Z", "until must be after since"},
		{"until equals since", "since=2026-12-26T00:00:00Z&until=2026-12-26T00:00:00Z", "until must be after since"},
		{"non-rfc3339 since", "since=yesterday", "invalid since"},
		{"non-rfc3339 until", "until=26/12/2026", "invalid until"},
		{"negative window", "window=-4h", "invalid window"},
		{"zero window", "window=0s", "invalid window"},
		{"unparseable window", "window=soon", "invalid window"},
		{"malformed cursor", "cursor=abc", "malformed cursor"},
		{"cursor without id", "cursor=1766750400000000", "malformed cursor"},
		{"cursor with bad id", "cursor=1766750400000000.x", "malformed cursor"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest("GET", "/api/v1/audit?"+tc.query, nil)
			_, err := parseAuditFilter(r, now)
			if err == nil {
				t.Fatalf("query %q was accepted; it can never match", tc.query)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error = %q, want it to mention %q", err.Error(), tc.want)
			}
		})
	}
}

func TestParseAuditFilterAccepts(t *testing.T) {
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)

	t.Run("empty asks for the newest page of everything", func(t *testing.T) {
		r := httptest.NewRequest("GET", "/api/v1/audit", nil)
		f, err := parseAuditFilter(r, now)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(f.Actions) != 0 || !f.Since.IsZero() || !f.Until.IsZero() || f.CursorID != 0 {
			t.Errorf("empty query produced constraints: %+v", f)
		}
		if f.Limit != 100 {
			t.Errorf("default limit = %d, want 100", f.Limit)
		}
	})

	t.Run("category expands to its actions", func(t *testing.T) {
		r := httptest.NewRequest("GET", "/api/v1/audit?category=suppression", nil)
		f, err := parseAuditFilter(r, now)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		want := model.AuditActionsIn(model.AuditCatSuppression)
		if len(f.Actions) != len(want) {
			t.Fatalf("got %d actions, want %d: %v", len(f.Actions), len(want), f.Actions)
		}
		for i := range want {
			if f.Actions[i] != want[i] {
				t.Errorf("action[%d] = %q, want %q", i, f.Actions[i], want[i])
			}
		}
	})

	t.Run("action inside category is kept, not widened", func(t *testing.T) {
		r := httptest.NewRequest("GET", "/api/v1/audit?action=maintenance.create&category=suppression", nil)
		f, err := parseAuditFilter(r, now)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(f.Actions) != 1 || f.Actions[0] != model.AuditMaintCreate {
			t.Errorf("actions = %v, want just maintenance.create", f.Actions)
		}
	})

	t.Run("window sets since relative to now", func(t *testing.T) {
		r := httptest.NewRequest("GET", "/api/v1/audit?window=24h", nil)
		f, err := parseAuditFilter(r, now)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !f.Since.Equal(now.Add(-24 * time.Hour)) {
			t.Errorf("since = %v, want %v", f.Since, now.Add(-24*time.Hour))
		}
	})

	t.Run("since overrides window", func(t *testing.T) {
		r := httptest.NewRequest("GET", "/api/v1/audit?window=24h&since=2026-01-01T00:00:00Z", nil)
		f, err := parseAuditFilter(r, now)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if f.Since.Year() != 2026 || f.Since.Month() != time.January {
			t.Errorf("since = %v, want the explicit January date", f.Since)
		}
	})

	t.Run("security and silences are three-valued", func(t *testing.T) {
		r := httptest.NewRequest("GET", "/api/v1/audit", nil)
		f, _ := parseAuditFilter(r, now)
		if f.Security != nil || f.Silences != nil {
			t.Error("absent flags must mean no constraint, not false")
		}

		r = httptest.NewRequest("GET", "/api/v1/audit?silences=false", nil)
		f, _ = parseAuditFilter(r, now)
		if f.Silences == nil || *f.Silences {
			t.Errorf("silences=false must be a constraint meaning false, got %v", f.Silences)
		}
	})
}

// The cursor is handed to the client and handed back. If it does not survive the round
// trip exactly, paging silently skips or repeats rows -- and a skipped row in an audit
// trail is the one failure this screen must not have.
func TestAuditCursorRoundTrip(t *testing.T) {
	cases := []time.Time{
		time.Date(2026, 12, 26, 11, 22, 33, 456789000, time.UTC),
		time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		time.Date(2026, 6, 15, 23, 59, 59, 999999000, time.UTC),
	}
	for _, at := range cases {
		enc := encodeAuditCursor(at, 4812)
		gotAt, gotID, err := decodeAuditCursor(enc)
		if err != nil {
			t.Fatalf("decode(%q): %v", enc, err)
		}
		if !gotAt.Equal(at) {
			t.Errorf("at round trip: got %v, want %v (via %q)", gotAt, at, enc)
		}
		if gotID != 4812 {
			t.Errorf("id round trip: got %d, want 4812", gotID)
		}
	}
}

// An export is opened in a spreadsheet by someone outside the NOC, and much of what it
// contains was typed by a user.
func TestCSVSafeNeutralisesFormulas(t *testing.T) {
	dangerous := []string{
		`=cmd|'/c calc'!A1`,
		`+1+1`,
		`-1+1`,
		`@SUM(A1:A9)`,
		"\tlead-tab",
	}
	for _, s := range dangerous {
		got := csvSafe(s)
		if !strings.HasPrefix(got, "'") {
			t.Errorf("csvSafe(%q) = %q; a spreadsheet will evaluate it", s, got)
		}
		if got[1:] != s {
			t.Errorf("csvSafe(%q) altered the value: %q", s, got)
		}
	}

	for _, s := range []string{"core-sw-01", "maintenance window", "192.0.2.1", ""} {
		if got := csvSafe(s); got != s {
			t.Errorf("csvSafe(%q) = %q; ordinary values must pass through unchanged", s, got)
		}
	}
}

// Every action the writers can emit must be describable by the readers, or a row
// arrives on screen with no label.
func TestEveryCatalogActionDecorates(t *testing.T) {
	for _, a := range model.AuditCatalog() {
		info, known := model.LookupAuditAction(a.Code)
		if !known {
			t.Errorf("catalog lists %q but lookup does not know it", a.Code)
		}
		if info.Label == "" {
			t.Errorf("action %q decorates with an empty label", a.Code)
		}
	}
}
