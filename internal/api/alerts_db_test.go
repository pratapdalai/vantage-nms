package api

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/pratapdalai/vantage-nms/internal/auth"
	"github.com/pratapdalai/vantage-nms/internal/notify"
	"github.com/pratapdalai/vantage-nms/internal/store"
)

// A request can reach a server that does not deliver notifications. Whoever was paged by
// another server is to hear of it all the same.
func TestAcknowledgingAndClosingIsRecordedOnAServerThatDeliversNothing(t *testing.T) {
	dsn := os.Getenv("VANTAGE_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("VANTAGE_TEST_DATABASE_URL is not set")
	}
	ctx, quiet := context.Background(), slog.New(slog.NewTextHandler(io.Discard, nil))
	st, err := store.Open(ctx, dsn, quiet)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	id := func(sql string, args ...any) (id int64) {
		t.Helper()
		if err := st.Pool().QueryRow(ctx, sql, args...).Scan(&id); err != nil {
			t.Fatalf("%v\n%s", err, sql)
		}
		return id
	}
	tenant := id(`INSERT INTO tenants (name, slug) VALUES ('api lab', $1) RETURNING id`, fmt.Sprintf("api-%d", time.Now().UnixNano()))
	t.Cleanup(func() { _, _ = st.Pool().Exec(ctx, `DELETE FROM tenants WHERE id = $1`, tenant) })
	device := id(`INSERT INTO devices (tenant_id, hostname, mgmt_ip) VALUES ($1, 'r1', '10.0.0.1') RETURNING id`, tenant)
	rule := id(`INSERT INTO alert_rules (tenant_id, name, target_kind, metric, comparison, threshold) VALUES ($1, 'r', 'device', 'm', 'gt', 1) RETURNING id`, tenant)
	channel := id(`INSERT INTO notify_channels (tenant_id, name, kind) VALUES ($1, 'pager', 'pagerduty') RETURNING id`, tenant)
	id(`INSERT INTO notify_routes (tenant_id, channel_id, name, on_ack) VALUES ($1, $2, 'pager', true) RETURNING id`, tenant, channel)
	alert := id(`INSERT INTO alerts (tenant_id, rule_id, device_id, fingerprint, severity, state) VALUES ($1, $2, $3, 'f', 'major', 'firing') RETURNING id`, tenant, rule, device)

	s := &Server{d: Deps{Store: st, Log: quiet, Enqueuer: notify.NewEnqueuer(st, notify.DefaultConfig(), quiet)}}
	for _, step := range []struct {
		kind   string
		handle http.HandlerFunc
	}{{"alert.ack", s.handleAckAlert}, {"alert.resolve", s.handleCloseAlert}} {
		route := chi.NewRouteContext()
		route.URLParams.Add("id", strconv.FormatInt(alert, 10))
		r := httptest.NewRequest(http.MethodPost, "/", nil)
		r = r.WithContext(context.WithValue(context.WithValue(r.Context(), chi.RouteCtxKey, route),
			claimsKey, &auth.Claims{TenantID: tenant, Email: "asha@example.net", Role: "operator"}))
		w := httptest.NewRecorder()
		step.handle(w, r)
		if w.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", step.kind, w.Code, w.Body)
		}
		if n := id(`SELECT count(*) FROM notify_outbox WHERE alert_id = $1 AND kind = $2 AND state = 'pending' AND payload->>'actor' = 'asha@example.net'`, alert, step.kind); n != 1 {
			t.Errorf("%d messages of kind %s are waiting to be delivered, want 1", n, step.kind)
		}
	}
}
