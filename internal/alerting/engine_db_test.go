package alerting

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"testing"
	"time"

	"github.com/pratapdalai/vantage-nms/internal/config"
	"github.com/pratapdalai/vantage-nms/internal/notify"
	"github.com/pratapdalai/vantage-nms/internal/store"
)

// An alert that closes because its window is empty goes through none of the code that closes
// the others, and for a long time told nobody.
func TestAnEventAlertThatClosesWithItsWindowIsResolvedForThePagerToo(t *testing.T) {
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
	tenant := id(`INSERT INTO tenants (name, slug) VALUES ('engine lab', $1) RETURNING id`, fmt.Sprintf("engine-%d", time.Now().UnixNano()))
	t.Cleanup(func() { _, _ = st.Pool().Exec(ctx, `DELETE FROM tenants WHERE id = $1`, tenant) })
	device := id(`INSERT INTO devices (tenant_id, hostname, mgmt_ip) VALUES ($1, 'r1', '10.0.0.1') RETURNING id`, tenant)
	rule := id(`INSERT INTO alert_rules (tenant_id, name, kind, target_kind, metric, comparison, threshold, severity, window_sec, clear_mode, for_duration_sec, clear_duration_sec, event_match)
		VALUES ($1, 'r', 'event', 'device', 'event.count', 'gte', 1, 'major', 60, 'window', 0, 0, '{"kinds":["syslog"],"pattern":"NEVER SENT"}') RETURNING id`, tenant)
	channel := id(`INSERT INTO notify_channels (tenant_id, name, kind) VALUES ($1, 'ops', 'webhook') RETURNING id`, tenant)
	route := id(`INSERT INTO notify_routes (tenant_id, channel_id, name) VALUES ($1, $2, 'ops') RETURNING id`, tenant, channel)
	alert := func(state, reason string) int64 {
		return id(`INSERT INTO alerts (tenant_id, rule_id, device_id, fingerprint, severity, state, suppress_reason)
			VALUES ($1, $2, $3, $4, 'major', $4, $5) RETURNING id`, tenant, rule, device, state, reason)
	}
	told, withheld := alert("firing", ""), alert("suppressed", "maintenance_window")
	id(`INSERT INTO notify_outbox (tenant_id, channel_id, route_id, kind, alert_id, payload, state, sent_at) VALUES ($1, $2, $3, 'alert.fire', $4, '{}', 'sent', now()) RETURNING id`,
		tenant, channel, route, told)

	e := New(st, config.AlertingConfig{Interval: time.Minute, DataWindow: 5 * time.Minute}, quiet)
	e.SetNotifier(notify.NewEnqueuer(st, notify.DefaultConfig(), quiet))
	rep, err := e.EvaluateOnce(ctx, tenant)
	if err != nil || rep.Resolved != 2 {
		t.Fatalf("%+v, %v", rep, err)
	}
	if n := id(`SELECT count(*) FROM notify_outbox WHERE alert_id = $1 AND kind = 'alert.resolve'`, told); n != 1 {
		t.Errorf("%d resolves are recorded for the alert that was firing, want 1", n)
	}
	if n := id(`SELECT count(*) FROM notify_outbox WHERE alert_id = $1`, withheld); n != 0 {
		t.Errorf("%d messages are recorded for the alert that was withheld", n)
	}
}
