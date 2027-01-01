package store

import (
	"context"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/pratapdalai/vantage-nms/internal/model"
)

// The sweep runs every few seconds for as long as the product is used, so it must not read
// what the years have left in its tables.
func TestTheSweepForUntoldEndingsReadsOnlyWhatIsRecent(t *testing.T) {
	l := newFlowLab(t)
	ctx := context.Background()
	t.Cleanup(func() { l.exec(`DELETE FROM notify_outbox WHERE tenant_id = $1`, l.tenant) })
	const old, limit = 10000, 25
	dev := l.device("r1", "10.0.0.1")
	rule := l.id(`INSERT INTO alert_rules (tenant_id, name, target_kind, metric, comparison, threshold) VALUES ($1, 'r', 'device', 'm', 'gt', 1) RETURNING id`, l.tenant)
	ch := l.id(`INSERT INTO notify_channels (tenant_id, name, kind) VALUES ($1, 'c', 'webhook') RETURNING id`, l.tenant)
	route := l.id(`INSERT INTO notify_routes (tenant_id, channel_id, name) VALUES ($1, $2, 'r') RETURNING id`, l.tenant, ch)
	// For other devices, as where each site has a route of its own.
	l.exec(`INSERT INTO notify_routes (tenant_id, channel_id, name) SELECT $1, $2, 'other ' || i FROM generate_series(1, 20) i`, l.tenant, ch)
	add := func(prefix string, n int, ago string) {
		l.exec(`INSERT INTO alerts (tenant_id, rule_id, device_id, fingerprint, severity, state, starts_at, resolved_at)
			SELECT $1, $2, $3, $4 || i, 'major', 'resolved', now() - $5::interval, now() - $5::interval FROM generate_series(1, $6::int) i`,
			l.tenant, rule, dev, prefix, ago, n)
		l.exec(`INSERT INTO notify_outbox (tenant_id, channel_id, route_id, kind, alert_id, payload, state, created_at, sent_at)
			SELECT $1, $2, $3, 'alert.fire', id, '{}', 'sent', starts_at, starts_at FROM alerts WHERE tenant_id = $1 AND fingerprint LIKE $4 || '%'`,
			l.tenant, ch, route, prefix)
	}
	add("old ", old, "30 days")
	add("new ", 2*limit, "10 minutes")
	l.exec(`ANALYZE alerts, notify_outbox, incidents, notify_routes, notify_channels`)

	plan := l.plan(untoldEndings, l.tenant, (2 * time.Hour).String(), 1000)
	for _, index := range []string{"alerts_resolved_idx", "notify_outbox_announced_idx"} {
		if !strings.Contains(plan, index) {
			t.Errorf("%s is not used", index)
		}
	}
	if m := regexp.MustCompile(`Seq Scan on (alerts|notify_outbox)\b`).FindString(plan); m != "" {
		t.Error(m)
	}
	// What was looked at, by any scan, is in proportion to what is recent.
	for _, m := range regexp.MustCompile(`actual time=\S+ rows=(\d+)\S* loops=1\)`).FindAllStringSubmatch(plan, -1) {
		if n, _ := strconv.Atoi(m[1]); n > 10*limit {
			t.Errorf("%d rows were read, of which %d are recent", n, 2*limit)
		}
	}
	if n := looksInTheOutbox(plan); n > 3*2*limit { // the messages, the alert of each, and what follows them
		t.Errorf("looked into the outbox %d times for %d alerts", n, 2*limit)
	}
	if t.Failed() {
		t.Log(plan)
	}

	// A piece at a time, and the pieces add up to all of it and no more.
	seen := map[int64]bool{}
	for range 3 {
		got, err := l.UntoldEndings(ctx, l.tenant, 2*time.Hour, limit)
		if err != nil {
			t.Fatal(err)
		}
		if len(got) > limit {
			t.Fatalf("%d at once, and the limit is %d", len(got), limit)
		}
		for _, p := range got {
			if p.Kind != model.NotifyAlertResolve || p.RouteID != route || seen[p.AlertID] {
				t.Fatalf("%+v, seen before: %v", p, seen[p.AlertID])
			}
			seen[p.AlertID] = true
			if _, _, err := l.Enqueue(ctx, model.OutboxItem{TenantID: l.tenant, ChannelID: ch, RouteID: route, Kind: p.Kind, AlertID: &p.AlertID}); err != nil {
				t.Fatal(err)
			}
		}
	}
	if len(seen) != 2*limit {
		t.Errorf("%d alerts were found, want the %d recent ones", len(seen), 2*limit)
	}
}

func (l *flowLab) plan(sql string, args ...any) string {
	l.t.Helper()
	rows, err := l.pool.Query(context.Background(), `EXPLAIN (ANALYZE, BUFFERS) `+sql, args...)
	if err != nil {
		l.t.Fatal(err)
	}
	lines, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		l.t.Fatal(err)
	}
	return strings.Join(lines, "\n")
}

// looksInTheOutbox is how many searches of an index of it a plan has made.
func looksInTheOutbox(plan string) (n int) {
	for _, m := range regexp.MustCompile(`Scan using \S+ on notify_outbox \S+ .*loops=(\d+)\)`).FindAllStringSubmatch(plan, -1) {
		loops, _ := strconv.Atoi(m[1])
		n += loops
	}
	return n
}

// Most pairs of a route and an alert never get a message where routes are for one site each, and
// the sweep must not look for it again and again.
func TestTheSweepForAlertsLooksOnceForEachAlert(t *testing.T) {
	l := newFlowLab(t)
	t.Cleanup(func() { l.exec(`DELETE FROM notify_outbox WHERE tenant_id = $1`, l.tenant) })
	const alerts = 200
	dev := l.device("r1", "10.0.0.1")
	rule := l.id(`INSERT INTO alert_rules (tenant_id, name, target_kind, metric, comparison, threshold) VALUES ($1, 'r', 'device', 'm', 'gt', 1) RETURNING id`, l.tenant)
	ch := l.id(`INSERT INTO notify_channels (tenant_id, name, kind) VALUES ($1, 'c', 'webhook') RETURNING id`, l.tenant)
	l.exec(`INSERT INTO notify_routes (tenant_id, channel_id, name) SELECT $1, $2, 'route ' || i FROM generate_series(1, 20) i`, l.tenant, ch)
	l.exec(`INSERT INTO alerts (tenant_id, rule_id, device_id, fingerprint, severity, state, starts_at)
		SELECT $1, $2, $3, 'alert ' || i, 'major', 'firing', now() FROM generate_series(1, $4::int) i`, l.tenant, rule, dev, alerts)
	l.exec(`INSERT INTO notify_outbox (tenant_id, channel_id, route_id, kind, alert_id, payload, state)
		SELECT $1, $2, r.id, 'alert.fire', a.id, '{}', 'sent' FROM alerts a, notify_routes r WHERE a.tenant_id = $1 AND r.tenant_id = $1 AND r.name <> 'route 7'`, l.tenant, ch)
	l.exec(`ANALYZE alerts, notify_outbox, devices`)

	plan := l.plan(untoldAlertsSQL(`'alert.fire'`), l.tenant, (2 * time.Hour).String(), "firing")
	if n := looksInTheOutbox(plan); n == 0 || n > alerts {
		t.Errorf("looked into the outbox %d times for %d alerts\n%s", n, alerts, plan)
	}
	found, err := l.UnnotifiedFiringAlerts(context.Background(), l.tenant, 2*time.Hour, 1000)
	if err != nil || len(found) != alerts {
		t.Errorf("%d alerts were found, want %d for the one route that has none: %v", len(found), alerts, err)
	}

	// The same for the routes that ask only for the end of alerts.
	l.exec(`UPDATE alerts SET state = 'resolved', fired_at = now(), resolved_at = clock_timestamp() + interval '1 minute' WHERE tenant_id = $1`, l.tenant)
	l.exec(`UPDATE notify_routes SET on_fire = false, on_incident = false WHERE tenant_id = $1`, l.tenant)
	l.exec(`UPDATE notify_outbox SET kind = 'alert.resolve' WHERE tenant_id = $1`, l.tenant)
	l.exec(`ANALYZE alerts, notify_outbox`)
	plan = l.plan(untoldEndingsAlone, l.tenant, (2 * time.Hour).String())
	if n := looksInTheOutbox(plan); n == 0 || n > alerts {
		t.Errorf("looked into the outbox %d times for the end of %d alerts\n%s", n, alerts, plan)
	}
	found, err = l.UntoldEndingsAlone(context.Background(), l.tenant, 2*time.Hour, 1000)
	if err != nil || len(found) != alerts {
		t.Errorf("the end of %d alerts was found, want %d for the one route that has none: %v", len(found), alerts, err)
	}
}
