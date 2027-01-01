#!/usr/bin/env bash
# Proves the product's central claim against a live database.
#
# Builds a nine-device campus in the inventory, breaks the core, and checks that the
# alerting engine reports ONE fault rather than nine — with every withheld alert
# naming the device it was attributed to.
#
# This is the behaviour the whole architecture exists to produce. The unit tests cover
# the dependency tree in isolation; this covers the tree, the store, the alerting state
# machine and the API together, against real PostgreSQL.
#
# Usage:
#   VANTAGE_DATABASE_URL=postgres://...  scripts/verify-suppression.sh
#   PSQL=/path/to/psql                   (optional, if psql is not on PATH)
#   ADMIN_EMAIL=... ADMIN_PASSWORD=...   (required if the database already has users:
#                                         the server bootstraps an admin only into an
#                                         empty users table, by design)

set -uo pipefail

# Every run brings a key of its own to a database that may have seen another, and starts
# servers one after the other that must not wait for the last one to be given up.
export VANTAGE_NEW_KEY=true VANTAGE_CLUSTER_HEARTBEAT=500ms VANTAGE_CLUSTER_DEAD_AFTER=2s

BIN="${BIN:-./bin/vantaged.exe}"
[ -x "$BIN" ] || BIN=./bin/vantaged
PSQL="${PSQL:-psql}"
PORT="${PORT:-18081}"
BASE="http://127.0.0.1:${PORT}/api/v1"
EMAIL="${ADMIN_EMAIL:-suppression@local}"
PASSWORD="${ADMIN_PASSWORD:-suppression-password-123}"
SCRATCH="$(mktemp -d)"
COOKIES="${SCRATCH}/cookies"
LOG="${SCRATCH}/server.log"

pass=0; fail=0
say()  { printf '\n\033[1m%s\033[0m\n' "$*"; }
ok()   { pass=$((pass+1)); printf '  \033[32m✓\033[0m %s\n' "$*"; }
bad()  { fail=$((fail+1)); printf '  \033[31m✗\033[0m %s\n' "$*"; }
q()    { "$PSQL" "$VANTAGE_DATABASE_URL" -tAc "$1"; }

[ -n "${VANTAGE_DATABASE_URL:-}" ] || { echo "VANTAGE_DATABASE_URL is not set" >&2; exit 2; }
command -v "$PSQL" >/dev/null 2>&1 || { echo "psql not found; set PSQL=" >&2; exit 2; }

cleanup() {
  # Put the hold-down back whatever happened. Leaving it at zero would configure the
  # install to page on a single bad sample -- the behaviour this product exists to
  # avoid -- and would fail verify-e2e.sh on the same database afterwards.
  if [ -n "${saved_for:-}" ] && [ -n "${saved_clear:-}" ]; then
    q "UPDATE alert_rules SET for_duration_sec=${saved_for},
       clear_duration_sec=${saved_clear} WHERE metric='icmp.reachable';" >/dev/null 2>&1
  fi
  if [ -n "${saved_snmp_for:-}" ] && [ -n "${saved_snmp_clear:-}" ]; then
    q "UPDATE alert_rules SET for_duration_sec=${saved_snmp_for},
       clear_duration_sec=${saved_snmp_clear} WHERE metric='snmp.reachable';" >/dev/null 2>&1
  fi
  [ -n "${SERVER_PID:-}" ] && kill "$SERVER_PID" 2>/dev/null
  wait "${SERVER_PID:-}" 2>/dev/null
  rm -rf "$SCRATCH"
}
trap cleanup EXIT

# An existing install will not bootstrap a second admin, so say so plainly rather than
# letting every authenticated assertion fail with a confusing 401.
existing_users="$(q "SELECT count(*) FROM users" 2>/dev/null || echo 0)"
if [ "${existing_users:-0}" != "0" ] && [ -z "${ADMIN_EMAIL:-}" ]; then
  echo "This database already has ${existing_users} user(s), so the server will not" >&2
  echo "bootstrap another admin. Re-run with the credentials of an existing one:" >&2
  echo "  ADMIN_EMAIL=you@example.com ADMIN_PASSWORD=... scripts/verify-suppression.sh" >&2
  exit 2
fi

say "1. Server (poller disabled — this test supplies the measurements itself)"
VANTAGE_LISTEN=":${PORT}" \
VANTAGE_KEY_FILE="${SCRATCH}/kek.key" \
VANTAGE_BOOTSTRAP_EMAIL="$EMAIL" \
VANTAGE_BOOTSTRAP_PASSWORD="$PASSWORD" \
VANTAGE_POLLER_ENABLED=false \
VANTAGE_DISCOVERY_ENABLED=false \
VANTAGE_ALERTING_INTERVAL=3s \
  "$BIN" >"$LOG" 2>&1 &
SERVER_PID=$!
for _ in $(seq 1 40); do
  curl -sf "http://127.0.0.1:${PORT}/api/v1/health" >/dev/null 2>&1 && break
  kill -0 "$SERVER_PID" 2>/dev/null || { bad "server exited:"; tail -15 "$LOG"; exit 1; }
  sleep 0.5
done
curl -sf "http://127.0.0.1:${PORT}/api/v1/health" >/dev/null \
  && ok "running on :${PORT}" || { bad "never healthy"; tail -15 "$LOG"; exit 1; }

if curl -s -c "$COOKIES" -X POST -H 'Content-Type: application/json' \
     -d "{\"email\":\"${EMAIL}\",\"password\":\"${PASSWORD}\"}" \
     "${BASE}/auth/login" | grep -q '"token"'; then
  ok "authenticated as ${EMAIL}"
else
  bad "login failed for ${EMAIL} — set ADMIN_EMAIL and ADMIN_PASSWORD"
  exit 1
fi

say "2. Build a nine-device campus"
# core1 ─┬─ dist1 ─┬─ acc1, acc2, acc3
#        └─ dist2 ─┴─ acc4, acc5, acc6
# Everything reaches the collector through core1, so core1 failing takes all nine
# offline while only core1 is actually broken.
TENANT="$(q "SELECT id FROM tenants ORDER BY id LIMIT 1")"

# Take the inventory exclusively rather than only clearing this script's own 'sup-'
# devices. Several assertions below read tenant-wide API aggregates -- the noise-stats
# suppression rate above all -- which cannot be scoped to a hostname prefix, so any
# other estate left in the database silently dilutes them. Deleting only 'sup-%' was
# enough while nothing else populated devices; it stopped being enough once
# verify-devices.sh existed, and the failure read as a product regression rather than
# as two harnesses sharing a database.
# metrics is included deliberately. It carries no foreign key to devices, by design --
# it is partitioned and aged out on its own retention schedule rather than following the
# inventory -- so truncating devices leaves its rows behind. Combined with RESTART
# IDENTITY, which recycles device ids from 1, the next run's devices silently inherit
# the previous run's measurements and fire rules this script never wrote a sample for.
# Production never recycles an id, so this is a property of resetting a database, not
# of the schema.
q "TRUNCATE devices, device_dependencies, links, neighbors, interfaces, alerts, incidents, maintenance_windows, metrics
   RESTART IDENTITY CASCADE;" >/dev/null 2>&1

q "
INSERT INTO devices (tenant_id, hostname, mgmt_ip, platform, vendor, role, status, monitored)
VALUES
  ($TENANT,'sup-core1','10.99.0.1','cisco_nxos','cisco','core','up',true),
  ($TENANT,'sup-dist1','10.99.0.2','cisco_iosxe','cisco','distribution','up',true),
  ($TENANT,'sup-dist2','10.99.0.3','cisco_iosxe','cisco','distribution','up',true),
  ($TENANT,'sup-acc1','10.99.1.1','cisco_ios','cisco','access','up',true),
  ($TENANT,'sup-acc2','10.99.1.2','cisco_ios','cisco','access','up',true),
  ($TENANT,'sup-acc3','10.99.1.3','cisco_ios','cisco','access','up',true),
  ($TENANT,'sup-acc4','10.99.1.4','arista_eos','arista','access','up',true),
  ($TENANT,'sup-acc5','10.99.1.5','arista_eos','arista','access','up',true),
  ($TENANT,'sup-acc6','10.99.1.6','arista_eos','arista','access','up',true);
" >/dev/null

# links_normalised enforces a_device_id <= b_device_id, so order the pairs.
q "
WITH d AS (SELECT hostname, id FROM devices WHERE hostname LIKE 'sup-%'),
p(a,b) AS (VALUES
  ('sup-core1','sup-dist1'),('sup-core1','sup-dist2'),
  ('sup-dist1','sup-acc1'),('sup-dist1','sup-acc2'),('sup-dist1','sup-acc3'),
  ('sup-dist2','sup-acc4'),('sup-dist2','sup-acc5'),('sup-dist2','sup-acc6'))
INSERT INTO links (tenant_id, a_device_id, b_device_id, layer, source, confidence)
SELECT $TENANT, LEAST(da.id,db.id), GREATEST(da.id,db.id), 'l2', 'lldp', 1.0
FROM p JOIN d da ON da.hostname=p.a JOIN d db ON db.hostname=p.b;
" >/dev/null

n_dev="$(q "SELECT count(*) FROM devices WHERE hostname LIKE 'sup-%'")"
n_link="$(q "SELECT count(*) FROM links")"
[ "$n_dev" = "9" ] && ok "9 devices inserted" || bad "expected 9 devices, got $n_dev"
[ "$n_link" = "8" ] && ok "8 links inserted" || bad "expected 8 links, got $n_link"

say "3. Rebuild the dependency tree through the API"
CORE_ID="$(q "SELECT id FROM devices WHERE hostname='sup-core1'")"
curl -s -b "$COOKIES" -X PUT -H 'Content-Type: application/json' \
  -d "{\"device_ids\":[${CORE_ID}]}" "${BASE}/topology/roots" >/dev/null
rb="$(curl -s -b "$COOKIES" -X POST "${BASE}/topology/rebuild")"
printf '%s' "$rb" | grep -q '"dependencies_computed":9' \
  && ok "9 dependencies computed: $rb" \
  || bad "unexpected rebuild result: $rb"

core_blast="$(q "SELECT downstream_count FROM device_dependencies WHERE device_id=$CORE_ID")"
[ "$core_blast" = "8" ] \
  && ok "core1 blast radius = 8 (everything else depends on it)" \
  || bad "core1 blast radius is $core_blast, expected 8"

acc_depth="$(q "SELECT depth FROM device_dependencies dd JOIN devices d ON d.id=dd.device_id WHERE d.hostname='sup-acc1'")"
[ "$acc_depth" = "2" ] && ok "acc1 sits at depth 2 (core → dist → access)" \
                       || bad "acc1 depth is $acc_depth, expected 2"

say "4. Break the core"
# Hold-down and clear-delay are zeroed only for this run. Suppression is what is
# under test here; the hold-down and hysteresis state machine has its own unit tests,
# and leaving them at 120s each would only make this script sleep for four minutes.
saved_for="$(q "SELECT for_duration_sec FROM alert_rules WHERE metric='icmp.reachable'")"
saved_clear="$(q "SELECT clear_duration_sec FROM alert_rules WHERE metric='icmp.reachable'")"
q "UPDATE alert_rules SET for_duration_sec=0, clear_duration_sec=0
   WHERE metric='icmp.reachable';" >/dev/null

# The poller would have marked every device down — it cannot reach any of them. That
# is the raw, uncorrelated truth, and it is the input the engine has to improve on.
q "UPDATE devices SET status='down', last_polled=now() WHERE hostname LIKE 'sup-%';" >/dev/null
q "
INSERT INTO metrics (time, tenant_id, device_id, metric, value)
SELECT now(), $TENANT, id, 'icmp.reachable', 0 FROM devices WHERE hostname LIKE 'sup-%';
" >/dev/null
ok "all 9 devices reporting icmp.reachable = 0"

say "5. What the engine decided"
sleep 9

total="$(q "SELECT count(*) FROM alerts WHERE resolved_at IS NULL")"
notified="$(q "SELECT count(*) FROM alerts WHERE resolved_at IS NULL AND (suppress_reason IS NULL OR suppress_reason='')")"
suppressed="$(q "SELECT count(*) FROM alerts WHERE resolved_at IS NULL AND suppress_reason='dependency_down'")"

printf '      raw conditions: %s · notified: %s · suppressed: %s\n' "$total" "$notified" "$suppressed"

[ "$total" = "9" ] && ok "9 raw conditions were detected — nothing was missed" \
                   || bad "expected 9 raw conditions, got $total"
[ "$notified" = "1" ] \
  && ok "exactly 1 alert reached a human, not 9" \
  || bad "$notified alerts were not suppressed, expected 1"
[ "$suppressed" = "8" ] \
  && ok "8 alerts withheld as dependency_down" \
  || bad "$suppressed suppressed, expected 8"

blamed="$(q "SELECT d.hostname FROM alerts a JOIN devices d ON d.id=a.device_id
             WHERE a.resolved_at IS NULL AND (a.suppress_reason IS NULL OR a.suppress_reason='')")"
[ "$blamed" = "sup-core1" ] \
  && ok "the one alert names sup-core1 — the device that is actually broken" \
  || bad "the unsuppressed alert names '$blamed', expected sup-core1"

no_root="$(q "SELECT count(*) FROM alerts WHERE resolved_at IS NULL
               AND suppress_reason='dependency_down' AND root_cause_device_id IS NULL")"
[ "$no_root" = "0" ] \
  && ok "every suppressed alert records a root cause (auditable, not silent)" \
  || bad "$no_root suppressed alerts have no root cause recorded"

# The assertion that matters most, and the one easiest to get subtly wrong: the root
# cause must be the device that is actually broken, for EVERY victim — including the
# six access switches two hops down, whose nearest failed ancestor is a distribution
# switch that is itself a casualty.
misattributed="$(q "SELECT count(*) FROM alerts a
                    JOIN devices rc ON rc.id = a.root_cause_device_id
                    WHERE a.resolved_at IS NULL
                      AND a.suppress_reason = 'dependency_down'
                      AND rc.hostname <> 'sup-core1'")"
[ "$misattributed" = "0" ] \
  && ok "all 8 victims are attributed to sup-core1, not to an intermediate casualty" \
  || bad "$misattributed suppressed alerts blame a device that is itself a victim"

# And the chain is still walkable one hop at a time.
chained="$(q "SELECT count(*) FROM alerts WHERE resolved_at IS NULL
              AND suppress_reason='dependency_down' AND suppressed_by IS NOT NULL")"
[ "$chained" -ge 8 ] \
  && ok "each suppressed alert links to its immediate upstream alert ($chained of 8)" \
  || bad "only $chained suppressed alerts link to an upstream alert, expected 8"

unreach="$(q "SELECT count(*) FROM devices WHERE hostname LIKE 'sup-%' AND status='unreachable'")"
down="$(q "SELECT count(*) FROM devices WHERE hostname LIKE 'sup-%' AND status='down'")"
[ "$unreach" = "8" ] && [ "$down" = "1" ] \
  && ok "8 devices reclassified 'unreachable', 1 left 'down' — victims are not blamed" \
  || bad "status split is ${down} down / ${unreach} unreachable, expected 1 / 8"

say "6. What the API and the dashboard report"
noise="$(curl -s -b "$COOKIES" "${BASE}/alerts/noise-stats?window=24h")"
rate="$(printf '%s' "$noise" | grep -o '"suppression_rate":[0-9.]*' | cut -d: -f2)"
printf '      %s\n' "$noise"
awk -v r="${rate:-0}" 'BEGIN{exit !(r>0.85)}' \
  && ok "suppression rate ${rate} — an 8-in-9 reduction in pages" \
  || bad "suppression rate is ${rate}, expected > 0.85"

dash="$(curl -s -b "$COOKIES" "${BASE}/dashboard/summary")"
printf '%s' "$dash" | grep -q '"unreachable":8' \
  && ok "dashboard separates 8 unreachable from 1 down" \
  || bad "dashboard device counts wrong: $(printf '%s' "$dash" | head -c 200)"

sup_list="$(curl -s -b "$COOKIES" "${BASE}/alerts?state=open&suppressed=true&limit=20")"
sup_n="$(printf '%s' "$sup_list" | grep -o '"total":[0-9]*' | cut -d: -f2)"
[ "$sup_n" = "8" ] && ok "GET /alerts?suppressed=true returns the 8 withheld alerts" \
                   || bad "suppressed filter returned total=${sup_n}, expected 8"

att_list="$(curl -s -b "$COOKIES" "${BASE}/alerts?state=open&suppressed=false&limit=20")"
att_n="$(printf '%s' "$att_list" | grep -o '"total":[0-9]*' | cut -d: -f2)"
[ "$att_n" = "1" ] && ok "GET /alerts?suppressed=false returns the 1 that needs a human" \
                   || bad "unsuppressed filter returned total=${att_n}, expected 1"

printf '%s' "$sup_list" | grep -q '"root_cause_hostname":"sup-core1"' \
  && ok "a suppressed alert names the device to go and fix" \
  || bad "suppressed alerts carry no root-cause hostname"
printf '      %s\n' "$(printf '%s' "$sup_list" | grep -o '"explanation":"[^"]*"' | head -1 | cut -c17- | head -c 240)"

say "7. Recovery"
q "UPDATE devices SET status='up' WHERE hostname LIKE 'sup-%';" >/dev/null
q "
INSERT INTO metrics (time, tenant_id, device_id, metric, value)
SELECT now(), $TENANT, id, 'icmp.reachable', 1 FROM devices WHERE hostname LIKE 'sup-%';
" >/dev/null
sleep 9
open_now="$(q "SELECT count(*) FROM alerts WHERE resolved_at IS NULL")"
[ "$open_now" = "0" ] \
  && ok "all 9 alerts resolved once the core came back" \
  || bad "$open_now alerts still open after recovery"

res_n="$(curl -s -b "$COOKIES" "${BASE}/alerts?state=resolved&limit=20" \
         | grep -o '"total":[0-9]*' | cut -d: -f2)"
[ "${res_n:-0}" -ge 9 ] && ok "GET /alerts?state=resolved lists the cleared alerts (${res_n})" \
                        || bad "resolved filter returned total=${res_n}, expected >= 9"

if grep -qiE 'level=ERROR|panic' "$LOG"; then
  bad "errors logged:"; grep -iE 'level=ERROR|panic' "$LOG" | head -5 | sed 's/^/      /'
else
  ok "no errors or panics throughout"
fi

# ---------------------------------------------------------------------------
say "8. Losing sight of the whole estate at once"

# Dependency suppression answers "which device failed". It cannot answer "did anything
# fail at all, or did we just stop being able to look" -- and the second question has a
# case the first silently gets wrong.
#
# Every device below still answers ICMP; only their SNMP agents have gone quiet. That is
# what a rotated credential or a tightened management ACL looks like from here. Nothing
# is down, so nothing is upstream of anything, so dependency suppression never engages
# and the uncorrelated answer is one page per device -- the exact failure mode this
# product exists to avoid, arriving through the one door suppression does not cover.
saved_snmp_for="$(q "SELECT for_duration_sec FROM alert_rules WHERE metric='snmp.reachable'")"
saved_snmp_clear="$(q "SELECT clear_duration_sec FROM alert_rules WHERE metric='snmp.reachable'")"
q "UPDATE alert_rules SET for_duration_sec=0, clear_duration_sec=0
   WHERE metric='snmp.reachable';" >/dev/null

q "
INSERT INTO metrics (time, tenant_id, device_id, metric, value)
SELECT now(), $TENANT, id, 'snmp.reachable', 0 FROM devices WHERE hostname LIKE 'sup-%';
INSERT INTO metrics (time, tenant_id, device_id, metric, value)
SELECT now(), $TENANT, id, 'icmp.reachable', 1 FROM devices WHERE hostname LIKE 'sup-%';
" >/dev/null

still_up="$(q "SELECT count(*) FROM devices WHERE hostname LIKE 'sup-%' AND status='up'")"
[ "$still_up" = "9" ] \
  && ok "all 9 devices still answer ICMP — nothing is down, so nothing is upstream" \
  || bad "$still_up devices are 'up', expected 9 (the premise of this test)"

sleep 9

cs_total="$(q "SELECT count(*) FROM alerts WHERE resolved_at IS NULL AND metric='snmp.reachable'")"
cs_notified="$(q "SELECT count(*) FROM alerts WHERE resolved_at IS NULL
                   AND metric='snmp.reachable' AND (suppress_reason IS NULL OR suppress_reason='')")"
cs_sup="$(q "SELECT count(*) FROM alerts WHERE resolved_at IS NULL
              AND suppress_reason='collector_scope_suspected'")"
printf '      raw conditions: %s · notified: %s · withheld: %s\n' "$cs_total" "$cs_notified" "$cs_sup"

[ "$cs_total" = "9" ] \
  && ok "all 9 conditions were still detected — nothing was swallowed" \
  || bad "expected 9 snmp.reachable conditions, got $cs_total"
[ "$cs_notified" = "0" ] \
  && ok "none of the 9 was sent on its own — a device is not blamed for this" \
  || bad "$cs_notified device alerts were sent, expected 0"
[ "$cs_sup" = "9" ] \
  && ok "9 withheld as collector_scope_suspected, each recording the reason" \
  || bad "$cs_sup withheld as collector_scope_suspected, expected 9"

# The rule that keeps this from becoming a licence to hide things. Suppressing without
# raising anything would answer an estate-wide failure with silence, which is worse than
# the noise it replaced.
inc_n="$(q "SELECT count(*) FROM incidents WHERE resolved_at IS NULL
             AND title='Collector has lost sight of most of the estate'")"
[ "$inc_n" = "1" ] \
  && ok "exactly one incident was raised in the same cycle — not silence" \
  || bad "$inc_n open collector-scope incidents, expected exactly 1"

inc_rc="$(q "SELECT count(*) FROM incidents WHERE resolved_at IS NULL
              AND title='Collector has lost sight of most of the estate'
              AND root_cause_device_id IS NOT NULL")"
[ "$inc_rc" = "0" ] \
  && ok "the incident blames no device — that is precisely its claim" \
  || bad "the collector-scope incident names a root cause device"

inc_sev="$(q "SELECT severity FROM incidents WHERE resolved_at IS NULL
               AND title='Collector has lost sight of most of the estate'")"
[ "$inc_sev" = "critical" ] \
  && ok "raised critical — losing sight of the estate is not a warning" \
  || bad "incident severity is '$inc_sev', expected critical"

# The UI reads this endpoint, and it is the only route by which an operator learns that
# the quiet "needs attention" list is quiet for a reason.
inc_json="$(curl -s -b "$COOKIES" "${BASE}/incidents")"
printf '%s' "$inc_json" | grep -q 'Collector has lost sight of most of the estate' \
  && ok "GET /incidents surfaces it to the UI" \
  || bad "GET /incidents did not return the incident: $(printf '%s' "$inc_json" | head -c 160)"

att_cs="$(curl -s -b "$COOKIES" "${BASE}/alerts?state=open&suppressed=false&limit=20" \
          | grep -o '"total":[0-9]*' | cut -d: -f2)"
[ "${att_cs:-x}" = "0" ] \
  && ok "the 'needs attention' list is empty, which is why the incident has to exist" \
  || bad "suppressed=false returned total=${att_cs}, expected 0"

sup_cs="$(curl -s -b "$COOKIES" "${BASE}/alerts?state=open&suppressed=true&limit=20")"
printf '%s' "$sup_cs" | grep -q '"suppress_reason":"collector_scope_suspected"' \
  && ok "the withheld alerts are still queryable, with their reason" \
  || bad "the suppressed list does not carry collector_scope_suspected"
printf '%s' "$sup_cs" | grep -q '"collector_scope_evidence"' \
  && ok "each carries the evidence the verdict was reached on" \
  || bad "no collector_scope_evidence recorded on the withheld alerts"
printf '      %s\n' "$(printf '%s' "$sup_cs" | grep -o '"explanation":"[^"]*"' | head -1 | cut -c17- | head -c 260)"

# The incident view. An incident that can only assert it replaced some alerts, without
# showing which, is not auditable -- so the alerts are filed under it by id rather than
# left to be re-derived from a suppression reason and hoped to agree.
inc_id="$(q "SELECT id FROM incidents WHERE resolved_at IS NULL
              AND title='Collector has lost sight of most of the estate'")"
filed="$(q "SELECT count(*) FROM alerts WHERE incident_id=${inc_id}")"
[ "$filed" = "9" ] \
  && ok "all 9 withheld alerts are filed under the incident by id" \
  || bad "${filed} alerts carry incident_id=${inc_id}, expected 9"

# The evidence lives on the incident, not only on the alerts it collapsed. An incident
# whose alerts have aged out of retention must still be able to say why it existed.
ev_ok="$(q "SELECT CASE WHEN enrichment->>'kind' = 'collector_scope'
                     AND (enrichment->>'unseen_devices')::int = 9
                     AND (enrichment->>'monitored_devices')::int = 9
                     AND (enrichment->>'without_upstream_cause')::int = 9
                    THEN 1 ELSE 0 END FROM incidents WHERE id=${inc_id}")"
[ "$ev_ok" = "1" ] \
  && ok "the incident carries its own evidence, independent of the alerts" \
  || bad "incident evidence missing or wrong: $(q "SELECT enrichment FROM incidents WHERE id=${inc_id}" | head -c 200)"

det="$(curl -s -b "$COOKIES" "${BASE}/incidents/${inc_id}")"
printf '%s' "$det" | grep -q '"alert_total":9' \
  && ok "GET /incidents/{id} returns the 9 alerts it stands in for" \
  || bad "incident detail alert_total wrong: $(printf '%s' "$det" | grep -o '"alert_total":[0-9]*')"
printf '%s' "$det" | grep -q '"finding":' \
  && ok "and the finding, in words, alongside them" \
  || bad "incident detail carries no finding"
printf '%s' "$det" | grep -q '"what_to_check":' \
  && ok "and where to look first" \
  || bad "incident detail carries no next steps"

# An incident that can only print "device 14" has handed the operator the lookup the
# product exists to do, so the root cause is named on read.
printf '%s' "$det" | grep -q '"root_cause_hostname"' \
  && bad "the collector-scope incident named a device, which it must never do" \
  || ok "no root-cause hostname on an incident that blames nobody"

res_inc="$(curl -s -b "$COOKIES" "${BASE}/incidents?state=resolved" | grep -o '"total":[0-9]*' | cut -d: -f2)"
[ -n "$res_inc" ] \
  && ok "the incident list filters by state (resolved: ${res_inc})" \
  || bad "GET /incidents?state=resolved did not answer"
bad_state="$(curl -s -o /dev/null -w '%{http_code}' -b "$COOKIES" "${BASE}/incidents?state=nonsense")"
[ "$bad_state" = "400" ] \
  && ok "an unknown state is refused as a bad request, not a 500" \
  || bad "GET /incidents?state=nonsense returned HTTP ${bad_state}, expected 400"
missing_inc="$(curl -s -o /dev/null -w '%{http_code}' -b "$COOKIES" "${BASE}/incidents/999999")"
[ "$missing_inc" = "404" ] \
  && ok "an incident that does not exist is a 404" \
  || bad "GET /incidents/999999 returned HTTP ${missing_inc}, expected 404"

# A single device losing its agent must still page. If the threshold logic were wrong in
# the generous direction, this is the alert it would eat.
q "
INSERT INTO metrics (time, tenant_id, device_id, metric, value)
SELECT now(), $TENANT, id, 'snmp.reachable', 1 FROM devices
WHERE hostname LIKE 'sup-%' AND hostname <> 'sup-acc6';
" >/dev/null
sleep 9
# What was measured before the estate was visible again does not count, or every device whose
# turn has not come yet would page. The next poll of acc6 finds its agent still silent.
q "
INSERT INTO metrics (time, tenant_id, device_id, metric, value)
SELECT now(), $TENANT, id, 'snmp.reachable', 0 FROM devices WHERE hostname = 'sup-acc6';
" >/dev/null
sleep 6

lone="$(q "SELECT count(*) FROM alerts a JOIN devices d ON d.id=a.device_id
            WHERE a.resolved_at IS NULL AND a.metric='snmp.reachable'
              AND d.hostname='sup-acc6'
              AND (a.suppress_reason IS NULL OR a.suppress_reason='')")"
[ "$lone" = "1" ] \
  && ok "one device losing its agent still pages — the verdict was withdrawn, not kept" \
  || bad "sup-acc6's alert was not restored to the notified set ($lone)"

inc_closed="$(q "SELECT count(*) FROM incidents WHERE resolved_at IS NULL
                  AND title='Collector has lost sight of most of the estate'")"
[ "$inc_closed" = "0" ] \
  && ok "the incident closed itself once visibility came back" \
  || bad "$inc_closed collector-scope incidents still open after recovery"

# A resolved incident still has to be able to show what it stood for; that is most of
# its value after the fact, and a post-mortem is the first thing anyone asks for.
kept="$(q "SELECT count(*) FROM alerts WHERE incident_id=${inc_id}")"
[ "$kept" = "9" ] \
  && ok "the resolved incident still names the 9 alerts it absorbed" \
  || bad "${kept} alerts still linked to the closed incident, expected 9"

# Leave the estate as section 9 expects to find it.
q "
INSERT INTO metrics (time, tenant_id, device_id, metric, value)
SELECT now(), $TENANT, id, 'snmp.reachable', 1 FROM devices WHERE hostname LIKE 'sup-%';
" >/dev/null
sleep 9
cs_open="$(q "SELECT count(*) FROM alerts WHERE resolved_at IS NULL")"
[ "$cs_open" = "0" ] \
  && ok "every alert from this section resolved" \
  || bad "$cs_open alerts still open after SNMP came back"

# ---------------------------------------------------------------------------
say "8b. Maintenance windows"

# Planned work is the other half of "do not page me for this". Dependency suppression
# answers "this is a symptom"; a maintenance window answers "I already know". The risk
# is the opposite one, though: a window is the only control in the product whose purpose
# is to stop it telling you things, and the way it fails is silently covering more than
# its author meant.

# Scope first, before anything is saved. An operator who cannot see what a selector
# matches finds out during the next outage.
prev="$(curl -s -b "$COOKIES" -X POST -H 'Content-Type: application/json' \
        -d '{"selector":{"roles":["access"]}}' "${BASE}/maintenance/preview")"
printf '%s' "$prev" | grep -q '"matched":6' \
  && ok "the preview counts the 6 access switches a role selector covers" \
  || bad "preview returned $(printf '%s' "$prev" | head -c 160)"
printf '%s' "$prev" | grep -q '"matches_everything":false' \
  && ok "and reports that the scope is narrower than the estate" \
  || bad "a role-scoped selector was reported as estate-wide"

wide="$(curl -s -b "$COOKIES" -X POST -H 'Content-Type: application/json' \
        -d '{"selector":{}}' "${BASE}/maintenance/preview")"
printf '%s' "$wide" | grep -q '"matches_everything":true' \
  && ok "an empty selector is reported as covering everything, not as covering nothing" \
  || bad "an empty selector was not flagged estate-wide: $(printf '%s' "$wide" | head -c 160)"

# The guard. An empty selector means "every device" -- a sensible default for an alert
# rule and a decision to stop monitoring the network for a maintenance window. The two
# must not be the same keystroke.
ends="$(date -u -d '+2 hours' +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date -u -v+2H +%Y-%m-%dT%H:%M:%SZ)"
code="$(curl -s -o "${SCRATCH}/mw.json" -w '%{http_code}' -b "$COOKIES" \
        -X POST -H 'Content-Type: application/json' \
        -d "{\"name\":\"Everything\",\"selector\":{},\"ends_at\":\"${ends}\"}" \
        "${BASE}/maintenance")"
[ "$code" = "400" ] \
  && ok "an estate-wide window is refused unless it is confirmed" \
  || bad "an unconfirmed estate-wide window returned HTTP ${code}, expected 400"

past="$(date -u -d '-1 hour' +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date -u -v-1H +%Y-%m-%dT%H:%M:%SZ)"
code="$(curl -s -o /dev/null -w '%{http_code}' -b "$COOKIES" \
        -X POST -H 'Content-Type: application/json' \
        -d "{\"name\":\"Last hour\",\"selector\":{\"roles\":[\"access\"]},\"ends_at\":\"${past}\"}" \
        "${BASE}/maintenance")"
[ "$code" = "400" ] \
  && ok "a window that has already ended is refused rather than filed as active" \
  || bad "a past window returned HTTP ${code}, expected 400"

forever="$(date -u -d '+400 days' +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date -u -v+400d +%Y-%m-%dT%H:%M:%SZ)"
code="$(curl -s -o /dev/null -w '%{http_code}' -b "$COOKIES" \
        -X POST -H 'Content-Type: application/json' \
        -d "{\"name\":\"Indefinite\",\"selector\":{\"roles\":[\"access\"]},\"ends_at\":\"${forever}\"}" \
        "${BASE}/maintenance")"
[ "$code" = "400" ] \
  && ok "an open-ended window is refused — monitoring switched off and forgotten is the expensive failure" \
  || bad "a 400-day window returned HTTP ${code}, expected 400"

# Now the real thing: a window over the six access switches, then break them all.
code="$(curl -s -o "${SCRATCH}/mw.json" -w '%{http_code}' -b "$COOKIES" \
        -X POST -H 'Content-Type: application/json' \
        -d "{\"name\":\"Access layer firmware\",\"selector\":{\"roles\":[\"access\"]},\"ends_at\":\"${ends}\"}" \
        "${BASE}/maintenance")"
mw_id="$(sed -n 's/.*"id":\([0-9]*\).*/\1/p' "${SCRATCH}/mw.json" | head -1)"
[ "$code" = "201" ] && [ -n "$mw_id" ] \
  && ok "a scoped window was accepted (id ${mw_id})" \
  || bad "creating the window returned HTTP ${code}: $(head -c 160 "${SCRATCH}/mw.json")"

listed="$(curl -s -b "$COOKIES" "${BASE}/maintenance?state=active")"
printf '%s' "$listed" | grep -q '"devices_covered":6' \
  && ok "the list says how many devices it covers, not just what the selector reads" \
  || bad "devices_covered missing or wrong: $(printf '%s' "$listed" | grep -o '"devices_covered":[0-9]*')"

# Break the whole campus. Six of the nine are in the window; the other three are not,
# and the distinction is the entire point.
q "UPDATE devices SET status='down', last_polled=now() WHERE hostname LIKE 'sup-%';" >/dev/null
q "INSERT INTO metrics (time, tenant_id, device_id, metric, value)
   SELECT now(), $TENANT, id, 'icmp.reachable', 0 FROM devices WHERE hostname LIKE 'sup-%';" >/dev/null
sleep 9

mw_sup="$(q "SELECT count(*) FROM alerts a JOIN devices d ON d.id=a.device_id
             WHERE a.resolved_at IS NULL AND a.suppress_reason='maintenance_window'
               AND d.role='access'")"
[ "$mw_sup" = "6" ] \
  && ok "all 6 access switches were withheld as maintenance_window" \
  || bad "${mw_sup} alerts withheld as maintenance, expected 6"

# Maintenance is checked before dependency suppression, because an operator who
# declared a window has already said they do not want to hear about it, whatever the
# cause. The core is outside the window and must still page.
core_live="$(q "SELECT count(*) FROM alerts a JOIN devices d ON d.id=a.device_id
                WHERE a.resolved_at IS NULL AND d.hostname='sup-core1'
                  AND (a.suppress_reason IS NULL OR a.suppress_reason='')")"
[ "$core_live" = "1" ] \
  && ok "the core is outside the window and still pages" \
  || bad "the core produced ${core_live} notified alerts, expected 1"
out_of_scope="$(q "SELECT count(*) FROM alerts a JOIN devices d ON d.id=a.device_id
                   WHERE a.resolved_at IS NULL AND d.role<>'access'
                     AND a.suppress_reason='maintenance_window'")"
[ "$out_of_scope" = "0" ] \
  && ok "nothing outside the scope was silenced by it" \
  || bad "${out_of_scope} out-of-scope alerts were withheld as maintenance"

# Who silenced what, and for how long. Suppression that leaves no trace of who
# authorised it is the version of this feature that gets blamed after an outage and
# cannot defend itself.
audited="$(q "SELECT count(*) FROM audit_log WHERE action='maintenance.create'
               AND object_id='${mw_id}'")"
[ "${audited:-0}" -ge 1 ] \
  && ok "the window is in the audit log with its scope and times" \
  || bad "no audit entry for maintenance.create"

# Ending early has to resume monitoring without erasing the record that it ran.
curl -s -b "$COOKIES" -X POST "${BASE}/maintenance/${mw_id}/end" >/dev/null
sleep 9
still_mw="$(q "SELECT count(*) FROM alerts WHERE resolved_at IS NULL
                AND suppress_reason='maintenance_window'")"
[ "$still_mw" = "0" ] \
  && ok "ending the window early restored alerting for its devices" \
  || bad "${still_mw} alerts are still withheld as maintenance after the window ended"
kept_record="$(q "SELECT count(*) FROM maintenance_windows WHERE id=${mw_id}")"
[ "$kept_record" = "1" ] \
  && ok "and the record that it ran survives — ending is not deleting" \
  || bad "the window disappeared when it was ended"

# With maintenance out of the way, the nine alerts fall back to ordinary dependency
# suppression: one cause, eight symptoms. That the two mechanisms hand over cleanly is
# the property worth pinning.
dep_now="$(q "SELECT count(*) FROM alerts WHERE resolved_at IS NULL
               AND suppress_reason='dependency_down'")"
[ "$dep_now" = "8" ] \
  && ok "dependency suppression took back over: 8 symptoms, 1 cause" \
  || bad "${dep_now} alerts withheld as dependency_down after the window ended, expected 8"

curl -s -b "$COOKIES" -X DELETE "${BASE}/maintenance/${mw_id}" >/dev/null
gone="$(q "SELECT count(*) FROM maintenance_windows WHERE id=${mw_id}")"
[ "$gone" = "0" ] && ok "a window can be deleted outright" \
                  || bad "the window survived deletion"

# Back to where section 9 expects things.
q "UPDATE devices SET status='up' WHERE hostname LIKE 'sup-%';" >/dev/null
q "INSERT INTO metrics (time, tenant_id, device_id, metric, value)
   SELECT now(), $TENANT, id, 'icmp.reachable', 1 FROM devices WHERE hostname LIKE 'sup-%';" >/dev/null
sleep 9
left_open="$(q "SELECT count(*) FROM alerts WHERE resolved_at IS NULL")"
[ "$left_open" = "0" ] \
  && ok "every alert from this section resolved" \
  || bad "${left_open} alerts still open after recovery"

# ---------------------------------------------------------------------------
say "9. Past one page of devices"

# The dependency tree, the link index and alert evaluation each used to load devices
# through a paged list capped at 1000 and work from whatever came back. Nothing
# reported a problem, because a short page and a small estate look identical from the
# caller's side -- so beyond a thousand devices the tree silently truncated, the
# remainder became parentless roots that no suppression could ever cover, and the
# alerting engine never evaluated them at all.
#
# 1200 devices puts the boundary in the middle of the estate. They are named 'zz-bulk-'
# so they sort last: the old query ordered by hostname, so these are exactly the rows it
# would have dropped.
q "INSERT INTO devices (tenant_id, hostname, mgmt_ip, platform, vendor, role, status, monitored)
   SELECT $TENANT, 'zz-bulk-' || to_char(g, 'FM0000'),
          ('10.80.' || (g / 250) || '.' || (g % 250 + 1))::inet,
          'cisco_ios', 'cisco', 'access', 'up', true
   FROM generate_series(1, 1200) g;" >/dev/null

bulk_total="$(q "SELECT count(*) FROM devices")"
[ "$bulk_total" -gt 1000 ]   && ok "estate of ${bulk_total} devices built, past the old page limit"   || bad "expected more than 1000 devices, got ${bulk_total}"

rb2="$(curl -s -b "$COOKIES" -X POST "${BASE}/topology/rebuild")"
covered="$(q "SELECT count(*) FROM device_dependencies")"
[ "$covered" = "$bulk_total" ]   && ok "every one of the ${covered} devices has a dependency row"   || bad "only ${covered} of ${bulk_total} devices got a dependency row: $rb2"

# The specific devices the old limit dropped. Checking the total alone would pass if the
# count happened to come out right for the wrong reason.
missing="$(q "SELECT count(*) FROM devices d
              LEFT JOIN device_dependencies dd ON dd.device_id = d.id
              WHERE d.hostname LIKE 'zz-bulk-%' AND dd.device_id IS NULL")"
[ "$missing" = "0" ]   && ok "none of the last-sorting devices was dropped"   || bad "${missing} devices past the page boundary have no dependency row"

# Alerting has to see them too. This device sorts well past the thousandth, so under the
# old limit it was absent from the evaluation set and could not alert however broken it
# got -- the most serious form the ceiling took.
far="$(q "SELECT id FROM devices WHERE hostname='zz-bulk-1200'")"
q "UPDATE devices SET status='down', last_polled=now() WHERE id=${far};" >/dev/null
q "INSERT INTO metrics (time, tenant_id, device_id, metric, value)
   VALUES (now(), $TENANT, ${far}, 'icmp.reachable', 0);" >/dev/null
sleep 9
far_alerts="$(q "SELECT count(*) FROM alerts WHERE device_id=${far} AND resolved_at IS NULL")"
[ "${far_alerts:-0}" -ge 1 ]   && ok "a device past the page boundary is still evaluated and alerts"   || bad "zz-bulk-1200 produced no alert — it is outside the evaluation set"

# How many queries a rebuild costs, not just whether it is correct. The link index used
# to call ListInterfaces once per device, and that call is two queries -- one for the
# ports, one for their addresses -- so assembling the index cost twice the device count
# in round-trips. Both walks are batched now, so the figure should not scale with the
# estate at all.
#
# The bound is deliberately loose: alerting is cycling during this measurement and its
# queries land in the same counter. What it has to catch is the shape of the cost
# returning, and per-device querying would put this at twice ${bulk_total}, not near it.
qbefore="$(q "SELECT xact_commit FROM pg_stat_database WHERE datname = current_database()")"
curl -s -b "$COOKIES" -X POST "${BASE}/topology/rebuild" >/dev/null
qafter="$(q "SELECT xact_commit FROM pg_stat_database WHERE datname = current_database()")"
qdelta=$(( qafter - qbefore ))
if [ "$qdelta" -lt "$bulk_total" ]; then
  ok "rebuilding ${bulk_total} devices cost ${qdelta} queries, not one per device"
else
  bad "rebuild cost ${qdelta} queries for ${bulk_total} devices — per-device querying is back"
fi

# And the map endpoint says it is only showing part of the estate rather than letting a
# cut-off drawing read as the whole network.
topo_json="$(curl -s -b "$COOKIES" "${BASE}/topology")"
printf '%s' "$topo_json" | grep -q '"truncated":true'   && ok "the topology map reports itself truncated"   || bad "the map did not report truncation on a ${bulk_total}-device estate"
printf '%s' "$topo_json" | grep -q "\"device_total\":${bulk_total}"   && ok "the map reports the true estate size alongside what it drew"   || bad "device_total missing or wrong: $(printf '%s' "$topo_json" | grep -o '"device_total":[0-9]*')"

printf '\n\033[1m%d passed, %d failed\033[0m\n' "$pass" "$fail"
[ "$fail" -eq 0 ] || { printf '\nServer log tail:\n'; tail -30 "$LOG" | sed 's/^/  /'; }
exit $(( fail > 0 ? 1 : 0 ))
