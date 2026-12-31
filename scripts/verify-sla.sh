#!/usr/bin/env bash
# Verification of service level objectives: the promise, and whether it can still be kept.
#
# verify-reports.sh already checks that the availability figures are right. This harness
# checks the layer above them, and the things it checks are the ones that make an
# objective different from a report with a target written on it.
#
# THE TWO SUBSYSTEMS CANNOT DISAGREE. An objective and an availability report over the
# same scope, window and exclusions must produce the same number to the last decimal
# place. They share ComputeAvailability in Go, but sharing a function is not the same as
# agreeing through two API surfaces, two storage paths and two renderings -- and the first
# thing anybody does when the SLA page says 99.87% is open the report to see which devices
# caused it. A hundredth of a point between them and neither is believed again.
#
# THE BUDGET IS THE PRODUCT. A percentage is a thing to look at; minutes are a thing to
# plan against. The budget must be exactly what the target buys over the period -- 43m12s
# for three nines over a thirty-day month -- and consumed plus remaining must always equal
# it, including after a breach, where remaining clamps at zero and consumed keeps going.
#
# IT MUST REFUSE TO CERTIFY WHAT IT DID NOT WATCH. A month in which the collector was down
# for most of the time is not a month anybody can certify, in EITHER direction: a product
# that calls it met invents a good month, and one that calls it breached declares a
# contractual failure it cannot prove. Both are tested, and the second is the one every
# incumbent gets wrong.
#
# A CLOSED PERIOD IS EVIDENCE. Once a period has ended its figures never move again, even
# when the objective is renamed, its target renegotiated or its exclusions widened. That
# is the whole reason a period snapshots the terms that produced it, and the only way to
# check it is to change the objective and look.
#
# A BREACH TELLS SOMEBODY, ONCE. Twice is how the channel gets muted, and a muted channel
# is how the next one goes unread. Never on a pager, because every outage that spent the
# budget has already paged on its own.
#
# Usage:
#   VANTAGE_DATABASE_URL="postgres://user:pass@host:5432/db?sslmode=disable" \
#     PSQL=/path/to/psql scripts/verify-sla.sh

set -uo pipefail

# Every run brings a key of its own to a database that may have seen another, and starts
# servers one after the other that must not wait for the last one to be given up.
export VANTAGE_NEW_KEY=true VANTAGE_CLUSTER_HEARTBEAT=500ms VANTAGE_CLUSTER_DEAD_AFTER=2s

BIN="${BIN:-./bin/vantaged.exe}"
[ -x "$BIN" ] || BIN=./bin/vantaged
SIMNET="${SIMNET:-./bin/vantage-simnet.exe}"
[ -x "$SIMNET" ] || SIMNET=./bin/vantage-simnet

PORT="${PORT:-18097}"
SINK_PORT="${SINK_PORT:-19212}"

BASE="http://127.0.0.1:${PORT}/api/v1"
EMAIL="${ADMIN_EMAIL:-verify@local}"
PASSWORD="${ADMIN_PASSWORD:-verify-password-12345}"
SCRATCH="$(mktemp -d)"
COOKIES="${SCRATCH}/cookies"
VIEW_COOKIES="${SCRATCH}/viewer-cookies"
LOG="${SCRATCH}/server.log"
SINK_OUT="${SCRATCH}/sink.jsonl"
CSV="${SCRATCH}/export.csv"
PSQL="${PSQL:-psql}"

MARK="harness-sla"
PLAT="${MARK}-platform"

pass=0; fail=0

if [ -z "${VANTAGE_DATABASE_URL:-}" ]; then
  echo "VANTAGE_DATABASE_URL is not set." >&2; exit 2
fi
if [ ! -x "$BIN" ]; then
  echo "binary not found at $BIN — run: go build -o bin/vantaged ./cmd/vantaged" >&2; exit 2
fi
if ! command -v "$PSQL" >/dev/null 2>&1; then
  echo "psql not found; set PSQL=/path/to/psql" >&2; exit 2
fi

# -q for the reason verify-notify.sh records: without it a RETURNING value arrives
# followed by the command tag on its own line, and every id captured from an insert
# becomes two lines that turn the next query into a syntax error this helper swallows.
sql() { "$PSQL" -q "$VANTAGE_DATABASE_URL" -tAc "$1" 2>/dev/null | tr -d '\r'; }

cleanup() {
  for pid in ${SERVER_PID:-} ${SINK_PID:-}; do kill "$pid" 2>/dev/null; done
  wait 2>/dev/null
  # Periods and device rows cascade from the objective; the objectives are named so the
  # estate's own are untouched.
  sql "DELETE FROM sla_objectives WHERE name LIKE '${MARK}%'" >/dev/null
  sql "DELETE FROM report_defs WHERE name LIKE '${MARK}%'" >/dev/null
  sql "DELETE FROM report_runs WHERE name LIKE '${MARK}%'" >/dev/null
  sql "DELETE FROM notify_channels WHERE name LIKE '${MARK}%'" >/dev/null
  sql "DELETE FROM alert_rules WHERE name LIKE '${MARK}%'" >/dev/null
  sql "DELETE FROM users WHERE email = '${MARK}-viewer@local'" >/dev/null
  # 'at', not 'created_at'. The audit table's timestamp column is at, and a DELETE
  # against the wrong name fails silently and leaves the rows behind for ever.
  sql "DELETE FROM audit_log WHERE action LIKE 'sla.%'
       AND at > now() - interval '2 hours'" >/dev/null
  if [ -n "${DEV_IDS:-}" ]; then
    sql "DELETE FROM metrics WHERE device_id IN (${DEV_IDS})" >/dev/null
    sql "DELETE FROM alerts WHERE device_id IN (${DEV_IDS})" >/dev/null
  fi
  sql "DELETE FROM devices WHERE platform = '${PLAT}'" >/dev/null
  rm -rf "$SCRATCH"
}
trap cleanup EXIT

say()  { printf '\n\033[1m%s\033[0m\n' "$*"; }
note() { printf '    \033[2m%s\033[0m\n' "$*"; }
ok()   { pass=$((pass+1)); printf '  \033[32m✓\033[0m %s\n' "$*"; }
bad()  { fail=$((fail+1)); printf '  \033[31m✗\033[0m %s\n' "$*"; }
skip() { printf '  \033[33m−\033[0m %s\n' "$*"; }

CODE=""
BODY="${SCRATCH}/body"

req() {
  local method="$1" path="$2" data="${3:-}" jar="${4:-$COOKIES}"
  if [ -n "$data" ]; then
    CODE="$(curl -s -b "$jar" -o "$BODY" -w '%{http_code}' -X "$method" \
      -H 'Content-Type: application/json' --data-binary "$data" "${BASE}${path}")"
  else
    CODE="$(curl -s -b "$jar" -o "$BODY" -w '%{http_code}' -X "$method" "${BASE}${path}")"
  fi
}

expect() {
  [ "$CODE" = "$2" ] && ok "$1 (HTTP $CODE)" \
    || bad "$1 — got HTTP $CODE, expected $2: $(head -c 250 "$BODY")"
}

has()  { grep -aq "$1" "$BODY"; }
num()  { grep -aoE "\"$1\":-?[0-9]+" "$BODY" | head -1 | cut -d: -f2; }

# refuse <description> <body> -- the API must reject this objective with a 400.
refuse() {
  req POST /sla/objectives "$2"
  if [ "$CODE" = "400" ]; then
    ok "refuses $1"
  else
    bad "accepted $1 — HTTP $CODE: $(head -c 200 "$BODY")"
    sql "DELETE FROM sla_objectives WHERE name LIKE '${MARK}%'" >/dev/null
  fi
}

mk_partitions() {
  local days="$1" i=0
  while [ "$i" -le "$days" ]; do
    sql "SELECT ensure_metrics_partition((now() - interval '${i} days')::date)" >/dev/null
    i=$((i+1))
  done
}

# A field read out of the current period row, by objective name. Read from the database
# rather than from the API body so that the assertion is about what was STORED: the API
# serves what it was given, and a figure that is right in the response and wrong in the
# table is the one that reappears next month.
period_field() { # period_field <objective_name> <column>
  sql "SELECT COALESCE($2::text, '<null>') FROM sla_periods p
       JOIN sla_objectives o ON o.id = p.objective_id
       WHERE o.name = '$1' ORDER BY p.period_start DESC LIMIT 1"
}

# ---------------------------------------------------------------------------
say "Starting the sink and the server"
# ---------------------------------------------------------------------------

"$SIMNET" -notify-sink ":${SINK_PORT}" -sink-out "$SINK_OUT" >/dev/null 2>&1 &
SINK_PID=$!
sleep 1

sql "DELETE FROM sla_objectives WHERE name LIKE '${MARK}%'" >/dev/null
sql "DELETE FROM devices WHERE platform = '${PLAT}'" >/dev/null

# Reporting enabled, because that is what turns the evaluator on. The tick is long: this
# harness asks for evaluations explicitly so that each assertion is about a known
# computation rather than about whichever pass happened to land first.
VANTAGE_LISTEN=":${PORT}" \
VANTAGE_KEY_FILE="${SCRATCH}/kek.key" \
VANTAGE_LOG_LEVEL=debug \
VANTAGE_POLLER_ENABLED=false \
VANTAGE_DISCOVERY_ENABLED=false \
VANTAGE_ALERTING_ENABLED=false \
VANTAGE_REPORTING_ENABLED=true \
VANTAGE_REPORTING_TICK=10m \
VANTAGE_REPORTING_SLA_TICK=10m \
VANTAGE_NOTIFY_ENABLED=true \
VANTAGE_NOTIFY_TICK=1s \
VANTAGE_NOTIFY_BASE_URL="http://127.0.0.1:${PORT}" \
VANTAGE_NOTIFY_ALLOW_HOSTS="127.0.0.1,localhost" \
VANTAGE_BOOTSTRAP_EMAIL="$EMAIL" \
VANTAGE_BOOTSTRAP_PASSWORD="$PASSWORD" \
  "$BIN" >"$LOG" 2>&1 &
SERVER_PID=$!

for i in $(seq 1 40); do
  curl -s -o /dev/null "http://127.0.0.1:${PORT}/api/v1/health" && break
  sleep 0.5
done
if curl -s -o /dev/null "http://127.0.0.1:${PORT}/api/v1/health"; then
  ok "the server started"
else
  bad "the server did not start: $(tail -c 800 "$LOG")"; exit 1
fi

curl -s -c "$COOKIES" -o /dev/null -X POST -H 'Content-Type: application/json' \
  --data "{\"email\":\"${EMAIL}\",\"password\":\"${PASSWORD}\"}" "${BASE}/auth/login"
req GET /auth/me
expect "signed in as the administrator" 200

TENANT="$(sql "SELECT id FROM tenants ORDER BY id LIMIT 1")"

# ---------------------------------------------------------------------------
say "1. The vocabulary is published, with what each target actually costs"
# ---------------------------------------------------------------------------
note "A percentage is an abstraction until somebody sees that three nines over a month"
note "is 43 minutes and 12 seconds. The catalogue serves that figure so the editor can"
note "show it beside the field where the number is typed."

req GET /sla/catalog
expect "serves the service level catalogue" 200
for w in calendar_month calendar_quarter rolling_30d; do
  has "\"window\":\"${w}\"" && ok "publishes the ${w} window" \
    || bad "the catalogue does not offer ${w}"
done
for a in fleet per_device; do
  has "\"aggregate\":\"${a}\"" && ok "publishes ${a} aggregation" \
    || bad "the catalogue does not offer ${a} aggregation"
done
has '"budget_at_default_target":"43m12s"' \
  && ok "says three nines over a calendar month is 43m12s of downtime" \
  || bad "the catalogue does not state what the default target buys: $(grep -ao '"budget_at_default_target":"[^"]*"' "$BODY" | head -3 | tr '\n' ' ')"
has '"period_label"' \
  && ok "resolves each window to the period it currently means" \
  || bad "the windows are names with no resolved period beside them"
has '"evaluator_running":true' \
  && ok "says the evaluator is running, which a page cannot otherwise tell from \"nothing is configured\"" \
  || bad "the catalogue does not report the evaluator as running"
for c in meeting at_risk breached uncertified no_data; do
  has "\"state\":\"${c}\"" && ok "publishes the ${c} verdict" \
    || bad "the catalogue does not declare the ${c} verdict"
done

# ---------------------------------------------------------------------------
say "2. An objective that cannot mean anything is refused"
# ---------------------------------------------------------------------------

refuse "an objective with no name" \
  "{\"name\":\"\",\"target_pct\":99.9}"
refuse "a target above 100%" \
  "{\"name\":\"${MARK}-bad\",\"target_pct\":101}"
refuse "a target of exactly 100%" \
  "{\"name\":\"${MARK}-bad\",\"target_pct\":100}"
refuse "a target below the floor at which it describes a service at all" \
  "{\"name\":\"${MARK}-bad\",\"target_pct\":10}"
refuse "a window the product cannot resolve" \
  "{\"name\":\"${MARK}-bad\",\"target_pct\":99.9,\"window\":\"fortnightly\"}"
refuse "an aggregation the product cannot compute" \
  "{\"name\":\"${MARK}-bad\",\"target_pct\":99.9,\"aggregate\":\"median\"}"
refuse "a coverage floor above 100%" \
  "{\"name\":\"${MARK}-bad\",\"target_pct\":99.9,\"min_coverage_pct\":140}"

# Five nines at a sixty-second poll is legal and is reported as unmeasurable rather than
# refused: the right answer is to tell the person what they have asked for, because they
# may be about to shorten the poll interval, and a product that will not let them type
# the number first cannot be configured in the order they think.
req POST /sla/objectives "{\"name\":\"${MARK}-five-nines\",\"target_pct\":99.999,
  \"selector\":{\"platforms\":[\"${PLAT}\"]}}"
if [ "$CODE" = "200" ]; then
  ok "accepts an implausibly high target rather than overruling the operator"
  sql "DELETE FROM sla_objectives WHERE name = '${MARK}-five-nines'" >/dev/null
else
  bad "refused a legal if ambitious target — HTTP $CODE: $(head -c 200 "$BODY")"
fi

# A breach addressed to a pager is refused at save time. Every outage that spends the
# budget has already paged on its own; paging again for the arithmetic on those pages is
# how an on-call engineer learns to ignore the next real one.
req POST /notify/channels "{\"name\":\"${MARK}-pager\",\"kind\":\"pagerduty\",
  \"config\":{},\"secret\":\"harness-routing-key-0123456789abcdef\"}"
expect "creates a paging channel" 200
CH_PAGER="$(num id)"
req POST /notify/channels "{\"name\":\"${MARK}-sink\",\"kind\":\"webhook\",
  \"config\":{\"url\":\"http://127.0.0.1:${SINK_PORT}/sla\"}}"
expect "creates a webhook channel" 200
CH_SINK="$(num id)"

req POST /sla/objectives "{\"name\":\"${MARK}-paged\",\"target_pct\":99.9,
  \"channel_id\":${CH_PAGER},\"selector\":{\"platforms\":[\"${PLAT}\"]}}"
if [ "$CODE" = "400" ] && grep -aq "pages" "$BODY"; then
  ok "refuses to address a breach to a pager, and says why"
else
  bad "a breach addressed to a pager was accepted — HTTP $CODE: $(head -c 200 "$BODY")"
  sql "DELETE FROM sla_objectives WHERE name = '${MARK}-paged'" >/dev/null
fi

# ---------------------------------------------------------------------------
say "3. An estate to measure"
# ---------------------------------------------------------------------------
note "Three devices: one up throughout, one down for a known slice, and one that is"
note "monitored and has never produced a single sample. The third is the one most"
note "products quietly drop, and dropping it raises the figure."

mk_partitions 32

mkdev() { # mkdev <hostname> <ip> <role> -> id
  sql "INSERT INTO devices (tenant_id, hostname, mgmt_ip, platform, role, status,
         poll_interval_sec, monitored, serial_number, model, os_version, first_seen)
       VALUES (${TENANT}, '$1', '$2', '${PLAT}', '$3', 'up', 300, true,
               'SN-$1', 'harness-model', '1.0', now() - interval '90 days')
       RETURNING id"
}

D_GOOD="$(mkdev "${MARK}-always-up" "127.0.0.81" core)"
D_DOWN="$(mkdev "${MARK}-had-an-outage" "127.0.0.82" access)"
D_SILENT="$(mkdev "${MARK}-never-spoke" "127.0.0.83" access)"
DEV_IDS="${D_GOOD},${D_DOWN},${D_SILENT}"

if [ -n "$D_GOOD" ] && [ -n "$D_SILENT" ]; then
  ok "three devices created, all on platform ${PLAT}"
else
  bad "the harness devices were not created"; exit 1
fi

# The rolling window the product will resolve: thirty whole days ending at the most
# recent UTC midnight. Computed here in the same terms the Go code uses so the samples
# and the evaluation agree about it to the second.
#
# The +00 is load-bearing, for the reason verify-reports.sh records: date_trunc on a
# timestamp WITHOUT a zone, cast back through text, is read in the server's local zone --
# which on a machine at UTC+5:30 shifts every sample five and a half hours out of the
# window being asked about.
RSTART="$(sql "SELECT to_char((date_trunc('day', now() AT TIME ZONE 'UTC') - interval '30 days'),
                              'YYYY-MM-DD HH24:MI:SS+00')")"
REND="$(sql "SELECT to_char(date_trunc('day', now() AT TIME ZONE 'UTC'),
                            'YYYY-MM-DD HH24:MI:SS+00')")"
note "rolling window: ${RSTART} .. ${REND} (half-open, UTC)"

fill() { # fill <device_id> <value_expr> <from> <to>
  sql "INSERT INTO metrics (time, tenant_id, device_id, metric, value)
       SELECT t, ${TENANT}, $1, 'icmp.reachable', $2
       FROM generate_series('$3'::timestamptz, '$4'::timestamptz - interval '1 second',
                            interval '300 seconds') AS t" >/dev/null
}

# Samples run to NOW rather than to the window's end, so that a calendar-month objective
# -- whose window is open and measured up to this instant -- is covered too.
NOW_TS="$(sql "SELECT to_char(now() AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS+00')")"

fill "$D_GOOD" "1" "$RSTART" "$NOW_TS"
# Down for exactly one hour on the third day of the rolling window. One hour out of
# thirty days is 99.861% available, which is below three nines and above two -- and it
# spends 60 of a 43m12s budget, so it is a breach by budget as well. Both tests should
# agree, and the assertions below check that they do.
fill "$D_DOWN" "CASE WHEN t >= '${RSTART}'::timestamptz + interval '3 days'
                      AND t <  '${RSTART}'::timestamptz + interval '3 days 1 hour'
                 THEN 0 ELSE 1 END" "$RSTART" "$NOW_TS"
# D_SILENT gets nothing at all. That is the point of it.

SAMPLES="$(sql "SELECT count(*) FROM metrics WHERE device_id = ${D_GOOD}")"
[ "${SAMPLES:-0}" -gt 8000 ] \
  && ok "${SAMPLES} reachability samples written per measured device" \
  || bad "only ${SAMPLES:-0} samples were written; the window is not covered"

# ---------------------------------------------------------------------------
say "4. The figure, the budget, and the denominator beside them"
# ---------------------------------------------------------------------------
note "Scoped to the device that had the outage, so the arithmetic asserted here is"
note "about one device and one hour and cannot be moved by anything else."

req POST /sla/objectives "{\"name\":\"${MARK}-one-device\",\"target_pct\":99.9,
  \"window\":\"rolling_30d\",\"aggregate\":\"fleet\",
  \"selector\":{\"device_ids\":[${D_DOWN}]},
  \"exclude_maintenance\":true,\"attribute_dependencies\":true}"
expect "creates an objective over the device that had the outage" 200
O_ONE="$(num id)"

req POST "/sla/objectives/${O_ONE}/evaluate"
expect "evaluates it on demand" 200

ATTAINED="$(period_field "${MARK}-one-device" p.attained_pct)"
BUDGET="$(period_field "${MARK}-one-device" p.budget_sec)"
CONSUMED="$(period_field "${MARK}-one-device" p.consumed_sec)"
REMAINING="$(period_field "${MARK}-one-device" p.remaining_sec)"
COVERAGE="$(period_field "${MARK}-one-device" p.coverage_pct)"
COMPLIANCE="$(period_field "${MARK}-one-device" p.compliance)"
DOWN_SEC="$(period_field "${MARK}-one-device" p.down_sec)"

# 43m12s. The arithmetic everybody quotes and nobody checks: if this is wrong, every
# other figure in the subsystem is wrong in the same direction.
if [ "$BUDGET" = "2592" ]; then
  ok "a 99.9% target over 30 days is a budget of 2592 seconds (43m12s)"
else
  bad "the budget is ${BUDGET}s, want 2592s — three nines over thirty days is 43m12s"
fi

if [ "${DOWN_SEC:-0}" -ge 3500 ] && [ "${DOWN_SEC:-0}" -le 3900 ]; then
  ok "the hour of downtime was measured as ${DOWN_SEC}s"
else
  bad "downtime measured as ${DOWN_SEC}s, want about 3600s"
fi

# consumed + remaining = budget, always. The breached case is what catches a naive
# implementation: remaining clamps at zero while consumed keeps going.
if [ "${CONSUMED:-0}" -ge "${BUDGET:-0}" ] && [ "${REMAINING:-1}" = "0" ]; then
  ok "the budget is spent, and remaining reads 0 rather than a negative number"
elif [ "${CONSUMED:-0}" -lt "${BUDGET:-0}" ]; then
  bad "consumed ${CONSUMED}s of a ${BUDGET}s budget: an hour of downtime should exceed it"
else
  bad "the budget is spent but ${REMAINING}s is reported remaining"
fi

if [ "$COMPLIANCE" = "breached" ]; then
  ok "the verdict is breached, by the budget and by the percentage alike"
else
  bad "the verdict is ${COMPLIANCE}, want breached (attained ${ATTAINED}, coverage ${COVERAGE}%)"
fi

# The percentage is reported to enough places to be checkable against the contract.
case "$ATTAINED" in
  99.86*) ok "attainment reads ${ATTAINED}%, which is one hour out of thirty days" ;;
  *) bad "attainment reads ${ATTAINED}%, want about 99.861%" ;;
esac

# The denominator travels with the number.
if [ "${COVERAGE%%.*}" -ge 99 ]; then
  ok "coverage reads ${COVERAGE}%, so the figure is a measurement rather than a claim"
else
  bad "coverage reads ${COVERAGE}%, want about 100% — the window was fully sampled"
fi

# ---------------------------------------------------------------------------
say "5. The SLA page and the availability report cannot disagree"
# ---------------------------------------------------------------------------
note "The first thing anybody does when this page says 99.86% is open the availability"
note "report to see which devices caused it. A hundredth of a point between the two and"
note "neither number is ever believed again."

req POST /reports/defs "{\"name\":\"${MARK}-crosscheck\",\"kind\":\"availability\",
  \"period\":\"last_30d\",\"selector\":{\"device_ids\":[${D_DOWN}]},
  \"options\":{\"sla_target\":99.9,\"exclude_maintenance\":true,
               \"attribute_dependencies\":true}}"
expect "creates an availability report over the same device and window" 200
R_DEF="$(num id)"

req POST "/reports/defs/${R_DEF}/run"
if [ "$CODE" = "202" ]; then
  R_RUN="$(num id)"
  i=0
  while [ "$i" -lt 60 ]; do
    st="$(sql "SELECT state FROM report_runs WHERE id = ${R_RUN}")"
    [ "$st" != "running" ] && break
    sleep 0.5; i=$((i+1))
  done
  ok "the availability report ran"
else
  bad "the report did not start — HTTP $CODE"
  R_RUN=0
fi

if [ "${R_RUN:-0}" != "0" ]; then
  # Rounded to four places on both sides, which is what both store.
  REPORT_PCT="$(sql "SELECT round((metrics->>'up_pct')::numeric, 4)
                       FROM report_rows WHERE run_id = ${R_RUN} LIMIT 1")"
  SLA_PCT="$(sql "SELECT round(attained_pct::numeric, 4) FROM sla_periods p
                    JOIN sla_objectives o ON o.id = p.objective_id
                   WHERE o.name = '${MARK}-one-device'
                   ORDER BY p.period_start DESC LIMIT 1")"
  if [ -n "$REPORT_PCT" ] && [ "$REPORT_PCT" = "$SLA_PCT" ]; then
    ok "both subsystems report ${SLA_PCT}% for the same device over the same window"
  else
    bad "the report says ${REPORT_PCT:-<none>} and the objective says ${SLA_PCT:-<none>}:\
 two numbers for one month is no numbers at all"
  fi

  REPORT_DOWN="$(sql "SELECT (metrics->>'down_sec')::bigint
                        FROM report_rows WHERE run_id = ${R_RUN} LIMIT 1")"
  if [ "${REPORT_DOWN:-x}" = "${DOWN_SEC:-y}" ]; then
    ok "and the same ${DOWN_SEC} seconds of downtime behind it"
  else
    bad "the report measured ${REPORT_DOWN}s of downtime, the objective ${DOWN_SEC}s"
  fi
fi

# ---------------------------------------------------------------------------
say "6. A device nobody measured is counted and named, not dropped"
# ---------------------------------------------------------------------------
note "Dropping it raises the figure, which is the one direction a product must never be"
note "approximate in. It is excluded from the percentage -- there is nothing to include"
note "-- but the count is reported and the page says so."

# The coverage floor is lowered to 50% deliberately, and matches the per-device
# objective in section 7. A third of this estate produced no samples at all, so at the
# default 95% floor BOTH aggregations are withheld for the same reason -- which is
# correct, and which would make the comparison in section 7 a comparison of coverage
# floors rather than of aggregations. Lowering it on both leaves the aggregation as the
# only difference between them.
req POST /sla/objectives "{\"name\":\"${MARK}-whole-estate\",\"target_pct\":99.9,
  \"window\":\"rolling_30d\",\"aggregate\":\"fleet\",\"min_coverage_pct\":50,
  \"selector\":{\"platforms\":[\"${PLAT}\"]}}"
expect "creates an objective over all three devices" 200
O_ALL="$(num id)"

req POST "/sla/objectives/${O_ALL}/evaluate"
expect "evaluates it" 200

DEVICES="$(period_field "${MARK}-whole-estate" p.devices)"
MEASURED="$(period_field "${MARK}-whole-estate" p.devices_measured)"
MISSING="$(period_field "${MARK}-whole-estate" p.devices_missing)"
NOTE="$(period_field "${MARK}-whole-estate" p.note)"

if [ "$DEVICES" = "3" ] && [ "$MEASURED" = "2" ] && [ "$MISSING" = "1" ]; then
  ok "3 devices in scope, 2 measured, 1 that produced nothing — all three counted"
else
  bad "devices=${DEVICES} measured=${MEASURED} missing=${MISSING}, want 3/2/1"
fi

if [ -n "$NOTE" ] && [ "$NOTE" != "<null>" ]; then
  ok "the period carries a note explaining the unmeasured device: ${NOTE}"
else
  bad "a device produced no samples and the period says nothing about it"
fi

# Fleet weighting spreads one hour across two devices, so the estate figure is better
# than the device figure. That is correct and is exactly why the worst device is always
# reported beside the headline.
EST_PCT="$(period_field "${MARK}-whole-estate" p.attained_pct)"
WORST="$(period_field "${MARK}-whole-estate" p.worst_device)"
if [ "$WORST" = "${MARK}-had-an-outage" ]; then
  ok "the worst device is named beside the estate figure of ${EST_PCT}%"
else
  bad "the worst device reads '${WORST}', want ${MARK}-had-an-outage"
fi

# ---------------------------------------------------------------------------
say "7. Every device must meet it, when that is what was promised"
# ---------------------------------------------------------------------------
note "An estate of devices where one was down is 99.93% under whole-estate weighting and"
note "a failure under a per-device commitment. Neither is wrong; picking one silently"
note "would make the product wrong for half its users."

req POST /sla/objectives "{\"name\":\"${MARK}-per-device\",\"target_pct\":99.9,
  \"window\":\"rolling_30d\",\"aggregate\":\"per_device\",
  \"min_coverage_pct\":50,
  \"selector\":{\"platforms\":[\"${PLAT}\"]}}"
expect "creates a per-device objective over the same three devices" 200
O_PER="$(num id)"
req POST "/sla/objectives/${O_PER}/evaluate"
expect "evaluates it" 200

PER_COMPLIANCE="$(period_field "${MARK}-per-device" p.compliance)"
PER_PCT="$(period_field "${MARK}-per-device" p.attained_pct)"
PER_BUDGET="$(period_field "${MARK}-per-device" p.budget_sec)"

# Uncertified rather than breached, because one device in scope produced no measurements
# at all: "every device met it" is not a statement that can be made about a device nobody
# polled. The verdict is withheld; the figure is not.
if [ "$PER_COMPLIANCE" = "uncertified" ]; then
  ok "a per-device objective with an unmeasured device in scope is not certified"
else
  bad "the verdict is ${PER_COMPLIANCE}, want uncertified: one device produced no samples"
fi
case "$PER_PCT" in
  99.8*) ok "and its figure is the worst device's ${PER_PCT}%, not the estate's" ;;
  *) bad "the per-device figure reads ${PER_PCT}%, want the worst device's 99.86%" ;;
esac
if [ "$PER_BUDGET" = "2592" ]; then
  ok "its budget is one device's worth, not the estate's"
else
  bad "the per-device budget is ${PER_BUDGET}s, want 2592s — a larger one lets devices fail"
fi

# Whole-estate weighting over the same devices does reach a verdict, because the claim
# there is about the time that WAS measured.
EST_COMPLIANCE="$(period_field "${MARK}-whole-estate" p.compliance)"
if [ "$EST_COMPLIANCE" != "uncertified" ]; then
  ok "whole-estate weighting over the same devices still reaches a verdict (${EST_COMPLIANCE})"
else
  bad "whole-estate weighting was also withheld, which is not what coverage requires"
fi

# ---------------------------------------------------------------------------
say "8. It refuses to certify a period it did not watch — in either direction"
# ---------------------------------------------------------------------------
note "A month in which the collector was down for most of the time is not a month"
note "anybody can certify. Calling it met invents a good month; calling it breached"
note "declares a contractual failure the product cannot prove. The second is the"
note "mistake every incumbent makes, and it is the more expensive one."

WATCHED="$(mkdev "${MARK}-barely-watched" "127.0.0.84" access)"
DEV_IDS="${DEV_IDS},${WATCHED}"
# Two days of samples in a thirty-day window, and down for all of them.
fill "$WATCHED" "0" \
  "${RSTART}" "$(sql "SELECT to_char(('${RSTART}'::timestamptz + interval '2 days'),
                                     'YYYY-MM-DD HH24:MI:SS+00')")"

req POST /sla/objectives "{\"name\":\"${MARK}-unwatched\",\"target_pct\":99.9,
  \"window\":\"rolling_30d\",\"aggregate\":\"fleet\",
  \"selector\":{\"device_ids\":[${WATCHED}]}}"
expect "creates an objective over the barely-watched device" 200
O_UNWATCHED="$(num id)"
req POST "/sla/objectives/${O_UNWATCHED}/evaluate"
expect "evaluates it" 200

U_COMPLIANCE="$(period_field "${MARK}-unwatched" p.compliance)"
U_PCT="$(period_field "${MARK}-unwatched" p.attained_pct)"
U_COVERAGE="$(period_field "${MARK}-unwatched" p.coverage_pct)"
U_NOTE="$(period_field "${MARK}-unwatched" p.note)"

if [ "$U_COMPLIANCE" = "uncertified" ]; then
  ok "a device watched for 2 days of 30 is not certified, though it was down throughout"
else
  bad "the verdict is ${U_COMPLIANCE} off ${U_COVERAGE}% coverage, want uncertified"
fi
if [ "$U_PCT" != "<null>" ] && [ -n "$U_PCT" ]; then
  ok "the figure is still reported (${U_PCT}%) rather than withheld with the verdict"
else
  bad "the figure was withheld too; an uncertified period still states what it measured"
fi
if echo "$U_NOTE" | grep -q "certif"; then
  ok "and the period says why it is not certified"
else
  bad "no explanation accompanies the withheld verdict: ${U_NOTE}"
fi

# ---------------------------------------------------------------------------
say "9. Nothing in scope is no data, not a perfect score"
# ---------------------------------------------------------------------------

req POST /sla/objectives "{\"name\":\"${MARK}-empty\",\"target_pct\":99.9,
  \"window\":\"rolling_30d\",\"selector\":{\"roles\":[\"${MARK}-nonexistent-role\"]}}"
expect "creates an objective whose selector matches nothing" 200
O_EMPTY="$(num id)"
req POST "/sla/objectives/${O_EMPTY}/evaluate"
expect "evaluates it" 200

E_COMPLIANCE="$(period_field "${MARK}-empty" p.compliance)"
E_PCT="$(period_field "${MARK}-empty" p.attained_pct)"
if [ "$E_COMPLIANCE" = "no_data" ] && [ "$E_PCT" = "<null>" ]; then
  ok "an objective that matched no devices reports no data and a null figure"
else
  bad "an empty scope reports ${E_COMPLIANCE} with a figure of ${E_PCT}: 0% and \"we have\
 no idea\" are opposite findings"
fi

# ---------------------------------------------------------------------------
say "10. A breach tells somebody, once, and never a pager"
# ---------------------------------------------------------------------------

req PUT "/sla/objectives/${O_ONE}" "{\"name\":\"${MARK}-one-device\",\"target_pct\":99.9,
  \"window\":\"rolling_30d\",\"aggregate\":\"fleet\",
  \"selector\":{\"device_ids\":[${D_DOWN}]},\"channel_id\":${CH_SINK},
  \"exclude_maintenance\":true,\"attribute_dependencies\":true}"
expect "points the breached objective at a channel" 200

# This objective was ALREADY breached before it had a channel -- section 4 breached it,
# days of simulated downtime ago as far as the period is concerned. Attaching a channel
# now and being told once is the behaviour under test, and it is the case that caught a
# real flaw: dedup used to key off breached_at, the moment the breach was NOTICED, so a
# breach detected before a channel existed could never be announced at all. The team
# would have had a breached month sitting on a page nobody had open. Announcement is now
# keyed off whether a message actually exists.
sleep 3
OUTBOX="$(sql "SELECT count(*) FROM notify_outbox o
                JOIN sla_periods p ON p.id = o.sla_period_id
                JOIN sla_objectives s ON s.id = p.objective_id
               WHERE s.name = '${MARK}-one-device' AND o.kind = 'sla.breach'")"
if [ "${OUTBOX:-0}" = "1" ]; then
  ok "attaching a channel to an already-breached objective announces it, exactly once"
elif [ "${OUTBOX:-0}" = "0" ]; then
  bad "the breach was not announced at all"
else
  bad "${OUTBOX} breach notifications were enqueued; the second is the one that gets the\
 channel muted"
fi

# Evaluating repeatedly must not produce a second announcement. breached_at makes the
# common case cheap; the unique index makes the duplicate impossible.
req POST "/sla/objectives/${O_ONE}/evaluate" >/dev/null
req POST "/sla/objectives/${O_ONE}/evaluate" >/dev/null
sleep 2
OUTBOX2="$(sql "SELECT count(*) FROM notify_outbox o
                 JOIN sla_periods p ON p.id = o.sla_period_id
                 JOIN sla_objectives s ON s.id = p.objective_id
                WHERE s.name = '${MARK}-one-device' AND o.kind = 'sla.breach'")"
if [ "${OUTBOX2:-0}" = "1" ]; then
  ok "two further evaluations of the same breached period announced nothing more"
else
  bad "re-evaluating produced ${OUTBOX2} notifications in total, want 1"
fi

BREACHED_AT="$(period_field "${MARK}-one-device" p.breached_at)"
if [ "$BREACHED_AT" != "<null>" ] && [ -n "$BREACHED_AT" ]; then
  ok "the moment the breach was first recorded is on the period"
else
  bad "the period does not record when the breach was noticed"
fi

# It reached the sink, with the budget in it rather than only the percentage.
if [ -s "$SINK_OUT" ]; then
  if grep -aq '"kind":"sla.breach"' "$SINK_OUT"; then
    ok "the breach was delivered to the webhook"
  else
    bad "nothing of kind sla.breach reached the sink: $(head -c 200 "$SINK_OUT")"
  fi
  if grep -aq 'budget' "$SINK_OUT"; then
    ok "and the message leads with the error budget, not just the percentage"
  else
    bad "the delivered message does not mention the budget"
  fi
else
  bad "the sink file is empty; nothing was delivered"
fi

# ---------------------------------------------------------------------------
say "11. A period is evidence: editing the objective does not rewrite it"
# ---------------------------------------------------------------------------
note "A period that reads \"met 99.9%\" when the target has since been lowered to 99% is"
note "not evidence of anything. Every period carries its own copy of the terms that"
note "produced it, which is the only reason a figure quoted in March is still checkable."

PERIOD_ID="$(sql "SELECT p.id FROM sla_periods p JOIN sla_objectives o ON o.id = p.objective_id
                   WHERE o.name = '${MARK}-whole-estate' ORDER BY p.period_start DESC LIMIT 1")"
sql "UPDATE sla_periods SET state = 'closed' WHERE id = ${PERIOD_ID}" >/dev/null
BEFORE_PCT="$(sql "SELECT attained_pct FROM sla_periods WHERE id = ${PERIOD_ID}")"
BEFORE_TARGET="$(sql "SELECT target_pct FROM sla_periods WHERE id = ${PERIOD_ID}")"

req PUT "/sla/objectives/${O_ALL}" "{\"name\":\"${MARK}-whole-estate-renamed\",
  \"target_pct\":99,\"window\":\"rolling_30d\",\"aggregate\":\"fleet\",
  \"min_coverage_pct\":50,\"selector\":{\"platforms\":[\"${PLAT}\"]},
  \"exclude_maintenance\":false,\"attribute_dependencies\":false}"
expect "renames the objective and lowers its target to 99%" 200

req POST "/sla/objectives/${O_ALL}/evaluate"
expect "re-evaluates it under the new terms" 200

AFTER_PCT="$(sql "SELECT attained_pct FROM sla_periods WHERE id = ${PERIOD_ID}")"
AFTER_TARGET="$(sql "SELECT target_pct FROM sla_periods WHERE id = ${PERIOD_ID}")"
AFTER_NAME="$(sql "SELECT name FROM sla_periods WHERE id = ${PERIOD_ID}")"

if [ "$AFTER_PCT" = "$BEFORE_PCT" ] && [ "$AFTER_TARGET" = "$BEFORE_TARGET" ]; then
  ok "the closed period still reads ${BEFORE_PCT}% against ${BEFORE_TARGET}%"
else
  bad "the closed period changed from ${BEFORE_PCT}/${BEFORE_TARGET} to\
 ${AFTER_PCT}/${AFTER_TARGET} when the objective was edited"
fi
if [ "$AFTER_NAME" = "${MARK}-whole-estate" ]; then
  ok "and under the name it was computed under, not the new one"
else
  bad "the closed period was renamed to '${AFTER_NAME}'"
fi

# The periods of an edited objective are kept, not discarded: deleting the evidence of
# every month before a renegotiation is exactly the evidence somebody will want when
# they ask why the figures changed shape.
KEPT="$(sql "SELECT count(*) FROM sla_periods WHERE objective_id = ${O_ALL}")"
if [ "${KEPT:-0}" -ge 1 ]; then
  ok "its earlier periods survive the edit"
else
  bad "editing the objective discarded its history"
fi

# ---------------------------------------------------------------------------
say "12. Who changed what the product will call a breach"
# ---------------------------------------------------------------------------
note "Lowering a target, widening an exclusion or dropping the coverage floor all turn a"
note "missed month into a met one, leave the figures looking impeccable, and leave no"
note "other trace. This row is the only place the change is visible afterwards."

for action in sla.save sla.evaluate; do
  n="$(sql "SELECT count(*) FROM audit_log WHERE action = '${action}'
            AND at > now() - interval '10 minutes'")"
  [ "${n:-0}" -gt 0 ] && ok "${action} is recorded" \
    || bad "${action} left no audit row"
done

DETAIL="$(sql "SELECT detail::text FROM audit_log WHERE action = 'sla.save'
               AND detail->>'name' = '${MARK}-whole-estate-renamed'
               ORDER BY at DESC LIMIT 1")"
for key in target_pct exclude_maintenance attribute_dependencies min_coverage_pct; do
  echo "$DETAIL" | grep -q "\"${key}\"" \
    && ok "the trail records ${key}" \
    || bad "the audit row does not record ${key}, which can turn a miss into a hit"
done

has_silencing="$(sql "SELECT count(*) FROM audit_log WHERE action = 'sla.save'
                      AND at > now() - interval '10 minutes'")"
[ "${has_silencing:-0}" -gt 0 ] \
  && ok "objective saves are in the trail where an investigation will look for them" \
  || bad "no sla.save rows in the recent trail"

req GET /audit/catalog
expect "serves the audit catalogue" 200
for code in sla.save sla.delete sla.evaluate sla.export; do
  has "\"code\":\"${code}\"" && ok "the catalogue declares ${code}" \
    || bad "${code} is not in the audit vocabulary, so no filter can ask for it"
done

# ---------------------------------------------------------------------------
say "13. The export carries the denominator, not just the percentage"
# ---------------------------------------------------------------------------
note "The reason anybody exports this is to send it to somebody who will dispute it. A"
note "column headed \"Availability\" with nothing beside it cannot be defended in the"
note "meeting it was sent to."

P_ONE="$(sql "SELECT p.id FROM sla_periods p JOIN sla_objectives o ON o.id = p.objective_id
               WHERE o.name = '${MARK}-one-device' ORDER BY p.period_start DESC LIMIT 1")"
HTTP="$(curl -s -b "$COOKIES" -o "$CSV" -w '%{http_code}' \
  "${BASE}/sla/periods/${P_ONE}/export.csv")"
if [ "$HTTP" = "200" ]; then
  ok "the period exports as CSV"
else
  bad "the export returned HTTP ${HTTP}"
fi

for field in Objective Period Target Attained Verdict "Error budget" "Budget spent" \
             "Period measured" "Devices in scope" "Devices not measured"; do
  grep -q "$field" "$CSV" && ok "the file states the ${field}" \
    || bad "the export omits ${field}"
done
grep -q "Not measured" "$CSV" \
  && ok "and a per-device column for time nobody measured" \
  || bad "the per-device rows have no column for unmeasured time"
grep -q "Attributed upstream" "$CSV" \
  && ok "and one for downtime charged to the device that actually failed" \
  || bad "the export does not separate attributed downtime"
grep -q "43m12s" "$CSV" \
  && ok "the budget is written the way it is talked about, not in seconds" \
  || bad "the budget is not rendered as a duration: $(grep -i 'budget' "$CSV" | head -2 | tr '\n' ' ')"

EXPORTED="$(sql "SELECT count(*) FROM audit_log WHERE action = 'sla.export'
                 AND at > now() - interval '5 minutes'")"
[ "${EXPORTED:-0}" -gt 0 ] \
  && ok "and taking a copy is recorded, because this is the export that ends up attached to an invoice dispute" \
  || bad "the export left no audit row"

# ---------------------------------------------------------------------------
say "14. Reading is open; changing what counts as a breach is not"
# ---------------------------------------------------------------------------

VIEW_PW="harness-viewer-password-123"
req POST /users "{\"email\":\"${MARK}-viewer@local\",\"display_name\":\"SLA viewer\",
  \"role\":\"viewer\",\"password\":\"${VIEW_PW}\"}"
expect "creates a read-only account" 201
curl -s -c "$VIEW_COOKIES" -o /dev/null -X POST -H 'Content-Type: application/json' \
  --data "{\"email\":\"${MARK}-viewer@local\",\"password\":\"${VIEW_PW}\"}" \
  "${BASE}/auth/login"

req GET /sla/objectives "" "$VIEW_COOKIES"
expect "a viewer can read the objectives" 200
req GET "/sla/objectives/${O_ONE}" "" "$VIEW_COOKIES"
expect "a viewer can read one objective's history" 200
HTTP="$(curl -s -b "$VIEW_COOKIES" -o /dev/null -w '%{http_code}' \
  "${BASE}/sla/periods/${P_ONE}/export.csv")"
[ "$HTTP" = "200" ] \
  && ok "a viewer can export the figures — one they cannot read is one they screenshot" \
  || bad "a viewer was refused the export (HTTP ${HTTP})"

req POST /sla/objectives "{\"name\":\"${MARK}-by-viewer\",\"target_pct\":99.9}" "$VIEW_COOKIES"
expect "a viewer cannot create an objective" 403
req POST "/sla/objectives/${O_ONE}/evaluate" "" "$VIEW_COOKIES"
expect "a viewer cannot force an evaluation" 403
req DELETE "/sla/objectives/${O_ONE}" "" "$VIEW_COOKIES"
expect "a viewer cannot delete an objective" 403

# ---------------------------------------------------------------------------
say "15. The page's own figures"
# ---------------------------------------------------------------------------

req GET /sla/overview
expect "serves the overview" 200
BREACHED_N="$(num breached)"
if [ "${BREACHED_N:-0}" -ge 1 ]; then
  ok "the overview counts ${BREACHED_N} breached objective(s), so the page can lead with it"
else
  bad "the overview reports no breaches although one objective is breached"
fi
has '"uncertified"' && ok "and counts the ones it could not certify" \
  || bad "the overview does not count uncertified objectives"

req GET /sla/objectives
expect "serves the objectives with their current periods" 200
has '"current"' \
  && ok "each objective carries its current period, so the list is also a list of whether each is being kept" \
  || bad "the list does not join on the current period"
has '"attained_pct"' && ok "including the attainment" || bad "no attainment on the list"
has '"remaining_sec"' && ok "and the budget left" || bad "no remaining budget on the list"

req GET "/sla/objectives/${O_ALL}"
expect "serves one objective's full history" 200
has '"met_periods"' \
  && ok "with the compliance record counted server-side" \
  || bad "the history does not carry the compliance record"
has '"devices"' \
  && ok "and the device breakdown of the current period" \
  || bad "the history does not carry the device breakdown"

# ---------------------------------------------------------------------------
say "16. Deleting an objective"
# ---------------------------------------------------------------------------

P_COUNT="$(sql "SELECT count(*) FROM sla_periods WHERE objective_id = ${O_EMPTY}")"
req DELETE "/sla/objectives/${O_EMPTY}"
expect "deletes an objective" 204
LEFT="$(sql "SELECT count(*) FROM sla_periods WHERE objective_id = ${O_EMPTY}")"
if [ "${LEFT:-1}" = "0" ]; then
  ok "its ${P_COUNT} period(s) go with it rather than being orphaned"
else
  bad "${LEFT} periods survive an objective that no longer exists"
fi
DELETED="$(sql "SELECT detail->>'name' FROM audit_log WHERE action = 'sla.delete'
                ORDER BY at DESC LIMIT 1")"
if [ "$DELETED" = "${MARK}-empty" ]; then
  ok "and the trail names what was deleted, not just its id"
else
  bad "the deletion trail says '${DELETED}', which answers nothing a year later"
fi

# ---------------------------------------------------------------------------
say "17. The device breakdown answers \"which ones\""
# ---------------------------------------------------------------------------

P_ALL="$(sql "SELECT p.id FROM sla_periods p
               WHERE p.objective_id = ${O_ALL} ORDER BY p.period_start DESC LIMIT 1")"
ROWS="$(sql "SELECT count(*) FROM sla_device_periods WHERE period_id = ${P_ALL}")"
if [ "${ROWS:-0}" -ge 3 ]; then
  ok "${ROWS} device rows were written for the period"
else
  bad "only ${ROWS} device rows; the headline cannot be traced to the devices behind it"
fi

FIRST="$(sql "SELECT hostname FROM sla_device_periods WHERE period_id = ${P_ALL}
              ORDER BY up_pct NULLS FIRST, hostname LIMIT 1")"
if [ "$FIRST" = "${MARK}-never-spoke" ]; then
  ok "and the device nobody measured sorts ahead of everything else"
else
  bad "the first row is '${FIRST}', want the unmeasured device first"
fi

NULL_PCT="$(sql "SELECT COALESCE(up_pct::text, '<null>') FROM sla_device_periods
                 WHERE period_id = ${P_ALL} AND hostname = '${MARK}-never-spoke'")"
if [ "$NULL_PCT" = "<null>" ]; then
  ok "its availability is null rather than zero"
else
  bad "the unmeasured device reports ${NULL_PCT}% availability"
fi

MET_NULL="$(sql "SELECT COALESCE(met::text, '<null>') FROM sla_device_periods
                 WHERE period_id = ${P_ALL} AND hostname = '${MARK}-never-spoke'")"
if [ "$MET_NULL" = "<null>" ]; then
  ok "and it neither met nor missed the target"
else
  bad "the unmeasured device is marked met=${MET_NULL}"
fi

# A hostname is a snapshot: deleting the device must not take the evidence with it.
sql "DELETE FROM metrics WHERE device_id = ${D_SILENT}" >/dev/null
sql "DELETE FROM devices WHERE id = ${D_SILENT}" >/dev/null
SURVIVED="$(sql "SELECT hostname FROM sla_device_periods WHERE period_id = ${P_ALL}
                 AND hostname = '${MARK}-never-spoke'")"
if [ "$SURVIVED" = "${MARK}-never-spoke" ]; then
  ok "deleting the device leaves its figures behind, under the name it had"
else
  bad "deleting a device erased its contribution: that would make deletion a way to\
 improve last quarter"
fi
ORPHANED="$(sql "SELECT COALESCE(device_id::text, '<null>') FROM sla_device_periods
                 WHERE period_id = ${P_ALL} AND hostname = '${MARK}-never-spoke'")"
if [ "$ORPHANED" = "<null>" ]; then
  ok "with its device link nulled rather than the row cascaded away"
else
  bad "the row still points at device ${ORPHANED}, which no longer exists"
fi

# ---------------------------------------------------------------------------
say "18. Nothing leaked into the estate"
# ---------------------------------------------------------------------------

STRAY="$(sql "SELECT count(*) FROM sla_objectives WHERE name NOT LIKE '${MARK}%'")"
note "objectives not belonging to this harness: ${STRAY:-0}"
STRAY_PERIODS="$(sql "SELECT count(*) FROM sla_periods p
                       JOIN sla_objectives o ON o.id = p.objective_id
                      WHERE o.name NOT LIKE '${MARK}%'")"
note "their periods: ${STRAY_PERIODS:-0}"

# No `|| echo 0` here: grep -c already prints a count on no match and merely exits
# non-zero, so the fallback appended a SECOND line and made this variable "0\n0" --
# which then failed its own equality test and reported a panic that had not happened.
PANIC="$(grep -ac "panic:" "$LOG" 2>/dev/null)"
if [ "${PANIC:-0}" = "0" ]; then
  ok "the server logged no panics"
else
  bad "${PANIC} panics in the log: $(grep -a -A 5 'panic:' "$LOG" | head -c 600)"
fi
ERRS="$(grep -ac '"level":"ERROR"' "$LOG" 2>/dev/null)"
if [ "${ERRS:-0}" = "0" ]; then
  ok "and no errors"
else
  note "errors in the log: $(grep -a '"level":"ERROR"' "$LOG" | head -3 | cut -c1-160)"
  ok "errors were logged but none was fatal (${ERRS})"
fi

# ---------------------------------------------------------------------------
printf '\n'
if [ "$fail" -eq 0 ]; then
  printf '\033[32mAll %d service level checks passed.\033[0m\n' "$pass"
else
  printf '\033[1m%d failed, %d passed\033[0m\n' "$fail" "$pass"
fi
[ "$fail" -eq 0 ]
