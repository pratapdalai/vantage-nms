#!/usr/bin/env bash
# Verification of reporting: the figures somebody else is going to read.
#
# Every other harness in this repository checks that the product is right about the
# network NOW. This one checks something harder, because a report is evidence: the
# figures have to still be right, and still mean the same thing, after the estate they
# describe has moved on. So the questions here are not only "is the arithmetic correct"
# but "does the number survive the device being renamed, the report being edited, the
# definition being deleted, and the samples behind it being expired".
#
# Four properties are worth a harness rather than a unit test, because all four are
# about the join between the computation and the database and none of them can be seen
# from inside the Go package:
#
# THE DENOMINATOR. A device sampled for a fifth of a window must not report the
# availability of a device sampled for all of it. The industry shortcut -- count
# unsampled time as up, because absence of evidence of failure reads as health -- makes
# an estate whose monitoring has broken report perfectly. The unit tests assert this
# about ComputeAvailability; only a harness can assert it about the SQL that buckets by
# each device's own poll interval and the subtraction that follows.
#
# ATTRIBUTION. Downtime caused by an upstream failure must be reported in its own column
# and named to the device at fault, read from the judgement the alerting engine recorded
# at the time rather than re-derived from a topology that has since changed. That
# judgement lives in the alerts table, so verifying it means putting one there.
#
# REFUSAL. A capacity projection must be declined -- with a reason, in a fixed
# vocabulary -- when the data will not support a date. A product that always produces a
# date produces fabrications with decimal points, and a blank cell where the date would
# be reads as a bug rather than as information.
#
# THE SNAPSHOT. A run stores its own name, scope, options and the names of its subjects.
# Renaming a device, editing the report or deleting it outright must change nothing
# about what an earlier run said.
#
# Usage:
#   VANTAGE_DATABASE_URL="postgres://user:pass@host:5432/db?sslmode=disable" \
#     PSQL=/path/to/psql scripts/verify-reports.sh

set -uo pipefail

# Every run brings a key of its own to a database that may have seen another, and starts
# servers one after the other that must not wait for the last one to be given up.
export VANTAGE_NEW_KEY=true VANTAGE_CLUSTER_HEARTBEAT=500ms VANTAGE_CLUSTER_DEAD_AFTER=2s

BIN="${BIN:-./bin/vantaged.exe}"
[ -x "$BIN" ] || BIN=./bin/vantaged
SIMNET="${SIMNET:-./bin/vantage-simnet.exe}"
[ -x "$SIMNET" ] || SIMNET=./bin/vantage-simnet

PORT="${PORT:-18096}"
SINK_PORT="${SINK_PORT:-19211}"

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

MARK="harness-report"
# The platform every harness device carries. Every report saved here is scoped to it, so
# nothing in this harness measures the estate's own devices and nothing in the estate
# changes a figure asserted below.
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

# -q, for the reason verify-notify.sh records: without it a RETURNING value arrives
# followed by the command tag on its own line, and every id captured from an insert is
# two lines that turn the next query into a syntax error this helper swallows.
sql() { "$PSQL" -q "$VANTAGE_DATABASE_URL" -tAc "$1" 2>/dev/null | tr -d '\r'; }

cleanup() {
  for pid in ${SERVER_PID:-} ${SINK_PID:-}; do kill "$pid" 2>/dev/null; done
  wait 2>/dev/null
  # report_runs survive their definition on purpose, so they are deleted by name and not
  # by cascade -- which is itself one of the things asserted below.
  sql "DELETE FROM report_runs WHERE name LIKE '${MARK}%'" >/dev/null
  sql "DELETE FROM report_defs WHERE name LIKE '${MARK}%'" >/dev/null
  sql "DELETE FROM notify_channels WHERE name LIKE '${MARK}%'" >/dev/null
  sql "DELETE FROM maintenance_windows WHERE name LIKE '${MARK}%'" >/dev/null
  sql "DELETE FROM alert_rules WHERE name LIKE '${MARK}%'" >/dev/null
  sql "DELETE FROM users WHERE email = '${MARK}-viewer@local'" >/dev/null
  sql "DELETE FROM audit_log WHERE action LIKE 'report.%'
       AND at > now() - interval '1 hour'" >/dev/null
  # metrics have no FK to devices (a partitioned hypertable cannot carry one), so the
  # samples are deleted explicitly before the devices that own them.
  if [ -n "${DEV_IDS:-}" ]; then
    sql "DELETE FROM metrics WHERE device_id IN (${DEV_IDS})" >/dev/null
  fi
  sql "DELETE FROM devices WHERE platform = '${PLAT}'" >/dev/null
  rm -rf "$SCRATCH"
}
trap cleanup EXIT

say()  { printf '\n\033[1m%s\033[0m\n' "$*"; }
note() { printf '    \033[2m%s\033[0m\n' "$*"; }
ok()   { pass=$((pass+1)); printf '  \033[32m✓\033[0m %s\n' "$*"; }
bad()  { fail=$((fail+1)); printf '  \033[31m✗\033[0m %s\n' "$*"; }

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

has() { grep -aq "$1" "$BODY"; }
num() { grep -aoE "\"$1\":-?[0-9]+" "$BODY" | head -1 | cut -d: -f2; }

# refuse_def <description> <body> -- the API must reject this definition with a 400.
refuse_def() {
  req POST /reports/defs "$2"
  if [ "$CODE" = "400" ]; then
    ok "refuses $1"
  else
    bad "accepted $1 — HTTP $CODE: $(head -c 200 "$BODY")"
    sql "DELETE FROM report_defs WHERE name LIKE '${MARK}%'" >/dev/null
  fi
}

# run_and_wait <def_id> [json] -- start a run and wait for it to leave 'running'.
# Echoes the run id. A run is asynchronous by design: the endpoint answers 202 with the
# row so a page has something to poll instead of an operator pressing the button again.
run_and_wait() {
  local def="$1" data="${2:-{\}}" i=0 state=""
  req POST "/reports/defs/${def}/run" "$data"
  if [ "$CODE" != "202" ]; then
    echo "0"; return 1
  fi
  local run_id; run_id="$(num id)"
  while [ "$i" -lt 60 ]; do
    state="$(sql "SELECT state FROM report_runs WHERE id = ${run_id}")"
    [ "$state" != "running" ] && break
    sleep 0.5; i=$((i+1))
  done
  echo "$run_id"
}

# metric <device_id> <metric> <value> <offset_sec_ago> -- one sample.
# The partition is ensured first: metrics is partitioned by day and a write into a day
# with no partition fails, which on historical data is every write.
mk_partitions() {
  local days="$1" i=0
  while [ "$i" -le "$days" ]; do
    sql "SELECT ensure_metrics_partition((now() - interval '${i} days')::date)" >/dev/null
    i=$((i+1))
  done
}

# ---------------------------------------------------------------------------
say "Starting the sink and the server"
# ---------------------------------------------------------------------------

"$SIMNET" -notify-sink ":${SINK_PORT}" -sink-out "$SINK_OUT" >/dev/null 2>&1 &
SINK_PID=$!
sleep 1

sql "DELETE FROM report_defs WHERE name LIKE '${MARK}%'" >/dev/null
sql "DELETE FROM report_runs WHERE name LIKE '${MARK}%'" >/dev/null
sql "DELETE FROM devices WHERE platform = '${PLAT}'" >/dev/null

# The scheduler is ON for this harness, and the tick is a second: the point is to check
# that a report with a schedule runs itself and announces itself, which is the only part
# of the subsystem no unit test can reach.
VANTAGE_LISTEN=":${PORT}" \
VANTAGE_KEY_FILE="${SCRATCH}/kek.key" \
VANTAGE_LOG_LEVEL=debug \
VANTAGE_POLLER_ENABLED=false \
VANTAGE_DISCOVERY_ENABLED=false \
VANTAGE_ALERTING_ENABLED=false \
VANTAGE_REPORTING_ENABLED=true \
VANTAGE_REPORTING_TICK=1m \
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
  bad "the server did not start: $(tail -c 500 "$LOG")"; exit 1
fi

curl -s -c "$COOKIES" -o /dev/null -X POST -H 'Content-Type: application/json' \
  --data "{\"email\":\"${EMAIL}\",\"password\":\"${PASSWORD}\"}" "${BASE}/auth/login"
req GET /auth/me
expect "signed in as the administrator" 200

TENANT="$(sql "SELECT id FROM tenants ORDER BY id LIMIT 1")"

# ---------------------------------------------------------------------------
say "1. The vocabulary is published, not inferred"
# ---------------------------------------------------------------------------
note "A column's label, the sentence explaining it and the computation that fills it"
note "come from one place. The alternative is a page that says \"Fit\" with no answer"
note "to \"fit of what\", which is how a column nobody understands becomes one nobody"
note "trusts."

req GET /reports/catalog
expect "serves the reporting catalogue" 200
for kind in availability capacity inventory; do
  has "\"kind\":\"${kind}\"" && ok "publishes the ${kind} report" \
    || bad "the catalogue does not offer ${kind}"
done
for period in last_7d last_30d last_90d last_month last_quarter; do
  has "\"period\":\"${period}\"" && ok "publishes the ${period} window" \
    || bad "the catalogue does not offer ${period}"
done
has '"scheduler_running":true' \
  && ok "says the scheduler is running, which a page cannot otherwise tell from \"nothing is scheduled\"" \
  || bad "the catalogue does not report the scheduler as running"
has '"up_pct"' && ok "declares the availability column" || bad "no up_pct column is declared"
has '"unknown_sec"' \
  && ok "declares a column for time nobody measured" \
  || bad "there is no column for unmeasured time, which is the figure the industry hides"
has '"key":"projection"' \
  && ok "declares the column that says why there is no projection" \
  || bad "no projection column: a blank date would read as a bug"
has '"help"' && ok "columns carry the explanation, not just the label" \
  || bad "no column carries a help string"
# The resolved dates travel with the labels so an operator does not have to work out
# what "last calendar quarter" currently means before trusting the report.
if grep -aoE '"period":"last_month","label":"[^"]*","start":"[0-9]{4}-[0-9]{2}-[0-9]{2}T00:00:00Z"' "$BODY" >/dev/null; then
  ok "a relative window resolves to a date, and it starts at a UTC midnight"
else
  bad "last_month did not resolve to a midnight-aligned date: $(grep -ao '"period":"last_month"[^}]*' "$BODY" | head -c 200)"
fi

# ---------------------------------------------------------------------------
say "2. A definition that cannot produce a meaningful report is refused"
# ---------------------------------------------------------------------------

refuse_def "a report with no name" \
  "{\"name\":\"\",\"kind\":\"availability\",\"period\":\"last_30d\"}"
refuse_def "a kind the product cannot compute" \
  "{\"name\":\"${MARK}-bad\",\"kind\":\"telepathy\",\"period\":\"last_30d\"}"
refuse_def "a window the product cannot resolve" \
  "{\"name\":\"${MARK}-bad\",\"kind\":\"availability\",\"period\":\"last_fortnight\"}"
refuse_def "a cadence the scheduler does not understand" \
  "{\"name\":\"${MARK}-bad\",\"kind\":\"availability\",\"period\":\"last_30d\",\"schedule\":\"hourly\"}"
refuse_def "an hour that is not an hour of the day" \
  "{\"name\":\"${MARK}-bad\",\"kind\":\"availability\",\"period\":\"last_30d\",\"schedule\":\"daily\",\"schedule_hour\":25}"
refuse_def "an availability target above 100%" \
  "{\"name\":\"${MARK}-bad\",\"kind\":\"availability\",\"period\":\"last_30d\",
    \"options\":{\"sla_target\":101}}"
refuse_def "a capacity metric that is not a utilisation" \
  "{\"name\":\"${MARK}-bad\",\"kind\":\"capacity\",\"period\":\"last_30d\",
    \"options\":{\"metric\":\"icmp.reachable\"}}"

# A report addressed to a pager is refused at save time rather than at delivery. A
# report arriving at 06:00 is the fastest way to have a pager muted, and the page that
# then goes unheard is the one that mattered.
req POST /notify/channels "{\"name\":\"${MARK}-pager\",\"kind\":\"pagerduty\",
  \"config\":{},\"secret\":\"harness-routing-key-0123456789abcdef\"}"
expect "creates a paging channel to address a report to" 200
CH_PAGER="$(num id)"
req POST /notify/channels "{\"name\":\"${MARK}-sink\",\"kind\":\"webhook\",
  \"config\":{\"url\":\"http://127.0.0.1:${SINK_PORT}/report\"}}"
expect "creates a webhook channel" 200
CH_SINK="$(num id)"

req POST /reports/defs "{\"name\":\"${MARK}-paged\",\"kind\":\"availability\",
  \"period\":\"last_30d\",\"schedule\":\"daily\",\"channel_id\":${CH_PAGER}}"
if [ "$CODE" = "400" ] && grep -aq -i 'pag' "$BODY"; then
  ok "refuses to address a report to a paging channel, and says why"
else
  bad "a report addressed to a pager was accepted — HTTP $CODE: $(head -c 200 "$BODY")"
  sql "DELETE FROM report_defs WHERE name = '${MARK}-paged'" >/dev/null
fi

# ---------------------------------------------------------------------------
say "3. An estate to measure"
# ---------------------------------------------------------------------------
note "Four devices, each built to produce one finding the report must get right:"
note "one sampled throughout, one down for a known slice, one whose outage was"
note "somebody else's fault, and one that is monitored and has never said anything."

mk_partitions 8

mkdev() { # mkdev <hostname> <ip> <role> <monitored> -> id
  sql "INSERT INTO devices (tenant_id, hostname, mgmt_ip, platform, role, status,
         poll_interval_sec, monitored, serial_number, model, os_version, first_seen)
       VALUES (${TENANT}, '$1', '$2', '${PLAT}', '$3', 'up', 300, $4,
               'SN-$1', 'harness-model', '1.0', now() - interval '60 days')
       RETURNING id"
}

D_GOOD="$(mkdev "${MARK}-always-up" "127.0.0.91" core true)"
D_DOWN="$(mkdev "${MARK}-had-an-outage" "127.0.0.92" access true)"
D_BLAMED="$(mkdev "${MARK}-blamed-upstream" "127.0.0.93" access true)"
D_SILENT="$(mkdev "${MARK}-never-spoke" "127.0.0.94" access true)"
DEV_IDS="${D_GOOD},${D_DOWN},${D_BLAMED},${D_SILENT}"

if [ -n "$D_GOOD" ] && [ -n "$D_SILENT" ]; then
  ok "four devices created, all on platform ${PLAT}"
else
  bad "the harness devices were not created"; exit 1
fi

# The window every assertion below is about: the seven whole days ending at the most
# recent UTC midnight. Stated once in SQL so the samples and the report agree about it
# to the second.
# The +00 is load-bearing. date_trunc('day', now() AT TIME ZONE 'UTC') returns a
# timestamp WITHOUT a zone, and casting its plain text back to timestamptz reads it in
# the server's local zone -- which on a machine at UTC+5:30 shifted every sample five
# and a half hours away from the window the report resolves, so a fully sampled device
# reported 85.23% instead of 85.71%. The product was right both times: the hours nobody
# sampled were kept out of the denominator exactly as they should be. The harness was
# measuring a different week from the one it asked about.
WSTART="$(sql "SELECT to_char((date_trunc('day', now() AT TIME ZONE 'UTC') - interval '7 days'),
                              'YYYY-MM-DD HH24:MI:SS+00')")"
WEND="$(sql "SELECT to_char(date_trunc('day', now() AT TIME ZONE 'UTC'),
                            'YYYY-MM-DD HH24:MI:SS+00')")"
note "window: ${WSTART} .. ${WEND} (half-open, UTC)"

# A sample every poll interval across the window. generate_series rather than a loop:
# 2016 rows per device at a 300-second interval, and a round trip each would make this
# harness take minutes.
fill() { # fill <device_id> <value_expr>
  sql "INSERT INTO metrics (time, tenant_id, device_id, metric, value)
       SELECT t, ${TENANT}, $1, 'icmp.reachable', $2
       FROM generate_series('${WSTART}'::timestamptz, '${WEND}'::timestamptz - interval '1 second',
                            interval '300 seconds') AS t" >/dev/null
}

# Up throughout.
fill "$D_GOOD" "1"
# Down for exactly the sixth day of the window, up otherwise. One whole day of a
# seven-day window is 85.714...% available, which is a figure with a long tail -- chosen
# deliberately, because a number that rounds neatly hides a rounding bug.
fill "$D_DOWN" "CASE WHEN t >= '${WSTART}'::timestamptz + interval '5 days'
                      AND t <  '${WSTART}'::timestamptz + interval '6 days'
                 THEN 0 ELSE 1 END"
# Down for the same day, but something upstream had failed.
fill "$D_BLAMED" "CASE WHEN t >= '${WSTART}'::timestamptz + interval '5 days'
                        AND t <  '${WSTART}'::timestamptz + interval '6 days'
                   THEN 0 ELSE 1 END"
# D_SILENT gets nothing at all. That is the point of it.

SAMPLES="$(sql "SELECT count(*) FROM metrics WHERE device_id = ${D_GOOD}")"
[ "${SAMPLES:-0}" -gt 2000 ] \
  && ok "${SAMPLES} reachability samples written per measured device" \
  || bad "only ${SAMPLES:-0} samples were written; the window is not covered"

# The alerting engine's judgement, as it would have recorded it: the blamed device's
# alert was suppressed because something it depends on had failed, and the device at
# fault is named on the row. The report reads this rather than re-deriving it from a
# topology that may since have changed.
RULE="$(sql "INSERT INTO alert_rules (tenant_id, name, metric, comparison, threshold,
               severity, target_kind, selector, enabled)
             VALUES (${TENANT}, '${MARK}-rule', 'icmp.reachable', 'lt', 1, 'critical',
                     'device', '{}'::jsonb, false) RETURNING id")"
sql "INSERT INTO alerts (tenant_id, rule_id, device_id, fingerprint, severity, state,
       metric, suppress_reason, root_cause_device_id, starts_at, resolved_at)
     VALUES (${TENANT}, ${RULE}, ${D_BLAMED}, '${MARK}-fp', 'critical', 'suppressed',
             'icmp.reachable', 'dependency_down', ${D_GOOD},
             '${WSTART}'::timestamptz + interval '5 days',
             '${WSTART}'::timestamptz + interval '6 days')" >/dev/null
ATTR="$(sql "SELECT count(*) FROM alerts WHERE fingerprint = '${MARK}-fp'")"
[ "${ATTR:-0}" = "1" ] \
  && ok "the engine's attribution is on the record for the report to read" \
  || bad "the suppressed alert was not inserted"

# ---------------------------------------------------------------------------
say "4. Availability, and the denominator beside it"
# ---------------------------------------------------------------------------

req POST /reports/defs "{\"name\":\"${MARK}-availability\",\"kind\":\"availability\",
  \"period\":\"last_7d\",\"selector\":{\"platforms\":[\"${PLAT}\"]},
  \"options\":{\"sla_target\":99.9,\"exclude_maintenance\":true,\"attribute_dependencies\":true}}"
expect "saves an availability report scoped to the harness platform" 200
DEF_AVAIL="$(num id)"

RUN_AVAIL="$(run_and_wait "$DEF_AVAIL")"
if [ "${RUN_AVAIL:-0}" = "0" ]; then
  bad "the availability run did not start"; exit 1
fi
STATE="$(sql "SELECT state FROM report_runs WHERE id = ${RUN_AVAIL}")"
[ "$STATE" = "complete" ] \
  && ok "the run completed" \
  || bad "the run ended as '${STATE}': $(sql "SELECT error FROM report_runs WHERE id = ${RUN_AVAIL}")"

req GET "/reports/runs/${RUN_AVAIL}"
expect "serves the finished run" 200
has '"columns"' && ok "the columns travel with the run, not with the page" \
  || bad "the run was served without its columns"

# The figures. Read from the stored rows rather than the response body, because a
# JSON-shaped assertion would pass on a number served under the wrong key.
up_of() { sql "SELECT (metrics->>'up_pct') FROM report_rows
                WHERE run_id = ${RUN_AVAIL} AND device_id = $1"; }
m_of()  { sql "SELECT (metrics->>'$2') FROM report_rows
                WHERE run_id = ${RUN_AVAIL} AND device_id = $1"; }

UP_GOOD="$(up_of "$D_GOOD")"
case "$UP_GOOD" in
  100|100.0|100.00) ok "a device up throughout the window reports 100%" ;;
  *) bad "the always-up device reports ${UP_GOOD}%" ;;
esac

# One day out of seven. 6/7 = 85.7142857..., and the product stores four decimal places.
UP_DOWN="$(up_of "$D_DOWN")"
if printf '%s' "$UP_DOWN" | grep -qE '^85\.71'; then
  ok "a device down for one day of seven reports ${UP_DOWN}%, not a rounded 86%"
else
  bad "the device that was down for a day reports ${UP_DOWN}%, expected 85.71…"
fi
DOWN_SEC="$(m_of "$D_DOWN" down_sec)"
if [ "${DOWN_SEC:-0}" -ge 86000 ] && [ "${DOWN_SEC:-0}" -le 86700 ]; then
  ok "its downtime is reported as ${DOWN_SEC}s, within a poll interval of a day"
else
  bad "its downtime is ${DOWN_SEC:-unset}s, expected about 86400"
fi
OUTAGES="$(m_of "$D_DOWN" outages)"
[ "${OUTAGES:-0}" = "1" ] \
  && ok "the day is reported as ONE outage, not 288 failed polls" \
  || bad "a single day of downtime was reported as ${OUTAGES:-unset} outages"

# Attribution: the same downtime, reported in a different column and named to the device
# that actually failed. Without this one core failure makes every access switch behind
# it look unreliable, which is the single most common way an availability report lies.
DEP_SEC="$(m_of "$D_BLAMED" dependency_sec)"
OWN_SEC="$(m_of "$D_BLAMED" down_sec)"
if [ "${DEP_SEC:-0}" -ge 86000 ]; then
  ok "the blamed device's ${DEP_SEC}s is reported as upstream time, not its own"
else
  bad "the upstream column reads ${DEP_SEC:-unset}s, expected about 86400"
fi
if [ "${OWN_SEC:-1}" = "0" ]; then
  ok "and none of it is counted against the device itself"
else
  bad "the device is still charged ${OWN_SEC}s of its own downtime"
fi
ROOT="$(m_of "$D_BLAMED" root_causes)"
if printf '%s' "$ROOT" | grep -q "${MARK}-always-up"; then
  ok "the device at fault is named on the row: ${ROOT}"
else
  bad "no root cause is named; the report says time was lost but not to what (${ROOT:-unset})"
fi
UP_BLAMED="$(up_of "$D_BLAMED")"
case "$UP_BLAMED" in
  100|100.0|100.00) ok "with attribution on, its own availability is 100%" ;;
  *) bad "the blamed device reports ${UP_BLAMED}% despite the outage being attributed away" ;;
esac

# THE DENOMINATOR. The silent device was never measured, so it has no availability --
# not 100% and not 0%. A report that filled this in either direction would be making a
# statement it has no evidence for, and 100% is the direction products actually choose.
UP_SILENT="$(up_of "$D_SILENT")"
if [ -z "$UP_SILENT" ]; then
  ok "a device that was never measured has NO availability figure, not a perfect one"
else
  bad "the unmeasured device reports ${UP_SILENT}% — absence of evidence was read as health"
fi
MEASURED_SILENT="$(m_of "$D_SILENT" measured_pct)"
if [ "${MEASURED_SILENT:-x}" = "0" ]; then
  ok "and its measured share is stated as 0%, so the gap is visible rather than implied"
else
  bad "measured_pct on the silent device is ${MEASURED_SILENT:-unset}, expected 0"
fi
SLA_SILENT="$(m_of "$D_SILENT" sla_met)"
if [ -z "$SLA_SILENT" ]; then
  ok "it is neither passing nor failing the target: the verdict is absent, not false"
else
  bad "the unmeasured device was judged against the target: sla_met=${SLA_SILENT}"
fi

# The summary carries the denominator too, so a reader who only sees the headline still
# sees that part of the estate was not measured.
NO_DATA="$(sql "SELECT (summary->>'devices_no_data') FROM report_runs WHERE id = ${RUN_AVAIL}")"
[ "${NO_DATA:-0}" = "1" ] \
  && ok "the summary names 1 device as not measured at all" \
  || bad "the summary reports ${NO_DATA:-unset} unmeasured devices, expected 1"
MISSED="$(sql "SELECT (summary->>'sla_missed') FROM report_runs WHERE id = ${RUN_AVAIL}")"
[ "${MISSED:-0}" = "1" ] \
  && ok "and one device below the 99.9% target — the one that was actually down" \
  || bad "the summary reports ${MISSED:-unset} devices below target, expected 1"

# ---------------------------------------------------------------------------
say "5. Maintenance outranks a dependency, and only where it overlapped"
# ---------------------------------------------------------------------------
note "A window declared over a period the device stayed up must change nothing. Only"
note "the overlap with real downtime is excluded, which is the conservative direction:"
note "the alternative lets a standing weekly window excuse an outage it did not cover."

sql "INSERT INTO maintenance_windows (tenant_id, name, selector, starts_at, ends_at, created_by)
     VALUES (${TENANT}, '${MARK}-planned',
             '{\"device_ids\":[${D_DOWN}]}'::jsonb,
             '${WSTART}'::timestamptz + interval '5 days',
             '${WSTART}'::timestamptz + interval '5 days 12 hours', 'harness')" >/dev/null

RUN_MAINT="$(run_and_wait "$DEF_AVAIL")"
MAINT_SEC="$(sql "SELECT (metrics->>'maintenance_sec') FROM report_rows
                   WHERE run_id = ${RUN_MAINT} AND device_id = ${D_DOWN}")"
if [ "${MAINT_SEC:-0}" -ge 43000 ] && [ "${MAINT_SEC:-0}" -le 43500 ]; then
  ok "twelve hours of the outage are accounted to planned work (${MAINT_SEC}s)"
else
  bad "maintenance_sec is ${MAINT_SEC:-unset}, expected about 43200"
fi
MAINT_OWN="$(sql "SELECT (metrics->>'down_sec') FROM report_rows
                   WHERE run_id = ${RUN_MAINT} AND device_id = ${D_DOWN}")"
if [ "${MAINT_OWN:-0}" -ge 42900 ] && [ "${MAINT_OWN:-0}" -le 43500 ]; then
  ok "and the other twelve hours remain its own fault (${MAINT_OWN}s)"
else
  bad "down_sec is ${MAINT_OWN:-unset} after the overlap was excluded, expected about 43200"
fi
MAINT_UP="$(sql "SELECT (metrics->>'up_pct') FROM report_rows
                  WHERE run_id = ${RUN_MAINT} AND device_id = ${D_DOWN}")"
if printf '%s' "$MAINT_UP" | grep -qE '^92\.'; then
  ok "excluding it from the denominator lifts the figure to ${MAINT_UP}%, not to 100%"
else
  bad "availability with maintenance excluded is ${MAINT_UP}%, expected about 92.9"
fi
# The run above is the second over the same window. Both are kept: a report is evidence,
# and a product that overwrote yesterday's answer with today's would make the first one
# unciteable.
RUNS_SAME="$(sql "SELECT count(*) FROM report_runs WHERE def_id = ${DEF_AVAIL}")"
[ "${RUNS_SAME:-0}" = "2" ] \
  && ok "both runs over the same window are kept; neither overwrites the other" \
  || bad "there are ${RUNS_SAME:-unset} runs for this report, expected 2"

# ---------------------------------------------------------------------------
say "6. A projection the data will not support is refused, with a reason"
# ---------------------------------------------------------------------------

# A clean ramp: 20% to 76%, which crosses 80% a few days after the window ends.
sql "INSERT INTO metrics (time, tenant_id, device_id, metric, value)
     SELECT t, ${TENANT}, ${D_GOOD}, 'cpu.util_pct',
            20 + 8 * extract(epoch FROM (t - '${WSTART}'::timestamptz)) / 86400.0
     FROM generate_series('${WSTART}'::timestamptz, '${WEND}'::timestamptz - interval '1 second',
                          interval '300 seconds') AS t" >/dev/null
# Rising, and unexplained by the rising. The daily means zig-zag between 20 and 70 with
# an upward bias: a least-squares fit finds a slope of about 2.5 points a day and
# explains about 7% of the variation. This is the case the product must refuse -- there
# IS a direction, and extrapolating a date from it would be a fabrication with a decimal
# point. Deliberately not simple noise: noise averages out of daily means into a flat
# trend, which the product reports as "flat" and which is a finding rather than a refusal.
sql "INSERT INTO metrics (time, tenant_id, device_id, metric, value)
     SELECT t, ${TENANT}, ${D_DOWN}, 'cpu.util_pct',
            (ARRAY[20,60,25,65,30,70,35])[
              1 + (floor(extract(epoch FROM (t - '${WSTART}'::timestamptz)) / 86400))::int]
     FROM generate_series('${WSTART}'::timestamptz, '${WEND}'::timestamptz - interval '1 second',
                          interval '300 seconds') AS t" >/dev/null
# A handful of samples: too few to say anything at all.
sql "INSERT INTO metrics (time, tenant_id, device_id, metric, value)
     SELECT t, ${TENANT}, ${D_BLAMED}, 'cpu.util_pct', 55
     FROM generate_series('${WSTART}'::timestamptz, '${WSTART}'::timestamptz + interval '2 hours',
                          interval '600 seconds') AS t" >/dev/null

req POST /reports/defs "{\"name\":\"${MARK}-capacity\",\"kind\":\"capacity\",
  \"period\":\"last_7d\",\"selector\":{\"platforms\":[\"${PLAT}\"]},
  \"options\":{\"metric\":\"cpu.util_pct\",\"threshold_pct\":80,\"min_samples\":200,
               \"min_fit\":0.5,\"top_n\":50}}"
expect "saves a capacity report over CPU" 200
DEF_CAP="$(num id)"

RUN_CAP="$(run_and_wait "$DEF_CAP")"
STATE="$(sql "SELECT state FROM report_runs WHERE id = ${RUN_CAP}")"
[ "$STATE" = "complete" ] && ok "the capacity run completed" \
  || bad "the capacity run ended as '${STATE}': $(sql "SELECT error FROM report_runs WHERE id = ${RUN_CAP}")"

cap_of() { sql "SELECT (metrics->>'$2') FROM report_rows
                 WHERE run_id = ${RUN_CAP} AND device_id = $1"; }

DAYS="$(cap_of "$D_GOOD" days_to_threshold)"
NOTE_RAMP="$(cap_of "$D_GOOD" projection)"
if [ -n "$DAYS" ] && printf '%s' "$DAYS" | grep -qE '^[0-9]'; then
  ok "a clean ramp gets a date: ${DAYS} days to 80% (${NOTE_RAMP})"
else
  bad "no projection for a clean upward ramp: days=${DAYS:-unset} note=${NOTE_RAMP:-unset}"
fi
TREND="$(cap_of "$D_GOOD" trend_per_day)"
if printf '%s' "$TREND" | grep -qE '^[0-9]'; then
  ok "its trend is reported as ${TREND} points per day"
else
  bad "no trend was reported for the ramp (${TREND:-unset})"
fi

NOTE_NOISE="$(cap_of "$D_DOWN" projection)"
DAYS_NOISE="$(cap_of "$D_DOWN" days_to_threshold)"
FIT_NOISE="$(cap_of "$D_DOWN" fit)"
TREND_NOISE="$(cap_of "$D_DOWN" trend_per_day)"
if [ -z "$DAYS_NOISE" ] && [ "$NOTE_NOISE" = "no clear trend" ]; then
  ok "a rise the line does not explain gets no date, and says so in the fixed vocabulary"
else
  bad "a date was produced from an unexplained rise: days=${DAYS_NOISE:-unset} note=${NOTE_NOISE:-unset}"
fi
if printf '%s' "$FIT_NOISE" | grep -qE '^0\.[01]'; then
  ok "the fit it was refused on is published: ${FIT_NOISE}"
else
  bad "fit reads ${FIT_NOISE:-unset}; the refusal cannot be checked by the reader"
fi
if printf '%s' "$TREND_NOISE" | grep -qE '^[12]' ; then
  ok "and the slope is STILL shown (${TREND_NOISE}/day): a direction was measured, a date was not"
else
  bad "the trend was blanked along with the date (${TREND_NOISE:-unset})"
fi

NOTE_FEW="$(cap_of "$D_BLAMED" projection)"
DAYS_FEW="$(cap_of "$D_BLAMED" days_to_threshold)"
if [ -z "$DAYS_FEW" ] && [ "$NOTE_FEW" = "not enough data" ]; then
  ok "thirteen samples get no date either, under a different reason: \"${NOTE_FEW}\""
else
  bad "a projection was offered from a handful of samples: ${DAYS_FEW:-unset}"
fi
DECLINED="$(sql "SELECT (summary->>'declined_to_project') FROM report_runs WHERE id = ${RUN_CAP}")"
if [ "${DECLINED:-0}" = "2" ]; then
  ok "the summary publishes both refusals rather than hiding them (declined=${DECLINED})"
else
  bad "declined_to_project is ${DECLINED:-unset}; the count of refusals is what makes the projections credible"
fi
P95="$(cap_of "$D_GOOD" p95_pct)"
PEAK="$(cap_of "$D_GOOD" peak_pct)"
if [ -n "$P95" ] && [ -n "$PEAK" ] && printf '%s\n%s' "$P95" "$PEAK" | sort -g | head -1 | grep -q "^${P95%%.*}"; then
  ok "the 95th percentile (${P95}) sits below the peak (${PEAK}), as it must"
else
  bad "p95=${P95:-unset} peak=${PEAK:-unset}: the percentile is not below the peak"
fi

# ---------------------------------------------------------------------------
say "7. Inventory finds what every other report calls healthy"
# ---------------------------------------------------------------------------
note "A monitored device producing nothing at all is this report's most useful"
note "finding: every other screen in the product describes it as fine, because an"
note "absence of bad news reads as good news."

req POST /reports/defs "{\"name\":\"${MARK}-inventory\",\"kind\":\"inventory\",
  \"period\":\"last_7d\",\"selector\":{\"platforms\":[\"${PLAT}\"]}}"
expect "saves an inventory report" 200
DEF_INV="$(num id)"
RUN_INV="$(run_and_wait "$DEF_INV")"

SILENT_FLAG="$(sql "SELECT (metrics->>'silent') FROM report_rows
                     WHERE run_id = ${RUN_INV} AND device_id = ${D_SILENT}")"
[ "$SILENT_FLAG" = "true" ] \
  && ok "the device that never spoke is marked silent by the computation, not left to be inferred" \
  || bad "silent is '${SILENT_FLAG:-unset}' on a monitored device with no samples"
FIRST_SUBJECT="$(sql "SELECT subject FROM report_rows WHERE run_id = ${RUN_INV}
                       ORDER BY sort_key, subject LIMIT 1")"
if printf '%s' "$FIRST_SUBJECT" | grep -q "${MARK}-never-spoke"; then
  ok "and it is sorted first, where a finding belongs"
else
  bad "the silent device is not the first row (${FIRST_SUBJECT:-none})"
fi
SILENT_COUNT="$(sql "SELECT (summary->>'silent') FROM report_runs WHERE id = ${RUN_INV}")"
[ "${SILENT_COUNT:-0}" = "1" ] && ok "the summary counts it" \
  || bad "the summary reports ${SILENT_COUNT:-unset} silent devices, expected 1"
SERIAL="$(sql "SELECT (metrics->>'serial_number') FROM report_rows
                WHERE run_id = ${RUN_INV} AND device_id = ${D_GOOD}")"
[ "$SERIAL" = "SN-${MARK}-always-up" ] \
  && ok "the serial number an asset audit actually asks for is on the row" \
  || bad "serial is '${SERIAL:-unset}'"

# ---------------------------------------------------------------------------
say "8. A run is evidence: it survives the estate moving on"
# ---------------------------------------------------------------------------

sql "UPDATE devices SET hostname = '${MARK}-renamed-after-the-fact'
     WHERE id = ${D_DOWN}" >/dev/null
SNAP="$(sql "SELECT subject FROM report_rows WHERE run_id = ${RUN_AVAIL}
              AND device_id = ${D_DOWN}")"
if [ "$SNAP" = "${MARK}-had-an-outage" ]; then
  ok "renaming the device does not rename it in a finished run"
else
  bad "the stored subject changed to '${SNAP}' when the device was renamed"
fi

# Editing the report must not edit what an earlier run said about a different window.
req PUT "/reports/defs/${DEF_AVAIL}" "{\"name\":\"${MARK}-availability\",\"kind\":\"availability\",
  \"period\":\"last_90d\",\"selector\":{\"platforms\":[\"${PLAT}\"]},
  \"options\":{\"sla_target\":99.0}}"
expect "the report is edited to a different window and a lower target" 200
STILL="$(sql "SELECT (options->>'sla_target') FROM report_runs WHERE id = ${RUN_AVAIL}")"
[ "${STILL%%.*}" = "99" ] && [ "$STILL" != "99" ] \
  && ok "the run still records the 99.9% target it was actually computed against (${STILL})" \
  || bad "the run's stored target now reads ${STILL:-unset}; the edit reached backwards"
PERIOD_KEPT="$(sql "SELECT (period_end::date - period_start::date) FROM report_runs WHERE id = ${RUN_AVAIL}")"
[ "${PERIOD_KEPT:-0}" = "7" ] \
  && ok "and still covers seven days, not the ninety the report now asks for" \
  || bad "the run's window is now ${PERIOD_KEPT:-unset} days"

# Deleting the definition must not delete the evidence.
req DELETE "/reports/defs/${DEF_INV}"
expect "the inventory report is deleted" 200
KEPT="$(sql "SELECT count(*) FROM report_runs WHERE id = ${RUN_INV}")"
[ "${KEPT:-0}" = "1" ] \
  && ok "its run survives: deleting the question does not retract the answer" \
  || bad "deleting the definition deleted the run"
ORPHAN="$(sql "SELECT def_id IS NULL FROM report_runs WHERE id = ${RUN_INV}")"
[ "$ORPHAN" = "t" ] \
  && ok "and the run says its definition is gone rather than pointing at nothing" \
  || bad "def_id is still set on a run whose definition was deleted"
ROWS_KEPT="$(sql "SELECT count(*) FROM report_rows WHERE run_id = ${RUN_INV}")"
[ "${ROWS_KEPT:-0}" -ge 4 ] && ok "its ${ROWS_KEPT} rows are still there to read" \
  || bad "the run's rows went with the definition"

# ---------------------------------------------------------------------------
say "9. A window that cannot be measured is refused"
# ---------------------------------------------------------------------------

req POST "/reports/defs/${DEF_CAP}/run" \
  "{\"period_start\":\"$(date -u -d '+1 day' +%Y-%m-%dT00:00:00Z 2>/dev/null || date -u +%Y-%m-%dT00:00:00Z)\",
    \"period_end\":\"$(date -u -d '+8 days' +%Y-%m-%dT00:00:00Z 2>/dev/null || date -u +%Y-%m-%dT00:00:00Z)\"}"
if [ "$CODE" = "400" ]; then
  ok "refuses a window in the future, whose denominator is time that has not happened"
else
  bad "accepted a future window — HTTP $CODE"
fi
req POST "/reports/defs/${DEF_CAP}/run" "{\"period_start\":\"2020-01-01T00:00:00Z\"}"
expect "refuses a start with no end" 400
req POST "/reports/defs/${DEF_CAP}/run" \
  "{\"period_start\":\"2015-01-01T00:00:00Z\",\"period_end\":\"2024-01-01T00:00:00Z\"}"
expect "refuses a nine-year window, whose cost is proportional to its length" 400

# A second run of the same report while one is still going is a conflict, not a queue
# entry: it would produce a second piece of evidence for the same window.
sql "INSERT INTO report_runs (tenant_id, def_id, name, kind, selector, options,
       period_start, period_end, state, trigger, started_at)
     VALUES (${TENANT}, ${DEF_CAP}, '${MARK}-capacity', 'capacity', '{}'::jsonb, '{}'::jsonb,
             '${WSTART}'::timestamptz, '${WEND}'::timestamptz, 'running', 'manual', now())" >/dev/null
req POST "/reports/defs/${DEF_CAP}/run" '{}'
expect "refuses to start a second run while one is still computing" 409
sql "DELETE FROM report_runs WHERE def_id = ${DEF_CAP} AND state = 'running'" >/dev/null

# ---------------------------------------------------------------------------
say "10. The export is a file somebody else opens three months later"
# ---------------------------------------------------------------------------

curl -s -b "$COOKIES" -o "$CSV" -D "${SCRATCH}/headers" \
  "${BASE}/reports/runs/${RUN_AVAIL}/export.csv"
if [ -s "$CSV" ]; then
  ok "the run exports as CSV"
else
  bad "the export produced nothing"
fi
grep -aqi 'text/csv' "${SCRATCH}/headers" \
  && ok "served as text/csv" || bad "the content type is not text/csv"
grep -aqi 'attachment; filename=' "${SCRATCH}/headers" \
  && ok "with a filename, so the download is not called \"export.csv\" in a folder of them" \
  || bad "no Content-Disposition filename"

HEADER="$(head -1 "$CSV")"
printf '%s' "$HEADER" | grep -q 'Available' \
  && ok "the header carries the declared column labels, not internal keys" \
  || bad "the CSV header does not match the published columns: ${HEADER}"
printf '%s' "$HEADER" | grep -q 'Not measured' \
  && ok "including the column the industry leaves out" \
  || bad "the export has no column for unmeasured time: ${HEADER}"
printf '%s' "$HEADER" | grep -qi 'period' \
  && ok "and a period column" || bad "the CSV has no period column"

# Every row carries the window and the report's name. That is redundant in a
# spreadsheet and deliberate: a figure without the window it covers is not a
# measurement, and this file will be opened by somebody who did not run it, with the
# filename changed, next to four others.
DATA_ROWS="$(tail -n +2 "$CSV" | grep -ac .)"
WITH_PERIOD="$(tail -n +2 "$CSV" | grep -ac "${WSTART%% *}")"
if [ "${DATA_ROWS:-0}" -ge 4 ] && [ "${WITH_PERIOD:-0}" = "${DATA_ROWS}" ]; then
  ok "all ${DATA_ROWS} data rows carry the period, not just the file"
else
  bad "${WITH_PERIOD:-0} of ${DATA_ROWS:-0} rows carry the period"
fi

# An absent figure must export as an empty field. A zero here would be a false
# statement in the one artefact that leaves the product and gets quoted.
SILENT_LINE="$(grep -a "${MARK}-never-spoke" "$CSV" | head -1)"
if printf '%s' "$SILENT_LINE" | grep -q ',,'; then
  ok "the unmeasured device's figures are empty fields, not zeros"
else
  bad "the silent device exported without empty cells: ${SILENT_LINE}"
fi

# Named by column rather than by "is there a zero anywhere on the line": one of the
# figures on that row IS legitimately zero. "Measured: 0%" is a true statement about an
# unmeasured device and the point of the column; "Available: 0%" would be a false one,
# and "Available: 100%" the false one products actually make.
field_of() { # field_of <header label> <csv line>
  local idx
  idx="$(head -1 "$CSV" | tr ',' '\n' | grep -n "^$1$" | head -1 | cut -d: -f1)"
  [ -n "$idx" ] && printf '%s' "$2" | cut -d, -f"$idx"
}
AVAIL_CELL="$(field_of 'Available' "$SILENT_LINE")"
if [ -z "$AVAIL_CELL" ]; then
  ok "its Available cell is empty: no figure, rather than a figure of zero or of 100"
else
  bad "the unmeasured device exported an availability of '${AVAIL_CELL}'"
fi
MEASURED_CELL="$(field_of 'Measured' "$SILENT_LINE")"
if [ "$MEASURED_CELL" = "0" ]; then
  ok "while its Measured cell IS 0 — the gap is stated, not left blank"
else
  bad "Measured reads '${MEASURED_CELL:-empty}' on a device with no samples, expected 0"
fi
TARGET_CELL="$(field_of 'Target met' "$SILENT_LINE")"
if [ -z "$TARGET_CELL" ]; then
  ok "and no verdict against the target, which is not the same as failing it"
else
  bad "the unmeasured device was exported as '${TARGET_CELL}' against the target"
fi

# Taking a copy is audited BEFORE the first byte, for the same reason the raw
# configuration download is: the record of who took it must not depend on the transfer
# succeeding.
AUDIT_EXPORT="$(sql "SELECT count(*) FROM audit_log WHERE action = 'report.export'
                      AND at > now() - interval '5 minutes'")"
[ "${AUDIT_EXPORT:-0}" -ge 1 ] \
  && ok "the export is on the audit trail" \
  || bad "a copy of the figures left the product with nothing recorded"
AUDIT_RUN="$(sql "SELECT count(*) FROM audit_log WHERE action = 'report.run'
                   AND at > now() - interval '5 minutes'")"
[ "${AUDIT_RUN:-0}" -ge 3 ] \
  && ok "so is every run (${AUDIT_RUN} recorded)" \
  || bad "only ${AUDIT_RUN:-0} runs were audited"

# A run that has not finished has nothing to export, and saying so beats serving a
# half-written file that looks complete.
sql "INSERT INTO report_runs (tenant_id, def_id, name, kind, selector, options,
       period_start, period_end, state, trigger, started_at)
     VALUES (${TENANT}, ${DEF_CAP}, '${MARK}-halfway', 'capacity', '{}'::jsonb, '{}'::jsonb,
             '${WSTART}'::timestamptz, '${WEND}'::timestamptz, 'running', 'manual', now())
     RETURNING id" > "${SCRATCH}/halfway"
HALF="$(cat "${SCRATCH}/halfway")"
req GET "/reports/runs/${HALF}/export.csv"
expect "refuses to export a run that is still computing" 409
sql "DELETE FROM report_runs WHERE id = ${HALF}" >/dev/null

# ---------------------------------------------------------------------------
say "11. Reading is for everyone; running is a write"
# ---------------------------------------------------------------------------
note "Everything in a finished run has already passed the suppression, redaction and"
note "scoping rules of the subsystems it was built from -- there are no credentials in"
note "a utilisation percentile. A report nobody below operator can read is a report"
note "that gets screenshotted into an email instead."

req POST /users "{\"email\":\"${MARK}-viewer@local\",\"display_name\":\"Harness Viewer\",
  \"role\":\"viewer\",\"password\":\"viewer-password-12345\"}"
if [ "$CODE" = "200" ] || [ "$CODE" = "201" ]; then
  ok "created a viewer (HTTP $CODE)"
else
  bad "could not create a viewer — HTTP $CODE: $(head -c 200 "$BODY")"
fi
curl -s -c "$VIEW_COOKIES" -o /dev/null -X POST -H 'Content-Type: application/json' \
  --data "{\"email\":\"${MARK}-viewer@local\",\"password\":\"viewer-password-12345\"}" \
  "${BASE}/auth/login"

req GET "/reports/runs/${RUN_AVAIL}" "" "$VIEW_COOKIES"
expect "a viewer can read a finished run" 200
req GET /reports/catalog "" "$VIEW_COOKIES"
expect "a viewer can read the catalogue" 200
curl -s -b "$VIEW_COOKIES" -o /dev/null -w '%{http_code}' \
  "${BASE}/reports/runs/${RUN_AVAIL}/export.csv" > "${SCRATCH}/vcode"
[ "$(cat "${SCRATCH}/vcode")" = "200" ] \
  && ok "and can take a copy" \
  || bad "a viewer cannot export: HTTP $(cat "${SCRATCH}/vcode")"
req POST "/reports/defs/${DEF_CAP}/run" '{}' "$VIEW_COOKIES"
expect "but cannot start a run, which is database work and leaves evidence behind" 403
req POST /reports/defs "{\"name\":\"${MARK}-viewer-made\",\"kind\":\"inventory\",
  \"period\":\"last_7d\"}" "$VIEW_COOKIES"
expect "and cannot save a report" 403
req DELETE "/reports/runs/${RUN_AVAIL}" "" "$VIEW_COOKIES"
expect "and cannot delete the evidence" 403

# ---------------------------------------------------------------------------
say "12. A scheduled report runs itself, and tells the channel it is addressed to"
# ---------------------------------------------------------------------------
note "This is the only part of the subsystem no unit test can reach: the scheduler, the"
note "announcer and the dispatcher are three processes' worth of wiring, and a report"
note "that computes but never arrives is indistinguishable from one that never ran."

req POST /reports/defs "{\"name\":\"${MARK}-scheduled\",\"kind\":\"inventory\",
  \"period\":\"last_7d\",\"selector\":{\"platforms\":[\"${PLAT}\"]},
  \"schedule\":\"daily\",\"schedule_hour\":3,\"channel_id\":${CH_SINK}}"
expect "saves a report on a daily schedule, addressed to the webhook" 200
DEF_SCHED="$(num id)"
NEXT="$(sql "SELECT next_run_at IS NOT NULL FROM report_defs WHERE id = ${DEF_SCHED}")"
[ "$NEXT" = "t" ] \
  && ok "its next run is scheduled at save time, not worked out on the first tick" \
  || bad "next_run_at was not set when the schedule was saved"
NEXT_HOUR="$(sql "SELECT extract(hour FROM next_run_at AT TIME ZONE 'UTC')::int
                   FROM report_defs WHERE id = ${DEF_SCHED}")"
[ "${NEXT_HOUR:-x}" = "3" ] \
  && ok "and at the hour asked for, in UTC" \
  || bad "the next run is at ${NEXT_HOUR:-unset}:00 UTC, not 03:00"

# Bring the hour forward rather than waiting for it. The scheduler's own clock is what
# is under test, not the harness's patience.
sql "UPDATE report_defs SET next_run_at = now() - interval '1 minute'
     WHERE id = ${DEF_SCHED}" >/dev/null

i=0; SCHED_RUN=""
while [ "$i" -lt 90 ]; do
  SCHED_RUN="$(sql "SELECT id FROM report_runs WHERE def_id = ${DEF_SCHED}
                     AND trigger = 'schedule' AND state = 'complete' LIMIT 1")"
  [ -n "$SCHED_RUN" ] && break
  sleep 1; i=$((i+1))
done
if [ -n "$SCHED_RUN" ]; then
  ok "the scheduler ran it without being asked (run ${SCHED_RUN})"
else
  bad "no scheduled run appeared: $(grep -ai report "$LOG" | tail -3)"
fi

ADVANCED="$(sql "SELECT next_run_at > now() FROM report_defs WHERE id = ${DEF_SCHED}")"
[ "$ADVANCED" = "t" ] \
  && ok "and moved the next run forward, so a due report is not run in a loop" \
  || bad "next_run_at was not advanced; the same window would be computed every tick"

if [ -n "$SCHED_RUN" ]; then
  i=0; DELIVERED=""
  while [ "$i" -lt 40 ]; do
    DELIVERED="$(grep -ac 'report.ready' "$SINK_OUT" 2>/dev/null)"
    [ "${DELIVERED:-0}" -ge 1 ] && break
    sleep 0.5; i=$((i+1))
  done
  if [ "${DELIVERED:-0}" -ge 1 ]; then
    ok "and the finished report arrived at the channel it was addressed to"
  else
    bad "the report was computed but nothing arrived: $(sql "SELECT state, last_error FROM notify_outbox WHERE report_run_id = ${SCHED_RUN}")"
  fi
  if grep -aq "${MARK}-scheduled" "$SINK_OUT"; then
    ok "the message names the report"
  else
    bad "the delivered message does not name the report"
  fi
  # Addressed, not routed: no route was consulted, and none exists in this harness.
  ROUTED="$(sql "SELECT route_id IS NULL FROM notify_outbox WHERE report_run_id = ${SCHED_RUN} LIMIT 1")"
  [ "$ROUTED" = "t" ] \
    && ok "it was addressed to the channel directly, with no route involved" \
    || bad "a route was consulted for a report"
  ONCE="$(sql "SELECT count(*) FROM notify_outbox WHERE report_run_id = ${SCHED_RUN}")"
  [ "${ONCE:-0}" = "1" ] \
    && ok "and announced exactly once, however many ticks have passed" \
    || bad "the run was announced ${ONCE:-unset} times"
fi

# ---------------------------------------------------------------------------
say "13. Deleting a run is deliberate, and recorded"
# ---------------------------------------------------------------------------

req DELETE "/reports/runs/${RUN_MAINT}"
expect "an operator can delete a run" 200
GONE="$(sql "SELECT count(*) FROM report_runs WHERE id = ${RUN_MAINT}")"
[ "${GONE:-1}" = "0" ] && ok "the run is gone" || bad "the run is still there"
ROWS_GONE="$(sql "SELECT count(*) FROM report_rows WHERE run_id = ${RUN_MAINT}")"
[ "${ROWS_GONE:-1}" = "0" ] && ok "and its rows went with it" \
  || bad "${ROWS_GONE} orphaned rows remain"
AUDIT_DEL="$(sql "SELECT count(*) FROM audit_log WHERE action = 'report.run.delete'
                   AND at > now() - interval '5 minutes'")"
[ "${AUDIT_DEL:-0}" -ge 1 ] \
  && ok "throwing away figures that cannot be recomputed is on the trail" \
  || bad "the deletion was not audited"

# ---------------------------------------------------------------------------
printf '\n\033[1m%s\033[0m\n' "Result"
printf '  passed: \033[32m%d\033[0m\n' "$pass"
if [ "$fail" -gt 0 ]; then
  printf '  failed: \033[31m%d\033[0m\n' "$fail"
  exit 1
fi
printf '  failed: 0\n'
