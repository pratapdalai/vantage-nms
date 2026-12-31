#!/usr/bin/env bash
# Verification of the alert rule editor against a live database.
#
# An alert rule is a standing instruction to wake someone up. The product's central
# claim is that every other NMS lets you write one blind -- you choose a number, save,
# and discover days later that it pages twelve people a night -- and that this one
# tells you first. This harness tests the four things that claim rests on:
#
#   * the metric list is real: every metric offered is one the collector can write,
#     and every metric it cannot threshold is marked and explained
#   * a draft can be costed before it is saved: matched, reporting and breaching
#     counts, plus a replay of the window that is honest about episodes vs samples
#   * the preview and the save parse a draft identically, so what you were shown is
#     what you get
#   * a rule survives a read-modify-write round trip without losing its hold-down
#
# That last one is a regression test. The API used to emit for_duration in Go
# nanoseconds and read for_duration_sec on the way back in, so the UI -- which read a
# rule, changed one field and wrote it back -- stored every rule with no hold-down and
# no clear delay at all. Pressing "Disable" and then "Enable" on a shipped rule was
# enough to turn it into the flap generator this product promises it never ships.
#
# Usage:
#   VANTAGE_DATABASE_URL="postgres://user:pass@host:5432/db?sslmode=disable" \
#     PSQL=/path/to/psql scripts/verify-rules.sh

set -uo pipefail

# Every run brings a key of its own to a database that may have seen another, and starts
# servers one after the other that must not wait for the last one to be given up.
export VANTAGE_NEW_KEY=true VANTAGE_CLUSTER_HEARTBEAT=500ms VANTAGE_CLUSTER_DEAD_AFTER=2s

BIN="${BIN:-./bin/vantaged.exe}"
[ -x "$BIN" ] || BIN=./bin/vantaged
PORT="${PORT:-18087}"
BASE="http://127.0.0.1:${PORT}/api/v1"
EMAIL="${ADMIN_EMAIL:-verify@local}"
PASSWORD="${ADMIN_PASSWORD:-verify-password-12345}"
SCRATCH="$(mktemp -d)"
COOKIES="${SCRATCH}/cookies"
LOG="${SCRATCH}/server.log"
PSQL="${PSQL:-psql}"

# Rules this harness creates. Named so a failed run leaves obvious litter.
MARK="harness-rule"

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

sql() { "$PSQL" "$VANTAGE_DATABASE_URL" -tAc "$1" 2>/dev/null | tr -d '\r'; }

cleanup() {
  sql "DELETE FROM alerts WHERE rule_id IN (SELECT id FROM alert_rules WHERE name LIKE '${MARK}%')" >/dev/null
  sql "DELETE FROM alert_rules WHERE name LIKE '${MARK}%'" >/dev/null
  sql "DELETE FROM metrics WHERE device_id IN (SELECT id FROM devices WHERE hostname LIKE '${MARK}%')" >/dev/null
  sql "DELETE FROM interfaces WHERE device_id IN (SELECT id FROM devices WHERE hostname LIKE '${MARK}%')" >/dev/null
  sql "DELETE FROM devices WHERE hostname LIKE '${MARK}%'" >/dev/null
  [ -n "${SERVER_PID:-}" ] && kill "$SERVER_PID" 2>/dev/null
  wait "${SERVER_PID:-}" 2>/dev/null
  rm -rf "$SCRATCH"
}
trap cleanup EXIT

say()  { printf '\n\033[1m%s\033[0m\n' "$*"; }
ok()   { pass=$((pass+1)); printf '  \033[32m✓\033[0m %s\n' "$*"; }
bad()  { fail=$((fail+1)); printf '  \033[31m✗\033[0m %s\n' "$*"; }

CODE=""
BODY="${SCRATCH}/body"

# req <method> <path> [json]
req() {
  local method="$1" path="$2" data="${3:-}"
  if [ -n "$data" ]; then
    CODE="$(curl -s -b "$COOKIES" -o "$BODY" -w '%{http_code}' -X "$method" \
      -H 'Content-Type: application/json' --data-binary "$data" "${BASE}${path}")"
  else
    CODE="$(curl -s -b "$COOKIES" -o "$BODY" -w '%{http_code}' -X "$method" "${BASE}${path}")"
  fi
}

# expect <label> <want-code>
expect() {
  [ "$CODE" = "$2" ] && ok "$1 (HTTP $CODE)" \
    || bad "$1 — got HTTP $CODE, expected $2: $(head -c 200 "$BODY")"
}

has() { grep -q "$1" "$BODY"; }

# num <json-key> — first integer value of that key in the body
num() { grep -oE "\"$1\":-?[0-9]+" "$BODY" | head -1 | cut -d: -f2; }

# ---------------------------------------------------------------------------

say "1. Schema and server"
if VANTAGE_KEY_FILE="${SCRATCH}/kek.key" "$BIN" -migrate-only >"${SCRATCH}/migrate.log" 2>&1; then
  ok "schema applied"
else
  bad "migrations failed:"; tail -12 "${SCRATCH}/migrate.log" | sed 's/^/      /'; exit 1
fi

# Migration 0009 repoints the shipped "Interface errors rising" rule off the lifetime
# counter it used to threshold. On any switch up more than a few weeks, if.in_errors
# passes 100 permanently, so that rule fired on every physical port and could never
# clear -- shipped, enabled, by default.
m="$(sql "SELECT metric FROM alert_rules WHERE name = 'Interface errors rising'")"
if [ "$m" = "if.in_errors_per_s" ]; then
  ok "the shipped errors rule thresholds a rate, not a lifetime counter"
elif [ -z "$m" ]; then
  bad "the 'Interface errors rising' rule is missing"
else
  bad "the shipped errors rule still thresholds '${m}', which only ever goes up"
fi

bad_counters="$(sql "SELECT string_agg(name, ', ') FROM alert_rules
  WHERE enabled AND metric IN ('if.in_octets','if.out_octets','if.in_errors',
    'if.out_errors','if.in_discards','if.out_discards')")"
[ -z "$bad_counters" ] && ok "no enabled rule thresholds a lifetime counter" \
  || bad "enabled rule(s) on a lifetime counter: ${bad_counters}"

# The catalog's "has this estate produced it" question is a loose index scan. Without
# an index led by (tenant_id, metric) each of its two dozen steps degrades into a
# sequential scan of every partition, so opening the rule editor would read the whole
# metrics table.
idx="$(sql "SELECT count(*) FROM pg_indexes
  WHERE tablename = 'metrics' AND indexdef LIKE '%(tenant_id, metric%'")"
[ "${idx:-0}" -ge 1 ] && ok "metrics is indexed by (tenant_id, metric)" \
  || bad "no (tenant_id, metric) index; the metric catalog would read the whole table"

VANTAGE_LISTEN=":${PORT}" VANTAGE_KEY_FILE="${SCRATCH}/kek.key" \
VANTAGE_BOOTSTRAP_EMAIL="$EMAIL" VANTAGE_BOOTSTRAP_PASSWORD="$PASSWORD" \
VANTAGE_POLLER_INTERVAL=3600s VANTAGE_ALERTING_INTERVAL=3600s \
  "$BIN" >"$LOG" 2>&1 &
SERVER_PID=$!
for _ in $(seq 1 40); do
  curl -sf "http://127.0.0.1:${PORT}/api/v1/health" >/dev/null 2>&1 && break
  kill -0 "$SERVER_PID" 2>/dev/null || { bad "server exited:"; tail -12 "$LOG" | sed 's/^/      /'; exit 1; }
  sleep 0.25
done
curl -sf "http://127.0.0.1:${PORT}/api/v1/health" >/dev/null 2>&1 \
  && ok "server listening on ${PORT}" || { bad "server never came up"; exit 1; }

CODE="$(curl -s -c "$COOKIES" -o "$BODY" -w '%{http_code}' -X POST \
  -H 'Content-Type: application/json' \
  --data-binary "{\"email\":\"${EMAIL}\",\"password\":\"${PASSWORD}\"}" "${BASE}/auth/login")"
expect "signed in" 200

# ---------------------------------------------------------------------------
say "2. The metric catalog is real"
# The reason this endpoint exists: the UI's own hand-written list offered four metrics
# the collector has never written, so a rule built through it for "interface
# operationally up" could never fire, and nothing anywhere said so.

req GET "/metrics/catalog"
expect "catalog served" 200

for ghost in '"if.oper_up"' '"if.util_in_percent"' '"cpu.percent"' '"mem.percent"'; do
  has "$ghost" && bad "the catalog offers ${ghost}, which nothing writes" \
    || ok "no ghost metric ${ghost}"
done

for real in 'icmp.reachable' 'snmp.reachable' 'if.oper_status' 'if.util_in_pct' \
            'if.in_errors_per_s' 'sys.uptime_sec'; do
  has "\"${real}\"" && ok "catalog offers ${real}" \
    || bad "catalog is missing ${real}, which the collector does write"
done

# Device drivers contribute metrics as data; the catalog must pick them up without a
# front-end release.
has '"cpu.util_pct"' && ok "driver-supplied metrics enter the catalog" \
  || bad "no driver metric reached the catalog; device support is supposed to be data"
has '"from_driver"' && ok "driver metrics say which driver supplies them" \
  || bad "a driver metric is not attributed to its driver"

# Every metric the editor offers must come with enough to write a rule with.
missing="$(tr '{' '\n' < "$BODY" | grep '"name"' | grep -v '"help"' | \
  grep -oE '"name":"[^"]*"' | cut -d'"' -f4 | paste -sd', ' -)"
[ -z "$missing" ] && ok "every metric carries help text" \
  || bad "metric(s) with no explanation: ${missing}"

missing="$(tr '{' '\n' < "$BODY" | grep '"name"' | grep -v '"thresholdable"' | \
  grep -oE '"name":"[^"]*"' | cut -d'"' -f4 | paste -sd', ' -)"
[ -z "$missing" ] && ok "every metric says whether it can be thresholded" \
  || bad "metric(s) with no thresholdable flag: ${missing}"

# The counters are listed -- to be explained, not chosen -- and each must name the
# rate to use instead, or the editor can only say no without saying what to do.
for c in if.in_errors if.out_errors if.in_discards if.out_discards if.in_octets if.out_octets; do
  entry="$(tr '{' '\n' < "$BODY" | grep "\"${c}\"")"
  if printf '%s' "$entry" | grep -q '"thresholdable":false'; then
    printf '%s' "$entry" | grep -q '"prefer_instead"' \
      && ok "${c} is barred and names a rate instead" \
      || bad "${c} is barred but suggests no alternative"
  else
    bad "${c} is offered as thresholdable; a threshold on it can never clear"
  fi
done

# "seen" separates the merely catalogued from the actually reported. A catalogued
# metric nothing reports is the dangerous case: the rule saves, enables, and sits
# silent, which looks exactly like a healthy network.
has '"seen"' && ok "the catalog reports which metrics this estate has produced" \
  || bad "no 'seen' flag; the editor cannot warn about a metric nothing reports"

# ---------------------------------------------------------------------------
say "3. Fixtures: a small estate with known values"
sql "INSERT INTO devices (tenant_id, hostname, mgmt_ip, status, role, platform, vendor)
     VALUES (1,'${MARK}-core-1','192.0.2.21','up','core','cisco_iosxe','cisco'),
            (1,'${MARK}-core-2','192.0.2.22','up','core','cisco_iosxe','cisco'),
            (1,'${MARK}-access-1','192.0.2.23','up','access','cisco_ios','cisco')
     ON CONFLICT DO NOTHING" >/dev/null
d1="$(sql "SELECT id FROM devices WHERE hostname='${MARK}-core-1'")"
d2="$(sql "SELECT id FROM devices WHERE hostname='${MARK}-core-2'")"
d3="$(sql "SELECT id FROM devices WHERE hostname='${MARK}-access-1'")"
[ -n "$d1" ] && [ -n "$d2" ] && [ -n "$d3" ] && ok "three devices inserted" \
  || { bad "fixture devices missing"; exit 1; }

# Two cores past 200ms, one access device comfortably under it.
sql "INSERT INTO metrics (tenant_id, device_id, metric, value, time) VALUES
      (1,${d1},'icmp.rtt_ms',480,now() - interval '30 seconds'),
      (1,${d2},'icmp.rtt_ms',310,now() - interval '30 seconds'),
      (1,${d3},'icmp.rtt_ms',4,now()  - interval '30 seconds')" >/dev/null
ok "latency samples written (two cores breaching, one access device fine)"

# ---------------------------------------------------------------------------
say "4. Costing a draft before it is saved"

draft() {
  cat <<JSON
{"name":"${MARK} latency","description":"harness","enabled":true,
 "target_kind":"device","metric":"icmp.rtt_ms","comparison":"gt","threshold":$1,
 "for_duration_sec":300,"clear_duration_sec":300,"severity":"${2:-major}",
 "selector":${3:-{\}}}
JSON
}

req POST "/alert-rules/preview" "$(draft 200)"
expect "preview served" 200
m="$(num matched)"; rp="$(num reporting)"; br="$(num breaching)"
[ "${br:-0}" -ge 2 ] && ok "it counts the ${br} devices already past 200ms" \
  || bad "breaching came back as '${br}', expected at least 2"
[ "${m:-0}" -ge 3 ] && ok "it counts the ${m} devices in scope" \
  || bad "matched came back as '${m}'"
[ "${rp:-0}" -ge 3 ] && ok "it counts the ${rp} devices reporting the metric" \
  || bad "reporting came back as '${rp}'"
has '"estate"' && ok "the estate total travels with the match, so the scope is legible" \
  || bad "no estate total; 'matched: 3' alone says nothing about coverage"
has "${MARK}-core-1" && ok "the sample names the breaching devices" \
  || bad "the sample does not name a breaching device"

# Raising the threshold above every observed value must empty the breach count. If it
# does not, the preview is not reading the draft it was handed.
req POST "/alert-rules/preview" "$(draft 9000)"
br="$(num breaching)"
[ "${br:-x}" = "0" ] && ok "raising the threshold to 9000ms drops the breach count to 0" \
  || bad "threshold 9000ms still reports ${br} breaching; the preview ignores the draft"

# Scope must narrow it.
req POST "/alert-rules/preview" "$(draft 200 major '{"roles":["access"]}')"
m="$(num matched)"; br="$(num breaching)"
[ "${br:-x}" = "0" ] && ok "scoping to access devices excludes the breaching cores" \
  || bad "an access-only scope still reports ${br} breaching cores"
has '"matches_everything":false' && ok "a scoped rule is not reported as estate-wide" \
  || bad "a role-scoped rule claims to match everything"

req POST "/alert-rules/preview" "$(draft 200)"
has '"matches_everything":true' && ok "an unscoped rule says so plainly" \
  || bad "an unscoped rule does not report matching everything"

# ---------------------------------------------------------------------------
say "5. What the editor refuses, and what it merely warns about"

warn_has() { grep -q "\"level\":\"$1\"" "$BODY" && grep -q "$2" "$BODY"; }

# A metric nothing in this build records cannot fire. Blocked.
req POST "/alert-rules/preview" \
  "{\"name\":\"${MARK} ghost\",\"target_kind\":\"device\",\"metric\":\"vendor.secret_sauce\",
    \"comparison\":\"gt\",\"threshold\":1,\"for_duration_sec\":300,
    \"clear_duration_sec\":300,\"severity\":\"major\",\"selector\":{}}"
expect "a draft on an unknown metric still previews" 200
warn_has blocker 'can never fire' \
  && ok "an unknown metric is a blocker" \
  || bad "a rule on a metric nothing records was not blocked: $(head -c 200 "$BODY")"

# A lifetime counter latches on and never clears. Blocked, with the rate named.
req POST "/alert-rules/preview" \
  "{\"name\":\"${MARK} counter\",\"target_kind\":\"interface\",\"metric\":\"if.in_errors\",
    \"comparison\":\"gt\",\"threshold\":100,\"for_duration_sec\":300,
    \"clear_duration_sec\":300,\"severity\":\"major\",\"selector\":{}}"
warn_has blocker 'never clear' && ok "a threshold on a lifetime counter is a blocker" \
  || bad "if.in_errors > 100 was allowed: $(head -c 200 "$BODY")"
has 'if.in_errors_per_s' && ok "the blocker names the rate to use instead" \
  || bad "the blocker refuses without saying what to do"

# No hold-down is legal and wrong. Warned, not blocked.
req POST "/alert-rules/preview" \
  "{\"name\":\"${MARK} nohold\",\"target_kind\":\"device\",\"metric\":\"icmp.rtt_ms\",
    \"comparison\":\"gt\",\"threshold\":200,\"for_duration_sec\":0,
    \"clear_duration_sec\":0,\"severity\":\"major\",\"selector\":{}}"
warn_has warning 'for_duration' && ok "a missing hold-down is warned about" \
  || bad "no hold-down produced no warning"
grep -q '"level":"blocker"' "$BODY" \
  && bad "a missing hold-down was treated as a blocker; it is advice, not a refusal" \
  || ok "it is advice, not a refusal"

# Uptime only rises, so the condition crosses once and cannot flap. No advice wanted.
req POST "/alert-rules/preview" \
  "{\"name\":\"${MARK} reboot\",\"target_kind\":\"device\",\"metric\":\"sys.uptime_sec\",
    \"comparison\":\"lt\",\"threshold\":300,\"for_duration_sec\":0,
    \"clear_duration_sec\":0,\"severity\":\"warning\",\"selector\":{}}"
grep -q '"field":"for_duration"' "$BODY" \
  && bad "a reboot rule was told to add a hold-down; uptime cannot flap" \
  || ok "a reboot rule is exempt from the hold-down advice"

# A critical rule over the whole estate.
req POST "/alert-rules/preview" "$(draft 200 critical)"
warn_has warning 'out of bed' && ok "a critical rule over the whole estate is warned about" \
  || bad "critical-over-everything produced no warning"

# A scope that matches nothing.
req POST "/alert-rules/preview" "$(draft 200 major '{"roles":["nonexistent-role"]}')"
warn_has warning 'matches nothing' && ok "an empty scope is warned about" \
  || bad "a scope matching nothing produced no warning"

# The number the whole endpoint exists to produce.
req POST "/alert-rules/preview" "$(draft 200)"
grep -q 'past this threshold right now' "$BODY" \
  && ok "the preview states how many alerts saving would open" \
  || bad "the preview does not state the cost of saving"

# ---------------------------------------------------------------------------
say "6. The preview and the save agree"
# If they parsed a draft differently, the editor would show the impact of a rule other
# than the one about to be stored -- and that would be believed.

for body in \
  "{\"name\":\"\",\"target_kind\":\"device\",\"metric\":\"icmp.rtt_ms\",\"comparison\":\"gt\",\"threshold\":1,\"severity\":\"major\",\"selector\":{}}" \
  "{\"name\":\"${MARK} x\",\"target_kind\":\"circuit\",\"metric\":\"icmp.rtt_ms\",\"comparison\":\"gt\",\"threshold\":1,\"severity\":\"major\",\"selector\":{}}" \
  "{\"name\":\"${MARK} x\",\"target_kind\":\"device\",\"metric\":\"icmp.rtt_ms\",\"comparison\":\"approx\",\"threshold\":1,\"severity\":\"major\",\"selector\":{}}" \
  "{\"name\":\"${MARK} x\",\"target_kind\":\"device\",\"metric\":\"icmp.rtt_ms\",\"comparison\":\"gt\",\"threshold\":1,\"severity\":\"apocalyptic\",\"selector\":{}}" \
  "{\"name\":\"${MARK} x\",\"target_kind\":\"device\",\"metric\":\"icmp.rtt_ms\",\"comparison\":\"gt\",\"threshold\":1,\"severity\":\"major\",\"for_duration_sec\":604800,\"selector\":{}}" \
  ; do
  req POST "/alert-rules/preview" "$body"; pc="$CODE"
  req POST "/alert-rules" "$body"; sc="$CODE"
  if [ "$pc" = "$sc" ]; then
    ok "preview and save agree on a bad draft (both HTTP $pc)"
  else
    bad "preview said HTTP $pc and save said HTTP $sc for the same draft: $(printf '%s' "$body" | head -c 90)"
  fi
  [ "$sc" = "400" ] || bad "an invalid draft was accepted by the save (HTTP $sc)"
done

# ---------------------------------------------------------------------------
say "7. A rule survives a read-modify-write round trip"
# The regression test. The API used to emit for_duration in Go nanoseconds and read
# for_duration_sec on the way in, so a client that read a rule and wrote it back sent
# 300000000000 into a field nothing was listening to -- and the rule was stored with
# no hold-down at all.

req POST "/alert-rules" "$(draft 200)"
expect "rule created" 200
rid="$(num id)"
[ -n "$rid" ] && ok "created as rule ${rid}" || { bad "no rule id returned"; exit 1; }

stored_for="$(sql "SELECT for_duration_sec FROM alert_rules WHERE id=${rid}")"
[ "$stored_for" = "300" ] && ok "the 300s hold-down reached the database intact" \
  || bad "hold-down stored as '${stored_for}', sent 300"

req GET "/alert-rules"
has '"for_duration_sec":300' \
  && ok "the API returns the hold-down in seconds, under the name it accepts" \
  || bad "the hold-down is not returned as for_duration_sec: $(grep -oE '"for_duration[^,]*' "$BODY" | head -1)"
has '"for_duration":' \
  && bad "the API still emits for_duration (nanoseconds) alongside; a client will pick the wrong one" \
  || ok "the nanosecond field is gone"

# Now the round trip itself, as a client performs it: read the rule, flip one field,
# write the whole thing back.
rule="$(tr '[' '\n' < "$BODY" | tr '}' '\n' | grep "\"id\":${rid}," | head -1)"
if [ -z "$rule" ]; then
  # Fall back to the single-rule shape returned by the save.
  rule=""
fi
req POST "/alert-rules/preview" "$(draft 200)"   # keep the body deterministic
roundtrip="$(curl -s -b "$COOKIES" "${BASE}/alert-rules" \
  | tr '{' '\n' | grep "\"id\":${rid}," | head -1)"
if printf '%s' "$roundtrip" | grep -q '"for_duration_sec":300'; then
  ok "a client reading the rule sees its hold-down"
else
  bad "a client reading the rule cannot see a hold-down: $(printf '%s' "$roundtrip" | head -c 160)"
fi

# Toggle enabled the way the UI does, sending the rule back whole.
req PUT "/alert-rules/${rid}" \
  "{\"name\":\"${MARK} latency\",\"description\":\"harness\",\"enabled\":false,
    \"target_kind\":\"device\",\"metric\":\"icmp.rtt_ms\",\"comparison\":\"gt\",
    \"threshold\":200,\"for_duration_sec\":300,\"clear_duration_sec\":300,
    \"severity\":\"major\",\"selector\":{}}"
expect "rule disabled through the API" 200
stored_for="$(sql "SELECT for_duration_sec FROM alert_rules WHERE id=${rid}")"
[ "$stored_for" = "300" ] && ok "toggling enabled did not wipe the hold-down" \
  || bad "after a toggle the hold-down is '${stored_for}'; it was 300"

# ---------------------------------------------------------------------------
say "8. Overlap detection"
# Two rules over one condition means two alerts for it -- the exact alert fatigue the
# product claims to fix.

sql "UPDATE alert_rules SET enabled = true WHERE id = ${rid}" >/dev/null
req POST "/alert-rules/preview" "$(draft 150)"
if grep -q "${MARK} latency" "$BODY"; then
  ok "a second rule on the same metric and scope is reported as overlapping"
else
  bad "an overlapping rule was not reported: $(grep -oE '"overlaps":[^]]*]' "$BODY" | head -c 200)"
fi
grep -q 'two alerts for it' "$BODY" && ok "and the consequence is spelled out" \
  || bad "the overlap is reported without saying why it matters"

# A rule on a different metric is not an overlap.
req POST "/alert-rules/preview" \
  "{\"name\":\"${MARK} loss\",\"target_kind\":\"device\",\"metric\":\"icmp.loss_pct\",
    \"comparison\":\"gt\",\"threshold\":10,\"for_duration_sec\":300,
    \"clear_duration_sec\":300,\"severity\":\"major\",\"selector\":{}}"
grep -q "${MARK} latency" "$BODY" \
  && bad "a rule on a different metric was called an overlap" \
  || ok "a rule on a different metric is not an overlap"

# A disabled rule cannot fire, so it cannot double up either.
sql "UPDATE alert_rules SET enabled = false WHERE id = ${rid}" >/dev/null
req POST "/alert-rules/preview" "$(draft 150)"
grep -q "${MARK} latency" "$BODY" \
  && bad "a disabled rule was reported as an overlap" \
  || ok "a disabled rule is not an overlap"
sql "UPDATE alert_rules SET enabled = true WHERE id = ${rid}" >/dev/null

# ---------------------------------------------------------------------------
say "9. The backtest counts alerts, not samples"
# One seven-hour outage polled every thirty seconds is 840 bad samples and one alert.
# Reporting the former would overstate the noise by three orders of magnitude, which
# is the kind of number that gets a threshold moved in the wrong direction.

# A continuous 40-minute run of breaching samples at one-minute spacing: one episode
# under a 300s hold-down, forty-one samples.
sql "INSERT INTO metrics (tenant_id, device_id, metric, value, time)
     SELECT 1, ${d3}, 'icmp.rtt_ms', 900, now() - (g || ' minutes')::interval
     FROM generate_series(60, 100) AS g" >/dev/null
# Quiet samples either side, so the run has real boundaries. Without one between the
# run and the spike below, the two would be consecutive breaching samples and would
# correctly count as a single episode -- the engine holds an alert open across a gap
# in polling, so the replay must too.
sql "INSERT INTO metrics (tenant_id, device_id, metric, value, time)
     SELECT 1, ${d3}, 'icmp.rtt_ms', 5, now() - (g || ' minutes')::interval
     FROM generate_series(101, 140) AS g" >/dev/null
sql "INSERT INTO metrics (tenant_id, device_id, metric, value, time)
     SELECT 1, ${d3}, 'icmp.rtt_ms', 5, now() - (g || ' minutes')::interval
     FROM generate_series(30, 59) AS g" >/dev/null
# Then one isolated spike, far too short to have fired under a 5-minute hold-down.
sql "INSERT INTO metrics (tenant_id, device_id, metric, value, time)
     VALUES (1, ${d3}, 'icmp.rtt_ms', 900, now() - interval '20 minutes')" >/dev/null
sql "INSERT INTO metrics (tenant_id, device_id, metric, value, time)
     SELECT 1, ${d3}, 'icmp.rtt_ms', 5, now() - (g || ' minutes')::interval
     FROM generate_series(5, 19) AS g" >/dev/null
ok "41 breaching samples in one run, plus one isolated spike, written for ${MARK}-access-1"

req POST "/alert-rules/preview?backtest=24h" "$(draft 200 major "{\"device_ids\":[${d3}]}")"
expect "backtest served" 200
has '"window_hours":24' && ok "it reports the window it actually replayed" \
  || bad "no window reported; the episode count means nothing without it"

ep="$(num episodes)"
bs="$(num breaching_samples)"
[ "${bs:-0}" -ge 42 ] && ok "it read the ${bs} breaching samples" \
  || bad "breaching_samples came back as '${bs}', expected at least 42"
if [ "${ep:-0}" = "1" ]; then
  ok "a 40-minute run under a 5-minute hold-down is 1 alert, not ${bs}"
else
  bad "the 40-minute run counted as ${ep} episodes; the isolated spike must not count, \
and the run must not be counted once per sample"
fi

# Remove the hold-down and the isolated spike becomes an alert too.
req POST "/alert-rules/preview?backtest=24h" \
  "{\"name\":\"${MARK} nohold\",\"target_kind\":\"device\",\"metric\":\"icmp.rtt_ms\",
    \"comparison\":\"gt\",\"threshold\":200,\"for_duration_sec\":0,
    \"clear_duration_sec\":0,\"severity\":\"major\",\"selector\":{\"device_ids\":[${d3}]}}"
ep2="$(num episodes)"
[ "${ep2:-0}" = "2" ] \
  && ok "dropping the hold-down admits the spike too: ${ep} alert becomes ${ep2}" \
  || bad "with no hold-down the replay found ${ep2} episodes, expected 2 (the run and the spike)"

has '"busiest"' && ok "it names the busiest target" \
  || bad "no busiest target; the replay does not say where the noise came from"

# The replay must say how much of the rule it covered. The display sample is capped at
# twenty rows; replaying only those and reporting the episode count as the answer
# would understate a large rule by a factor nobody would think to apply.
#
# So there have to be more than twenty. The three fixtures are not, and on a database with
# nothing else in it this check could only fail.
sql "INSERT INTO devices (tenant_id, hostname, mgmt_ip, status, role, platform, vendor)
     SELECT 1, '${MARK}-extra-' || g, ('192.0.2.' || (100 + g))::inet, 'up', 'access', 'cisco_ios', 'cisco'
       FROM generate_series(1, 25) g ON CONFLICT DO NOTHING" >/dev/null
req POST "/alert-rules/preview?backtest=24h" "$(draft 200)"
rep="$(num devices_replayed)"; mat="$(num devices_matched)"
[ -n "$rep" ] && [ -n "$mat" ] && ok "the replay reports its coverage (${rep} of ${mat} devices)" \
  || bad "the replay does not say how many devices it covered"
[ "${rep:-0}" -gt 20 ] \
  && ok "an estate-wide rule replays more than the twenty-row display sample" \
  || bad "the replay covered only ${rep} devices; it is reading the display sample"
[ "${rep:-0}" -le "${mat:-0}" ] && ok "it never claims to have replayed more than it matched" \
  || bad "replayed ${rep} of ${mat} matched"

# No backtest unless asked: it is the expensive half.
req POST "/alert-rules/preview" "$(draft 200)"
has '"backtest"' && bad "the backtest ran without being asked for" \
  || ok "the backtest is opt-in"

# ---------------------------------------------------------------------------
say "10. Authorisation"
# A viewer may read the catalog -- it describes the product, not the estate -- but the
# preview reports the current value of every target in scope, which is more of the
# estate than a read-only session asks for in one request.
sql "UPDATE users SET role='viewer' WHERE email='${EMAIL}'" >/dev/null
req GET "/metrics/catalog"
expect "a viewer may read the metric catalog" 200
req POST "/alert-rules/preview" "$(draft 200)"
expect "a viewer may not preview a rule" 403
req POST "/alert-rules" "$(draft 200)"
expect "a viewer may not save a rule" 403
sql "UPDATE users SET role='admin' WHERE email='${EMAIL}'" >/dev/null

CODE="$(curl -s -o "$BODY" -w '%{http_code}' "${BASE}/metrics/catalog")"
expect "the catalog needs a session" 401
CODE="$(curl -s -o "$BODY" -w '%{http_code}' -X POST -H 'Content-Type: application/json' \
  --data-binary "$(draft 200)" "${BASE}/alert-rules/preview")"
expect "the preview needs a session" 401

# ---------------------------------------------------------------------------
say "11. The trail"
sql "SELECT count(*) FROM audit_log WHERE action='alert_rule.save' AND object_id='${rid}'" \
  | grep -q '^[1-9]' && ok "saving the rule was recorded" \
  || bad "alert_rule.save was not written to the audit log"
n="$(sql "SELECT count(*) FROM audit_log WHERE action LIKE '%preview%'")"
[ "$n" = "0" ] && ok "previews are not recorded — they change nothing and would bury the trail" \
  || bad "${n} preview(s) were written to the audit log"

# ---------------------------------------------------------------------------
printf '\n\033[1mResult:\033[0m \033[32m%d passed\033[0m, \033[31m%d failed\033[0m\n' "$pass" "$fail"
[ "$fail" -eq 0 ] || exit 1
