#!/usr/bin/env bash
# End-to-end verification of the P1 slice against a live database.
#
# Starts the server, exercises every endpoint the UI uses, and reports what
# answered. It does not need devices to be present: the point is to prove the
# schema applies, the workers start, auth works and the whole API surface responds.
#
# Usage:
#   VANTAGE_DATABASE_URL="postgres://user:pass@host:5432/db?sslmode=disable" \
#     scripts/verify-e2e.sh
#
# Nothing is written to a permanent location except the database itself and a
# throwaway key file under the scratch directory.

set -uo pipefail

# Every run brings a key of its own to a database that may have seen another, and starts
# servers one after the other that must not wait for the last one to be given up.
export VANTAGE_NEW_KEY=true VANTAGE_CLUSTER_HEARTBEAT=500ms VANTAGE_CLUSTER_DEAD_AFTER=2s

BIN="${BIN:-./bin/vantaged.exe}"
[ -x "$BIN" ] || BIN=./bin/vantaged
PORT="${PORT:-18080}"
BASE="http://127.0.0.1:${PORT}/api/v1"
# The server bootstraps an administrator only into an empty users table, by design, so
# these are overridable: run this after any other harness and the account it wants will
# already be someone else's. Without that, every authenticated check below fails with a
# 401 and the real cause -- an account that was never created -- is nowhere in sight.
EMAIL="${ADMIN_EMAIL:-verify@local}"
PASSWORD="${ADMIN_PASSWORD:-verify-password-12345}"
SCRATCH="$(mktemp -d)"
COOKIES="${SCRATCH}/cookies"
LOG="${SCRATCH}/server.log"

pass=0; fail=0

if [ -z "${VANTAGE_DATABASE_URL:-}" ]; then
  echo "VANTAGE_DATABASE_URL is not set." >&2
  exit 2
fi
if [ ! -x "$BIN" ]; then
  echo "binary not found at $BIN — run: go build -o bin/vantaged ./cmd/vantaged" >&2
  exit 2
fi

PSQL="${PSQL:-psql}"
if command -v "$PSQL" >/dev/null 2>&1; then
  existing_users="$("$PSQL" "$VANTAGE_DATABASE_URL" -tAc 'SELECT count(*) FROM users' \
    2>/dev/null | tr -d '[:space:]')"
  if [ -n "${existing_users:-}" ] && [ "${existing_users}" != "0" ] && [ -z "${ADMIN_EMAIL:-}" ]; then
    echo "This database already has ${existing_users} user(s), so the server will not" >&2
    echo "bootstrap another admin. Re-run with the credentials of an existing one:" >&2
    echo "  ADMIN_EMAIL=you@example.com ADMIN_PASSWORD=... scripts/verify-e2e.sh" >&2
    exit 2
  fi
fi

cleanup() {
  [ -n "${SERVER_PID:-}" ] && kill "$SERVER_PID" 2>/dev/null
  wait "${SERVER_PID:-}" 2>/dev/null
  rm -rf "$SCRATCH"
}
trap cleanup EXIT

say()  { printf '\n\033[1m%s\033[0m\n' "$*"; }
ok()   { pass=$((pass+1)); printf '  \033[32m✓\033[0m %s\n' "$*"; }
bad()  { fail=$((fail+1)); printf '  \033[31m✗\033[0m %s\n' "$*"; }

# check <label> <path> [jq-ish grep pattern]
check() {
  local label="$1" path="$2" want="${3:-}"
  local body code
  body="$(curl -s -b "$COOKIES" -w $'\n%{http_code}' "${BASE}${path}")"
  code="$(printf '%s' "$body" | tail -1)"
  body="$(printf '%s' "$body" | sed '$d')"
  if [ "$code" != "200" ]; then
    bad "$label — HTTP $code: $(printf '%s' "$body" | head -c 160)"
    return 1
  fi
  if [ -n "$want" ] && ! printf '%s' "$body" | grep -q "$want"; then
    bad "$label — 200 but missing \"$want\": $(printf '%s' "$body" | head -c 160)"
    return 1
  fi
  ok "$label"
}

say "1. Migrations"
if VANTAGE_KEY_FILE="${SCRATCH}/kek.key" "$BIN" -migrate-only >"${SCRATCH}/migrate.log" 2>&1; then
  ok "schema applied"
  grep -iE 'timescale|partition' "${SCRATCH}/migrate.log" | sed 's/^/      /' | head -4
else
  bad "migrations failed:"
  tail -12 "${SCRATCH}/migrate.log" | sed 's/^/      /'
  exit 1
fi

say "2. Server start"
VANTAGE_LISTEN=":${PORT}" \
VANTAGE_KEY_FILE="${SCRATCH}/kek.key" \
VANTAGE_BOOTSTRAP_EMAIL="$EMAIL" \
VANTAGE_BOOTSTRAP_PASSWORD="$PASSWORD" \
VANTAGE_POLLER_INTERVAL=5s \
VANTAGE_ALERTING_INTERVAL=5s \
  "$BIN" >"$LOG" 2>&1 &
SERVER_PID=$!

for _ in $(seq 1 40); do
  curl -sf "http://127.0.0.1:${PORT}/api/v1/health" >/dev/null 2>&1 && break
  kill -0 "$SERVER_PID" 2>/dev/null || { bad "server exited:"; tail -12 "$LOG" | sed 's/^/      /'; exit 1; }
  sleep 0.5
done

if curl -sf "http://127.0.0.1:${PORT}/api/v1/health" >/dev/null; then
  ok "listening on :${PORT}, health green"
else
  bad "server never became healthy:"; tail -12 "$LOG" | sed 's/^/      /'; exit 1
fi

say "3. Authentication"
code="$(curl -s -o /dev/null -w '%{http_code}' "${BASE}/devices")"
[ "$code" = "401" ] && ok "unauthenticated request rejected (401)" \
                    || bad "unauthenticated request returned $code, expected 401"

code="$(curl -s -o /dev/null -w '%{http_code}' -c "${SCRATCH}/bad" -X POST \
  -H 'Content-Type: application/json' \
  -d "{\"email\":\"${EMAIL}\",\"password\":\"wrong-password-entirely\"}" "${BASE}/auth/login")"
[ "$code" = "401" ] && ok "wrong password rejected (401)" \
                    || bad "wrong password returned $code, expected 401"

login="$(curl -s -c "$COOKIES" -X POST -H 'Content-Type: application/json' \
  -d "{\"email\":\"${EMAIL}\",\"password\":\"${PASSWORD}\"}" "${BASE}/auth/login")"
if printf '%s' "$login" | grep -q '"token"'; then
  ok "bootstrap admin logged in, session cookie set"
else
  bad "login failed: $(printf '%s' "$login" | head -c 200)"
  exit 1
fi
check "GET /auth/me returns the session user" "/auth/me" "$EMAIL"

say "4. Read surface"
check "dashboard summary"      "/dashboard/summary"        '"noise"'
check "system stats"           "/system/stats"             '"drivers_loaded"'
check "device list"            "/devices?limit=5"          '"total"'
check "topology"               "/topology"                 '"nodes"'
check "alerts"                 "/alerts?limit=5"           '"alerts"'
check "noise stats"            "/alerts/noise-stats?window=24h" '"suppression_rate"'
check "incidents"              "/incidents"                '"incidents"'
check "maintenance windows"    "/maintenance"              '"maintenance"'
check "rule quality"           "/alerts/rule-quality"      '"rules"'
check "alert rules (seeded)"   "/alert-rules"              '"rules"'
check "discovery jobs"         "/discovery/jobs"           '"jobs"'
check "credentials"            "/credentials"              '"credentials"'
check "drivers"                "/drivers"                  'cisco_iosxe'
check "audit log"              "/audit?limit=5"            '"entries"'
check "audit action catalog"   "/audit/catalog"            '"maintenance.create"'
check "audit activity"         "/audit/activity?days=7"    '"buckets"'
check "accounts"               "/users"                    '"enabled_admins"'
check "metric catalog"         "/metrics/catalog"          '"thresholdable"'
# The configuration reads answer on an empty install too, which is the case that would
# otherwise go unnoticed: the estate view, the change list and the summary all have to
# return a shape the UI can render before a single device has been backed up.
check "configuration summary"  "/config/summary"           '"redaction_baseline_rules"'
check "configuration estate"   "/config/state"             '"devices"'
check "configuration changes"  "/config/changes"           '"changes"'
# The reporting reads, for the same reason: the catalogue, the list of saved reports and
# the run history all have to return a renderable shape before a single report exists,
# and the catalogue is what every control on the page is built from.
check "reporting catalogue"    "/reports/catalog"          '"capacity_metrics"'
check "saved reports"          "/reports/defs"             '"reports"'
check "report runs"            "/reports/runs"             '"runs"'
# The configuration-push reads. The capabilities answer is the one that matters here:
# every control on the change page is built from it, and it is also the product's own
# published statement of what it can and cannot do to each platform. If this returned
# an empty list the UI would offer an apply button for devices nothing can be sent to.
check "push capabilities"      "/push/capabilities"        '"restore"'
check "push overview"          "/push/overview"            '"summary"'
check "push changes"           "/push/jobs"                '"jobs"'
check "push templates"         "/push/templates"           '"templates"'

say "5. Seeded alert rules"
rules="$(curl -s -b "$COOKIES" "${BASE}/alert-rules")"
n="$(printf '%s' "$rules" | grep -o '"id":' | wc -l | tr -d ' ')"
[ "$n" -ge 10 ] && ok "$n rules seeded" || bad "expected >= 10 seeded rules, found $n"
# A zero hold-down is a defect on a threshold rule and correct on an event rule.
# "Device restarted" tests uptime < 300s: uptime rises monotonically, so the
# condition crosses once and can never flap, and delaying it by five minutes would
# only delay the notification. So the assertion is scoped to threshold metrics.
offenders="$(printf '%s' "$rules" \
  | tr '{' '\n' \
  | grep '"for_duration_sec":0' \
  | grep -E '"metric":"(cpu|mem|icmp|if)\.' \
  | grep -oE '"name":"[^"]*"' | cut -d'"' -f4 | paste -sd', ' -)"
if [ -n "$offenders" ]; then
  bad "threshold rule(s) with a zero hold-down — flap generators: ${offenders}"
else
  ok "every threshold rule has a hold-down (event rules correctly fire at once)"
fi

say "6. Write surface"
cred="$(curl -s -b "$COOKIES" -X POST -H 'Content-Type: application/json' \
  -d '{"name":"verify-temp","kind":"snmp_v2c","community":"verify-only-not-real"}' \
  "${BASE}/credentials")"
cred_id="$(printf '%s' "$cred" | grep -o '"id":[0-9]*' | head -1 | cut -d: -f2)"
if [ -n "$cred_id" ]; then
  ok "credential sealed (id ${cred_id})"
  listing="$(curl -s -b "$COOKIES" "${BASE}/credentials")"
  printf '%s' "$listing" | grep -q 'verify-only-not-real' \
    && bad "SECRET LEAK: the community string came back from GET /credentials" \
    || ok "secret is not readable back from the API"
else
  bad "credential create failed: $(printf '%s' "$cred" | head -c 200)"
fi

job="$(curl -s -b "$COOKIES" -X POST -H 'Content-Type: application/json' \
  -d "{\"name\":\"verify sweep\",\"seeds\":[\"192.0.2.0/30\"],\"credential_ids\":[${cred_id:-0}],\"max_depth\":0}" \
  "${BASE}/discovery/jobs")"
printf '%s' "$job" | grep -q '"job"' \
  && ok "discovery job accepted (TEST-NET-1, expected to find nothing)" \
  || bad "discovery job rejected: $(printf '%s' "$job" | head -c 200)"

# The cap must be enforced at submission, not only when the job runs: a 201
# followed by a job that fails minutes later is a worse answer than a 400.
big_code="$(curl -s -o "${SCRATCH}/big" -w '%{http_code}' -b "$COOKIES" -X POST \
  -H 'Content-Type: application/json' \
  -d '{"seeds":["10.0.0.0/8"],"credential_ids":[1],"max_depth":1}' "${BASE}/discovery/jobs")"
if [ "$big_code" = "400" ]; then
  ok "a /8 seed is refused at submission: $(head -c 120 "${SCRATCH}/big")"
else
  bad "a /8 seed returned ${big_code}, expected 400 — the cap is enforced too late"
fi

bad_octet="$(curl -s -o "${SCRATCH}/octet" -w '%{http_code}' -b "$COOKIES" -X POST \
  -H 'Content-Type: application/json' \
  -d '{"seeds":["10.0.0.999"],"credential_ids":[1],"max_depth":0}' "${BASE}/discovery/jobs")"
[ "$bad_octet" = "400" ] && ok "a malformed seed is refused at submission" \
                         || bad "seed 10.0.0.999 returned ${bad_octet}, expected 400"

rebuild="$(curl -s -b "$COOKIES" -X POST "${BASE}/topology/rebuild")"
printf '%s' "$rebuild" | grep -q 'dependencies_computed' \
  && ok "topology rebuild ran: $(printf '%s' "$rebuild" | head -c 100)" \
  || bad "topology rebuild failed: $(printf '%s' "$rebuild" | head -c 200)"

trace="$(curl -s -b "$COOKIES" "${BASE}/path-trace?src=10.1.1.1&dst=10.2.2.2")"
printf '%s' "$trace" | grep -qE '"outcome"|error' \
  && ok "path trace answered (no routing state yet, so an honest 'cannot resolve')" \
  || bad "path trace gave no outcome: $(printf '%s' "$trace" | head -c 200)"

if [ -n "$cred_id" ]; then
  curl -s -b "$COOKIES" -X DELETE "${BASE}/credentials/${cred_id}" >/dev/null
  ok "temporary credential deleted"
fi

say "7. UI bundle"
html="$(curl -s "http://127.0.0.1:${PORT}/")"
printf '%s' "$html" | grep -q '/assets/index-' \
  && ok "embedded UI served with a hashed asset bundle" \
  || bad "index.html has no hashed bundle — run 'npm run build' in web/ and rebuild"
code="$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:${PORT}/topology")"
[ "$code" = "200" ] && ok "client-side route falls back to index.html" \
                    || bad "deep link /topology returned $code"

say "8. Workers"
sleep 7
grep -qiE 'poll|cycle' "$LOG" && ok "poller is cycling" || bad "no poller activity in the log"
if grep -qiE 'error|panic' "$LOG"; then
  bad "errors in the server log:"
  grep -iE 'error|panic' "$LOG" | head -6 | sed 's/^/      /'
else
  ok "no errors or panics logged"
fi

printf '\n\033[1m%d passed, %d failed\033[0m\n' "$pass" "$fail"
[ "$fail" -eq 0 ] || { printf '\nServer log tail:\n'; tail -25 "$LOG" | sed 's/^/  /'; }
exit $(( fail > 0 ? 1 : 0 ))
