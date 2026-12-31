#!/usr/bin/env bash
# Runs three servers on one database, kills them, and looks for what was lost or done twice.
#
# Each of the servers has the same configuration. The estate is the simulated one of
# vantage-simnet, answering real SNMP and SSH, and what the servers send is received by a real
# listener, because "nothing was sent twice" can only be said by the one who gets it.
#
# A server is killed outright and never asked to stop, except where the point is that it
# was asked.
#
# Usage:
#   VANTAGE_DATABASE_URL=postgres://...  scripts/verify-ha.sh
#   PSQL=/path/to/psql                   (optional, if psql is not on PATH)
#   ADMIN_EMAIL=... ADMIN_PASSWORD=...   (required if the database already has users)

set -uo pipefail

export VANTAGE_NEW_KEY=false VANTAGE_CLUSTER_HEARTBEAT=500ms VANTAGE_CLUSTER_DEAD_AFTER=3s

BIN="${BIN:-./bin/vantaged.exe}"; [ -x "$BIN" ] || BIN=./bin/vantaged
SIM="${SIM:-./bin/vantage-simnet.exe}"; [ -x "$SIM" ] || SIM=./bin/vantage-simnet
PSQL="${PSQL:-psql}"
PORT="${PORT:-18190}"          # and the next three
SINK_PORT="${SINK_PORT:-19495}"
CONTROL="${CONTROL:-19496}"
SSH_PORT="${SSH_PORT:-12222}"
EMAIL="${ADMIN_EMAIL:-ha@local}"
PASSWORD="${ADMIN_PASSWORD:-ha-password-12345}"
MARK="ha$$"
SCRATCH="$(mktemp -d)"
SINK="${SCRATCH}/sink.jsonl"
BODY="${SCRATCH}/body"
JAR="${SCRATCH}/jar"

pass=0; fail=0
say()  { printf '\n\033[1m%s\033[0m\n' "$*"; }
note() { printf '    \033[2m%s\033[0m\n' "$*"; }
ok()   { pass=$((pass+1)); printf '  \033[32m✓\033[0m %s\n' "$*"; }
bad()  { fail=$((fail+1)); printf '  \033[31m✗\033[0m %s\n' "$*"; }
sql()  { "$PSQL" "$VANTAGE_DATABASE_URL" -tAc "$1" | tr -d '\r'; }

[ -n "${VANTAGE_DATABASE_URL:-}" ] || { echo "VANTAGE_DATABASE_URL is not set" >&2; exit 2; }
command -v "$PSQL" >/dev/null 2>&1 || { echo "psql not found; set PSQL=" >&2; exit 2; }
for b in "$BIN" "$SIM"; do [ -x "$b" ] || { echo "not built: go build -o bin/ ./cmd/..." >&2; exit 2; }; done

declare -A PID=() AT=()
cleanup() {
  for n in "${!PID[@]}"; do kill -9 "${PID[$n]}" 2>/dev/null; done
  [ -n "${SIM_PID:-}" ] && kill "$SIM_PID" 2>/dev/null
  [ -n "${SINK_PID:-}" ] && kill "$SINK_PID" 2>/dev/null
  wait 2>/dev/null
  sql "DELETE FROM notify_channels WHERE name LIKE '${MARK}%'" >/dev/null 2>&1
  sql "DELETE FROM alert_rules WHERE name LIKE '${MARK}%'" >/dev/null 2>&1
  sql "DELETE FROM report_defs WHERE name LIKE '${MARK}%'" >/dev/null 2>&1
  [ -s "${SCRATCH}/rules" ] && sql "UPDATE alert_rules SET enabled = true WHERE id IN ($(paste -sd, "${SCRATCH}/rules"))" >/dev/null 2>&1
  [ -n "${KEEP_LOGS:-}" ] && cp "${SCRATCH}"/*.log "$KEEP_LOGS" 2>/dev/null
  rm -rf "$SCRATCH"
}
trap cleanup EXIT

eq() { local g; g="$(sql "$3")"; [ "$g" = "$2" ] && ok "$1" || bad "$1 (expected '$2', got '$g')"; }
# within <seconds> <sql> <value> -- wait until a query answers so.
within() { local i; for i in $(seq 1 $(($1 * 4))); do [ "$(sql "$2")" = "$3" ] && return 0; sleep 0.2; done; return 1; }
CODE=""
req() { # req <server> <method> <path> [body]
  local data=(); [ -n "${4:-}" ] && data=(-H 'Content-Type: application/json' --data-binary "$4")
  CODE="$(curl -s -m 20 -b "$JAR" -o "$BODY" -w '%{http_code}' -X "$2" "${data[@]}" "http://127.0.0.1:${AT[$1]}/api/v1$3")"
}
has() { grep -aqF -- "$1" "$BODY"; }
got() { local n; n="$(grep -ac -- "$1" "$SINK" 2>/dev/null)"; echo "${n:-0}"; }
got_within() { local i; for i in $(seq 1 $(($1 * 4))); do [ "$(got "$2")" -ge "$3" ] && return 0; sleep 0.25; done; return 1; }
leader() { sql "SELECT split_part(holder, '/', 1) FROM cluster_leases WHERE name = '$1' AND expires_at > now()"; }

start() { # start <name> <key file> [more environment...]
  local name="$1" key="$2"; shift 2
  AT[$name]=$((PORT + $(printf '%d' "'${name:0:1}") - 97))
  env VANTAGE_LISTEN="127.0.0.1:${AT[$name]}" VANTAGE_KEY_FILE="$key" VANTAGE_CLUSTER_NODE_NAME="$name" \
    VANTAGE_CLUSTER_ANNOUNCE_CHANNEL="${MARK}-ops" \
    VANTAGE_BOOTSTRAP_EMAIL="$EMAIL" VANTAGE_BOOTSTRAP_PASSWORD="$PASSWORD" \
    VANTAGE_POLLER_INTERVAL=1s VANTAGE_POLLER_TIMEOUT=6s VANTAGE_ALERTING_INTERVAL=1s \
    VANTAGE_COLLECTOR_SCOPE=false VANTAGE_DISCOVERY_ALLOW_LOOPBACK=true \
    VANTAGE_NOTIFY_ENABLED=true VANTAGE_NOTIFY_TICK=1s VANTAGE_NOTIFY_ALLOW_HOSTS=127.0.0.1 \
    VANTAGE_REPORTING_ENABLED=true VANTAGE_REPORTING_TICK=1m \
    VANTAGE_BACKUP_ENABLED=true VANTAGE_BACKUP_SSH_PORT="$SSH_PORT" \
    VANTAGE_PUSH_ENABLED=true VANTAGE_PUSH_TIMEOUT=1m "$@" \
    "$BIN" >>"${SCRATCH}/${name}.log" 2>&1 &
  PID[$name]=$!
}
up() { # up <name>
  local i
  for i in $(seq 1 80); do
    curl -sf -m 2 "http://127.0.0.1:${AT[$1]}/api/v1/ready" >/dev/null 2>&1 && return 0
    kill -0 "${PID[$1]}" 2>/dev/null || return 1
    sleep 0.25
  done
  return 1
}
murder() { kill -9 "${PID[$1]}" 2>/dev/null; wait "${PID[$1]}" 2>/dev/null; unset "PID[$1]"; }

# ---------------------------------------------------------------------------
say "1. Three servers, one key"

"$SIM" -notify-sink "127.0.0.1:${SINK_PORT}" -sink-out "$SINK" >/dev/null 2>&1 & SINK_PID=$!
"$SIM" -control "127.0.0.1:${CONTROL}" -ssh -ssh-port "$SSH_PORT" -quiet >"${SCRATCH}/sim.log" 2>&1 & SIM_PID=$!

start a "${SCRATCH}/a.key"
up a || { bad "the first server did not start:"; tail -15 "${SCRATCH}/a.log"; exit 1; }
ok "the first one starts and makes itself a key"
start b "${SCRATCH}/b.key"; wait "${PID[b]}"
grep -aq "no key file" "${SCRATCH}/b.log" && [ ! -e "${SCRATCH}/b.key" ] \
  && ok "a second one without the key refuses to start, and does not make one up" || bad "a server without the key: $(tail -2 "${SCRATCH}/b.log")"
printf '%064d' 7 > "${SCRATCH}/b.key"; start b "${SCRATCH}/b.key"; wait "${PID[b]}"
grep -aq "is not the one this database is used with" "${SCRATCH}/b.log" \
  && ok "nor does it start with another key" || bad "a server with a wrong key: $(tail -2 "${SCRATCH}/b.log")"

# An inventory of nobody else's making, and only the rule that is watched here.
sql "TRUNCATE devices, device_dependencies, links, neighbors, interfaces, alerts, incidents, maintenance_windows, metrics, notify_outbox RESTART IDENTITY CASCADE" >/dev/null 2>&1
sql "SELECT id FROM alert_rules WHERE enabled" > "${SCRATCH}/rules"
sql "UPDATE alert_rules SET enabled = false" >/dev/null

for n in b c; do cp "${SCRATCH}/a.key" "${SCRATCH}/$n.key"; start "$n" "${SCRATCH}/$n.key"; done
up b && up c && ok "with a copy of the key both start" || { bad "b or c did not start:"; tail -5 "${SCRATCH}/b.log" "${SCRATCH}/c.log"; exit 1; }

CODE="$(curl -s -c "$JAR" -o "$BODY" -w '%{http_code}' -H 'Content-Type: application/json' \
  -d "{\"email\":\"${EMAIL}\",\"password\":\"${PASSWORD}\"}" "http://127.0.0.1:${AT[a]}/api/v1/auth/login")"
[ "$CODE" = 200 ] || { bad "cannot sign in (HTTP ${CODE})"; exit 1; }
req b GET /auth/me; [ "$CODE" = 200 ] && ok "whoever signs in to one is signed in to all" || bad "a session of a is not known to b (HTTP ${CODE})"
req c GET /system/nodes
[ "$(grep -o '"alive":true' "$BODY" | wc -l)" -eq 3 ] && ok "each knows of all three" || bad "c does not see three servers: $(head -c 300 "$BODY")"
has '"problems":[]' && ok "and finds nothing wrong with them" || bad "problems: $(grep -o '"problems":.*' "$BODY" | head -c 300)"

# ---------------------------------------------------------------------------
say "2. Sharing the polling"

req a POST /credentials "{\"name\":\"${MARK}-snmp\",\"kind\":\"snmp_v2c\",\"community\":\"public\"}"
CRED="$(grep -o '"id":[0-9]*' "$BODY" | head -1 | cut -d: -f2)"
req b POST /discovery/jobs "{\"seeds\":[\"127.0.0.2\"],\"credential_ids\":[${CRED:-0}],\"max_depth\":3}"
JOB="$(grep -o '"id":[0-9]*' "$BODY" | head -1 | cut -d: -f2)"
within 60 "SELECT state FROM discovery_jobs WHERE id = ${JOB:-0}" completed && ok "one of them discovers the estate" || bad "discovery did not finish"
eq "eleven devices" 11 "SELECT count(*) FROM devices"
sql "UPDATE devices SET poll_interval_sec = 5, last_polled = NULL" >/dev/null
sql "TRUNCATE metrics" >/dev/null
sleep 17
WINDOW="$(sql "SELECT count(*) FROM metrics WHERE metric = 'poll.duration_ms'")"
eq "every device is polled" 11 "SELECT count(DISTINCT device_id) FROM metrics WHERE metric = 'poll.duration_ms'"
eq "and none of them twice in one interval (${WINDOW} polls)" 0 "SELECT count(*) FROM (SELECT time - lag(time) OVER (PARTITION BY device_id ORDER BY time) AS gap FROM metrics WHERE metric = 'poll.duration_ms') g WHERE gap < interval '4 seconds'"
eq "by more than one server" t "SELECT count(*) > 1 FROM cluster_nodes WHERE stopped_at IS NULL AND (status->'poller'->>'devices_polled')::int > 0"

# ---------------------------------------------------------------------------
say "3. Killing the server that evaluates alerts"

req a POST /notify/channels "{\"name\":\"${MARK}-ops\",\"kind\":\"webhook\",\"enabled\":true,\"config\":{\"url\":\"http://127.0.0.1:${SINK_PORT}/ops\"}}"
CH="$(sql "SELECT id FROM notify_channels WHERE name = '${MARK}-ops'")"
req a POST /notify/routes "{\"name\":\"${MARK}\",\"channel_id\":${CH:-0},\"enabled\":true,\"min_severity\":\"info\",\"group_window_sec\":0,\"on_fire\":true,\"on_resolve\":true}"
[ "$CODE" = 201 ] || [ "$CODE" = 200 ] || bad "no route: HTTP ${CODE} $(head -c 200 "$BODY")"
sql "INSERT INTO alert_rules (tenant_id, name, target_kind, metric, comparison, threshold, severity, for_duration_sec, clear_duration_sec, enabled)
     SELECT id, '${MARK}-gone', 'device', 'snmp.reachable', 'lt', 1, 'major', 0, 0, true FROM tenants ORDER BY id LIMIT 1" >/dev/null
ctl() { curl -s -m 10 "http://127.0.0.1:${CONTROL}/$1?host=$2" >/dev/null; }
# Two devices that nothing else is behind.
read -r D1 D2 < <(curl -s "http://127.0.0.1:${CONTROL}/state" | grep -o '"hostname":"acc[^"]*"' | cut -d'"' -f4 | head -2 | paste -sd' ')
open_for() { sql "SELECT count(*) FROM alerts a JOIN devices d ON d.id = a.device_id WHERE d.hostname LIKE '${1%%.*}%' AND a.resolved_at IS NULL"; }

ctl outage "$D1"
got_within 40 "\"kind\":\"alert.fire\".*${D1%%.*}\|${D1%%.*}.*alert.fire" 1 && ok "a device goes, and somebody is told" || { bad "no alert for ${D1}"; tail -3 "$SINK"; }
L="$(leader alerting)"
note "alerts are evaluated by ${L}"
murder "$L"; T0=$(date +%s)
ctl outage "$D2"
within 12 "SELECT split_part(holder, '/', 1) NOT IN ('', '${L}') AND expires_at > now() FROM cluster_leases WHERE name = 'alerting'" t \
  && ok "another server takes over within seconds ($(( $(date +%s) - T0 )) s): $(leader alerting)" || bad "nobody evaluates alerts"
got_within 40 "${D2%%.*}.*alert.fire\|alert.fire.*${D2%%.*}" 1 && ok "a device that goes meanwhile is noticed" || bad "no alert for ${D2}"
[ "$(open_for "$D1")" = 1 ] && ok "the alert that was open still is, and there is one of it" || bad "$(open_for "$D1") open alerts for ${D1}"
sql "UPDATE devices SET last_polled = NULL" >/dev/null
within 20 "SELECT count(*) FROM devices WHERE last_polled > now() - interval '8 seconds'" 11 \
  && ok "the devices of the server that is gone are polled by the others" || bad "only $(sql "SELECT count(*) FROM devices WHERE last_polled > now() - interval '8 seconds'") of 11 devices are polled"
S="$(printf '%s\n' a b c | grep -v "$L" | head -1)"
got_within 15 'node.lost' 1 && ok "the loss is announced" || bad "nobody is told that a server is gone"
req "$S" GET /system/nodes
has "$L has not been heard from" && ok "and shown" || bad "not shown: $(grep -o '"problems":.*' "$BODY" | head -c 300)"
ctl restore "$D1"; ctl restore "$D2"
within 40 "SELECT count(*) FROM alerts WHERE resolved_at IS NULL" 0 && ok "both alerts are resolved by whoever is left" || bad "alerts are still open"
got_within 15 'alert.resolve' 2; sleep 3
for d in "$D1" "$D2"; do for k in alert.fire alert.resolve; do
  n="$(grep -a "$k" "$SINK" | grep -ac "${d%%.*}")"
  [ "$n" -eq 1 ] && ok "${k} for ${d%%.*} arrived once" || bad "${k} for ${d%%.*} arrived ${n} times"
done; done
start "$L" "${SCRATCH}/${L}.key"; up "$L"
got_within 15 'node.back' 1 && ok "started again, its return is announced" || bad "nobody is told that the server is back"
sleep 2
[ "$(got node.lost)" = 1 ] && [ "$(got node.back)" = 1 ] && ok "each of the two once" || bad "told $(got node.lost) times that it was lost and $(got node.back) times that it is back"

# ---------------------------------------------------------------------------
say "4. Killing the server that is changing devices"

sql "UPDATE alert_rules SET enabled = false WHERE name LIKE '${MARK}%'" >/dev/null
req a POST /credentials "{\"name\":\"${MARK}-ssh\",\"kind\":\"ssh\",\"username\":\"svc-vantage\",\"password\":\"simulated-device-password\",\"enable_password\":\"simulated-enable-password\"}"
SSHCRED="$(grep -o '"id":[0-9]*' "$BODY" | head -1 | cut -d: -f2)"
sql "UPDATE devices SET credential_id = ${SSHCRED:-0}, monitored = true, role = CASE WHEN id IN (SELECT id FROM devices WHERE platform IN ('cisco_ios','cisco_iosxe') ORDER BY id LIMIT 3) THEN 'ha' ELSE role END" >/dev/null
req a POST /push/jobs "{\"name\":\"${MARK}\",\"kind\":\"snippet\",\"body\":\"interface GigabitEthernet1/0/2\\n description ${MARK}\",\"selector\":{\"roles\":[\"ha\"]},\"options\":{\"concurrency\":1,\"stop_on_error\":false,\"verify\":true}}"
PJ="$(grep -o '"id":[0-9]*' "$BODY" | head -1 | cut -d: -f2)"; PJ="${PJ:-0}"
within 60 "SELECT state FROM config_push_jobs WHERE id = ${PJ}" planned || bad "the change was not planned: $(head -c 200 "$BODY")"
TASKS="$(sql "SELECT count(*) FROM config_push_tasks WHERE job_id = ${PJ} AND state = 'planned'")"
req a POST "/push/jobs/${PJ}/apply"
[ "$CODE" = 202 ] || bad "the change was not applied: HTTP ${CODE} $(head -c 200 "$BODY")"
within 30 "SELECT count(*) > 0 FROM config_push_tasks WHERE job_id = ${PJ} AND state = 'applying'" t; murder a; T0=$(date +%s)
BEFORE="$(sql "SELECT string_agg(state || '=' || n, ' ') FROM (SELECT state, count(*) n FROM config_push_tasks WHERE job_id = ${PJ} GROUP BY 1) s")"
note "killed with: ${BEFORE}"
sleep 20
eq "nobody touches its devices while it may still be at work" 0 "SELECT count(*) FROM config_push_jobs WHERE id = ${PJ} AND claimed_by NOT LIKE 'a/%'"
within 90 "SELECT state IN ('applied','partial','failed') FROM config_push_jobs WHERE id = ${PJ}" t \
  && ok "another server finishes the change ($(( $(date +%s) - T0 )) s later)" || bad "the change was left lying about: $(sql "SELECT state, claimed_by FROM config_push_jobs WHERE id = ${PJ}")"
eq "the device it stopped at is marked as needing a look" 1 "SELECT count(*) FROM config_push_tasks WHERE job_id = ${PJ} AND state = 'unverified' AND reason LIKE 'the server applying this change stopped%'"
eq "the others are done (of ${TASKS})" t "SELECT count(*) = ${TASKS} - 1 AND ${TASKS} > 2 FROM config_push_tasks WHERE job_id = ${PJ} AND state IN ('applied','no_change')"
eq "and the change as a whole is not called a success" partial "SELECT state FROM config_push_jobs WHERE id = ${PJ}"

# ---------------------------------------------------------------------------
say "5. A report that is due while all of them look"

start a "${SCRATCH}/a.key"; up a
sql "INSERT INTO report_defs (tenant_id, name, kind, schedule, enabled, next_run_at) SELECT id, '${MARK}-daily', 'inventory', 'daily', true, now() - interval '1 minute' FROM tenants ORDER BY id LIMIT 1" >/dev/null
within 75 "SELECT count(*) > 0 FROM report_runs WHERE name = '${MARK}-daily' AND state = 'complete'" t && ok "it runs" || bad "it does not run"
sleep 1
eq "once" 1 "SELECT count(*) FROM report_runs WHERE name = '${MARK}-daily'"

# ---------------------------------------------------------------------------
say "6. Stopping one on purpose"

case "$(uname -s)" in
MINGW*|MSYS*|CYGWIN*) note "skipped: this shell can only kill a Windows program, not ask it to stop" ;;
*)
  L="$(leader alerting)"; LOST="$(got node.lost)"
  kill -TERM "${PID[$L]}"; wait "${PID[$L]}" 2>/dev/null; unset "PID[$L]"
  within 3 "SELECT split_part(holder, '/', 1) NOT IN ('', '${L}') AND expires_at > now() FROM cluster_leases WHERE name = 'alerting'" t \
    && ok "it hands its work over without anybody having to wait for it to be missed" || bad "the lease was not handed over"
  sleep 6
  [ "$(got node.lost)" = "$LOST" ] && ok "and nobody is told that it was lost" || bad "a server that was stopped is announced as lost"
  ;;
esac
for n in a b c; do grep -aqi "panic\|DATA RACE" "${SCRATCH}/$n.log" && bad "$n panicked: $(grep -ai -m1 'panic\|DATA RACE' "${SCRATCH}/$n.log")"; done

printf '\n%d passed, %d failed\n' "$pass" "$fail"
[ "$fail" -eq 0 ]
