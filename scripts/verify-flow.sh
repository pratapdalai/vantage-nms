#!/usr/bin/env bash
# Verification of flow collection -- NetFlow v5 and v9, IPFIX and sFlow -- from the socket
# to the answer.
#
# A flow collector that is wrong looks exactly like one that is right: there are figures,
# they go up during the day, and nothing in them says that they are a tenth of the truth or
# three times it. So nearly every check here compares a figure with what was sent, byte for
# byte: after sampling has been multiplied out, after a template that came late, from a
# device whose clock is three years slow, and with the same conversation reported by two
# devices and from both sides of one.
#
# The exporter is vantage-simnet, which was written from the published formats by somebody
# who had not seen the collector.
#
# Use a scratch database. It empties the flow tables part-way through, whoever's rows are in
# them, to compare the hourly figures with the ones by the minute.
#
# Usage:
#   VANTAGE_DATABASE_URL="postgres://user:pass@host:5432/db?sslmode=disable" \
#     PSQL=/path/to/psql scripts/verify-flow.sh

set -uo pipefail

# Every run brings a key of its own to a database that may have seen another, and starts
# servers one after the other that must not wait for the last one to be given up.
export VANTAGE_NEW_KEY=true VANTAGE_CLUSTER_HEARTBEAT=500ms VANTAGE_CLUSTER_DEAD_AFTER=2s

BIN="${BIN:-./bin/vantaged.exe}"
[ -x "$BIN" ] || BIN=./bin/vantaged
SIMNET="${SIMNET:-./bin/vantage-simnet.exe}"
[ -x "$SIMNET" ] || SIMNET=./bin/vantage-simnet

PORT="${PORT:-18099}"
FLOW_PORT="${FLOW_PORT:-12055}"
FLOW2_PORT="${FLOW2_PORT:-14739}"

BASE="http://127.0.0.1:${PORT}/api/v1"
EMAIL="${ADMIN_EMAIL:-verify@local}"
PASSWORD="${ADMIN_PASSWORD:-verify-password-12345}"
SCRATCH="$(mktemp -d)"
COOKIES="${SCRATCH}/cookies"
LOG="${SCRATCH}/server.log"
PSQL="${PSQL:-psql}"
MARK="harness-flow"

# The addresses this harness speaks as, all loopback.
EDGE_IP="127.0.0.81"
CORE_IP="127.0.0.82"
LATE_IP="127.0.0.83"
SHARED_IP="127.0.0.84"  # on interfaces of two devices
UNKNOWN_IP="127.0.0.85"
SWITCH_IP="127.0.0.86"  # an interface address of a device, not its management address
MEASURED_IP="127.0.0.87"

pass=0; fail=0

if [ -z "${VANTAGE_DATABASE_URL:-}" ]; then
  echo "VANTAGE_DATABASE_URL is not set." >&2; exit 2
fi
if [ ! -x "$BIN" ] || [ ! -x "$SIMNET" ]; then
  echo "binaries not found — run: go build -o bin/ ./cmd/vantaged ./cmd/vantage-simnet" >&2; exit 2
fi
if ! command -v "$PSQL" >/dev/null 2>&1; then
  echo "psql not found; set PSQL=/path/to/psql" >&2; exit 2
fi

sql() { "$PSQL" "$VANTAGE_DATABASE_URL" -tAc "$1" 2>/dev/null | tr -d '\r'; }

stop_server() {
  [ -n "${SERVER_PID:-}" ] && kill "$SERVER_PID" 2>/dev/null
  wait "${SERVER_PID:-}" 2>/dev/null
  SERVER_PID=""
}

cleanup() {
  stop_server
  local mine="SELECT id FROM devices WHERE hostname LIKE '${MARK}%'"
  sql "DELETE FROM flow_minutes WHERE device_id IN (${mine})" >/dev/null
  sql "DELETE FROM flow_hours WHERE device_id IN (${mine})" >/dev/null
  sql "DELETE FROM flow_pairs WHERE device_id IN (${mine})" >/dev/null
  sql "DELETE FROM metrics WHERE device_id IN (${mine})" >/dev/null
  sql "DELETE FROM flow_exporter_hours WHERE source_ip <<= '127.0.0.80/28'" >/dev/null
  sql "DELETE FROM flow_exporters WHERE source_ip <<= '127.0.0.80/28'" >/dev/null
  sql "DELETE FROM audit_log WHERE object_kind = 'flow_exporter'" >/dev/null
  sql "DELETE FROM users WHERE email LIKE '${MARK}%'" >/dev/null
  sql "DELETE FROM devices WHERE hostname LIKE '${MARK}%'" >/dev/null
  rm -rf "$SCRATCH"
}
trap cleanup EXIT

say()  { printf '\n\033[1m%s\033[0m\n' "$*"; }
ok()   { pass=$((pass+1)); printf '  \033[32m✓\033[0m %s\n' "$*"; }
bad()  { fail=$((fail+1)); printf '  \033[31m✗\033[0m %s\n' "$*"; }
check() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1 — got '$2', want '$3'"; fi; }

CODE=""
BODY="${SCRATCH}/body"
JAR="$COOKIES"
req() {
  local method="$1" path="$2" data="${3:-}"
  if [ -n "$data" ]; then
    CODE="$(curl -s -b "$JAR" -o "$BODY" -w '%{http_code}' -X "$method" \
      -H 'Content-Type: application/json' --data-binary "$data" "${BASE}${path}")"
  else
    CODE="$(curl -s -b "$JAR" -o "$BODY" -w '%{http_code}' -X "$method" "${BASE}${path}")"
  fi
}
expect() {
  [ "$CODE" = "$2" ] && ok "$1 (HTTP $CODE)" \
    || bad "$1 — got HTTP $CODE, expected $2: $(head -c 200 "$BODY")"
}
has() { grep -qF -- "$1" "$BODY"; }

# figure <object> <field> -- one number out of an answer of the breakdown.
figure() { grep -oE "\"$1\":\{[^{}]*" "$BODY" | head -1 | grep -oE "\"$2\":-?[0-9.]+" | head -1 | cut -d: -f2; }

# total <query> -- the bytes a breakdown adds up to.
total() { req GET "/flow/breakdown?window=2h&$1"; figure total bytes; }

# arrives <query> <bytes> <what> -- waits for exactly that much, for as long as it takes to
# be written. It is looked at again before section 15, for more that came later and should
# not have.
arrives() {
  local got=""
  for _ in $(seq 1 40); do
    got="$(total "$1")"
    [ "${got:-0}" -ge "$2" ] 2>/dev/null && break
    sleep 0.25
  done
  if [ "$got" = "$2" ]; then ok "$3 (${got} bytes)"; else bad "$3 — ${got:-nothing} bytes, want $2"; fi
  printf '%s %s\n' "$1" "$2" >>"${SCRATCH}/arrived"
}

# near <what> <got> <want> <tolerance> -- for figures that are divided and rounded.
near() {
  awk -v g="${2:-x}" -v w="$3" -v t="$4" 'BEGIN { d = g - w; if (d < 0) d = -d; exit !(g != "x" && d <= t) }' \
    && ok "$1 ($2)" || bad "$1 — got '$2', want $3 give or take $4"
}

# exporter <address> <column> -- what is recorded about a sender.
exporter() { sql "SELECT $2 FROM flow_exporters WHERE source_ip = '$1'"; }
counted()  { sql "SELECT COALESCE(sum($2), 0) FROM flow_exporter_hours WHERE source_ip = '$1'"; }
becomes() { # becomes <what> <want> <command...>
  local what="$1" want="$2" got=""; shift 2
  for _ in $(seq 1 40); do got="$("$@")"; [ "$got" = "$want" ] && break; sleep 0.25; done
  check "$what" "$got" "$want"
}

# flow <dport> <bytes> <packets> [more fields] -- one flow, as JSON.
flow() {
  printf '{"src":"10.81.0.10","dst":"10.82.0.20","sport":50000,"dport":%s,"proto":6,"flags":27,"in":1,"out":2,"bytes":%s,"packets":%s%s}' \
    "$1" "$2" "$3" "${4:+,$4}"
}

# export_flows <from> <format> <json array> [flags] -- sends it.
export_flows() {
  local from="$1" format="$2" json="$3"; shift 3
  printf '%s' "$json" | "$SIMNET" -send-flow "127.0.0.1:${TO:-$FLOW_PORT}" -flow-source "$from" \
    -flow-format "$format" -flow-file - "$@" >>"${SCRATCH}/sent" 2>&1 \
    || bad "the simulator could not send: $(tail -1 "${SCRATCH}/sent")"
}

start_server() {
  VANTAGE_LISTEN=":${PORT}" VANTAGE_KEY_FILE="${SCRATCH}/kek.key" \
  VANTAGE_BOOTSTRAP_EMAIL="$EMAIL" VANTAGE_BOOTSTRAP_PASSWORD="$PASSWORD" \
  VANTAGE_POLLER_ENABLED=false VANTAGE_ALERTING_ENABLED=false VANTAGE_DISCOVERY_ENABLED=false \
  VANTAGE_FLOW_ENABLED="${1:-true}" VANTAGE_FLOW_LISTEN="127.0.0.1:${FLOW_PORT},127.0.0.1:${FLOW2_PORT}" \
  VANTAGE_FLOW_FLUSH_INTERVAL=1s VANTAGE_FLOW_SENDERS_INTERVAL=1s \
  VANTAGE_FLOW_KEEP_PER_FLUSH=20 \
    "$BIN" >>"$LOG" 2>&1 &
  SERVER_PID=$!
  for _ in $(seq 1 60); do
    curl -sf "${BASE}/health" >/dev/null 2>&1 && return 0
    kill -0 "$SERVER_PID" 2>/dev/null || break
    sleep 0.25
  done
  bad "the server did not come up:"; tail -20 "$LOG" | sed 's/^/      /'; exit 1
}

# ---------------------------------------------------------------------------

say "1. Schema"
if VANTAGE_KEY_FILE="${SCRATCH}/kek.key" "$BIN" -migrate-only >"${SCRATCH}/migrate.log" 2>&1; then
  ok "schema applied"
else
  bad "migrations failed:"; tail -12 "${SCRATCH}/migrate.log" | sed 's/^/      /'; exit 1
fi
for t in flow_minutes flow_hours; do
  check "${t} is partitioned, so expiry is a DROP" "$(sql "SELECT relkind FROM pg_class WHERE relname = '${t}'")" p
  for day in yesterday today tomorrow; do
    d="$(sql "SELECT to_char((now() AT TIME ZONE 'UTC')::date + $([ $day = yesterday ] && echo -1 || { [ $day = today ] && echo 0 || echo 1; }), 'YYYYMMDD')")"
    check "${t} has a partition for ${day}" "$(sql "SELECT count(*) FROM pg_class WHERE relname = '${t}_${d}'")" 1
  done
done

say "2. Fixtures"
tenant="$(sql "SELECT id FROM tenants WHERE slug = 'default'")"
device() {
  sql "WITH ins AS (INSERT INTO devices (tenant_id, hostname, mgmt_ip, platform, vendor, role, status, monitored)
    VALUES (${tenant}, '${MARK}-$1', '$2', 'cisco_iosxe', 'cisco', 'core', 'up', true) RETURNING id) SELECT id FROM ins"
}
port() { # port <device> <ifindex> <name> [address]
  local id
  id="$(sql "WITH ins AS (INSERT INTO interfaces (device_id, tenant_id, ifindex, name, speed_bps)
    VALUES ($1, ${tenant}, $2, '$3', 1000000000) RETURNING id) SELECT id FROM ins")"
  [ -n "${4:-}" ] && sql "INSERT INTO interface_addresses (interface_id, device_id, tenant_id, addr) VALUES (${id}, $1, ${tenant}, '$4')" >/dev/null
  echo "$id"
}
edge="$(device edge "$EDGE_IP")"; core="$(device core "$CORE_IP")"; late="$(device late "$LATE_IP")"
switch="$(device switch 192.0.2.86)"; measured="$(device measured "$MEASURED_IP")"
port "$edge" 1 Gi0/1 "${SHARED_IP}/24" >/dev/null; port "$edge" 2 Gi0/2 >/dev/null
port "$core" 1 Te1/1 "${SHARED_IP}/24" >/dev/null; port "$switch" 9 Vlan9 "${SWITCH_IP}/24" >/dev/null
measured_if="$(port "$measured" 5 Gi0/5)"
[ -n "$edge" ] && [ -n "$core" ] && [ -n "$late" ] && [ -n "$switch" ] && [ -n "$measured_if" ] \
  && ok "five devices, one address on two of them" || { bad "could not create the devices"; exit 1; }

say "3. Off unless it is asked for"
start_server false
CODE="$(curl -s -c "$COOKIES" -o "$BODY" -w '%{http_code}' -X POST -H 'Content-Type: application/json' \
  --data-binary "{\"email\":\"${EMAIL}\",\"password\":\"${PASSWORD}\"}" "${BASE}/auth/login")"
expect "admin login" 200
req GET /flow/status
expect "the status answers with collection off" 200
has '"enabled":false' && ok "and says that it is off" || bad "it does not say that it is off"
grep -q "listening for flow data" "$LOG" && bad "a port without authentication was opened unasked" \
  || ok "no port is open"
req GET "/flow/breakdown?window=1h"
expect "what is stored can be read all the same" 200
stop_server

start_server true
check "both addresses are listened on" "$(grep -c 'listening for flow data' "$LOG")" 2
req GET /flow/status
has "127.0.0.1:${FLOW_PORT}" && has "127.0.0.1:${FLOW2_PORT}" && ok "and the status names them" || bad "the status does not name them"

say "4. Every format, to the byte"
export_flows "$EDGE_IP" netflow5 "[$(flow 9105 61000 50),$(flow 9105 39000 30 '"sport":50001')]"
arrives "device_id=${edge}&port=9105" 100000 "NetFlow v5"
export_flows "$EDGE_IP" netflow9 "[$(flow 9109 123457 99)]"
arrives "device_id=${edge}&port=9109" 123457 "NetFlow v9"
export_flows "$EDGE_IP" ipfix "[$(flow 9110 7000000000 5000000)]"
arrives "device_id=${edge}&port=9110" 7000000000 "IPFIX, with more than fits in 32 bits"
export_flows "$SWITCH_IP" sflow "[$(flow 9106 1400 1)]" -flow-sampling 512
arrives "device_id=${switch}&port=9106" 716800 "sFlow, one packet standing for 512"
check "the packets are multiplied too" "$(figure total packets)" 512
export_flows "$EDGE_IP" ipfix '[{"src":"2001:db8::1","dst":"2001:db8::2","sport":40000,"dport":9111,"proto":17,"in":1,"out":2,"bytes":4321,"packets":3}]'
arrives "device_id=${edge}&port=9111&src=2001:db8::/64" 4321 "IPv6"
TO="$FLOW2_PORT" export_flows "$EDGE_IP" sflow "[$(flow 9112 500 1)]"
arrives "device_id=${edge}&port=9112" 500 "any format on any of the ports"
check "a sender on an interface address is its device" "$(exporter "$SWITCH_IP" device_id)" "$switch"

req GET "/flow/breakdown?window=2h&device_id=${edge}&port=9105&by=conversation"
has '"label":"10.81.0.10 → 10.82.0.20"' && ok "the conversation is named by its ends" || bad "no conversation: $(head -c 300 "$BODY")"
export_flows "$EDGE_IP" netflow5 "[$(flow 9113 700 1 '"src":"192.0.2.86"')]"
arrives "device_id=${edge}&port=9113" 700 "traffic of a device itself"
for by in source host; do
  req GET "/flow/breakdown?window=2h&device_id=${edge}&port=9113&by=${by}"
  has "\"note\":\"${MARK}-switch\"" && ok "by ${by}, the address has the device's name" || bad "by ${by}, no name: $(head -c 300 "$BODY")"
done
req GET "/flow/breakdown?window=2h&device_id=${edge}&port=9105&by=in_interface"
has "${MARK}-edge Gi0/1" && ok "the interface is named as the device names it" || bad "the interface has no name"
req GET "/flow/records?window=2h&device_id=${edge}&port=9105"
expect "the conversations are listed" 200
has '"src_port":50001' && has '"in_name":"Gi0/1"' && has '"out_name":"Gi0/2"' && has '"tcp_flags":"FIN SYN PSH ACK"' \
  && ok "with ports, interfaces and flags" || bad "the list is not complete: $(head -c 300 "$BODY")"

# Every breakdown the status offers can be asked for.
req GET /flow/status
for by in $(grep -oE '"id":"[a-z_]+"' "$BODY" | cut -d'"' -f4); do
  of=""
  case "$by" in *_interface) of="&device_id=${edge}";; esac # which are about one device
  req GET "/flow/breakdown?window=2h&by=${by}${of}"
  [ "$CODE" = 200 ] && has '"top":[{' && ok "by ${by}" || bad "by ${by} — HTTP ${CODE}: $(head -c 200 "$BODY")"
done

say "5. Data before its description"
export_flows "$LATE_IP" netflow9 "[$(flow 9201 5000 5)]" -flow-templates none -flow-sampling 10
becomes "it is kept, and said to be waiting" 1 exporter "$LATE_IP" held
check "nothing is claimed about it" "$(total "device_id=${late}&port=9201")" 0
"$SIMNET" -send-flow "127.0.0.1:${FLOW_PORT}" -flow-source "$LATE_IP" -flow-format netflow9 -flow-templates only \
  -flow-sampling 10 -flow-seq 1 >/dev/null
arrives "device_id=${late}&port=9201" 50000 "once the template and the rate arrive, it is counted in full"
becomes "nothing waits any more" 0 exporter "$LATE_IP" held
check "the rate is on record" "$(exporter "$LATE_IP" sampling)" 10

say "6. A clock three years slow"
export_flows "$EDGE_IP" ipfix "[$(flow 9301 8000 8 '"age":"2m","duration":"30s"')]" -flow-clock-offset=-26280h
arrives "device_id=${edge}&port=9301" 8000 "the flow is counted now, not three years ago"
check "in the minutes it took place in" \
  "$(sql "SELECT count(*) FROM flow_minutes WHERE app_port = 9301 AND time BETWEEN now() - interval '5 minutes' AND now() - interval '1 minute'")" \
  "$(sql "SELECT count(*) FROM flow_minutes WHERE app_port = 9301")"
req GET /flow/status
has "Its clock is" && ok "and somebody is told about the clock" || bad "nobody is told about the clock"

say "7. A long download is not a spike"
export_flows "$EDGE_IP" netflow9 "[$(flow 9302 6000001 4000 '"age":"1m","duration":"30m"')]"
arrives "device_id=${edge}&port=9302" 6000001 "nothing is lost in dividing it"
check "it is spread over the minutes it lasted" "$(sql "SELECT count(*) BETWEEN 30 AND 32 FROM flow_minutes WHERE app_port = 9302")" t
check "no minute has more than its part" "$(sql "SELECT max(bytes) <= 200001 FROM flow_minutes WHERE app_port = 9302")" t

req GET "/flow/breakdown?window=2h&device_id=${edge}&port=9302"
near "the average is in bits, over the time asked for" "$(figure total bps)" 6667 150
near "the chart's columns come to the same bytes" \
  "$(grep -oE '"total":\{[^{}]*' "$BODY" | grep -oE '"series":\[[^]]*' | sed 's/.*\[//' | tr ',' '\n' \
    | awk -v step="$(grep -oE '"step_sec":[0-9]+' "$BODY" | cut -d: -f2)" '{ n += $1 * step / 8 } END { printf "%d", n }')" 6000001 1000
check "and none is higher than the link was ever loaded" \
  "$(grep -oE '"total":\{[^{}]*' "$BODY" | grep -oE '"series":\[[^]]*' | sed 's/.*\[//' | tr ',' '\n' | awk '$1 > 26668 { n++ } END { print n + 0 }')" 0
req GET "/flow/breakdown?window=2h&device_id=${edge}&by=application&limit=100"
near "the shares of all applications come to a hundred" \
  "$(sed 's/.*"top":\[//; s/\],"total":.*//' "$BODY" | grep -oE '"pct":[0-9.e+-]+' | cut -d: -f2 | awk '{ n += $1 } END { printf "%.3f", n }')" 100 0.01

say "8. What went missing"
# From one port, as one exporter would. Another program there has numbers of its own.
export_flows "${CORE_IP}:12099" netflow5 "[$(flow 9401 1000 1)]" -flow-seq 100
export_flows "${CORE_IP}:12099" netflow5 "[$(flow 9401 1000 1)]" -flow-seq 111
export_flows "$CORE_IP" netflow5 "[$(flow 9401 1000 1)]" -flow-seq 70000
arrives "device_id=${core}&port=9401" 3000 "three flows arrive"
becomes "the ten missing between the first two are counted as lost" 10 counted "$CORE_IP" lost
req GET /flow/status
has "did not arrive" && ok "and somebody is told" || bad "nobody is told about the loss"

say "9. Strangers"
export_flows "$UNKNOWN_IP" netflow5 "[$(flow 9501 1000 1)]"
export_flows "$SHARED_IP" netflow5 "[$(flow 9502 1000 1)]"
becomes "an address no device has is refused" unknown exporter "$UNKNOWN_IP" state
becomes "an address two devices have is not guessed about" unknown exporter "$SHARED_IP" state
becomes "what it sent is counted" 1 counted "$SHARED_IP" refused
check "and not stored" "$(sql "SELECT count(*) FROM flow_minutes WHERE app_port IN (9501, 9502)")" 0
check "no device was invented" "$(sql "SELECT count(*) FROM devices WHERE mgmt_ip = '${UNKNOWN_IP}'")" 0

req POST /flow/exporters/decide "{\"source_ip\":\"${SHARED_IP}\",\"state\":\"resolved\",\"device_id\":${core}}"
expect "somebody says whose the shared one is" 200
sleep 0.5
export_flows "$SHARED_IP" netflow5 "[$(flow 9502 1000 1)]"
arrives "device_id=${core}&port=9502" 1000 "from then on it is taken"
req POST /flow/exporters/decide "{\"source_ip\":\"${EDGE_IP}\",\"state\":\"ignored\"}"
expect "a known one is to be ignored" 200
sleep 0.5
export_flows "$EDGE_IP" netflow5 "[$(flow 9503 1000 1)]"
sleep 2.5
check "nothing from it is stored" "$(total "port=9503")" 0
check "inventory does not overrule that" "$(exporter "$EDGE_IP" state)" ignored
req POST /flow/exporters/decide "{\"source_ip\":\"${EDGE_IP}\",\"state\":\"unknown\"}"
expect "the decision is taken back" 200
sleep 0.5
export_flows "$EDGE_IP" netflow5 "[$(flow 9503 1000 1)]"
arrives "device_id=${edge}&port=9503" 1000 "and inventory decides again"

say "10. A rate set by hand"
req POST /flow/exporters/decide "{\"source_ip\":\"${EDGE_IP}\",\"sampling\":50}"
expect "the rate is set" 200
sleep 0.5
export_flows "$EDGE_IP" netflow5 "[$(flow 9601 1000 2)]"
arrives "device_id=${edge}&port=9601" 50000 "it is used where the device says nothing"
export_flows "$EDGE_IP" ipfix "[$(flow 9602 1000 2)]" -flow-sampling 7
arrives "device_id=${edge}&port=9602" 50000 "and where the device says something else"
req POST /flow/exporters/decide "{\"source_ip\":\"${EDGE_IP}\",\"sampling\":0}"
expect "it is taken back" 200
sleep 0.5
export_flows "$EDGE_IP" ipfix "[$(flow 9603 1000 2)]" -flow-sampling 7
arrives "device_id=${edge}&port=9603" 7000 "and the device is believed again"

say "11. One conversation, seen three times"
# The core reports it as it comes in and as it goes out, the edge once, and a little less.
export_flows "$EDGE_IP" ipfix "[$(flow 9701 90000 90)]"
export_flows "$CORE_IP" ipfix "[$(flow 9701 100000 100),$(flow 9701 100000 100 '"egress":true')]"
arrives "device_id=${edge}&port=9701" 90000 "the edge shows what the edge saw"
arrives "device_id=${core}&port=9701" 100000 "the core counts its two sides once"
arrives "port=9701" 100000 "the estate counts the conversation once"
req GET "/flow/breakdown?window=2h&port=9701&by=device"
has "${MARK}-core" && ! has "${MARK}-edge" && ok "by the device that saw most of it" || bad "counted by another: $(head -c 300 "$BODY")"
req GET "/flow/records?window=2h&port=9701"
check "every report of it can still be seen" "$(grep -o '"observed"' "$BODY" | wc -l | tr -d ' ')" 3

req GET "/flow/breakdown?window=2h"
has "look at only some of their packets" && ok "that devices which sample can be counted twice here is said" || bad "nothing is said about sampling"
req GET "/flow/breakdown?window=2h&device_id=${core}"
has '"notes":[]' && ok "and not about one device, where they cannot" || bad "a note where there is nothing to note"

say "12. A hundred small ones"
json=""
for i in $(seq 1 100); do json="${json}${json:+,}$(flow 443 40 1 "\"src\":\"10.99.0.${i}\"")"; done
json="${json},$(flow 443 900000 700 '"src":"10.99.1.1"')"
export_flows "$LATE_IP" ipfix "[${json}]" -flow-sampling 1
arrives "device_id=${late}&port=443" 904000 "the total has all of them"
folded="$(figure not_kept_apart bytes)"
[ "${folded:-0}" -gt 0 ] && [ "$folded" -lt 4000 ] && ok "the smallest were added up without their addresses (${folded} bytes)" \
  || bad "not_kept_apart is '${folded}'"
check "at most twenty conversations of a flush keep a row" \
  "$(sql "SELECT count(*) BETWEEN 20 AND 40 FROM flow_minutes WHERE device_id = ${late} AND app_port = 443 AND NOT folded")" t
check "the largest is one of them" "$(total "device_id=${late}&src=10.99.1.1")" 900000
small="$(total "device_id=${late}&src=10.99.0.0/24")"
check "asked for the small ones, it says how much it cannot place" "$((small + $(figure unplaced bytes)))" 4000

say "13. Against the interface's own counter"
# Ten minutes at 100 kbit/s by the flows, of 200 kbit/s that the interface counted. Just
# after midnight some of those are yesterday's, and a new database has no room for them.
sql "SELECT ensure_metrics_partition(((now() AT TIME ZONE 'UTC') - interval '1 day')::date)" >/dev/null
sql "INSERT INTO metrics (time, tenant_id, device_id, if_id, metric, value)
  SELECT now() - g * interval '1 minute', ${tenant}, ${measured}, ${measured_if}, 'if.in_bps', 200000 FROM generate_series(0, 15) g" >/dev/null
silent_if="$(port "$measured" 7 Gi0/7)"
sql "INSERT INTO metrics (time, tenant_id, device_id, if_id, metric, value)
  SELECT now() - g * interval '1 minute', ${tenant}, ${measured}, ${silent_if}, 'if.out_bps', 700000 FROM generate_series(0, 15) g" >/dev/null
export_flows "$MEASURED_IP" netflow9 "[$(flow 9801 8250000 6000 '"in":5,"out":6,"age":"1m","duration":"11m"')]"
arrives "device_id=${measured}&port=9801" 8250000 "the flow is stored"
from="$(date -u -d '-9 minutes' +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date -u -v-9M +%Y-%m-%dT%H:%M:%SZ)"
to="$(date -u -d '-3 minutes' +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date -u -v-3M +%Y-%m-%dT%H:%M:%SZ)"
req GET "/flow/interfaces?device_id=${measured}&from=${from}&to=${to}"
expect "the interfaces are compared" 200
got="$(grep -oE '"name":"Gi0/5".*' "$BODY" | grep -oE '"in_explained_pct":[0-9.]+' | head -1 | cut -d: -f2)"
case "$got" in 49.*|50|50.*) ok "half of the traffic is explained (${got}%), so half is missing";; *) bad "in_explained_pct is '${got}', want 50: $(head -c 300 "$BODY")";; esac
grep -oE '"if_index":6[^}]*' "$BODY" | grep -q '"out_explained_pct":null' && ok "an interface without a counter is not judged" \
  || bad "an interface without a counter was judged"
sed 's/.*"unseen"://' "$BODY" | grep -q '"name":"Gi0/7"' && ok "a busy one that the flows say nothing about is named" \
  || bad "an interface that does not export is not mentioned: $(head -c 600 "$BODY")"

say "14. Damage"
printf 'GET / HTTP/1.1\r\n\r\n' >"${SCRATCH}/junk"
before="$(counted "$CORE_IP" malformed)"
"$SIMNET" -send-flow "127.0.0.1:${FLOW_PORT}" -flow-source "$CORE_IP" -flow-raw "${SCRATCH}/junk" >/dev/null
printf '\x00\x09\x00\x05\x00\x00\x00\x01\x00\x00\x00\x01\x00\x00\x00\x01\x00\x00\x00\x01\x00\x00\xff\xff' >"${SCRATCH}/junk"
"$SIMNET" -send-flow "127.0.0.1:${FLOW_PORT}" -flow-source "$CORE_IP" -flow-raw "${SCRATCH}/junk" >/dev/null
becomes "damaged datagrams are counted" $((before + 2)) counted "$CORE_IP" malformed
export_flows "$CORE_IP" netflow5 "[$(flow 9901 1234 1)]" -flow-seq 112
arrives "device_id=${core}&port=9901" 1234 "and the next good one is read"

say "15. By the hour"
sleep 1.5
more=0
while read -r query bytes; do
  got="$(total "$query")"
  [ "$got" = "$bytes" ] || { more=$((more + 1)); echo "      ${query}: ${bytes}, now ${got}"; }
done <"${SCRATCH}/arrived"
check "none of $(wc -l <"${SCRATCH}/arrived" | tr -d ' ') figures above has grown since" "$more" 0
# Moved into the past, because an hour is only added up once it is over.
want_all="$(total "")"; want_core="$(total "device_id=${core}")"; want_named="$(total "device_id=${late}&port=443")"
req GET "/flow/breakdown?window=2h&by=application&limit=100"
apps="$(grep -oE '"key":"[0-9]+\|[0-9]+"' "$BODY" | sort | tr '\n' ' ')"
stop_server
for q in "flow_minutes SET time = time" "flow_pairs SET hour = hour" "flow_hour_writes SET hour = hour"; do
  sql "UPDATE ${q} - interval '3 hours'" >/dev/null
done
# The flow of half an hour can have reached into an hour that was over.
sql "DELETE FROM flow_hour_sums" >/dev/null; sql "DELETE FROM flow_hours" >/dev/null
start_server true
becomes "every hour is added up when the server starts" 0 sql \
  "SELECT count(*) FROM flow_hour_writes w LEFT JOIN flow_hour_sums s USING (tenant_id, hour) WHERE s.writes IS DISTINCT FROM w.writes"
long() { req GET "/flow/breakdown?window=24h&$1"; figure total bytes; }
check "the estate comes to the same" "$(long "")" "$want_all"
has '"resolution":"hour"' && ok "read by the hour" || bad "not read by the hour"
check "so does one device" "$(long "device_id=${core}")" "$want_core"
check "and one application" "$(long "device_id=${late}&port=443")" "$want_named"
req GET "/flow/breakdown?window=24h&by=application&limit=100"
check "every application is still there" "$(grep -oE '"key":"[0-9]+\|[0-9]+"' "$BODY" | sort | tr '\n' ' ')" "$apps"
# With the minutes gone, the hours still answer.
sql "DELETE FROM flow_minutes" >/dev/null
check "and without the minutes too" "$(long "")" "$want_all"
export_flows "$EDGE_IP" ipfix "[$(flow 9950 1000 1)]"
sleep 2.5
check "new traffic is added to what is read by the hour" "$(long "")" $((want_all + 1000))

# What this device's records mean was said before the restart.
export_flows "$MEASURED_IP" netflow9 "[$(flow 9951 3000 2)]" -flow-templates none
arrives "device_id=${measured}&port=9951" 3000 "a restart of the server does not make it forget how to read a device"

say "16. What is refused"
for q in "window=soon" "window=10s" "by=colour" "by=in_interface" "port=70000" "proto=x" "src=nonsense" "host=10.0.0.0/99" "if_index=3" \
         "side=up&device_id=1" "from=yesterday" "from=2026-01-02T00:00:00Z&to=2026-01-01T00:00:00Z"; do
  req GET "/flow/breakdown?${q}"
  [ "$CODE" = 400 ] && ok "?${q}" || bad "?${q} — HTTP ${CODE}"
done
req GET "/flow/records?window=48h";    expect "conversations of two days at once" 400
req GET "/flow/interfaces?window=48h"; expect "interfaces of two days at once" 400
req GET "/flow/interfaces?port=443";   expect "a part of the traffic against a counter of all of it" 400
req POST /flow/exporters/decide "{\"source_ip\":\"${CORE_IP}\",\"state\":\"resolved\"}";                     expect "a decision without its device" 400
req POST /flow/exporters/decide "{\"source_ip\":\"${CORE_IP}\",\"state\":\"resolved\",\"device_id\":999999}"; expect "a device that does not exist" 400
req POST /flow/exporters/decide "{\"source_ip\":\"${CORE_IP}\",\"sampling\":-1}";                            expect "a rate below nothing" 400
req POST /flow/exporters/decide "{\"source_ip\":\"${CORE_IP}\"}";                                            expect "a decision about nothing" 400
req POST /flow/exporters/decide "{\"source_ip\":\"nobody\",\"state\":\"ignored\"}";                          expect "no address" 400
req POST /flow/exporters/decide "{\"source_ip\":\"203.0.113.9\",\"state\":\"ignored\"}";                     expect "an address nothing came from" 404

say "17. Who may"
req POST /users "{\"email\":\"${MARK}-viewer@local\",\"display_name\":\"Harness viewer\",\"role\":\"viewer\",\"password\":\"viewer-password-12345\"}"
[ "$CODE" = 201 ] || [ "$CODE" = 200 ] && ok "a viewer account" || bad "could not create a viewer (HTTP ${CODE})"
JAR="${SCRATCH}/viewer"
curl -s -c "$JAR" -o /dev/null -X POST -H 'Content-Type: application/json' \
  --data-binary "{\"email\":\"${MARK}-viewer@local\",\"password\":\"viewer-password-12345\"}" "${BASE}/auth/login"
req GET "/flow/breakdown?window=1h"; expect "a viewer reads traffic" 200
req GET /flow/status;                expect "and what sends it" 200
req POST /flow/exporters/decide "{\"source_ip\":\"${CORE_IP}\",\"state\":\"ignored\"}"; expect "and decides nothing" 403
JAR=/dev/null
for p in status breakdown records interfaces; do req GET "/flow/${p}"; expect "/flow/${p} without signing in" 401; done
JAR="$COOKIES"
check "every decision is in the audit log" "$(sql "SELECT count(*) FROM audit_log WHERE action = 'flow_exporter.decide'")" 5
check "with who made it" "$(sql "SELECT count(*) FROM audit_log WHERE action = 'flow_exporter.decide' AND actor = '${EMAIL}'")" 5
check "with the rate that held until then" "$(sql "SELECT detail->>'previous_sampling' || ' ' || (detail ? 'state')::text
  FROM audit_log WHERE action = 'flow_exporter.decide' AND detail->>'sampling' = '0'")" "50 false"
grep -q "panic" "$LOG" && bad "the server panicked" || ok "the server never panicked"

printf '\n'
if [ "$fail" -eq 0 ]; then
  printf '\033[32m%d passed, 0 failed\033[0m\n' "$pass"
else
  printf '\033[31m%d passed, %d failed\033[0m\n' "$pass" "$fail"
fi
[ "$fail" -eq 0 ]
