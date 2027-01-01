#!/usr/bin/env bash
# Verification of push ingestion -- syslog and SNMP traps -- against live sockets.
#
# Everything in the P1 slice was pulled: the collector decided when to look, so the
# fastest it could notice anything was one poll interval. This is the other half, and
# it inverts two assumptions the pull path could take for granted.
#
# Trust. A poll is a conversation we started, with an address from inventory,
# authenticated with a stored credential. An event is an unsolicited UDP datagram from
# whoever sent it. So this harness tests what the listeners REFUSE as carefully as
# what they accept: a trap with the wrong community, a sender no device claims, a
# sender an operator has told us to ignore, and a flood from one address.
#
# Time. A polled sample is stamped by the collector. An event carries the sender's
# idea of the time, and network equipment is famous for not having one -- RFC 3164
# does not even carry a year. The year-rollback case is tested directly, because
# getting it wrong files a New Year's Eve message eleven months in the future where no
# "last hour" query will ever find it.
#
# Usage:
#   VANTAGE_DATABASE_URL="postgres://user:pass@host:5432/db?sslmode=disable" \
#     PSQL=/path/to/psql scripts/verify-events.sh

set -uo pipefail

# Every run brings a key of its own to a database that may have seen another, and starts
# servers one after the other that must not wait for the last one to be given up.
export VANTAGE_NEW_KEY=true VANTAGE_CLUSTER_HEARTBEAT=500ms VANTAGE_CLUSTER_DEAD_AFTER=2s

BIN="${BIN:-./bin/vantaged.exe}"
[ -x "$BIN" ] || BIN=./bin/vantaged
SIMNET="${SIMNET:-./bin/vantage-simnet.exe}"
[ -x "$SIMNET" ] || SIMNET=./bin/vantage-simnet

PORT="${PORT:-18089}"
# High ports: 514 and 162 are privileged, and a verification run must not need root.
SYSLOG_PORT="${SYSLOG_PORT:-15514}"
SYSLOG_TCP_PORT="${SYSLOG_TCP_PORT:-15515}"
TRAP_PORT="${TRAP_PORT:-15162}"

BASE="http://127.0.0.1:${PORT}/api/v1"
EMAIL="${ADMIN_EMAIL:-verify@local}"
PASSWORD="${ADMIN_PASSWORD:-verify-password-12345}"
SCRATCH="$(mktemp -d)"
COOKIES="${SCRATCH}/cookies"
LOG="${SCRATCH}/server.log"
PSQL="${PSQL:-psql}"

COMMUNITY="harness-community"
MARK="harness-event"

# Timestamps as a correctly configured device would send them: now, in UTC. Hardcoded
# dates would sit months from the run date, so every claim would exceed the clock
# policy's skew bound and be abandoned -- which still stores the event, but means the
# harness never exercises the path where a sender's timestamp is believed.
#
# %e is the space-padded day RFC 3164 specifies ("Jun  5"), which is also the case a
# naive whitespace split gets wrong.
NOW_BSD="$(date -u +'%b %e %H:%M:%S')"
NOW_5424="$(date -u +'%Y-%m-%dT%H:%M:%S.003Z')"

# The three addresses this harness speaks as. All inside 127.0.0.0/8, which is
# loopback in its entirety on both Windows and Linux and binds without privilege.
DEV_IP="127.0.0.31"     # a device in inventory, matched on mgmt_ip
IFACE_IP="127.0.0.32"   # an interface address of that same device
UNKNOWN_IP="127.0.0.33" # claimed by nothing

pass=0; fail=0

if [ -z "${VANTAGE_DATABASE_URL:-}" ]; then
  echo "VANTAGE_DATABASE_URL is not set." >&2; exit 2
fi
if [ ! -x "$BIN" ]; then
  echo "binary not found at $BIN — run: go build -o bin/vantaged ./cmd/vantaged" >&2; exit 2
fi
if [ ! -x "$SIMNET" ]; then
  echo "simnet not found at $SIMNET — run: go build -o bin/vantage-simnet ./cmd/vantage-simnet" >&2; exit 2
fi
if ! command -v "$PSQL" >/dev/null 2>&1; then
  echo "psql not found; set PSQL=/path/to/psql" >&2; exit 2
fi

sql() { "$PSQL" "$VANTAGE_DATABASE_URL" -tAc "$1" 2>/dev/null | tr -d '\r'; }

cleanup() {
  [ -n "${SERVER_PID:-}" ] && kill "$SERVER_PID" 2>/dev/null
  wait "${SERVER_PID:-}" 2>/dev/null
  sql "DELETE FROM events WHERE source_ip IN ('${DEV_IP}','${IFACE_IP}','${UNKNOWN_IP}')" >/dev/null
  sql "DELETE FROM event_sources WHERE source_ip IN ('${DEV_IP}','${IFACE_IP}','${UNKNOWN_IP}')" >/dev/null
  sql "DELETE FROM event_listener_stats WHERE listener IN ('syslog','trap','pipeline')" >/dev/null
  sql "DELETE FROM audit_log WHERE object_kind = 'event_source'" >/dev/null
  sql "DELETE FROM interface_addresses WHERE device_id IN (SELECT id FROM devices WHERE hostname LIKE '${MARK}%')" >/dev/null
  sql "DELETE FROM interfaces WHERE device_id IN (SELECT id FROM devices WHERE hostname LIKE '${MARK}%')" >/dev/null
  sql "DELETE FROM devices WHERE hostname LIKE '${MARK}%'" >/dev/null
  rm -rf "$SCRATCH"
}
trap cleanup EXIT

say()  { printf '\n\033[1m%s\033[0m\n' "$*"; }
ok()   { pass=$((pass+1)); printf '  \033[32m✓\033[0m %s\n' "$*"; }
bad()  { fail=$((fail+1)); printf '  \033[31m✗\033[0m %s\n' "$*"; }

CODE=""
BODY="${SCRATCH}/body"

req() {
  local method="$1" path="$2" data="${3:-}"
  if [ -n "$data" ]; then
    CODE="$(curl -s -b "$COOKIES" -o "$BODY" -w '%{http_code}' -X "$method" \
      -H 'Content-Type: application/json' --data-binary "$data" "${BASE}${path}")"
  else
    CODE="$(curl -s -b "$COOKIES" -o "$BODY" -w '%{http_code}' -X "$method" "${BASE}${path}")"
  fi
}

expect() {
  [ "$CODE" = "$2" ] && ok "$1 (HTTP $CODE)" \
    || bad "$1 — got HTTP $CODE, expected $2: $(head -c 200 "$BODY")"
}

has() { grep -q "$1" "$BODY"; }
num() { grep -oE "\"$1\":-?[0-9]+" "$BODY" | head -1 | cut -d: -f2; }

# send <source-ip> <payload> [count] -- UDP syslog from a chosen source address.
#
# Binding the source is the whole point: source resolution is matched on the datagram's
# address, so a harness that sent everything from 127.0.0.1 would never exercise it.
# This goes through vantage-simnet rather than netcat, because netcat is absent from
# Git Bash and from minimal CI images, and the variants that exist disagree about the
# flag for binding a source -- the one thing these sends need.
send() {
  local src="$1" payload="$2" count="${3:-1}"
  "$SIMNET" -send-syslog "127.0.0.1:${SYSLOG_PORT}" -syslog-source "$src" \
    -syslog-count "$count" -syslog-message "$payload" 2>/dev/null
}

# send_tcp <payload> -- one octet-counted message over TCP.
send_tcp() {
  "$SIMNET" -send-syslog "127.0.0.1:${SYSLOG_TCP_PORT}" -syslog-tcp \
    -syslog-message "$1" 2>/dev/null
}

# stored <where> -- count matching rows, after letting the pipeline flush.
stored() { sql "SELECT count(*) FROM events WHERE $1"; }

# settle -- wait for the pipeline's flush interval to have elapsed at least once.
settle() { sleep 3; }

# ---------------------------------------------------------------------------

say "1. Schema"
if VANTAGE_KEY_FILE="${SCRATCH}/kek.key" "$BIN" -migrate-only >"${SCRATCH}/migrate.log" 2>&1; then
  ok "schema applied"
else
  bad "migrations failed:"; tail -12 "${SCRATCH}/migrate.log" | sed 's/^/      /'; exit 1
fi

# The events table is partitioned by event time, not receive time, so that a
# correlation against a metric sample shares an axis with it. Partitioning at all is
# what makes retention a DROP rather than a DELETE sweep.
part="$(sql "SELECT c.relkind FROM pg_class c WHERE c.relname = 'events'")"
[ "$part" = "p" ] && ok "events is a partitioned table" \
  || bad "events has relkind '${part}', expected 'p' — retention would need a DELETE sweep"

# partattrs is an int2vector, which PostgreSQL indexes from zero -- unlike every
# other array type in the catalogs.
key="$(sql "SELECT a.attname FROM pg_partitioned_table p
  JOIN pg_attribute a ON a.attrelid = p.partrelid AND a.attnum = p.partattrs[0]
  WHERE p.partrelid = 'events'::regclass")"
[ "$key" = "time" ] && ok "events is partitioned on event time, not receive time" \
  || bad "events is partitioned on '${key}'"

# A device whose clock is slow writes into yesterday's partition. On a fresh install
# at 00:30 that partition would not otherwise exist, and a perfectly ordinary late
# message would be rejected by the write.
yesterday="$(date -u -d 'yesterday' +%Y%m%d 2>/dev/null || date -u -v-1d +%Y%m%d)"
[ -n "$(sql "SELECT 1 FROM pg_class WHERE relname = 'events_${yesterday}'")" ] \
  && ok "yesterday's partition exists, so a slow clock does not fail the write" \
  || bad "no partition for yesterday (events_${yesterday}); a late event would be rejected"

for idx in events_tenant_keyset_idx events_device_time_idx \
           events_tenant_severity_time_idx events_unresolved_idx; do
  [ -n "$(sql "SELECT 1 FROM pg_indexes WHERE indexname = '${idx}'")" ] \
    && ok "index ${idx} exists" || bad "index ${idx} is missing"
done

for t in event_sources event_listener_stats; do
  [ -n "$(sql "SELECT 1 FROM information_schema.tables WHERE table_name = '${t}'")" ] \
    && ok "table ${t} exists" || bad "table ${t} is missing"
done

say "2. Fixtures"
tenant="$(sql "SELECT id FROM tenants WHERE slug = 'default'")"
# Wrapped in a CTE so this is a SELECT: psql prints the "INSERT 0 1" command tag
# alongside the returned row, and the captured id would otherwise be "2\nINSERT 0 1",
# which goes on to produce a JSON body a server cannot parse.
dev_id="$(sql "WITH ins AS (
  INSERT INTO devices (tenant_id, hostname, mgmt_ip, platform, vendor, role, status, monitored)
  VALUES (${tenant}, '${MARK}-core-1', '${DEV_IP}', 'cisco_iosxe', 'cisco', 'core', 'up', true)
  RETURNING id) SELECT id FROM ins")"
[ -n "$dev_id" ] && ok "device ${MARK}-core-1 at ${DEV_IP}" || { bad "could not create the device"; exit 1; }

# The case that matters in a real network: `logging source-interface Loopback0` makes
# a router send from an address that is deliberately not its management address.
# Resolving only on mgmt_ip would leave every event from a correctly configured core
# router unattributed.
if_id="$(sql "WITH ins AS (
  INSERT INTO interfaces (device_id, tenant_id, ifindex, name)
  VALUES (${dev_id}, ${tenant}, 7, 'Loopback0')
  RETURNING id) SELECT id FROM ins")"
sql "INSERT INTO interface_addresses (interface_id, device_id, tenant_id, addr)
  VALUES (${if_id}, ${dev_id}, ${tenant}, '${IFACE_IP}')" >/dev/null
[ -n "$(sql "SELECT 1 FROM interface_addresses WHERE addr = '${IFACE_IP}'")" ] \
  && ok "interface address ${IFACE_IP} on Loopback0" || bad "could not create the interface address"

say "3. Server with both listeners"
VANTAGE_LISTEN=":${PORT}" VANTAGE_KEY_FILE="${SCRATCH}/kek.key" \
VANTAGE_BOOTSTRAP_EMAIL="$EMAIL" VANTAGE_BOOTSTRAP_PASSWORD="$PASSWORD" \
VANTAGE_POLLER_ENABLED=false VANTAGE_ALERTING_ENABLED=false \
VANTAGE_DISCOVERY_ENABLED=false \
VANTAGE_SYSLOG_ENABLED=true VANTAGE_SYSLOG_LISTEN="127.0.0.1:${SYSLOG_PORT}" \
VANTAGE_SYSLOG_LISTEN_TCP="127.0.0.1:${SYSLOG_TCP_PORT}" \
VANTAGE_TRAP_ENABLED=true VANTAGE_TRAP_LISTEN="127.0.0.1:${TRAP_PORT}" \
VANTAGE_TRAP_COMMUNITIES="${COMMUNITY}" \
VANTAGE_INGEST_PER_SOURCE_RATE=5 VANTAGE_INGEST_PER_SOURCE_BURST=20 \
  "$BIN" >"$LOG" 2>&1 &
SERVER_PID=$!
for _ in $(seq 1 40); do
  curl -sf "http://127.0.0.1:${PORT}/api/v1/health" >/dev/null 2>&1 && break
  kill -0 "$SERVER_PID" 2>/dev/null || { bad "server exited:"; tail -20 "$LOG" | sed 's/^/      /'; exit 1; }
  sleep 0.25
done
curl -sf "http://127.0.0.1:${PORT}/api/v1/health" >/dev/null 2>&1 \
  && ok "server listening on ${PORT}" || { bad "server never came up"; exit 1; }

grep -q "listening for syslog" "$LOG" && ok "syslog listener started" \
  || bad "the syslog listener did not report itself in the log"
grep -q "listening for SNMP notifications" "$LOG" && ok "trap listener started" \
  || bad "the trap listener did not report itself in the log"

CODE="$(curl -s -c "$COOKIES" -o "$BODY" -w '%{http_code}' -X POST \
  -H 'Content-Type: application/json' \
  --data-binary "{\"email\":\"${EMAIL}\",\"password\":\"${PASSWORD}\"}" "${BASE}/auth/login")"
expect "admin login" 200

say "4. Syslog arrives, parsed and attributed"
send "$DEV_IP" "<189>42: *${NOW_BSD}.123 UTC: %LINK-3-UPDOWN: Interface GigabitEthernet0/1, changed state to down"
settle

n="$(stored "source_ip = '${DEV_IP}'")"
[ "${n:-0}" -ge 1 ] && ok "the Cisco-format message was stored" \
  || { bad "nothing was stored from ${DEV_IP}"; tail -20 "$LOG" | sed 's/^/      /'; }

got="$(sql "SELECT app_name FROM events WHERE source_ip = '${DEV_IP}' ORDER BY time DESC LIMIT 1")"
[ "$got" = "%LINK-3-UPDOWN" ] && ok "the Cisco mnemonic was parsed as the tag" \
  || bad "tag is '${got}', expected %LINK-3-UPDOWN"

got="$(sql "SELECT message FROM events WHERE source_ip = '${DEV_IP}' ORDER BY time DESC LIMIT 1")"
[ "$got" = "Interface GigabitEthernet0/1, changed state to down" ] \
  && ok "the message text survived the header parse" || bad "message is '${got}'"

got="$(sql "SELECT severity_num || '/' || severity FROM events WHERE source_ip = '${DEV_IP}' ORDER BY time DESC LIMIT 1")"
[ "$got" = "5/minor" ] && ok "PRI 189 decoded to severity 5, mapped to minor" \
  || bad "severity is '${got}', expected 5/minor"

got="$(sql "SELECT facility FROM events WHERE source_ip = '${DEV_IP}' ORDER BY time DESC LIMIT 1")"
[ "$got" = "23" ] && ok "PRI 189 decoded to facility 23 (local7)" \
  || bad "facility is '${got}', expected 23"

got="$(sql "SELECT device_id FROM events WHERE source_ip = '${DEV_IP}' ORDER BY time DESC LIMIT 1")"
[ "$got" = "$dev_id" ] && ok "the sender resolved to the device by its management address" \
  || bad "device_id is '${got}', expected ${dev_id}"

say "5. A sender on a non-management address still resolves"
send "$IFACE_IP" "<34>1 ${NOW_5424} ${MARK}-core-1 sshd 1234 ID47 - Failed password for root"
settle

got="$(sql "SELECT device_id FROM events WHERE source_ip = '${IFACE_IP}' ORDER BY time DESC LIMIT 1")"
[ "$got" = "$dev_id" ] \
  && ok "a loopback source address resolved via interface_addresses" \
  || bad "device_id is '${got}' — 'logging source-interface' would leave core routers unattributed"

got="$(sql "SELECT app_name || '|' || proc_id || '|' || msg_id FROM events WHERE source_ip = '${IFACE_IP}' ORDER BY time DESC LIMIT 1")"
[ "$got" = "sshd|1234|ID47" ] && ok "the RFC 5424 header fields were all read" \
  || bad "header is '${got}', expected sshd|1234|ID47"

# A current, well-formed timestamp must be believed: the stored event time is the
# sender's claim, not the receive time, and the skew is seconds rather than months.
skew="$(sql "SELECT abs(clock_skew_sec) < 120 FROM events WHERE source_ip = '${IFACE_IP}' ORDER BY time DESC LIMIT 1")"
[ "$skew" = "t" ] && ok "a current RFC 5424 timestamp was believed, not overridden" \
  || bad "skew is $(sql "SELECT clock_skew_sec FROM events WHERE source_ip = '${IFACE_IP}' ORDER BY time DESC LIMIT 1")s — the sender's timestamp was not used"

differs="$(sql "SELECT time <> received_at FROM events WHERE source_ip = '${IFACE_IP}' ORDER BY time DESC LIMIT 1")"
[ "$differs" = "t" ] \
  && ok "event time and receive time are stored separately" \
  || bad "event time equals receive time exactly, so the sender's claim was discarded"

say "6. An unknown sender is kept, not dropped and not adopted"
send "$UNKNOWN_IP" "<165>${NOW_BSD} mystery-box kernel: something happened"
settle

n="$(stored "source_ip = '${UNKNOWN_IP}'")"
[ "${n:-0}" -ge 1 ] && ok "the event from an unclaimed address was stored" \
  || bad "an unknown sender's event was discarded — that is the evidence a device is logging before it was added"

got="$(sql "SELECT device_id IS NULL FROM events WHERE source_ip = '${UNKNOWN_IP}' ORDER BY time DESC LIMIT 1")"
[ "$got" = "t" ] && ok "it is attributed to no device" || bad "an unknown sender was attributed to a device"

got="$(sql "SELECT count(*) FROM devices WHERE mgmt_ip = '${UNKNOWN_IP}'")"
[ "$got" = "0" ] \
  && ok "no device was invented for it" \
  || bad "a device was created from an unauthenticated datagram — the listener is an inventory writer"

got="$(sql "SELECT state FROM event_sources WHERE source_ip = '${UNKNOWN_IP}'")"
[ "$got" = "unknown" ] && ok "it is queued for review as an unknown source" \
  || bad "event_sources state is '${got}', expected unknown"

got="$(sql "SELECT claimed_hostname FROM event_sources WHERE source_ip = '${UNKNOWN_IP}'")"
[ "$got" = "mystery-box" ] \
  && ok "the name it called itself is kept as the clue to what it is" \
  || bad "claimed_hostname is '${got}', expected mystery-box"

req GET "/events?window=24h&unresolved=true"
expect "the unresolved filter is served" 200
has "\"source_ip\":\"${UNKNOWN_IP}\"" && ok "the unattributed event is listed by the filter" \
  || bad "the unresolved filter did not return it"

req GET "/events/sources?state=unknown"
expect "the review queue is served" 200
has "${UNKNOWN_IP}" && ok "the sender appears in the review queue" || bad "it is not in the review queue"

say "7. The year a yearless timestamp does not carry"
# RFC 3164 has no year, so the parser fills in the receive year. A December message
# read in January would otherwise be filed eleven months ahead, in a partition that
# does not exist, where no "last hour" query would find it. The event time must never
# be meaningfully ahead of the receive time.
# Deliberately a fixed December date rather than "now". Run in January it is last
# year's message arriving this year, which is the rollback case; run in any other
# month it is a date in the future, which must be refused as an event time. Both
# must satisfy the same invariant, which is the one asserted below.
send "$DEV_IP" "<34>Dec 31 23:59:58 ${MARK}-core-1 tag: new year message"
settle

ahead="$(sql "SELECT count(*) FROM events
  WHERE source_ip = '${DEV_IP}' AND time > received_at + interval '10 minutes'")"
[ "${ahead:-1}" = "0" ] \
  && ok "no event is filed ahead of when it was received" \
  || bad "${ahead} event(s) are stamped in the future — the year inference is wrong"

# And the message is findable among the recent ones. In the first two days of January it is where
# it says it is, on the last day of the year before, and otherwise at the moment it arrived. So the
# window is three days, which is more than the two a sender's clock is believed for.
req GET "/events?window=72h&q=new%20year%20message"
expect "the December-dated message is queryable" 200
has "new year message" \
  && ok "it is among the recent ones despite its December date" \
  || bad "a yearless December timestamp hid the message from the recent window"

say "8. SNMP traps"
"$SIMNET" -send-trap "127.0.0.1:${TRAP_PORT}" -trap link-down -trap-ifindex 3 \
  -community "$COMMUNITY" -trap-source "$DEV_IP" >/dev/null 2>&1
settle

got="$(sql "SELECT trap_oid FROM events WHERE kind = 'trap' AND source_ip = '${DEV_IP}' ORDER BY time DESC LIMIT 1")"
[ "$got" = "1.3.6.1.6.3.1.1.5.3" ] && ok "a v2c linkDown trap was received with its OID" \
  || bad "trap_oid is '${got}', expected 1.3.6.1.6.3.1.1.5.3"

got="$(sql "SELECT trap_name FROM events WHERE kind = 'trap' AND trap_oid = '1.3.6.1.6.3.1.1.5.3' ORDER BY time DESC LIMIT 1")"
[ "$got" = "linkDown" ] && ok "the OID resolved to a name" || bad "trap_name is '${got}'"

got="$(sql "SELECT severity_num FROM events WHERE kind='trap' AND trap_oid='1.3.6.1.6.3.1.1.5.3' ORDER BY time DESC LIMIT 1")"
[ "$got" = "3" ] \
  && ok "linkDown carries error severity, not critical — one port down is not an emergency" \
  || bad "linkDown severity is '${got}', expected 3"

got="$(sql "SELECT varbinds->>'1.3.6.1.2.1.2.2.1.2.3' FROM events
  WHERE kind='trap' AND trap_oid='1.3.6.1.6.3.1.1.5.3' ORDER BY time DESC LIMIT 1")"
[ "$got" = "GigabitEthernet0/3" ] && ok "the trap's varbinds were stored and rendered" \
  || bad "ifDescr varbind is '${got}', expected GigabitEthernet0/3"

got="$(sql "SELECT varbinds->>'sys_uptime_sec' FROM events
  WHERE kind='trap' AND trap_oid='1.3.6.1.6.3.1.1.5.3' ORDER BY time DESC LIMIT 1")"
[ "$got" = "1234" ] \
  && ok "sysUpTime was lifted out of the varbinds (123456 ticks = 1234s)" \
  || bad "sys_uptime_sec is '${got}', expected 1234"

# An unknown OID must keep its numeric form. A wrong name is worse than a number: a
# number prompts a lookup and a wrong name prompts a wrong conclusion.
"$SIMNET" -send-trap "127.0.0.1:${TRAP_PORT}" -trap enterprise \
  -community "$COMMUNITY" -trap-source "$DEV_IP" >/dev/null 2>&1
settle
got="$(sql "SELECT trap_oid || '|' || trap_name FROM events
  WHERE kind='trap' AND trap_oid LIKE '1.3.6.1.4.1.99999%' ORDER BY time DESC LIMIT 1")"
[ "$got" = "1.3.6.1.4.1.99999.1.2.3|" ] \
  && ok "an unknown trap OID stays numeric rather than being guessed at" \
  || bad "unknown trap rendered as '${got}'"

say "9. A v1 trap is translated to the v2c shape (RFC 3584)"
# v1 and v2c are different protocols wearing the same name. If the translation is
# wrong, half the estate's traps arrive as a different kind of event from the other
# half, and every rule and query has to know about both.
before="$(sql "SELECT count(*) FROM events WHERE kind='trap' AND trap_oid='1.3.6.1.6.3.1.1.5.3'")"
"$SIMNET" -send-trap "127.0.0.1:${TRAP_PORT}" -trap v1-link-down -trap-ifindex 3 \
  -community "$COMMUNITY" -trap-source "$DEV_IP" >/dev/null 2>&1
settle
after="$(sql "SELECT count(*) FROM events WHERE kind='trap' AND trap_oid='1.3.6.1.6.3.1.1.5.3'")"
[ "${after:-0}" -gt "${before:-0}" ] \
  && ok "a v1 generic trap 2 became OID ...5.3, identical to the v2c form" \
  || bad "the v1 linkDown was not translated (before=${before} after=${after})"

"$SIMNET" -send-trap "127.0.0.1:${TRAP_PORT}" -trap v1-enterprise \
  -community "$COMMUNITY" -trap-source "$DEV_IP" >/dev/null 2>&1
settle
got="$(sql "SELECT trap_oid FROM events WHERE kind='trap' AND trap_oid LIKE '1.3.6.1.4.1.9.0.%' ORDER BY time DESC LIMIT 1")"
[ "$got" = "1.3.6.1.4.1.9.0.42" ] \
  && ok "a v1 enterprise-specific trap became enterprise.0.specific" \
  || bad "v1 enterprise translation gave '${got}', expected 1.3.6.1.4.1.9.0.42"

say "10. What the listeners refuse"
# gosnmp's TrapListener does not check the community. If this package does not, nobody
# does, and anyone who can reach the port can manufacture a linkDown for the core.
before="$(sql "SELECT count(*) FROM events WHERE kind='trap'")"
"$SIMNET" -send-trap "127.0.0.1:${TRAP_PORT}" -trap cold-start \
  -community "wrong-community" -trap-source "$DEV_IP" >/dev/null 2>&1
settle
after="$(sql "SELECT count(*) FROM events WHERE kind='trap'")"
[ "${after:-0}" = "${before:-0}" ] \
  && ok "a trap with an unaccepted community was refused" \
  || bad "a trap with the wrong community was stored — the listener is an open writer"

grep -q "unaccepted community" "$LOG" \
  && ok "the refusal was logged" || bad "the refusal left no trace in the log"

# The community is a credential. A log line containing a failed one contains a working
# one as soon as somebody fat-fingers a character.
grep -q "wrong-community" "$LOG" \
  && bad "the rejected community string was written to the log" \
  || ok "the rejected community itself was not logged"

say "11. One noisy sender loses only its own events"
# A switch in a reboot loop, or one left in debug, can emit tens of thousands of
# messages a second. Without a per-sender budget it fills the queue and the events it
# crowds out are everybody else's.
before_unknown="$(stored "source_ip = '${UNKNOWN_IP}'")"
# Sixty datagrams from one process in a tight loop. Sending them as sixty separate
# process spawns would spread them over several seconds, which the sustained rate
# would absorb -- so the test would pass without the burst limit existing.
send "$UNKNOWN_IP" "<165>${NOW_BSD} mystery-box kernel: flood" 60
settle; settle

after_unknown="$(stored "source_ip = '${UNKNOWN_IP}'")"
admitted=$(( after_unknown - before_unknown ))
# Burst is 20 and the sustained rate 5/s, so a 60-message burst must not all land.
if [ "$admitted" -lt 60 ] && [ "$admitted" -gt 0 ]; then
  ok "the flood was clipped: ${admitted} of 60 admitted"
else
  bad "admitted ${admitted} of 60 — the per-sender budget is not being applied"
fi

dropped="$(sql "SELECT dropped_count FROM event_sources WHERE source_ip = '${UNKNOWN_IP}'")"
[ "${dropped:-0}" -gt 0 ] \
  && ok "the refusals were counted against the sender (${dropped})" \
  || bad "dropped_count is '${dropped}' — a silent drop is invisible forever"

# The other sender must be unaffected: that is the entire point of a per-sender budget.
before_dev="$(stored "source_ip = '${DEV_IP}'")"
send "$DEV_IP" "<34>${NOW_BSD} ${MARK}-core-1 tag: still listening"
settle
after_dev="$(stored "source_ip = '${DEV_IP}'")"
[ "${after_dev:-0}" -gt "${before_dev:-0}" ] \
  && ok "a quiet sender was unaffected by the noisy one's flood" \
  || bad "the flood from one address cost another address its events"

say "12. Adopting and ignoring a sender"
req POST "/events/sources/decide" \
  "{\"source_ip\":\"${UNKNOWN_IP}\",\"state\":\"ignored\"}"
expect "ignoring a sender is accepted" 200

got="$(sql "SELECT state FROM event_sources WHERE source_ip = '${UNKNOWN_IP}'")"
[ "$got" = "ignored" ] && ok "the decision was stored" || bad "state is '${got}', expected ignored"

# The resolve cache has a short negative TTL precisely so a decision takes effect
# promptly; wait past it before testing.
sleep 31
before="$(stored "source_ip = '${UNKNOWN_IP}'")"
send "$UNKNOWN_IP" "<165>${NOW_BSD} mystery-box kernel: after being ignored"
settle
after="$(stored "source_ip = '${UNKNOWN_IP}'")"
[ "${after:-0}" = "${before:-0}" ] \
  && ok "events from an ignored sender are no longer stored" \
  || bad "an ignored sender's events are still being stored"

# And the refusal is still counted, so "we are discarding everything X sends" stays
# answerable rather than looking like "X went quiet".
d2="$(sql "SELECT dropped_count FROM event_sources WHERE source_ip = '${UNKNOWN_IP}'")"
[ "${d2:-0}" -gt "${dropped:-0}" ] \
  && ok "the ignored sender's refusals keep accruing" \
  || bad "ignoring a sender made it indistinguishable from one that went silent"

req POST "/events/sources/decide" \
  "{\"source_ip\":\"${UNKNOWN_IP}\",\"state\":\"resolved\",\"device_id\":${dev_id}}"
expect "adopting a sender onto a device is accepted" 200
got="$(sql "SELECT device_id FROM event_sources WHERE source_ip = '${UNKNOWN_IP}'")"
[ "$got" = "$dev_id" ] && ok "the sender now points at the device" || bad "device_id is '${got}'"

req POST "/events/sources/decide" \
  "{\"source_ip\":\"${UNKNOWN_IP}\",\"state\":\"resolved\",\"device_id\":999999}"
expect "adopting onto a device that does not exist is refused" 400

req POST "/events/sources/decide" "{\"source_ip\":\"not-an-ip\",\"state\":\"ignored\"}"
expect "a malformed address is refused" 400

req POST "/events/sources/decide" "{\"source_ip\":\"${UNKNOWN_IP}\",\"state\":\"nonsense\"}"
expect "an unknown state is refused" 400

req POST "/events/sources/decide" \
  "{\"source_ip\":\"${UNKNOWN_IP}\",\"state\":\"resolved\"}"
expect "adopting with no device_id at all is refused" 400

say "13. The decision is on the trail"
# Ignoring a sender stops the product storing what it says. That is suppression by
# another name, and anything that can hide a fault must leave a mark naming who did it.
n="$(sql "SELECT count(*) FROM audit_log
  WHERE action = 'event_source.decide' AND object_id = '${UNKNOWN_IP}'")"
[ "${n:-0}" -ge 2 ] && ok "both decisions were audited (${n} rows)" \
  || bad "the trail has ${n} rows for this sender, expected at least 2"

actor="$(sql "SELECT actor FROM audit_log WHERE action = 'event_source.decide' ORDER BY at DESC LIMIT 1")"
[ "$actor" = "$EMAIL" ] && ok "the trail names who decided" || bad "actor is '${actor}'"

say "14. Syslog over TCP"
# RFC 6587 octet counting, which is the only framing that can carry a message
# containing a newline.
send_tcp "<34>${NOW_BSD} ${MARK}-core-1 tag: tcp framed message"
settle
req GET "/events?window=1h&q=tcp%20framed%20message"
expect "the TCP listener's message is queryable" 200
has "tcp framed message" && ok "an octet-counted TCP message was received and stored" \
  || bad "the TCP listener did not store an octet-counted message"

say "15. Listener health"
req GET "/events/health"
expect "the health endpoint is served" 200
has '"enabled":true' && ok "it reports ingestion as enabled" || bad "enabled is not true"

recv="$(sql "SELECT received FROM event_listener_stats WHERE listener = 'syslog'")"
[ "${recv:-0}" -gt 0 ] && ok "the syslog listener's received count was persisted (${recv})" \
  || bad "received is '${recv}' — a UDP listener's activity is otherwise invisible"

unauth="$(sql "SELECT unauthorised FROM event_listener_stats WHERE listener = 'trap'")"
[ "${unauth:-0}" -gt 0 ] \
  && ok "the refused trap was counted as unauthorised (${unauth})" \
  || bad "unauthorised is '${unauth}' — the refusal left no durable trace"

limited="$(sql "SELECT sum(rate_limited) FROM event_listener_stats")"
[ "${limited:-0}" -gt 0 ] && ok "the rate-limited events were counted (${limited})" \
  || bad "rate_limited is '${limited}'"

say "16. Query surface"
req GET "/events?window=24h&min_severity=error"
expect "a severity keyword is accepted" 200
# The syslog scale is inverted: "error and worse" is severity_num <= 3. Getting this
# backwards would return debug messages to someone asking for errors, which is wrong
# in half the products that offer the filter.
worse="$(sql "SELECT count(*) FROM events WHERE tenant_id = ${tenant} AND severity_num > 3
  AND time > now() - interval '24 hours'")"
if [ "${worse:-0}" -gt 0 ]; then
  n="$(num total)"
  strict="$(sql "SELECT count(*) FROM events WHERE tenant_id = ${tenant} AND severity_num <= 3
    AND time > now() - interval '24 hours'")"
  [ "${n:-0}" = "${strict:-0}" ] \
    && ok "'error and worse' means severity_num <= 3, not >= 3 (${n} of $(( n + worse )))" \
    || bad "severity filter returned ${n}, expected ${strict} — the inverted scale is backwards"
else
  bad "fixture problem: no events milder than error exist, so the filter proves nothing"
fi

req GET "/events?window=24h&min_severity=nonsense"
expect "a nonsense severity is refused" 400

req GET "/events?window=24h&source_ip=not-an-ip"
expect "a malformed source_ip is refused" 400

req GET "/events?window=24h&kind=trap"
expect "the kind filter is served" 200
has '"kind":"trap"' && ok "it returns traps" || bad "no traps returned"
has '"kind":"syslog"' && bad "the trap filter also returned syslog" \
  || ok "it returns only traps"

req GET "/events/histogram?window=24h"
expect "the histogram is served" 200
has '"by_severity"' \
  && ok "buckets carry a severity breakdown, so one critical is not hidden by a thousand info" \
  || bad "the histogram has no severity breakdown"

say "17. Authorisation"
VIEWER="${SCRATCH}/viewer"
req POST "/users" \
  "{\"email\":\"${MARK}-viewer@local\",\"display_name\":\"Harness viewer\",\"role\":\"viewer\",\"password\":\"viewer-password-12345\"}"
if [ "$CODE" = "201" ] || [ "$CODE" = "200" ]; then
  ok "created a viewer account"
  curl -s -c "$VIEWER" -o /dev/null -X POST -H 'Content-Type: application/json' \
    --data-binary "{\"email\":\"${MARK}-viewer@local\",\"password\":\"viewer-password-12345\"}" \
    "${BASE}/auth/login" >/dev/null

  CODE="$(curl -s -b "$VIEWER" -o "$BODY" -w '%{http_code}' "${BASE}/events?window=1h")"
  expect "a viewer may read events" 200

  CODE="$(curl -s -b "$VIEWER" -o "$BODY" -w '%{http_code}' -X POST \
    -H 'Content-Type: application/json' \
    --data-binary "{\"source_ip\":\"${UNKNOWN_IP}\",\"state\":\"ignored\"}" \
    "${BASE}/events/sources/decide")"
  expect "a viewer may not decide about a sender" 403

  sql "DELETE FROM users WHERE email = '${MARK}-viewer@local'" >/dev/null
else
  bad "could not create a viewer account (HTTP ${CODE})"
fi

CODE="$(curl -s -o "$BODY" -w '%{http_code}' "${BASE}/events?window=1h")"
expect "an unauthenticated read is refused" 401

printf '\n'
if [ "$fail" -eq 0 ]; then
  printf '\033[32m%d passed, 0 failed\033[0m\n' "$pass"
else
  printf '\033[31m%d passed, %d failed\033[0m\n' "$pass" "$fail"
fi
[ "$fail" -eq 0 ]
