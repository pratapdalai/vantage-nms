#!/usr/bin/env bash
# Verification of event rules: turning received syslog and traps into alerts.
#
# The ingestion slice proved events arrive, are attributed and are queryable. Nothing
# in it could page anybody. This is the half that can, and it is the half where being
# wrong is expensive in both directions: a rule that does not fire is a fault nobody
# hears about, and a rule that fires too readily is the alert fatigue this product's
# entire argument is against.
#
# Three things separate an event rule from the threshold rules the P1 slice verified,
# and this harness is organised around them.
#
# A count, not a level. There is no "current value" of a trap. The condition is
# occurrences inside a window, so the first thing proved here is that a rule written
# for three transitions does not fire on the second -- and that the third produces ONE
# alert rather than three.
#
# An ending that has to be chosen. Nothing arrives to say a linkDown has stopped being
# true; the absence of a trap is not a linkUp. Each of the three clearing modes is
# tested for what it actually promises: the window closes on silence, the match closes
# on evidence, and the manual one closes only when a person says so.
#
# An identity that may not exist. A trap names an ifIndex. The port it names may be one
# this product has never collected, and the honest answer is an alert against the
# device that records which index it was -- not a dropped event, and not an alert
# attached to whichever interface was nearest.
#
# Usage:
#   VANTAGE_DATABASE_URL="postgres://user:pass@host:5432/db?sslmode=disable" \
#     PSQL=/path/to/psql scripts/verify-event-rules.sh

set -uo pipefail

# Every run brings a key of its own to a database that may have seen another, and starts
# servers one after the other that must not wait for the last one to be given up.
export VANTAGE_NEW_KEY=true VANTAGE_CLUSTER_HEARTBEAT=500ms VANTAGE_CLUSTER_DEAD_AFTER=2s

BIN="${BIN:-./bin/vantaged.exe}"
[ -x "$BIN" ] || BIN=./bin/vantaged
SIMNET="${SIMNET:-./bin/vantage-simnet.exe}"
[ -x "$SIMNET" ] || SIMNET=./bin/vantage-simnet

PORT="${PORT:-18091}"
SYSLOG_PORT="${SYSLOG_PORT:-15714}"
TRAP_PORT="${TRAP_PORT:-15762}"

BASE="http://127.0.0.1:${PORT}/api/v1"
EMAIL="${ADMIN_EMAIL:-verify@local}"
PASSWORD="${ADMIN_PASSWORD:-verify-password-12345}"
SCRATCH="$(mktemp -d)"
COOKIES="${SCRATCH}/cookies"
VIEWER_COOKIES="${SCRATCH}/viewer-cookies"
LOG="${SCRATCH}/server.log"
PSQL="${PSQL:-psql}"

COMMUNITY="harness-community"
MARK="harness-evrule"

# A two-second cycle, so a test does not spend a poll interval waiting to find out
# whether a rule fired. The product's default is much longer; nothing here depends on
# the number except how long the harness takes.
CYCLE=2

CORE_IP="127.0.0.41"
ACCESS_IP="127.0.0.42"
UNKNOWN_IP="127.0.0.43"

# Recomputed at each send, never once at the top. An event rule counts by EVENT time,
# not receive time, so a timestamp captured when the script started would be minutes
# stale by the later sections and would land outside a one-minute window -- a harness
# bug that looks exactly like a rule which does not fire. (It is also a real property
# worth knowing: a device whose clock lags by more than the window cannot satisfy a
# rule with a short one.)
#
# %e is the space-padded day RFC 3164 specifies, which is also the case a naive
# whitespace split gets wrong.
bsd_now() { date -u +'%b %e %H:%M:%S'; }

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
sqle() { "$PSQL" "$VANTAGE_DATABASE_URL" -tAc "$1" 2>&1 | tr -d '\r'; }

cleanup() {
  [ -n "${SERVER_PID:-}" ] && kill "$SERVER_PID" 2>/dev/null
  wait "${SERVER_PID:-}" 2>/dev/null
  # Alerts and interfaces cascade from devices; the rest is named.
  sql "DELETE FROM alert_rules WHERE name LIKE '${MARK}%'" >/dev/null
  sql "DELETE FROM events WHERE source_ip IN ('${CORE_IP}','${ACCESS_IP}','${UNKNOWN_IP}')" >/dev/null
  sql "DELETE FROM event_sources WHERE source_ip IN ('${CORE_IP}','${ACCESS_IP}','${UNKNOWN_IP}')" >/dev/null
  sql "DELETE FROM event_listener_stats WHERE listener IN ('syslog','trap','pipeline')" >/dev/null
  sql "DELETE FROM maintenance_windows WHERE name LIKE '${MARK}%'" >/dev/null
  sql "DELETE FROM audit_log WHERE object_kind IN ('alert','alert_rule')
       AND at > now() - interval '1 hour'" >/dev/null
  sql "DELETE FROM users WHERE email = '${MARK}-viewer@local'" >/dev/null
  sql "DELETE FROM devices WHERE hostname LIKE '${MARK}%'" >/dev/null
  # Put the estate's own rules back exactly as they were found.
  if [ -s "${SCRATCH}/was-enabled" ]; then
    sql "UPDATE alert_rules SET enabled = true WHERE id IN ($(tr '\n' ',' < "${SCRATCH}/was-enabled" | sed 's/,$//'))" >/dev/null
  fi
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

has() { grep -q "$1" "$BODY"; }
num() { grep -oE "\"$1\":-?[0-9]+" "$BODY" | head -1 | cut -d: -f2; }

# refuse <description> <body> -- the API must reject this draft rule with a 400.
#
# Used heavily. Half of what an editor is for is refusing a rule that cannot work,
# because the alternative is a rule that looks enabled and has never fired.
refuse() {
  req POST /alert-rules "$2"
  if [ "$CODE" = "400" ]; then
    ok "refuses $1"
  else
    bad "accepted $1 — HTTP $CODE: $(head -c 200 "$BODY")"
    # Do not leave a rule behind that the rest of the harness would then evaluate.
    sql "DELETE FROM alert_rules WHERE name LIKE '${MARK}%'" >/dev/null
  fi
}

# mkrule <json> -- create a rule, leaving its id in RULE_ID.
#
# It sets a global rather than echoing the id, because a function whose output is
# captured with $(...) runs in a subshell: a failure reported from inside one neither
# increments the counter nor reaches the terminal, and its diagnostic text lands in the
# variable that was supposed to hold the id -- which then looks non-empty and reads as
# success. This harness lost a whole run to exactly that.
RULE_ID=""
mkrule() {
  RULE_ID=""
  req POST /alert-rules "$1"
  if [ "$CODE" != "200" ]; then
    bad "could not create a rule: HTTP $CODE $(head -c 250 "$BODY")"
    return 1
  fi
  RULE_ID="$(grep -oE '"id":[0-9]+' "$BODY" | head -1 | cut -d: -f2)"
}

# trap_from <source-ip> <kind> <ifindex> [count]
trap_from() {
  "$SIMNET" -send-trap "127.0.0.1:${TRAP_PORT}" -trap "$2" -community "$COMMUNITY" \
    -trap-source "$1" -trap-ifindex "$3" -trap-count "${4:-1}" 2>/dev/null
}

# log_from <source-ip> <payload> [count]
log_from() {
  "$SIMNET" -send-syslog "127.0.0.1:${SYSLOG_PORT}" -syslog-source "$1" \
    -syslog-count "${3:-1}" -syslog-message "$2" 2>/dev/null
}

# cycles <n> -- wait for n alerting cycles plus the ingest flush ahead of them.
cycles() { sleep $(( ${1:-1} * CYCLE + 3 )); }

# clear_events -- forget everything the harness has sent so far.
#
# Called at every section boundary. Without it a later section's rule, written over the
# same trap OID, inherits the previous section's events: its window still holds them,
# so it fires before the section has sent anything and every count in it is one too
# high. Two sections were wrong that way before this existed.
clear_events() {
  sql "DELETE FROM events WHERE source_ip IN ('${CORE_IP}','${ACCESS_IP}','${UNKNOWN_IP}')" >/dev/null
}

# alerts_for <rule-id> [state] -- how many alerts that rule holds.
alerts_for() {
  local state="${2:-}"
  if [ -n "$state" ]; then
    sql "SELECT count(*) FROM alerts WHERE rule_id = $1 AND state = '${state}'"
  else
    sql "SELECT count(*) FROM alerts WHERE rule_id = $1 AND state <> 'resolved'"
  fi
}

# ---------------------------------------------------------------------------

say "1. Schema, and the invariants it refuses to break"

if VANTAGE_KEY_FILE="${SCRATCH}/kek.key" "$BIN" -migrate-only >"${SCRATCH}/migrate.log" 2>&1; then
  ok "schema applied"
else
  bad "migrations failed:"; tail -12 "${SCRATCH}/migrate.log" | sed 's/^/      /'; exit 1
fi

for col in kind event_match clear_match window_sec clear_mode; do
  [ -n "$(sql "SELECT 1 FROM information_schema.columns
    WHERE table_name='alert_rules' AND column_name='${col}'")" ] \
    && ok "alert_rules.${col} exists" || bad "alert_rules.${col} is missing"
done

# Every rule that existed before this migration must still mean what it meant. A
# default that silently reclassified them would make the engine evaluate a threshold
# rule as an event rule and match nothing.
unlabelled="$(sql "SELECT count(*) FROM alert_rules WHERE kind NOT IN ('metric','event')")"
[ "${unlabelled:-1}" = "0" ] && ok "every existing rule carries a kind" \
  || bad "${unlabelled} rules have no usable kind"

tenant="$(sql "SELECT id FROM tenants WHERE slug = 'default'")"

# The invariants are in the database, not only in Go. A rule is a standing instruction
# to interrupt somebody: a malformed one should be impossible to store, not merely
# impossible to create through the UI that happens to validate today.
badrow() {
  local what="$1" cols="$2" vals="$3"
  local out
  out="$(sqle "INSERT INTO alert_rules (tenant_id, name, enabled, target_kind, metric,
    comparison, threshold, severity, ${cols})
    VALUES (${tenant}, '${MARK}-illegal', false, 'device', 'event.count', 'gte', 1,
    'warning', ${vals})")"
  if printf '%s' "$out" | grep -qi 'violates check constraint'; then
    ok "the database refuses ${what}"
  else
    bad "the database stored ${what}: ${out}"
    sql "DELETE FROM alert_rules WHERE name = '${MARK}-illegal'" >/dev/null
  fi
}

badrow "an event rule with an empty match" \
  "kind, event_match, window_sec, clear_mode" "'event', '{}'::jsonb, 300, 'window'"
badrow "an event rule with a window shorter than one cycle" \
  "kind, event_match, window_sec, clear_mode" "'event', '{\"pattern\":\"x\"}'::jsonb, 30, 'window'"
badrow "an event rule with a window longer than a day" \
  "kind, event_match, window_sec, clear_mode" "'event', '{\"pattern\":\"x\"}'::jsonb, 90000, 'window'"
badrow "an event rule with an invented clearing mode" \
  "kind, event_match, window_sec, clear_mode" "'event', '{\"pattern\":\"x\"}'::jsonb, 300, 'eventually'"
badrow "clearing on a match with nothing to match" \
  "kind, event_match, window_sec, clear_mode" "'event', '{\"pattern\":\"x\"}'::jsonb, 300, 'match'"
badrow "an event rule carrying a hold-down as well as a window" \
  "kind, event_match, window_sec, clear_mode, for_duration_sec" \
  "'event', '{\"pattern\":\"x\"}'::jsonb, 300, 'window', 60"
badrow "a metric rule carrying an event window" \
  "kind, window_sec, clear_mode" "'metric', 300, ''"

say "2. The shipped starter rules"

# Five of them, enabled, costing nothing until a listener is turned on. They are the
# rules an operator would otherwise write by hand on the first afternoon, and shipping
# them wrong would be worse than shipping none.
n_seed="$(sql "SELECT count(*) FROM alert_rules WHERE tenant_id=${tenant} AND kind='event'")"
[ "${n_seed:-0}" -ge 6 ] && ok "six event rules ship enabled (${n_seed})" \
  || bad "only ${n_seed} event rules shipped"

for want in 'Interface flapping (trap)' 'Interface down (trap)' 'BGP adjacency lost' \
            'Configuration written (IOS)' 'Configuration committed (Junos)' \
            'Device reported a restart'; do
  [ -n "$(sql "SELECT 1 FROM alert_rules WHERE tenant_id=${tenant} AND name = \$\$${want}\$\$")" ] \
    && ok "ships \"${want}\"" || bad "the starter rule \"${want}\" is missing"
done

# Each clearing mode is represented, because the three exist for three different
# shapes of fault and shipping only one would be shipping the wrong answer twice.
for mode in window match manual; do
  [ -n "$(sql "SELECT 1 FROM alert_rules WHERE tenant_id=${tenant} AND kind='event'
    AND clear_mode='${mode}'")" ] \
    && ok "a starter rule demonstrates '${mode}' clearing" \
    || bad "no starter rule clears on '${mode}'"
done

# No shipped rule may look for a Cisco mnemonic in the message text. The mnemonic is
# the syslog tag -- the parser puts it in app_name and the message begins after it --
# so such a rule cannot fire on any IOS device in existence. One shipped like that.
mnem="$(sql "SELECT count(*) FROM alert_rules WHERE tenant_id=${tenant} AND kind='event'
  AND event_match->>'pattern' ~ '%[A-Z][A-Z0-9_]*-[0-7]-[A-Z]'")"
[ "${mnem:-1}" = "0" ] \
  && ok "no starter rule hunts for a mnemonic in the message body" \
  || bad "${mnem} starter rules match a mnemonic in the message, where it never appears"

# The paired rule has to name the event that closes it, or it is a rule that never
# closes while claiming it does.
pair="$(sql "SELECT clear_match->>'trap_oids' FROM alert_rules
  WHERE tenant_id=${tenant} AND name = 'Interface down (trap)'")"
printf '%s' "$pair" | grep -q '1.3.6.1.6.3.1.1.5.4' \
  && ok "\"Interface down\" closes on linkUp, by OID" \
  || bad "\"Interface down\" has no clearing OID: ${pair}"

# Now silence the estate's own rules for the run. Everything after this point is about
# rules this harness created, and a starter rule firing alongside them would make the
# alert counts untestable.
sql "SELECT id FROM alert_rules WHERE enabled" > "${SCRATCH}/was-enabled"
sql "UPDATE alert_rules SET enabled = false WHERE enabled" >/dev/null
[ "$(sql "SELECT count(*) FROM alert_rules WHERE enabled")" = "0" ] \
  && ok "the estate's own rules are parked for the run" || bad "could not park the shipped rules"

say "3. Fixtures"

core_id="$(sql "WITH ins AS (
  INSERT INTO devices (tenant_id, hostname, mgmt_ip, platform, vendor, role, status, monitored)
  VALUES (${tenant}, '${MARK}-core-1', '${CORE_IP}', 'cisco_iosxe', 'cisco', 'core', 'up', true)
  RETURNING id) SELECT id FROM ins")"
access_id="$(sql "WITH ins AS (
  INSERT INTO devices (tenant_id, hostname, mgmt_ip, platform, vendor, role, status, monitored)
  VALUES (${tenant}, '${MARK}-access-1', '${ACCESS_IP}', 'cisco_iosxe', 'cisco', 'access', 'up', true)
  RETURNING id) SELECT id FROM ins")"
[ -n "$core_id" ] && [ -n "$access_id" ] && ok "two devices in inventory" \
  || { bad "could not create the devices"; exit 1; }

# Three ports, in the three states that lead to three different answers.
#
# ifIndex 3 is fully polled and up. ifIndex 4 has been discovered but never polled, so
# its admin status is unknown -- the case that used to be silently skipped, which was
# worse than a port the product had never heard of. ifIndex 5 is administratively shut,
# which is a decision somebody made and must not be alerted back to them.
if3="$(sql "WITH ins AS (
  INSERT INTO interfaces (device_id, tenant_id, ifindex, name, monitored,
                          admin_status, oper_status)
  VALUES (${core_id}, ${tenant}, 3, 'GigabitEthernet0/3', true, 'up', 'up')
  RETURNING id) SELECT id FROM ins")"
if4="$(sql "WITH ins AS (
  INSERT INTO interfaces (device_id, tenant_id, ifindex, name, monitored)
  VALUES (${core_id}, ${tenant}, 4, 'GigabitEthernet0/4', true)
  RETURNING id) SELECT id FROM ins")"
if5="$(sql "WITH ins AS (
  INSERT INTO interfaces (device_id, tenant_id, ifindex, name, monitored,
                          admin_status, oper_status)
  VALUES (${core_id}, ${tenant}, 5, 'GigabitEthernet0/5', true, 'down', 'down')
  RETURNING id) SELECT id FROM ins")"
[ -n "$if3" ] && [ -n "$if4" ] && [ -n "$if5" ] \
  && ok "three interfaces on the core: polled-up, discovered-but-unpolled, admin-shut" \
  || bad "could not create the interfaces"

say "4. Server, with listeners and alerting both running"

VANTAGE_LISTEN=":${PORT}" VANTAGE_KEY_FILE="${SCRATCH}/kek.key" \
VANTAGE_BOOTSTRAP_EMAIL="$EMAIL" VANTAGE_BOOTSTRAP_PASSWORD="$PASSWORD" \
VANTAGE_POLLER_ENABLED=false VANTAGE_DISCOVERY_ENABLED=false \
VANTAGE_ALERTING_ENABLED=true VANTAGE_ALERTING_INTERVAL="${CYCLE}s" \
VANTAGE_COLLECTOR_SCOPE=false \
VANTAGE_SYSLOG_ENABLED=true VANTAGE_SYSLOG_LISTEN="127.0.0.1:${SYSLOG_PORT}" \
VANTAGE_TRAP_ENABLED=true VANTAGE_TRAP_LISTEN="127.0.0.1:${TRAP_PORT}" \
VANTAGE_TRAP_COMMUNITIES="${COMMUNITY}" \
VANTAGE_INGEST_PER_SOURCE_RATE=200 VANTAGE_INGEST_PER_SOURCE_BURST=500 \
  "$BIN" >"$LOG" 2>&1 &
SERVER_PID=$!
for _ in $(seq 1 40); do
  curl -sf "http://127.0.0.1:${PORT}/api/v1/health" >/dev/null 2>&1 && break
  kill -0 "$SERVER_PID" 2>/dev/null || { bad "server exited:"; tail -20 "$LOG" | sed 's/^/      /'; exit 1; }
  sleep 0.25
done
curl -sf "http://127.0.0.1:${PORT}/api/v1/health" >/dev/null 2>&1 \
  && ok "server listening on ${PORT}" || { bad "server never came up"; exit 1; }

CODE="$(curl -s -c "$COOKIES" -o "$BODY" -w '%{http_code}' -X POST \
  -H 'Content-Type: application/json' \
  --data-binary "{\"email\":\"${EMAIL}\",\"password\":\"${PASSWORD}\"}" "${BASE}/auth/login")"
expect "admin login" 200

say "5. What the editor refuses"

# A rule that matches every event received. It would fire on the next datagram, for
# every device that has ever sent one, and then stay firing for ever.
refuse "an event rule with no match at all" '{
  "name":"'"${MARK}"'-nomatch","kind":"event","target_kind":"device",
  "severity":"warning","occurrences":1,"window_sec":300,"clear_mode":"window"}'

refuse "a match that names only the transport" '{
  "name":"'"${MARK}"'-anytrap","kind":"event","target_kind":"device",
  "severity":"warning","occurrences":1,"window_sec":300,"clear_mode":"window",
  "match":{"kinds":["trap"]}}'

refuse "clearing on a match with nothing to clear on" '{
  "name":"'"${MARK}"'-noclear","kind":"event","target_kind":"device",
  "severity":"warning","occurrences":1,"window_sec":300,"clear_mode":"match",
  "match":{"trap_oids":["1.3.6.1.6.3.1.1.5.3"]}}'

# Occurrences-within-a-window already is a hold-down. Two on one rule is a rule whose
# timing nobody can predict.
refuse "a hold-down on top of a window" '{
  "name":"'"${MARK}"'-holddown","kind":"event","target_kind":"device",
  "severity":"warning","occurrences":1,"window_sec":300,"clear_mode":"window",
  "for_duration_sec":60,"match":{"trap_oids":["1.3.6.1.6.3.1.1.5.3"]}}'

# "Fewer than N events in the window" is a dead-man's switch: a different feature, with
# a different failure mode, which fires for every healthy device the moment a listener
# stops. Refused rather than half-implemented.
refuse "a comparison other than gte" '{
  "name":"'"${MARK}"'-lt","kind":"event","target_kind":"device","comparison":"lt",
  "severity":"warning","occurrences":1,"window_sec":300,"clear_mode":"window",
  "match":{"trap_oids":["1.3.6.1.6.3.1.1.5.3"]}}'

refuse "a window shorter than an alerting cycle" '{
  "name":"'"${MARK}"'-tiny","kind":"event","target_kind":"device",
  "severity":"warning","occurrences":1,"window_sec":5,"clear_mode":"window",
  "match":{"trap_oids":["1.3.6.1.6.3.1.1.5.3"]}}'

# An OID selector reaches a LIKE pattern. Digits and dots only is what guarantees
# there is no wildcard left in it to widen the rule with.
refuse "a trap selector that is not an OID" '{
  "name":"'"${MARK}"'-oid","kind":"event","target_kind":"device",
  "severity":"warning","occurrences":1,"window_sec":300,"clear_mode":"window",
  "match":{"trap_oids":["1.3.6.1.%"]}}'

refuse "a syslog severity off the end of the scale" '{
  "name":"'"${MARK}"'-sev","kind":"event","target_kind":"device",
  "severity":"warning","occurrences":1,"window_sec":300,"clear_mode":"window",
  "match":{"min_severity_num":9}}'

refuse "an occurrence target of zero disguised as a threshold" '{
  "name":"'"${MARK}"'-thresh","kind":"event","target_kind":"device",
  "severity":"warning","occurrences":3,"threshold":7,"window_sec":300,
  "clear_mode":"window","match":{"trap_oids":["1.3.6.1.6.3.1.1.5.3"]}}'

refuse "a pattern that cannot compile" '{
  "name":"'"${MARK}"'-regex","kind":"event","target_kind":"device",
  "severity":"warning","occurrences":1,"window_sec":300,"clear_mode":"window",
  "match":{"pattern":"Interface ((\\\\S+"}}'

# The one that cannot be caught in Go: a pattern Go accepts and PostgreSQL does not.
# Saved without this check, it would be a rule that looks enabled and throws once per
# cycle into a log nobody reads.
refuse "a pattern PostgreSQL rejects even though Go accepts it" '{
  "name":"'"${MARK}"'-pgregex","kind":"event","target_kind":"device",
  "severity":"warning","occurrences":1,"window_sec":300,"clear_mode":"window",
  "match":{"pattern":"a{2,1}"}}'

[ "$(sql "SELECT count(*) FROM alert_rules WHERE name LIKE '${MARK}%'")" = "0" ] \
  && ok "not one refused draft was stored" || bad "a refused draft reached the table"

say "6. The preview, before anything has arrived"

req POST "/alert-rules/preview" '{
  "name":"'"${MARK}"'-preview","kind":"event","target_kind":"device",
  "severity":"warning","occurrences":3,"window_sec":600,"clear_mode":"window",
  "match":{"kinds":["trap"],"trap_oids":["1.3.6.1.6.3.1.1.5.3"]}}'
expect "preview of an event rule" 200
has '"event_impact"' && ok "the preview reports event impact, not metric impact" \
  || bad "the preview returned no event_impact: $(head -c 200 "$BODY")"

say "7. Firing on the Nth occurrence, not the first"

mkrule '{
  "name":"'"${MARK}"'-flap","kind":"event","target_kind":"device","severity":"major",
  "occurrences":3,"window_sec":600,"clear_mode":"window",
  "match":{"kinds":["trap"],"trap_oids":["1.3.6.1.6.3.1.1.5.3"]}}'
rule_flap="$RULE_ID"
[ -n "$rule_flap" ] && ok "created a 3-in-10m rule over linkDown" || bad "could not create the rule"

trap_from "$CORE_IP" link-down 3 2
cycles 2
n="$(alerts_for "$rule_flap")"
[ "${n:-0}" = "0" ] && ok "two of three occurrences raise nothing" \
  || bad "the rule fired at 2 of 3 — ${n} alerts open"

trap_from "$CORE_IP" link-down 3 1
cycles 2
n="$(alerts_for "$rule_flap")"
[ "${n:-0}" = "1" ] && ok "the third occurrence opens exactly one alert" \
  || { bad "expected 1 alert, found ${n}"; tail -20 "$LOG" | sed 's/^/      /'; }

# The value on the alert is the count, which is what makes the summary legible and the
# metric column honest. A threshold rule stores a level here; an event rule stores how
# many arrived, and the column means the same thing in both: what was compared.
got="$(sql "SELECT value::int FROM alerts WHERE rule_id=${rule_flap} AND state <> 'resolved'")"
[ "${got:-0}" -ge 3 ] && ok "the alert records how many events it fired on (${got})" \
  || bad "the alert's value is ${got}, not an occurrence count"

got="$(sql "SELECT metric FROM alerts WHERE rule_id=${rule_flap} AND state <> 'resolved'")"
[ "$got" = "event.count" ] && ok "the alert names its series rather than leaving it blank" \
  || bad "the alert's metric is '${got}'"

# Twelve more transitions must not become twelve more alerts. Deduplication is the
# cheapest noise reduction there is and it has to apply to event rules identically.
trap_from "$CORE_IP" link-down 3 12
cycles 2
n="$(alerts_for "$rule_flap")"
[ "${n:-0}" = "1" ] && ok "fifteen transitions are still one alert" \
  || bad "fifteen transitions became ${n} alerts"
note "15 transitions → 1 alert"

# And it quotes what it fired on. "3 matching events" sends somebody looking; naming
# the notification usually does not.
got="$(sql "SELECT summary FROM alerts WHERE rule_id=${rule_flap} AND state <> 'resolved'")"
printf '%s' "$got" | grep -q 'linkDown' \
  && ok "the summary names the notification, not just a count" \
  || bad "summary reads: ${got}"

sql "UPDATE alert_rules SET enabled=false WHERE id=${rule_flap}" >/dev/null
sql "DELETE FROM alerts WHERE rule_id=${rule_flap}" >/dev/null
clear_events

say "8. One alert per interface, from the ifIndex the trap carried"

mkrule '{
  "name":"'"${MARK}"'-port","kind":"event","target_kind":"interface","severity":"major",
  "occurrences":2,"window_sec":600,"clear_mode":"window",
  "match":{"kinds":["trap"],"trap_oids":["1.3.6.1.6.3.1.1.5.3"]}}'
rule_port="$RULE_ID"
[ -n "$rule_port" ] && ok "created a per-interface rule" || bad "could not create the rule"

trap_from "$CORE_IP" link-down 3 2
trap_from "$CORE_IP" link-down 4 2
cycles 2

n="$(alerts_for "$rule_port")"
[ "${n:-0}" = "2" ] && ok "two ports flapping are two alerts, not one and not four" \
  || bad "expected 2 alerts, found ${n}"

# Attribution, not merely separation: each alert has to point at the interface row the
# trap's index names, or the device page cannot show it against the port.
for pair in "${if3}:GigabitEthernet0/3" "${if4}:GigabitEthernet0/4"; do
  ifid="${pair%%:*}"; ifname="${pair##*:}"
  got="$(sql "SELECT count(*) FROM alerts WHERE rule_id=${rule_port} AND if_id=${ifid}
    AND state <> 'resolved'")"
  [ "${got:-0}" = "1" ] && ok "the alert for ${ifname} is attached to that interface" \
    || bad "no alert attached to ${ifname} (if_id ${ifid})"
done

got="$(sql "SELECT summary FROM alerts WHERE rule_id=${rule_port} AND if_id=${if3}
  AND state <> 'resolved'")"
printf '%s' "$got" | grep -q 'GigabitEthernet0/3' \
  && ok "the summary names the port" || bad "summary reads: ${got}"

# ifIndex 4 is in inventory but has never been polled, so nothing knows its admin
# status. It must still alert: the device has just said something about that port, and
# declining to pass it on because the collector has not got round to the port yet is a
# hole that looks exactly like a healthy network.
got="$(sql "SELECT count(*) FROM alerts WHERE rule_id=${rule_port} AND if_id=${if4}
  AND state <> 'resolved'")"
[ "${got:-0}" = "1" ] && ok "a discovered-but-unpolled port still alerts" \
  || bad "a port with no polled admin status was silently skipped"

# ifIndex 5 is administratively shut. A linkDown on it is the operator's own decision
# being reported back to them.
trap_from "$CORE_IP" link-down 5 3
cycles 2
got="$(sql "SELECT count(*) FROM alerts WHERE rule_id=${rule_port} AND if_id=${if5}")"
[ "${got:-0}" = "0" ] && ok "an administratively shut port does not alert" \
  || bad "a shut port raised ${got} alerts"

say "9. A port this product has never collected"

# A trap can name an index that is not in inventory: a card added since the last
# discovery, or a port the driver does not walk. Dropping the event would hide a real
# fault; attaching it to the nearest interface would blame the wrong port. The alert is
# raised against the device, with the index recorded.
trap_from "$CORE_IP" link-down 99 2
cycles 2

got="$(sql "SELECT count(*) FROM alerts WHERE rule_id=${rule_port} AND if_id IS NULL
  AND state <> 'resolved'")"
[ "${got:-0}" = "1" ] && ok "an unknown ifIndex still raises an alert, against the device" \
  || bad "expected 1 device-level alert for ifIndex 99, found ${got}"

got="$(sql "SELECT enrichment->>'group_key' FROM alerts
  WHERE rule_id=${rule_port} AND if_id IS NULL AND state <> 'resolved'")"
[ "$got" = "99" ] && ok "the alert records which index it could not resolve" \
  || bad "the unresolved index was lost; group_key is '${got}'"

got="$(sql "SELECT enrichment->>'interface_unresolved' FROM alerts
  WHERE rule_id=${rule_port} AND if_id IS NULL AND state <> 'resolved'")"
[ "$got" = "true" ] && ok "and says plainly that it could not be resolved" \
  || bad "nothing on the alert says the interface is unresolved"

# Two unknown indexes must not merge into one alert that counts both and names
# neither.
trap_from "$CORE_IP" link-down 98 2
cycles 2
got="$(sql "SELECT count(*) FROM alerts WHERE rule_id=${rule_port} AND if_id IS NULL
  AND state <> 'resolved'")"
[ "${got:-0}" = "2" ] && ok "a second unknown index is its own alert" \
  || bad "unknown indexes merged: ${got} device-level alerts"

sql "UPDATE alert_rules SET enabled=false WHERE id=${rule_port}" >/dev/null
sql "DELETE FROM alerts WHERE rule_id=${rule_port}" >/dev/null
clear_events

say "10. Syslog, where the port is in the text and nowhere else"

# A log line has no structured interface field. The operator says where the port name
# is by putting a capture group round it; the product does not guess, because a guess
# attributes an alert to the wrong port and nothing shows that it did.
#
# The match is on the tag AND the message, which is also where the one genuinely
# surprising thing about Cisco syslog lives: the mnemonic is the tag. The parser puts
# %LINK-3-UPDOWN in app_name and the message starts at "Interface ...", so a pattern
# written over the whole log line as it was pasted cannot match. Matching the tag by
# equality is both correct and cheaper than a regular expression.
mkrule '{
  "name":"'"${MARK}"'-updown","kind":"event","target_kind":"interface","severity":"minor",
  "occurrences":2,"window_sec":600,"clear_mode":"window",
  "match":{"kinds":["syslog"],"app_names":["%LINK-3-UPDOWN"],
           "pattern":"Interface ([A-Za-z0-9/._-]+), changed state"}}'
rule_log="$RULE_ID"
[ -n "$rule_log" ] && ok "created a rule matching the tag and capturing the port" \
  || bad "could not create the rule"

# The editor must say so, because this product shipped a starter rule with exactly
# that mistake: a pattern containing %SYS-5-CONFIG_I, which could not have fired on any
# IOS device in existence.
req POST "/alert-rules/preview" '{
  "name":"'"${MARK}"'-mnemonic","kind":"event","target_kind":"device","severity":"minor",
  "occurrences":1,"window_sec":600,"clear_mode":"window",
  "match":{"kinds":["syslog"],"pattern":"%SYS-5-CONFIG_I: Configured from console"}}'
expect "preview of a rule matching a mnemonic in the message" 200
has 'syslog tag' \
  && ok "the editor warns that a Cisco mnemonic is the tag, not the message" \
  || bad "the editor said nothing about a mnemonic in the pattern: $(head -c 300 "$BODY")"

log_from "$CORE_IP" "<187>44: *$(bsd_now).123 UTC: %LINK-3-UPDOWN: Interface GigabitEthernet0/3, changed state to down" 2
log_from "$CORE_IP" "<187>45: *$(bsd_now).124 UTC: %LINK-3-UPDOWN: Interface GigabitEthernet0/4, changed state to down" 2
cycles 2

n="$(alerts_for "$rule_log")"
[ "${n:-0}" = "2" ] && ok "two ports named in the text are two alerts" \
  || bad "expected 2 alerts from the capture group, found ${n}"

got="$(sql "SELECT count(*) FROM alerts WHERE rule_id=${rule_log} AND if_id=${if3}
  AND state <> 'resolved'")"
[ "${got:-0}" = "1" ] && ok "a captured port name resolves onto the collected interface" \
  || bad "the captured name did not resolve to if_id ${if3}"

sql "UPDATE alert_rules SET enabled=false WHERE id=${rule_log}" >/dev/null
sql "DELETE FROM alerts WHERE rule_id=${rule_log}" >/dev/null
clear_events

say "10b. A device that logs its commands logs the credentials in them"

# IOS logs every configuration command once "archive / log config / notify syslog" is
# on, credential included. That line is an event anybody signed in can read, the sample
# in an alert, the title of a notification and the preview of a rule.
SPILL="Kestrel44wing"
mkrule '{
  "name":"'"${MARK}"'-logged","kind":"event","target_kind":"device","severity":"minor",
  "occurrences":1,"window_sec":600,"clear_mode":"window",
  "match":{"kinds":["syslog"],"pattern":"logged command"}}'
rule_spill="$RULE_ID"
[ -n "$rule_spill" ] && ok "created a rule on logged commands" || bad "could not create the rule"
log_from "$CORE_IP" "<189>46: *$(bsd_now).125 UTC: %PARSER-5-CFGLOG_LOGGEDCMD: User:ops  logged command:snmp-server community ${SPILL} RO" 1
cycles 2

spilled() { grep -q "$SPILL" "$BODY" && bad "$1 shows the community" || ok "$1 does not show the community"; }
req GET "/events?window=1h&q=logged%20command"
expect "the event is there to be read" 200
has 'snmp-server community \[secret:community:' \
  && ok "with the command in it and a mask where the community was" || bad "no masked command: $(head -c 300 "$BODY")"
spilled "the event stream"
req GET "/events?window=1h&q=${SPILL}"
[ "$(num total)" = "0" ] || ! has 'logged command' \
  && ok "and searching for the community finds nothing, so it cannot be guessed at" || bad "a search confirms the community"
got="$(sql "SELECT count(*) FROM alerts WHERE rule_id = ${rule_spill}")"
[ "${got:-0}" = "1" ] && ok "the rule still fires on it" || bad "expected 1 alert, found ${got}"
req GET "/alerts?limit=200"
spilled "the alert list"
req POST "/alert-rules/preview" '{
  "name":"'"${MARK}"'-logged2","kind":"event","target_kind":"device","severity":"minor",
  "occurrences":1,"window_sec":600,"clear_mode":"window",
  "match":{"kinds":["syslog"],"pattern":"logged command"}}'
expect "preview over the logged command" 200
spilled "the preview of a rule"
got="$(sql "SELECT (SELECT count(*) FROM events WHERE message LIKE '%${SPILL}%' OR varbinds::text LIKE '%${SPILL}%')
  + (SELECT count(*) FROM alerts WHERE summary LIKE '%${SPILL}%' OR enrichment::text LIKE '%${SPILL}%')
  + (SELECT count(*) FROM notify_outbox WHERE payload::text LIKE '%${SPILL}%')")"
[ "$got" = "0" ] && ok "and nothing in the database holds it" || bad "${got} rows hold the community"
grep -q "$SPILL" "$LOG" && bad "the server log holds the community" || ok "nor does the server log"

sql "UPDATE alert_rules SET enabled=false WHERE id=${rule_spill}" >/dev/null
sql "DELETE FROM alerts WHERE rule_id=${rule_spill}" >/dev/null
clear_events

say "11. The syslog scale runs backwards"

# severity_num 0 is emergency and 7 is debug. "Error or worse" is <= 3. Getting this
# the other way round returns debug messages to a rule written for errors -- the
# quietest possible way for an event rule to be wrong, because it fires constantly and
# every alert looks legitimate.
mkrule '{
  "name":"'"${MARK}"'-errors","kind":"event","target_kind":"device","severity":"major",
  "occurrences":1,"window_sec":600,"clear_mode":"window",
  "match":{"kinds":["syslog"],"min_severity_num":3,"pattern":"harness-severity-probe"}}'
rule_sev="$RULE_ID"
[ -n "$rule_sev" ] && ok "created an \"error or worse\" rule" || bad "could not create the rule"

# <190> is local7.info (23*8+6): above the threshold on the inverted scale, so it must
# not match.
#
# The messages carry a tag. Without one, RFC 3164 says the word after the timestamp is
# the hostname, so a bare probe word would be parsed as the sender's name and the
# pattern would have nothing to match -- which is a property of the format and not of
# this product.
log_from "$CORE_IP" "<190>$(bsd_now) ${MARK}-core-1 probe: harness-severity-probe informational"
cycles 2
n="$(alerts_for "$rule_sev")"
[ "${n:-0}" = "0" ] && ok "an informational message does not satisfy \"error or worse\"" \
  || bad "an info message fired an error rule — the comparison is inverted"

# <187> is local7.err (23*8+3).
log_from "$CORE_IP" "<187>$(bsd_now) ${MARK}-core-1 probe: harness-severity-probe error"
cycles 2
n="$(alerts_for "$rule_sev")"
[ "${n:-0}" = "1" ] && ok "an error message does" \
  || bad "an error message did not fire an \"error or worse\" rule"

sql "UPDATE alert_rules SET enabled=false WHERE id=${rule_sev}" >/dev/null
sql "DELETE FROM alerts WHERE rule_id=${rule_sev}" >/dev/null
clear_events

say "12. Clearing on evidence: linkDown held open until linkUp"

mkrule '{
  "name":"'"${MARK}"'-paired","kind":"event","target_kind":"interface","severity":"major",
  "occurrences":1,"window_sec":120,"clear_mode":"match",
  "match":{"kinds":["trap"],"trap_oids":["1.3.6.1.6.3.1.1.5.3"]},
  "clear_match":{"kinds":["trap"],"trap_oids":["1.3.6.1.6.3.1.1.5.4"]}}'
rule_pair="$RULE_ID"
[ -n "$rule_pair" ] && ok "created a paired linkDown/linkUp rule" || bad "could not create the rule"

trap_from "$CORE_IP" link-down 3 1
cycles 2
[ "$(alerts_for "$rule_pair")" = "1" ] && ok "one linkDown opens the alert" \
  || bad "a single linkDown did not open an alert"

got="$(sql "SELECT enrichment->>'closes' FROM alerts WHERE rule_id=${rule_pair}
  AND state <> 'resolved'")"
[ "$got" = "match" ] && ok "the alert says how it is allowed to end" \
  || bad "the alert does not record its clearing mode: '${got}'"

# The other port must be unaffected: a recovery on one interface closing an alert for
# another would be worse than not closing at all.
trap_from "$CORE_IP" link-down 4 1
cycles 2
[ "$(alerts_for "$rule_pair")" = "2" ] && ok "a second port opens its own alert" \
  || bad "the second port did not open its own alert"

trap_from "$CORE_IP" link-up 3 1
cycles 2
got="$(sql "SELECT count(*) FROM alerts WHERE rule_id=${rule_pair} AND if_id=${if3}
  AND state = 'resolved'")"
[ "${got:-0}" = "1" ] && ok "linkUp closes the alert for that port" \
  || bad "linkUp did not close the alert for ifIndex 3"

got="$(sql "SELECT count(*) FROM alerts WHERE rule_id=${rule_pair} AND if_id=${if4}
  AND state <> 'resolved'")"
[ "${got:-0}" = "1" ] && ok "and leaves the other port's alert alone" \
  || bad "a recovery on one port closed another port's alert"

# A fault that recurs after a recovery is a new alert, not a reopened one.
trap_from "$CORE_IP" link-down 3 1
cycles 2
got="$(sql "SELECT count(*) FROM alerts WHERE rule_id=${rule_pair} AND if_id=${if3}
  AND state <> 'resolved'")"
[ "${got:-0}" = "1" ] && ok "a later linkDown on the same port opens a fresh alert" \
  || bad "the recurrence produced ${got} open alerts"

# The window has long passed for the first down, and the alert is still open. This is
# the property the mode exists for: it does not close on silence.
got="$(sql "SELECT count(*) FROM alerts WHERE rule_id=${rule_pair} AND if_id=${if4}
  AND state <> 'resolved'")"
[ "${got:-0}" = "1" ] && ok "the other port's alert survives its window emptying" \
  || bad "a paired alert closed itself on silence"

sql "UPDATE alert_rules SET enabled=false WHERE id=${rule_pair}" >/dev/null
sql "DELETE FROM alerts WHERE rule_id=${rule_pair}" >/dev/null
clear_events

say "13. Clearing on silence, and saying that is what it is"

mkrule '{
  "name":"'"${MARK}"'-window","kind":"event","target_kind":"device","severity":"warning",
  "occurrences":2,"window_sec":60,"clear_mode":"window",
  "match":{"kinds":["trap"],"trap_oids":["1.3.6.1.6.3.1.1.5.1","1.3.6.1.6.3.1.1.5.2"]}}'
rule_win="$RULE_ID"
[ -n "$rule_win" ] && ok "created a rule that closes on its window" || bad "could not create the rule"

trap_from "$CORE_IP" cold-start 1 2
cycles 2
[ "$(alerts_for "$rule_win")" = "1" ] && ok "two restarts open an alert" \
  || bad "two coldStarts did not open an alert"

got="$(sql "SELECT enrichment->>'closes_explained' FROM alerts WHERE rule_id=${rule_win}
  AND state <> 'resolved'")"
printf '%s' "$got" | grep -qi 'not the fault being fixed' \
  && ok "the alert states that closing means the noise stopped, not that it was fixed" \
  || bad "the alert does not explain what its closing means: '${got}'"

# Age the events out of the window rather than waiting a minute for them to leave it.
# This is the same boundary the engine applies: fewer than the occurrence target inside
# the window means the condition is no longer true.
sql "UPDATE events SET time = time - interval '2 minutes'
  WHERE source_ip='${CORE_IP}' AND trap_oid IN ('1.3.6.1.6.3.1.1.5.1','1.3.6.1.6.3.1.1.5.2')" >/dev/null
cycles 2
got="$(sql "SELECT count(*) FROM alerts WHERE rule_id=${rule_win} AND state='resolved'")"
[ "${got:-0}" = "1" ] && ok "the alert closes once the window empties" \
  || bad "the alert survived its window emptying (${got} resolved)"

sql "UPDATE alert_rules SET enabled=false WHERE id=${rule_win}" >/dev/null
sql "DELETE FROM alerts WHERE rule_id=${rule_win}" >/dev/null
clear_events

say "14. Clearing only when a person says so"

mkrule '{
  "name":"'"${MARK}"'-config","kind":"event","target_kind":"device","severity":"minor",
  "occurrences":1,"window_sec":60,"clear_mode":"manual",
  "match":{"kinds":["syslog"],"pattern":"harness-config-written"}}'
rule_man="$RULE_ID"
[ -n "$rule_man" ] && ok "created a manually-cleared rule" || bad "could not create the rule"

log_from "$CORE_IP" "<189>42: *$(bsd_now).001 UTC: %SYS-5-CONFIG_I: harness-config-written by somebody"
cycles 2
alert_id="$(sql "SELECT id FROM alerts WHERE rule_id=${rule_man} AND state <> 'resolved'")"
[ -n "$alert_id" ] && ok "one message opens the alert" || bad "the manual rule did not fire"

# The whole point: it does not expire. Age the event well past the window and the
# alert must still be open, because nothing has arrived to say the configuration is no
# longer changed -- and nothing ever will.
sql "UPDATE events SET time = time - interval '10 minutes' WHERE source_ip='${CORE_IP}'" >/dev/null
cycles 3
got="$(sql "SELECT state FROM alerts WHERE id=${alert_id}")"
[ "$got" != "resolved" ] && ok "it stays open long after its window emptied (${got})" \
  || bad "a manually-cleared alert expired on its own"

# Acknowledging is not closing. An acknowledged alert is one somebody has seen and is
# still true; conflating the two is how an operator loses the ability to say "this is
# over" without also saying "I have not looked yet".
req POST "/alerts/${alert_id}/ack" '{}'
expect "acknowledging the alert" 200
got="$(sql "SELECT state FROM alerts WHERE id=${alert_id}")"
[ "$got" = "acknowledged" ] && ok "acknowledging does not close it" \
  || bad "acknowledging set the state to '${got}'"

req POST "/alerts/${alert_id}/close" '{}'
expect "closing the alert by hand" 200
got="$(sql "SELECT state FROM alerts WHERE id=${alert_id}")"
[ "$got" = "resolved" ] && ok "closing it does" || bad "closing left the state at '${got}'"

# Closing an alert removes it from the list on one person's say-so, with nothing able
# to contradict them. That is the definition of an action that reduced what the product
# reports, and it has to be findable beside the maintenance windows.
#
# Scoped to this run. The audit trail is never pruned -- that is the point of it -- while
# the harness truncates `alerts` with RESTART IDENTITY, so the second run against the
# same database closes an alert that reuses an earlier run's id and finds two rows under
# it. Production never recycles an id; this is a property of resetting a database, and
# an unscoped count turns it into a failure that looks like a missing audit row.
got="$(sql "SELECT count(*) FROM audit_log WHERE action='alert.close'
  AND object_id='${alert_id}' AND at > now() - interval '5 minutes'")"
[ "${got:-0}" = "1" ] && ok "the closure is in the audit trail" \
  || bad "closing an alert left no audit row (found ${got:-0})"

req GET "/audit/catalog"
has '"alert.close"' && ok "alert.close is in the published vocabulary" \
  || bad "alert.close is not published in the catalog"
grep -o '"code":"alert.close"[^}]*' "$BODY" | grep -q '"silences":true' \
  && ok "and is marked as an action that reduced reporting" \
  || bad "alert.close is not marked as silencing"

# A closed alert counts as one somebody acted on. Leaving it null would make the
# rule-quality report propose retiring a rule whose every alert was dealt with.
got="$(sql "SELECT actioned FROM alerts WHERE id=${alert_id}")"
[ "$got" = "t" ] && ok "a hand-closed alert counts as actioned" \
  || bad "a hand-closed alert is recorded as actioned='${got}'"

sql "UPDATE alert_rules SET enabled=false WHERE id=${rule_man}" >/dev/null
sql "DELETE FROM alerts WHERE rule_id=${rule_man}" >/dev/null
clear_events

say "15. An event nobody can attribute cannot page anybody"

# The listener keeps events from an address no device claims, and the Events page
# lists them -- discarding them would hide the device nobody has onboarded yet. But an
# alert names a device, and the only identity an event carries is the datagram's
# source address. If an unattributed event could raise one, anybody who can reach the
# listener could manufacture an alert against whatever they liked.
mkrule '{
  "name":"'"${MARK}"'-unattr","kind":"event","target_kind":"device","severity":"critical",
  "occurrences":1,"window_sec":300,"clear_mode":"window",
  "match":{"kinds":["trap"],"trap_oids":["1.3.6.1.6.3.1.1.5.1"]}}'
rule_unattr="$RULE_ID"
[ -n "$rule_unattr" ] && ok "created a rule over coldStart" || bad "could not create the rule"

trap_from "$UNKNOWN_IP" cold-start 1 3
cycles 2

stored_n="$(sql "SELECT count(*) FROM events WHERE source_ip='${UNKNOWN_IP}'")"
[ "${stored_n:-0}" -ge 3 ] && ok "the events from an unknown sender were stored (${stored_n})" \
  || bad "events from ${UNKNOWN_IP} were discarded"

n="$(alerts_for "$rule_unattr")"
[ "${n:-0}" = "0" ] && ok "and raised no alert" \
  || bad "an unattributed event raised ${n} alerts — anyone reachable can page the NOC"

[ -z "$(sql "SELECT 1 FROM devices WHERE mgmt_ip = '${UNKNOWN_IP}'")" ] \
  && ok "and did not cause a device to be invented" \
  || bad "an unauthenticated datagram created an inventory row"

# The preview has to say so, or an operator sees a rule that matches plenty and fires
# never, with no way to tell why.
req POST "/alert-rules/preview?backtest=1h" '{
  "name":"'"${MARK}"'-unattr2","kind":"event","target_kind":"device","severity":"critical",
  "occurrences":1,"window_sec":300,"clear_mode":"window",
  "match":{"kinds":["trap"],"trap_oids":["1.3.6.1.6.3.1.1.5.1"]}}'
expect "preview over the unattributed events" 200
has 'no device claims' \
  && ok "the preview warns that the matching events cannot name a device" \
  || bad "the preview was silent about unattributable matches: $(head -c 300 "$BODY")"

sql "UPDATE alert_rules SET enabled=false WHERE id=${rule_unattr}" >/dev/null
clear_events

say "16. Scope, and what outranks a rule"

# A rule scoped to access switches must not fire for a core router, however loudly the
# core router complains.
mkrule '{
  "name":"'"${MARK}"'-scoped","kind":"event","target_kind":"device","severity":"warning",
  "occurrences":1,"window_sec":300,"clear_mode":"window",
  "selector":{"roles":["access"]},
  "match":{"kinds":["trap"],"trap_oids":["1.3.6.1.6.3.1.1.5.5"]}}'
rule_scoped="$RULE_ID"
[ -n "$rule_scoped" ] && ok "created a rule scoped to access switches" || bad "could not create the rule"

trap_from "$CORE_IP" auth-failure 1 1
cycles 2
[ "$(alerts_for "$rule_scoped")" = "0" ] && ok "the core router is out of scope and raises nothing" \
  || bad "a scoped rule fired for a device outside its scope"

trap_from "$ACCESS_IP" auth-failure 1 1
cycles 2
got="$(sql "SELECT count(*) FROM alerts WHERE rule_id=${rule_scoped}
  AND device_id=${access_id} AND state <> 'resolved'")"
[ "${got:-0}" = "1" ] && ok "the access switch is in scope and raises one" \
  || bad "the in-scope device raised ${got} alerts"

sql "DELETE FROM alerts WHERE rule_id=${rule_scoped}" >/dev/null
clear_events

# A maintenance window outranks everything, and an event rule is not an exception. An
# operator who declared one has already said they do not want to hear about it --
# including from the devices that are about to be rebooted and will say so themselves.
sql "INSERT INTO maintenance_windows (tenant_id, name, selector, starts_at, ends_at, created_by)
  VALUES (${tenant}, '${MARK}-window', '{\"roles\":[\"access\"]}'::jsonb,
          now() - interval '1 minute', now() + interval '1 hour', 'harness')" >/dev/null
trap_from "$ACCESS_IP" auth-failure 1 1
cycles 2
got="$(sql "SELECT suppress_reason FROM alerts WHERE rule_id=${rule_scoped}
  AND device_id=${access_id} ORDER BY id DESC LIMIT 1")"
[ "$got" = "maintenance_window" ] \
  && ok "a maintenance window withholds an event alert, with its reason on the record" \
  || bad "the event alert was not withheld during maintenance (reason '${got}')"

got="$(sql "SELECT state FROM alerts WHERE rule_id=${rule_scoped}
  AND device_id=${access_id} ORDER BY id DESC LIMIT 1")"
[ "$got" = "suppressed" ] && ok "and is recorded as withheld rather than discarded" \
  || bad "the withheld alert is in state '${got}'"

sql "UPDATE alert_rules SET enabled=false WHERE id=${rule_scoped}" >/dev/null
sql "DELETE FROM maintenance_windows WHERE name = '${MARK}-window'" >/dev/null

say "17. Reading a rule back, and who may write one"

req GET "/alert-rules"
expect "listing rules" 200
has '"kind":"event"' && ok "event rules are listed beside metric rules, not separately" \
  || bad "the rule list does not distinguish event rules"
has '"explains"' && ok "each rule publishes the sentence that describes it" \
  || bad "no rule carries a readable description"

# The round-trip that has already broken this product once: read a rule, change one
# field, write it back. Every field a client can write has to come back under the same
# name, or the next write silently resets it.
mkrule '{
  "name":"'"${MARK}"'-roundtrip","kind":"event","target_kind":"interface","severity":"major",
  "occurrences":4,"window_sec":900,"clear_mode":"match",
  "match":{"kinds":["trap"],"trap_oids":["1.3.6.1.6.3.1.1.5.3"]},
  "clear_match":{"kinds":["trap"],"trap_oids":["1.3.6.1.6.3.1.1.5.4"]},
  "enabled":false}'
rt="$RULE_ID"
[ -n "$rt" ] && ok "created a rule to round-trip" || bad "could not create the rule"

req GET "/alert-rules"
body_rule="$(python -c "
import json,sys
rules=json.load(open(sys.argv[1]))['rules']
r=[x for x in rules if x['id']==int(sys.argv[2])][0]
print(json.dumps(r))
" "$BODY" "$rt" 2>/dev/null)"
if [ -n "$body_rule" ]; then
  req PUT "/alert-rules/${rt}" "$body_rule"
  expect "writing a rule back exactly as it was read" 200
  got="$(sql "SELECT window_sec || '/' || clear_mode || '/' || threshold::int FROM alert_rules WHERE id=${rt}")"
  [ "$got" = "900/match/4" ] \
    && ok "the window, clearing mode and occurrence target survived the round-trip" \
    || bad "a read-modify-write changed the rule to ${got}"
  got="$(sql "SELECT clear_match->>'trap_oids' FROM alert_rules WHERE id=${rt}")"
  printf '%s' "$got" | grep -q '1.3.6.1.6.3.1.1.5.4' \
    && ok "and so did the clearing match" || bad "the clearing match was lost: ${got}"
else
  bad "could not read the rule back for a round-trip"
fi

# An operator may write rules; a viewer may not, and may not close an alert either --
# closing one reduces what the product reports.
sql "DELETE FROM users WHERE email = '${MARK}-viewer@local'" >/dev/null
viewer_pw="harness-viewer-password-1"
req POST "/users" "{\"email\":\"${MARK}-viewer@local\",\"display_name\":\"Harness Viewer\",\"role\":\"viewer\",\"password\":\"${viewer_pw}\"}"
if [ "$CODE" = "201" ] || [ "$CODE" = "200" ]; then
  ok "created a viewer account"
  CODE="$(curl -s -c "$VIEWER_COOKIES" -o "$BODY" -w '%{http_code}' -X POST \
    -H 'Content-Type: application/json' \
    --data-binary "{\"email\":\"${MARK}-viewer@local\",\"password\":\"${viewer_pw}\"}" \
    "${BASE}/auth/login")"
  expect "viewer login" 200

  req POST /alert-rules '{
    "name":"'"${MARK}"'-byviewer","kind":"event","target_kind":"device","severity":"warning",
    "occurrences":1,"window_sec":300,"clear_mode":"window",
    "match":{"trap_oids":["1.3.6.1.6.3.1.1.5.1"]}}' "$VIEWER_COOKIES"
  expect "a viewer cannot write an event rule" 403

  req POST "/alerts/1/close" '{}' "$VIEWER_COOKIES"
  expect "a viewer cannot close an alert" 403
else
  bad "could not create a viewer account: $(head -c 200 "$BODY")"
fi

# ---------------------------------------------------------------------------

printf '\n'
if [ "$fail" -eq 0 ]; then
  printf '\033[1;32m%d passed, 0 failed\033[0m\n' "$pass"
else
  printf '\033[1;31m%d passed, %d failed\033[0m\n' "$pass" "$fail"
  printf '\nServer log tail:\n'
  tail -30 "$LOG" | sed 's/^/    /'
fi
[ "$fail" -eq 0 ]
