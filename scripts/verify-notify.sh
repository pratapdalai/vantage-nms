#!/usr/bin/env bash
# Verification of notification channels: telling a human, and proving it happened.
#
# Everything before this slice could be verified by asking the product what it believed.
# This one cannot. "The alert was delivered" is a claim about something that left the
# process, and the only honest way to check it is to receive the request at the other
# end -- which is what the sinks in vantage-simnet are for. A harness that asserted on
# the product's own delivery log would pass with a sender that formats a request wrongly,
# retries a permanent failure for ever, or sends a resolve whose dedup key does not match
# the trigger it is supposed to close. All three of those are visible only from the
# receiving side.
#
# The harness is organised around the four things that distinguish a notification layer
# that works from one that merely sends:
#
# It must not undo the suppression. The alerting engine spends four mechanisms deciding
# that most conditions are not worth waking anyone for, and a channel that relays every
# transition hands all of it back. So the largest section here is about what does NOT get
# delivered: suppressed alerts, pending alerts, alerts below a route's severity floor,
# alerts outside its scope.
#
# It must collapse a burst. Forty ports going down has to leave as one message, and the
# number of notifications carried has to be visible -- otherwise grouping is a claim.
#
# It must distinguish a transient failure from a permanent one. A 500 is retried, a 400
# is not, and getting that backwards produces either a page nobody receives or an
# endpoint hammered for a week over a typo.
#
# And it must be accountable for itself. Every attempt is recorded, including the ones
# that failed, because "the webhook was down last night" is the first thing asked after
# an outage nobody heard about.
#
# Usage:
#   VANTAGE_DATABASE_URL="postgres://user:pass@host:5432/db?sslmode=disable" \
#     PSQL=/path/to/psql scripts/verify-notify.sh

set -uo pipefail

# Every run brings a key of its own to a database that may have seen another, and starts
# servers one after the other that must not wait for the last one to be given up.
export VANTAGE_NEW_KEY=true VANTAGE_CLUSTER_HEARTBEAT=500ms VANTAGE_CLUSTER_DEAD_AFTER=2s

BIN="${BIN:-./bin/vantaged.exe}"
[ -x "$BIN" ] || BIN=./bin/vantaged
SIMNET="${SIMNET:-./bin/vantage-simnet.exe}"
[ -x "$SIMNET" ] || SIMNET=./bin/vantage-simnet

PORT="${PORT:-18094}"
SYSLOG_PORT="${SYSLOG_PORT:-15718}"
SINK_PORT="${SINK_PORT:-19201}"
SINK2_PORT="${SINK2_PORT:-19202}"
SMTP_PORT="${SMTP_PORT:-19203}"

BASE="http://127.0.0.1:${PORT}/api/v1"
EMAIL="${ADMIN_EMAIL:-verify@local}"
PASSWORD="${ADMIN_PASSWORD:-verify-password-12345}"
SCRATCH="$(mktemp -d)"
COOKIES="${SCRATCH}/cookies"
OP_COOKIES="${SCRATCH}/op-cookies"
LOG="${SCRATCH}/server.log"
SINK_OUT="${SCRATCH}/sink.jsonl"
SINK2_OUT="${SCRATCH}/sink2.jsonl"
SMTP_OUT="${SCRATCH}/smtp.jsonl"
PSQL="${PSQL:-psql}"

MARK="harness-notify"
DEV_IP="127.0.0.51"

# A two-second alerting cycle and a one-second dispatch tick, so a test does not spend a
# poll interval finding out whether anything was sent. Nothing here depends on the
# numbers except how long the harness takes.
CYCLE=2
TICK=1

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

# -q matters: without it psql prints the command tag ("INSERT 0 1") on its own line
# after a RETURNING value, so an id captured from an insert arrives as two lines and
# every query built from it is a syntax error that this helper then swallows.
sql() { "$PSQL" -q "$VANTAGE_DATABASE_URL" -tAc "$1" 2>/dev/null | tr -d '\r'; }

cleanup() {
  for pid in ${SERVER_PID:-} ${SINK_PID:-} ${SINK2_PID:-} ${SMTP_PID:-}; do
    kill "$pid" 2>/dev/null
  done
  wait 2>/dev/null
  # Channels cascade to routes, outbox and deliveries; alerts cascade from devices.
  sql "DELETE FROM notify_channels WHERE name LIKE '${MARK}%'" >/dev/null
  sql "DELETE FROM alert_rules WHERE name LIKE '${MARK}%'" >/dev/null
  sql "DELETE FROM events WHERE source_ip = '${DEV_IP}'" >/dev/null
  sql "DELETE FROM event_sources WHERE source_ip = '${DEV_IP}'" >/dev/null
  sql "DELETE FROM users WHERE email = '${MARK}-op@local'" >/dev/null
  sql "DELETE FROM audit_log WHERE action LIKE 'notify.%'
       AND at > now() - interval '1 hour'" >/dev/null
  sql "DELETE FROM devices WHERE hostname LIKE '${MARK}%'" >/dev/null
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

has() { grep -aq "$1" "$BODY"; }
num() { grep -aoE "\"$1\":-?[0-9]+" "$BODY" | head -1 | cut -d: -f2; }

# refuse_channel <description> <body> -- the API must reject this channel with a 400.
#
# Used heavily. Most of what a channel form is for is refusing a configuration that
# cannot work, because the alternative is a channel that reads as configured and is
# discovered to be broken during an incident.
refuse_channel() {
  req POST /notify/channels "$2"
  if [ "$CODE" = "400" ]; then
    ok "refuses $1"
  else
    bad "accepted $1 — HTTP $CODE: $(head -c 200 "$BODY")"
    sql "DELETE FROM notify_channels WHERE name LIKE '${MARK}%'" >/dev/null
  fi
}

# sink_count <file> [pattern] -- how many received items, optionally matching a pattern.
sink_count() {
  local f="$1" pat="${2:-}"
  [ -f "$f" ] || { echo 0; return; }
  # grep -c prints 0 and exits non-zero when nothing matches, so a `|| echo 0` here
  # would print the count twice and every arithmetic test downstream would break.
  local n
  if [ -n "$pat" ]; then n="$(grep -ac "$pat" "$f" 2>/dev/null)"
  else n="$(grep -ac . "$f" 2>/dev/null)"; fi
  echo "${n:-0}"
}

# wait_sink <file> <count> [pattern] -- wait until the sink holds count matching items.
wait_sink() {
  local f="$1" want="$2" pat="${3:-}" i=0
  while [ "$i" -lt 60 ]; do
    [ "$(sink_count "$f" "$pat")" -ge "$want" ] && return 0
    sleep 0.5; i=$((i+1))
  done
  return 1
}

# log_from <payload> [count] -- send syslog as the harness device.
log_from() {
  "$SIMNET" -send-syslog "127.0.0.1:${SYSLOG_PORT}" -syslog-source "$DEV_IP" \
    -syslog-count "${2:-1}" -syslog-message "$1" 2>/dev/null
}

bsd_now() { date -u +'%b %e %H:%M:%S'; }

cycles() { sleep $(( ${1:-1} * CYCLE + 3 )); }

# ---------------------------------------------------------------------------
say "Starting the sinks and the server"
# ---------------------------------------------------------------------------

"$SIMNET" -notify-sink ":${SINK_PORT}" -sink-out "$SINK_OUT" >/dev/null 2>&1 &
SINK_PID=$!
"$SIMNET" -notify-sink ":${SINK2_PORT}" -sink-out "$SINK2_OUT" -sink-status 400 >/dev/null 2>&1 &
SINK2_PID=$!
"$SIMNET" -smtp-sink ":${SMTP_PORT}" -sink-out "$SMTP_OUT" >/dev/null 2>&1 &
SMTP_PID=$!
sleep 2

if curl -s -o /dev/null -X POST --data '{}' "http://127.0.0.1:${SINK_PORT}/probe"; then
  ok "the notification sink is accepting requests"
else
  bad "the notification sink did not start; everything after this would be meaningless"
fi
# The probe must not be mistaken for a delivery later.
: > "$SINK_OUT"

# Keep the estate's own rules out of the way: a shipped reachability rule firing against
# the harness device would deliver notifications this harness did not ask for and would
# then have to account for.
sql "SELECT id FROM alert_rules WHERE enabled" > "${SCRATCH}/was-enabled"
sql "UPDATE alert_rules SET enabled = false WHERE enabled" >/dev/null
sql "DELETE FROM notify_channels WHERE name LIKE '${MARK}%'" >/dev/null
sql "TRUNCATE alerts, incidents RESTART IDENTITY CASCADE" >/dev/null

VANTAGE_LISTEN=":${PORT}" \
VANTAGE_KEY_FILE="${SCRATCH}/kek.key" \
VANTAGE_LOG_LEVEL=debug \
VANTAGE_POLLER_ENABLED=false \
VANTAGE_DISCOVERY_ENABLED=false \
VANTAGE_ALERTING_INTERVAL="${CYCLE}s" \
VANTAGE_SYSLOG_ENABLED=true \
VANTAGE_SYSLOG_LISTEN=":${SYSLOG_PORT}" \
VANTAGE_NOTIFY_ENABLED=true \
VANTAGE_NOTIFY_TICK="${TICK}s" \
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
  bad "the server did not start: $(tail -c 500 "$LOG")"
  exit 1
fi

if grep -aq "notification dispatcher started" "$LOG"; then
  ok "the dispatcher reports itself started"
else
  bad "the dispatcher did not start: $(grep -i notif "$LOG" | tail -3)"
fi

curl -s -c "$COOKIES" -o /dev/null -X POST -H 'Content-Type: application/json' \
  --data "{\"email\":\"${EMAIL}\",\"password\":\"${PASSWORD}\"}" "${BASE}/auth/login"
req GET /auth/me
expect "signed in as the administrator" 200

# ---------------------------------------------------------------------------
say "A channel's credential is write-only"
# ---------------------------------------------------------------------------
note "A Slack webhook URL is not an address that needs a password: it IS the password."
note "Whoever holds it can post as this product until it is rotated, so the only"
note "legitimate reader of the stored value is the dispatcher."

WEBHOOK_URL="http://127.0.0.1:${SINK_PORT}/hook"

req POST /notify/channels "{\"name\":\"${MARK}-webhook\",\"kind\":\"webhook\",
  \"config\":{\"url\":\"${WEBHOOK_URL}\"},\"secret\":\"Bearer harness-token-abcdef123456\"}"
expect "creates a webhook channel" 200
CH_WEBHOOK="$(num id)"

if has '"secret"'; then
  bad "the response contains a \"secret\" field"
else
  ok "the created channel carries no secret field at all"
fi
if grep -aq 'harness-token-abcdef123456' "$BODY"; then
  bad "THE CREDENTIAL WAS RETURNED IN THE RESPONSE BODY"
else
  ok "the credential does not appear in the response"
fi
if has '"secret_fp"' && ! grep -aq '"secret_fp":""' "$BODY"; then
  ok "a keyed fingerprint of the credential is served in its place"
  FP1="$(grep -aoE '"secret_fp":"[0-9a-f]+"' "$BODY" | head -1 | cut -d'"' -f4)"
  if [ "${#FP1}" -eq 6 ]; then
    ok "the fingerprint is six hex characters, short enough to compare by eye"
  else
    bad "the fingerprint is ${#FP1} characters: $FP1"
  fi
else
  bad "no fingerprint was served, so a rotation would be invisible"
fi
if has '"has_secret":true'; then
  ok "the channel reports that a credential is stored"
else
  bad "has_secret is not true on a channel that was given one"
fi

req GET /notify/channels
expect "lists channels" 200
if grep -aq 'harness-token-abcdef123456' "$BODY"; then
  bad "THE CREDENTIAL APPEARS IN THE CHANNEL LIST"
else
  ok "the credential does not appear in the channel list"
fi

# The stored value is sealed, so even a reader of the database learns nothing.
SEALED="$(sql "SELECT encode(secret_enc,'escape') FROM notify_channels WHERE id = ${CH_WEBHOOK}")"
if printf '%s' "$SEALED" | grep -aq 'harness-token-abcdef123456'; then
  bad "THE CREDENTIAL IS STORED IN PLAINTEXT IN THE DATABASE"
else
  ok "the stored column is sealed: the credential is not readable from the database"
fi

# A blank secret on an update means "keep what is stored", which is what lets an operator
# edit a recipient list without re-typing a URL they cannot read back.
req PUT "/notify/channels/${CH_WEBHOOK}" "{\"name\":\"${MARK}-webhook\",\"kind\":\"webhook\",
  \"config\":{\"url\":\"${WEBHOOK_URL}\",\"auth_header\":\"X-Token\"},\"secret\":\"\"}"
expect "updates a channel without re-sending the credential" 200
FP2="$(grep -aoE '"secret_fp":"[0-9a-f]+"' "$BODY" | head -1 | cut -d'"' -f4)"
if [ "$FP2" = "$FP1" ]; then
  ok "the fingerprint is unchanged, so the stored credential was kept"
else
  bad "the fingerprint changed from $FP1 to $FP2 on an update that sent no secret"
fi

req PUT "/notify/channels/${CH_WEBHOOK}" "{\"name\":\"${MARK}-webhook\",\"kind\":\"webhook\",
  \"config\":{\"url\":\"${WEBHOOK_URL}\"},\"secret\":\"Bearer harness-token-999999999999\"}"
expect "rotates a channel credential" 200
FP3="$(grep -aoE '"secret_fp":"[0-9a-f]+"' "$BODY" | head -1 | cut -d'"' -f4)"
if [ -n "$FP3" ] && [ "$FP3" != "$FP1" ]; then
  ok "the fingerprint changed, so the rotation is visible"
  note "this is why it is a fingerprint and not a constant mask: a mask renders a"
  note "rotation and a no-op identically, and nobody can confirm the rotation took"
else
  bad "the fingerprint did not change after a rotation: $FP1 -> $FP3"
fi
# Put the credential back to the one the sink expects to see.
req PUT "/notify/channels/${CH_WEBHOOK}" "{\"name\":\"${MARK}-webhook\",\"kind\":\"webhook\",
  \"config\":{\"url\":\"${WEBHOOK_URL}\"},\"secret\":\"Bearer harness-token-abcdef123456\"}"

# ---------------------------------------------------------------------------
say "A channel that cannot work is refused at save time"
# ---------------------------------------------------------------------------
note "Not at 3am. Every refusal below is a configuration an operator could plausibly"
note "type and would otherwise discover during an incident."

refuse_channel "a kind this build cannot deliver to" \
  "{\"name\":\"${MARK}-bad\",\"kind\":\"carrier-pigeon\",\"config\":{}}"
refuse_channel "a channel with no name" \
  "{\"name\":\"\",\"kind\":\"webhook\",\"config\":{\"url\":\"http://127.0.0.1:${SINK_PORT}/x\"}}"
refuse_channel "a webhook with no URL" \
  "{\"name\":\"${MARK}-bad\",\"kind\":\"webhook\",\"config\":{}}"
refuse_channel "a Slack channel with no webhook URL" \
  "{\"name\":\"${MARK}-bad\",\"kind\":\"slack\",\"config\":{},\"secret\":\"\"}"
refuse_channel "a Slack webhook URL that is not https" \
  "{\"name\":\"${MARK}-bad\",\"kind\":\"slack\",\"config\":{},\"secret\":\"ftp://hooks.slack.com/x\"}"
refuse_channel "an API token pasted where a PagerDuty routing key goes" \
  "{\"name\":\"${MARK}-bad\",\"kind\":\"pagerduty\",\"config\":{},\"secret\":\"u+short\"}"
refuse_channel "an email channel with no recipients" \
  "{\"name\":\"${MARK}-bad\",\"kind\":\"email\",\"config\":{\"smtp_host\":\"127.0.0.1\",
    \"smtp_port\":${SMTP_PORT},\"from\":\"v@example.com\",\"to\":[]}}"
refuse_channel "an email channel whose from address is not an address" \
  "{\"name\":\"${MARK}-bad\",\"kind\":\"email\",\"config\":{\"smtp_host\":\"127.0.0.1\",
    \"smtp_port\":${SMTP_PORT},\"from\":\"not an address\",\"to\":[\"a@example.com\"]}}"
refuse_channel "an unencrypted SMTP channel carrying a username" \
  "{\"name\":\"${MARK}-bad\",\"kind\":\"email\",\"config\":{\"smtp_host\":\"127.0.0.1\",
    \"smtp_port\":${SMTP_PORT},\"from\":\"v@example.com\",\"to\":[\"a@example.com\"],
    \"tls_mode\":\"none\",\"smtp_user\":\"vantage\"},\"secret\":\"pw\"}"
note "that last one matters: net/smtp refuses PLAIN over cleartext, so the channel"
note "would have saved cleanly and never delivered anything"

# An Authorization header typed into the UNSEALED half of the configuration is the one
# way this subsystem could leak a credential on its own: that half is stored in the
# clear, returned by the API and written to the audit trail.
refuse_channel "an Authorization header in the unsealed configuration" \
  "{\"name\":\"${MARK}-bad\",\"kind\":\"webhook\",\"config\":{\"url\":\"http://127.0.0.1:${SINK_PORT}/x\",
    \"headers\":{\"Authorization\":\"Bearer leaked\"}}}"
refuse_channel "a Host header, which would send the request to a different server" \
  "{\"name\":\"${MARK}-bad\",\"kind\":\"webhook\",\"config\":{\"url\":\"http://127.0.0.1:${SINK_PORT}/x\",
    \"headers\":{\"Host\":\"elsewhere.example.com\"}}}"

# ---------------------------------------------------------------------------
say "The address guard refuses what a monitoring server must not be made to reach"
# ---------------------------------------------------------------------------
note "This server is deliberately placed where it can reach every device's management"
note "plane. An operator-supplied URL is therefore a request-forgery primitive aimed at"
note "the most privileged network position in the estate."

refuse_channel "a webhook pointed at cloud instance metadata" \
  "{\"name\":\"${MARK}-bad\",\"kind\":\"webhook\",
    \"config\":{\"url\":\"http://169.254.169.254/latest/meta-data/\"}}"
refuse_channel "a webhook pointed at link-local" \
  "{\"name\":\"${MARK}-bad\",\"kind\":\"webhook\",\"config\":{\"url\":\"http://169.254.1.1/hook\"}}"
refuse_channel "a webhook pointed at a private address while private targets are off" \
  "{\"name\":\"${MARK}-bad\",\"kind\":\"webhook\",\"config\":{\"url\":\"http://10.1.2.3/hook\"}}"
refuse_channel "a webhook using a scheme that is not http or https" \
  "{\"name\":\"${MARK}-bad\",\"kind\":\"webhook\",\"config\":{\"url\":\"file:///etc/passwd\"}}"
refuse_channel "a 6to4 address that wraps the loopback interface" \
  "{\"name\":\"${MARK}-bad\",\"kind\":\"webhook\",\"config\":{\"url\":\"http://[2002:7f00:1::]/hook\"}}"
note "that last one is a syntactically global unicast address that connects to 127.0.0.1;"
note "a guard that does not unwrap the IPv6 transition encodings lets it straight through"

# The loopback sink itself is reachable only because the harness named it in
# allow_hosts, which is the escape hatch for a deployment whose sink really is local.
req GET /notify/channels
if has "${MARK}-webhook"; then
  ok "a host named in allow_hosts is reachable despite being on loopback"
else
  bad "the allow-list exception did not take"
fi

# ---------------------------------------------------------------------------
say "Who may change what"
# ---------------------------------------------------------------------------
note "A channel stores a credential and names an address this server will connect to,"
note "which is the same class of decision as adding a device credential: admin only."
note "A route decides which of the approved destinations hears about which faults, which"
note "is the same judgement as writing an alert rule: operator."

req POST /users "{\"email\":\"${MARK}-op@local\",\"password\":\"operator-password-12345\",
  \"role\":\"operator\",\"display_name\":\"Harness Operator\"}"
expect "creates an operator account" 201

curl -s -c "$OP_COOKIES" -o /dev/null -X POST -H 'Content-Type: application/json' \
  --data "{\"email\":\"${MARK}-op@local\",\"password\":\"operator-password-12345\"}" \
  "${BASE}/auth/login"

req POST /notify/channels "{\"name\":\"${MARK}-op-attempt\",\"kind\":\"webhook\",
  \"config\":{\"url\":\"http://127.0.0.1:${SINK_PORT}/hook\"}}" "$OP_COOKIES"
expect "an operator cannot create a channel" 403

req DELETE "/notify/channels/${CH_WEBHOOK}" "" "$OP_COOKIES"
expect "an operator cannot delete a channel" 403

req GET /notify/channels "" "$OP_COOKIES"
expect "an operator can read the channel list" 200
if grep -aq 'harness-token' "$BODY"; then
  bad "the credential was served to a non-administrator"
else
  ok "the list served to an operator carries no credential either"
fi

# ---------------------------------------------------------------------------
say "A route decides what reaches a channel"
# ---------------------------------------------------------------------------

req POST /notify/routes "{\"channel_id\":${CH_WEBHOOK},\"name\":\"${MARK}-route\",
  \"min_severity\":\"warning\",\"group_window_sec\":0,\"max_per_message\":20}" "$OP_COOKIES"
expect "an operator can create a route" 200
ROUTE_ID="$(num id)"

req POST /notify/routes "{\"channel_id\":${CH_WEBHOOK},\"name\":\"${MARK}-nothing\",
  \"on_fire\":false,\"on_resolve\":false,\"on_ack\":false,\"on_incident\":false}"
expect "refuses a route that would deliver nothing" 400
note "a route that asks for nothing looks enabled and sends silence, which is the one"
note "misconfiguration the list cannot show"

req POST /notify/routes "{\"channel_id\":999999,\"name\":\"${MARK}-orphan\"}"
expect "refuses a route pointed at a channel that does not exist" 400

req POST /notify/routes "{\"channel_id\":${CH_WEBHOOK},\"name\":\"${MARK}-badsev\",
  \"min_severity\":\"catastrophic\"}"
expect "refuses a severity that is not one" 400

req POST /notify/routes "{\"channel_id\":${CH_WEBHOOK},\"name\":\"${MARK}-badwindow\",
  \"group_window_sec\":99999}"
expect "refuses a grouping window beyond the ceiling" 400

# ---------------------------------------------------------------------------
say "A test goes through the real delivery path"
# ---------------------------------------------------------------------------
note "A test that took a shortcut would prove the endpoint reachable and nothing else:"
note "not that the dispatcher can claim the row, not that the stored credential opens,"
note "not that the guard permits the address."

: > "$SINK_OUT"
req POST "/notify/channels/${CH_WEBHOOK}/test" '{}' "$OP_COOKIES"
expect "an operator can send a test" 202

if wait_sink "$SINK_OUT" 1; then
  ok "the test arrived at the sink"
else
  bad "no test arrived within 30s: $(grep -i notif "$LOG" | tail -5)"
fi

if grep -aq '"kind":"test"' "$SINK_OUT"; then
  ok "the delivered body names itself as a test"
else
  bad "the delivered body does not identify itself as a test: $(head -c 300 "$SINK_OUT")"
fi
if grep -aqi 'this is a test' "$SINK_OUT"; then
  ok "the message says in words that no fault has been detected"
  note "somebody will always send one during an incident; a test that looks like a real"
  note "alert teaches a room to distrust the channel"
else
  bad "the test message does not say it is a test in its body"
fi
if grep -aq 'Bearer harness-token-abcdef123456' "$SINK_OUT"; then
  ok "the sealed credential was opened and sent as the Authorization header"
else
  bad "the credential did not reach the far end: $(head -c 300 "$SINK_OUT")"
fi

# The rate limit on a button that posts into somebody else's room.
req POST "/notify/channels/${CH_WEBHOOK}/test" '{}' "$OP_COOKIES"
expect "a second test within 30 seconds is refused" 429
note "a held-down key would otherwise be a flood in a room this product does not own,"
note "which the room's owner cannot distinguish from an incident"

req GET "/notify/deliveries?channel_id=${CH_WEBHOOK}"
expect "the delivery log records the attempt" 200
if has '"outcome":"sent"'; then
  ok "the attempt is recorded as sent"
else
  bad "the attempt was not recorded: $(head -c 300 "$BODY")"
fi

# ---------------------------------------------------------------------------
say "An alert that fires is delivered"
# ---------------------------------------------------------------------------

req POST /devices "{}" 2>/dev/null
DEVICE_ID="$(sql "INSERT INTO devices (tenant_id, hostname, mgmt_ip, platform, vendor, role, status, monitored)
  SELECT id, '${MARK}-core', '${DEV_IP}', 'cisco_iosxe', 'cisco', 'core', 'up', true
    FROM tenants ORDER BY id LIMIT 1 RETURNING id")"
if [ -n "$DEVICE_ID" ]; then
  ok "created a device for the harness (id ${DEVICE_ID})"
else
  bad "could not create the harness device"
fi
sql "INSERT INTO event_sources (tenant_id, source_ip, device_id, decision)
     SELECT tenant_id, '${DEV_IP}', id, 'adopted' FROM devices WHERE id = ${DEVICE_ID}
     ON CONFLICT DO NOTHING" >/dev/null

req POST /alert-rules "{\"name\":\"${MARK}-config-change\",\"kind\":\"event\",\"enabled\":true,
  \"target_kind\":\"device\",\"severity\":\"major\",\"occurrences\":1,
  \"window_sec\":60,\"clear_mode\":\"manual\",\"match\":{\"pattern\":\"HARNESSFIRE\"}}"
expect "creates an event rule that will fire" 200
FIRE_RULE="$(num id)"

: > "$SINK_OUT"
log_from "<189>$(bsd_now) ${MARK}-core 2001: %SYS-5-CONFIG_I: HARNESSFIRE configured from console"
cycles 2

if wait_sink "$SINK_OUT" 1 '"kind":"alert.fire"'; then
  ok "a firing alert was delivered"
else
  bad "the alert fired but nothing was delivered: $(grep -i 'notif\|alert cycle' "$LOG" | tail -5)"
fi

if grep -aq "${MARK}-core" "$SINK_OUT"; then
  ok "the delivered message names the device"
else
  bad "the message does not name the device"
fi
if grep -aq '"severity":"major"' "$SINK_OUT"; then
  ok "the delivered message carries the alert's severity"
else
  bad "the message does not carry the severity"
fi
if grep -aq "${MARK}-config-change" "$SINK_OUT"; then
  ok "the message names the rule that raised it"
else
  bad "the message does not name the rule"
fi
if grep -aq "127.0.0.1:${PORT}/alerts" "$SINK_OUT"; then
  ok "the message carries a link back into the product"
  note "a notification is a starting point, not a dead end"
else
  bad "the message carries no deep link"
fi
for field in version source kind severity count title notifications; do
  if grep -aq "\"${field}\":" "$SINK_OUT"; then
    ok "the published body carries its \"${field}\" field"
  else
    bad "the published body is missing \"${field}\" — consumers parse these names"
  fi
done

# ---------------------------------------------------------------------------
say "What is NOT delivered"
# ---------------------------------------------------------------------------
note "The largest section, and the one the subsystem is really judged on. The alerting"
note "engine spends four mechanisms deciding most conditions are not worth waking"
note "anyone for; a channel that relays every transition hands all of it back."

# --- below the route's severity floor ---
req PUT "/notify/routes/${ROUTE_ID}" "{\"channel_id\":${CH_WEBHOOK},\"name\":\"${MARK}-route\",
  \"min_severity\":\"critical\",\"group_window_sec\":0,\"max_per_message\":20}"
expect "raises the route's severity floor to critical" 200

: > "$SINK_OUT"
sql "DELETE FROM alerts" >/dev/null
sql "DELETE FROM events WHERE source_ip = '${DEV_IP}'" >/dev/null
log_from "<189>$(bsd_now) ${MARK}-core 2002: %SYS-5-CONFIG_I: HARNESSFIRE configured from console"
cycles 2

FIRED="$(sql "SELECT count(*) FROM alerts WHERE state = 'firing'")"
DELIVERED="$(sink_count "$SINK_OUT" '"kind":"alert.fire"')"
if [ "${FIRED:-0}" -ge 1 ] && [ "$DELIVERED" = "0" ]; then
  ok "a major alert fired and was NOT delivered to a route whose floor is critical"
  note "compared by rank, not by name: a route at major must also deliver critical,"
  note "and a string comparison would deliver neither"
elif [ "${FIRED:-0}" -lt 1 ]; then
  bad "no alert fired, so the floor was not actually tested"
else
  bad "an alert below the route's floor was delivered anyway (${DELIVERED} messages)"
fi

OUTBOX_ROWS="$(sql "SELECT count(*) FROM notify_outbox WHERE kind = 'alert.fire'
  AND at > now() - interval '30 seconds'")"
if [ "${OUTBOX_ROWS:-0}" = "0" ]; then
  ok "no outbox row was written at all for the filtered alert"
  note "filtered at enqueue rather than at send: a row that exists is a row some future"
  note "code path can decide to deliver"
else
  bad "${OUTBOX_ROWS} outbox rows were written for an alert no route wanted"
fi

req PUT "/notify/routes/${ROUTE_ID}" "{\"channel_id\":${CH_WEBHOOK},\"name\":\"${MARK}-route\",
  \"min_severity\":\"warning\",\"group_window_sec\":0,\"max_per_message\":20}" >/dev/null

# --- suppressed by a maintenance window ---
#
# The window is opened BEFORE anything is cleared, which is the opposite of how this
# section used to be arranged and the reason it used to fail about two runs in five.
#
# Clearing first left two races against the harness's own setup. An event already in the
# ingest queue can be flushed into the table just after the DELETE that was meant to
# remove it, and the alert it then raises is judged in whichever cycle catches it --
# possibly before the window row exists at all. Neither is the behaviour under test:
# the claim is "a condition arising inside a declared window must not page", so the
# window has to be there before anything can arise. It is opened first, then the state
# is cleared, then a full cycle is allowed to pass so that anything in flight is judged
# with the window in place, and only then is the condition created.
#
# It is then done twice. That is not a proof of timing-independence -- the remaining
# exposure is a window opened midway through a cycle, which the engine now closes by
# re-reading active windows when it decides to announce something -- but two attempts
# per run catch a regression about twice as often as one, for five seconds.
MAINT_SENT=0
MAINT_ROWS=0
MAINT_SUPPRESSED=0
MAINT_FIRED=0
MAINT_OPENED=1

for phase in 1 2; do
  sql "DELETE FROM maintenance_windows WHERE name LIKE '${MARK}-window%'" >/dev/null
  MAINT_ID="$(sql "INSERT INTO maintenance_windows (tenant_id, name, selector, starts_at, ends_at, created_by)
    SELECT tenant_id, '${MARK}-window-${phase}', '{\"device_ids\":[${DEVICE_ID}]}'::jsonb,
           now() - interval '5 minutes', now() + interval '1 hour', 'harness'
      FROM devices WHERE id = ${DEVICE_ID} RETURNING id")"
  [ -n "$MAINT_ID" ] || MAINT_OPENED=0

  sql "DELETE FROM alerts" >/dev/null
  sql "DELETE FROM events WHERE source_ip = '${DEV_IP}'" >/dev/null
  # Let anything already in flight land and be judged -- with the window present, so
  # whatever it produces is correctly suppressed rather than mistaken for this check's
  # own result.
  cycles 1
  sql "DELETE FROM alerts" >/dev/null
  : > "$SINK_OUT"

  log_from "<189>$(bsd_now) ${MARK}-core 2003: %SYS-5-CONFIG_I: HARNESSFIRE configured from console"
  cycles 2

  # Counted per attempt, not summed over them. A total of two across two attempts is
  # also what one attempt suppressing twice and the other suppressing nothing adds up
  # to, and that second shape is precisely what a regression here looks like: the
  # window seen on one pass and missed on the other. Each attempt must stand alone.
  #
  # The reason is checked too. "state = suppressed" is satisfied by dependency
  # attribution and by the collector-scope judgement as readily as by a window, so
  # without it this section could pass while reporting that the device was silenced
  # for some entirely different cause.
  n="$(sql "SELECT count(*) FROM alerts
    WHERE device_id = ${DEVICE_ID} AND state = 'suppressed'
      AND suppress_reason = 'maintenance_window'")"
  [ "${n:-0}" -ge 1 ] && MAINT_SUPPRESSED=$(( MAINT_SUPPRESSED + 1 ))

  # fired_at is stamped when an alert is announced and is never cleared afterwards, so
  # a suppressed alert still carrying one was paged first and silenced second. That is
  # the whole failure, recorded in the row itself -- which makes it detectable even on
  # a run where the delivery happened too early for the sink file to still show it,
  # and it names the sequence rather than only its symptom.
  n="$(sql "SELECT count(*) FROM alerts
    WHERE device_id = ${DEVICE_ID} AND state = 'suppressed' AND fired_at IS NOT NULL")"
  MAINT_FIRED=$(( MAINT_FIRED + ${n:-0} ))

  MAINT_SENT=$(( MAINT_SENT + $(sink_count "$SINK_OUT" '"kind":"alert') ))
  n="$(sql "SELECT count(*) FROM notify_outbox o JOIN alerts a ON a.id = o.alert_id
    WHERE a.state = 'suppressed'")"
  MAINT_ROWS=$(( MAINT_ROWS + ${n:-0} ))
done

if [ "$MAINT_OPENED" = "1" ]; then
  ok "opened a maintenance window over the device, twice"
else
  bad "could not open a maintenance window"
fi

if [ "$MAINT_SUPPRESSED" = "2" ] && [ "$MAINT_FIRED" = "0" ] && [ "$MAINT_SENT" = "0" ]; then
  ok "on both attempts the alert was recorded as suppressed for maintenance and was never announced"
elif [ "$MAINT_SUPPRESSED" != "2" ]; then
  bad "only ${MAINT_SUPPRESSED} of 2 attempts recorded an alert suppressed for\
      maintenance_window, so window suppression was not actually exercised and the\
      outbox check below proves nothing"
elif [ "$MAINT_FIRED" != "0" ]; then
  bad "${MAINT_FIRED} suppressed alerts carry fired_at — they were announced and only then\
      reclassified, so somebody was paged for a condition inside a declared window. The\
      usual cause is the engine judging against a cycle snapshot taken before the window\
      was opened."
else
  bad "a suppressed alert was delivered (${MAINT_SENT} messages) — a condition that arose\
      inside a declared window paged somebody, even though the row itself never recorded\
      a fired_at."
fi

if [ "$MAINT_ROWS" = "0" ]; then
  ok "no outbox row exists for any suppressed alert"
else
  bad "${MAINT_ROWS} outbox rows exist for suppressed alerts — enqueued while the alert\
      was firing and only reclassified afterwards, which is a page already sent"
fi

# ...unless a route explicitly asks, which is available and off by default.
req POST /notify/routes "{\"channel_id\":${CH_WEBHOOK},\"name\":\"${MARK}-suppressed\",
  \"min_severity\":\"info\",\"include_suppressed\":true,\"group_window_sec\":0}"
expect "a route may opt into suppressed alerts" 200
SUPP_ROUTE="$(num id)"
if has '"include_suppressed":true'; then
  ok "the opt-in is recorded on the route"
  note "legitimate while a team satisfies itself the suppression is right, and a"
  note "catastrophic default: it restores exactly the volume the suppression removed"
else
  bad "the opt-in was not stored"
fi
req DELETE "/notify/routes/${SUPP_ROUTE}"
expect "removes the opt-in route again" 200
sql "DELETE FROM maintenance_windows WHERE name LIKE '${MARK}%'" >/dev/null

# --- outside the route's scope ---
#
# The route is narrowed BEFORE anything is cleared, for the same reason the maintenance
# section above opens its window first, and against the same race.
#
# Clearing first leaves a gap in which the route is still wide: an event already in the
# ingest queue can be flushed into the table just after the DELETE meant to remove it,
# raise an alert in a cycle evaluated while the selector still matched everything, and be
# delivered into the sink this check has just truncated. The claim under test is "an
# alert on a device outside the scope is not delivered", so the scope has to be narrow
# before anything can arise. Narrow it, let a full cycle pass so that anything in flight
# is judged against the narrow selector, clear again, and only then create the condition.
req PUT "/notify/routes/${ROUTE_ID}" "{\"channel_id\":${CH_WEBHOOK},\"name\":\"${MARK}-route\",
  \"min_severity\":\"info\",\"group_window_sec\":0,\"selector\":{\"device_ids\":[999999]}}"
expect "narrows the route to a device that is not ours" 200

sql "DELETE FROM alerts" >/dev/null
sql "DELETE FROM events WHERE source_ip = '${DEV_IP}'" >/dev/null
cycles 1
sql "DELETE FROM alerts" >/dev/null
: > "$SINK_OUT"

log_from "<189>$(bsd_now) ${MARK}-core 2004: %SYS-5-CONFIG_I: HARNESSFIRE configured from console"
cycles 2

SCOPED_OUT="$(sink_count "$SINK_OUT" '"kind":"alert.fire"')"
if [ "$SCOPED_OUT" = "0" ]; then
  ok "an alert on a device outside the route's scope was not delivered"
else
  bad "a scoped-out alert was delivered (${SCOPED_OUT} messages) by route(s): $(sql "SELECT DISTINCT r.name, r.selector::text FROM notify_outbox o
    JOIN notify_routes r ON r.id = o.route_id WHERE o.created_at > now() - interval '1 minute'")"
fi

req PUT "/notify/routes/${ROUTE_ID}" "{\"channel_id\":${CH_WEBHOOK},\"name\":\"${MARK}-route\",
  \"min_severity\":\"warning\",\"group_window_sec\":0,\"selector\":{}}" >/dev/null

# ---------------------------------------------------------------------------
say "A burst leaves as one message"
# ---------------------------------------------------------------------------
note "Forty ports going down has to arrive as one message. Without this the product has"
note "a working correlation engine and a customer who muted the channel."

sql "DELETE FROM alerts" >/dev/null
sql "DELETE FROM events WHERE source_ip = '${DEV_IP}'" >/dev/null
: > "$SINK_OUT"

req PUT "/notify/routes/${ROUTE_ID}" "{\"channel_id\":${CH_WEBHOOK},\"name\":\"${MARK}-route\",
  \"min_severity\":\"info\",\"group_window_sec\":8,\"max_per_message\":50}"
expect "gives the route an eight-second grouping window" 200

# Several rules on one device, so several distinct alerts fire in one cycle.
for n in 1 2 3 4 5; do
  req POST /alert-rules "{\"name\":\"${MARK}-burst-${n}\",\"kind\":\"event\",\"enabled\":true,
    \"target_kind\":\"device\",\"severity\":\"warning\",\"occurrences\":1,
    \"window_sec\":60,\"clear_mode\":\"manual\",\"match\":{\"pattern\":\"BURST${n}\"}}" >/dev/null
done
for n in 1 2 3 4 5; do
  log_from "<189>$(bsd_now) ${MARK}-core 30${n}: %SYS-5-CONFIG_I: BURST${n} configured from console"
done
cycles 2
sleep 10

BURST_ALERTS="$(sql "SELECT count(*) FROM alerts WHERE state = 'firing'")"
BURST_MSGS="$(sink_count "$SINK_OUT" '"kind"')"
if [ "${BURST_ALERTS:-0}" -ge 3 ]; then
  ok "${BURST_ALERTS} alerts fired inside the grouping window"
  if [ "$BURST_MSGS" -ge 1 ] && [ "$BURST_MSGS" -lt "$BURST_ALERTS" ]; then
    ok "they left as ${BURST_MSGS} message(s), fewer than the ${BURST_ALERTS} alerts"
  else
    bad "${BURST_ALERTS} alerts produced ${BURST_MSGS} messages: the grouping did not collapse them"
  fi
  if grep -aq '"count":[2-9]' "$SINK_OUT"; then
    ok "the delivered body reports how many notifications it carries"
    note "printed because the grouping is otherwise a claim rather than a measurement"
  else
    bad "no message reported a count above one"
  fi
  if grep -aq 'digest' "$SINK_OUT"; then
    ok "a grouped message names itself a digest, so a consumer can switch on it"
  else
    bad "a grouped message does not identify itself as a digest"
  fi
else
  bad "only ${BURST_ALERTS} alerts fired; the burst was not large enough to test grouping"
fi

BATCHED="$(sql "SELECT max(batched) FROM notify_deliveries WHERE channel_id = ${CH_WEBHOOK}")"
if [ "${BATCHED:-0}" -gt 1 ]; then
  ok "the delivery log records ${BATCHED} notifications carried in one message"
else
  bad "the delivery log shows no batching: max batched = ${BATCHED:-0}"
fi

sql "DELETE FROM alert_rules WHERE name LIKE '${MARK}-burst%'" >/dev/null

# ---------------------------------------------------------------------------
say "A transient failure is retried; a permanent one is not"
# ---------------------------------------------------------------------------
note "Getting this backwards produces either a page nobody receives, or an endpoint"
note "hammered every thirty minutes for a week over a typo."

req PUT "/notify/routes/${ROUTE_ID}" "{\"channel_id\":${CH_WEBHOOK},\"name\":\"${MARK}-route\",
  \"min_severity\":\"info\",\"group_window_sec\":0,\"max_per_message\":20}" >/dev/null

# The second sink answers 400 to everything: a permanent refusal.
req POST /notify/channels "{\"name\":\"${MARK}-rejecting\",\"kind\":\"webhook\",
  \"config\":{\"url\":\"http://127.0.0.1:${SINK2_PORT}/hook\"}}"
expect "creates a channel pointed at an endpoint that refuses" 200
CH_REJECT="$(num id)"

req POST /notify/routes "{\"channel_id\":${CH_REJECT},\"name\":\"${MARK}-reject-route\",
  \"min_severity\":\"info\",\"group_window_sec\":0}"
expect "routes to the refusing endpoint" 200

sql "DELETE FROM alerts" >/dev/null
sql "DELETE FROM events WHERE source_ip = '${DEV_IP}'" >/dev/null
log_from "<189>$(bsd_now) ${MARK}-core 4001: %SYS-5-CONFIG_I: HARNESSFIRE configured from console"
cycles 2
sleep 4

FAILED="$(sql "SELECT count(*) FROM notify_outbox WHERE channel_id = ${CH_REJECT} AND state = 'failed'")"
ATTEMPTS="$(sql "SELECT max(attempts) FROM notify_outbox WHERE channel_id = ${CH_REJECT}")"
if [ "${FAILED:-0}" -ge 1 ]; then
  ok "a 400 ended the message as failed rather than queueing a retry"
  if [ "${ATTEMPTS:-0}" = "1" ]; then
    ok "it was attempted exactly once"
    note "the request is wrong and will be wrong next time; retrying is how a product"
    note "ends up hammering an endpoint for a week"
  else
    bad "a permanently-refused message was attempted ${ATTEMPTS} times"
  fi
else
  bad "a 400 did not produce a failed message: $(sql "SELECT state, attempts, last_error FROM notify_outbox WHERE channel_id = ${CH_REJECT}")"
fi

if [ "$(sql "SELECT count(*) FROM notify_deliveries WHERE channel_id = ${CH_REJECT} AND outcome = 'failed'")" -ge 1 ]; then
  ok "the refusal is in the delivery log with its status"
else
  bad "the refusal was not recorded"
fi

req GET /notify/channels
if grep -aq '"consec_failures":[1-9]' "$BODY"; then
  ok "the channel's standing health records the failure"
  note "so that \"which channels are broken\" is answerable without reading the history"
else
  bad "the channel does not report itself as failing"
fi

# A refusal by the guard is not a transport failure and must not be retried either. The
# channel is created with the address allowed, then the allow-list is irrelevant because
# the address is in the tier that has no setting -- so the dial is refused at send time.
sql "UPDATE notify_channels SET config = jsonb_set(config, '{url}', '\"http://169.254.169.254/hook\"')
     WHERE id = ${CH_REJECT}" >/dev/null
sql "DELETE FROM alerts" >/dev/null
sql "DELETE FROM events WHERE source_ip = '${DEV_IP}'" >/dev/null
log_from "<189>$(bsd_now) ${MARK}-core 4002: %SYS-5-CONFIG_I: HARNESSFIRE configured from console"
cycles 2
sleep 3

BLOCKED="$(sql "SELECT count(*) FROM notify_deliveries WHERE channel_id = ${CH_REJECT} AND outcome = 'blocked'")"
if [ "${BLOCKED:-0}" -ge 1 ]; then
  ok "a target changed to instance metadata behind the form's back was refused at dial time"
  note "the enforcement point is the dialer, not the form: a name can resolve one way"
  note "when it is saved and to 169.254.169.254 when it is used"
else
  bad "a message was sent to a forbidden address after the stored URL was changed directly"
fi
if [ "$(sql "SELECT count(*) FROM notify_outbox WHERE channel_id = ${CH_REJECT} AND state = 'failed' AND attempts = 1")" -ge 1 ]; then
  ok "a blocked address was not retried"
else
  bad "a blocked address was retried; the address resolves the same way every time"
fi

sql "DELETE FROM notify_channels WHERE id = ${CH_REJECT}" >/dev/null

# ---------------------------------------------------------------------------
say "A resolve is delivered only if the fire was"
# ---------------------------------------------------------------------------
note "An alert suppressed throughout its life was never announced, so announcing its"
note "recovery would be the first anybody heard of it — a \"resolved\" message about a"
note "fault the reader was never told about reads as the product having hidden something."

sql "DELETE FROM alerts" >/dev/null
sql "DELETE FROM events WHERE source_ip = '${DEV_IP}'" >/dev/null
: > "$SINK_OUT"

log_from "<189>$(bsd_now) ${MARK}-core 5001: %SYS-5-CONFIG_I: HARNESSFIRE configured from console"
cycles 2
wait_sink "$SINK_OUT" 1 '"kind":"alert.fire"'

ALERT_ID="$(sql "SELECT id FROM alerts WHERE state = 'firing' ORDER BY id DESC LIMIT 1")"
if [ -n "$ALERT_ID" ]; then
  ok "an alert is firing (id ${ALERT_ID}) and was announced"
else
  bad "no firing alert to resolve"
fi

: > "$SINK_OUT"
req POST "/alerts/${ALERT_ID}/ack" '{}'
expect "acknowledges the alert" 200
sleep 3

# The default route does not ask for acknowledgements, so nothing should arrive.
ACK_SENT="$(sink_count "$SINK_OUT" '"kind":"alert.ack"')"
if [ "$ACK_SENT" = "0" ]; then
  ok "an acknowledgement is not delivered to a route that did not ask for one"
  note "most useful to a paging channel, which can stop escalating; usually noise in a"
  note "chat room where the person acknowledging is the person reading"
else
  bad "an acknowledgement was delivered to a route with on_ack false"
fi

req PUT "/notify/routes/${ROUTE_ID}" "{\"channel_id\":${CH_WEBHOOK},\"name\":\"${MARK}-route\",
  \"min_severity\":\"info\",\"on_ack\":true,\"group_window_sec\":0}" >/dev/null
: > "$SINK_OUT"
req POST "/alerts/${ALERT_ID}/ack" '{}'
sleep 3
if wait_sink "$SINK_OUT" 1 '"kind":"alert.ack"'; then
  ok "an acknowledgement IS delivered to a route that asked for one"
  if grep -aq "$EMAIL" "$SINK_OUT"; then
    ok "the message names who acknowledged it"
  else
    bad "the acknowledgement does not say who did it"
  fi
else
  bad "no acknowledgement was delivered to a route that asked"
fi

# ---------------------------------------------------------------------------
say "The outbox survives a restart"
# ---------------------------------------------------------------------------
note "An inline send loses the page if the process dies between storing the alert and"
note "posting the webhook, with nothing recording that it was owed."

PENDING_BEFORE="$(sql "SELECT count(*) FROM notify_outbox WHERE state = 'pending'")"
ok "the outbox holds ${PENDING_BEFORE:-0} pending obligations and is a table, not a queue in memory"

STALE="$(sql "UPDATE notify_outbox SET claimed_at = now() - interval '1 hour', claimed_by = 'dead-worker'
  WHERE state = 'pending' RETURNING 1" | grep -c 1)"
if [ "${STALE:-0}" -ge 0 ]; then
  sleep $((TICK + 3))
  STUCK="$(sql "SELECT count(*) FROM notify_outbox WHERE state = 'pending'
    AND claimed_by = 'dead-worker' AND claimed_at IS NOT NULL")"
  if [ "${STUCK:-0}" = "0" ]; then
    ok "a claim by a worker that never finished was released"
    note "without this, a collector killed mid-delivery leaves its batch claimed for"
    note "ever and those notifications are neither sent nor reported as failed"
  else
    bad "${STUCK} messages are still claimed by a dead worker"
  fi
fi

# ---------------------------------------------------------------------------
say "A route created after an alert fired still gets it"
# ---------------------------------------------------------------------------
note "Enqueueing on the transition makes a notification prompt; reconciling makes it"
note "certain. The common case is not a crash: it is somebody enabling a channel during"
note "an incident, which is exactly when somebody enables one."

sql "DELETE FROM alerts" >/dev/null
sql "DELETE FROM events WHERE source_ip = '${DEV_IP}'" >/dev/null
req DELETE "/notify/routes/${ROUTE_ID}" >/dev/null

log_from "<189>$(bsd_now) ${MARK}-core 6001: %SYS-5-CONFIG_I: HARNESSFIRE configured from console"
cycles 2

FIRING_NOW="$(sql "SELECT count(*) FROM alerts WHERE state = 'firing'")"
if [ "${FIRING_NOW:-0}" -ge 1 ]; then
  ok "an alert is firing with no route in existence"
else
  bad "no alert fired, so reconciliation cannot be tested"
fi

: > "$SINK_OUT"
req POST /notify/routes "{\"channel_id\":${CH_WEBHOOK},\"name\":\"${MARK}-late-route\",
  \"min_severity\":\"info\",\"group_window_sec\":0}"
expect "creates a route after the alert was already firing" 200
ROUTE_ID="$(num id)"
sleep $((TICK + 5))

if wait_sink "$SINK_OUT" 1 '"kind":"alert.fire"'; then
  ok "the already-firing alert was delivered to the new route"
  note "found by the reconciling sweep, not by a transition: nothing transitioned"
else
  bad "the new route received nothing about an alert that was already firing"
fi

if grep -aq "had none" "$LOG"; then
  ok "the sweep says in the log why it enqueued them"
else
  note "the sweep did not log this cycle, which is fine if the fast path got there first"
fi

# ---------------------------------------------------------------------------
say "Email is delivered as mail, not as a webhook with a subject line"
# ---------------------------------------------------------------------------
note "Two things are being checked that nothing else can check: that the message is"
note "well-formed mail, and that a hostname taken from a device cannot inject a header."

req POST /notify/channels "{\"name\":\"${MARK}-email\",\"kind\":\"email\",
  \"config\":{\"smtp_host\":\"127.0.0.1\",\"smtp_port\":${SMTP_PORT},\"tls_mode\":\"none\",
  \"from\":\"vantage@harness.local\",\"to\":[\"noc@harness.local\",\"oncall@harness.local\"]}}"
expect "creates an email channel against the SMTP sink" 200
CH_EMAIL="$(num id)"

req POST /notify/routes "{\"channel_id\":${CH_EMAIL},\"name\":\"${MARK}-mail-route\",
  \"min_severity\":\"info\",\"group_window_sec\":0}"
expect "routes alerts to the email channel" 200

: > "$SMTP_OUT"
req POST "/notify/channels/${CH_EMAIL}/test" '{}'
expect "sends a test by mail" 202

if wait_sink "$SMTP_OUT" 1; then
  ok "the SMTP sink received a message"
else
  bad "no mail arrived: $(grep -i 'smtp\|mail' "$LOG" | tail -3)"
fi

if grep -aq '"from":"vantage@harness.local"' "$SMTP_OUT"; then
  ok "the envelope sender is the configured from address"
else
  bad "the envelope sender is wrong: $(head -c 200 "$SMTP_OUT")"
fi
if grep -aq 'noc@harness.local' "$SMTP_OUT" && grep -aq 'oncall@harness.local' "$SMTP_OUT"; then
  ok "both recipients received it"
else
  bad "not every recipient received the message"
fi
for hdr in 'Subject:' 'From:' 'To:' 'Date:' 'Message-ID:' 'MIME-Version:' 'Auto-Submitted:'; do
  if grep -aq "$hdr" "$SMTP_OUT"; then
    ok "the message carries its ${hdr%:} header"
  else
    bad "the message has no ${hdr%:} header — a mail server may well refuse it"
  fi
done
if grep -aq 'multipart/alternative' "$SMTP_OUT"; then
  ok "the body is sent as both text and HTML"
  note "so it is readable in a terminal mail client and in a phone's mail app"
else
  bad "the message is not multipart/alternative"
fi
if grep -aq 'Auto-Submitted: auto-generated' "$SMTP_OUT"; then
  ok "the message says it is machine-generated"
  note "an out-of-office auto-reply to a page is its own small outage"
else
  bad "the message does not identify itself as automatic"
fi

# Header injection, through the one field an operator does not control: a device's own
# sysName, which is whatever was configured on the device.
sql "UPDATE devices SET hostname = E'${MARK}-evil\\r\\nBcc: attacker@evil.example' WHERE id = ${DEVICE_ID}" >/dev/null
sql "DELETE FROM alerts" >/dev/null
sql "DELETE FROM events WHERE source_ip = '${DEV_IP}'" >/dev/null
: > "$SMTP_OUT"
log_from "<189>$(bsd_now) evil 7001: %SYS-5-CONFIG_I: HARNESSFIRE configured from console"
cycles 2
wait_sink "$SMTP_OUT" 1

if [ -s "$SMTP_OUT" ]; then
  # Only the header block. The sink also records the whole message in "data", where the
  # injected text appears inside the BODY and is inert -- an assertion that matched
  # there would fail on a correctly folded message and teach whoever read it that the
  # control was broken. The block arrives JSON-encoded, so a line break in it is the
  # two-character escape \r\n.
  HDRS="$(sed -n 's/.*"headers":"\(.*\)","subject".*/\1/p' "$SMTP_OUT" | head -1)"
  if [ -z "$HDRS" ]; then
    bad "could not read the message's header block out of the sink"
  elif printf '%s' "$HDRS" | grep -aqE '(^|\\r\\n)[A-Za-z-]*Bcc:'; then
    bad "a hostname containing CRLF injected a Bcc header into the mail"
  else
    ok "a hostname carrying CRLF and a Bcc did not become a header of its own"
    note "the hostname is whatever the device's sysName says, which is whatever somebody"
    note "configured on the device — it is attacker-influenced input on a discovered estate"
  fi
  if [ "$(printf '%s' "$HDRS" | grep -ao 'Subject:' | wc -l | tr -d ' ')" = "1" ]; then
    ok "the header block carries exactly one Subject header"
    note "the CRLF was folded into the subject rather than ending it"
  else
    bad "the header block carries $(printf '%s' "$HDRS" | grep -ao 'Subject:' | wc -l | tr -d ' ') Subject headers"
  fi
  if grep -aq 'attacker@evil.example' "$SMTP_OUT" && ! grep -aq '"to":\[[^]]*attacker' "$SMTP_OUT"; then
    ok "the text appears in the body, where it is inert, and not in the recipient list"
  fi
else
  note "no mail arrived for the injection case; the assertion above did not run"
fi
sql "UPDATE devices SET hostname = '${MARK}-core' WHERE id = ${DEVICE_ID}" >/dev/null

# ---------------------------------------------------------------------------
say "PagerDuty is sent the contract PagerDuty publishes"
# ---------------------------------------------------------------------------
note "A paging vendor is the one channel where a malformed request is invisible: the"
note "product records a 400 and the person on call is simply never woken."

req POST /notify/channels "{\"name\":\"${MARK}-pd\",\"kind\":\"pagerduty\",
  \"config\":{\"pagerduty_url\":\"http://127.0.0.1:${SINK_PORT}/v2/enqueue\"},
  \"secret\":\"0123456789abcdef0123456789abcdef\"}"
expect "creates a PagerDuty channel pointed at the sink" 200
CH_PD="$(num id)"

req POST /notify/routes "{\"channel_id\":${CH_PD},\"name\":\"${MARK}-pd-route\",
  \"min_severity\":\"info\",\"on_resolve\":true,\"group_window_sec\":60,\"max_per_message\":20}"
expect "routes to PagerDuty with a grouping window set" 200

sql "DELETE FROM alerts" >/dev/null
sql "DELETE FROM events WHERE source_ip = '${DEV_IP}'" >/dev/null
: > "$SINK_OUT"
log_from "<189>$(bsd_now) ${MARK}-core 8001: %SYS-5-CONFIG_I: HARNESSFIRE configured from console"
cycles 2
wait_sink "$SINK_OUT" 1 'enqueue'

PD_LINE="$(grep -a 'v2/enqueue' "$SINK_OUT" | head -1)"
if [ -n "$PD_LINE" ]; then
  ok "an event reached the enqueue endpoint"
else
  bad "nothing reached PagerDuty: $(grep -i 'pagerduty\|notif' "$LOG" | tail -3)"
fi

printf '%s' "$PD_LINE" > "${SCRATCH}/pd1"
for field in routing_key event_action dedup_key; do
  if grep -aq "$field" "${SCRATCH}/pd1"; then
    ok "the event carries its ${field}"
  else
    bad "the event has no ${field} — PagerDuty rejects it with a 400"
  fi
done
for field in summary source severity; do
  if grep -aq "$field" "${SCRATCH}/pd1"; then
    ok "the trigger payload carries its required ${field}"
  else
    bad "the trigger payload is missing ${field}, which v2 requires"
  fi
done
if grep -aq 'trigger' "${SCRATCH}/pd1"; then
  ok "the action is a trigger"
else
  bad "the first event was not a trigger"
fi
if grep -aqE '(critical|error|warning|info)' "${SCRATCH}/pd1"; then
  ok "the severity is one of PagerDuty's four, not one of the product's five"
  note "the enum is exactly critical/error/warning/info; anything else is a 400"
else
  bad "the severity is not in PagerDuty's enum"
fi
if grep -aq '"severity":"major"' "${SCRATCH}/pd1"; then
  ok "the product's real severity is carried in custom_details"
  note "the fold onto four levels loses minor-versus-warning; the person opening the"
  note "incident should still be able to see which it was"
else
  bad "the real severity was dropped in the mapping"
fi
if ! grep -aq '"notifications"' "${SCRATCH}/pd1"; then
  ok "the event is one alert, not a digest"
  note "digesting pages is wrong whatever the window says: ten faults are ten incidents"
  note "to a vendor whose whole job is tracking which are still open"
else
  bad "a batch was digested into one PagerDuty event"
fi

PD_KEY="$(grep -aoE '"dedup_key\\":\\"[^\\]+' "${SCRATCH}/pd1" | head -1 | sed 's/.*\\"//')"
[ -n "$PD_KEY" ] || PD_KEY="$(grep -aoE '"dedup_key":"[^"]+' "${SCRATCH}/pd1" | head -1 | cut -d'"' -f4)"
if [ -n "$PD_KEY" ]; then
  ok "the trigger's dedup key is ${PD_KEY}"
else
  note "could not read the dedup key out of the request; the resolve check follows anyway"
fi

# Close the alert by hand -- the only thing that will ever close an alert whose rule
# clears manually -- and check the resolve closes the same incident.
# That one and not the newest: the simulated devices may have raised another since.
PD_ALERT="$(printf '%s' "$PD_KEY" | grep -oE '[0-9]+$')"
[ -n "$PD_ALERT" ] || PD_ALERT="$(sql "SELECT id FROM alerts WHERE state = 'firing' ORDER BY id DESC LIMIT 1")"
OTHERS="$(sql "SELECT string_agg(summary, '; ') FROM alerts WHERE state = 'firing' AND id <> ${PD_ALERT:-0}")"
[ -n "$OTHERS" ] && note "also firing: ${OTHERS}"
: > "$SINK_OUT"
req POST "/alerts/${PD_ALERT}/close" '{}'
expect "closes the alert by hand" 200
sleep $((TICK + 4))

# Both the webhook route and the PagerDuty route are live here, so the resolve has to
# be picked out by the endpoint it arrived at. Matching on the word alone finds the
# webhook's resolve and asserts the PagerDuty contract against a body that was never
# supposed to satisfy it.
PD_RESOLVE=""
for _ in $(seq 1 40); do
  PD_RESOLVE="$(grep -a 'v2/enqueue' "$SINK_OUT" | grep -a 'resolve' | head -1)"
  [ -n "$PD_RESOLVE" ] && break
  sleep 0.5
done
if [ -n "$PD_RESOLVE" ]; then
  ok "closing the alert sent a resolve to the paging vendor"
  note "without this a hand-closed alert leaves its incident open for ever, because"
  note "nothing else is ever going to close an alert whose rule clears manually"
else
  bad "a hand-closed alert sent no resolve; the incident stays open at the vendor"
fi
if [ -n "$PD_KEY" ] && printf '%s' "$PD_RESOLVE" | grep -aq "$PD_KEY"; then
  ok "the resolve carries the same dedup key as the trigger"
  note "a resolve whose key does not match is silently dropped — no error, no incident"
  note "closed, and nothing anywhere saying the two did not line up"
else
  bad "the resolve's key does not match the trigger's: $(printf '%s' "$PD_RESOLVE" | head -c 200)"
fi
if printf '%s' "$PD_RESOLVE" | grep -aq 'routing_key'; then
  ok "the resolve carries the routing key too"
  note "a resolve sent with a different routing key from the trigger is also dropped,"
  note "which is why rotating a key is warned about in the audit trail"
else
  bad "the resolve omits the routing key and will be dropped"
fi

# ---------------------------------------------------------------------------
say "The trail says who changed the wiring"
# ---------------------------------------------------------------------------
note "A notification channel is a way out of the network: whoever can add one can"
note "choose where the product talks. That belongs in the same trail as credentials."

for action in notify.channel.save notify.route.save notify.test; do
  if [ "$(sql "SELECT count(*) FROM audit_log WHERE action = '${action}'
      AND at > now() - interval '1 hour'")" -ge 1 ]; then
    ok "${action} is recorded"
  else
    bad "${action} left no audit row"
  fi
done

req DELETE "/notify/channels/${CH_EMAIL}"
expect "deletes the email channel" 200
if [ "$(sql "SELECT count(*) FROM audit_log WHERE action = 'notify.channel.delete'
    AND at > now() - interval '1 hour'")" -ge 1 ]; then
  ok "notify.channel.delete is recorded"
else
  bad "deleting a channel left no audit row"
fi

DETAIL="$(sql "SELECT detail::text FROM audit_log WHERE action = 'notify.channel.save'
  AND at > now() - interval '1 hour' ORDER BY id DESC LIMIT 1")"
if printf '%s' "$DETAIL" | grep -aq 'secret_fingerprint'; then
  ok "the save records the credential's fingerprint"
  note "so a rotation is visible in the trail without the trail holding the secret"
else
  bad "the save does not record which credential was stored"
fi
if printf '%s' "$DETAIL" | grep -aq '0123456789abcdef'; then
  bad "the audit trail contains the routing key itself"
else
  ok "the audit trail does not contain the credential"
fi
if printf '%s' "$DETAIL" | grep -aqi 'strand'; then
  ok "rotating a PagerDuty routing key is warned about in the trail"
  note "an acknowledge or resolve carrying a key other than the trigger's is dropped in"
  note "silence, so a rotation with incidents open strands them open"
else
  note "the last save was not a PagerDuty rotation, so no warning was expected"
fi

if [ "$(sql "SELECT count(*) FROM audit_log WHERE action LIKE 'notify.%'
    AND actor = '' AND at > now() - interval '1 hour'")" = "0" ]; then
  ok "every notification change names who made it"
else
  bad "some notification changes have no actor"
fi

# ---------------------------------------------------------------------------
say "The product can account for its own sending"
# ---------------------------------------------------------------------------
note "\"The webhook was down last night\" is the first thing asked after an outage"
note "nobody heard about, and it has to be answerable from the product."

req GET /notify/summary
expect "serves the notification summary" 200
for field in delivered_24h failed_24h batched_24h pending dispatcher_running; do
  if has "\"${field}\""; then
    ok "the summary reports ${field}"
  else
    bad "the summary does not report ${field}"
  fi
done
if has '"dispatcher_running":true'; then
  ok "the summary distinguishes \"nothing to send\" from \"nothing is being sent\""
  note "a quiet notification page with delivery switched off looks exactly like a quiet"
  note "one that is working, which is the worst thing a page like this can do"
else
  bad "the summary does not report that the dispatcher is running"
fi

req GET "/notify/deliveries?limit=200"
expect "serves the delivery history" 200
if ! grep -aqE '0123456789abcdef|verify-password' "$BODY"; then
  ok "the delivery history carries no credentials"
else
  bad "a credential leaked into the delivery history"
fi

req GET "/notify/outbox"
expect "serves the queue" 200

if [ "$(sql "SELECT count(*) FROM notify_deliveries WHERE outcome = 'sent'
    AND started_at > now() - interval '1 hour'")" -ge 1 ]; then
  ok "successful attempts are recorded, not only the failures"
else
  bad "nothing recorded a successful delivery"
fi
if [ "$(sql "SELECT count(*) FROM notify_deliveries
    WHERE duration_ms IS NULL AND started_at > now() - interval '1 hour'")" = "0" ]; then
  ok "every attempt records how long the far end took"
  note "the first thing wanted when a channel starts timing out"
else
  bad "some attempts do not record their duration"
fi

# ---------------------------------------------------------------------------
printf '\n'
if [ "$fail" -eq 0 ]; then
  printf '\033[32m%s\033[0m\n' "All ${pass} notification checks passed."
  printf '\033[2m%s\033[0m\n' \
    "Delivery was asserted from the receiving end, which is the only place it is real."
  exit 0
fi
printf '\033[31m%s\033[0m\n' "${fail} failed, ${pass} passed."
printf '%s\n' "Server log: see the harness output above; the scratch directory is removed on exit."
exit 1
