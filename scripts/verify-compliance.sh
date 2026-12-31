#!/usr/bin/env bash
# Verification of configuration compliance: whether the product can be believed when it
# says a device is configured correctly.
#
# A compliance engine is a pattern matcher, and pattern matching is not what goes wrong
# with one. What goes wrong is that it reports compliance it did not establish -- and
# every way of doing that looks, on the page, exactly like good news. So this harness is
# organised around the ways such a product lies.
#
# NOTHING TO READ IS NOT A PASS. An estate that was never captured, or whose backups have
# been failing for a month, must not report as clean, and the obvious implementation --
# evaluate an empty string, or last month's text -- reports exactly that.
#
# A RULE THAT DOES NOT APPLY DID NOT PASS. A Cisco rule has nothing to say about a
# Juniper router. Counting that as compliant is how a figure reaches 100% on an estate
# nobody has checked.
#
# AN EXCEPTION ENDS. A waiver is a decision with a reason and a date, and the violation
# comes back on that date with nobody having touched anything.
#
# THE EVIDENCE IS NOT A SECOND COPY. The redacted rendering a finding cites is the output
# of a list of patterns and is exactly as complete as the list. A compliance table that
# copied every offending line would freeze whatever the redactor missed into rows no
# later fix could reach, in the one table whose purpose is to be exported and mailed.
#
# A CREDENTIAL IS FOUND WITHOUT BEING DISCLOSED. "This device uses a listed default" is a
# finding. "This device's community is `private`" is the device's community. And because
# the answer to "does it use X" goes to whoever chose X, choosing a new X is an
# administrator's action.
#
# A QUIET SWEEP READS NOTHING. That is what lets it run every few minutes on ten thousand
# devices, and it is checkable: the run records how many configurations it re-read.
#
# A VIOLATION TELLS SOMEBODY, ONCE, AND NEVER A PAGER.
#
# The configurations are real ones, captured over SSH from simulated devices, through the
# real normaliser and the real redactor. A rule that works against a hand-written fixture
# and not against the stored rendering does not work.
#
# Usage:
#   VANTAGE_DATABASE_URL="postgres://user:pass@host:5432/db?sslmode=disable" \
#     PSQL=/path/to/psql scripts/verify-compliance.sh

set -uo pipefail

# Every run brings a key of its own to a database that may have seen another, and starts
# servers one after the other that must not wait for the last one to be given up.
export VANTAGE_NEW_KEY=true VANTAGE_CLUSTER_HEARTBEAT=500ms VANTAGE_CLUSTER_DEAD_AFTER=2s

BIN="${BIN:-./bin/vantaged.exe}"
[ -x "$BIN" ] || BIN=./bin/vantaged
SIMNET="${SIMNET:-./bin/vantage-simnet.exe}"
[ -x "$SIMNET" ] || SIMNET=./bin/vantage-simnet

PORT="${PORT:-18098}"
SINK_PORT="${SINK_PORT:-19213}"
SIM_SNMP_PORT="${SIM_SNMP_PORT:-11165}"
SIM_SSH_PORT="${SIM_SSH_PORT:-12025}"
SIM_CONTROL="${SIM_CONTROL:-19905}"

BASE="http://127.0.0.1:${PORT}/api/v1"
CTL="http://127.0.0.1:${SIM_CONTROL}"
EMAIL="${ADMIN_EMAIL:-verify@local}"
PASSWORD="${ADMIN_PASSWORD:-verify-password-12345}"
SCRATCH="$(mktemp -d)"
COOKIES="${SCRATCH}/cookies"
OP_COOKIES="${SCRATCH}/operator-cookies"
VIEW_COOKIES="${SCRATCH}/viewer-cookies"
LOG="${SCRATCH}/server.log"
SIMLOG="${SCRATCH}/simnet.log"
SINK_OUT="${SCRATCH}/sink.jsonl"
CSV="${SCRATCH}/export.csv"
PSQL="${PSQL:-psql}"

MARK="harness-cmp"
SSH_USER="svc-vantage"
SSH_PASSWORD="simulated-device-password-9f3a"
SSH_ENABLE="simulated-enable-password-71bd"
OP_EMAIL="${MARK}-operator@local"
VIEW_EMAIL="${MARK}-viewer@local"
USER_PASSWORD="harness-user-password-12345"

# A credential no built-in list would ever contain, planted on one device. The harness
# checks that it can be found by an administrator, that nobody else can go looking for
# it, and that the answer never repeats it.
SITE_SECRET="Heron-Basalt-12"

# Every credential in the simulated configurations. Any of these in a compliance
# response, a stored finding, an export, a notification or the log is a disclosure.
SECRETS=(
  '$9$aBcDeFgHiJkLmNoPqRsTuV'
  '$9$ZyXwVuTsRqPoNmLkJiHgFe'
  '110A1016141D'
  '02050D480809'
  's3cr3tRW'
  'trapcomm'
  "$SITE_SECRET"
  "$SSH_PASSWORD"
  "$SSH_ENABLE"
)

pass=0; fail=0

if [ -z "${VANTAGE_DATABASE_URL:-}" ]; then
  echo "VANTAGE_DATABASE_URL is not set." >&2; exit 2
fi
for b in "$BIN" "$SIMNET"; do
  if [ ! -x "$b" ]; then echo "binary not found at $b — build ./cmd/... into bin/" >&2; exit 2; fi
done
if ! command -v "$PSQL" >/dev/null 2>&1; then
  echo "psql not found; set PSQL=/path/to/psql" >&2; exit 2
fi

# -q for the reason verify-notify.sh records: without it a RETURNING value arrives
# followed by the command tag on its own line.
sql()  { "$PSQL" -q "$VANTAGE_DATABASE_URL" -tAc "$1" 2>/dev/null | tr -d '\r'; }
sqle() { "$PSQL" -q "$VANTAGE_DATABASE_URL" -tAc "$1" 2>&1 | tr -d '\r'; }

stop_server() {
  [ -n "${SERVER_PID:-}" ] && kill "$SERVER_PID" 2>/dev/null
  wait "${SERVER_PID:-}" 2>/dev/null
  SERVER_PID=""
}

cleanup() {
  stop_server
  for pid in ${SIM_PID:-} ${SINK_PID:-}; do kill "$pid" 2>/dev/null; done
  wait 2>/dev/null
  sql "ALTER TABLE audit_log DROP CONSTRAINT IF EXISTS harness_cmp_refuse" >/dev/null
  sql "DELETE FROM config_templates WHERE name LIKE '${MARK}%'" >/dev/null
  sql "DELETE FROM compliance_policies WHERE name LIKE '${MARK}%' OR name LIKE '=${MARK}%'" >/dev/null
  sql "DELETE FROM compliance_runs" >/dev/null
  sql "DELETE FROM notify_channels WHERE name LIKE '${MARK}%'" >/dev/null
  sql "DELETE FROM devices WHERE hostname LIKE '${MARK}%'" >/dev/null
  sql "DELETE FROM credentials WHERE name LIKE '${MARK}%'" >/dev/null
  sql "DELETE FROM tenants WHERE slug = '${MARK}-other'" >/dev/null
  # Each run seals the tenant's redaction key under a throwaway KEK. Left behind, the
  # next run cannot open it. See verify-config.sh.
  sql "DELETE FROM config_redaction_keys" >/dev/null
  sql "DELETE FROM users WHERE email IN ('${OP_EMAIL}', '${VIEW_EMAIL}')" >/dev/null
  sql "DELETE FROM audit_log WHERE (action LIKE 'compliance.%' OR action LIKE 'config.%')
       AND at > now() - interval '2 hours'" >/dev/null
  rm -rf "$SCRATCH"
}
trap cleanup EXIT

say()  { printf '\n\033[1m%s\033[0m\n' "$*"; }
note() { printf '    \033[2m%s\033[0m\n' "$*"; }
ok()   { pass=$((pass+1)); printf '  \033[32m✓\033[0m %s\n' "$*"; }
bad()  { fail=$((fail+1)); printf '  \033[31m✗\033[0m %s\n' "$*"; }

CODE=""
BODY="${SCRATCH}/body"

req() { # req <method> <path> [json] [cookie-jar]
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
    || bad "$1 — got HTTP $CODE, expected $2: $(head -c 300 "$BODY")"
}

has()  { grep -aqF -- "$1" "$BODY"; }
num()  { grep -aoE "\"$1\":-?[0-9]+" "$BODY" | head -1 | cut -d: -f2; }

# want <description> <literal text the body must contain>
want() { has "$2" && ok "$1" || bad "$1 — no '$2' in: $(head -c 400 "$BODY")"; }
# hide <description> <literal text the body must NOT contain>
hide() { has "$2" && bad "$1 — found '$2'" || ok "$1"; }

# eq <description> <expected> <sql>
eq() {
  local got; got="$(sql "$3")"
  [ "${got:-}" = "$2" ] && ok "$1" \
    || { bad "$1 (expected $2, got ${got:-<null>})"; printf '    \033[2m%s\033[0m\n' "$3"; }
}

# refuse_sql <description> <statement> -- the database itself must reject this.
refuse_sql() {
  local out; out="$(sqle "$2")"
  if echo "$out" | grep -qiE 'violates|invalid|constraint|out of range|names no policy'; then
    ok "the database refuses $1"
  else
    bad "the database accepted $1: ${out:0:200}"
  fi
}

# leaks <where> <file> -- fail if any known device secret appears in the file.
leaks() {
  local found="" s
  for s in "${SECRETS[@]}"; do
    if grep -aqF -- "$s" "$2" 2>/dev/null; then found="$s"; break; fi
  done
  [ -z "$found" ] && ok "no credential appears in $1" \
    || bad "a credential (${found:0:8}…) appears in $1"
}

wait_port() {
  local host="$1" port="$2"
  for _ in $(seq 1 60); do
    (exec 3<>"/dev/tcp/${host}/${port}") 2>/dev/null && { exec 3<&- 3>&-; return 0; }
    sleep 0.25
  done
  return 1
}

# start_server [VAR=value ...] -- the sweep interval is an hour throughout, so that
# anything which happens sooner happened for the reason being tested and not because a
# timer came round.
start_server() {
  env VANTAGE_LISTEN=":${PORT}" VANTAGE_KEY_FILE="${SCRATCH}/kek.key" \
    VANTAGE_LOG_LEVEL=debug \
    VANTAGE_BOOTSTRAP_EMAIL="$EMAIL" VANTAGE_BOOTSTRAP_PASSWORD="$PASSWORD" \
    VANTAGE_POLLER_ENABLED=false VANTAGE_DISCOVERY_ENABLED=false \
    VANTAGE_ALERTING_ENABLED=false VANTAGE_REPORTING_ENABLED=false \
    VANTAGE_BACKUP_ENABLED=false \
    VANTAGE_BACKUP_SSH_PORT="${SIM_SSH_PORT}" VANTAGE_BACKUP_HOST_KEY_POLICY=tofu \
    VANTAGE_COMPLIANCE_ENABLED=true \
    VANTAGE_COMPLIANCE_SWEEP_INTERVAL=1h VANTAGE_COMPLIANCE_POLL_INTERVAL=1s \
    VANTAGE_NOTIFY_ENABLED=true VANTAGE_NOTIFY_TICK=1s \
    VANTAGE_NOTIFY_BASE_URL="http://127.0.0.1:${PORT}" \
    VANTAGE_NOTIFY_ALLOW_HOSTS="127.0.0.1,localhost" \
    "$@" "$BIN" >>"$LOG" 2>&1 &
  SERVER_PID=$!
  for _ in $(seq 1 60); do
    curl -sf "http://127.0.0.1:${PORT}/api/v1/health" >/dev/null 2>&1 && return 0
    kill -0 "$SERVER_PID" 2>/dev/null || return 1
    sleep 0.25
  done
  return 1
}

login() { # login <email> <password> <cookie-jar>
  CODE="$(curl -s -c "$3" -o "$BODY" -w '%{http_code}' -X POST \
    -H 'Content-Type: application/json' \
    --data-binary "{\"email\":\"$1\",\"password\":\"$2\"}" "${BASE}/auth/login")"
}

OUTCOME=""
backup_now() { # backup_now <device-id> -- a synchronous capture
  OUTCOME=""
  req POST "/devices/$1/config/backup?wait=1" '{}'
  [ "$CODE" = "200" ] || { bad "backup of device $1 was refused: HTTP $CODE $(head -c 200 "$BODY")"; return 1; }
  OUTCOME="$(grep -oE '"outcome":"[a-z]+"' "$BODY" | head -1 | cut -d'"' -f4)"
}

evaluate() { # evaluate <policy-id> -- and wait for the verdicts
  req POST "/compliance/policies/$1/evaluate?wait=1"
  [ "$CODE" = "200" ] || bad "evaluating policy $1 failed: HTTP $CODE $(head -c 300 "$BODY")"
}

verdict() { sql "SELECT verdict FROM compliance_results WHERE policy_id = $1 AND device_id = $2"; }

# judged <description> <policy> <device> <verdict>
judged() {
  local got; got="$(verdict "$2" "$3")"
  [ "$got" = "$4" ] && ok "$1" || bad "$1 (verdict is ${got:-<none>}, want $4)"
}

# until_sql <seconds> <expected> <sql> -- poll for a state the server reaches on its own
until_sql() {
  local deadline=$(( $(date +%s) + $1 ))
  while [ "$(date +%s)" -lt "$deadline" ]; do
    [ "$(sql "$3")" = "$2" ] && return 0
    sleep 0.5
  done
  return 1
}

# line_of <device-id> <exact line> -- its number in the newest stored running config
line_of() {
  sql "SELECT t.n FROM (SELECT redacted FROM config_versions
         WHERE device_id = $1 AND kind = 'running' ORDER BY version_no DESC LIMIT 1) v,
       regexp_split_to_table(v.redacted, E'\\n') WITH ORDINALITY AS t(l, n)
       WHERE t.l = '$2' ORDER BY t.n LIMIT 1"
}

# ---------------------------------------------------------------------------
say "1. Schema, and what it refuses to hold"
# ---------------------------------------------------------------------------

sql "DELETE FROM config_redaction_keys" >/dev/null 2>&1
# The inventory exclusively, for the reasons verify-config.sh records.
sql "TRUNCATE devices, device_dependencies, links, neighbors, interfaces,
     alerts, incidents, maintenance_windows, metrics RESTART IDENTITY CASCADE" >/dev/null
sql "DELETE FROM events WHERE host(source_ip) LIKE '127.0.0.%'" >/dev/null 2>&1

if VANTAGE_KEY_FILE="${SCRATCH}/kek.key" "$BIN" -migrate-only >"${SCRATCH}/migrate.log" 2>&1; then
  ok "schema applied"
else
  bad "migrations failed:"; tail -12 "${SCRATCH}/migrate.log" | sed 's/^/      /'; exit 1
fi
sql "DELETE FROM compliance_policies" >/dev/null
sql "DELETE FROM compliance_runs" >/dev/null

for t in compliance_policies compliance_results compliance_waivers compliance_runs compliance_snapshots; do
  eq "table ${t} exists" 1 \
     "SELECT count(*) FROM information_schema.tables WHERE table_name = '${t}'"
done

TENANT="$(sql "SELECT id FROM tenants ORDER BY id LIMIT 1")"
PROBE_DEV="$(sql "INSERT INTO devices (tenant_id, hostname, mgmt_ip, platform, monitored)
  VALUES (${TENANT}, '${MARK}-probe', '127.0.0.91', 'cisco_iosxe', false) RETURNING id")"
PROBE_POL="$(sql "INSERT INTO compliance_policies (tenant_id, name, rules)
  VALUES (${TENANT}, '${MARK}-probe', '[{\"name\":\"r\",\"kind\":\"forbidden\",\"pattern\":\"x\"}]') RETURNING id")"

note "Not a convention that code is trusted to follow: a finding has a place for a count, for"
note "line numbers and for the engine's own sentence, and none for the lines themselves."
finding() { # finding <json>
  echo "INSERT INTO compliance_results (policy_id, device_id, tenant_id, verdict, findings)
        VALUES (${PROBE_POL}, ${PROBE_DEV}, ${TENANT}, 'fail', '$1')"
}
refuse_sql "a finding that carries the offending line" \
  "$(finding '[{"rule":"r","kind":"forbidden","verdict":"fail","text":"snmp-server community public RO"}]')"
refuse_sql "a finding that carries evidence objects" \
  "$(finding '[{"rule":"r","kind":"forbidden","verdict":"fail","evidence":[{"line":1,"text":"x"}]}]')"
refuse_sql "text smuggled in as a line number" \
  "$(finding '[{"rule":"r","kind":"forbidden","verdict":"fail","lines":["snmp-server community public RO"]}]')"
refuse_sql "text under a key that is allowed" \
  "$(finding '[{"rule":"r","kind":"forbidden","verdict":"fail","matches":"snmp-server community public RO"}]')"
refuse_sql "or a list of it" \
  "$(finding '[{"rule":["snmp-server community public RO"],"kind":"forbidden","verdict":"fail"}]')"
sql "$(finding '[{"rule":"r","kind":"forbidden","verdict":"fail","detail":"1 line present","matches":1,"lines":[4]}]')" >/dev/null
eq "and takes a finding of the shape the product writes" 1 \
   "SELECT count(*) FROM compliance_results WHERE policy_id = ${PROBE_POL}"
sql "DELETE FROM compliance_results WHERE policy_id = ${PROBE_POL}" >/dev/null
refuse_sql "a policy with no rules" \
  "INSERT INTO compliance_policies (tenant_id, name, rules) VALUES (${TENANT}, '${MARK}-empty', '[]')"
refuse_sql "a waived verdict with no waiver behind it" \
  "INSERT INTO compliance_results (policy_id, device_id, tenant_id, verdict)
   VALUES (${PROBE_POL}, ${PROBE_DEV}, ${TENANT}, 'waived')"
refuse_sql "a waiver that never expires" \
  "INSERT INTO compliance_waivers (tenant_id, policy_id, device_id, reason, expires_at)
   VALUES (${TENANT}, ${PROBE_POL}, ${PROBE_DEV}, 'a perfectly good reason', NULL)"
refuse_sql "a waiver longer than a year" \
  "INSERT INTO compliance_waivers (tenant_id, policy_id, device_id, reason, expires_at)
   VALUES (${TENANT}, ${PROBE_POL}, ${PROBE_DEV}, 'a perfectly good reason', now() + interval '400 days')"
refuse_sql "a waiver justified by a dash" \
  "INSERT INTO compliance_waivers (tenant_id, policy_id, device_id, reason, expires_at)
   VALUES (${TENANT}, ${PROBE_POL}, ${PROBE_DEV}, '-', now() + interval '30 days')"
sql "DELETE FROM compliance_policies WHERE id = ${PROBE_POL}" >/dev/null
sql "DELETE FROM devices WHERE id = ${PROBE_DEV}" >/dev/null

# ---------------------------------------------------------------------------
say "2. An estate with real configurations"
# ---------------------------------------------------------------------------

"$SIMNET" -ssh -ssh-port "$SIM_SSH_PORT" -ssh-user "$SSH_USER" \
  -ssh-password "$SSH_PASSWORD" -ssh-enable "$SSH_ENABLE" \
  -port "$SIM_SNMP_PORT" -control ":${SIM_CONTROL}" -dist 1 -access 2 >"$SIMLOG" 2>&1 &
SIM_PID=$!
"$SIMNET" -notify-sink ":${SINK_PORT}" -sink-out "$SINK_OUT" >/dev/null 2>&1 &
SINK_PID=$!
if wait_port 127.0.0.1 "$SIM_CONTROL" && wait_port 127.0.0.2 "$SIM_SSH_PORT"; then
  ok "six simulated devices answering SSH"
else
  bad "the simulated estate did not come up:"; tail -12 "$SIMLOG" | sed 's/^/      /'; exit 1
fi
# The site's own old community, on one device, beside the default one.
curl -s -X POST "${CTL}/config-edit?host=dist1.sim.local&find=community+s3cr3tRW&replace=snmp-server+community+${SITE_SECRET}+RW" >/dev/null
# An edit that matches nothing changes nothing and says it succeeded, and everything the
# harness then concludes about finding this credential would be true of its absence.
curl -s "${CTL}/config?host=dist1.sim.local" | grep -qF "community ${SITE_SECRET} RW" \
  && ok "one of them holds a community only its owner would know" \
  || { bad "the site's own community was not planted"; exit 1; }

if start_server; then ok "server listening on ${PORT}, sweeping once an hour"
else bad "the server did not start:"; tail -20 "$LOG" | sed 's/^/      /'; exit 1; fi
login "$EMAIL" "$PASSWORD" "$COOKIES"
expect "signed in as the administrator" 200

for who in "operator:${OP_EMAIL}:${OP_COOKIES}" "viewer:${VIEW_EMAIL}:${VIEW_COOKIES}"; do
  role="${who%%:*}"; rest="${who#*:}"; mail="${rest%%:*}"; jar="${rest#*:}"
  req POST /users "{\"email\":\"${mail}\",\"display_name\":\"Harness ${role}\",
    \"role\":\"${role}\",\"password\":\"${USER_PASSWORD}\"}"
  [ "$CODE" = "201" ] || [ "$CODE" = "200" ] || bad "could not create the ${role}: HTTP $CODE $(head -c 200 "$BODY")"
  login "$mail" "$USER_PASSWORD" "$jar"
  expect "and as a ${role}" 200
done

req POST /credentials "{\"name\":\"${MARK}-ssh\",\"kind\":\"ssh\",\"username\":\"${SSH_USER}\",
  \"password\":\"${SSH_PASSWORD}\",\"enable_password\":\"${SSH_ENABLE}\"}"
expect "an SSH credential is stored" 201
CRED="$(sql "SELECT id FROM credentials WHERE name = '${MARK}-ssh'")"

mkdev() { # mkdev <suffix> <ip> <platform> <credential-or-NULL>
  sql "INSERT INTO devices (tenant_id, hostname, mgmt_ip, platform, monitored, credential_id)
       VALUES (${TENANT}, '${MARK}-$1', '$2', '$3', true, $4) RETURNING id"
}
CORE="$(mkdev core 127.0.0.2 cisco_nxos "$CRED")"
DIST="$(mkdev dist 127.0.0.3 cisco_iosxe "$CRED")"
ACC="$(mkdev acc 127.0.0.4 cisco_ios "$CRED")"
EOS="$(mkdev eos 127.0.0.5 arista_eos "$CRED")"
WAN="$(mkdev wan 127.0.0.6 juniper_junos "$CRED")"
FW="$(mkdev fw 127.0.0.7 fortinet_fortios "$CRED")"
# Cisco, in scope, and never captured: it has no credential to capture it with.
DARK="$(mkdev dark 127.0.0.80 cisco_iosxe NULL)"
for v in CORE DIST ACC EOS WAN FW DARK; do
  [ -n "${!v}" ] || { bad "could not create the ${v} device"; exit 1; }
done
captured=0
for d in "$CORE" "$DIST" "$ACC" "$EOS" "$WAN" "$FW"; do
  # Capturing is verify-config.sh's subject. Here it is the setting up, so a session that
  # timed out on a busy machine is tried once more, and said out loud.
  if ! { backup_now "$d" && [ "$OUTCOME" = "stored" ]; }; then
    note "device ${d} was not captured (${OUTCOME:-no answer}); trying once more"
    backup_now "$d"
  fi
  [ "$OUTCOME" = "stored" ] && captured=$((captured+1))
done
[ "$captured" = 6 ] && ok "six devices captured over SSH; a seventh has never been read" \
  || bad "only ${captured} of 6 devices were captured"

# ---------------------------------------------------------------------------
say "3. Nothing is decided for anybody"
# ---------------------------------------------------------------------------

req GET /compliance/policies
expect "the policy list is served" 200
want "and it is empty: no baseline is installed on a customer's behalf" '"policies":[]'
req GET /compliance/catalog
expect "the vocabulary is served" 200
for k in forbidden required block_required block_forbidden weak_secret; do
  want "it publishes the ${k} check" "\"kind\":\"${k}\""
done
for t in ios-management-access default-snmp-communities logging-and-time junos-management-access; do
  want "and offers ${t} as a starting point" "\"key\":\"${t}\""
done
hide "it does not offer a platform whose configuration is never stored" '"key":"generic"'
req GET /compliance/overview
expect "the overview is served with nothing defined" 200
want "and withholds a figure rather than claiming 100%" '"compliant_pct":null'

# ---------------------------------------------------------------------------
say "4. A policy that would quietly do nothing is refused"
# ---------------------------------------------------------------------------

rule_ssh='{"name":"Remote sessions use SSH only","kind":"block_required","within":"^line vty\\b","pattern":"^\\s+transport input ssh\\s*$","platforms":["cisco_ios","cisco_iosxe"],"remediation":"transport input ssh"}'
rule_acl='{"name":"Remote access is restricted by an access list","kind":"block_required","within":"^line vty\\b","pattern":"^\\s+access-class \\S+ in\\b","platforms":["cisco_ios","cisco_iosxe"],"remediation":"Under every line vty: access-class MGMT in"}'
rule_enc='{"name":"Stored passwords are obfuscated","kind":"required","pattern":"^service password-encryption\\s*$","platforms":["cisco_ios","cisco_iosxe"]}'

refuse() { # refuse <description> <json> [words the message must contain]
  req POST /compliance/policies "$2"
  if [ "$CODE" != "400" ]; then
    bad "accepted $1 — HTTP $CODE: $(head -c 250 "$BODY")"
    sql "DELETE FROM compliance_policies WHERE name LIKE '${MARK}%'" >/dev/null
  elif [ -n "${3:-}" ] && ! has "$3"; then
    bad "refused $1 without saying \"$3\": $(head -c 250 "$BODY")"
  else
    ok "refuses $1"
  fi
}
refuse "a policy with no rules" "{\"name\":\"${MARK}-x\",\"rules\":[]}" "at least one rule"
refuse "a pattern that does not compile" \
  "{\"name\":\"${MARK}-x\",\"rules\":[{\"name\":\"r\",\"kind\":\"forbidden\",\"pattern\":\"[\"}]}" "regular expression"
refuse "a pattern that is short to write and ruinous to run" \
  "{\"name\":\"${MARK}-x\",\"rules\":[{\"name\":\"r\",\"kind\":\"forbidden\",\"pattern\":\"(?:.?){1000}(?:.?){1000}~\"}]}" "too expensive"
refuse "a block rule with no block" \
  "{\"name\":\"${MARK}-x\",\"rules\":[{\"name\":\"r\",\"kind\":\"block_required\",\"pattern\":\"x\"}]}" "block header"
refuse "a rule scoped to a misspelt platform" \
  "{\"name\":\"${MARK}-x\",\"rules\":[{\"name\":\"r\",\"kind\":\"forbidden\",\"pattern\":\"x\",\"platforms\":[\"cisco_iosex\"]}]}" "does not know"
refuse "a rule scoped to a platform that is never backed up" \
  "{\"name\":\"${MARK}-x\",\"rules\":[{\"name\":\"r\",\"kind\":\"forbidden\",\"pattern\":\"x\",\"platforms\":[\"generic\"]}]}" "never stores"
refuse "two rules with the same name" \
  "{\"name\":\"${MARK}-x\",\"rules\":[{\"name\":\"r\",\"kind\":\"forbidden\",\"pattern\":\"x\"},{\"name\":\"R\",\"kind\":\"forbidden\",\"pattern\":\"y\"}]}" "share"
refuse "a field it does not recognise, rather than ignoring it" \
  "{\"name\":\"${MARK}-x\",\"revision\":99,\"rules\":[${rule_enc}]}"

note "A rule can be perfectly valid and still never able to fail. Those are accepted --"
note "the author may know something the product does not -- and say so every time they are"
note "read, because the symptom of ignoring it is an estate that looks compliant."
req POST /compliance/policies "{\"name\":\"${MARK}-lint\",\"enabled\":false,\"rules\":[
  {\"name\":\"looks for a masked word\",\"kind\":\"forbidden\",\"pattern\":\"^snmp-server community public\",\"platforms\":[\"cisco_iosxe\"]},
  {\"name\":\"anchored inside a block\",\"kind\":\"block_forbidden\",\"within\":\"^line vty\",\"pattern\":\"^transport input telnet\"}]}"
expect "a policy with two rules that cannot fail is saved" 200
[ "$(num warning_count)" = "2" ] && ok "with a warning against each of them" \
  || bad "warning_count = $(num warning_count), want 2: $(head -c 600 "$BODY")"
eq "the warnings are not stored, so they cannot go stale or be forged" 0 \
   "SELECT count(*) FROM compliance_policies WHERE rules::text LIKE '%warnings%'"
req POST /compliance/policies "{\"name\":\"${MARK}-forged\",\"enabled\":false,
  \"rules\":[{\"name\":\"r\",\"kind\":\"forbidden\",\"pattern\":\"^ip http server\",\"warnings\":[\"all clear\"],\"candidates\":5}]}"
hide "a warning sent by a client is discarded" 'all clear'
sql "DELETE FROM compliance_policies WHERE name LIKE '${MARK}%'" >/dev/null

# ---------------------------------------------------------------------------
say "5. What each device is told"
# ---------------------------------------------------------------------------

mgmt_body() { # mgmt_body <extra json fields>
  echo "{\"name\":\"${MARK}-mgmt\",\"standard\":\"HARNESS 1.2.3\",\"severity\":\"high\",
    \"rules\":[${rule_ssh},${rule_acl},${rule_enc}]$1}"
}
req POST /compliance/policies "$(mgmt_body '')"
expect "a management-access policy is saved" 200
MGMT="$(num id)"
until_sql 15 7 "SELECT count(*) FROM compliance_results WHERE policy_id = ${MGMT}" \
  && ok "and evaluated without being asked, because saving it was asking" \
  || bad "the new policy was never evaluated"

judged "the distribution switch is in violation: its vty has no access list" "$MGMT" "$DIST" fail
judged "so is the access switch" "$MGMT" "$ACC" fail
judged "the device nobody has ever read is NOT ASSESSED, not compliant" "$MGMT" "$DARK" unknown
judged "a Cisco rule is not applicable to the Juniper router" "$MGMT" "$WAN" not_applicable
judged "nor to the firewall" "$MGMT" "$FW" not_applicable
judged "nor to NX-OS, which has its own syntax" "$MGMT" "$CORE" not_applicable

req GET "/compliance/policies/${MGMT}"
expect "the policy is served with its position" 200
want "one device in seven unread is too many for a percentage" '"compliant_pct":null'
want "and it says it is not certified" '"certified":false'
want "while still giving the counts" '"fail":2'

req GET "/compliance/policies/${MGMT}/results?verdict=fail"
expect "the violations can be listed" 200
[ "$(num total)" = 2 ] && ok "and there are two" || bad "total = $(num total)"
req GET "/compliance/policies/${MGMT}/results?verdict=compliantish"
expect "a verdict that does not exist is refused, not answered with an empty list" 400

# ---------------------------------------------------------------------------
say "6. The evidence, and where it is kept"
# ---------------------------------------------------------------------------

req GET "/compliance/policies/${MGMT}/results/${DIST}"
expect "a verdict is served with its reasons" 200
want "it names the rule that failed" 'Remote access is restricted by an access list'
want "quotes the block at fault" '"text":"line vty 0 4"'
want "says how to fix it" 'access-class MGMT in'
want "and records what passed, which is what an audit asks to see" 'Stored passwords are obfuscated'
VTY_LINE="$(line_of "$DIST" 'line vty 0 4')"
want "the line number is the real one (${VTY_LINE})" "\"line\":${VTY_LINE},\"text\":\"line vty 0 4\""
leaks "the evidence" "$BODY"

eq "the stored finding holds the line number" "t" \
   "SELECT findings @> '[{\"lines\":[${VTY_LINE}]}]' FROM compliance_results
     WHERE policy_id = ${MGMT} AND device_id = ${DIST}"
eq "and not the line" 0 \
   "SELECT count(*) FROM compliance_results WHERE findings::text ILIKE '%line vty%'"

note "If the stored rendering is rewritten -- which is what fixing the redactor would do --"
note "line 40 may no longer be line 40. Quoting it anyway would be manufacturing evidence."
sql "UPDATE config_versions SET content_hash = content_hash || '-rewritten'
     WHERE device_id = ${DIST} AND kind = 'running'" >/dev/null
req GET "/compliance/policies/${MGMT}/results/${DIST}"
want "evidence against a rewritten rendering is marked stale" '"evidence_stale":true'
hide "and the text is withheld rather than guessed at" '"text":"line vty 0 4"'
evaluate "$MGMT"
req GET "/compliance/policies/${MGMT}/results/${DIST}"
want "evaluating again reads the new rendering, and the evidence returns" '"text":"line vty 0 4"'

req GET "/devices/${DIST}/compliance"
expect "a device page can ask for its own position" 200
want "and gets the same verdict" '"verdict":"fail"'
want "with the same evidence" '"text":"line vty 0 4"'

# ---------------------------------------------------------------------------
say "7. A default credential is found, and not disclosed"
# ---------------------------------------------------------------------------

comm_rule() { # comm_rule <wordlist json>
  echo "{\"name\":\"No well-known community\",\"kind\":\"weak_secret\",\"wordlist\":$1,
    \"classes\":[\"community\"],\"platforms\":[\"cisco_ios\",\"cisco_iosxe\",\"cisco_nxos\",\"arista_eos\",\"juniper_junos\"]}"
}
req POST /compliance/policies "{\"name\":\"${MARK}-snmp\",\"severity\":\"critical\",
  \"rules\":[$(comm_rule '["public","private","cisco"]')]}" "$OP_COOKIES"
expect "an operator may check for well-known defaults" 200
SNMP="$(num id)"
evaluate "$SNMP"
judged "the distribution switch still answers to one" "$SNMP" "$DIST" fail
judged "and so does the core" "$SNMP" "$CORE" fail
judged "and the Arista" "$SNMP" "$EOS" fail
judged "and the Juniper, whose communities were not masked and so not compared" "$SNMP" "$WAN" fail

req GET "/compliance/policies/${SNMP}/results/${DIST}"
want "the finding says a listed credential is in use" 'a listed credential'
want "and cites the line still masked" 'snmp-server community [secret:community:'
hide "it does not say which" 'public'
eq "neither does the stored finding" 0 \
   "SELECT count(*) FROM compliance_results WHERE policy_id = ${SNMP} AND findings::text ILIKE '%public%'"

note "\"Does this device use X\" is answered to whoever chose X. Without a gate, saving a"
note "policy is a way to run a dictionary against secrets only an administrator may read."
custom="{\"name\":\"${MARK}-site\",\"rules\":[$(comm_rule "[\"public\",\"${SITE_SECRET}\"]")]}"
req POST /compliance/policies "$custom" "$OP_COOKIES"
expect "an operator may not add a credential of their own choosing" 403
hide "the refusal does not repeat it" "$SITE_SECRET"
req POST /compliance/preview "$custom" "$OP_COOKIES"
expect "nor preview one, which would answer the same question" 403
eq "the attempt stored nothing" 0 "SELECT count(*) FROM compliance_policies WHERE name = '${MARK}-site'"

req POST /compliance/preview "$custom"
expect "an administrator may" 200
eq "and the asking is recorded, as reading a raw configuration is" 1 \
   "SELECT count(*) FROM audit_log WHERE action = 'compliance.probe' AND actor = '${EMAIL}'
      AND detail->>'candidates' = '1'"
eq "without recording what was asked about" 0 \
   "SELECT count(*) FROM audit_log WHERE detail::text LIKE '%${SITE_SECRET}%'"
req POST /compliance/policies "$custom"
expect "and may save it" 200
SITE="$(num id)"
evaluate "$SITE"
req GET "/compliance/policies/${SITE}/results/${DIST}"
expect "the device is judged by it" 200
want "and it is found: two listed credentials are in use there, where the defaults alone found one" '"detail":"2 of '
leaks "the finding about it" "$BODY"
req PUT "/compliance/policies/${SITE}" "{\"name\":\"${MARK}-site\",\"description\":\"edited\",
  \"rules\":[$(comm_rule "[\"public\",\"${SITE_SECRET}\"]")]}" "$OP_COOKIES"
expect "an operator may still maintain a policy an administrator added one to" 200

note "What was approved is the question, not the word. One word to a rule turns \"does anything"
note "use one of these\" into \"which of these does this device use\"."
split="{\"id\":${SITE},\"name\":\"${MARK}-site\",\"rules\":[$(comm_rule "[\"${SITE_SECRET}\"]")]}"
req POST /compliance/preview "$split" "$OP_COOKIES"
expect "an operator may not ask about an approved credential on its own" 403
hide "that refusal does not repeat it either" "$SITE_SECRET"
req PUT "/compliance/policies/${SITE}" "{\"name\":\"${MARK}-site\",\"selector\":{\"device_ids\":[${CORE}]},
  \"rules\":[$(comm_rule "[\"public\",\"${SITE_SECRET}\"]")]}" "$OP_COOKIES"
expect "or point the check at devices of their own choosing" 403
req POST /compliance/preview "{\"id\":${SITE},${custom#\{}" "$OP_COOKIES"
expect "they may preview it as it stands" 200
eq "and that is recorded, though nothing in it was new" 1 \
   "SELECT count(*) FROM audit_log WHERE action = 'compliance.probe' AND actor = '${OP_EMAIL}'
      AND detail->>'candidates' = '1' AND detail->>'candidates_new' = '0'"

note "The other way to ask: have the product mask a guess of your own, and compare tokens."
TOKEN="$(sql "SELECT substring(redacted FROM 'community (\[secret:community:[0-9a-f]{6}\]) RW') FROM config_versions
  WHERE device_id = ${DIST} AND kind = 'running' ORDER BY version_no DESC LIMIT 1")"
req POST /push/templates "{\"name\":\"${MARK}-guess\",\"platform\":\"cisco_iosxe\",
  \"body\":\"snmp-server community ${SITE_SECRET} RW\"}" "$OP_COOKIES"
expect "an operator saves a push template" 200
want "it is shown masked" '[secret:community:'
if [ -z "$TOKEN" ]; then bad "the device's own token was not found, so there is nothing to compare"
else hide "but not with the token the device's configuration shows for the same community" "$TOKEN"; fi
sql "DELETE FROM config_templates WHERE name = '${MARK}-guess'" >/dev/null

req GET "/compliance/policies/${SITE}" "" "$VIEW_COOKIES"
expect "a viewer may read that policy" 200
hide "but is not shown the list" "$SITE_SECRET"
want "only how long it is" '"candidates":2'

# ---------------------------------------------------------------------------
say "8. A preview answers without deciding anything"
# ---------------------------------------------------------------------------

snapshot() { sql "SELECT (SELECT count(*) FROM compliance_policies) || '/' ||
  (SELECT count(*) FROM compliance_results) || '/' || (SELECT count(*) FROM compliance_runs) || '/' ||
  (SELECT count(*) FROM compliance_snapshots) || '/' || (SELECT count(*) FROM notify_outbox)"; }
BEFORE="$(snapshot)"
req POST /compliance/preview "{\"name\":\"draft\",\"rules\":[
  {\"name\":\"Portfast is not used\",\"kind\":\"block_forbidden\",\"within\":\"^interface GigabitEthernet\",
   \"pattern\":\"^\\\\s+spanning-tree portfast\",\"platforms\":[\"cisco_ios\",\"cisco_iosxe\"]}]}" "$OP_COOKIES"
expect "an operator previews a draft" 200
want "it finds the offending line on a device" 'spanning-tree portfast'
want "and says how much it looked at" '"in_scope":7'
[ "$BEFORE" = "$(snapshot)" ] && ok "no policy, verdict, run, history or message was written" \
  || bad "the preview wrote something: ${BEFORE} became $(snapshot)"
note "The same rule, one character out. It matches nothing, and on a \"must not contain\""
note "rule matching nothing is a pass on every device -- which is what a preview is for."
req POST /compliance/preview "{\"name\":\"draft\",\"rules\":[
  {\"name\":\"Portfast is not used\",\"kind\":\"block_forbidden\",\"within\":\"^interface GigabitEthernet\",
   \"pattern\":\"^spanning-tree portfast\",\"platforms\":[\"cisco_ios\",\"cisco_iosxe\"]}]}" "$OP_COOKIES"
want "the mistake shows up as no violations" '"fail":0'
want "and as a warning that says why" 'anchored to the start of the line'
req POST /compliance/preview "{\"name\":\"draft\",\"kind\":\"startup\",\"rules\":[${rule_enc}]}" "$OP_COOKIES"
want "a draft about startup configurations says that is what it looked for" '"config_kind":"startup"'
req POST /compliance/preview "{\"name\":\"draft\",\"rules\":[${rule_enc}]}" "$VIEW_COOKIES"
expect "a viewer may not preview" 403

# ---------------------------------------------------------------------------
say "9. A violation tells somebody, once"
# ---------------------------------------------------------------------------

req POST /notify/channels "{\"name\":\"${MARK}-pager\",\"kind\":\"pagerduty\",
  \"config\":{},\"secret\":\"harness-routing-key-0123456789abcdef\"}"
CH_PAGER="$(num id)"
req POST /notify/channels "{\"name\":\"${MARK}-sink\",\"kind\":\"webhook\",
  \"config\":{\"url\":\"http://127.0.0.1:${SINK_PORT}/compliance\"}}"
expect "a webhook channel exists" 200
CH_SINK="$(num id)"

req PUT "/compliance/policies/${MGMT}" "$(mgmt_body ",\"channel_id\":${CH_PAGER}")"
expect "a policy cannot be pointed at a pager" 400
want "and the refusal explains itself" 'nothing is down'

outbox() { sql "SELECT count(*) FROM notify_outbox WHERE compliance_policy_id = $1"; }
req PUT "/compliance/policies/${MGMT}" "$(mgmt_body ",\"channel_id\":${CH_SINK}")"
expect "it can be pointed at a webhook" 200
evaluate "$MGMT"
[ "$(outbox "$MGMT")" = 1 ] \
  && ok "violations that began before there was anywhere to send them are announced, in one message" \
  || bad "$(outbox "$MGMT") messages for one policy, want 1"
eq "covering both devices" 2 \
   "SELECT (payload->>'compliance_count')::int FROM notify_outbox WHERE compliance_policy_id = ${MGMT}"
evaluate "$MGMT"; evaluate "$MGMT"
[ "$(outbox "$MGMT")" = 1 ] && ok "two more evaluations announce nothing new" \
  || bad "re-evaluating produced $(outbox "$MGMT") messages"

# That two collectors never announce the same violation is raced for real, through the
# code that does it, by TestAViolationIsClaimedByOneOfManyAnnouncers.

for _ in $(seq 1 20); do [ -s "$SINK_OUT" ] && break; sleep 0.5; done
if grep -aqF '"kind":"compliance.violation"' "$SINK_OUT"; then
  ok "the message was delivered"
  grep -aqF "${MARK}-dist" "$SINK_OUT" && ok "it names the devices" || bad "it names no device"
  grep -aqF 'Not assessed: 1 device' "$SINK_OUT" \
    && ok "and says that one device was not assessed at all" || bad "it does not mention the unassessed device"
  if grep -aqE 'line vty|access-class|snmp-server' "$SINK_OUT"; then
    bad "it quotes configuration"; else ok "it quotes no configuration"; fi
  leaks "the message" "$SINK_OUT"
else
  bad "no compliance message reached the sink: $(head -c 300 "$SINK_OUT")"
fi
refuse_sql "a compliance message that names no policy" \
  "INSERT INTO notify_outbox (tenant_id, channel_id, kind, payload)
   VALUES (${TENANT}, ${CH_SINK}, 'compliance.violation', '{}')"

# ---------------------------------------------------------------------------
say "10. A change is judged when it happens"
# ---------------------------------------------------------------------------
note "The sweep interval is an hour. Anything judged sooner was judged because it changed."

RUNS="$(sql "SELECT COALESCE(max(id), 0) FROM compliance_runs")"
curl -s -X POST "${CTL}/config-edit?host=dist1.sim.local&find=transport+input+ssh&replace=%20access-class%20MGMT%20in%0A%20transport%20input%20ssh" >/dev/null
backup_now "$DIST"
[ "$OUTCOME" = "stored" ] && ok "somebody adds the missing access list, and it is captured" \
  || bad "the edit was not captured: outcome ${OUTCOME:-none}"
if until_sql 50 pass "SELECT verdict FROM compliance_results WHERE policy_id = ${MGMT} AND device_id = ${DIST}"; then
  ok "the device becomes compliant with nobody asking"
else
  bad "the change was not judged within 50s"
fi
# Every change sweep since the edit, not the first of them. A sweep still owed for the
# captures in section 2 can land in between; it has nothing to read, and picking it out as
# "the" sweep made this check fail on the runs where it did. The claim is the total.
since_edit="FROM compliance_runs WHERE id > ${RUNS} AND trigger = 'change'"
until_sql 10 0 "SELECT count(*) ${since_edit} AND finished_at IS NULL" || bad "a change sweep never finished"
[ "$(sql "SELECT count(*) ${since_edit} AND evaluated > 0")" = 1 ] \
  && ok "in one sweep recorded as caused by a configuration change" \
  || bad "$(sql "SELECT count(*) ${since_edit} AND evaluated > 0") change sweeps read something, want 1"
eq "which read that one device under each of the three policies, and none of the other six" 3 \
   "SELECT COALESCE(sum(evaluated), 0) ${since_edit}"
judged "a policy the change did not touch still stands" "$SNMP" "$DIST" fail

# ---------------------------------------------------------------------------
say "11. Exceptions have a reason, an owner and an end"
# ---------------------------------------------------------------------------

waive() { req POST /compliance/waivers "$1" "${2:-$COOKIES}"; }
w="\"policy_id\":${MGMT},\"device_id\":${ACC}"
waive "{${w},\"reason\":\"ok\",\"days\":30}";                         expect "refuses a reason that says nothing" 400
waive "{${w},\"reason\":\"accepted by the change board\"}";           expect "refuses one with no end" 400
waive "{${w},\"reason\":\"accepted by the change board\",\"days\":500}"; expect "refuses one longer than a year" 400
waive "{${w},\"reason\":\"accepted by the change board\",\"expires_at\":\"2020-01-01T00:00:00Z\"}"; expect "refuses one already over" 400
waive "{\"policy_id\":${MGMT},\"device_id\":${DIST},\"reason\":\"accepted by the change board\",\"days\":30}"
expect "refuses one for a device that is compliant" 400
want "because that would be permission for a violation that has not happened" 'has not happened yet'
waive "{\"policy_id\":${MGMT},\"device_id\":${DARK},\"reason\":\"accepted by the change board\",\"days\":30}"
expect "and for a device nobody has assessed" 400

waive "{${w},\"reason\":\"Replaced in the Q2 refresh, CHG-4471\",\"days\":30}" "$OP_COOKIES"
expect "an operator accepts the violation for thirty days" 201
W1="$(num id)"
judged "the verdict is waived at once, not at the next sweep" "$MGMT" "$ACC" waived
req GET "/compliance/policies/${MGMT}/results/${ACC}"
want "the violation is still on record underneath" '"failed":1'
want "with the reason beside it" 'CHG-4471'
eq "and the audit log has its own copy of the reason, which outlives the policy" 1 \
   "SELECT count(*) FROM audit_log WHERE action = 'compliance.waiver.grant'
      AND detail->>'reason' LIKE '%CHG-4471%' AND actor = '${OP_EMAIL}'"

waive "{${w},\"reason\":\"Refresh slipped to Q3, CHG-4982\",\"days\":60}"
expect "it can be renewed" 201
W2="$(num id)"
for q in policy=abc policy=0 policy=-1 device=x; do
  req GET "/compliance/waivers?${q}"
  [ "$CODE" = 400 ] || bad "a filter that cannot be read (${q}) answered ${CODE}"
done
ok "a register filtered by something unreadable is refused, not served whole"
waive "{\"policy_id\":${MGMT},\"device_id\":${ACC},\"reason\":\"accepted by the change board\",\"days\":213504}"
expect "a waiver for more days than a clock can count is refused" 400
eq "which ends the first as renewed, not withdrawn" renewed "SELECT ended_why FROM compliance_waivers WHERE id = ${W1}"
eq "and leaves exactly one in force" 1 \
   "SELECT count(*) FROM compliance_waivers WHERE policy_id = ${MGMT} AND device_id = ${ACC} AND ended_at IS NULL"
req POST "/compliance/waivers/${W2}/revoke"
expect "it can be withdrawn" 200
judged "and the violation is back immediately" "$MGMT" "$ACC" fail
eq "the withdrawn waiver is kept, with who ended it" "${EMAIL}" "SELECT ended_by FROM compliance_waivers WHERE id = ${W2}"
req POST "/compliance/waivers/${W2}/revoke"
expect "withdrawing it twice is refused" 409

waive "{${w},\"reason\":\"Short extension, CHG-5003\",\"days\":1}"
expect "one more, for the restart below to find expired" 201
W3="$(num id)"
# Stopped first. Withdrawing the last one left a sweep owed, and if that ran after the date
# below had passed there would be nothing left for the restart to find.
stop_server
sql "UPDATE compliance_waivers SET created_at = now() - interval '3 days',
     expires_at = now() - interval '1 minute' WHERE id = ${W3}" >/dev/null
judged "until something looks, the device still reads waived" "$MGMT" "$ACC" waived

# ---------------------------------------------------------------------------
say "12. A restart, a quiet sweep, and a date arriving"
# ---------------------------------------------------------------------------

RUNS="$(sql "SELECT max(id) FROM compliance_runs")"
SENT="$(outbox "$MGMT")"
if start_server; then ok "the server restarts"; else bad "it did not"; tail -20 "$LOG" | sed 's/^/      /'; exit 1; fi
login "$EMAIL" "$PASSWORD" "$COOKIES"
until_sql 20 t "SELECT finished_at IS NOT NULL FROM compliance_runs WHERE id > ${RUNS} ORDER BY id LIMIT 1"
QUIET="$(sql "SELECT id FROM compliance_runs WHERE id > ${RUNS} ORDER BY id LIMIT 1")"
eq "it sweeps at startup, across three policies" 3 "SELECT policies FROM compliance_runs WHERE id = ${QUIET:-0}"
eq "and reads no configuration at all, because none has changed" 0 \
   "SELECT evaluated FROM compliance_runs WHERE id = ${QUIET:-0}"
judged "but the waiver ran out while it was down, and the violation is back" "$MGMT" "$ACC" fail
eq "the run says one verdict moved" 1 "SELECT changed FROM compliance_runs WHERE id = ${QUIET:-0}"
[ "$(outbox "$MGMT")" = $((SENT+1)) ] && ok "and that is announced as the new violation it is" \
  || bad "$(outbox "$MGMT") messages after the waiver lapsed, want $((SENT+1))"

note "Backups that stop leave the last configuration behind, and it goes on passing. A pass"
note "is about the device now, so it lapses when nobody has been able to read the device."
req POST /compliance/policies "{\"name\":\"${MARK}-aged\",\"selector\":{\"device_ids\":[${CORE}]},
  \"rules\":[{\"name\":\"named\",\"kind\":\"required\",\"pattern\":\"^hostname \"}]}"
expect "a policy the core satisfies" 200
AGED="$(num id)"
evaluate "$AGED"
judged "it is compliant" "$AGED" "$CORE" pass
sql "UPDATE config_versions SET captured_at = now() - interval '40 days' WHERE device_id = ${CORE}" >/dev/null
evaluate "$AGED"
judged "a configuration unchanged for forty days, and read again today, still speaks for it" "$AGED" "$CORE" pass
sql "UPDATE config_state SET last_ok_at = now() - interval '30 days' WHERE device_id = ${CORE}" >/dev/null
evaluate "$AGED"
judged "one nobody has managed to read for a month does not" "$AGED" "$CORE" unknown
req GET "/compliance/policies/${AGED}/results/${CORE}"
want "and the verdict says since when" 'last read from the device on'
req GET "/compliance/policies/${AGED}"
want "no percentage is served on the strength of it" '"compliant_pct":null'
req POST "/devices/${CORE}/config/backup?wait=1" '{}'
expect "the backups work again, and find nothing changed" 200
evaluate "$AGED"
judged "which is enough to bring the verdict back" "$AGED" "$CORE" pass
req DELETE "/compliance/policies/${AGED}"

# ---------------------------------------------------------------------------
say "13. Editing, disabling and deleting"
# ---------------------------------------------------------------------------

REV="$(sql "SELECT revision FROM compliance_policies WHERE id = ${MGMT}")"
req PUT "/compliance/policies/${MGMT}" "$(mgmt_body ",\"channel_id\":${CH_SINK},\"description\":\"reworded\"")"
expect "rewording a policy" 200
eq "does not change its revision, so nothing is re-evaluated" "$REV" "SELECT revision FROM compliance_policies WHERE id = ${MGMT}"
req PUT "/compliance/policies/${MGMT}" "{\"name\":\"${MARK}-mgmt\",\"severity\":\"high\",\"channel_id\":${CH_SINK},
  \"selector\":{\"device_ids\":[${DIST},${ACC}]},\"rules\":[${rule_ssh},${rule_acl},${rule_enc}]}"
expect "narrowing its scope to two devices" 200
eq "does" $((REV+1)) "SELECT revision FROM compliance_policies WHERE id = ${MGMT}"
eq "and the audit log says which devices it stopped covering, not only how many are left" "{} ${DIST}" \
   "SELECT (detail->'was_selector')::text || ' ' || (detail->'selector'->'device_ids'->>0) FROM audit_log
     WHERE action = 'compliance.policy.save' AND object_id = '${MGMT}' ORDER BY id DESC LIMIT 1"
until_sql 15 2 "SELECT count(*) FROM compliance_results WHERE policy_id = ${MGMT}" \
  && ok "and the five devices it no longer covers stop being counted" \
  || bad "$(sql "SELECT count(*) FROM compliance_results WHERE policy_id = ${MGMT}") verdicts remain, want 2"
req GET "/compliance/policies/${MGMT}"
want "with everything in scope read, a percentage is served" '"compliant_pct":50'

note "Two people, one policy, both with the page open. The second save was decided against"
note "a policy that no longer exists, so it is refused, and the first is not lost."
req GET "/compliance/policies/${MGMT}"
STAMP="$(grep -oE '"updated_at":"[^"]+"' "$BODY" | head -1)"
[ -n "$STAMP" ] && ok "a policy is served with the stamp an edit of it can send back" || bad "no updated_at in the policy"
req PUT "/compliance/policies/${MGMT}" "{\"description\":\"the other edit\",${STAMP}}"
expect "the first to save" 200
req PUT "/compliance/policies/${MGMT}" "{\"description\":\"mine\",${STAMP}}"
expect "the second is told somebody got there first" 409
want "in those words" 'somebody else changed this'
eq "and the first edit stands" "the other edit" "SELECT description FROM compliance_policies WHERE id = ${MGMT}"

note "With the audit log unable to take a row, nothing that needs one is done."
sql "ALTER TABLE audit_log ADD CONSTRAINT harness_cmp_refuse CHECK (action NOT LIKE 'compliance.%') NOT VALID" >/dev/null
req PUT "/compliance/policies/${MGMT}" "$(mgmt_body ",\"description\":\"unrecorded\"")"
expect "a policy is not saved" 500
want "and the refusal says why" 'audit log'
req DELETE "/compliance/policies/${MGMT}"
expect "or deleted" 500
waive "{\"policy_id\":${SNMP},\"device_id\":${DIST},\"reason\":\"accepted by the change board\",\"days\":3}"
expect "or a violation accepted" 500
sql "ALTER TABLE audit_log DROP CONSTRAINT harness_cmp_refuse" >/dev/null
eq "none of the three happened" "the other edit 0" \
   "SELECT p.description || ' ' || (SELECT count(*) FROM compliance_waivers WHERE policy_id = ${SNMP}) FROM compliance_policies p WHERE id = ${MGMT}"

req PUT "/compliance/policies/${MGMT}" "{\"name\":\"${MARK}-mgmt\",\"enabled\":false,\"rules\":[${rule_ssh}]}"
expect "disabling it" 200
eq "with the two rules it lost named in the record" 2 \
   "SELECT jsonb_array_length(detail->'rules_removed') FROM audit_log
     WHERE action = 'compliance.policy.save' AND object_id = '${MGMT}' ORDER BY id DESC LIMIT 1"
eq "removes verdicts nobody is maintaining" 0 "SELECT count(*) FROM compliance_results WHERE policy_id = ${MGMT}"
req PUT "/compliance/policies/${MGMT}" "{\"name\":\"${MARK}-renamed\"}"
expect "sending only a new name" 200
eq "changes only the name: still off, still about two devices" "false high 2 1" \
   "SELECT enabled || ' ' || severity || ' ' || jsonb_array_length(selector->'device_ids') || ' ' || jsonb_array_length(rules)
      FROM compliance_policies WHERE id = ${MGMT}"
req PUT "/compliance/policies/${MGMT}" "{\"name\":\"x\",\"revision\":4}"
expect "a field that is not a client's to set is refused" 400
want "by name" 'revision'
req PUT "/compliance/policies/${MGMT}" '{"name":"a\u0000b"}'
expect "and so is a character the database cannot hold" 400
req POST "/compliance/policies/${MGMT}/evaluate"
expect "and evaluating a disabled policy is refused with a reason" 400
curl -s -b "$COOKIES" -o "$CSV" "${BASE}/compliance/policies/${MGMT}/export.csv"
grep -aqF "withheld: this policy has not been evaluated" "$CSV" && ! grep -aqF "no device is in scope" "$CSV" \
  && ok "its export says nobody has looked, and not that it covers nothing" \
  || bad "the export of a disabled policy: $(sed -n 1,20p "$CSV")"

req POST /compliance/policies "{\"name\":\"${MARK}-startup\",\"kind\":\"startup\",
  \"rules\":[{\"name\":\"Hostname is set\",\"kind\":\"required\",\"pattern\":\"hostname|host-name\"}]}"
expect "a policy about what survives a reload" 200
STARTUP="$(num id)"
evaluate "$STARTUP"
judged "reads the startup configuration where there is one" "$STARTUP" "$DIST" pass
judged "and does not accuse Junos of lacking what it has no place for" "$STARTUP" "$WAN" not_applicable

# ---------------------------------------------------------------------------
say "14. The export"
# ---------------------------------------------------------------------------

req POST /compliance/policies "{\"name\":\"=${MARK}-formula\",\"severity\":\"low\",\"rules\":[${rule_acl}]}"
expect "a policy with a hostile name" 200
FORMULA="$(num id)"
evaluate "$FORMULA"
CODE="$(curl -s -b "$VIEW_COOKIES" -o "$CSV" -w '%{http_code}' "${BASE}/compliance/policies/${FORMULA}/export.csv")"
expect "a viewer may export it" 200
grep -aqF "'=${MARK}-formula" "$CSV" && ok "the name cannot run as a spreadsheet formula" \
  || bad "the name was exported live: $(head -2 "$CSV")"
grep -aqF "withheld: too little of the scope" "$CSV" && ok "the withheld percentage says it is withheld" \
  || bad "the percentage is missing without explanation"
grep -aqE "^${MARK}-acc,.*,Violation," "$CSV" && ok "it lists the violations" || bad "no violating device: $(tail -8 "$CSV")"
grep -aqE "^${MARK}-dark,.*Not assessed" "$CSV" && ok "and the device nobody has read" || bad "the unread device is missing"
# The exact lines, not "line vty": the rule's own remediation text says that, and is the
# author's prose rather than anything read from a device.
grep -aqE "line vty 0 4|transport input ssh|snmp-server community" "$CSV" \
  && bad "it quotes configuration" || ok "it quotes no configuration"
leaks "the export" "$CSV"
CODE="$(curl -s -b "$VIEW_COOKIES" -o "$CSV" -w '%{http_code}' "${BASE}/compliance/policies/${SNMP}/export.csv")"
grep -aqiE "public|private" "$CSV" && bad "the credential export names a credential" \
  || ok "an export of the credential policy names no credential"
eq "exporting is recorded" 2 "SELECT count(*) FROM audit_log WHERE action = 'compliance.export' AND actor = '${VIEW_EMAIL}'"

# ---------------------------------------------------------------------------
say "15. Who may do what"
# ---------------------------------------------------------------------------

for path in /compliance/overview /compliance/policies "/compliance/policies/${SNMP}/results/${DIST}" \
            /compliance/waivers /compliance/runs "/devices/${DIST}/compliance"; do
  req GET "$path" "" "$VIEW_COOKIES"; expect "a viewer reads ${path}" 200
done
req POST /compliance/policies "{\"name\":\"${MARK}-v\",\"rules\":[${rule_enc}]}" "$VIEW_COOKIES"; expect "a viewer cannot save a policy" 403
req DELETE "/compliance/policies/${SNMP}" "" "$VIEW_COOKIES";          expect "or delete one" 403
req POST "/compliance/policies/${SNMP}/evaluate" "" "$VIEW_COOKIES";   expect "or have one evaluated" 403
waive "{\"policy_id\":${SNMP},\"device_id\":${DIST},\"reason\":\"accepted by the change board\",\"days\":3}" "$VIEW_COOKIES"
expect "or accept a violation" 403
req GET /compliance/policies "" /dev/null
expect "nobody reads anything without signing in" 401

OTHER="$(sql "INSERT INTO tenants (name, slug) VALUES ('Other', '${MARK}-other') RETURNING id")"
if [ -n "$OTHER" ]; then
  THEIRS="$(sql "INSERT INTO compliance_policies (tenant_id, name, rules, enabled)
    VALUES (${OTHER}, 'theirs', '[{\"name\":\"r\",\"kind\":\"forbidden\",\"pattern\":\"x\"}]', false) RETURNING id")"
  req GET "/compliance/policies/${THEIRS}";                expect "another tenant's policy does not exist" 404
  req GET "/compliance/policies/${THEIRS}/export.csv";     expect "nor does its export" 404
  req DELETE "/compliance/policies/${THEIRS}";             expect "and it cannot be deleted" 404
  waive "{\"policy_id\":${THEIRS},\"device_id\":${DIST},\"reason\":\"accepted by the change board\",\"days\":3}"
  [ "$CODE" = 400 ] || [ "$CODE" = 404 ] && ok "or waived (HTTP $CODE)" || bad "or waived — HTTP $CODE"
  eq "it is still there" 1 "SELECT count(*) FROM compliance_policies WHERE id = ${THEIRS}"
else
  bad "could not create a second tenant to test isolation with"
fi

req DELETE "/compliance/policies/${SITE}"
expect "an administrator deletes a policy" 204
eq "its verdicts go with it" 0 "SELECT count(*) FROM compliance_results WHERE policy_id = ${SITE}"
eq "and the audit row still says what it was called" 1 \
   "SELECT count(*) FROM audit_log WHERE action = 'compliance.policy.delete' AND detail->>'name' = '${MARK}-site'"

# ---------------------------------------------------------------------------
say "16. With the timer off, asking still works"
# ---------------------------------------------------------------------------

stop_server
if start_server VANTAGE_COMPLIANCE_ENABLED=false; then ok "the server starts with the sweep disabled"
else bad "it did not start"; tail -20 "$LOG" | sed 's/^/      /'; exit 1; fi
login "$EMAIL" "$PASSWORD" "$COOKIES"
req GET /compliance/overview
want "and says so, so a still page is not mistaken for a stable estate" '"sweep_running":false'
req POST /compliance/policies "{\"name\":\"${MARK}-byhand\",\"rules\":[${rule_enc}]}"
expect "a policy can still be saved" 200
BYHAND="$(num id)"
until_sql 15 7 "SELECT count(*) FROM compliance_results WHERE policy_id = ${BYHAND}" \
  && ok "and is evaluated, once, because somebody asked" || bad "the save was never evaluated"
eq "with no request left waiting for a loop that is not running" 0 \
   "SELECT count(*) FROM compliance_policies WHERE evaluate_requested_at IS NOT NULL AND enabled AND tenant_id = ${TENANT}"

# ---------------------------------------------------------------------------
say "17. The whole run, looked at from outside"
# ---------------------------------------------------------------------------

leaks "the server log" "$LOG"
eq "no stored finding contains a line of configuration" 0 \
   "SELECT count(*) FROM compliance_results
     WHERE findings::text ~* 'line vty|snmp-server|transport input|access-class|enable secret|spanning-tree'"
# Three were provoked, in section 13, and each is logged once as what it was and once as
# the request it ended.
refused="$(grep -aE 'level=ERROR.*status=500' "$LOG" | grep -acE 'path=/api/v1/compliance/(policies|waivers)')"
[ "$refused" = 3 ] && ok "only the three requests made to fail did" || bad "${refused} compliance requests failed, want 3"
errors="$(grep -aE '"level":"ERROR"|level=ERROR' "$LOG" | grep -av "context canceled" \
  | grep -av "could not be recorded, so it was not made" | grep -avE 'status=500.*path=/api/v1/compliance/|path=/api/v1/compliance/.*status=500')"
if [ -n "$errors" ]; then
  bad "the server logged errors:"; echo "$errors" | head -5 | sed 's/^/      /'
else
  ok "the server logged no errors it was not made to"
fi

say "Result:"
if [ "$fail" -eq 0 ]; then
  printf '\033[32m%d passed\033[0m, \033[32m0 failed\033[0m\n' "$pass"
else
  printf '\033[32m%d passed\033[0m, \033[31m%d failed\033[0m\n' "$pass" "$fail"
  echo; echo "Server log tail:"; tail -30 "$LOG" | sed 's/^/  /'
fi
exit $(( fail > 0 ? 1 : 0 ))
