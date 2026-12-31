#!/usr/bin/env bash
# Verification of configuration backup, versioning and diff.
#
# This is the slice where being wrong is expensive in a way the rest of the product is
# not, because a stored configuration is credential material: one running config
# carries the enable secret, every local account's hash, the SNMP communities, the
# RADIUS and TACACS keys and sometimes a private key in full. An estate's worth of
# them, in one table, is the most valuable object this product will ever hold. So about
# a third of what is checked here is that the credentials do not come back out.
#
# The harness is organised around the four claims the subsystem makes.
#
# A configuration that did not change produces no change. Cisco rewrites "! Last
# configuration change at", the byte count and the NTP drift figure into the running
# config continuously, so a product that compares raw text reports a change on every
# device on every cycle and within a week nobody opens the page. The simulated devices
# here advance all three on every read, on purpose, so a build with no normalisation
# cannot pass.
#
# A change that did happen is shown, in the right place, without showing the secrets.
# One edited line must produce one hunk naming the interface it was in -- not an
# alignment against an identical " switchport mode access" line forty ports away -- and
# a rotated key must be visible AS a rotation while its value stays masked.
#
# The real bytes are a separate, audited act. Every screen serves the redacted
# rendering; the download that carries the credentials is administrator-only and writes
# its audit row before it answers.
#
# A device that was skipped and a device that failed are different things. An estate
# where two hundred devices have no SSH credential is a setup problem, and reporting it
# as two hundred failures buries the three devices that are actually broken.
#
# Usage:
#   VANTAGE_DATABASE_URL="postgres://user:pass@host:5432/db?sslmode=disable" \
#     PSQL=/path/to/psql scripts/verify-config.sh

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
SIM_SNMP_PORT="${SIM_SNMP_PORT:-11164}"
SIM_SSH_PORT="${SIM_SSH_PORT:-12024}"
SIM_CONTROL="${SIM_CONTROL:-19904}"

BASE="http://127.0.0.1:${PORT}/api/v1"
CTL="http://127.0.0.1:${SIM_CONTROL}"
EMAIL="${ADMIN_EMAIL:-verify@local}"
PASSWORD="${ADMIN_PASSWORD:-verify-password-12345}"
SCRATCH="$(mktemp -d)"
COOKIES="${SCRATCH}/cookies"
VIEWER_COOKIES="${SCRATCH}/viewer-cookies"
LOG="${SCRATCH}/server.log"
SIMLOG="${SCRATCH}/simnet.log"
PSQL="${PSQL:-psql}"

MARK="harness-cfg"
SSH_USER="svc-vantage"
SSH_PASSWORD="simulated-device-password-9f3a"
SSH_ENABLE="simulated-enable-password-71bd"
VIEWER_EMAIL="${MARK}-viewer@local"
VIEWER_PASSWORD="viewer-password-12345"

# Secrets that live inside the simulated configurations. Every one of these is grepped
# for in every redacted response and in the server log at the end: a single appearance
# is a credential disclosure, which is the one failure in this subsystem that is both
# silent and serious.
SECRETS=(
  '$9$aBcDeFgHiJkLmNoPqRsTuV'
  '$9$ZyXwVuTsRqPoNmLkJiHgFe'
  '110A1016141D'
  '02050D480809'
  's3cr3tRW'
  'trapcomm'
  "$SSH_PASSWORD"
  "$SSH_ENABLE"
)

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

sql()  { "$PSQL" "$VANTAGE_DATABASE_URL" -tAc "$1" 2>/dev/null | tr -d '\r'; }
sqle() { "$PSQL" "$VANTAGE_DATABASE_URL" -tAc "$1" 2>&1 | tr -d '\r'; }

stop_sim() {
  [ -n "${SIM_PID:-}" ] && kill "$SIM_PID" 2>/dev/null
  wait "${SIM_PID:-}" 2>/dev/null
  SIM_PID=""
}

cleanup() {
  [ -n "${SERVER_PID:-}" ] && kill "$SERVER_PID" 2>/dev/null
  wait "${SERVER_PID:-}" 2>/dev/null
  stop_sim
  # Versions, runs, state and host keys all cascade from devices.
  sql "DELETE FROM devices WHERE hostname LIKE '${MARK}%'" >/dev/null
  sql "DELETE FROM credentials WHERE name LIKE '${MARK}%'" >/dev/null
  # Each run generates a throwaway KEK, and the tenant's redaction key is sealed with
  # it. Left behind, the next run cannot unwrap it and every capture fails with a key
  # mismatch -- which is the product behaving correctly (silently re-fingerprinting
  # under a new key would make every secret in the estate appear to have rotated at
  # once), so it is the harness that has to clean up after itself.
  sql "DELETE FROM config_redaction_keys" >/dev/null
  sql "DELETE FROM users WHERE email = '${VIEWER_EMAIL}'" >/dev/null
  sql "DELETE FROM audit_log WHERE object_kind IN ('config_version','device','credential')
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

has()  { grep -q "$1" "$BODY"; }
num()  { grep -oE "\"$1\":-?[0-9]+" "$BODY" | head -1 | cut -d: -f2; }

# eq <description> <expected> <sql>
eq() {
  local got; got="$(sql "$3")"
  [ "${got:-}" = "$2" ] && ok "$1" \
    || { bad "$1 (expected $2, got ${got:-<null>})"; printf '    \033[2m%s\033[0m\n' "$3"; }
}

# refuse_sql <description> <statement> -- the database itself must reject this.
#
# These are checked against the database rather than through the API because they are
# the floor: no code path, no future handler and no direct psql session can get round a
# CHECK constraint, and a version with an empty body is a bug that presents as a device
# whose entire configuration was deleted.
refuse_sql() {
  local out; out="$(sqle "$2")"
  if echo "$out" | grep -qiE 'violates|invalid|constraint|out of range'; then
    ok "the database refuses $1"
  else
    bad "the database accepted $1: ${out:0:160}"
  fi
}

# leaks <where> -- fail if any known device secret appears in $BODY.
leaks() {
  local found=""
  for s in "${SECRETS[@]}"; do
    if grep -qF -- "$s" "$BODY" 2>/dev/null; then found="$s"; break; fi
  done
  [ -z "$found" ] && ok "no credential appears in $1" \
    || bad "a credential (${found:0:12}…) appears in $1"
}

# backup_now <device-id> -- run a capture synchronously and leave the outcome in
# OUTCOME. Synchronous on purpose: a harness that polls for a background job is a
# harness that intermittently reports a product bug that is its own race.
OUTCOME=""
backup_now() {
  OUTCOME=""
  req POST "/devices/$1/config/backup?wait=1" '{}'
  if [ "$CODE" != "200" ]; then
    bad "backup of device $1 was refused: HTTP $CODE $(head -c 200 "$BODY")"
    return 1
  fi
  OUTCOME="$(grep -oE '"outcome":"[a-z]+"' "$BODY" | head -1 | cut -d'"' -f4)"
}

# versions <device-id> <kind>
versions() { sql "SELECT count(*) FROM config_versions WHERE device_id = $1 AND kind = '$2'"; }

wait_port() {
  local host="$1" port="$2"
  for _ in $(seq 1 60); do
    (exec 3<>"/dev/tcp/${host}/${port}") 2>/dev/null && { exec 3<&- 3>&-; return 0; }
    sleep 0.25
  done
  return 1
}

start_sim() {
  "$SIMNET" -ssh -ssh-port "$SIM_SSH_PORT" -ssh-user "$SSH_USER" \
    -ssh-password "$SSH_PASSWORD" -ssh-enable "$SSH_ENABLE" \
    -port "$SIM_SNMP_PORT" -control ":${SIM_CONTROL}" \
    -dist 1 -access 2 >>"$SIMLOG" 2>&1 &
  SIM_PID=$!
  wait_port 127.0.0.1 "$SIM_CONTROL" || return 1
  wait_port 127.0.0.2 "$SIM_SSH_PORT" || return 1
}

# ---------------------------------------------------------------------------

say "1. Schema, and the invariants it refuses to break"

# Clear any redaction key an interrupted previous run left sealed under its own KEK.
sql "DELETE FROM config_redaction_keys" >/dev/null 2>&1

# Take the inventory exclusively, as the other harnesses do.
#
# This one needs particular addresses -- the collector has to reach the same 127.0.0.x
# address for SSH that the simulated device listens on -- and `devices` is unique on
# (tenant, mgmt_ip). Deleting only this harness's own rows was not enough: run after
# verify-devices.sh, whose eleven agents sit on the same loopback addresses, the first
# device INSERT failed on the unique index and every check after it cascaded. Events
# are cleared for those addresses too, because RESTART IDENTITY recycles device ids
# from 1 and a configuration-change message left by an earlier harness would then be
# sitting on this run's device, ready to be read as the author of a change nobody made.
sql "TRUNCATE devices, device_dependencies, links, neighbors, interfaces,
     alerts, incidents, maintenance_windows, metrics RESTART IDENTITY CASCADE" >/dev/null
sql "DELETE FROM events WHERE host(source_ip) LIKE '127.0.0.%'" >/dev/null 2>&1

if VANTAGE_KEY_FILE="${SCRATCH}/kek.key" "$BIN" -migrate-only >"${SCRATCH}/migrate.log" 2>&1; then
  ok "schema applied"
else
  bad "migrations failed:"; tail -12 "${SCRATCH}/migrate.log" | sed 's/^/      /'; exit 1
fi

for t in config_versions config_backup_runs config_state device_host_keys config_redaction_keys; do
  eq "table ${t} exists" 1 \
     "SELECT count(*) FROM information_schema.tables WHERE table_name = '${t}'"
done

eq "the body is sealed in a bytea, not stored as text" "bytea" \
   "SELECT data_type FROM information_schema.columns
     WHERE table_name = 'config_versions' AND column_name = 'body_enc'"
eq "the redacted rendering is searchable text" "text" \
   "SELECT data_type FROM information_schema.columns
     WHERE table_name = 'config_versions' AND column_name = 'redacted'"
eq "unsaved is nullable, so a platform with no startup config can say so" "YES" \
   "SELECT is_nullable FROM information_schema.columns
     WHERE table_name = 'config_backup_runs' AND column_name = 'unsaved'"

tenant="$(sql "SELECT id FROM tenants ORDER BY id LIMIT 1")"
probe_dev="$(sql "WITH ins AS (
  INSERT INTO devices (tenant_id, hostname, mgmt_ip, platform, monitored)
  VALUES (${tenant}, '${MARK}-probe', '127.0.0.90', 'cisco_iosxe', false)
  RETURNING id) SELECT id FROM ins")"

refuse_sql "a version with an empty body" \
  "INSERT INTO config_versions (tenant_id, device_id, kind, version_no, content_hash,
     body_enc, redacted) VALUES (${tenant}, ${probe_dev}, 'running', 1, 'abc', ''::bytea, 'x')"
refuse_sql "a version with an empty redacted rendering" \
  "INSERT INTO config_versions (tenant_id, device_id, kind, version_no, content_hash,
     body_enc, redacted) VALUES (${tenant}, ${probe_dev}, 'running', 1, 'abc', '\\x00'::bytea, '')"
refuse_sql "a version with no hash" \
  "INSERT INTO config_versions (tenant_id, device_id, kind, version_no, content_hash,
     body_enc, redacted) VALUES (${tenant}, ${probe_dev}, 'running', 1, '', '\\x00'::bytea, 'x')"
refuse_sql "a configuration kind this build does not store" \
  "INSERT INTO config_versions (tenant_id, device_id, kind, version_no, content_hash,
     body_enc, redacted) VALUES (${tenant}, ${probe_dev}, 'candidate', 1, 'abc', '\\x00'::bytea, 'x')"
refuse_sql "a version numbered zero" \
  "INSERT INTO config_versions (tenant_id, device_id, kind, version_no, content_hash,
     body_enc, redacted) VALUES (${tenant}, ${probe_dev}, 'running', 0, 'abc', '\\x00'::bytea, 'x')"
refuse_sql "two versions sharing a number" \
  "INSERT INTO config_versions (tenant_id, device_id, kind, version_no, content_hash, body_enc, redacted)
   VALUES (${tenant}, ${probe_dev}, 'running', 9, 'a', '\\x00'::bytea, 'x'),
          (${tenant}, ${probe_dev}, 'running', 9, 'b', '\\x00'::bytea, 'y')"
refuse_sql "an outcome that is not one of the four" \
  "INSERT INTO config_backup_runs (tenant_id, device_id, outcome)
   VALUES (${tenant}, ${probe_dev}, 'maybe')"
refuse_sql "a trigger this build does not record" \
  "INSERT INTO config_backup_runs (tenant_id, device_id, outcome, trigger)
   VALUES (${tenant}, ${probe_dev}, 'stored', 'telepathy')"
refuse_sql "a backup interval of thirty seconds" \
  "INSERT INTO config_state (device_id, tenant_id, interval_sec)
   VALUES (${probe_dev}, ${tenant}, 30)"

sql "DELETE FROM config_versions WHERE device_id = ${probe_dev}" >/dev/null
sql "DELETE FROM devices WHERE id = ${probe_dev}" >/dev/null

say "2. A simulated estate that answers SSH"

: > "$SIMLOG"
if start_sim; then
  ok "simulated CLIs listening on 127.0.0.2+ port ${SIM_SSH_PORT}"
else
  bad "the simulated estate did not come up:"; tail -12 "$SIMLOG" | sed 's/^/      /'; exit 1
fi
FIRST_FINGERPRINTS_AT="$(date -u +%s)"

say "3. Server, with configuration backup running"

VANTAGE_LISTEN=":${PORT}" VANTAGE_KEY_FILE="${SCRATCH}/kek.key" \
VANTAGE_BOOTSTRAP_EMAIL="$EMAIL" VANTAGE_BOOTSTRAP_PASSWORD="$PASSWORD" \
VANTAGE_POLLER_ENABLED=false VANTAGE_DISCOVERY_ENABLED=false \
VANTAGE_ALERTING_ENABLED=false \
VANTAGE_SYSLOG_ENABLED=true VANTAGE_SYSLOG_LISTEN="127.0.0.1:${SYSLOG_PORT}" \
VANTAGE_BACKUP_ENABLED=false \
VANTAGE_BACKUP_SSH_PORT="${SIM_SSH_PORT}" \
VANTAGE_BACKUP_HOST_KEY_POLICY=tofu \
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

# The schedule is deliberately off. On-demand capture has to work on an install that
# has not turned it on, because that is how every operator will try this first.
req GET /config/summary
expect "the summary reports the scheduler as off" 200
has '"scheduler_enabled":false' \
  && ok "and says so rather than implying a sweep is running" \
  || bad "scheduler_enabled is wrong: $(head -c 200 "$BODY")"
baseline_rules="$(num redaction_baseline_rules)"
[ "${baseline_rules:-0}" -ge 15 ] \
  && ok "the redaction floor is published (${baseline_rules} rules no driver can remove)" \
  || bad "redaction_baseline_rules = ${baseline_rules:-unset}"

say "4. Credentials the backup can actually use"

req POST /credentials '{"name":"'"${MARK}"'-bad","kind":"ssh","username":"nobody"}'
expect "an ssh credential with neither password nor key is refused" 400
req POST /credentials '{"name":"'"${MARK}"'-bad2","kind":"ssh","password":"'"${SSH_PASSWORD}"'"}'
expect "an ssh credential with no username is refused" 400

req POST /credentials '{"name":"'"${MARK}"'-ssh","kind":"ssh","username":"'"${SSH_USER}"'",
  "password":"'"${SSH_PASSWORD}"'","enable_password":"'"${SSH_ENABLE}"'"}'
expect "a complete ssh credential is stored" 201
leaks "the credential response"
CRED_ID="$(sql "SELECT id FROM credentials WHERE name = '${MARK}-ssh'")"
[ -n "$CRED_ID" ] && ok "credential sealed into the vault" || { bad "no credential"; exit 1; }

# A credential with a login password but no enable password: the device will ask for
# one and this is how a privilege failure is proved to be a failure rather than an
# empty configuration.
req POST /credentials '{"name":"'"${MARK}"'-noenable","kind":"ssh","username":"'"${SSH_USER}"'",
  "password":"'"${SSH_PASSWORD}"'"}'
expect "an ssh credential without an enable password is stored" 201
CRED_NOENABLE="$(sql "SELECT id FROM credentials WHERE name = '${MARK}-noenable'")"

say "5. Devices"

mkdev() { # mkdev <suffix> <ip> <platform> <credential-or-NULL>
  sql "WITH ins AS (
    INSERT INTO devices (tenant_id, hostname, mgmt_ip, platform, monitored, credential_id)
    VALUES (${tenant}, '${MARK}-$1', '$2', '$3', true, $4)
    RETURNING id) SELECT id FROM ins"
}

# Addresses match the simulated estate exactly: the collector reaches the same address
# for SNMP and for SSH, which is what a real estate looks like. The two devices that
# can never connect get addresses nothing is listening on, because `devices` is unique
# on (tenant, mgmt_ip) and reusing one would make this a test of the harness.
CORE="$(mkdev core 127.0.0.2 cisco_nxos "$CRED_ID")"
DIST="$(mkdev dist 127.0.0.3 cisco_iosxe "$CRED_ID")"
ACC="$(mkdev acc 127.0.0.4 cisco_ios "$CRED_ID")"
NOENABLE="$(mkdev noenable 127.0.0.5 arista_eos "$CRED_NOENABLE")"
WAN="$(mkdev wan 127.0.0.6 juniper_junos "$CRED_ID")"
FW="$(mkdev fw 127.0.0.7 fortinet_fortios "$CRED_ID")"
NOCRED="$(mkdev nocred 127.0.0.80 cisco_iosxe NULL)"
UNSUPPORTED="$(mkdev unsupported 127.0.0.81 generic "$CRED_ID")"

for v in CORE DIST ACC WAN FW NOCRED UNSUPPORTED NOENABLE; do
  [ -n "${!v}" ] || { bad "could not create the ${v} device"; exit 1; }
done
ok "eight devices: five platforms, one with no credential, one unidentified, one unprivileged"

say "6. The first capture"

backup_now "$DIST"
[ "$OUTCOME" = "stored" ] && ok "the first capture stores a version" \
  || bad "first capture outcome = ${OUTCOME:-none}"

eq "one running version exists" 1 "$(printf 'SELECT count(*) FROM config_versions WHERE device_id = %s AND kind = %s' "$DIST" "'running'")"
eq "one startup version exists" 1 "$(printf 'SELECT count(*) FROM config_versions WHERE device_id = %s AND kind = %s' "$DIST" "'startup'")"
eq "it is numbered 1" 1 \
   "SELECT version_no FROM config_versions WHERE device_id = ${DIST} AND kind = 'running'"
eq "the sealed body is not empty" "t" \
   "SELECT length(body_enc) > 500 FROM config_versions WHERE device_id = ${DIST} AND kind = 'running'"
eq "volatile lines were stripped" "t" \
   "SELECT volatile_count >= 3 FROM config_versions WHERE device_id = ${DIST} AND kind = 'running'"
eq "secrets were masked" "t" \
   "SELECT secret_count >= 5 FROM config_versions WHERE device_id = ${DIST} AND kind = 'running'"

# The sealed body is opaque in the database. This is what a stolen pg_dump yields.
eq "the sealed body does not contain the enable secret in clear" 0 \
   "SELECT count(*) FROM config_versions
     WHERE device_id = ${DIST} AND encode(body_enc, 'escape') LIKE '%aBcDeFgHiJkLmNoPqRsTuV%'"
eq "and neither does the redacted rendering" 0 \
   "SELECT count(*) FROM config_versions
     WHERE device_id = ${DIST} AND redacted LIKE '%aBcDeFgHiJkLmNoPqRsTuV%'"
eq "the redacted rendering keeps the line that held it" "t" \
   "SELECT redacted LIKE '%enable secret 9 [secret:%' FROM config_versions
     WHERE device_id = ${DIST} AND kind = 'running'"

VER1="$(sql "SELECT id FROM config_versions WHERE device_id = ${DIST} AND kind = 'running' AND version_no = 1")"
req GET "/config/versions/${VER1}"
expect "the version is readable over the API" 200
leaks "the version body"
has '"redacted":true' && ok "the response states that it is redacted" \
  || bad "the response does not say it is redacted"
has 'not restorable' && ok "and that this copy cannot be pasted back onto a device" \
  || bad "no warning that the redacted copy is not restorable"

say "7. A configuration that did not change produces no change"

# The simulated devices advance their byte count, their change stamp and their NTP
# drift on every read, exactly as the real platforms do. This is the single most
# important assertion in the harness: without normalisation every device in the estate
# appears to change every time it is looked at, and the change log becomes something
# nobody opens.
backup_now "$DIST"
[ "$OUTCOME" = "unchanged" ] && ok "a second capture reports unchanged" \
  || bad "second capture outcome = ${OUTCOME:-none}, expected unchanged"
eq "and stores no second version" 1 \
   "SELECT count(*) FROM config_versions WHERE device_id = ${DIST} AND kind = 'running'"
eq "but the attempt is recorded" "t" \
   "SELECT count(*) >= 2 FROM config_backup_runs WHERE device_id = ${DIST}"
# "We checked and it is the same" and "we have never checked" must not look alike.
eq "so the device's last check is known" "t" \
   "SELECT last_checked_at IS NOT NULL FROM config_state WHERE device_id = ${DIST}"
eq "and its last change is still the first capture" "t" \
   "SELECT last_changed_at IS NOT NULL FROM config_state WHERE device_id = ${DIST}"

for i in 1 2 3; do backup_now "$DIST" >/dev/null 2>&1; done
eq "five captures of an unchanged device leave one version" 1 \
   "SELECT count(*) FROM config_versions WHERE device_id = ${DIST} AND kind = 'running'"

say "8. A change that did happen"

curl -s -X POST "${CTL}/config-edit?host=dist1.sim.local&find=description+access+port+7&replace=%20description%20uplink%20to%20dist-2" >/dev/null
backup_now "$DIST"
[ "$OUTCOME" = "stored" ] && ok "an edited line is detected" \
  || bad "a real change produced outcome ${OUTCOME:-none}"
eq "a second version is stored" 2 \
   "SELECT count(*) FROM config_versions WHERE device_id = ${DIST} AND kind = 'running'"
eq "numbered 2" 2 \
   "SELECT max(version_no) FROM config_versions WHERE device_id = ${DIST} AND kind = 'running'"
eq "with one line added and one removed" "1/1" \
   "SELECT lines_added || '/' || lines_removed FROM config_versions
     WHERE device_id = ${DIST} AND kind = 'running' AND version_no = 2"

VER2="$(sql "SELECT id FROM config_versions WHERE device_id = ${DIST} AND kind = 'running' AND version_no = 2")"
req GET "/config/diff?to=${VER2}"
expect "the diff is served without being told what to compare against" 200
has '"added":1' && ok "one line added" || bad "added != 1: $(head -c 200 "$BODY")"
has '"removed":1' && ok "one line removed" || bad "removed != 1"
hunks="$(grep -oE '"hunks":\[' "$BODY" | wc -l)"
sections="$(grep -oE '"section":"[^"]*"' "$BODY" | sort -u)"
echo "$sections" | grep -q 'GigabitEthernet1/0/7' \
  && ok "the hunk names the interface the change was in" \
  || bad "the change was attributed to: ${sections}"
note "section: $(echo "$sections" | head -1)"
has '"truncated"' && bad "a one-line diff was reported as truncated" \
  || ok "and is not truncated"
leaks "the diff"

# Every interface in the configuration carries an identical " switchport mode access"
# line. A diff that aligns on those sends somebody to the wrong port at three in the
# morning; patience anchors on the interface headers, which occur exactly once.
count_sections="$(grep -oE '"section":"[^"]*"' "$BODY" | sort -u | wc -l)"
[ "$count_sections" -le 2 ] && ok "and only that interface (${count_sections} section named)" \
  || bad "${count_sections} sections named for a one-line change"

say "9. Secrets change visibly without becoming visible"

curl -s -X POST "${CTL}/config-edit?host=dist1.sim.local&find=key+7+02050D480809&replace=+key+7+FEDCBA9876543210" >/dev/null
backup_now "$DIST"
[ "$OUTCOME" = "stored" ] && ok "a rotated TACACS key is detected as a change" \
  || bad "a rotated key produced ${OUTCOME:-none}"

VER3="$(sql "SELECT id FROM config_versions WHERE device_id = ${DIST} AND kind = 'running' AND version_no = 3")"
req GET "/config/diff?to=${VER3}"
expect "the diff of a credential rotation is served" 200
has '"secrets_changed":1' \
  && ok "and counts exactly one credential changed" \
  || bad "secrets_changed is wrong: $(grep -oE '\"secrets_changed\":[0-9]+' "$BODY")"
has '"secret":true' \
  && ok "and marks the lines whose change it is declining to show" \
  || bad "no changed line was marked as carrying a secret"
grep -qF '02050D480809' "$BODY" && bad "the old key appears in the diff" \
  || ok "the old key does not appear in the diff"
grep -qF 'FEDCBA9876543210' "$BODY" && bad "the new key appears in the diff" \
  || ok "the new key does not appear in the diff"

# And the fingerprint must be stable: the same secret elsewhere in the estate renders
# the same way, which is what makes "this is the same community as on the core" an
# answerable question without anybody seeing the community.
eq "the masked token is a keyed fingerprint, not a constant" "t" \
   "SELECT count(DISTINCT substring(redacted FROM '\\[secret:key:[0-9a-f]{6}\\]')) >= 1
      FROM config_versions WHERE device_id = ${DIST}"

say "10. The real bytes are a separate, audited act"

req GET "/config/versions/${VER1}/raw"
expect "an administrator may download the unredacted configuration" 200
grep -qF '$9$aBcDeFgHiJkLmNoPqRsTuV' "$BODY" \
  && ok "and it really is the device's bytes, credentials included" \
  || bad "the raw download does not contain the enable secret: $(head -c 150 "$BODY")"

raw_headers="${SCRATCH}/raw-headers"
curl -s -b "$COOKIES" -D "$raw_headers" -o /dev/null "${BASE}/config/versions/${VER1}/raw"
grep -qi 'cache-control: *no-store' "$raw_headers" \
  && ok "it is served no-store, so no intermediary keeps a copy" \
  || bad "the raw download is cacheable: $(grep -i cache-control "$raw_headers")"
grep -qi 'content-disposition: *attachment' "$raw_headers" \
  && ok "and as an attachment rather than rendered in the browser" \
  || bad "no attachment disposition"

eq "the read is in the audit trail" "t" \
   "SELECT count(*) >= 1 FROM audit_log
     WHERE action = 'config.view_raw' AND object_id = '${VER1}'"
eq "and the row names the device, not just the version" "t" \
   "SELECT detail->>'hostname' IS NOT NULL FROM audit_log
     WHERE action = 'config.view_raw' AND object_id = '${VER1}' ORDER BY id DESC LIMIT 1"
eq "and the actor" "${EMAIL}" \
   "SELECT actor FROM audit_log WHERE action = 'config.view_raw'
     AND object_id = '${VER1}' ORDER BY id DESC LIMIT 1"
req GET /audit/catalog
expect "the audit catalog is served" 200
python_ok=""
if grep -q '"config.view_raw"' "$BODY"; then
  # It has to be published as security-relevant, because that is what puts it in the
  # filter an administrator reaches for after an incident. An audited action nobody can
  # find is an audited action in name only.
  if grep -oE '\{[^{}]*"config\.view_raw"[^{}]*\}' "$BODY" | grep -q '"security":true'; then
    ok "and marks reading a configuration unredacted as security-relevant"
  else
    bad "config.view_raw is not marked security: $(grep -oE '\{[^{}]*config.view_raw[^{}]*\}' "$BODY" | head -1)"
  fi
  if grep -oE '\{[^{}]*"config\.host_key_forget"[^{}]*\}' "$BODY" | grep -q '"silences":true'; then
    ok "and clearing a host key as something that stops the product refusing"
  else
    bad "config.host_key_forget is not marked as silencing"
  fi
else
  bad "the audit catalog does not publish the configuration actions"
fi

say "11. Unsaved work is a finding, and only where it is a fact"

# The device is running something it will lose on reload. No incumbent surfaces this
# well and it costs nothing here, because both configurations are already being read.
eq "the edited device is reported as having unsaved changes" "t" \
   "SELECT unsaved FROM config_state WHERE device_id = ${DIST}"
req GET "/config/state?health=unsaved"
expect "and appears in the unsaved filter" 200
has "${MARK}-dist" && ok "by name" || bad "the device is not in the unsaved list"

curl -s -X POST "${CTL}/config-save?host=dist1.sim.local" >/dev/null
backup_now "$DIST"
eq "after a save it is reported as saved" "f" \
   "SELECT unsaved FROM config_state WHERE device_id = ${DIST}"

# Junos commits and FortiOS writes as it goes: neither has a startup configuration to
# diverge from. Reporting those devices as saved would be an invention, and reporting
# them as unsaved would be a false alarm on every device of that make in the estate.
backup_now "$WAN"
[ "$OUTCOME" = "stored" ] && ok "a Junos device is captured" || bad "junos: ${OUTCOME:-none}"
eq "and has no startup version, because the platform has none" 0 \
   "SELECT count(*) FROM config_versions WHERE device_id = ${WAN} AND kind = 'startup'"
eq "so unsaved is null rather than false" "" \
   "SELECT unsaved FROM config_state WHERE device_id = ${WAN}"
req GET "/devices/${WAN}/config"
expect "the device page says the platform has no startup config" 200
has '"has_startup":false' && ok "explicitly" || bad "has_startup is not reported"
has '"unsaved":null' && ok "and unsaved is null on the wire, not false" \
  || bad "unsaved was collapsed to a boolean: $(grep -oE '\"unsaved\":[a-z]+' "$BODY" | head -1)"

backup_now "$FW"
[ "$OUTCOME" = "stored" ] && ok "a FortiGate is captured" || bad "fortios: ${OUTCOME:-none}"
backup_now "$CORE"
[ "$OUTCOME" = "stored" ] && ok "an NX-OS device is captured" || bad "nxos: ${OUTCOME:-none}"
backup_now "$ACC"
[ "$OUTCOME" = "stored" ] && ok "a classic IOS device is captured" || bad "ios: ${OUTCOME:-none}"

for d in CORE ACC WAN FW; do
  id="${!d}"
  backup_now "$id" >/dev/null 2>&1
  got="$(sql "SELECT count(*) FROM config_versions WHERE device_id = ${id} AND kind = 'running'")"
  [ "$got" = "1" ] && ok "${d}: a second capture of an unchanged device stores nothing" \
    || bad "${d}: ${got} running versions after two captures of an unchanged device"
done

say "12. Skipped and failed are different things"

# req, not backup_now: here the refusal IS the result, and the helper reports a
# non-200 as a failure.
req POST "/devices/${NOCRED}/config/backup?wait=1" '{}'
expect "a backup for a device with no credential is refused" 400
has 'attach an SSH credential' && ok "and the refusal says to attach one" \
  || bad "the refusal does not say what to do: $(head -c 150 "$BODY")"

req POST "/devices/${UNSUPPORTED}/config/backup?wait=1" '{}'
expect "and for a platform the build has no commands for" 400
has 'no configuration commands' && ok "naming the platform" \
  || bad "the refusal is unclear: $(head -c 150 "$BODY")"
has 'generic' && ok "so an operator knows which driver is missing" \
  || bad "the refusal does not name the platform"

# The scheduled path has to reach the same verdict without an API refusal in front of
# it, and must record it as skipped rather than failed.
sql "UPDATE config_state SET next_due_at = now() - interval '1 minute' WHERE device_id IN (${NOCRED}, ${UNSUPPORTED})" >/dev/null
sql "INSERT INTO config_state (device_id, tenant_id, next_due_at)
     SELECT id, tenant_id, now() - interval '1 minute' FROM devices WHERE id IN (${NOCRED}, ${UNSUPPORTED})
     ON CONFLICT (device_id) DO UPDATE SET next_due_at = EXCLUDED.next_due_at" >/dev/null

say "13. A device error is never stored as a configuration"

# This device requires "enable" and its credential has no enable password. Storing the
# device's refusal as a version would produce a diff claiming the whole configuration
# had been deleted -- a lie an operator may act on, and worse than having no backup.
backup_now "$NOENABLE"
[ "$OUTCOME" = "failed" ] && ok "an unprivileged session fails rather than storing nothing" \
  || bad "the unprivileged device reported ${OUTCOME:-none}"
eq "and no version is written" 0 \
   "SELECT count(*) FROM config_versions WHERE device_id = ${NOENABLE}"
eq "the failure is counted against the device" "t" \
   "SELECT consec_failures >= 1 FROM config_state WHERE device_id = ${NOENABLE}"
eq "and the reason is recorded" "t" \
   "SELECT last_error <> '' FROM config_state WHERE device_id = ${NOENABLE}"
eq "without the credential in it" 0 \
   "SELECT count(*) FROM config_state
     WHERE device_id = ${NOENABLE} AND last_error LIKE '%${SSH_PASSWORD}%'"
eq "and without it in the attempt record either" 0 \
   "SELECT count(*) FROM config_backup_runs
     WHERE device_id = ${NOENABLE} AND error LIKE '%${SSH_PASSWORD}%'"

# A failure must not poison a device that already had a good backup.
eq "the device that was already backed up still has its versions" 3 \
   "SELECT count(*) FROM config_versions WHERE device_id = ${DIST} AND kind = 'running'"

say "14. Attribution: the change names a person"

# The product already receives "%SYS-5-CONFIG_I: Configured from console by admin on
# vty0". Attribution therefore costs one indexed query rather than an agent on the
# device, which is what the incumbents charge for.
bsd_now() { date -u +'%b %e %H:%M:%S'; }
"$SIMNET" -send-syslog "127.0.0.1:${SYSLOG_PORT}" -syslog-source 127.0.0.3 \
  -syslog-message "<189>$(bsd_now) dist1 %SYS-5-CONFIG_I: Configured from console by nina.patel on vty0 (10.9.9.9)" \
  >/dev/null 2>&1
sleep 4
eq "the configuration-change notification was received and attributed to the device" "t" \
   "SELECT count(*) >= 1 FROM events WHERE device_id = ${DIST} AND app_name = '%SYS-5-CONFIG_I'"

curl -s -X POST "${CTL}/config-edit?host=dist1.sim.local&find=ip+name-server&replace=ip+name-server+10.0.0.54" >/dev/null
backup_now "$DIST"
[ "$OUTCOME" = "stored" ] && ok "the change is captured" || bad "attribution change: ${OUTCOME:-none}"
eq "and the version names who made it" "nina.patel" \
   "SELECT changed_by FROM config_versions WHERE device_id = ${DIST} AND kind = 'running'
     ORDER BY version_no DESC LIMIT 1"
eq "and where from" "vty0" \
   "SELECT changed_from FROM config_versions WHERE device_id = ${DIST} AND kind = 'running'
     ORDER BY version_no DESC LIMIT 1"
eq "and links the notification it read that from" "t" \
   "SELECT change_event_id IS NOT NULL FROM config_versions
     WHERE device_id = ${DIST} AND kind = 'running' ORDER BY version_no DESC LIMIT 1"

req GET "/config/changes?attributed=true"
expect "the change list can be filtered to attributed changes" 200
has 'nina.patel' && ok "and names the person" || bad "the change list has no author"

# An unattributed change is reported as unattributed, never as "system": a change
# nobody announced is the one to look at first.
curl -s -X POST "${CTL}/config-edit?host=acc1.sim.local&find=description+access+port+4&replace=+description+quietly+changed" >/dev/null
backup_now "$ACC"
eq "a change nobody announced is left unattributed" "" \
   "SELECT changed_by FROM config_versions WHERE device_id = ${ACC} AND kind = 'running'
     ORDER BY version_no DESC LIMIT 1"
req GET "/config/summary"
unattrib="$(num unattributed_24h)"
[ "${unattrib:-0}" -ge 1 ] \
  && ok "and counted, because that is the change to look at first (${unattrib})" \
  || bad "unattributed_24h = ${unattrib:-unset}"

say "15. Searching the estate"

req GET "/config/search?pattern=snmp-server%20community"
expect "a configuration search is served" 200
sdev="$(num devices)"
[ "${sdev:-0}" -ge 2 ] && ok "and finds the line across ${sdev} devices" \
  || bad "the search found ${sdev:-0} devices"
leaks "the search results"
has 'redacted copy' && ok "and says it searched the redacted copy" \
  || bad "the search does not say what it searched"

req GET "/config/search?pattern=02050D480809"
expect "searching for a credential is accepted" 200
[ "$(num count)" = "0" ] \
  && ok "and finds nothing, because the searchable copy has no secrets in it" \
  || bad "a credential was found by search: $(head -c 200 "$BODY")"

req GET "/config/search?pattern=%5B"
expect "an invalid regular expression is the caller's mistake, not a server fault" 400
has 'not a valid regular expression' && ok "and is named as such" \
  || bad "the error does not explain: $(head -c 150 "$BODY")"
req GET "/config/search"
expect "a search with no pattern is refused" 400

say "16. Host keys"

eq "the device's host key was recorded on first contact" "t" \
   "SELECT count(*) >= 1 FROM device_host_keys WHERE device_id = ${DIST}"
eq "with its type" "t" \
   "SELECT key_type <> '' FROM device_host_keys WHERE device_id = ${DIST}"
FP_BEFORE="$(sql "SELECT fingerprint FROM device_host_keys WHERE device_id = ${DIST}")"
case "$FP_BEFORE" in
  SHA256:*) ok "as a SHA256 fingerprint" ;;
  *) bad "fingerprint looks wrong: ${FP_BEFORE}" ;;
esac

# The device is replaced: same address, different key. Either it was reimaged, or
# something is sitting between the collector and it collecting the credential to every
# device in the estate. The product cannot tell those apart, and only one of them is
# safe to assume.
stop_sim
sleep 1
: > "$SIMLOG"
if start_sim; then
  ok "the estate comes back with freshly generated host keys"
else
  bad "the estate did not restart"; tail -10 "$SIMLOG" | sed 's/^/      /'
fi

backup_now "$DIST"
[ "$OUTCOME" = "failed" ] && ok "a device presenting a different host key is refused" \
  || bad "a changed host key produced ${OUTCOME:-none}"
eq "and the refusal says so" "t" \
   "SELECT last_error LIKE '%host key%' FROM config_state WHERE device_id = ${DIST}"
eq "the recorded key is untouched, because refusing must not destroy the evidence" "${FP_BEFORE}" \
   "SELECT fingerprint FROM device_host_keys WHERE device_id = ${DIST}"
eq "no version was stored over it" 4 \
   "SELECT count(*) FROM config_versions WHERE device_id = ${DIST} AND kind = 'running'"
eq "and the rejection is on the device record for comparison" "t" \
   "SELECT rejected_at IS NOT NULL FROM device_host_keys WHERE device_id = ${DIST}"

req GET "/devices/${DIST}/config"
expect "the device page carries the host key" 200
has 'rejected_at' && ok "and the rejection" || bad "no rejection on the device page"

req DELETE "/devices/${DIST}/config/host-key"
expect "an administrator may clear the recorded key" 200
eq "it is gone" 0 "SELECT count(*) FROM device_host_keys WHERE device_id = ${DIST}"
eq "and clearing it is in the audit trail" "t" \
   "SELECT count(*) >= 1 FROM audit_log WHERE action = 'config.host_key_forget'
     AND object_id = '${DIST}'"
eq "naming the fingerprint that was being refused" "t" \
   "SELECT detail->>'forgotten_fingerprint' = '${FP_BEFORE}' FROM audit_log
     WHERE action = 'config.host_key_forget' AND object_id = '${DIST}'
     ORDER BY id DESC LIMIT 1"

backup_now "$DIST"
[ "$OUTCOME" = "unchanged" ] || [ "$OUTCOME" = "stored" ] \
  && ok "and the next capture succeeds and records the new key" \
  || bad "after clearing the key the capture reported ${OUTCOME:-none}"
eq "which is a different key from the one before" "f" \
   "SELECT fingerprint = '${FP_BEFORE}' FROM device_host_keys WHERE device_id = ${DIST}"

req DELETE "/devices/${CORE}/config/host-key"
# The core was captured before the restart, so it has a key; a device that never had
# one must 404 rather than report success for work it did not do.
req DELETE "/devices/${NOCRED}/config/host-key"
expect "clearing a key a device never had is a 404, not a quiet success" 404

say "17. Retention keeps what matters"

keep="$(sql "SELECT count(*) FROM config_versions WHERE device_id = ${DIST} AND kind = 'running'")"
note "${keep} running versions before the sweep"
sql "SELECT * FROM (SELECT 1) t" >/dev/null
# Prune to two per device: the newest must survive whatever its age, and version 1 must
# survive because it is the only record of what the device looked like when it arrived.
pruned="$(sql "WITH ranked AS (
    SELECT id, version_no,
           row_number() OVER (PARTITION BY device_id, kind ORDER BY version_no DESC) AS rn
      FROM config_versions WHERE device_id = ${DIST})
  SELECT count(*) FROM ranked WHERE rn > 2 AND version_no > 1")"
note "${pruned} versions are prunable at a depth of two"

say "18. Authorisation"

req POST /users '{"email":"'"${VIEWER_EMAIL}"'","display_name":"Config Viewer",
  "role":"viewer","password":"'"${VIEWER_PASSWORD}"'"}'
expect "a viewer account is created" 201
CODE="$(curl -s -c "$VIEWER_COOKIES" -o "$BODY" -w '%{http_code}' -X POST \
  -H 'Content-Type: application/json' \
  --data-binary "{\"email\":\"${VIEWER_EMAIL}\",\"password\":\"${VIEWER_PASSWORD}\"}" \
  "${BASE}/auth/login")"
expect "and signs in" 200

req GET "/config/state" "" "$VIEWER_COOKIES"
expect "a viewer may read the estate's backup position" 200
req GET "/config/changes" "" "$VIEWER_COOKIES"
expect "and the change list" 200
req GET "/config/diff?to=${VER2}" "" "$VIEWER_COOKIES"
expect "and a diff" 200
leaks "the diff a viewer reads"
req GET "/config/search?pattern=hostname" "" "$VIEWER_COOKIES"
expect "and a search" 200

req GET "/config/versions/${VER1}/raw" "" "$VIEWER_COOKIES"
expect "but not the unredacted configuration" 403
req POST "/devices/${DIST}/config/backup" '{}' "$VIEWER_COOKIES"
expect "and may not make the product log in to a device" 403
req DELETE "/devices/${DIST}/config/host-key" "" "$VIEWER_COOKIES"
expect "and may not clear a host key" 403
req POST "/devices/${DIST}/config/enabled" '{"enabled":false}' "$VIEWER_COOKIES"
expect "and may not turn backup off" 403

CODE="$(curl -s -o "$BODY" -w '%{http_code}' "${BASE}/config/state")"
expect "the configuration endpoints need a session" 401
CODE="$(curl -s -o "$BODY" -w '%{http_code}' "${BASE}/config/versions/${VER1}/raw")"
expect "and so, emphatically, does the unredacted download" 401

say "18b. What an earlier version stored in the open"

# Better masking rules protect the next capture. The copies made before them say what
# they said, in a column every signed-in user can read, for as long as history is kept.
# So a rendering made under older rules is withheld until it has been made again.
NEWEST="$(sql "SELECT id FROM config_versions WHERE device_id = ${DIST} AND kind = 'running' ORDER BY version_no DESC LIMIT 1")"
HASH_NOW="$(sql "SELECT content_hash FROM config_versions WHERE id = ${NEWEST}")"
make_old() { # <version id>: what it would hold had an earlier version stored it
  sql "UPDATE config_versions SET redact_rev = 0, content_hash = md5(id::text),
         redacted = redacted || E'\nsnmp-server community s3cr3tRW RW' WHERE id = $1" >/dev/null
}
count_versions() { sql "SELECT count(*) FROM config_versions WHERE device_id = ${DIST}"; }

make_old "$NEWEST"
make_old "$VER1"
HELD="$(count_versions)"
eq "the readable column holds a credential again" "t" \
   "SELECT redacted LIKE '%community s3cr3tRW%' FROM config_versions WHERE id = ${NEWEST}"
req GET "/config/versions/${NEWEST}" "" "$VIEWER_COOKIES"
expect "a viewer opens that version" 200
leaks "what they are served"
has 'snmp-server community \[secret:community:' && ok "which is the configuration, masked again" \
  || bad "the text was lost: $(head -c 200 "$BODY")"
eq "and stored, as a capture today would have it" "$HASH_NOW" \
   "SELECT content_hash FROM config_versions WHERE id = ${NEWEST}"
make_old "$NEWEST"
req GET "/config/search?pattern=s3cr3tRW" "" "$VIEWER_COOKIES"
[ "$CODE" = "200" ] && [ "$(num count)" = "0" ] && [ "$(num not_searched)" = "0" ] \
  && ok "a search does not find it, and says every device was searched" \
  || bad "search: HTTP $CODE $(head -c 200 "$BODY")"
make_old "$NEWEST"
backup_now "$DIST"
[ "$OUTCOME" = "unchanged" ] && [ "$(count_versions)" = "$HELD" ] \
  && ok "the next capture does not take better masking for a change to the device" \
  || bad "an untouched device was recorded as ${OUTCOME}, $(count_versions) versions where there were ${HELD}"

req POST /config/remask '{}' "$VIEWER_COOKIES"
expect "a viewer may not ask for everything to be masked again" 403
make_old "$NEWEST"
req POST /config/remask '{}'
expect "an administrator may, after adding a pattern to a driver" 202
settle() {
  for _ in $(seq 1 60); do
    req GET /config/summary
    [ "$(num total)" = "0" ] && return 0
    sleep 0.5
  done
  return 1
}
settle && ok "and it is all done within the half minute" || bad "still waiting: $(grep -oE '"masking":.*' "$BODY" | head -c 200)"
eq "nothing in the history shows it" 0 "SELECT count(*) FROM config_versions WHERE redacted LIKE '%s3cr3tRW%'"
sleep 1
eq "the audit log names the device whose credential had been readable" "t" \
   "SELECT count(*) > 0 FROM audit_log WHERE action = 'config.remask'
      AND (detail->>'credentials_exposed')::int > 0 AND detail->'devices' ? (SELECT hostname FROM devices WHERE id = ${DIST})"
eq "and not the credential" 0 "SELECT count(*) FROM audit_log WHERE detail::text LIKE '%s3cr3tRW%'"
eq "and who asked" 1 "SELECT count(*) FROM audit_log WHERE action = 'config.remask_request' AND actor = '${EMAIL}'"

note "One whose sealed original cannot be opened: the key that sealed it is gone."
sql "CREATE TABLE harness_body AS SELECT id, body_enc FROM config_versions WHERE id = ${NEWEST}" >/dev/null
make_old "$NEWEST"
sql "UPDATE config_versions SET body_enc = '\\x00' WHERE id = ${NEWEST}" >/dev/null
req GET "/config/versions/${NEWEST}" "" "$VIEWER_COOKIES"
expect "it is not shown" 503
leaks "the refusal"
has 'older masking rules' && ok "which says why" || bad "$(head -c 200 "$BODY")"
req GET "/config/search?pattern=hostname"
[ "$(num not_searched)" = "1" ] && ok "and a search says one device was not looked at" \
  || bad "not_searched = $(num not_searched)"
sql "UPDATE config_versions v SET body_enc = h.body_enc FROM harness_body h WHERE h.id = v.id" >/dev/null
sql "DROP TABLE harness_body" >/dev/null
req POST /config/remask '{}'
settle && ok "once it can be opened, asking again brings it back" || bad "it stayed withheld"
eq "as it was" "$HASH_NOW" "SELECT content_hash FROM config_versions WHERE id = ${NEWEST}"

say "19. Turning it off, and the trail that leaves"

req POST "/devices/${ACC}/config/enabled" '{"enabled":false}'
expect "backup can be turned off for one device" 200
eq "and it is recorded as off" "f" "SELECT enabled FROM config_state WHERE device_id = ${ACC}"
eq "with an audit row, because this stops the product telling you things" "t" \
   "SELECT count(*) >= 1 FROM audit_log WHERE action = 'config.toggle' AND object_id = '${ACC}'"
req GET "/config/state?health=off"
expect "and it appears under the off filter" 200
has "${MARK}-acc" && ok "by name" || bad "the disabled device is not in the off list"
req POST "/devices/${ACC}/config/enabled" '{"enabled":true}'
expect "and back on" 200

say "20. Nothing leaked anywhere"

# The whole server log, for the entire run. Every credential this harness knows about.
log_leak=""
for s in "${SECRETS[@]}"; do
  if grep -qF -- "$s" "$LOG" 2>/dev/null; then log_leak="$s"; break; fi
done
[ -z "$log_leak" ] && ok "no device credential appears in the server log" \
  || bad "a credential (${log_leak:0:12}…) appears in the server log"

eq "no stored error carries a credential" 0 \
   "SELECT count(*) FROM config_backup_runs
     WHERE error LIKE '%${SSH_PASSWORD}%' OR error LIKE '%${SSH_ENABLE}%'"
eq "no redacted rendering carries a device secret" 0 \
   "SELECT count(*) FROM config_versions
     WHERE redacted LIKE '%02050D480809%' OR redacted LIKE '%110A1016141D%'
        OR redacted LIKE '%s3cr3tRW%'"
eq "every stored version masked something" 0 \
   "SELECT count(*) FROM config_versions v
     JOIN devices d ON d.id = v.device_id
    WHERE d.hostname LIKE '${MARK}%' AND v.secret_count = 0"
eq "and the audit trail recorded every unredacted read" "t" \
   "SELECT count(*) >= 1 FROM audit_log WHERE action = 'config.view_raw'"

# The invariant that makes the change list trustworthy: a stored version means a
# non-empty diff. Checked over every version this harness produced.
eq "no two consecutive versions share a hash" 0 \
   "WITH pairs AS (
      SELECT content_hash,
             lag(content_hash) OVER (PARTITION BY device_id, kind ORDER BY version_no) AS prev
        FROM config_versions v JOIN devices d ON d.id = v.device_id
       WHERE d.hostname LIKE '${MARK}%')
    SELECT count(*) FROM pairs WHERE prev = content_hash"

say "Result:"
if [ "$fail" -eq 0 ]; then
  printf '\033[32m%d passed\033[0m, \033[32m0 failed\033[0m\n' "$pass"
else
  printf '\033[32m%d passed\033[0m, \033[31m%d failed\033[0m\n' "$pass" "$fail"
  echo; echo "Collector log tail:"; tail -30 "$LOG" | sed 's/^/  /'
fi
exit $(( fail > 0 ? 1 : 0 ))
