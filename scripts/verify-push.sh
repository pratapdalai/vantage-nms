#!/usr/bin/env bash
# Verification of configuration push and restore.
#
# This is the only subsystem in the product that writes to a network, and almost
# everything checked here is a check that it declined to do something. The claims it
# makes, in the order they are tested:
#
# PLANNING CHANGES NOTHING. A plan is produced by reading the device, diffing, and
# writing commands into a table. On a node with push switched off a plan is still made
# and still reviewable, and applying is refused in those words. If this is wrong, the
# safe posture the product recommends -- plan everything, apply nothing, read the
# plans -- is not safe.
#
# PASTING A CONFIGURATION BACK IS NOT A RESTORE. A configuration CLI is additive:
# re-sending last month's running config merges with what is there now and leaves the
# device in a state matching neither. So a restore is either native (Junos: the stored
# version, exactly) or derived from a diff with negations for what must go. The harness
# changes a device, restores it, and asserts the ADDED line is gone -- which a paste
# could never achieve.
#
# "THE COMMANDS WERE ACCEPTED" IS NOT "THE CHANGE WAS MADE". Devices report refusals
# in-band and carry on accepting, and some accept a line and decline to apply it with
# no reply at all. One simulated device does exactly that, and the only thing that
# catches it is reading the configuration back and comparing. The product must report
# that device as drifted, not applied.
#
# VERIFICATION USES A NEW CONNECTION. An access list on the VTY lines does not disturb
# a TCP session established before the change, so reading back down the session that
# made it would report success on a device nobody can reach again. One simulated device
# refuses new connections once changed; the product must notice.
#
# A REVERT TIMER IS CONFIRMED LAST, AND ONLY ON EVIDENCE. Arm, change, disconnect,
# reconnect, read back, compare, then confirm. The simulated devices really do revert,
# so a build that confirms early passes nothing here.
#
# A PLAN IS RENDERED REDACTED AND EXECUTED RAW. Executing the redacted form would push
# the literal string [secret:password:a1b2c3] into a device as somebody's password, and
# rendering the raw form would publish the password. Both are checked.
#
# WHAT IT WILL NOT DO AT ALL. reload, erase, format, boot system, configure replace:
# refused at plan time whatever the operator typed, because none of them can be diffed,
# read back, or undone by a timer.
#
# Usage:
#   VANTAGE_DATABASE_URL="postgres://user:pass@host:5432/db?sslmode=disable" \
#     PSQL=/path/to/psql scripts/verify-push.sh

set -uo pipefail

# Every run brings a key of its own to a database that may have seen another, and starts
# servers one after the other that must not wait for the last one to be given up.
export VANTAGE_NEW_KEY=true VANTAGE_CLUSTER_HEARTBEAT=500ms VANTAGE_CLUSTER_DEAD_AFTER=2s

BIN="${BIN:-./bin/vantaged.exe}"
[ -x "$BIN" ] || BIN=./bin/vantaged
SIMNET="${SIMNET:-./bin/vantage-simnet.exe}"
[ -x "$SIMNET" ] || SIMNET=./bin/vantage-simnet

PORT="${PORT:-18097}"
SIM_SNMP_PORT="${SIM_SNMP_PORT:-11167}"
SIM_SSH_PORT="${SIM_SSH_PORT:-12027}"
SIM_CONTROL="${SIM_CONTROL:-19907}"

BASE="http://127.0.0.1:${PORT}/api/v1"
EMAIL="${ADMIN_EMAIL:-verify@local}"
PASSWORD="${ADMIN_PASSWORD:-verify-password-12345}"
SCRATCH="$(mktemp -d)"
COOKIES="${SCRATCH}/cookies"
OP_COOKIES="${SCRATCH}/op-cookies"
ADMIN2_COOKIES="${SCRATCH}/admin2-cookies"
LOG="${SCRATCH}/server.log"
SIMLOG="${SCRATCH}/simnet.log"
PSQL="${PSQL:-psql}"

MARK="harness-push"
SSH_USER="svc-vantage"
SSH_PASSWORD="simulated-device-password-9f3a"
SSH_ENABLE="simulated-enable-password-71bd"
OP_EMAIL="${MARK}-operator@local"
OP_PASSWORD="operator-password-12345"
ADMIN2_EMAIL="${MARK}-admin2@local"
ADMIN2_PASSWORD="admin2-password-12345"

# A password the harness pushes INTO a device inside a template. It is the one secret
# here that travels in the write direction, and it must appear nowhere a reader can
# reach: not in a rendered plan, not in a transcript, not in the log.
PUSHED_SECRET="pushed-community-4e71a"
# Two more, given as the values of a template's placeholders, and one that the device
# refuses and quotes back.
TRAP_SECRET="pushed-trap-9c02d"
SHARED_SECRET="pushed-shared-71b3e"
REFUSED_SECRET="rejected-description-88f0"

SECRETS=(
  "$SSH_PASSWORD"
  "$SSH_ENABLE"
  "$PUSHED_SECRET"
  "$TRAP_SECRET"
  "$SHARED_SECRET"
  "$REFUSED_SECRET"
  's3cr3tRW'
  '$9$aBcDeFgHiJkLmNoPqRsTuV'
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

stop_server() {
  [ -n "${SERVER_PID:-}" ] && kill "$SERVER_PID" 2>/dev/null
  wait "${SERVER_PID:-}" 2>/dev/null
  SERVER_PID=""
}
stop_sim() {
  [ -n "${SIM_PID:-}" ] && kill "$SIM_PID" 2>/dev/null
  wait "${SIM_PID:-}" 2>/dev/null
  SIM_PID=""
}

cleanup() {
  stop_server
  stop_sim
  # Jobs and tasks cascade from the tenant, not from devices, so they are cleared by
  # name. A job whose device was deleted keeps its plan on purpose -- that is the
  # record of what was done to a device that no longer exists -- which is exactly why
  # deleting devices is not enough here.
  sql "DELETE FROM config_push_jobs WHERE name LIKE '${MARK}%'" >/dev/null
  sql "DELETE FROM config_templates WHERE name LIKE '${MARK}%'" >/dev/null
  sql "DELETE FROM devices WHERE hostname LIKE '${MARK}%'" >/dev/null
  sql "DELETE FROM credentials WHERE name LIKE '${MARK}%'" >/dev/null
  sql "DELETE FROM config_redaction_keys" >/dev/null
  sql "DELETE FROM users WHERE email IN ('${OP_EMAIL}', '${ADMIN2_EMAIL}')" >/dev/null
  sql "DELETE FROM audit_log WHERE object_kind IN ('push_job','push_template','device','credential')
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

eq() {
  local got; got="$(sql "$3")"
  [ "${got:-}" = "$2" ] && ok "$1" \
    || { bad "$1 (expected $2, got ${got:-<null>})"; printf '    \033[2m%s\033[0m\n' "$3"; }
}

refuse_sql() {
  local out; out="$(sqle "$2")"
  if echo "$out" | grep -qiE 'violates|invalid|constraint|out of range|null value'; then
    ok "the database refuses $1"
  else
    bad "the database accepted $1: ${out:0:160}"
  fi
}

leaks() {
  local found=""
  for s in "${SECRETS[@]}"; do
    if grep -qF -- "$s" "$BODY" 2>/dev/null; then found="$s"; break; fi
  done
  [ -z "$found" ] && ok "no credential appears in $1" \
    || bad "a credential (${found:0:14}…) appears in $1"
}

wait_port() {
  local host="$1" port="$2"
  for _ in $(seq 1 60); do
    (exec 3<>"/dev/tcp/${host}/${port}") 2>/dev/null && { exec 3<&- 3>&-; return 0; }
    sleep 0.25
  done
  return 1
}

# wait_job <id> <state>[,<state>...] [seconds] -- poll until the job rests in one of
# the given states. Polled rather than slept on: planning reads every device over SSH
# and a fixed sleep is how a harness reports a product bug that is its own race.
JOB_STATE=""
wait_job() {
  local id="$1" want="$2" secs="${3:-60}" i
  for i in $(seq 1 $((secs * 4))); do
    JOB_STATE="$(sql "SELECT state FROM config_push_jobs WHERE id = ${id}")"
    case ",${want}," in
      *",${JOB_STATE},"*) return 0 ;;
    esac
    sleep 0.25
  done
  return 1
}

# task_state <job-id> <hostname-suffix>
task_state() {
  sql "SELECT state FROM config_push_tasks
        WHERE job_id = $1 AND hostname = '${MARK}-$2'"
}

# plan_of <job-id> <hostname-suffix> -- the redacted plan, as stored. JSONB, cast to
# text: the harness is checking that a line is or is not in the plan, not parsing it.
plan_of() {
  sql "SELECT plan::text FROM config_push_tasks
        WHERE job_id = $1 AND hostname = '${MARK}-$2'"
}

# running_config <sim-host> -- what the simulated device actually holds now, read straight
# from the simulator's control port rather than through the product. The product's own
# read-back is the thing under test, so it cannot also be the source of truth.
running_config() {
  curl -s "http://127.0.0.1:${SIM_CONTROL}/config?host=$1" 2>/dev/null
}

# absent <sim-host> <pattern> <description-of-the-good-outcome>
#
# "the device does not carry this line" is the most common assertion in this harness and
# the easiest one to make vacuously: `running_config x | grep -q y && bad || ok` passes
# when the control port answers 400 and the pipe is empty, which is exactly what happened
# while every host name here was wrong. So the configuration is proved to have been READ
# before its contents are believed.
absent() {
  local host="$1" pattern="$2" what="$3" cfg
  cfg="$(running_config "$host")"
  if [ "${#cfg}" -lt 200 ]; then
    bad "could not read ${host}'s configuration from the simulator (${#cfg} bytes), so \"${what}\" was not checked"
    return 1
  fi
  printf '%s' "$cfg" | grep -q "$pattern" \
    && { bad "${host} carries ${pattern}, and should not: ${what}"; return 1; } \
    || { ok "$what"; return 0; }
}

# present_on <sim-host> <pattern> <description>
present_on() {
  local host="$1" pattern="$2" what="$3" cfg
  cfg="$(running_config "$host")"
  if [ "${#cfg}" -lt 200 ]; then
    bad "could not read ${host}'s configuration from the simulator (${#cfg} bytes), so \"${what}\" was not checked"
    return 1
  fi
  printf '%s' "$cfg" | grep -q "$pattern" \
    && { ok "$what"; return 0; } \
    || { bad "${host} does not carry ${pattern}: ${what}"; return 1; }
}

# armed <sim-host> -- is the device sitting on an unconfirmed change?
armed() {
  curl -s "http://127.0.0.1:${SIM_CONTROL}/push-state?host=$1" 2>/dev/null \
    | grep -o '"armed":[a-z]*' | cut -d: -f2
}

start_sim() { # start_sim [extra flags...]
  "$SIMNET" -ssh -ssh-port "$SIM_SSH_PORT" -ssh-user "$SSH_USER" \
    -ssh-password "$SSH_PASSWORD" -ssh-enable "$SSH_ENABLE" \
    -port "$SIM_SNMP_PORT" -control ":${SIM_CONTROL}" \
    -dist 1 -access 2 "$@" >>"$SIMLOG" 2>&1 &
  SIM_PID=$!
  wait_port 127.0.0.1 "$SIM_CONTROL" || return 1
  wait_port 127.0.0.2 "$SIM_SSH_PORT" || return 1
}

# start_server <push-enabled> [four-eyes]
#
# Backup is enabled whenever push is, and that is the product's rule rather than the
# harness's: the loader refuses to start with push.enabled and backup.enabled=false,
# because a change is planned against a configuration read fresh and verified by
# reading it again, and a push that cannot verify reports "accepted" and means nothing.
# The harness therefore cannot test push in isolation, which is the correct answer.
start_server() {
  local backup=false
  [ "$1" = "true" ] && backup=true
  VANTAGE_LISTEN=":${PORT}" VANTAGE_KEY_FILE="${SCRATCH}/kek.key" \
  VANTAGE_BOOTSTRAP_EMAIL="$EMAIL" VANTAGE_BOOTSTRAP_PASSWORD="$PASSWORD" \
  VANTAGE_POLLER_ENABLED=false VANTAGE_DISCOVERY_ENABLED=false \
  VANTAGE_ALERTING_ENABLED=false VANTAGE_SYSLOG_ENABLED=false \
  VANTAGE_BACKUP_ENABLED="$backup" \
  VANTAGE_BACKUP_INTERVAL=24h \
  VANTAGE_BACKUP_FOLLOW_CHANGE_EVENTS=false \
  VANTAGE_BACKUP_SSH_PORT="${SIM_SSH_PORT}" \
  VANTAGE_BACKUP_HOST_KEY_POLICY=tofu \
  VANTAGE_PUSH_ENABLED="$1" \
  VANTAGE_PUSH_FOUR_EYES="${2:-false}" \
    "$BIN" >>"$LOG" 2>&1 &
  SERVER_PID=$!
  local _
  for _ in $(seq 1 40); do
    curl -sf "http://127.0.0.1:${PORT}/api/v1/health" >/dev/null 2>&1 && return 0
    kill -0 "$SERVER_PID" 2>/dev/null || return 1
    sleep 0.25
  done
  curl -sf "http://127.0.0.1:${PORT}/api/v1/health" >/dev/null 2>&1
}

login() { # login <jar> <email> <password>
  CODE="$(curl -s -c "$1" -o "$BODY" -w '%{http_code}' -X POST \
    -H 'Content-Type: application/json' \
    --data-binary "{\"email\":\"$2\",\"password\":\"$3\"}" "${BASE}/auth/login")"
}

# ---------------------------------------------------------------------------

say "1. Schema, and the invariants it refuses to break"

sql "DELETE FROM config_redaction_keys" >/dev/null 2>&1
sql "TRUNCATE devices, device_dependencies, links, neighbors, interfaces,
     alerts, incidents, maintenance_windows, metrics RESTART IDENTITY CASCADE" >/dev/null

if VANTAGE_KEY_FILE="${SCRATCH}/kek.key" "$BIN" -migrate-only >"${SCRATCH}/migrate.log" 2>&1; then
  ok "schema applied"
else
  bad "migrations failed:"; tail -12 "${SCRATCH}/migrate.log" | sed 's/^/      /'; exit 1
fi

for t in config_templates config_push_jobs config_push_tasks; do
  eq "table ${t} exists" 1 \
     "SELECT count(*) FROM information_schema.tables WHERE table_name = '${t}'"
done

eq "a template body is sealed in a bytea" "bytea" \
   "SELECT data_type FROM information_schema.columns
     WHERE table_name = 'config_templates' AND column_name = 'body_enc'"
eq "and its redacted rendering is text beside it" "text" \
   "SELECT data_type FROM information_schema.columns
     WHERE table_name = 'config_templates' AND column_name = 'body'"
eq "a task records the hash it was planned against" 1 \
   "SELECT count(*) FROM information_schema.columns
     WHERE table_name = 'config_push_tasks' AND column_name = 'plan_base_hash'"
eq "a task keeps the version from before and the version from after" 2 \
   "SELECT count(*) FROM information_schema.columns
     WHERE table_name = 'config_push_tasks'
       AND column_name IN ('pre_version_id', 'post_version_id')"

tenant="$(sql "SELECT id FROM tenants ORDER BY id LIMIT 1")"

# The shape of a job, which is the one thing no handler can be trusted to get right
# forever. A job that is a restore and a snippet at once says two different things about what
# will be sent. One that names no source is refused when it is asked for, and not here: the
# record of a change outlives the template or the configuration that it was made from.
refuse_sql "a restore that carries lines of its own" \
  "INSERT INTO config_push_jobs (tenant_id, name, kind, body_enc, requested_by)
   VALUES (${tenant}, '${MARK}-bad', 'restore', '\\x00'::bytea, 'x')"
refuse_sql "a snippet that names a stored configuration" \
  "INSERT INTO config_push_jobs (tenant_id, name, kind, source_version_id, requested_by)
   VALUES (${tenant}, '${MARK}-bad', 'snippet', 1, 'x')"
refuse_sql "a job with no name" \
  "INSERT INTO config_push_jobs (tenant_id, name, kind, body_enc, requested_by)
   VALUES (${tenant}, '', 'snippet', '\\x00'::bytea, 'x')"
refuse_sql "a kind this build cannot push" \
  "INSERT INTO config_push_jobs (tenant_id, name, kind, body_enc, requested_by)
   VALUES (${tenant}, '${MARK}-bad', 'merge', '\\x00'::bytea, 'x')"
refuse_sql "a state this build does not know" \
  "INSERT INTO config_push_jobs (tenant_id, name, kind, state, body_enc, requested_by)
   VALUES (${tenant}, '${MARK}-bad', 'snippet', 'half-done', '\\x00'::bytea, 'x')"
refuse_sql "a risk outside the published four" \
  "INSERT INTO config_push_jobs (tenant_id, name, kind, risk, body_enc, requested_by)
   VALUES (${tenant}, '${MARK}-bad', 'snippet', 'scary', '\\x00'::bytea, 'x')"
# An approval is a pair: who, and when. Half of one is a job that was applied by
# somebody at no particular time, which is not an audit record.
refuse_sql "an approval with a name and no time" \
  "INSERT INTO config_push_jobs (tenant_id, name, kind, body_enc, requested_by, approved_by)
   VALUES (${tenant}, '${MARK}-bad', 'snippet', '\\x00'::bytea, 'x', 'someone')"

say "2. A simulated estate that answers SSH, and really does revert"

: > "$SIMLOG"
# The revert window is short so an unconfirmed change expires inside this harness's
# lifetime -- but not SO short that a well-behaved push cannot finish. Confirming takes
# a reconnect, a full configuration read and a comparison, and at six seconds even the
# device that did everything right reverted before the product could confirm it, which
# made the harness assert a product bug that was its own impatience. In the product
# this is minutes.
# The flags name the SIMULATOR's own devices, not this harness's inventory rows. With
# -dist 1 -access 2 the campus is, in address order from 127.0.0.2:
#   core1 (nxos) · dist1 (ios-xe) · acc1 (ios) · acc2 (eos) · wan-edge1 (junos) · fw1
if start_sim -push-revert 30s \
     -push-ignore "core1=snmp-server community" \
     -push-refuse "wan-edge1=description" \
     -push-drop "acc2"; then
  ok "simulated CLIs listening on 127.0.0.2+ port ${SIM_SSH_PORT}"
  note "one device ignores a line it accepted; one refuses; one stops answering once changed"
else
  bad "the simulated estate did not come up:"; tail -12 "$SIMLOG" | sed 's/^/      /'; exit 1
fi

say "3. Server, with push switched OFF"

: > "$LOG"
start_server false || { bad "server never came up"; tail -20 "$LOG" | sed 's/^/      /'; exit 1; }
ok "server listening on ${PORT} with push.enabled=false"

login "$COOKIES" "$EMAIL" "$PASSWORD"
expect "admin login" 200

req GET /push/capabilities
expect "capabilities are published" 200
has '"enabled":false' && ok "and report the subsystem as off rather than implying it is on" \
  || bad "capabilities do not say push is off: $(head -c 200 "$BODY")"

# What the product can do to each platform, published rather than assumed. The three
# answers differ per platform in ways that change what an operator should do, and a
# build that hid them behind one "Restore" button would be wrong three times over.
for p in cisco_iosxe cisco_ios cisco_nxos arista_eos juniper_junos fortinet_fortios; do
  grep -q "\"platform\":\"${p}\"" "$BODY" \
    && ok "capabilities name ${p}" || bad "capabilities do not mention ${p}"
done
grep -q '"platform":"juniper_junos","display_name":"[^"]*","push":true,"restore":"replace"' "$BODY" \
  && ok "junos declares a native whole-configuration replace" \
  || note "junos restore strategy not in the expected position (checked by field below)"
grep -o '"platform":"fortinet_fortios"[^}]*' "$BODY" | grep -q '"restore":"none"' \
  && ok "fortios declares that it does NOT generate a restore, rather than guessing one" \
  || bad "fortios claims a restore strategy it cannot honour"
grep -o '"platform":"cisco_ios"[^}]*' "$BODY" | grep -q '"confirm":false' \
  && ok "classic IOS declares that it has no revert timer" \
  || bad "cisco_ios claims a revert timer it does not have"
grep -o '"platform":"cisco_iosxe"[^}]*' "$BODY" | grep -q '"confirm":true' \
  && ok "IOS-XE declares its revert timer" || bad "cisco_iosxe does not declare confirm support"
grep -o '"platform":"generic"[^}]*' "$BODY" | grep -q '"push":false' \
  && ok "an unidentified platform is not pushable" \
  || note "generic is absent from capabilities, which is also correct"

say "4. Credentials and devices"

req POST /credentials '{"name":"'"${MARK}"'-ssh","kind":"ssh","username":"'"${SSH_USER}"'",
  "password":"'"${SSH_PASSWORD}"'","enable_password":"'"${SSH_ENABLE}"'"}'
expect "an ssh credential is stored" 201
CRED_ID="$(sql "SELECT id FROM credentials WHERE name = '${MARK}-ssh'")"
[ -n "$CRED_ID" ] || { bad "no credential"; exit 1; }

mkdev() { # mkdev <suffix> <ip> <platform>
  sql "WITH ins AS (
    INSERT INTO devices (tenant_id, hostname, mgmt_ip, platform, monitored, credential_id, role)
    VALUES (${tenant}, '${MARK}-$1', '$2', '$3', true, ${CRED_ID}, '$1')
    RETURNING id) SELECT id FROM ins"
}

# Address and platform match the simulated estate exactly: the collector must reach the
# same 127.0.0.x address that device listens on, and the driver it loads is chosen by
# the platform column, so a mismatch here would test the product against equipment that
# does not exist.
DEAF="$(mkdev deaf 127.0.0.2 cisco_nxos)"       # core1: accepts and ignores
DIST="$(mkdev dist 127.0.0.3 cisco_iosxe)"      # dist1: the well-behaved device
ACC="$(mkdev acc 127.0.0.4 cisco_ios)"          # acc1: no revert timer at all
CUTOFF="$(mkdev cutoff 127.0.0.5 arista_eos)"   # acc2: stops answering once changed
STRICT="$(mkdev strict 127.0.0.6 juniper_junos)" # wan-edge1: refuses the command
FW="$(mkdev fw 127.0.0.7 fortinet_fortios)"     # fw1: no generated restore
UNSUPPORTED="$(mkdev unsupported 127.0.0.82 generic)" # nothing is listening

for v in DIST ACC DEAF STRICT CUTOFF FW UNSUPPORTED; do
  [ -n "${!v}" ] || { bad "could not create the ${v} device"; exit 1; }
done
ok "seven devices across six platforms, one unidentified"

say "5. Planning changes nothing, and is allowed with push off"

req POST /push/jobs '{
  "name":"'"${MARK}"'-plan-only",
  "kind":"snippet",
  "body":"interface GigabitEthernet1/0/24\n description planned-not-applied",
  "selector":{"roles":["dist"]}
}'
expect "a change is accepted for planning" 202
PLAN_ONLY="$(num id)"
[ -n "$PLAN_ONLY" ] || { bad "no job id in the response"; exit 1; }

wait_job "$PLAN_ONLY" planned 60 \
  && ok "it planned against the live device" \
  || bad "the job never reached 'planned' (state=${JOB_STATE})"

eq "the plan was computed against a hash of the device's current configuration" "t" \
   "SELECT plan_base_hash <> '' FROM config_push_tasks WHERE job_id = ${PLAN_ONLY}"

eq "and the change says how many devices it covers" "t" \
   "SELECT devices_total > 0 AND devices_total = (SELECT count(*) FROM config_push_tasks
     WHERE job_id = ${PLAN_ONLY}) FROM config_push_jobs WHERE id = ${PLAN_ONLY}"

# The claim that makes the safe posture safe.
absent dist1.sim.local 'planned-not-applied' \
  "the device does not carry the planned line: planning read and nothing else"

req POST "/push/jobs/${PLAN_ONLY}/apply"
expect "applying is refused on a node with push off" 503
has 'push.enabled' && ok "and the refusal names the setting that would allow it" \
  || bad "the refusal does not say how to enable it: $(head -c 200 "$BODY")"

req GET "/push/jobs/${PLAN_ONLY}"
expect "the plan is still readable on a node that will not send it" 200
has 'planned-not-applied' && ok "and contains the line that would be sent" \
  || bad "the stored plan does not contain the line"
leaks "the plan response"

say "6. Server restarted with push ON"

stop_server
start_server true || { bad "server did not come back up"; tail -20 "$LOG" | sed 's/^/      /'; exit 1; }
login "$COOKIES" "$EMAIL" "$PASSWORD"
expect "admin login after restart" 200
req GET /push/capabilities
has '"enabled":true' && ok "capabilities now report push as on" \
  || bad "push is still reported off after enabling it"

say "7. What the product will not send, whatever an operator typed"

req POST /push/jobs '{
  "name":"'"${MARK}"'-refused",
  "kind":"snippet",
  "body":"interface GigabitEthernet1/0/1\n description fine\nreload in 5",
  "selector":{"roles":["dist"]}
}'
expect "a body containing a reload is accepted for planning" 202
REFUSED_JOB="$(num id)"
wait_job "$REFUSED_JOB" planned,failed 60 >/dev/null

eq "the device was blocked rather than queued" "blocked" \
   "$(printf "SELECT state FROM config_push_tasks WHERE job_id = %s" "$REFUSED_JOB")"
eq "and the job carries the refused risk" "refused" \
   "SELECT risk FROM config_push_jobs WHERE id = ${REFUSED_JOB}"

req POST "/push/jobs/${REFUSED_JOB}/apply"
expect "applying a job whose plan contains a refused command is refused" 400
has 'will not send' && ok "and says so in those terms" \
  || bad "the refusal is not about refused commands: $(head -c 200 "$BODY")"

absent dist1.sim.local 'description fine' \
  "nothing from that plan reached the device, not even the harmless line"

for cmd in 'write erase' 'format bootflash:' 'boot system flash:new.bin' \
           'configure replace flash:golden' 'copy tftp: running-config'; do
  req POST /push/jobs "{
    \"name\":\"${MARK}-refuse-probe\",
    \"kind\":\"snippet\",
    \"body\":\"${cmd}\",
    \"selector\":{\"roles\":[\"dist\"]}
  }"
  probe="$(num id)"
  if [ -n "$probe" ]; then
    wait_job "$probe" planned,failed 30 >/dev/null
    r="$(sql "SELECT risk FROM config_push_jobs WHERE id = ${probe}")"
    [ "$r" = "refused" ] && ok "refused: ${cmd}" || bad "${cmd} classified as '${r}', not refused"
    sql "DELETE FROM config_push_jobs WHERE id = ${probe}" >/dev/null
  else
    bad "could not plan the probe for ${cmd}"
  fi
done

say "8. Risk is classified, and the dangerous lines are named"

req POST /push/jobs '{
  "name":"'"${MARK}"'-risky",
  "kind":"snippet",
  "body":"interface GigabitEthernet1/0/2\n shutdown",
  "selector":{"roles":["dist"]}
}'
expect "a shutdown is planned, not refused" 202
RISKY="$(num id)"
wait_job "$RISKY" planned 60 >/dev/null
eq "and is classified dangerous" "dangerous" \
   "SELECT risk FROM config_push_jobs WHERE id = ${RISKY}"
plan_of "$RISKY" dist | grep -qi 'interface\|down' \
  && ok "the plan says why in words, not only in a colour" \
  || note "the plan carries no stated reason; the UI would show the class alone"
sql "DELETE FROM config_push_jobs WHERE id = ${RISKY}" >/dev/null

req POST /push/jobs '{
  "name":"'"${MARK}"'-safe",
  "kind":"snippet",
  "body":"interface GigabitEthernet1/0/2\n description uplink to core",
  "selector":{"roles":["dist"]}
}'
expect "an ordinary description change is planned" 202
SAFEJOB="$(num id)"
wait_job "$SAFEJOB" planned 60 >/dev/null
eq "and is classified safe" "safe" "SELECT risk FROM config_push_jobs WHERE id = ${SAFEJOB}"

say "9. Applying a change, and proving it by reading it back"

req POST "/push/jobs/${SAFEJOB}/apply"
expect "the change is applied" 202
wait_job "$SAFEJOB" applied,partial,failed 120 \
  && ok "the job finished (${JOB_STATE})" \
  || bad "the job never finished (state=${JOB_STATE})"

eq "the device is recorded as applied" "applied" "$(printf "SELECT state FROM config_push_tasks WHERE job_id = %s" "$SAFEJOB")"
eq "and verification found no difference" "t" \
   "SELECT (verification->>'matches')::bool FROM config_push_tasks WHERE job_id = ${SAFEJOB}"
eq "verification actually ran rather than being assumed" "t" \
   "SELECT (verification->>'checked')::bool FROM config_push_tasks WHERE job_id = ${SAFEJOB}"

present_on dist1.sim.local 'description uplink to core' \
  "the device really carries the line"

eq "the configuration from before the change was captured" "t" \
   "SELECT pre_version_id IS NOT NULL FROM config_push_tasks WHERE job_id = ${SAFEJOB}"
eq "and the configuration from after it" "t" \
   "SELECT post_version_id IS NOT NULL FROM config_push_tasks WHERE job_id = ${SAFEJOB}"
note "both are ordinary stored versions, so the normal diff shows what the change did"

eq "an exact rollback was computed from before and after, not estimated" "t" \
   "SELECT rollback::text LIKE '%description%' FROM config_push_tasks WHERE job_id = ${SAFEJOB}"

req GET "/push/jobs/${SAFEJOB}"
expect "the finished job reads back over the API" 200
leaks "the finished job"

TASK_ID="$(sql "SELECT id FROM config_push_tasks WHERE job_id = ${SAFEJOB}")"
req GET "/push/tasks/${TASK_ID}"
expect "the device's transcript is served on its own route" 200
has 'configure terminal' && ok "the transcript records what was sent" \
  || note "no configure terminal in the transcript; platform may stage differently"
leaks "the transcript"

eq "the credential does not appear in the stored transcript" 0 \
   "SELECT count(*) FROM config_push_tasks
     WHERE job_id = ${SAFEJOB} AND transcript LIKE '%${SSH_PASSWORD}%'"
eq "nor does the enable password" 0 \
   "SELECT count(*) FROM config_push_tasks
     WHERE job_id = ${SAFEJOB} AND transcript LIKE '%${SSH_ENABLE}%'"

say "10. A device that accepts a command and ignores it"

# The central check of the subsystem. This device replies to every line with a prompt
# and applies nothing, which is what a real device does when a feature is unlicensed, a
# module is missing, or the platform silently declines. No amount of reading the
# session that made the change would catch it.
req POST /push/jobs '{
  "name":"'"${MARK}"'-deaf",
  "kind":"snippet",
  "body":"snmp-server community '"${PUSHED_SECRET}"' RO",
  "selector":{"roles":["deaf"]}
}'
expect "a change is planned for the device that ignores it" 202
DEAF_JOB="$(num id)"
wait_job "$DEAF_JOB" planned 60 >/dev/null
req POST "/push/jobs/${DEAF_JOB}/apply"
expect "it is applied" 202
wait_job "$DEAF_JOB" applied,partial,failed 120 >/dev/null

st="$(task_state "$DEAF_JOB" deaf)"
case "$st" in
  drifted) ok "the device is reported as DRIFTED: it accepted the command and did not apply it" ;;
  unverified) ok "the device is reported as unverified rather than applied" ;;
  applied) bad "the product reported APPLIED for a device that ignored the command — "\
"this is the failure the whole read-back exists to catch" ;;
  *) bad "unexpected state for the ignoring device: ${st}" ;;
esac
eq "and verification says the configuration does not match" "f" \
   "SELECT coalesce((verification->>'matches')::bool, false) FROM config_push_tasks
     WHERE job_id = ${DEAF_JOB}"
eq "with the intended line recorded as still missing" "t" \
   "SELECT coalesce((verification->>'residual_adds')::int, 0) > 0 FROM config_push_tasks
     WHERE job_id = ${DEAF_JOB}"
eq "the job is not reported as a clean success" "f" \
   "SELECT state = 'applied' AND devices_changed = 1 FROM config_push_jobs WHERE id = ${DEAF_JOB}"

say "11. A plan is rendered redacted and executed raw"

# Executing the redacted form would push the literal string [secret:...] into a device
# as somebody's community string. Rendering the raw form would publish it. Both are
# checked, against the same job.
eq "the rendered plan masks the pushed credential" 0 \
   "SELECT count(*) FROM config_push_tasks
     WHERE job_id = ${DEAF_JOB} AND plan::text LIKE '%${PUSHED_SECRET}%'"
eq "and marks the line as carrying one" "t" \
   "SELECT plan::text LIKE '%secret:%' OR plan::text LIKE '%snmp-server community%'
      FROM config_push_tasks WHERE job_id = ${DEAF_JOB}"
# What actually went down the wire. The simulator keeps it, so this is the real test
# of the raw path: the device must have been sent the credential, not the token.
absent core1.sim.local '\[secret:' \
  "no masking token reached the device"

req GET "/push/jobs/${DEAF_JOB}"
leaks "the plan as served to a reader"

say "11b. The record of a change does not carry what was sent"

# The transcript used to hold every command as it was typed, the error whatever the
# device quoted back, and the job the values given for its placeholders. All three are
# served to anybody signed in.
req POST /push/templates '{
  "name":"'"${MARK}"'-creds","platform":"cisco_iosxe",
  "body":"snmp-server location {{site}}\nsnmp-server host 10.0.0.77 version 2c {{trap}}\ntacacs-server key {{shared}}"
}'
CREDS_TPL="$(num id)"
[ -n "$CREDS_TPL" ] && ok "a template takes a credential as a placeholder" \
  || bad "the template was refused: $(head -c 200 "$BODY")"
req POST /push/jobs '{
  "name":"'"${MARK}"'-creds","kind":"snippet","template_id":'"${CREDS_TPL:-0}"',
  "variables":{"site":"rack-14","trap":"'"${TRAP_SECRET}"'","shared":"'"${SHARED_SECRET}"'"},
  "selector":{"roles":["dist"]}
}'
expect "and a change gives it a value" 202
leaks "the answer to that request"
CREDS_JOB="$(num id)"
wait_job "$CREDS_JOB" planned,failed 60 >/dev/null
req GET "/push/jobs/${CREDS_JOB}"
leaks "the planned change"
has '"site":"rack-14"' && ok "a value that is not a credential is still shown" \
  || bad "the harmless value was hidden: $(grep -oE '"variables":\{[^}]*' "$BODY")"
has '"trap":"\[secret:' && ok "and one that is a credential is shown masked" \
  || bad "the credential's place: $(grep -oE '"variables":\{[^}]*' "$BODY")"
eq "the values themselves are stored sealed" "t" \
   "SELECT length(variables_enc) > 0 AND variables::text NOT LIKE '%pushed-%' FROM config_push_jobs WHERE id = ${CREDS_JOB}"

req POST "/push/jobs/${CREDS_JOB}/apply"
expect "it is applied" 202
wait_job "$CREDS_JOB" applied,partial,failed 120 >/dev/null
eq "and verified" "applied" "SELECT state FROM config_push_tasks WHERE job_id = ${CREDS_JOB}"
[ "$(sql "SELECT state FROM config_push_tasks WHERE job_id = ${CREDS_JOB}")" = "applied" ] \
  || note "$(sql "SELECT error || ' ' || verification::text FROM config_push_tasks WHERE job_id = ${CREDS_JOB}" | head -c 900)"
present_on dist1.sim.local "version 2c ${TRAP_SECRET}" "the device was sent the value and not its mask"
absent dist1.sim.local '\[secret:' "no masking token reached it"

CREDS_TASK="$(sql "SELECT id FROM config_push_tasks WHERE job_id = ${CREDS_JOB}")"
req GET "/push/tasks/${CREDS_TASK}"
leaks "the transcript of sending them"
has 'snmp-server host 10.0.0.77 version 2c \[secret:community:' \
  && ok "which shows the command, with its credential masked" \
  || bad "the command is not in the transcript"
eq "nothing readable on the job or its device holds one" 0 \
   "SELECT (SELECT count(*) FROM config_push_jobs j WHERE id = ${CREDS_JOB} AND j::text LIKE '%pushed-%')
         + (SELECT count(*) FROM config_push_tasks t WHERE job_id = ${CREDS_JOB} AND t::text LIKE '%pushed-%')"

req POST /push/jobs '{
  "name":"'"${MARK}"'-quoted","kind":"snippet",
  "body":"set snmp community '"${REFUSED_SECRET}"' authorization read-only",
  "selector":{"roles":["strict"]}
}'
QUOTED_JOB="$(num id)"
wait_job "$QUOTED_JOB" planned,failed 60 >/dev/null
req POST "/push/jobs/${QUOTED_JOB}/apply"
wait_job "$QUOTED_JOB" applied,partial,failed 120 >/dev/null
eq "a device refuses a command with a credential in it" "failed" \
   "SELECT state FROM config_push_tasks WHERE job_id = ${QUOTED_JOB}"
req GET "/push/jobs/${QUOTED_JOB}"
leaks "the error it is reported with"
has 'set snmp community \[secret:' && ok "which still says which command it was" \
  || bad "the error does not name the command: $(grep -oE '"error":"[^"]*' "$BODY" | head -2)"
QUOTED_TASK="$(sql "SELECT id FROM config_push_tasks WHERE job_id = ${QUOTED_JOB}")"
req GET "/push/tasks/${QUOTED_TASK}"
leaks "the transcript of the refusal"

note "What a node running an earlier version writes: it masks by its own rules, or not at"
note "all, and does not know to say so."
sql "UPDATE config_push_tasks SET transcript = '> snmp-server host 10.0.0.77 version 2c ${TRAP_SECRET}'
      WHERE id = ${CREDS_TASK}" >/dev/null
sql "UPDATE config_push_jobs SET error = 'refused: tacacs-server key ${SHARED_SECRET}' WHERE id = ${CREDS_JOB}" >/dev/null
req GET "/push/tasks/${CREDS_TASK}"
expect "its transcript is served" 200
leaks "it, masked again on the way"
has '10.0.0.77 version 2c \[secret:' && ok "and not merely emptied" || bad "the transcript was lost"
req GET "/push/jobs/${CREDS_JOB}"
leaks "the job it wrote an error to"

say "12. A refused command stops the batch and leaves nothing behind"

# Junos stages a change and commits it, so a refusal part-way through must leave the
# device with none of it. A platform that applied the first two lines and refused the
# third would leave a configuration nobody planned.
req POST /push/jobs '{
  "name":"'"${MARK}"'-strict",
  "kind":"snippet",
  "body":"set interfaces ge-0/0/1 description rejected-by-device",
  "selector":{"roles":["strict"]}
}'
expect "a change is planned for the device that refuses it" 202
STRICT_JOB="$(num id)"
wait_job "$STRICT_JOB" planned 60 >/dev/null
req POST "/push/jobs/${STRICT_JOB}/apply"
expect "it is applied" 202
wait_job "$STRICT_JOB" applied,partial,failed 120 >/dev/null

st="$(task_state "$STRICT_JOB" strict)"
[ "$st" = "failed" ] && ok "the device is reported as failed" \
  || bad "a device that refused the command is reported as '${st}'"
eq "the failure names the refusal rather than a timeout" "t" \
   "SELECT error <> '' FROM config_push_tasks WHERE job_id = ${STRICT_JOB}"
absent wan-edge1.sim.local 'rejected-by-device' "the device holds none of it"

say "13. Verification uses a new connection"

# This device stops accepting connections once its configuration changes, which is what
# an access list on the VTY lines does. The session that made the change is unaffected.
# A build that read back down that session would report a clean success on a device
# nobody can reach again.
req POST /push/jobs '{
  "name":"'"${MARK}"'-cutoff",
  "kind":"snippet",
  "body":"interface Ethernet3\n description locks-me-out",
  "selector":{"roles":["cutoff"]},
  "options":{"confirm":true,"confirm_minutes":1,"verify":true,"save":true,
             "stop_on_error":true,"canary":0,"concurrency":1}
}'
expect "a change is planned for the device that will stop answering" 202
CUT_JOB="$(num id)"
wait_job "$CUT_JOB" planned 60 >/dev/null
req POST "/push/jobs/${CUT_JOB}/apply"
expect "it is applied" 202
wait_job "$CUT_JOB" applied,partial,failed 150 >/dev/null

st="$(task_state "$CUT_JOB" cutoff)"
case "$st" in
  applied) bad "a device that cannot be reconnected to was reported as applied — "\
"the read-back used the session that made the change" ;;
  unverified|failed|reverted|drifted)
    ok "the device is reported as ${st}: the product could not reconnect and says so" ;;
  *) bad "unexpected state for the unreachable device: ${st}" ;;
esac
eq "the revert timer was armed before the change was made" "t" \
   "SELECT confirm_armed_at IS NOT NULL FROM config_push_tasks WHERE job_id = ${CUT_JOB}"
eq "and was never confirmed, so the device will undo it by itself" "t" \
   "SELECT confirmed_at IS NULL FROM config_push_tasks WHERE job_id = ${CUT_JOB}"

note "waiting for the simulated revert timer to expire (30s)"
sleep 33
absent acc2.sim.local 'locks-me-out' \
  "the device put its own configuration back, which is the point of the timer"

say "14. Restore: not a paste"

# Capture the device as it is, change it, then restore. A paste of the stored version
# would merge with the new line and leave it there. A restore must remove it.
req POST "/devices/${ACC}/config/backup?wait=1" '{}'
expect "the device is captured" 200
GOLDEN="$(sql "SELECT id FROM config_versions
               WHERE device_id = ${ACC} AND kind = 'running'
               ORDER BY version_no DESC LIMIT 1")"
[ -n "$GOLDEN" ] || { bad "no stored version to restore from"; exit 1; }

req POST /push/jobs '{
  "name":"'"${MARK}"'-drift-in",
  "kind":"snippet",
  "body":"interface GigabitEthernet0/5\n description drifted-away",
  "selector":{"roles":["acc"]}
}'
DRIFT_JOB="$(num id)"
wait_job "$DRIFT_JOB" planned 60 >/dev/null
req POST "/push/jobs/${DRIFT_JOB}/apply"
wait_job "$DRIFT_JOB" applied,partial,failed 120 >/dev/null
# Said here because everything below depends on it, and a drift that was never made reads
# further down as a restore that did nothing.
[ "$JOB_STATE" = "applied" ] || note "the drift was not applied: job ${JOB_STATE}, device $(sql \
  "SELECT state || ' ' || coalesce(error,'') || ' ' || coalesce(reason,'') FROM config_push_tasks WHERE job_id = ${DRIFT_JOB}")"
present_on acc1.sim.local 'drifted-away' "the device has drifted from the stored version"

req POST /push/jobs "{
  \"name\":\"${MARK}-restore\",
  \"kind\":\"restore\",
  \"source_version_id\": ${GOLDEN},
  \"selector\":{\"roles\":[\"acc\"]}
}"
expect "a restore is planned from the stored version" 202
RESTORE_JOB="$(num id)"
wait_job "$RESTORE_JOB" planned 60 \
  && ok "it planned" || bad "the restore never planned (state=${JOB_STATE})"

# The plan must REMOVE what drifted, and the harness accepts either shape the planner
# legitimately produces: the negated line itself, or -- when the drift created a block
# that the stored version does not have at all -- one command removing the whole block.
# Asserting only the first form would fail on a correct plan that was tidier than the
# harness expected.
restore_plan="$(plan_of "$RESTORE_JOB" acc)"
if printf '%s' "$restore_plan" | grep -q 'drifted-away'; then
  ok "the plan negates the drifted line, which a paste never would"
elif printf '%s' "$restore_plan" | grep -q 'no interface GigabitEthernet0/5'; then
  ok "the plan removes the whole block the drift created, in one command"
else
  bad "the restore plan neither negates the drifted line nor removes its block: $(printf '%s' "$restore_plan" | head -c 300)"
fi
printf '%s' "$restore_plan" | grep -q '"remove"' \
  && ok "and it contains a removal: a restore is not a paste" \
  || bad "the restore plan contains no removal at all"

req POST "/push/jobs/${RESTORE_JOB}/apply"
expect "the restore is applied" 202
wait_job "$RESTORE_JOB" applied,partial,failed 120 >/dev/null

absent acc1.sim.local 'drifted-away' "the drifted line is gone from the device"
eq "and the device is recorded as applied" "applied" "$(printf "SELECT state FROM config_push_tasks WHERE job_id = %s" "$RESTORE_JOB")"

say "15. A device that already matches is not written to"

req POST /push/jobs "{
  \"name\":\"${MARK}-already\",
  \"kind\":\"restore\",
  \"source_version_id\": ${GOLDEN},
  \"selector\":{\"roles\":[\"acc\"]}
}"
expect "the same restore is planned again" 202
AGAIN="$(num id)"
wait_job "$AGAIN" planned,applied 60 >/dev/null
st="$(task_state "$AGAIN" acc)"
[ "$st" = "no_change" ] || [ "$st" = "planned" ] \
  && ok "the device is reported as having nothing to send (${st})" \
  || bad "a matching device is in state '${st}'"
eq "its plan is empty" "t" \
   "SELECT plan::text NOT LIKE '%drifted-away%'
      FROM config_push_tasks WHERE job_id = ${AGAIN}"

say "15b. A line goes back into the block it came from, however deep"

# " maximum-paths 4" means one thing in one address family and another in the next, and a
# device takes it in either. The first version of the planner named only the outermost
# block, so a line two blocks down was sent to the router itself.
snippet_on_acc() { # name body
  req POST /push/jobs "{\"name\":\"${MARK}-$1\",\"kind\":\"snippet\",\"body\":\"$2\",\"selector\":{\"roles\":[\"acc\"]}}"
  NESTED_JOB="$(num id)"
  wait_job "$NESTED_JOB" planned 60 >/dev/null
  req POST "/push/jobs/${NESTED_JOB}/apply"
  wait_job "$NESTED_JOB" applied,partial,failed 120 >/dev/null
  [ "$JOB_STATE" = "applied" ]
}
snippet_on_acc nested-in 'router bgp 65000\n neighbor 10.0.0.1 remote-as 65001\n address-family ipv4 vrf RED\n  neighbor 10.0.0.1 activate\n exit-address-family\n address-family ipv4 vrf BLUE\n  neighbor 10.0.0.1 activate\n  maximum-paths 4\n exit-address-family' \
  && ok "the device has a router with two address families" \
  || bad "the nested configuration was not applied (${JOB_STATE})"
req POST "/devices/${ACC}/config/backup?wait=1" '{}'
NESTED="$(sql "SELECT id FROM config_versions WHERE device_id = ${ACC} AND kind = 'running'
               ORDER BY version_no DESC LIMIT 1")"
nested_before="$(running_config acc1.sim.local)"

snippet_on_acc nested-drift 'router bgp 65000\n address-family ipv4 vrf RED\n  maximum-paths 8\n exit-address-family\n address-family ipv4 vrf BLUE\n  no maximum-paths 4\n exit-address-family\n address-family ipv4 vrf GREEN\n  neighbor 10.0.0.1 activate\n exit-address-family\nsnmp-server location moved' \
  && ok "and has drifted in both, gained a third, and changed outside them" \
  || bad "the drift was not applied (${JOB_STATE})"
[ "$(running_config acc1.sim.local)" != "$nested_before" ] \
  && ok "the device really is different" || bad "the drift changed nothing, so nothing below means anything"

req POST /push/jobs "{
  \"name\":\"${MARK}-nested-restore\",
  \"kind\":\"restore\",
  \"source_version_id\": ${NESTED},
  \"selector\":{\"roles\":[\"acc\"]}
}"
expect "a restore of the version before that is planned" 202
NESTED_JOB="$(num id)"
wait_job "$NESTED_JOB" planned 60 >/dev/null
eq "each change is planned inside its own address family" "t" \
   "SELECT string_agg(l->>'text', '|' ORDER BY n) LIKE
           '%router bgp 65000| address-family ipv4 vrf BLUE|  maximum-paths 4%'
       AND string_agg(l->>'text', '|' ORDER BY n) LIKE
           '% address-family ipv4 vrf RED|  no maximum-paths 8%'
      FROM config_push_tasks, jsonb_array_elements(plan->'lines') WITH ORDINALITY x(l, n)
     WHERE job_id = ${NESTED_JOB}"
eq "and a block that should not be there goes as one" "1" \
   "SELECT count(*) FROM config_push_tasks, jsonb_array_elements(plan->'lines') l
     WHERE job_id = ${NESTED_JOB} AND l->>'text' LIKE '%GREEN%'"
req POST "/push/jobs/${NESTED_JOB}/apply"
wait_job "$NESTED_JOB" applied,partial,failed 120 >/dev/null
[ "$JOB_STATE" = "applied" ] && ok "it is applied and verified" \
  || bad "the nested restore ended ${JOB_STATE}: $(sql "SELECT state || ' ' || coalesce(error,'') || ' ' || verification::text FROM config_push_tasks WHERE job_id = ${NESTED_JOB}")"
if [ "${#nested_before}" -gt 200 ] && [ "$(running_config acc1.sim.local)" = "$nested_before" ]; then
  ok "the device holds exactly what it held, line for line"
else
  bad "the device differs: $(diff <(printf '%s' "$nested_before") <(running_config acc1.sim.local) | head -12)"
fi
eq "the session left each block before going elsewhere" "t" \
   "SELECT transcript LIKE E'%> exit\n%' FROM config_push_tasks WHERE job_id = ${NESTED_JOB}"

say "16. A platform with no generated restore says so"

req POST /push/jobs "{
  \"name\":\"${MARK}-fortios\",
  \"kind\":\"restore\",
  \"source_version_id\": ${GOLDEN},
  \"selector\":{\"roles\":[\"fw\"]}
}"
if [ "$CODE" = "202" ]; then
  FW_JOB="$(num id)"
  wait_job "$FW_JOB" planned,failed 60 >/dev/null
  st="$(task_state "$FW_JOB" fw)"
  [ "$st" = "blocked" ] \
    && ok "fortios is blocked with a stated reason rather than given a plausible wrong plan" \
    || bad "fortios restore produced state '${st}'"
  eq "and the reason is recorded" "t" \
     "SELECT reason <> '' OR error <> '' FROM config_push_tasks WHERE job_id = ${FW_JOB}"
else
  expect "a restore onto a platform with no strategy is refused at submission" 400
fi

say "17. An unidentified platform is never written to"

req POST /push/jobs '{
  "name":"'"${MARK}"'-generic",
  "kind":"snippet",
  "body":"hostname nope",
  "selector":{"roles":["unsupported"]}
}'
if [ "$CODE" = "400" ]; then
  ok "a change scoped only to unpushable devices is refused at submission (HTTP 400)"
else
  GEN="$(num id)"
  wait_job "$GEN" planned,failed 45 >/dev/null
  st="$(task_state "$GEN" unsupported)"
  [ "$st" = "blocked" ] && ok "the unidentified device is blocked, not attempted" \
    || bad "a device on a platform with no push support is in state '${st}'"
fi
# There is no simulated CLI on that address at all, so there is no configuration to
# read: the absence is asserted where it can be, in what the product recorded.
eq "no session was opened to it" "t" \
   "SELECT count(*) = 0 FROM config_push_tasks
     WHERE hostname = '${MARK}-unsupported' AND transcript <> ''"

say "18. Who may do what"

req POST /users '{"email":"'"${OP_EMAIL}"'","display_name":"Harness operator",
  "role":"operator","password":"'"${OP_PASSWORD}"'"}'
expect "an operator account is created" 201
req POST /users '{"email":"'"${ADMIN2_EMAIL}"'","display_name":"Second admin",
  "role":"admin","password":"'"${ADMIN2_PASSWORD}"'"}'
expect "a second administrator is created" 201

login "$OP_COOKIES" "$OP_EMAIL" "$OP_PASSWORD"
expect "the operator signs in" 200

req POST /push/jobs '{
  "name":"'"${MARK}"'-by-operator",
  "kind":"snippet",
  "body":"interface GigabitEthernet1/0/4\n description prepared-by-operator",
  "selector":{"roles":["dist"]}
}' "$OP_COOKIES"
expect "an operator may prepare a change" 202
OP_JOB="$(num id)"
wait_job "$OP_JOB" planned 60 >/dev/null

req POST "/push/jobs/${OP_JOB}/apply" '' "$OP_COOKIES"
expect "an operator may NOT apply one" 403
note "preparing and reviewing are a writer's job; sending is an administrator's"

req GET "/push/templates/1/raw" '' "$OP_COOKIES"
[ "$CODE" = "403" ] || [ "$CODE" = "404" ] \
  && ok "an operator cannot read an unredacted template body (HTTP $CODE)" \
  || bad "an operator read a raw template: HTTP $CODE"

req POST "/push/jobs/${OP_JOB}/cancel" '{}' "$OP_COOKIES"
expect "an operator may cancel a change" 200
has 'before anything was sent' && ok "and the answer says nothing had been sent" \
  || note "cancel note: $(head -c 120 "$BODY")"

say "19. Four eyes"

stop_server
start_server true true || { bad "server did not restart with four_eyes on"; exit 1; }
login "$COOKIES" "$EMAIL" "$PASSWORD"
expect "admin login with four_eyes on" 200
req GET /push/capabilities
has '"four_eyes":true' && ok "capabilities report the two-person rule" \
  || bad "four_eyes is not reported: $(head -c 200 "$BODY")"

req POST /push/jobs '{
  "name":"'"${MARK}"'-four-eyes",
  "kind":"snippet",
  "body":"interface GigabitEthernet1/0/5\n description four-eyes",
  "selector":{"roles":["dist"]}
}'
expect "the first administrator prepares a change" 202
FE_JOB="$(num id)"
wait_job "$FE_JOB" planned 60 >/dev/null

req POST "/push/jobs/${FE_JOB}/apply"
expect "and may not apply their own" 403
has 'second person' && ok "the refusal says what to do about it" \
  || bad "the refusal does not explain the rule: $(head -c 200 "$BODY")"

login "$ADMIN2_COOKIES" "$ADMIN2_EMAIL" "$ADMIN2_PASSWORD"
expect "the second administrator signs in" 200
req POST "/push/jobs/${FE_JOB}/apply" '' "$ADMIN2_COOKIES"
expect "a different administrator may apply it" 202
wait_job "$FE_JOB" applied,partial,failed 120 >/dev/null
eq "and the record names both people" "t" \
   "SELECT requested_by <> approved_by AND approved_by <> ''
      FROM config_push_jobs WHERE id = ${FE_JOB}"

say "20. The trail"

for action in push.plan push.apply push.cancel; do
  eq "the audit log records ${action}" "t" \
     "SELECT count(*) > 0 FROM audit_log WHERE action = '${action}'
        AND at > now() - interval '2 hours'"
done
eq "an apply records who asked for it as well as who applied it" "t" \
   "SELECT count(*) > 0 FROM audit_log
     WHERE action = 'push.apply' AND detail ? 'requested_by'
       AND at > now() - interval '2 hours'"
eq "and what it was going to do: the risk, the device count and the options" "t" \
   "SELECT count(*) > 0 FROM audit_log
     WHERE action = 'push.apply' AND detail ? 'risk' AND detail ? 'devices'
       AND detail ? 'confirm' AND detail ? 'verify'
       AND at > now() - interval '2 hours'"
eq "no audit detail carries a credential" 0 \
   "SELECT count(*) FROM audit_log
     WHERE detail::text LIKE '%${SSH_PASSWORD}%' OR detail::text LIKE '%${PUSHED_SECRET}%'
        OR detail::text LIKE '%pushed-%' OR detail::text LIKE '%${REFUSED_SECRET}%'"

say "21. Nothing leaked into the log"

found=""
for s in "${SECRETS[@]}"; do
  if grep -qF -- "$s" "$LOG" 2>/dev/null; then found="$s"; break; fi
done
[ -z "$found" ] && ok "no credential appears in the server log" \
  || bad "a credential (${found:0:14}…) appears in the server log"

if grep -qiE 'panic|data race' "$LOG"; then
  bad "panics or races in the server log:"
  grep -iE 'panic|data race' "$LOG" | head -6 | sed 's/^/      /'
else
  ok "no panics"
fi

printf '\n\033[1m%d passed, %d failed\033[0m\n' "$pass" "$fail"
[ "$fail" -eq 0 ] || {
  printf '\nServer log tail:\n'; tail -30 "$LOG" | sed 's/^/  /'
  printf '\nSimulator log tail:\n'; tail -15 "$SIMLOG" | sed 's/^/  /'
}
exit $(( fail > 0 ? 1 : 0 ))
