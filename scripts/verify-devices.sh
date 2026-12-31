#!/usr/bin/env bash
# Runs the whole product against live SNMP agents.
#
# The other two harnesses stop short of the wire: verify-e2e.sh exercises the API and
# verify-suppression.sh writes its own measurements into the inventory. Neither proves
# the collector can talk to a device. This one stands up the simulated estate from
# internal/snmpsim -- eleven agents across five platforms, on real UDP sockets, real
# BER encoding, real GETBULK -- and drives discovery, polling, topology, alerting and
# path trace against it.
#
# What it is for is finding the faults that only appear end to end and over time. Every
# check below corresponds to one that was shipped and did not survive this harness:
# roles that corrupted the dependency tree, a route protocol table off by one
# enumeration, a GETBULK fallback that never fired, and interface addresses that the
# poller erased a few seconds after discovery stored them.
#
# Why a simulator rather than hardware: it is deterministic, it runs air-gapped, and it
# can be told to fail on demand. Where it is weaker than hardware is stated at the
# checks it weakens -- chiefly that loopback addresses always answer ICMP, so a device
# cannot be made to look down by stopping its agent alone.
#
# Usage:
#   VANTAGE_DATABASE_URL=postgres://...  scripts/verify-devices.sh
#   PSQL=/path/to/psql                   (optional, if psql is not on PATH)
#
# The database is left as the run found it only in the sense that it is reusable; this
# harness truncates the inventory, so point it at a scratch database, never a live one.

set -uo pipefail

# Every run brings a key of its own to a database that may have seen another, and starts
# servers one after the other that must not wait for the last one to be given up.
export VANTAGE_NEW_KEY=true VANTAGE_CLUSTER_HEARTBEAT=500ms VANTAGE_CLUSTER_DEAD_AFTER=2s

BIN="${BIN:-./bin/vantaged.exe}"
[ -x "$BIN" ] || BIN=./bin/vantaged
SIM="${SIM:-./bin/vantage-simnet.exe}"
[ -x "$SIM" ] || SIM=./bin/vantage-simnet
PSQL="${PSQL:-psql}"
PORT="${PORT:-18082}"
CONTROL="${CONTROL:-19902}"
BASE="http://127.0.0.1:${PORT}/api/v1"
CTL="http://127.0.0.1:${CONTROL}"
EMAIL="${ADMIN_EMAIL:-devices@local}"
PASSWORD="${ADMIN_PASSWORD:-devices-password-123}"
COMMUNITY="${COMMUNITY:-public}"
SCRATCH="$(mktemp -d)"
LOG="${SCRATCH}/server.log"
SIMLOG="${SCRATCH}/simnet.log"

pass=0; fail=0
say()  { printf '\n\033[1m%s\033[0m\n' "$*"; }
ok()   { pass=$((pass+1)); printf '  \033[32m✓\033[0m %s\n' "$*"; }
bad()  { fail=$((fail+1)); printf '  \033[31m✗\033[0m %s\n' "$*"; }
note() { printf '    \033[2m%s\033[0m\n' "$*"; }
q()    { "$PSQL" "$VANTAGE_DATABASE_URL" -tAc "$1" | tr -d '[:space:]'; }
qq()   { "$PSQL" "$VANTAGE_DATABASE_URL" -tAc "$1"; }

# eq compares a query result with an expected value and reports the query on failure,
# because "expected 1, got 5" without the question is not actionable.
eq() {
  local label="$1" expected="$2" sql="$3" got
  got="$(q "$sql")"
  if [ "$got" = "$expected" ]; then ok "$label"; else
    bad "$label (expected ${expected}, got ${got:-<empty>})"
    note "$sql"
  fi
}

[ -n "${VANTAGE_DATABASE_URL:-}" ] || { echo "VANTAGE_DATABASE_URL is not set" >&2; exit 2; }
command -v "$PSQL" >/dev/null 2>&1 || { echo "psql not found; set PSQL=" >&2; exit 2; }
[ -x "$BIN" ] || { echo "collector not built: go build -o bin/ ./cmd/vantaged" >&2; exit 2; }
[ -x "$SIM" ] || { echo "simulator not built: go build -o bin/ ./cmd/vantage-simnet" >&2; exit 2; }

cleanup() {
  # Put the rule hold-downs back even if the run died partway through; the function is
  # defined later, so guard on its existence.
  if declare -F restore_durations >/dev/null 2>&1; then restore_durations; fi
  [ -n "${SERVER_PID:-}" ] && kill "$SERVER_PID" 2>/dev/null
  [ -n "${SIM_PID:-}" ] && kill "$SIM_PID" 2>/dev/null
  wait 2>/dev/null
  rm -rf "$SCRATCH"
}
trap cleanup EXIT

existing_users="$(q "SELECT count(*) FROM users" 2>/dev/null || echo 0)"
if [ "${existing_users:-0}" != "0" ] && [ -z "${ADMIN_EMAIL:-}" ]; then
  echo "This database already has ${existing_users} user(s), so the server will not" >&2
  echo "bootstrap another admin. Re-run with the credentials of an existing one:" >&2
  echo "  ADMIN_EMAIL=you@example.com ADMIN_PASSWORD=... scripts/verify-devices.sh" >&2
  exit 2
fi

# ---------------------------------------------------------------------------
say "1. Simulated estate"

"$SIM" -control ":${CONTROL}" -community "$COMMUNITY" -quiet > "$SIMLOG" 2>&1 &
SIM_PID=$!
for _ in $(seq 1 25); do
  curl -fsS -m 2 "${CTL}/state" >/dev/null 2>&1 && break
  sleep 0.4
done

state="$(curl -fsS -m 5 "${CTL}/state" 2>/dev/null)"
if [ -z "$state" ]; then
  bad "simulator did not come up"
  sed -n '1,20p' "$SIMLOG"
  exit 1
fi
online="$(printf '%s' "$state" | grep -o '"online":true' | wc -l | tr -d '[:space:]')"
if [ "$online" = "11" ]; then ok "11 agents listening on 127.0.0.2-12:161"
else bad "expected 11 online agents, got ${online}"; fi

# ---------------------------------------------------------------------------
say "2. Collector"

# Loopback discovery is refused by default -- it is almost always a mistake -- so the
# estate is unreachable without this. The flag exists so a lab can say it meant it.
VANTAGE_LISTEN="127.0.0.1:${PORT}" \
VANTAGE_KEY_FILE="${SCRATCH}/kek.key" \
VANTAGE_BOOTSTRAP_EMAIL="$EMAIL" \
VANTAGE_BOOTSTRAP_PASSWORD="$PASSWORD" \
VANTAGE_DISCOVERY_ALLOW_LOOPBACK=true \
VANTAGE_POLLER_INTERVAL=15s \
VANTAGE_ALERTING_INTERVAL=5s \
  "$BIN" > "$LOG" 2>&1 &
SERVER_PID=$!
for _ in $(seq 1 40); do
  curl -fsS -m 2 "${BASE}/health" >/dev/null 2>&1 && break
  curl -fsS -m 2 "http://127.0.0.1:${PORT}/" >/dev/null 2>&1 && break
  sleep 0.5
done

TOKEN="$(curl -fsS -m 10 -X POST "${BASE}/auth/login" \
  -H 'content-type: application/json' \
  --data "{\"email\":\"${EMAIL}\",\"password\":\"${PASSWORD}\"}" \
  | sed -n 's/.*"token":"\([^"]*\)".*/\1/p')"
if [ -n "$TOKEN" ]; then ok "authenticated"; else
  bad "could not authenticate"
  sed -n '1,25p' "$LOG"
  exit 1
fi
auth=(-H "Authorization: Bearer ${TOKEN}")

# A clean inventory, so counts below mean what they say.
# metrics is truncated too. It carries no foreign key to devices -- it is partitioned
# and aged out on its own retention schedule rather than following the inventory -- so
# clearing devices leaves its rows behind, and RESTART IDENTITY then recycles device ids
# from 1, so this run's devices would inherit the previous run's measurements and fire
# rules against samples nobody wrote for them. Production never recycles an id; this is
# a property of resetting a database.
qq "TRUNCATE devices, device_dependencies, links, neighbors, interfaces, alerts, incidents, maintenance_windows, metrics
    RESTART IDENTITY CASCADE" >/dev/null

# A per-run name. Credential names are unique per tenant and the inventory truncation
# above deliberately leaves credentials alone -- they are the one thing here that is
# expensive to recreate -- so a fixed name makes the second run of the day fail at the
# first step and every check after it cascade.
cred_name="simnet-$$"
cred_body="$(curl -sS -m 10 -o "${SCRATCH}/cred.json" -w '%{http_code}' \
  -X POST "${BASE}/credentials" "${auth[@]}" \
  -H 'content-type: application/json' \
  --data "{\"name\":\"${cred_name}\",\"kind\":\"snmp_v2c\",\"community\":\"${COMMUNITY}\"}")"
cred="$(sed -n 's/.*"id":\([0-9]*\).*/\1/p' "${SCRATCH}/cred.json" | head -1)"
if [ "$cred_body" = "201" ] && [ -n "$cred" ]; then
  ok "SNMP credential sealed into the vault"
else
  bad "credential creation returned HTTP ${cred_body}"
  note "$(head -c 200 "${SCRATCH}/cred.json")"
  cred=0
fi

# A duplicate name is the caller's mistake and must read as one. This returned 500 with
# the raw constraint text until the store error mapping was fixed, which both misled
# the UI and published the schema.
dup="$(curl -sS -m 10 -o /dev/null -w '%{http_code}' -X POST "${BASE}/credentials" "${auth[@]}" \
  -H 'content-type: application/json' \
  --data "{\"name\":\"${cred_name}\",\"kind\":\"snmp_v2c\",\"community\":\"${COMMUNITY}\"}")"
if [ "$dup" = "409" ]; then ok "a duplicate credential name is refused as a conflict"
else bad "duplicate credential name returned HTTP ${dup}, expected 409"; fi

# ---------------------------------------------------------------------------
say "3. Discovery from a single seed"

# One seed and a depth limit: everything else has to come from the devices themselves,
# via LLDP and CDP. Handing it eleven seeds would prove nothing about neighbour walking.
job="$(curl -fsS -m 15 -X POST "${BASE}/discovery/jobs" "${auth[@]}" \
  -H 'content-type: application/json' \
  --data "{\"seeds\":[\"127.0.0.2\"],\"credential_ids\":[${cred}],\"max_depth\":3}" \
  | sed -n 's/.*"id":\([0-9]*\).*/\1/p' | head -1)"
[ -n "$job" ] || { bad "discovery job was refused"; job=0; }

for _ in $(seq 1 60); do
  st="$(q "SELECT state FROM discovery_jobs WHERE id=${job}")"
  [ "$st" = "completed" ] && break
  [ "$st" = "failed" ] && break
  sleep 2
done
if [ "$st" = "completed" ]; then ok "discovery completed"
else bad "discovery ended in state '${st:-unknown}'"; fi

eq "eleven devices found from one seed" 11 \
   "SELECT count(*) FROM devices"
eq "all six platforms identified" 6 \
   "SELECT count(DISTINCT platform) FROM devices"
# Cisco contributes three of the six. Separating them is the part that actually bites:
# all three answer the same vendor OID branch, so a driver that matched on sysObjectID
# alone would label a Nexus and a 2960 identically.
eq "the three Cisco platforms told apart" 3 \
   "SELECT count(DISTINCT platform) FROM devices WHERE platform LIKE 'cisco%'"
eq "no device left unidentified" 0 \
   "SELECT count(*) FROM devices WHERE platform IS NULL OR platform=''"
eq "model and serial read from ENTITY-MIB" 11 \
   "SELECT count(*) FROM devices
    WHERE coalesce(model,'')<>'' AND coalesce(serial_number,'')<>''"

# Ten cables, each seen from both ends. A link seen from one side only is recorded at
# lower confidence, so a full-confidence count is the real test of neighbour matching
# across LLDP (Arista, Juniper, Nexus) and CDP (classic IOS) together.
eq "ten links resolved" 10 "SELECT count(*) FROM links"
eq "every link confirmed from both ends" 10 \
   "SELECT count(*) FROM links WHERE confidence >= 1.0"

# ---------------------------------------------------------------------------
say "4. Dependency tree"

# This is the check that matters most, and the one that failed. Role inference keys off
# model numbers, which describe a chassis rather than its position, so a Nexus core
# came back "unknown" while Catalyst 9300s and Arista 7050s came back "core" -- and
# root selection trusted that, producing five roots with the real core as a leaf.
# Suppression hangs off this tree, so a wrong root inverts the product's whole thesis.
eq "exactly one root" 1 \
   "SELECT count(*) FROM device_dependencies WHERE parent_device_id IS NULL"
eq "the root is the core" "core1" \
   "SELECT d.hostname FROM device_dependencies dd JOIN devices d ON d.id=dd.device_id
    WHERE dd.parent_device_id IS NULL"
eq "the core's blast radius is the whole estate" 10 \
   "SELECT downstream_count FROM device_dependencies dd JOIN devices d ON d.id=dd.device_id
    WHERE d.hostname='core1'"
eq "both distribution switches sit one hop down" 2 \
   "SELECT count(*) FROM device_dependencies dd JOIN devices d ON d.id=dd.device_id
    WHERE dd.depth=1 AND d.hostname LIKE 'dist%'"
eq "every access switch sits two hops down" 6 \
   "SELECT count(*) FROM device_dependencies dd JOIN devices d ON d.id=dd.device_id
    WHERE dd.depth=2 AND d.hostname LIKE 'acc%'"

# ---------------------------------------------------------------------------
say "5. Collection over the wire"

eq "interface table collected" 53 "SELECT count(*) FROM interfaces"
eq "admin-shut ports recorded as shut, not down" 11 \
   "SELECT count(*) FROM interfaces WHERE admin_status='down'"

# Interface addresses used to vanish within one poll interval: the poller refreshes
# interfaces on every cycle without collecting addresses, and the upsert treated an
# absent address list as an instruction to delete. Path trace cannot resolve a start
# device without them, so the feature was dead in any estate that had been polled once.
addr_before="$(q "SELECT count(*) FROM interface_addresses")"
eq "interface addresses stored" 22 "SELECT count(*) FROM interface_addresses"

# 32-bit-only platforms force the ifXTable fallback; the classic IOS access switches
# publish no ifXTable at all, so their speeds must still be right.
eq "speeds read for every interface" 0 \
   "SELECT count(*) FROM interfaces WHERE speed_bps <= 0 AND admin_status='up'"

# Routes carry the protocol shown on every path-trace hop. The enumeration here is
# IANAipRouteProtocol from the CIDR route table (RFC 2096), not RFC 1213's older
# ipRouteProto; reading it with the wrong table reported every OSPF route as BGP.
eq "routes collected" 1 \
   "SELECT CASE WHEN count(*) > 0 THEN 1 ELSE 0 END FROM routes"
# The estate runs OSPF internally and learns exactly one prefix over BGP -- an external
# /24 reached through the WAN edge. Checking both directions matters: under the old
# off-by-one enumeration every OSPF route reported as bgp AND the one real BGP route
# reported as idrp, so asserting only "some route is ospf" would have passed on the bug
# in an estate with any connected routes.
eq "the one externally learned prefix is labelled bgp" 1 \
   "SELECT count(*) FROM routes WHERE protocol='bgp' AND prefix='198.51.100.0/24'"
eq "nothing else claims BGP" 1 \
   "SELECT count(*) FROM routes WHERE protocol='bgp'"
eq "internal routes are labelled ospf" 1 \
   "SELECT CASE WHEN count(*) > 0 THEN 1 ELSE 0 END FROM routes WHERE protocol='ospf'"

say "   Waiting for poll cycles"
# Wait for a derived rate to exist, not for a count of poll cycles. Interface rates come
# from the delta between two consecutive counter readings, so they need a second poll --
# and counting cycles by distinct timestamps does not measure that: one cycle polls
# eleven devices across several seconds, so three distinct seconds can all belong to the
# same cycle. Waiting for the hardest-won metric means everything cheaper is ready too.
for _ in $(seq 1 40); do
  rated="$(q "SELECT count(*) FROM metrics WHERE metric='if.in_bps'")"
  up_now="$(q "SELECT count(*) FROM devices WHERE status='up'")"
  [ "${rated:-0}" -gt 0 ] && [ "${up_now:-0}" = "11" ] && break
  sleep 3
done

eq "every device polled successfully" 11 \
   "SELECT count(*) FROM devices WHERE status='up'"
# Each platform publishes CPU and memory in a different vendor MIB, in different units
# -- percentages on NX-OS, raw bytes on IOS, per-core load on EOS, per-RE gauges on
# Junos -- so this is really a check that every driver's normalisation ran.
eq "CPU collected on all six platforms" 6 \
   "SELECT count(DISTINCT d.platform) FROM metrics m JOIN devices d ON d.id=m.device_id
    WHERE m.metric='cpu.util_pct'"
eq "memory collected on all six platforms" 6 \
   "SELECT count(DISTINCT d.platform) FROM metrics m JOIN devices d ON d.id=m.device_id
    WHERE m.metric='mem.util_pct'"
eq "interface rates derived from counter deltas" 1 \
   "SELECT CASE WHEN count(*) > 0 THEN 1 ELSE 0 END FROM metrics
    WHERE metric='if.in_bps' AND value > 0"

# The addresses have now survived several polls, which is the actual regression test.
eq "interface addresses survived polling" "$addr_before" \
   "SELECT count(*) FROM interface_addresses"

# ---------------------------------------------------------------------------
say "6. Path trace over collected routing state"

trace="$(curl -fsS -m 20 -G "${BASE}/path-trace" "${auth[@]}" \
  --data-urlencode "src=10.255.0.1" --data-urlencode "dst=127.0.0.10" 2>/dev/null)"
case "$trace" in
  *'"complete": true'*|*'"complete":true'*) ok "trace completed" ;;
  *) bad "trace did not complete"; note "${trace:0:200}" ;;
esac
# The start device is found by matching the source against a stored interface address,
# so this check fails the moment the address regression returns.
case "$trace" in
  *'"hostname":"core1"'*|*'"hostname": "core1"'*) ok "start device resolved from the source address" ;;
  *) bad "start device not resolved to core1" ;;
esac
case "$trace" in
  *'"protocol":"ospf"'*|*'"protocol": "ospf"'*) ok "hop reports the real routing protocol" ;;
  *) bad "hop protocol wrong or missing" ;;
esac

# ---------------------------------------------------------------------------
say "7. Suppression against live agents"

# Loopback cannot be made to stop answering ICMP, so stopping the agents alone leaves
# every device 'degraded' -- alive but unmonitored -- which correctly does NOT trigger
# dependency suppression: a core whose SNMP agent died still forwards traffic and is
# not the cause of anything downstream. To produce a real outage the management
# addresses are pointed at TEST-NET-1 (RFC 5737), which answers neither ICMP nor SNMP.
# The collector cannot tell that apart from a dead device, and neither can an operator.
# Hold-downs are zeroed so the run finishes in minutes rather than tens of them, and
# then put back: leaving them at zero configures the install to page on a single bad
# sample, which is the behaviour this product exists to avoid, and verify-e2e.sh will
# rightly fail on the database afterwards. Hysteresis has its own unit tests; what is
# being tested here is attribution, not timing.
qq "COPY (SELECT id, for_duration_sec, clear_duration_sec FROM alert_rules) TO STDOUT" \
  > "${SCRATCH}/durations.tsv" 2>/dev/null
restore_durations() {
  [ -s "${SCRATCH}/durations.tsv" ] || return 0
  while IFS=$'\t' read -r id fordur cleardur; do
    [ -n "$id" ] || continue
    qq "UPDATE alert_rules SET for_duration_sec=${fordur}, clear_duration_sec=${cleardur}
        WHERE id=${id}" >/dev/null
  done < "${SCRATCH}/durations.tsv"
}
qq "UPDATE alert_rules SET for_duration_sec=0, clear_duration_sec=0" >/dev/null
qq "DELETE FROM alerts" >/dev/null
qq "BEGIN;
    UPDATE devices SET mgmt_ip = ('10.255.255.' || id)::inet;
    UPDATE devices SET mgmt_ip = ('192.0.2.' || (10 + id))::inet;
    COMMIT;" >/dev/null
curl -fsS -m 10 -X POST "${CTL}/outage?host=core1.sim.local" >/dev/null 2>&1

say "   Waiting for the outage to be detected"
# Two separate steps, and waiting only for the first reads the gap between them. The
# poller marks every unreachable device 'down', because from a collector's point of
# view that is all it knows; the alerting engine then promotes the ones with a failed
# ancestor to 'unreachable' on its next cycle, which is what separates a cause from a
# casualty. So wait for the promotion, not merely for the devices to stop answering.
for _ in $(seq 1 40); do
  unreachable="$(q "SELECT count(*) FROM devices WHERE status='unreachable'")"
  [ "${unreachable:-0}" = "10" ] && break
  sleep 3
done

eq "the core is reported down" 1 \
   "SELECT count(*) FROM devices WHERE hostname='core1' AND status='down'"
eq "the other ten are unreachable, not down" 10 \
   "SELECT count(*) FROM devices WHERE hostname<>'core1' AND status='unreachable'"

for _ in $(seq 1 20); do
  sup="$(q "SELECT count(*) FROM alerts WHERE resolved_at IS NOT NULL OR suppress_reason<>''")"
  [ "${sup:-0}" -gt 0 ] && break
  sleep 3
done

eq "only the core is notified" 0 \
   "SELECT count(*) FROM alerts a JOIN devices d ON d.id=a.device_id
    WHERE a.resolved_at IS NULL AND a.suppress_reason='' AND d.hostname<>'core1'"
eq "every withheld alert blames the core" 0 \
   "SELECT count(*) FROM alerts a
    WHERE a.resolved_at IS NULL AND a.suppress_reason<>''
      AND coalesce(a.root_cause_device_id, 0)
          <> (SELECT id FROM devices WHERE hostname='core1')"
# Attribution must name the root, not the nearest failed ancestor. The access switches
# sit behind a distribution switch that is itself a casualty; naming it would send an
# engineer to the wrong rack as the first move of an incident.
eq "access switches blame the core, not their distribution switch" 0 \
   "SELECT count(*) FROM alerts a JOIN devices d ON d.id=a.device_id
    WHERE a.resolved_at IS NULL AND d.hostname LIKE 'acc%'
      AND coalesce(a.root_cause_device_id, 0)
          <> (SELECT id FROM devices WHERE hostname='core1')"

raw="$(q "SELECT count(*) FROM alerts WHERE resolved_at IS NULL")"
notified="$(q "SELECT count(*) FROM alerts WHERE resolved_at IS NULL AND suppress_reason=''")"
note "${raw} raw alerts reduced to ${notified} notified"

# Losing sight of a device is itself an incident. Before this rule existed, an agent
# that stopped answering while the host still pinged produced no alert at all: the
# device went quiet, every chart stopped, and nothing said why.
eq "loss of SNMP visibility is alertable" 1 \
   "SELECT CASE WHEN count(*) > 0 THEN 1 ELSE 0 END FROM alerts a
    JOIN alert_rules r ON r.id=a.rule_id WHERE r.metric='snmp.reachable'"

# And the collector-scope verdict must stay out of this. Every device here is unseen,
# which is half the signature, but the dependency graph accounts for all of it: ten of
# the eleven have a failed core above them. Blaming the collector for a genuine core
# outage would be the worst possible trade -- it would replace a correct, actionable
# alert naming a device with a vague one naming nobody.
eq "a real core outage is not explained away as a collector problem" 0 \
   "SELECT count(*) FROM incidents WHERE resolved_at IS NULL
      AND title='Collector has lost sight of most of the estate'"
eq "no alert was withheld as collector scope during a device outage" 0 \
   "SELECT count(*) FROM alerts WHERE suppress_reason='collector_scope_suspected'"

# ---------------------------------------------------------------------------
say "8. Recovery"

curl -fsS -m 10 -X POST "${CTL}/restore?host=core1.sim.local" >/dev/null 2>&1

# Restore the addresses from the simulator's own state, which is the only authority on
# which agent listens where. Deriving them from device ids instead looks obvious and is
# wrong: ids follow the order discovery happened to reach the devices in, not the order
# the addresses were handed out, so it silently points each device at a neighbour.
#
# The holding range is needed because a management address is unique per tenant, so a
# straight swap collides with whichever device currently holds the value.
{
  echo "BEGIN;"
  echo "UPDATE devices SET mgmt_ip = ('10.255.255.' || id)::inet;"
  curl -fsS -m 5 "${CTL}/state" \
    | tr ',' '\n' \
    | sed -n 's/.*"hostname":"\([^".]*\)[^"]*".*/HOST \1/p;s/.*"mgmt_ip":"\([^"]*\)".*/IP \1/p' \
    | paste -d' ' - - \
    | awk '{print "UPDATE devices SET mgmt_ip = \x27" $4 "\x27 WHERE hostname = \x27" $2 "\x27;"}'
  echo "COMMIT;"
} > "${SCRATCH}/restore.sql"
"$PSQL" "$VANTAGE_DATABASE_URL" -q -f "${SCRATCH}/restore.sql" >/dev/null 2>&1
restored="$(q "SELECT count(*) FROM devices WHERE mgmt_ip << '127.0.0.0/8'::inet")"
if [ "$restored" = "11" ]; then ok "management addresses restored from the simulator"
else bad "restored ${restored:-0} of 11 management addresses"; fi

say "   Waiting for recovery"
for _ in $(seq 1 40); do
  up="$(q "SELECT count(*) FROM devices WHERE status='up'")"
  [ "${up:-0}" = "11" ] && break
  sleep 3
done
eq "every device recovered" 11 "SELECT count(*) FROM devices WHERE status='up'"

# Status going green and alerts closing are two different events: the poller writes the
# status, and the next alerting cycle is what clears the alert. Asserting straight
# after the status check reads the gap between them, not a failure to recover.
for _ in $(seq 1 30); do
  open_alerts="$(q "SELECT count(*) FROM alerts WHERE resolved_at IS NULL")"
  [ "${open_alerts:-1}" = "0" ] && break
  sleep 3
done
eq "no alert left open" 0 "SELECT count(*) FROM alerts WHERE resolved_at IS NULL"
# Every alert that fired must end up resolved, not just absent from the open list:
# "$raw" is the count observed during the outage, so this catches an alert that was
# dropped rather than closed.
eq "every alert that fired was resolved" "$raw" \
   "SELECT count(*) FROM alerts WHERE resolved_at IS NOT NULL"

# ---------------------------------------------------------------------------
say "9. Losing the agents, not the devices"

# The case dependency suppression structurally cannot answer. Every host here still
# answers ICMP -- loopback always will -- and only the SNMP agents go quiet. That is
# what a rotated community string or a tightened management ACL looks like from the
# collector: nothing is down, so nothing is upstream of anything, so there is no
# ancestor to blame and the uncorrelated answer is one page per device. The earlier
# version of this harness measured exactly that: 11 of 11 degraded, 11 notified,
# 0 suppressed.
for host in $(curl -fsS -m 5 "${CTL}/state" \
              | tr ',' '\n' | sed -n 's/.*"hostname":"\([^"]*\)".*/\1/p'); do
  curl -fsS -m 10 -X POST "${CTL}/outage?host=${host}" >/dev/null 2>&1
done
dark="$(curl -fsS -m 5 "${CTL}/state" | grep -o '"online":false' | wc -l | tr -d '[:space:]')"
if [ "$dark" = "11" ]; then ok "all 11 agents stopped answering SNMP"
else bad "only ${dark:-0} of 11 agents went dark"; fi

say "   Waiting for the verdict"
# Wait for the verdict to settle rather than for the first alert. The assessment is
# made once per cycle from the whole estate, so the devices polled before the estate
# crossed the threshold legitimately alert on their own first and are re-judged on the
# next cycle. What has to be true is where it lands, not what it passes through.
for _ in $(seq 1 40); do
  withheld="$(q "SELECT count(*) FROM alerts
                 WHERE resolved_at IS NULL AND suppress_reason='collector_scope_suspected'")"
  [ "${withheld:-0}" = "11" ] && break
  sleep 3
done

eq "every host is still alive on ICMP — none of them is down" 0 \
   "SELECT count(*) FROM devices WHERE status IN ('down','unreachable')"
eq "all 11 agent failures were detected" 11 \
   "SELECT count(*) FROM alerts a JOIN alert_rules r ON r.id=a.rule_id
    WHERE a.resolved_at IS NULL AND r.metric='snmp.reachable'"
eq "all 11 were withheld as collector scope" 11 \
   "SELECT count(*) FROM alerts
    WHERE resolved_at IS NULL AND suppress_reason='collector_scope_suspected'"
eq "nothing reached a human on its own" 0 \
   "SELECT count(*) FROM alerts WHERE resolved_at IS NULL AND suppress_reason=''"
eq "one incident replaced them" 1 \
   "SELECT count(*) FROM incidents WHERE resolved_at IS NULL
      AND title='Collector has lost sight of most of the estate'"
eq "and it blames no device" 0 \
   "SELECT count(*) FROM incidents WHERE resolved_at IS NULL
      AND title='Collector has lost sight of most of the estate'
      AND root_cause_device_id IS NOT NULL"

# Withheld, not hidden. A correlation claim an operator cannot inspect is
# indistinguishable from a bug, so each alert still carries the evidence it was judged
# on and the endpoint the UI reads still returns it.
eq "each withheld alert records the evidence" 11 \
   "SELECT count(*) FROM alerts
    WHERE resolved_at IS NULL AND suppress_reason='collector_scope_suspected'
      AND enrichment ? 'collector_scope_evidence'"
inc_api="$(curl -fsS -m 10 "${BASE}/incidents" "${auth[@]}" 2>/dev/null)"
if printf '%s' "$inc_api" | grep -q 'Collector has lost sight of most of the estate'; then
  ok "GET /incidents surfaces it, which is the only place the UI can learn of it"
else
  bad "GET /incidents did not return the incident"
  note "$(printf '%s' "$inc_api" | head -c 200)"
fi

say "   Bringing the agents back"
for host in $(curl -fsS -m 5 "${CTL}/state" \
              | tr ',' '\n' | sed -n 's/.*"hostname":"\([^"]*\)".*/\1/p'); do
  curl -fsS -m 10 -X POST "${CTL}/restore?host=${host}" >/dev/null 2>&1
done
for _ in $(seq 1 40); do
  left="$(q "SELECT count(*) FROM incidents WHERE resolved_at IS NULL
             AND title='Collector has lost sight of most of the estate'")"
  [ "${left:-1}" = "0" ] && break
  sleep 3
done
eq "the incident closed itself once the agents answered again" 0 \
   "SELECT count(*) FROM incidents WHERE resolved_at IS NULL
      AND title='Collector has lost sight of most of the estate'"

for _ in $(seq 1 30); do
  still="$(q "SELECT count(*) FROM alerts WHERE resolved_at IS NULL")"
  [ "${still:-1}" = "0" ] && break
  sleep 3
done
eq "and so did every alert it stood in for" 0 \
   "SELECT count(*) FROM alerts WHERE resolved_at IS NULL"

# ---------------------------------------------------------------------------
say "10. Leaving the database as it was found"

restore_durations
eq "rule hold-downs restored" 0 \
   "SELECT count(*) FROM alert_rules
    WHERE kind = 'metric' AND for_duration_sec = 0
      AND metric NOT IN ('sys.uptime_sec')"

# ---------------------------------------------------------------------------
printf '\n\033[1m%d passed, %d failed\033[0m\n' "$pass" "$fail"
[ "$fail" -eq 0 ] || { echo; echo "Collector log tail:"; tail -25 "$LOG"; }
[ "$fail" -eq 0 ]
