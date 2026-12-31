#!/usr/bin/env bash
# Verification of account management against a live database.
#
# Accounts are the shortest path from "someone got in" to "someone has every device
# credential this platform holds, and can switch the alerting off". So this harness is
# built around the four claims the UI makes that would be dangerous if untrue:
#
#   * disabling, demoting or deleting an account takes effect NOW, not when a token
#     expires -- that is the entire point of pressing the button
#   * the product cannot be left with no administrator who can sign in
#   * nobody can disable or delete their own account
#   * a password reset ends the sessions of whoever knew the old password
#
# Usage:
#   VANTAGE_DATABASE_URL="postgres://user:pass@host:5432/db?sslmode=disable" \
#     PSQL=/path/to/psql scripts/verify-accounts.sh

set -uo pipefail

# Every run brings a key of its own to a database that may have seen another, and starts
# servers one after the other that must not wait for the last one to be given up.
export VANTAGE_NEW_KEY=true VANTAGE_CLUSTER_HEARTBEAT=500ms VANTAGE_CLUSTER_DEAD_AFTER=2s

BIN="${BIN:-./bin/vantaged.exe}"
[ -x "$BIN" ] || BIN=./bin/vantaged
PORT="${PORT:-18085}"
BASE="http://127.0.0.1:${PORT}/api/v1"
EMAIL="${ADMIN_EMAIL:-verify@local}"
PASSWORD="${ADMIN_PASSWORD:-verify-password-12345}"
SCRATCH="$(mktemp -d)"
COOKIES="${SCRATCH}/cookies"
LOG="${SCRATCH}/server.log"
PSQL="${PSQL:-psql}"

# Test accounts. Addresses use .invalid (RFC 2606) so nothing here can collide with a
# real one or accidentally be mailed.
VICTIM="harness-victim@example.invalid"
SECOND="harness-second-admin@example.invalid"
PW1="harness-password-one-1"
PW2="harness-password-two-2"

pass=0; fail=0

if [ -z "${VANTAGE_DATABASE_URL:-}" ]; then
  echo "VANTAGE_DATABASE_URL is not set." >&2; exit 2
fi
if [ ! -x "$BIN" ]; then
  echo "binary not found at $BIN — run: go build -o bin/vantaged ./cmd/vantaged" >&2; exit 2
fi
if ! command -v "$PSQL" >/dev/null 2>&1; then
  echo "psql not found; set PSQL=/path/to/psql" >&2; exit 2
fi

sql() { "$PSQL" "$VANTAGE_DATABASE_URL" -tAc "$1" 2>/dev/null | tr -d '\r'; }

cleanup() {
  # Always leave the bootstrap admin able to sign in, whatever failed in between.
  sql "UPDATE users SET role='admin', disabled=false WHERE email='${EMAIL}'" >/dev/null
  sql "DELETE FROM users WHERE email IN ('${VICTIM}','${SECOND}')" >/dev/null
  sql "DELETE FROM audit_log WHERE actor IN ('${VICTIM}','${SECOND}')" >/dev/null
  [ -n "${SERVER_PID:-}" ] && kill "$SERVER_PID" 2>/dev/null
  wait "${SERVER_PID:-}" 2>/dev/null
  rm -rf "$SCRATCH"
}
trap cleanup EXIT

say()  { printf '\n\033[1m%s\033[0m\n' "$*"; }
ok()   { pass=$((pass+1)); printf '  \033[32m✓\033[0m %s\n' "$*"; }
bad()  { fail=$((fail+1)); printf '  \033[31m✗\033[0m %s\n' "$*"; }

CODE=""
BODY="${SCRATCH}/body"

# req <method> <path> <cookiejar> [json]
req() {
  local method="$1" path="$2" jar="$3" data="${4:-}"
  if [ -n "$data" ]; then
    CODE="$(curl -s -b "$jar" -o "$BODY" -w '%{http_code}' -X "$method" \
      -H 'Content-Type: application/json' --data-binary "$data" "${BASE}${path}")"
  else
    CODE="$(curl -s -b "$jar" -o "$BODY" -w '%{http_code}' -X "$method" "${BASE}${path}")"
  fi
}

# expect <label> <want-code>
expect() {
  [ "$CODE" = "$2" ] && ok "$1 (HTTP $CODE)" \
    || bad "$1 — got HTTP $CODE, expected $2: $(head -c 160 "$BODY")"
}

# login <email> <password> <jar> -> sets CODE
login() {
  CODE="$(curl -s -c "$3" -o "$BODY" -w '%{http_code}' -X POST \
    -H 'Content-Type: application/json' \
    --data-binary "{\"email\":\"$1\",\"password\":\"$2\"}" "${BASE}/auth/login")"
}

# ---------------------------------------------------------------------------

say "1. Schema and server"
if VANTAGE_KEY_FILE="${SCRATCH}/kek.key" "$BIN" -migrate-only >"${SCRATCH}/migrate.log" 2>&1; then
  ok "schema applied"
else
  bad "migrations failed:"; tail -12 "${SCRATCH}/migrate.log" | sed 's/^/      /'; exit 1
fi

col="$(sql "SELECT count(*) FROM information_schema.columns WHERE table_name='users' AND column_name='sessions_version'")"
[ "$col" = "1" ] && ok "users.sessions_version exists" || bad "session version column missing"

# A counter rather than a timestamp, so that invalidation has no resolution to run out
# of: a JWT's iat is whole seconds, and any "valid from" comparison therefore cannot
# tell a token minted in the same second as the cut from one minted just after it.
kind="$(sql "SELECT data_type FROM information_schema.columns WHERE table_name='users' AND column_name='sessions_version'")"
[ "$kind" = "integer" ] && ok "it is a counter, not a timestamp" \
  || bad "sessions_version is '${kind}'; a timestamp cut-off has a one-second hole"

VANTAGE_LISTEN=":${PORT}" VANTAGE_KEY_FILE="${SCRATCH}/kek.key" \
VANTAGE_BOOTSTRAP_EMAIL="$EMAIL" VANTAGE_BOOTSTRAP_PASSWORD="$PASSWORD" \
VANTAGE_POLLER_INTERVAL=60s VANTAGE_ALERTING_INTERVAL=60s \
  "$BIN" >"$LOG" 2>&1 &
SERVER_PID=$!
for _ in $(seq 1 40); do
  curl -sf "http://127.0.0.1:${PORT}/api/v1/health" >/dev/null 2>&1 && break
  kill -0 "$SERVER_PID" 2>/dev/null || { bad "server exited:"; tail -12 "$LOG" | sed 's/^/      /'; exit 1; }
  sleep 0.5
done
curl -sf "http://127.0.0.1:${PORT}/api/v1/health" >/dev/null \
  && ok "server healthy on :${PORT}" || { bad "server never became healthy"; exit 1; }

login "$EMAIL" "$PASSWORD" "$COOKIES"
[ "$CODE" = "200" ] && ok "admin signed in" || { bad "admin login failed: $(head -c 160 "$BODY")"; exit 1; }

say "2. Creating an account"
req POST /users "$COOKIES" "{\"email\":\"${VICTIM}\",\"display_name\":\"Harness Victim\",\"role\":\"operator\",\"password\":\"${PW1}\"}"
expect "an account is created" 201
grep -q '"has_password":true' "$BODY" \
  && ok "the new account can sign in" || bad "created account reports no password"
grep -qi 'argon2\|password_hash' "$BODY" \
  && bad "HASH LEAK: the create response contains password material" \
  || ok "no password material in the response"

VICTIM_ID="$(sql "SELECT id FROM users WHERE email='${VICTIM}'")"
[ -n "$VICTIM_ID" ] && ok "account id ${VICTIM_ID}" || { bad "account not in the database"; exit 1; }

# A second account with the same address must be a conflict, not a silent overwrite of
# the first one's role. This was an upsert: "add a viewer called X" would have demoted
# an administrator of the same name, and the audit row would have said "created".
req POST /users "$COOKIES" "{\"email\":\"${VICTIM}\",\"display_name\":\"Impostor\",\"role\":\"viewer\",\"password\":\"${PW2}\"}"
expect "a duplicate address is refused" 409
role_now="$(sql "SELECT role FROM users WHERE email='${VICTIM}'")"
[ "$role_now" = "operator" ] \
  && ok "the existing account kept its role" \
  || bad "the duplicate attempt changed the role to '${role_now}'"

# Case folding: login matches case-insensitively, so a differently-cased address must
# collide rather than create a second row that shadows the first.
req POST /users "$COOKIES" "{\"email\":\"HARNESS-VICTIM@EXAMPLE.INVALID\",\"role\":\"viewer\",\"password\":\"${PW2}\"}"
expect "a differently-cased duplicate is refused" 409

for body in \
  '{"email":"not-an-address","role":"viewer","password":"long-enough-password"}' \
  '{"email":"ok@example.invalid","role":"superuser","password":"long-enough-password"}' \
  '{"email":"ok@example.invalid","role":"viewer","password":"short"}' \
  '{"email":"Name <ok@example.invalid>","role":"viewer","password":"long-enough-password"}' ; do
  req POST /users "$COOKIES" "$body"
  [ "$CODE" = "400" ] && ok "refused: $(printf '%s' "$body" | head -c 56)…" \
    || bad "accepted bad input ($CODE): $body"
done

say "3. The new account can sign in, at the role it was given"
VJAR="${SCRATCH}/victim"
login "$VICTIM" "$PW1" "$VJAR"
[ "$CODE" = "200" ] && ok "the new account signs in" || bad "new account cannot sign in: $(head -c 160 "$BODY")"

req GET /devices?limit=1 "$VJAR"; expect "an operator can read devices" 200
req GET /users "$VJAR";          expect "an operator cannot list accounts" 403
req GET /audit?limit=1 "$VJAR";  expect "an operator cannot read the audit trail" 403

say "4. A demotion takes effect on the session that already exists"
# This is the defect the whole change exists to close: authorisation used to come from
# the token, so a demotion did nothing until it expired, up to twelve hours later.
req POST /maintenance "$VJAR" '{"name":"operator can do this","selector":{"roles":["access"]},"ends_at":"2030-01-01T00:00:00Z"}'
# Either accepted or refused on the one-year rule -- both prove the role was allowed
# through. What must not happen is 403.
[ "$CODE" != "403" ] && ok "as an operator, a write is authorised (HTTP $CODE)" \
  || bad "the operator was refused a write before being demoted"

req PATCH "/users/${VICTIM_ID}" "$COOKIES" '{"role":"viewer"}'
expect "demoted to viewer" 200

req POST /maintenance "$VJAR" '{"name":"viewer must not","selector":{"roles":["access"]},"ends_at":"2030-01-01T00:00:00Z"}'
expect "the SAME session is now refused a write" 403
# Not signed out, though. A demotion applies because the role is re-read per request,
# so ending the session as well would only throw someone out of a screen they were
# allowed to be on -- and the same code would sign them out on a promotion.
req GET /devices?limit=1 "$VJAR"
expect "but is still signed in, as a viewer" 200

req PATCH "/users/${VICTIM_ID}" "$COOKIES" '{"role":"operator"}'
expect "promoted back to operator" 200
req GET /devices?limit=1 "$VJAR"
expect "a promotion does not sign anyone out either" 200
req PATCH "/users/${VICTIM_ID}" "$COOKIES" '{"display_name":"Renamed Victim"}'
expect "renaming an account is allowed" 200
req GET /devices?limit=1 "$VJAR"
expect "and does not disturb the session" 200

say "5. Disabling an account ends it immediately"
req PATCH "/users/${VICTIM_ID}" "$COOKIES" '{"disabled":true}'
expect "account disabled" 200

req GET /devices?limit=1 "$VJAR"
expect "the existing session is refused at once" 401
grep -qi 'disabled\|ended\|no longer' "$BODY" \
  && ok "and is told why: $(head -c 72 "$BODY")" \
  || bad "the refusal does not say why: $(head -c 120 "$BODY")"

login "$VICTIM" "$PW1" "${SCRATCH}/victim2"
expect "a disabled account cannot sign in again" 401

req PATCH "/users/${VICTIM_ID}" "$COOKIES" '{"disabled":false}'
expect "re-enabled" 200
login "$VICTIM" "$PW1" "$VJAR"
expect "and can sign in again" 200

say "6. A password reset ends the sessions that knew the old password"
req GET /devices?limit=1 "$VJAR"; expect "the account has a live session" 200

req POST "/users/${VICTIM_ID}/password" "$COOKIES" "{\"new_password\":\"${PW2}\"}"
expect "an administrator resets the password" 200
grep -q '"sessions_ended":true' "$BODY" \
  && ok "the response says the sessions were ended" || bad "no sessions_ended in the response"

req GET /devices?limit=1 "$VJAR"
expect "the live session is now refused" 401
login "$VICTIM" "$PW1" "${SCRATCH}/old"
expect "the old password no longer works" 401
login "$VICTIM" "$PW2" "$VJAR"
expect "the new password works" 200

say "7. Changing your own password keeps you signed in, and cuts the rest"
OTHER="${SCRATCH}/victim-other"
login "$VICTIM" "$PW2" "$OTHER"
expect "a second session is opened for the same account" 200

req POST /auth/password "$VJAR" "{\"current_password\":\"wrong-entirely\",\"new_password\":\"brand-new-password-3\"}"
expect "a wrong current password is refused" 403
req POST /auth/password "$VJAR" "{\"current_password\":\"${PW2}\",\"new_password\":\"short\"}"
expect "a short new password is refused" 400
req POST /auth/password "$VJAR" "{\"current_password\":\"${PW2}\",\"new_password\":\"${PW2}\"}"
expect "reusing the current password is refused" 400

# curl -c on this call captures the replacement cookie the handler sets.
CODE="$(curl -s -b "$VJAR" -c "$VJAR" -o "$BODY" -w '%{http_code}' -X POST \
  -H 'Content-Type: application/json' \
  --data-binary "{\"current_password\":\"${PW2}\",\"new_password\":\"brand-new-password-3\"}" \
  "${BASE}/auth/password")"
expect "the account changes its own password" 200

req GET /devices?limit=1 "$VJAR"
expect "the session that changed it stays signed in" 200
req GET /devices?limit=1 "$OTHER"
expect "the other session is cut" 401

say "8. The product cannot be left without an administrator"
admins="$(sql "SELECT count(*) FROM users WHERE role='admin' AND NOT disabled")"
[ "$admins" = "1" ] && ok "exactly one administrator exists for this test" \
  || printf '      (%s administrators exist; the guard is still asserted below)\n' "$admins"

ADMIN_ID="$(sql "SELECT id FROM users WHERE email='${EMAIL}'")"

req PATCH "/users/${ADMIN_ID}" "$COOKIES" '{"role":"viewer"}'
expect "the last administrator cannot be demoted" 409
grep -qi 'only administrator' "$BODY" \
  && ok "and is told which rule stopped it" \
  || bad "the refusal does not name the rule: $(head -c 120 "$BODY")"

req PATCH "/users/${ADMIN_ID}" "$COOKIES" '{"disabled":true}'
expect "and cannot disable themselves" 400
req DELETE "/users/${ADMIN_ID}" "$COOKIES"
expect "and cannot delete themselves" 400

still="$(sql "SELECT role || '/' || disabled FROM users WHERE id=${ADMIN_ID}")"
[ "$still" = "admin/false" ] \
  && ok "the administrator is untouched after all three attempts" \
  || bad "the administrator is now '${still}'"

# With a second administrator the same operations must be allowed, or the guard is
# not a guard, it is a wall.
req POST /users "$COOKIES" "{\"email\":\"${SECOND}\",\"role\":\"admin\",\"password\":\"${PW1}\"}"
expect "a second administrator is created" 201
SECOND_ID="$(sql "SELECT id FROM users WHERE email='${SECOND}'")"

req PATCH "/users/${SECOND_ID}" "$COOKIES" '{"role":"viewer"}'
expect "now an administrator CAN be demoted" 200
req PATCH "/users/${SECOND_ID}" "$COOKIES" '{"role":"admin"}'
expect "and promoted back" 200
req PATCH "/users/${SECOND_ID}" "$COOKIES" '{"disabled":true}'
expect "and disabled" 200

# A disabled administrator does not count towards the guard, so the remaining one is
# once again the last.
req PATCH "/users/${ADMIN_ID}" "$COOKIES" '{"role":"viewer"}'
expect "a disabled administrator does not keep the guard satisfied" 409

req DELETE "/users/${SECOND_ID}" "$COOKIES"
expect "the second administrator is deleted" 200

say "9. Tenant scoping and missing accounts"
req PATCH "/users/99999999" "$COOKIES" '{"role":"viewer"}'
expect "patching an account that does not exist is 404" 404
req DELETE "/users/99999999" "$COOKIES"
expect "deleting one that does not exist is 404" 404
req POST "/users/99999999/password" "$COOKIES" '{"new_password":"long-enough-password"}'
expect "resetting one that does not exist is 404" 404
req PATCH "/users/${VICTIM_ID}" "$COOKIES" '{}'
expect "an empty change is refused" 400

say "10. A deleted account's session stops working"
DJAR="${SCRATCH}/doomed"
login "$VICTIM" "brand-new-password-3" "$DJAR"
expect "the account signs in" 200
req GET /devices?limit=1 "$DJAR"; expect "its session works" 200

req DELETE "/users/${VICTIM_ID}" "$COOKIES"
expect "the account is deleted" 200
req GET /devices?limit=1 "$DJAR"
expect "its session stops working immediately" 401

say "11. Everything above is in the audit trail"
req GET "/audit?category=accounts&limit=50" "$COOKIES"
expect "the accounts category answers" 200
for action in user.create user.update user.disable user.enable user.delete \
              user.password_reset user.password_change; do
  grep -q "\"$action\"" "$BODY" \
    && ok "recorded ${action}" \
    || bad "no ${action} row in the trail"
done
grep -qi 'brand-new-password\|harness-password' "$BODY" \
  && bad "PASSWORD LEAK: a password appears in the audit trail" \
  || ok "no password appears in the trail"

# The deleted account's rows survive it: a trail that disappears when the account does
# is a trail an intruder can erase by deleting themselves.
remaining="$(sql "SELECT count(*) FROM audit_log WHERE object_kind='user' AND object_id='${VICTIM_ID}'")"
[ "${remaining:-0}" -gt 0 ] \
  && ok "the deleted account's audit rows remain (${remaining})" \
  || bad "deleting the account removed its history"

printf '\n\033[1m%d passed, %d failed\033[0m\n' "$pass" "$fail"
[ "$fail" -eq 0 ]
