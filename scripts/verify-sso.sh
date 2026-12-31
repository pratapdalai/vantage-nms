#!/usr/bin/env bash
# Signs people in through a simulated identity provider, over HTTP, as a browser would.
#
# The unit tests cover what a token may say; this covers the whole way round: the button
# on the sign-in page, the redirect there and back, the account that comes out of it, the role
# its groups give it, and what is left of all that when the provider is turned off, when
# single sign-on is required, and when the provider lies.
#
# Usage:
#   VANTAGE_DATABASE_URL=postgres://...  scripts/verify-sso.sh
#   PSQL=/path/to/psql                   (optional, if psql is not on PATH)
#   ADMIN_EMAIL=... ADMIN_PASSWORD=...   (required if the database already has users)

set -uo pipefail

export VANTAGE_NEW_KEY=true VANTAGE_CLUSTER_HEARTBEAT=500ms VANTAGE_CLUSTER_DEAD_AFTER=2s

BIN="${BIN:-./bin/vantaged.exe}"; [ -x "$BIN" ] || BIN=./bin/vantaged
SIM="${SIM:-./bin/vantage-simnet.exe}"; [ -x "$SIM" ] || SIM=./bin/vantage-simnet
PSQL="${PSQL:-psql}"
PORT="${PORT:-18095}"
IDP_PORT="${IDP_PORT:-19395}"
SITE="http://127.0.0.1:${PORT}"
BASE="${SITE}/api/v1"
IDP="http://127.0.0.1:${IDP_PORT}"
EMAIL="${ADMIN_EMAIL:-sso@local}"
PASSWORD="${ADMIN_PASSWORD:-sso-password-12345}"
MARK="sso$$"
SCRATCH="$(mktemp -d)"
LOG="${SCRATCH}/server.log"
BODY="${SCRATCH}/body"
ADMIN="${SCRATCH}/admin"

pass=0; fail=0
say()  { printf '\n\033[1m%s\033[0m\n' "$*"; }
ok()   { pass=$((pass+1)); printf '  \033[32m✓\033[0m %s\n' "$*"; }
bad()  { fail=$((fail+1)); printf '  \033[31m✗\033[0m %s\n' "$*"; }
sql()  { "$PSQL" "$VANTAGE_DATABASE_URL" -tAc "$1" | tr -d '\r'; }

[ -n "${VANTAGE_DATABASE_URL:-}" ] || { echo "VANTAGE_DATABASE_URL is not set" >&2; exit 2; }
command -v "$PSQL" >/dev/null 2>&1 || { echo "psql not found; set PSQL=" >&2; exit 2; }
for b in "$BIN" "$SIM"; do [ -x "$b" ] || { echo "not built: go build -o bin/ ./cmd/..." >&2; exit 2; }; done

forget() {
  sql "UPDATE auth_settings SET require_sso = false" >/dev/null 2>&1
  sql "DELETE FROM sso_providers WHERE key LIKE '${MARK}%'" >/dev/null 2>&1
  sql "DELETE FROM users WHERE email LIKE '%@${MARK}.example'" >/dev/null 2>&1
}
cleanup() {
  [ -n "${SERVER_PID:-}" ] && kill "$SERVER_PID" 2>/dev/null
  [ -n "${IDP_PID:-}" ] && kill "$IDP_PID" 2>/dev/null
  wait 2>/dev/null
  forget
  rm -rf "$SCRATCH"
}
trap cleanup EXIT

CODE=""
req() { # req <jar> <method> <path> [body]
  local data=(); [ -n "${4:-}" ] && data=(-H 'Content-Type: application/json' --data-binary "$4")
  CODE="$(curl -s -m 20 -b "$1" -o "$BODY" -w '%{http_code}' -X "$2" "${data[@]}" "${BASE}$3")"
}
has()    { grep -aqF -- "$1" "$BODY"; }
expect() { [ "$CODE" = "$2" ] && ok "$1" || bad "$1 (got HTTP ${CODE}, expected $2: $(head -c 200 "$BODY"))"; }
eq()     { local g; g="$(sql "$3")"; [ "$g" = "$2" ] && ok "$1" || bad "$1 (expected '$2', got '$g')"; }

# person <subject> <name> <groups as JSON> [verified] -- who the provider says is at the keyboard.
person() {
  curl -s -m 5 -o /dev/null -X POST "${IDP}/sim/person" --data-binary \
    "{\"sub\":\"${MARK}-$1\",\"email\":\"$1@${MARK}.example\",\"email_verified\":${4:-true},\"name\":\"$2\",\"groups\":$3}"
}
behave() { curl -s -m 5 -o /dev/null -X POST "${IDP}/sim/behave?as=$1"; }
# come_in <jar> [provider] -- the whole way round. Leaves where it ended up in WHERE.
WHERE=""
come_in() {
  rm -f "$1"
  WHERE="$(curl -s -m 20 -L -b "$1" -c "$1" -o /dev/null -w '%{url_effective}' "${BASE}/auth/sso/${2:-$MARK}/start?return=/devices")"
}
who() { req "$1" GET /auth/me; sed -n 's/.*"role":"\([a-z]*\)".*/\1/p' "$BODY" | head -1; }

# ---------------------------------------------------------------------------
say "1. A server and an identity provider"

"$SIM" -idp "127.0.0.1:${IDP_PORT}" -idp-redirect "${BASE}/auth/sso/${MARK}/callback" >"${SCRATCH}/idp.log" 2>&1 &
IDP_PID=$!
VANTAGE_LISTEN="127.0.0.1:${PORT}" VANTAGE_KEY_FILE="${SCRATCH}/kek.key" \
VANTAGE_BOOTSTRAP_EMAIL="$EMAIL" VANTAGE_BOOTSTRAP_PASSWORD="$PASSWORD" \
VANTAGE_POLLER_ENABLED=false VANTAGE_ALERTING_ENABLED=false VANTAGE_DISCOVERY_ENABLED=false \
VANTAGE_SSO_ALLOW_HOSTS=127.0.0.1 "$BIN" >"$LOG" 2>&1 &
SERVER_PID=$!
for _ in $(seq 1 60); do
  curl -sf -m 2 "${BASE}/ready" >/dev/null 2>&1 && curl -sf -m 2 "${IDP}/realms/sim/keys" >/dev/null 2>&1 && break
  kill -0 "$SERVER_PID" 2>/dev/null || { bad "the server ended:"; tail -15 "$LOG"; exit 1; }
  sleep 0.5
done
sql "UPDATE auth_settings SET require_sso = false" >/dev/null
CODE="$(curl -s -c "$ADMIN" -o "$BODY" -w '%{http_code}' -H 'Content-Type: application/json' \
  -d "{\"email\":\"${EMAIL}\",\"password\":\"${PASSWORD}\"}" "${BASE}/auth/login")"
expect "the administrator signs in with a password" 200
[ "$CODE" = 200 ] || exit 1
eq "whose account may be used when the provider is not there" t "SELECT break_glass FROM users WHERE email = '${EMAIL}'"

provider() { # provider <enabled> [secret]
  printf '{"key":"%s","name":"Work","issuer":"%s/realms/sim","client_id":"vantage"%s,"enabled":%s,"scopes":["openid","email","profile"],"email_claim":"email","groups_claim":"groups","role_map":[{"group":"net-admins","role":"admin"},{"group":"noc","role":"operator"}],"default_role":"","allowed_domains":["%s.example"],"trust_email":false,"create_accounts":true,"session_hours":8}' \
    "$MARK" "$IDP" "${2:+,\"client_secret\":\"$2\"}" "$1" "$MARK"
}

# ---------------------------------------------------------------------------
say "2. Setting it up"

sql "UPDATE auth_settings SET public_url = ''" >/dev/null
req "$ADMIN" POST /sso/providers/check "$(provider true simulated-client-secret)"
expect "the provider is looked at before it is saved" 200
req "$ADMIN" POST /sso/providers "$(provider true simulated-client-secret)"
expect "the provider is saved" 200
req /dev/null GET /auth/methods
has "\"key\":\"${MARK}\"" && bad "it is offered although nobody has said what this site's address is" \
  || ok "and not offered until somebody has said what this site's address is"
req "$ADMIN" PUT /sso/settings "{\"public_url\":\"${SITE}\",\"require_sso\":false}"
expect "the address is set" 200
ID="$(sql "SELECT id FROM sso_providers WHERE key = '${MARK}'")"
req "$ADMIN" GET /sso
has simulated-client-secret && bad "the client secret is shown again" || ok "the client secret is never shown again"
eq "and is sealed in the database" 0 "SELECT count(*) FROM sso_providers WHERE position('simulated-client-secret'::bytea in secret_enc) > 0"
req /dev/null GET /auth/methods
has "\"key\":\"${MARK}\"" && ok "the sign-in page offers it" || bad "the sign-in page does not offer it: $(head -c 200 "$BODY")"
has "$IDP" && bad "and tells strangers where the provider is" || ok "without telling strangers more than its name"

# ---------------------------------------------------------------------------
say "3. Signing in"

A="${SCRATCH}/a"; B="${SCRATCH}/b"
person ana "Ana Admin" '["net-admins","noc"]'
come_in "$A"
[ "$WHERE" = "${SITE}/devices" ] && ok "there and back, to the page that was asked for" || bad "ended up at ${WHERE}"
[ "$(who "$A")" = admin ] && ok "an administrator, because of a group" || bad "signed in as '$(who "$A")': $(head -c 200 "$BODY")"
person otto "Otto Operator" '["noc"]'
come_in "$B"
[ "$(who "$B")" = operator ] && ok "somebody else is an operator" || bad "signed in as '$(who "$B")'"
eq "neither has a password" 2 "SELECT count(*) FROM users WHERE email LIKE '%@${MARK}.example' AND coalesce(password_hash,'') = ''"
CODE="$(curl -s -o "$BODY" -w '%{http_code}' -H 'Content-Type: application/json' -d "{\"email\":\"otto@${MARK}.example\",\"password\":\"\"}" "${BASE}/auth/login")"
[ "$CODE" = 401 ] || [ "$CODE" = 400 ] && ok "or can sign in with an empty one" || bad "an account without a password signs in with an empty one (HTTP ${CODE})"

person nora "Nora Nobody" '["kitchen"]'
come_in "${SCRATCH}/n"
case "$WHERE" in *sso_error=*) ok "somebody no group matches is refused (${WHERE##*=})";; *) bad "somebody no group matches got to ${WHERE}";; esac
curl -s -m 5 -o /dev/null -X POST "${IDP}/sim/person" --data-binary "{\"sub\":\"${MARK}-x\",\"email\":\"eve@elsewhere.example\",\"email_verified\":true,\"groups\":[\"net-admins\"]}"
come_in "${SCRATCH}/n"
case "$WHERE" in *sso_error=*) ok "and so is somebody from another domain, whatever the groups";; *) bad "another domain got to ${WHERE}";; esac
eq "and neither leaves an account behind" 0 "SELECT count(*) FROM users WHERE email IN ('nora@${MARK}.example','eve@elsewhere.example')"

person ana "Ana Admin" '["noc"]'
come_in "$A"
[ "$(who "$A")" = operator ] && ok "a change of groups takes effect at the next sign-in" || bad "still '$(who "$A")' after losing the group"
person ana "Ana Admin" '["net-admins"]'
sleep 10   # they are read again for a key that is not known, but not more often than this
curl -s -m 5 -o /dev/null -X POST "${IDP}/sim/rotate"
come_in "$A"
[ "$(who "$A")" = admin ] && ok "and the provider may change its keys" || bad "not let in after the keys were changed: ${WHERE}"

# The address belongs to an account that has a password, and the provider has not verified it.
sql "INSERT INTO users (tenant_id, email, display_name, role, password_hash) SELECT id, 'victim@${MARK}.example', 'V', 'admin', 'x' FROM tenants ORDER BY id LIMIT 1" >/dev/null
person victim "Mallory" '["net-admins"]' false
come_in "${SCRATCH}/n"
case "$WHERE" in *sso_error=*) ok "an address nobody has verified does not open the account that has it";; *) bad "an unverified address got to ${WHERE}";; esac

# ---------------------------------------------------------------------------
say "4. A provider that lies"

person ana "Ana Admin" '["net-admins"]'
for how in bad-signature wrong-issuer wrong-audience wrong-nonce no-nonce other-client expired no-expiry alg-none \
           hmac-public-key hmac-client-secret unknown-key no-subject no-id-token access-denied token-error \
           token-redirect token-huge wrong-state wrong-iss-parameter; do
  behave "$how"; come_in "${SCRATCH}/n"; req "${SCRATCH}/n" GET /auth/me
  [ "$CODE" = 401 ] && ok "refused: ${how}" || bad "let in with ${how} (HTTP ${CODE}, ${WHERE})"
done
behave ""
come_in "$A"
[ "$(who "$A")" = admin ] && ok "and well again, it is believed" || bad "not let in once the provider was well again: ${WHERE}"
come="$(curl -s -m 10 -o /dev/null -w '%{redirect_url}' "${BASE}/auth/sso/${MARK}/callback?code=x&state=y")"
case "$come" in *sso_error=*) ok "an answer to a question this browser never asked is refused";; *) bad "a callback out of nowhere led to '${come}'";; esac
come="$(curl -s -m 20 -L -b "${SCRATCH}/n" -c "${SCRATCH}/n" -o /dev/null -w '%{url_effective}' "${BASE}/auth/sso/${MARK}/start?return=//evil.example/x")"
case "$come" in "${SITE}/"*) ok "and nobody is sent on to another site";; *) bad "sent on to ${come}";; esac

# ---------------------------------------------------------------------------
say "5. Requiring it"

req "$ADMIN" PUT /sso/settings "{\"public_url\":\"${SITE}\",\"require_sso\":true}"
[ "$CODE" != 200 ] && ok "cannot be required by somebody who has not come in that way" || bad "required by somebody signed in with a password"
req "$A" PUT /sso/settings "{\"public_url\":\"${SITE}\",\"require_sso\":true}"
expect "an administrator who has can" 200
sql "INSERT INTO users (tenant_id, email, display_name, role, password_hash) SELECT tenant_id, 'plain@${MARK}.example', 'P', 'viewer', password_hash FROM users WHERE email = '${EMAIL}'" >/dev/null
CODE="$(curl -s -o "$BODY" -w '%{http_code}' -H 'Content-Type: application/json' -d "{\"email\":\"plain@${MARK}.example\",\"password\":\"${PASSWORD}\"}" "${BASE}/auth/login")"
[ "$CODE" = 401 ] || [ "$CODE" = 403 ] && ok "a password no longer lets anybody in" || bad "a password still works (HTTP ${CODE})"
CODE="$(curl -s -c "$ADMIN" -o "$BODY" -w '%{http_code}' -H 'Content-Type: application/json' -d "{\"email\":\"${EMAIL}\",\"password\":\"${PASSWORD}\"}" "${BASE}/auth/login")"
expect "except for the account kept for emergencies" 200
eq "which goes into the audit log" t "SELECT count(*) > 0 FROM audit_log WHERE action = 'auth.login.break_glass' AND at > now() - interval '1 minute'"
req "$A" PUT "/sso/providers/${ID}" "$(provider false)"
[ "$CODE" != 200 ] && ok "the only provider cannot be turned off while it is required" || bad "everybody was locked out"
req "$A" PUT /sso/settings "{\"public_url\":\"${SITE}\",\"require_sso\":false}"
expect "and it can be made optional again" 200

# ---------------------------------------------------------------------------
say "6. Turning it off"

req "$ADMIN" PUT "/sso/providers/${ID}" "$(provider false)"
expect "the provider is turned off" 200
req "$A" GET /auth/me
[ "$CODE" = 401 ] && ok "which signs out those who came in through it" || bad "a session outlives its provider (HTTP ${CODE})"
come_in "$A"
req "$A" GET /auth/me
[ "$CODE" = 401 ] && ok "and nobody gets in that way" || bad "signed in through a provider that is off"
req "$ADMIN" PUT "/sso/providers/${ID}" "$(provider true)"
come_in "$A"
[ "$(who "$A")" = admin ] && ok "turned on again it works with the secret that was kept" || bad "does not work after being turned on again: ${WHERE}"
req "$ADMIN" DELETE "/sso/providers/${ID}"
[ "$CODE" = 200 ] || [ "$CODE" = 204 ] && ok "it can be deleted" || bad "cannot be deleted (HTTP ${CODE})"
req "$A" GET /auth/me
[ "$CODE" = 401 ] && ok "and that signs people out as well" || bad "a session outlives a deleted provider"
eq "all of it is in the audit log" t "SELECT count(DISTINCT action) >= 3 FROM audit_log WHERE action LIKE 'sso.%' AND at > now() - interval '10 minutes'"
if grep -aqE 'simulated-client-secret|"code"|id_token' "$LOG"; then bad "a secret is in the server's log"; else ok "no secret is in the server's log"; fi

printf '\n%d passed, %d failed\n' "$pass" "$fail"
[ "$fail" -eq 0 ]
