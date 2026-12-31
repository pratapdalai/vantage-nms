#!/usr/bin/env bash
# Verification of the audit trail against a live database.
#
# The audit log is the one screen whose output is evidence. Everywhere else in this
# product a wrong answer is a wrong answer; here a wrong answer is someone concluding
# that a thing did not happen. So this harness is less interested in whether the page
# renders than in four properties that decide whether its output can be believed:
#
#   * every privileged action leaves a row, with the right actor and the right source
#   * a filter either matches or is refused -- it never silently returns nothing
#   * paging through the trail cannot skip or repeat a row
#   * the trail is not readable by someone who should not read it
#
# Usage:
#   VANTAGE_DATABASE_URL="postgres://user:pass@host:5432/db?sslmode=disable" \
#     PSQL=/path/to/psql scripts/verify-audit.sh

set -uo pipefail

# Every run brings a key of its own to a database that may have seen another, and starts
# servers one after the other that must not wait for the last one to be given up.
export VANTAGE_NEW_KEY=true VANTAGE_CLUSTER_HEARTBEAT=500ms VANTAGE_CLUSTER_DEAD_AFTER=2s

BIN="${BIN:-./bin/vantaged.exe}"
[ -x "$BIN" ] || BIN=./bin/vantaged
PORT="${PORT:-18084}"
BASE="http://127.0.0.1:${PORT}/api/v1"
EMAIL="${ADMIN_EMAIL:-verify@local}"
PASSWORD="${ADMIN_PASSWORD:-verify-password-12345}"
SCRATCH="$(mktemp -d)"
COOKIES="${SCRATCH}/cookies"
LOG="${SCRATCH}/server.log"
PSQL="${PSQL:-psql}"

pass=0; fail=0

if [ -z "${VANTAGE_DATABASE_URL:-}" ]; then
  echo "VANTAGE_DATABASE_URL is not set." >&2
  exit 2
fi
if [ ! -x "$BIN" ]; then
  echo "binary not found at $BIN — run: go build -o bin/vantaged ./cmd/vantaged" >&2
  exit 2
fi
if ! command -v "$PSQL" >/dev/null 2>&1; then
  echo "psql not found; set PSQL=/path/to/psql" >&2
  exit 2
fi

sql() { "$PSQL" "$VANTAGE_DATABASE_URL" -tAc "$1" 2>/dev/null | tr -d '\r'; }

cleanup() {
  # Restore the role this harness borrows, whatever happened in between: leaving the
  # only administrator demoted to viewer would lock the next run out of the product.
  if [ -n "${ROLE_BORROWED:-}" ]; then
    sql "UPDATE users SET role='admin' WHERE email='${EMAIL}'" >/dev/null
  fi
  [ -n "${SERVER_PID:-}" ] && kill "$SERVER_PID" 2>/dev/null
  wait "${SERVER_PID:-}" 2>/dev/null
  rm -rf "$SCRATCH"
}
trap cleanup EXIT

say()  { printf '\n\033[1m%s\033[0m\n' "$*"; }
ok()   { pass=$((pass+1)); printf '  \033[32m✓\033[0m %s\n' "$*"; }
bad()  { fail=$((fail+1)); printf '  \033[31m✗\033[0m %s\n' "$*"; }

# fetch <path> [cookies]: body lands in $BODY, status in $CODE.
#
# Not "body on stdout": a function whose output is captured runs in a subshell, so a
# status code assigned inside it is lost to the caller -- which reads as an empty HTTP
# code on an otherwise correct response.
CODE=""
BODY="${SCRATCH}/body"
fetch() {
  CODE="$(curl -s -b "${2:-$COOKIES}" -o "$BODY" -w '%{http_code}' "${BASE}$1")"
}

# expect_code <label> <path> <want>
expect_code() {
  local label="$1" path="$2" want="$3"
  local code
  code="$(curl -s -o /dev/null -w '%{http_code}' -b "$COOKIES" "${BASE}${path}")"
  [ "$code" = "$want" ] && ok "$label (HTTP $code)" \
    || bad "$label — got HTTP $code, expected $want"
}

# has <label> <path> <pattern>
has() {
  local label="$1" path="$2" want="$3"
  fetch "$path"
  if [ "$CODE" != "200" ]; then
    bad "$label — HTTP $CODE: $(head -c 140 "$BODY")"
    return 1
  fi
  if grep -q "$want" "$BODY"; then ok "$label"; else
    bad "$label — 200 but no \"$want\": $(head -c 200 "$BODY")"
  fi
}

# hasnt <label> <path> <pattern>
hasnt() {
  local label="$1" path="$2" unwanted="$3"
  fetch "$path"
  if grep -q "$unwanted" "$BODY"; then
    bad "$label — found \"$unwanted\" where it must not appear"
  else
    ok "$label"
  fi
}

count_entries() { grep -o '"id":[0-9]*' "$BODY" | wc -l | tr -d ' '; }

# ---------------------------------------------------------------------------

say "1. Schema and server"
if VANTAGE_KEY_FILE="${SCRATCH}/kek.key" "$BIN" -migrate-only >"${SCRATCH}/migrate.log" 2>&1; then
  ok "schema applied"
  grep -i 'pg_trgm' "${SCRATCH}/migrate.log" | sed 's/^/      /' | head -2
else
  bad "migrations failed:"; tail -12 "${SCRATCH}/migrate.log" | sed 's/^/      /'; exit 1
fi

idx="$(sql "SELECT count(*) FROM pg_indexes WHERE tablename='audit_log' AND indexname IN ('idx_audit_tenant_keyset','idx_audit_tenant_action_at','idx_audit_tenant_object')")"
[ "$idx" = "3" ] && ok "search indexes present on audit_log" \
  || bad "expected 3 audit search indexes, found ${idx:-none}"

VANTAGE_LISTEN=":${PORT}" \
VANTAGE_KEY_FILE="${SCRATCH}/kek.key" \
VANTAGE_BOOTSTRAP_EMAIL="$EMAIL" \
VANTAGE_BOOTSTRAP_PASSWORD="$PASSWORD" \
VANTAGE_POLLER_INTERVAL=60s \
VANTAGE_ALERTING_INTERVAL=60s \
  "$BIN" >"$LOG" 2>&1 &
SERVER_PID=$!
for _ in $(seq 1 40); do
  curl -sf "http://127.0.0.1:${PORT}/api/v1/health" >/dev/null 2>&1 && break
  kill -0 "$SERVER_PID" 2>/dev/null || { bad "server exited:"; tail -12 "$LOG" | sed 's/^/      /'; exit 1; }
  sleep 0.5
done
curl -sf "http://127.0.0.1:${PORT}/api/v1/health" >/dev/null \
  && ok "server healthy on :${PORT}" \
  || { bad "server never became healthy"; tail -12 "$LOG" | sed 's/^/      /'; exit 1; }

# Inside the one-year cap the product enforces on a window's length.
WIN_END="$(date -u -d '+30 days' +%Y-%m-%dT%H:%M:%SZ 2>/dev/null \
  || date -u -v+30d +%Y-%m-%dT%H:%M:%SZ)"

TENANT="$(sql "SELECT tenant_id FROM users WHERE email='${EMAIL}'")"
[ -n "$TENANT" ] && ok "bootstrap admin exists (tenant ${TENANT})" || { bad "no bootstrap admin"; exit 1; }

say "2. A failed sign-in is recorded before anyone is logged in"
before_failed="$(sql "SELECT count(*) FROM audit_log WHERE action='auth.login.failed'")"
curl -s -o /dev/null -X POST -H 'Content-Type: application/json' \
  -d "{\"email\":\"${EMAIL}\",\"password\":\"definitely-not-the-password\"}" "${BASE}/auth/login"
sleep 0.4
after_failed="$(sql "SELECT count(*) FROM audit_log WHERE action='auth.login.failed'")"
[ "$after_failed" -gt "$before_failed" ] \
  && ok "failed sign-in appended a row ($before_failed → $after_failed)" \
  || bad "a failed sign-in left no trace — the one event an intruder generates"

# The actor on a failed sign-in is the address that was tried, which is the whole value
# of the record: it is how someone discovers which of their accounts is being guessed.
actor_on_fail="$(sql "SELECT actor FROM audit_log WHERE action='auth.login.failed' ORDER BY at DESC LIMIT 1")"
[ "$actor_on_fail" = "$EMAIL" ] \
  && ok "the attempted address is recorded as the actor" \
  || bad "failed sign-in recorded actor '${actor_on_fail}', expected '${EMAIL}'"

login="$(curl -s -c "$COOKIES" -X POST -H 'Content-Type: application/json' \
  -d "{\"email\":\"${EMAIL}\",\"password\":\"${PASSWORD}\"}" "${BASE}/auth/login")"
printf '%s' "$login" | grep -q '"token"' && ok "admin logged in" || { bad "login failed"; exit 1; }

sleep 0.3
sql "SELECT count(*) FROM audit_log WHERE action='auth.login' AND actor='${EMAIL}'" | {
  read -r n
  [ "${n:-0}" -ge 1 ] && ok "the successful sign-in was recorded too" \
    || bad "successful sign-ins are not recorded"
}

say "3. The vocabulary is published, not inferred"
fetch "/audit/catalog"
for code in auth.login.failed auth.login.limited auth.logout maintenance.create \
            credential.delete credential.new_key topology.set_roots \
            user.create user.delete user.password_reset event_source.decide alert.close \
            config.view_raw config.host_key_forget \
            notify.channel.save notify.channel.delete notify.test \
            report.save report.run report.export \
            push.template.save push.template.delete push.plan push.apply \
            push.cancel push.delete \
            sla.save sla.delete sla.evaluate sla.export \
            compliance.policy.save compliance.policy.delete compliance.evaluate \
            compliance.probe compliance.waiver.grant compliance.waiver.revoke \
            compliance.export; do
  grep -q "\"$code\"" "$BODY" \
    && ok "catalog publishes ${code}" \
    || bad "catalog is missing ${code}"
done
n_actions="$(grep -o '"code":"[^"]*"' "$BODY" | wc -l | tr -d ' ')"
[ "$n_actions" = "70" ] && ok "catalog lists all 70 actions" \
  || bad "catalog lists ${n_actions} actions, expected 70"
grep -q '"suppression"' "$BODY" \
  && ok "catalog groups actions into areas" || bad "catalog has no categories"

# The point of a published catalog: a filter for something that has never happened is
# still offered, so "has anyone deleted a credential?" has a control before the answer
# is yes.
has "an action that has not occurred is still filterable" \
  "/audit?action=credential.delete" '"entries"'

say "4. Privileged actions leave the right trail"
cred="$(curl -s -b "$COOKIES" -X POST -H 'Content-Type: application/json' \
  -d '{"name":"audit-harness-cred","kind":"snmp_v2c","community":"not-a-real-community"}' \
  "${BASE}/credentials")"
cred_id="$(printf '%s' "$cred" | grep -o '"id":[0-9]*' | head -1 | cut -d: -f2)"
[ -n "$cred_id" ] && ok "credential created (id ${cred_id})" || bad "credential create failed"

# A credential row must record which key sealed it and must NOT record the secret.
detail="$(sql "SELECT detail::text FROM audit_log WHERE action='credential.create' ORDER BY at DESC LIMIT 1")"
printf '%s' "$detail" | grep -q 'key_id' \
  && ok "credential.create records the sealing key" \
  || bad "credential.create does not record which key sealed it: ${detail}"
if printf '%s' "$detail" | grep -q 'not-a-real-community'; then
  bad "SECRET LEAK: the community string was written into the audit detail"
else
  ok "the secret itself is not in the audit trail"
fi

# A maintenance window is the action this product most needs a trail for, and an
# estate-wide one is the most consequential form of it.
win="$(curl -s -b "$COOKIES" -X POST -H 'Content-Type: application/json' \
  -d "{\"name\":\"audit harness window\",\"selector\":{\"roles\":[\"access\"]},\"ends_at\":\"${WIN_END}\"}" \
  "${BASE}/maintenance")"
win_id="$(printf '%s' "$win" | grep -o '"id":[0-9]*' | head -1 | cut -d: -f2)"
[ -n "$win_id" ] && ok "maintenance window created (id ${win_id})" \
  || bad "maintenance create failed: $(printf '%s' "$win" | head -c 180)"

fetch "/audit?action=maintenance.create&limit=5"
grep -q '"silences":true' "$BODY" \
  && ok "opening a window is marked as having reduced reporting" \
  || bad "maintenance.create is not marked as silencing: $(head -c 200 "$BODY")"
grep -q '"label":"Opened a maintenance window"' "$BODY" \
  && ok "the row carries a human label, not just a code" \
  || bad "no label on the maintenance.create row"
grep -q 'audit harness window' "$BODY" \
  && ok "the window's name is in the detail, so it can be found by name" \
  || bad "the window name was not recorded"

say "5. Filters either match or are refused"
has "filter by actor"   "/audit?actor=${EMAIL}"            '"entries"'
has "filter by category" "/audit?category=credentials"     'credential.create'
has "free text reaches into detail" "/audit?q=audit%20harness%20window" 'maintenance.create'
has "security-only view"  "/audit?security=true"           'auth.login'
has "silencing-only view" "/audit?silences=true"           'maintenance.create'

# The silencing view must exclude an action that does not silence, or the flag means
# nothing and a reader learns to ignore it.
hasnt "the silencing view excludes sign-ins" "/audit?silences=true" '"action":"auth.login"'
hasnt "the security view excludes maintenance" "/audit?security=true" '"action":"maintenance.create"'

# An unmatchable filter is a typo, and must be reported rather than answered with an
# empty page that reads as "this did not happen".
expect_code "unknown action is refused"       "/audit?action=maintenance.ended"  400
expect_code "unknown category is refused"     "/audit?category=netflow"          400
expect_code "action outside its category is refused" "/audit?action=auth.login&category=devices" 400
expect_code "reversed period is refused"      "/audit?since=2026-12-26T00:00:00Z&until=2026-12-25T00:00:00Z" 400
expect_code "unparseable timestamp is refused" "/audit?since=yesterday"          400
expect_code "malformed cursor is refused"     "/audit?cursor=nonsense"           400
expect_code "a valid narrow filter still answers" "/audit?category=suppression&window=1h" 200

# A window in the past must come back empty rather than fall back to everything: a
# filter that quietly widens itself is worse than one that returns nothing.
fetch "/audit?since=2001-01-01T00:00:00Z&until=2001-01-02T00:00:00Z"
[ "$(count_entries)" = "0" ] \
  && ok "a period with no activity returns nothing, not everything" \
  || bad "a 2001 window returned $(count_entries) entries"

say "6. Paging cannot skip or repeat a row"
# Synthetic rows: paging is a property of the reader, so the writer is not involved.
sql "INSERT INTO audit_log (tenant_id, actor, action, object_kind, object_id, detail)
     SELECT ${TENANT}, 'pager@harness.invalid', 'device.update', 'device', g::text, '{}'::jsonb
     FROM generate_series(1, 250) g" >/dev/null
inserted="$(sql "SELECT count(*) FROM audit_log WHERE actor='pager@harness.invalid'")"
[ "$inserted" = "250" ] && ok "250 rows staged for paging" || bad "staged ${inserted} rows, expected 250"

collected="${SCRATCH}/ids"
: > "$collected"
cursor=""
pages=0
while [ "$pages" -lt 10 ]; do
  if [ -z "$cursor" ]; then
    fetch "/audit?actor=pager@harness.invalid&limit=100"
  else
    fetch "/audit?actor=pager@harness.invalid&limit=100&cursor=${cursor}"
  fi
  [ "$CODE" = "200" ] || { bad "page $((pages+1)) returned HTTP $CODE"; break; }
  grep -o '"id":[0-9]*' "$BODY" | cut -d: -f2 >> "$collected"
  pages=$((pages+1))
  grep -q '"has_more":true' "$BODY" || break
  cursor="$(grep -o '"next_cursor":"[^"]*"' "$BODY" | cut -d'"' -f4)"
  [ -n "$cursor" ] || { bad "has_more was true but no cursor was returned"; break; }
done

total="$(wc -l < "$collected" | tr -d ' ')"
uniq_total="$(sort -u "$collected" | wc -l | tr -d ' ')"
[ "$pages" = "3" ] && ok "250 rows came back in 3 pages of 100" \
  || bad "expected 3 pages, took ${pages}"
[ "$total" = "250" ] && ok "every staged row was returned exactly once ($total)" \
  || bad "paging returned ${total} rows for 250 staged"
[ "$total" = "$uniq_total" ] \
  && ok "no row appeared on two pages" \
  || bad "paging repeated $((total - uniq_total)) row(s) — a reader would double-count"

# Newest first, strictly descending, across the page boundary.
if [ "$(sort -rn "$collected" | tr -d ' ' | md5sum)" = "$(cat "$collected" | tr -d ' ' | md5sum)" ]; then
  ok "rows stay in newest-first order across page boundaries"
else
  bad "paging returned rows out of order — the boundary resorts"
fi

# Rows sharing a timestamp to the microsecond are the case a naive cursor drops. All
# 250 above were inserted in one statement and share now(), so the run above already
# crossed two page boundaries inside one timestamp group; assert that explicitly.
same_ts="$(sql "SELECT count(DISTINCT at) FROM audit_log WHERE actor='pager@harness.invalid'")"
[ "$same_ts" = "1" ] \
  && ok "all 250 shared one timestamp, so the boundaries fell inside a tie group" \
  || printf '      (rows spanned %s timestamps; the tie case was not exercised)\n' "$same_ts"

say "7. Export"
exp="${SCRATCH}/export.csv"
code="$(curl -s -b "$COOKIES" -o "$exp" -w '%{http_code}' \
  "${BASE}/audit/export.csv?actor=pager@harness.invalid&limit=300")"
[ "$code" = "200" ] && ok "export answered 200" || bad "export returned HTTP $code"
head -1 "$exp" | grep -q 'id,at_utc,actor,action,action_label' \
  && ok "export has a header row" || bad "export header wrong: $(head -1 "$exp")"
rows="$(( $(wc -l < "$exp") - 1 ))"
[ "$rows" = "250" ] && ok "export carried the filter (250 rows, not the whole table)" \
  || bad "export returned ${rows} rows, expected the 250 the filter selects"

# Spreadsheet formula injection, through the path that is actually reachable by
# someone with no account at all.
#
# The actor on a failed sign-in is whatever address was submitted, recorded verbatim --
# that is the point of the record. So an unauthenticated attacker can choose the
# contents of a cell in a file an administrator will later open in Excel. A payload
# buried inside the detail JSON is harmless, because that cell starts with "{" and a
# spreadsheet only evaluates a cell whose content begins with =, +, - or @; the actor
# column is the one where the attacker's text begins the cell.
evil='=cmd|'"'"'/c calc'"'"'!A1'
curl -s -o /dev/null -X POST -H 'Content-Type: application/json' \
  --data-binary "{\"email\":\"${evil}\",\"password\":\"wrong\"}" "${BASE}/auth/login"
sleep 0.4

recorded="$(sql "SELECT count(*) FROM audit_log WHERE actor LIKE '=cmd%'")"
if [ "${recorded:-0}" -lt 1 ]; then
  bad "the payload never reached the trail; the injection test proved nothing"
else
  ok "an unauthenticated sign-in attempt put attacker-chosen text in the actor column"
  curl -s -b "$COOKIES" -o "${SCRATCH}/evil.csv" \
    "${BASE}/audit/export.csv?action=auth.login.failed&limit=50"
  if grep -qE "(^|,)\"?'=cmd" "${SCRATCH}/evil.csv"; then
    ok "the formula is neutralised with a leading apostrophe"
  else
    bad "FORMULA INJECTION: the actor cell reached the CSV unescaped"
    grep -o '[^,]*=cmd[^,]*' "${SCRATCH}/evil.csv" | head -2 | sed 's/^/      /'
  fi
fi

# The general property, over the whole export: no cell may begin with a character a
# spreadsheet treats as the start of a formula. Checked at field boundaries rather than
# by searching the file, because a formula character inside a JSON blob is inert and
# flagging it would train whoever runs this to ignore the result.
curl -s -b "$COOKIES" -o "${SCRATCH}/all.csv" "${BASE}/audit/export.csv?limit=500"
if grep -qE '(^|,)"?[=+@]' "${SCRATCH}/all.csv"; then
  bad "a cell in the export begins with a formula character:"
  grep -oE '(^|,)"?[=+@][^,]*' "${SCRATCH}/all.csv" | head -3 | sed 's/^/      /'
else
  ok "no cell in the whole export begins with a formula character"
fi

say "8. The trail is not readable by someone who should not read it"
expect_code "an admin can read the trail" "/audit?limit=1" 200

ROLE_BORROWED=1
sql "UPDATE users SET role='viewer' WHERE email='${EMAIL}'" >/dev/null
viewer_cookies="${SCRATCH}/viewer"
curl -s -c "$viewer_cookies" -o /dev/null -X POST -H 'Content-Type: application/json' \
  -d "{\"email\":\"${EMAIL}\",\"password\":\"${PASSWORD}\"}" "${BASE}/auth/login"
for path in "/audit?limit=1" "/audit/catalog" "/audit/activity" "/audit/export.csv"; do
  code="$(curl -s -o /dev/null -w '%{http_code}' -b "$viewer_cookies" "${BASE}${path}")"
  [ "$code" = "403" ] \
    && ok "a viewer is refused ${path} (403)" \
    || bad "a viewer got HTTP ${code} from ${path} — the trail is readable by non-admins"
done
# A viewer must still be able to use the product; only the trail is closed.
code="$(curl -s -o /dev/null -w '%{http_code}' -b "$viewer_cookies" "${BASE}/devices?limit=1")"
[ "$code" = "200" ] && ok "a viewer can still read devices (403 is scoped to the trail)" \
  || bad "a viewer got HTTP ${code} from /devices — too much was closed off"

sql "UPDATE users SET role='admin' WHERE email='${EMAIL}'" >/dev/null
ROLE_BORROWED=""
ok "the harness restored the admin role"

say "9. Activity and object history"
has "activity buckets" "/audit/activity?days=7" '"buckets"'
expect_code "activity rejects an absurd window" "/audit/activity?days=4000" 400
has "object history needs both parts" "/audit/object?object_kind=device&object_id=1" '"entries"'
expect_code "object history without an id is refused" "/audit/object?object_kind=device" 400

fetch "/audit/object?object_kind=maintenance&object_id=${win_id}"
grep -q 'maintenance.create' "$BODY" \
  && ok "one object's history is retrievable on its own" \
  || bad "no history for maintenance ${win_id}"

say "10. Cleanup"
sql "DELETE FROM audit_log WHERE actor='pager@harness.invalid'" >/dev/null
sql "DELETE FROM audit_log WHERE actor LIKE '=cmd%'" >/dev/null
[ -n "${win_id:-}" ] && curl -s -o /dev/null -b "$COOKIES" -X DELETE "${BASE}/maintenance/${win_id}"
[ -n "${cred_id:-}" ] && curl -s -o /dev/null -b "$COOKIES" -X DELETE "${BASE}/credentials/${cred_id}"
left="$(sql "SELECT count(*) FROM audit_log WHERE actor='pager@harness.invalid'")"
[ "$left" = "0" ] && ok "staged paging rows removed" || bad "${left} staged rows left behind"

# Deleting the window is itself a privileged action, so it must have left its own row.
sleep 0.3
sql "SELECT count(*) FROM audit_log WHERE action='maintenance.delete'" | {
  read -r n
  [ "${n:-0}" -ge 1 ] && ok "cleaning up after itself was also recorded" \
    || bad "maintenance.delete left no row"
}

printf '\n\033[1m%d passed, %d failed\033[0m\n' "$pass" "$fail"
[ "$fail" -eq 0 ]
