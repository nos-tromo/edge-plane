#!/usr/bin/env bash
# End-to-end contract checks against a running `make up-dev` stack.
# Verifies, via the whoami header-echo upstream:
#   1. unauthenticated browser request -> redirect to the /auth portal
#   2. first-factor login succeeds
#   3. authenticated request carries X-Auth-User, X-Auth-Groups, and
#      X-Auth-Name upstream
#   4. client-forged X-Auth-User, X-Auth-Groups, and X-Auth-Name headers
#      NEVER reach the upstream
#   4b. the upstream receives the gateway's X-Edge-Secret and a gateway-
#      generated X-Request-ID, never the client-forged ones, and none of
#      the session cookies the login set
#   4c. /grafana and /audit refuse a user outside their group, in any
#      letter case
#   4d. /ghostwriter (bare prefix, /ghostwriter/, any letter case) is routed
#      behind forward_auth: 302 -> /auth without a session; with one, 502 or
#      200 and never the portal's app grid
#   4e. every response carries HSTS, and the gateway's own pages (portal,
#      /auth-code, /info, their assets) the framing, sniffing, referrer and
#      CSP headers
#   5. logout destroys the session server-side - replaying the pre-logout
#      cookie is rejected
#   6. the logins above reach the audit trail: auth-audit exported them as
#      auth events, and every chain in its log verifies. Needs the stack on
#      this host (docker compose); EDGE_SMOKE_AUDIT=0 skips it and step 7
#   7. auth-retention accepts the live database (schema guard, dry run) and
#      its audit chain verifies
set -euo pipefail

# Caddy's site block is bound to EDGE_HOST, so a request to any other name
# matches no site and returns an empty 200 instead of the auth redirect —
# default to the host the gateway is actually configured for. Precedence
# mirrors compose's own (shell env wins over --env-file); the .env value
# carries a trailing inline comment, hence the trim.
edge_host="${EDGE_HOST:-}"
if [[ -z "$edge_host" && -f .env ]]; then
  edge_host=$(sed -n 's/^[[:space:]]*EDGE_HOST[[:space:]]*=//p' .env | head -1)
  edge_host=${edge_host%%#*}
  edge_host=${edge_host//[[:space:]]/}
  edge_host=${edge_host//\"/}
  edge_host=${edge_host//\'/}
fi
BASE="${EDGE_SMOKE_BASE:-https://${edge_host:-127.0.0.1}}"
echo "smoke: base $BASE"
USER_NAME="jane.doe"
PASSWORD="insecure-dev-password"
DISPLAY_NAME="Jane Doe"
# Prefer the live dev users.yml's displayname (falls back to the template
# convention above if users.yml isn't present or doesn't match).
if [[ -f authelia/users.yml ]]; then
  live_name=$(awk '/^  jane\.doe:/{f=1;next} f&&/^  [a-zA-Z]/{f=0} f&&/displayname:/{match($0,/"[^"]*"/); print substr($0,RSTART+1,RLENGTH-2); exit}' authelia/users.yml)
  [[ -n "$live_name" ]] && DISPLAY_NAME="$live_name"
fi
JAR="$(mktemp)"
REPLAY="$(mktemp)"
trap 'rm -f "$JAR" "$REPLAY"' EXIT
CURL=(curl -sk --connect-timeout 5)

fail() { echo "SMOKE FAIL: $*" >&2; exit 1; }

# Runs a curl invocation, failing with a labeled SMOKE FAIL message (instead
# of a bare `set -e` abort) if curl itself errors out (e.g. connection
# refused, exit 7, or a timeout, exit 28). On success, echoes curl's stdout.
run_curl() {
  local desc="$1"
  shift
  local out rc
  out=$("${CURL[@]}" "$@") && rc=0 || rc=$?
  if [[ "$rc" -ne 0 ]]; then
    fail "curl $desc failed (exit $rc)"
  fi
  printf '%s' "$out"
}

# 1. Unauthenticated -> redirected to the portal.
code_loc=$(run_curl "unauthenticated request" -o /dev/null -w '%{http_code} %{redirect_url}' \
  -H 'Accept: text/html' "$BASE/whoami/")
[[ "$code_loc" == 302\ *"/auth"* ]] \
  || fail "expected 302 -> /auth for unauthenticated request, got: $code_loc"
echo "ok: unauthenticated request redirects to portal"

# 1b. The portal URL we were redirected to must itself load — bare /auth
# included; a matcher gap here 404s the login flow after first factor.
portal_url=${code_loc#* }
portal=$(run_curl "portal page" -o /dev/null -w '%{http_code} %{content_type}' -H 'Accept: text/html' "$portal_url")
[[ "$portal" == 200\ text/html* ]] || fail "portal page did not load: $portal"
echo "ok: portal page loads ($portal_url)"

# 2. First-factor login (session cookie into the jar).
login=$(run_curl "first-factor login" -c "$JAR" -o /dev/null -w '%{http_code}' \
  -H 'Content-Type: application/json' \
  -d "{\"username\":\"$USER_NAME\",\"password\":\"$PASSWORD\"}" \
  "$BASE/auth/api/firstfactor")
[[ "$login" == "200" ]] || fail "login returned HTTP $login"
echo "ok: first-factor login"

# 3+4. Authenticated request WITH forged identity headers: the upstream
# must see the gateway-injected X-Auth-User/X-Auth-Groups/X-Auth-Name
# values and must NOT see the forged ones.
body=$(run_curl "authenticated whoami request" -b "$JAR" \
  -H 'X-Auth-User: mallory' -H 'X-Auth-Groups: admins' \
  -H 'X-Auth-Name: Mallory Mallet' -H 'X-Edge-Secret: forged-edge-secret' \
  -H 'X-Request-ID: forged-request-id' "$BASE/whoami/")
grep -qi "^X-Auth-User: $USER_NAME" <<<"$body" \
  || fail "upstream did not receive X-Auth-User=$USER_NAME:
$body"
grep -qi "^X-Auth-Groups: users" <<<"$body" \
  || fail "upstream did not receive X-Auth-Groups=users:
$body"
grep -qi "^X-Auth-Name: $DISPLAY_NAME" <<<"$body" \
  || fail "upstream did not receive X-Auth-Name=$DISPLAY_NAME:
$body"
grep -qi "mallory" <<<"$body" && fail "forged X-Auth-User reached the upstream:
$body"
grep -qi "^X-Auth-Groups:.*admins" <<<"$body" && fail "forged X-Auth-Groups reached the upstream:
$body"
grep -qi "Mallory Mallet" <<<"$body" && fail "forged X-Auth-Name reached the upstream:
$body"
echo "ok: X-Auth-User + X-Auth-Groups + X-Auth-Name injected; forged headers stripped"

# 4b. Edge secret and request id: the dev whoami route stands in for an app
# upstream (caddy/conf.d.dev, value set in docker/compose.override.yaml).
grep -qi "^X-Edge-Secret: smoke-test-edge-secret-not-for-production-000" <<<"$body" \
  || fail "upstream did not receive the gateway's X-Edge-Secret:
$body"
grep -qi "forged-edge-secret" <<<"$body" && fail "forged X-Edge-Secret reached the upstream:
$body"
grep -qiE "^X-Request-Id: [0-9a-f-]{36}" <<<"$body" \
  || fail "upstream did not receive a gateway-generated X-Request-ID:
$body"
grep -qi "forged-request-id" <<<"$body" && fail "forged X-Request-ID reached the upstream:
$body"
echo "ok: X-Edge-Secret + X-Request-ID set by the gateway; forged values replaced"

# The cookies the login put in the jar (Netscape format: name in field 6;
# HttpOnly ones start with "#HttpOnly_", comments with "# ") stay with the
# gateway: the request above sent them, the upstream must not see them.
jar_cookies=0
while read -r cookie; do
  jar_cookies=$((jar_cookies + 1))
  if grep -qiE "^Cookie:.*[ ;]${cookie}=" <<<"$body"; then
    fail "session cookie $cookie reached the upstream:
$body"
  fi
done < <(awk '!/^# / && NF >= 7 { print $6 }' "$JAR")
[[ "$jar_cookies" -gt 0 ]] || fail "the login put no cookie in the jar"
echo "ok: the session cookies ($jar_cookies) stay with the gateway"

# Portal reachable with the session, and actually the portal: the rendered
# page must contain the app grid and the status-probe script.
landing_body=$(run_curl "landing page request" -b "$JAR" "$BASE/")
grep -q 'id="app-grid"' <<<"$landing_body" \
  || fail "landing page is missing the app grid"
grep -q 'status-probe' <<<"$landing_body" \
  || fail "landing page is missing the status probe script"
for app in docint nextext translator ghostwriter; do
  grep -q "href=\"/$app/#help\"" <<<"$landing_body" \
    || fail "landing page does not link the $app user guide"
done
echo "ok: portal page (app grid + status probe + user guides)"

# 4e. Response headers: HSTS on every response, and on each page the gateway
# serves itself no framing, no MIME sniffing, no cross-origin referrer.
for path in / /auth-code /info/smoke /tokens.css /favicon.ico; do
  page_headers=$(run_curl "$path headers" -b "$JAR" -o /dev/null -D - "$BASE$path")
  for header in 'Strict-Transport-Security: max-age=31536000' 'X-Frame-Options: DENY' \
    'X-Content-Type-Options: nosniff' 'Referrer-Policy: same-origin' \
    "Content-Security-Policy: frame-ancestors 'none'"; do
    grep -qiF "$header" <<<"$page_headers" \
      || fail "$path response lacks '$header':
$page_headers"
  done
done
auth_headers=$(run_curl "portal login page headers" -o /dev/null -D - -H 'Accept: text/html' "$BASE/auth/")
grep -qiF 'Strict-Transport-Security: max-age=31536000' <<<"$auth_headers" \
  || fail "/auth/ response lacks HSTS:
$auth_headers"
echo "ok: response headers (HSTS everywhere; framing, sniffing, referrer on the gateway's own pages)"

# Announcement section: the dev overlay points EDGE_ANNOUNCEMENT_FILE at
# announcements/smoke.md. Its Markdown must render, its HTML comment must be
# stripped, and its template syntax must arrive as text: the file is read
# with readFile, never run as a template, or {{env ...}} in it would put
# Caddy's environment (the edge secrets) on the page.
grep -q '<strong>smoke-announcement</strong>' <<<"$landing_body" \
  || fail "portal announcement missing or not rendered as Markdown"
grep -q 'smoke-hidden-comment' <<<"$landing_body" \
  && fail "portal announcement leaked an HTML comment"
grep -qF '{{env' <<<"$landing_body" \
  || fail "portal announcement lost its literal template syntax"
grep -q 'smoke-test-edge-secret-not-for-production-000' <<<"$landing_body" \
  && fail "portal announcement evaluated template syntax (edge secret on the page)"
echo "ok: portal announcement (Markdown rendered, comment stripped, no template evaluation)"

# Information pages: info/<name>.md at /info/<name>, without a session (the
# login page links the privacy notice). The fixture info/smoke.md must render
# with its first heading as the title, lose its HTML comment, keep its
# template syntax as text, and never echo a forged identity header.
info_code=$(run_curl "unauthenticated info page" -o /dev/null -w '%{http_code}' \
  -H 'Accept: text/html' "$BASE/info/smoke")
[[ "$info_code" == "200" ]] || fail "expected 200 for unauthenticated /info/smoke, got: $info_code"
info_body=$(run_curl "info page content" -H 'Accept: text/html' \
  -H 'X-Auth-User: mallory' -H 'X-Auth-Name: Mallory Mallet' "$BASE/info/smoke")
grep -q '<title>smoke-info</title>' <<<"$info_body" \
  || fail "info page title is not the fixture's first heading"
grep -q '<strong>smoke-info-page</strong>' <<<"$info_body" \
  || fail "info page missing or not rendered as Markdown"
grep -q 'smoke-hidden-comment' <<<"$info_body" \
  && fail "info page leaked an HTML comment"
grep -qF '{{env' <<<"$info_body" \
  || fail "info page lost its literal template syntax"
grep -q 'smoke-test-edge-secret-not-for-production-000' <<<"$info_body" \
  && fail "info page evaluated template syntax (edge secret on the page)"
grep -qi 'mallory' <<<"$info_body" && fail "info page echoed a forged identity header"
# Only lowercase letters, digits and hyphens name a page: the *.example.md
# templates, other letter cases and encoded path tricks are 404, and so is
# the template itself on the landing route. Sent with the session so that a
# request falling through to the landing route also answers 404, not a
# login redirect.
for bad in /info/privacy.example /info/Smoke /info/..%2fannouncements%2fsmoke /info/ /info.html; do
  bad_code=$(run_curl "info page $bad" -b "$JAR" -o /dev/null -w '%{http_code}' "$BASE$bad")
  [[ "$bad_code" == "404" ]] || fail "expected 404 for $bad, got: $bad_code"
done
# The portal links exactly the known pages that exist on this host.
for slug in privacy ai accessibility terms help; do
  page_code=$(run_curl "info page $slug" -o /dev/null -w '%{http_code}' "$BASE/info/$slug")
  if grep -q "href=\"/info/$slug\"" <<<"$landing_body"; then
    [[ "$page_code" == "200" ]] || fail "portal footer links /info/$slug, which answers $page_code"
  else
    [[ "$page_code" == "404" ]] || fail "/info/$slug answers $page_code, but the portal footer does not link it"
  fi
done
echo "ok: information pages (public, Markdown rendered, no template evaluation, strict names, footer links)"

# Vendored design tokens: served without auth (it's just CSS, not
# sensitive), and reachable at an absolute path from under /auth-code too
# (that page's handle rewrites every /auth-code/* path to index.html, so
# this only works because the link is absolute, not relative).
tokens_code=$(run_curl "unauthenticated tokens.css request" -o /dev/null -w '%{http_code}' \
  "$BASE/tokens.css")
[[ "$tokens_code" == "200" ]] || fail "expected 200 for unauthenticated /tokens.css, got: $tokens_code"
tokens_body=$(run_curl "tokens.css content check" "$BASE/tokens.css")
grep -q -- "--color-background" <<<"$tokens_body" \
  || fail "/tokens.css did not serve the expected design tokens"
echo "ok: vendored tokens.css served unauthenticated"

# The portal's favicon set: served without auth (the login and information
# pages link it before any session exists), byte for byte the files in
# landing/. Authelia serves the same favicon.ico under /auth (server.asset_path).
for icon in favicon.svg favicon-32.png apple-touch-icon.png favicon.ico; do
  icon_head=$(run_curl "unauthenticated $icon request" -o /dev/null -w '%{http_code} %{content_type}' \
    "$BASE/$icon")
  [[ "$icon_head" == "200 image/"* ]] || fail "expected 200 image/* for unauthenticated /$icon, got: $icon_head"
  "${CURL[@]}" "$BASE/$icon" | cmp -s - "landing/$icon" || fail "/$icon is not landing/$icon"
done
"${CURL[@]}" "$BASE/auth/favicon.ico" | cmp -s - landing/favicon.ico \
  || fail "/auth/favicon.ico is not landing/favicon.ico"
grep -q '<link rel="icon" href="/favicon.svg?v=' <<<"$landing_body" || fail "the portal does not link the favicon"
grep -q '<link rel="icon" href="/favicon.svg?v=' <<<"$info_body" || fail "/info/smoke does not link the favicon"
echo "ok: favicon set served unauthenticated, and by Authelia under /auth"

# Group gates: the smoke user is in neither `admins` nor `audit`, so both
# operator-only routes refuse it, in any letter case (Caddy's path matcher
# is case-insensitive). A 502 here would mean the gate let it through.
for gated in /grafana/ /Grafana/ /audit/ /AUDIT/x; do
  gate_code=$(run_curl "group-gated $gated request" -b "$JAR" -o /dev/null -w '%{http_code}' "$BASE$gated")
  [[ "$gate_code" == "403" ]] || fail "expected 403 for a non-member at $gated, got: $gate_code"
done
echo "ok: /grafana and /audit refuse non-members in any letter case"

# Ghostwriter sits behind forward_auth like the other apps, bare prefix and
# any letter case included. Dev runs no Ghostwriter, so with the session the
# gateway answers 502 (nothing upstream) or 200 (a Ghostwriter on edge-net).
# A request that missed the route would fall into the portal's catch-all and
# return its app grid.
for gw in /ghostwriter /ghostwriter/ /Ghostwriter/x; do
  gw_unauth=$(run_curl "unauthenticated $gw request" -o /dev/null -w '%{http_code} %{redirect_url}' \
    -H 'Accept: text/html' "$BASE$gw")
  [[ "$gw_unauth" == 302\ *"/auth"* ]] \
    || fail "expected 302 -> /auth for unauthenticated $gw, got: $gw_unauth"
  gw_out=$(run_curl "authenticated $gw request" -b "$JAR" -w $'\n%{http_code}' "$BASE$gw")
  gw_code=${gw_out##*$'\n'}
  [[ "$gw_code" == "502" || "$gw_code" == "200" ]] \
    || fail "expected 502 or 200 for $gw with a session, got: $gw_code"
  grep -q 'id="app-grid"' <<<"$gw_out" \
    && fail "$gw fell into the portal's catch-all (app grid in the body)"
done
echo "ok: /ghostwriter routed behind forward_auth (bare prefix, any letter case)"

# Code-viewer page: auth-gated, and no path under it serves the raw
# notification file (the rewrite pins everything to the template page).
ac_unauth=$(run_curl "unauthenticated auth-code request" -o /dev/null -w '%{http_code}' \
  -H 'Accept: text/html' "$BASE/auth-code")
[[ "$ac_unauth" == "302" ]] || fail "expected 302 for unauthenticated /auth-code, got: $ac_unauth"
ac_body=$(run_curl "auth-code raw-file probe" -b "$JAR" "$BASE/auth-code/notify/notification.txt")
grep -q "<title>" <<<"$ac_body" \
  || fail "/auth-code/notify/notification.txt did not render the viewer page:
$ac_body"
grep -qE "<title>(Verification code|Bestätigungscode)</title>" <<<"$ac_body" \
  || fail "/auth-code/notify/notification.txt did not render the viewer's title:
$ac_body"
grep -q "^Date:" <<<"$ac_body" \
  && fail "/auth-code/notify/notification.txt leaked the raw notification dump:
$ac_body"
echo "ok: auth-code gated and raw file unreachable"

# Password self-service API cycle: guards the undocumented endpoints the
# portal form depends on. Changes to a temp password and back; on a
# mid-cycle failure the dev user may be left on $TMP_PW (echoed below).
TMP_PW="smoke-temp-password"
elev=$(run_curl "elevation start" -b "$JAR" -c "$JAR" -o /dev/null -w '%{http_code}' \
  -X POST -H 'Content-Type: application/json' -d '{}' "$BASE/auth/api/user/session/elevation")
[[ "$elev" == "200" ]] || fail "elevation start returned HTTP $elev"
otc=""
for _ in 1 2 3 4 5; do
  otc=$(run_curl "auth-code fetch" -b "$JAR" "$BASE/auth-code" \
    | sed -n 's/.*id="otc"[^>]*>\([A-Z0-9]*\)<.*/\1/p')
  [[ -n "$otc" ]] && break
  sleep 1
done
[[ -n "$otc" ]] || fail "no OTC marker surfaced on /auth-code"
redeem=$(run_curl "elevation redeem" -b "$JAR" -c "$JAR" -o /dev/null -w '%{http_code}' \
  -X PUT -H 'Content-Type: application/json' -d "{\"otc\":\"$otc\"}" \
  "$BASE/auth/api/user/session/elevation")
[[ "$redeem" == "200" ]] || fail "elevation redeem returned HTTP $redeem"
chg=$(run_curl "password change" -b "$JAR" -o /dev/null -w '%{http_code}' \
  -X POST -H 'Content-Type: application/json' \
  -d "{\"old_password\":\"$PASSWORD\",\"new_password\":\"$TMP_PW\"}" \
  "$BASE/auth/api/change-password")
[[ "$chg" == "200" ]] || fail "password change returned HTTP $chg"
JAR2="$(mktemp)"
relogin=$(run_curl "temp-password login" -c "$JAR2" -o /dev/null -w '%{http_code}' \
  -H 'Content-Type: application/json' \
  -d "{\"username\":\"$USER_NAME\",\"password\":\"$TMP_PW\"}" "$BASE/auth/api/firstfactor")
rm -f "$JAR2"
[[ "$relogin" == "200" ]] || fail "login with temp password failed (HTTP $relogin) — user may be on $TMP_PW"
chback=$(run_curl "password revert" -b "$JAR" -o /dev/null -w '%{http_code}' \
  -X POST -H 'Content-Type: application/json' \
  -d "{\"old_password\":\"$TMP_PW\",\"new_password\":\"$PASSWORD\"}" \
  "$BASE/auth/api/change-password")
[[ "$chback" == "200" ]] || fail "password revert returned HTTP $chback — user is on $TMP_PW"
echo "ok: password self-service API cycle (elevation, change, revert)"

# Sign-out is server-side, not just a cookie deletion. The portal's
# "Sign out" control is a plain link to /auth/logout, which Caddy proxies
# to Authelia; Authelia's logout page POSTs /auth/api/logout. Snapshot the
# live jar FIRST so we replay the pre-logout cookie value - replaying the
# post-logout jar would prove nothing (Authelia expires the cookie there).
cp "$JAR" "$REPLAY"

logout_page=$(run_curl "logout page" -o /dev/null -w '%{http_code} %{content_type}' \
  -b "$JAR" -H 'Accept: text/html' "$BASE/auth/logout")
[[ "$logout_page" == 200\ text/html* ]] || fail "logout page did not load: $logout_page"

logout=$(run_curl "logout API" -b "$JAR" -c "$JAR" -o /dev/null -w '%{http_code}' \
  -X POST -H 'Content-Type: application/json' -d '{}' "$BASE/auth/api/logout")
[[ "$logout" == "200" ]] || fail "logout returned HTTP $logout"

replay=$(run_curl "pre-logout cookie replay" -o /dev/null -w '%{http_code} %{redirect_url}' \
  -b "$REPLAY" -H 'Accept: text/html' "$BASE/whoami/")
[[ "$replay" == 302\ *"/auth"* ]] \
  || fail "pre-logout session cookie still accepted after logout (expected 302 -> /auth, got: $replay)"
echo "ok: logout destroys the session server-side (pre-logout cookie rejected)"

# 6. Audit trail: auth-audit polls Authelia's authentication log every few
# seconds, so give it time to export the first-factor login of step 2.
if [[ "${EDGE_SMOKE_AUDIT:-1}" != "0" ]]; then
  COMPOSE=(docker compose --env-file .env -f docker/compose.yaml)
  # Events are canonical JSON (sorted keys, no spaces), so fixed strings match.
  actor="\"actor\":{\"user\":\"$USER_NAME\",\"via\":\"edge\"}"
  login='"operation":"login.1fa","outcome":"ok"'
  audit_log=""
  exported=""
  for _ in $(seq 1 30); do
    audit_log=$("${COMPOSE[@]}" logs --no-log-prefix auth-audit 2>/dev/null || true)
    if awk -v actor="$actor" -v login="$login" \
      'index($0, "\"stream\":\"audit\"") && index($0, actor) && index($0, login) { found = 1 } END { exit !found }' \
      <<<"$audit_log"; then
      exported=1
      break
    fi
    sleep 1
  done
  [[ -n "$exported" ]] || fail "auth-audit did not export the first-factor login as an auth event"
  verdict=$("${COMPOSE[@]}" exec -T auth-audit python /app/edge_audit.py verify <<<"$audit_log") \
    || fail "auth-audit's audit chains do not verify: $verdict"
  echo "ok: logins exported as auth events; $verdict"

  # 7. auth-retention: the live database, written by the pinned Authelia,
  # passes its schema guard, every stored time parses (the dry run plans
  # every table), and its own audit chain verifies.
  "${COMPOSE[@]}" exec -T auth-retention python /app/auth_retention.py schema >/dev/null \
    || fail "auth-retention does not accept the live database's schema"
  "${COMPOSE[@]}" exec -T auth-retention python /app/auth_retention.py dry-run >/dev/null \
    || fail "auth-retention cannot plan every table of the live database (dry run)"
  retention_log=$("${COMPOSE[@]}" logs --no-log-prefix auth-retention 2>/dev/null || true)
  retention_verdict=$("${COMPOSE[@]}" exec -T auth-retention python /app/auth_retention.py verify <<<"$retention_log") \
    || fail "auth-retention's audit chains do not verify: $retention_verdict"
  echo "ok: auth-retention accepts the live schema; $retention_verdict"
fi

echo "SMOKE PASS"
