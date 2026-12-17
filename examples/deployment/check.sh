#!/usr/bin/env bash
# End-to-end check of an application behind LoginProxy (Milestones 7, 8).
#
#     make build
#     examples/deployment/check.sh
#
# Starts LoginProxy and the reference app (standing in for an application
# with its own sign-in page) on Unix sockets in a temporary directory, then
# plays the parts of NGINX, a browser and an agent. curl stands in for NGINX
# by setting X-Gateway-Route, Host and X-Request-Id. Then checks the
# operator's view: the audit log, metrics, health, backups and log
# rotation. Exits non-zero if any check fails; stops everything it started.
set -euo pipefail

BIN=$(cd "$(dirname "$0")/../../bin" && pwd)
for b in loginproxy loginproxyctl refapp; do
    [ -x "$BIN/$b" ] || { echo "$BIN/$b missing: run make build" >&2; exit 2; }
done

D=$(mktemp -d)
pids=()
cleanup() { kill "${pids[@]}" 2>/dev/null || true; wait 2>/dev/null || true; rm -rf "$D"; }
trap cleanup EXIT
mkdir "$D/run"

# As examples/deployment/loginproxy.yaml, in the temporary directory, over
# plain HTTP, plus a second application to limit a token to.
cat > "$D/lp.yaml" <<EOF
server: {listen: "unix:$D/run/proxy.sock"}
administration: {socket: "$D/run/admin.sock"}
metrics: {listen: "unix:$D/run/metrics.sock"}
audit: {file: "$D/audit.log"}
realms: {team: {database: "$D/team.sqlite"}}
sessions: {database: "$D/sessions.sqlite"}
session_scopes:
  notes: {realm: team, cookie: {secure: false}}
applications:
  notes:
    session_scope: notes
    authentication: required
    login_redirect: "/login"
    access_tokens: true
    endpoints: {login: "POST /login", logout: "POST /logout"}
  other: {session_scope: notes, access_tokens: true}
routes:
  notes: {application: notes, upstream: "unix:$D/run/notes.sock"}
  other: {application: other, upstream: "unix:$D/run/notes.sock"}
EOF

"$BIN/loginproxy" -config "$D/lp.yaml" >"$D/lp.log" 2>&1 & pids+=($!)
"$BIN/refapp" -listen "unix:$D/run/notes.sock" -name notes >"$D/app.log" 2>&1 & pids+=($!)
for _ in $(seq 100); do
    [ -S "$D/run/proxy.sock" ] && [ -S "$D/run/admin.sock" ] && [ -S "$D/run/notes.sock" ] &&
        [ -S "$D/run/metrics.sock" ] && break
    sleep 0.1
done
if ! [ -S "$D/run/notes.sock" ] || ! [ -S "$D/run/admin.sock" ]; then echo "services did not start"; cat "$D"/*.log; exit 1; fi

export LOGINPROXY_ADMIN_SOCKET=$D/run/admin.sock
ctl() { "$BIN/loginproxyctl" "$@"; }
echo 'correct-horse-battery' | ctl user create --realm team alice --password-stdin >/dev/null
ctl user create --realm team --service agent >/dev/null
TOKEN=$(ctl token create --realm team --scope notes --app notes --name check agent 2>/dev/null)
OTHER=$(ctl token create --realm team --scope notes --app other --name elsewhere agent 2>/dev/null)
ALICE=$(ctl user show --json --realm team alice | sed -n 's/.*"id": *"\([^"]*\)".*/\1/p')
AGENT=$(ctl user show --json --realm team agent | sed -n 's/.*"id": *"\([^"]*\)".*/\1/p')

req() { # req PATH [curl options]: one request through "NGINX" to the notes route
    local path=$1; shift
    curl -s -o "$D/out" -D "$D/hdr" -w '%{http_code}' --unix-socket "$D/run/proxy.sock" \
        -H "X-Gateway-Route: ${ROUTE:-notes}" -H 'Host: notes.test' -H 'X-Forwarded-Proto: http' \
        -H "X-Request-Id: ${RID:-check-$RANDOM}" \
        "$@" "http://notes.test$path"
}
fail=0
expect() { # expect WANT GOT DESCRIPTION
    if [ "$1" = "$2" ]; then printf 'ok    %s\n' "$3"
    else printf 'FAIL  %s: want %s, got %s\n' "$3" "$1" "$2"; fail=1; fi
}
holds() { # holds DESCRIPTION COMMAND...
    local d=$1; shift
    if "$@"; then expect yes yes "$d"; else expect yes no "$d"; fi
}
field() { sed -n "s/.*\"$1\": *\"\{0,1\}\([^\",}]*\).*/\1/p" "$D/out"; }
SAME='Sec-Fetch-Site: same-origin'

# A browser without a session is sent to the sign-in page.
expect 302 "$(req /protected -H 'Accept: text/html')" "anonymous page view redirects to sign-in"
expect "/login?next=%2Fprotected" "$(sed -n 's/^Location: *//Ip' "$D/hdr" | tr -d '\r')" \
    "  ...with the page to return to"
expect 200 "$(req '/login?next=%2Fprotected')" "the sign-in page itself is open"
expect 401 "$(req /upload -H "$SAME" --data x)" "anonymous write refused"

# Signing in gives a host-only session the application sees as a UUID.
expect 303 "$(RID=check-login-1 req /login -c "$D/jar" -H 'Origin: http://notes.test' \
    --data-urlencode username=alice --data-urlencode password=correct-horse-battery \
    --data-urlencode next=/protected)" "sign in"
expect 200 "$(req /whoami -b "$D/jar")" "session reaches the application"
expect "$ALICE" "$(field user_id)" "  ...as alice's UUID"
expect session "$(field credential)" "  ...by session"
holds "  ...never as the username" bash -c "! grep -q alice '$D/out'"
expect 200 "$(req /upload -b "$D/jar" -H "$SAME" --data x)" "same-origin write with a session"
expect 403 "$(req /upload -b "$D/jar" -H 'Sec-Fetch-Site: cross-site' --data x)" \
    "cross-site write with a session refused (ADR 0014)"

# Identity cannot be forged.
expect 302 "$(req /whoami -H "X-Auth-User-Id: $ALICE" -H 'X-Auth-Credential: session' \
    -H 'X-Auth-Session-Id: 00000000-0000-4000-8000-000000000000' -H 'X-Auth-User-Kind: person')" \
    "forged identity headers ignored (treated as anonymous)"

# An agent with an access token: identity, large upload and download, ranges, streaming.
expect 200 "$(req /whoami -H "Authorization: Bearer $TOKEN")" "agent's token reaches the application"
expect "$AGENT" "$(field user_id)" "  ...as the agent's UUID"
expect service "$(field user_kind)" "  ...of kind service"
head -c $((40 * 1024 * 1024)) /dev/urandom > "$D/big.bin"
expect 200 "$(req /upload -H "Authorization: Bearer $TOKEN" -T "$D/big.bin")" "agent uploads 40 MiB"
expect "$(sha256sum < "$D/big.bin" | cut -d' ' -f1)" "$(field sha256)" "  ...byte for byte"
expect 200 "$(req "/download?size=$((40 * 1024 * 1024))" -H "Authorization: Bearer $TOKEN")" \
    "agent downloads 40 MiB"
expect $((40 * 1024 * 1024)) "$(stat -c %s "$D/out")" "  ...all of it"
expect 206 "$(req "/download?size=$((40 * 1024 * 1024))" -b "$D/jar" -H 'Range: bytes=1000-1003')" \
    "range read with a session"
# The reference app serves byte n as n mod 251: 1000 mod 251 = 247 = 0xf7.
expect "f7f8f9fa" "$(od -An -tx1 "$D/out" | tr -d ' \n')" "  ...the right bytes"
expect 200 "$(req '/events?n=3' -b "$D/jar")" "server-sent events with a session"
expect 3 "$(grep -c '^data:' "$D/out")" "  ...every event"
expect 403 "$(req /whoami -H "Authorization: Bearer $OTHER")" \
    "token limited to another application refused"

# Signing out ends the session.
expect 303 "$(req /logout -b "$D/jar" -H 'Origin: http://notes.test' -X POST)" "sign out"
expect 401 "$(req /upload -b "$D/jar" -H "$SAME" --data x)" "ended session refused"

# The operator's view (Milestone 8).
metric() { curl -s --unix-socket "$D/run/metrics.sock" http://metrics/metrics | grep -F "$1" | awk '{print $NF}'; }
audit_has() { grep -q "$1" "$D/audit.log"; }
expect 200 "$(curl -s -o /dev/null -w '%{http_code}' --unix-socket "$D/run/metrics.sock" http://metrics/ready)" \
    "readiness check passes"
expect 1 "$(metric 'loginproxy_audit_events_total{event="auth.login",outcome="success"}')" "sign-in counted"
expect 2 "$(metric 'loginproxy_accounts{realm="team",status="active"}')" "accounts by realm (alice and the agent)"
holds "sign-in audited with the NGINX request ID" bash -c \
    "grep '\"event\":\"auth.login\"' '$D/audit.log' | grep -q '\"request_id\":\"check-login-1\"'"
holds "cross-site write audited" audit_has '"event":"request.cross_origin"'
holds "token limited to another application audited" audit_has '"reason":"wrong_scope"'
holds "no passwords or tokens in the audit log" bash -c \
    "! grep -qE 'correct-horse|lpt1_|lps1_|alice' '$D/audit.log'"
expect 1 "$(metric 'loginproxy_http_rejected_total{reason="cross_origin"}')" "cross-site write counted"
B=$(ctl backup create --keep 3)
holds "backup made" test -f "$B/manifest.json"
holds "  ...and verifies" bash -c "$BIN/loginproxyctl backup verify $B >/dev/null"
mv "$D/audit.log" "$D/audit.log.1"
kill -HUP "${pids[0]}"
for _ in $(seq 50); do [ -f "$D/audit.log" ] && break; sleep 0.1; done
req /whoami -H "Authorization: Bearer $OTHER" >/dev/null
holds "audit log reopened after rotation (SIGHUP)" audit_has '"event":"token.rejected"'

if [ $fail -ne 0 ]; then
    echo "--- loginproxy log"; tail -20 "$D/lp.log"
    exit 1
fi
echo "all checks passed"
