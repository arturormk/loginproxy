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
# plain HTTP, plus a second application to limit a token to, and two
# applications in realms with multi-factor authentication (ADR 0020).
"$BIN/loginproxyctl" mfa keygen "$D/mfa.key" 2>/dev/null
cat > "$D/lp.yaml" <<EOF
server: {listen: "unix:$D/run/proxy.sock"}
administration: {socket: "$D/run/admin.sock"}
metrics: {listen: "unix:$D/run/metrics.sock"}
audit: {file: "$D/audit.log"}
mfa: {key_file: "$D/mfa.key"}
realms:
  team: {database: "$D/team.sqlite"}
  vault: {database: "$D/vault.sqlite", authentication: password+totp, totp: {issuer: "Check"}}
  kiosk: {database: "$D/kiosk.sqlite", authentication: totp}
sessions: {database: "$D/sessions.sqlite"}
session_scopes:
  notes: {realm: team, cookie: {secure: false}}
  vault: {realm: vault, cookie: {secure: false}}
  kiosk: {realm: kiosk, cookie: {secure: false}}
applications:
  notes:
    session_scope: notes
    authentication: required
    login_redirect: "/login"
    access_tokens: true
    endpoints: {login: "POST /login", logout: "POST /logout", key_login: "POST /.auth/key"}
  other: {session_scope: notes, access_tokens: true}
  vault:
    session_scope: vault
    endpoints: {login: "POST /login", logout: "POST /logout", mfa_setup: "GET /mfa/setup"}
  kiosk:
    session_scope: kiosk
    endpoints: {login: "POST /login", mfa_setup: "GET /mfa/setup"}
routes:
  notes: {application: notes, upstream: "unix:$D/run/notes.sock"}
  other: {application: other, upstream: "unix:$D/run/notes.sock"}
  vault: {application: vault, upstream: "unix:$D/run/vault.sock"}
  kiosk: {application: kiosk, upstream: "unix:$D/run/kiosk.sock"}
EOF

"$BIN/loginproxy" -config "$D/lp.yaml" >"$D/lp.log" 2>&1 & pids+=($!)
"$BIN/refapp" -listen "unix:$D/run/notes.sock" -name notes >"$D/app.log" 2>&1 & pids+=($!)
"$BIN/refapp" -listen "unix:$D/run/vault.sock" -name vault -auth password+totp >>"$D/app.log" 2>&1 & pids+=($!)
"$BIN/refapp" -listen "unix:$D/run/kiosk.sock" -name kiosk -auth totp >>"$D/app.log" 2>&1 & pids+=($!)
for _ in $(seq 100); do
    [ -S "$D/run/proxy.sock" ] && [ -S "$D/run/admin.sock" ] && [ -S "$D/run/notes.sock" ] &&
        [ -S "$D/run/vault.sock" ] && [ -S "$D/run/kiosk.sock" ] && [ -S "$D/run/metrics.sock" ] && break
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

# A machine with an SSH key (ADR 0021), signing in as the shell client in
# the ADR does: get a challenge, sign it with ssh-keygen, exchange it.
ssh-keygen -q -t ed25519 -N '' -C agent@check -f "$D/agent_key"
ctl key add --realm team agent "$D/agent_key.pub" >/dev/null
expect 200 "$(req /.auth/key)" "key login challenge"
CH=$(field challenge)
printf %s "$CH" | ssh-keygen -Y sign -n loginproxy -f "$D/agent_key" -q > "$D/sig"
expect 200 "$(req /.auth/key --data-urlencode "challenge=$CH" --data-urlencode "signature@$D/sig")" \
    "signed challenge exchanged for an access token"
KTOKEN=$(field access_token)
expect 200 "$(req /whoami -H "Authorization: Bearer $KTOKEN")" "key-obtained token reaches the application"
expect "$AGENT" "$(field user_id)" "  ...as the agent's UUID"
expect key "$(field methods)" "  ...authenticated by key"
expect 400 "$(req /.auth/key --data-urlencode "challenge=$CH" --data-urlencode "signature@$D/sig")" \
    "a challenge cannot be used twice"
ctl key remove --realm team agent "$(ssh-keygen -lf "$D/agent_key.pub" | awk '{print $2}')" >/dev/null
expect 401 "$(req /whoami -H "Authorization: Bearer $KTOKEN")" "removing the key revokes its token"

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
holds "key login audited" audit_has '"event":"auth.key_login","outcome":"success"'
holds "no passwords or tokens in the audit log" bash -c \
    "! grep -qE 'correct-horse|lpt1_|lps1_|alice' '$D/audit.log'"
expect 1 "$(metric 'loginproxy_http_rejected_total{reason="cross_origin"}')" "cross-site write counted"
# Multi-factor authentication (ADR 0020), as a browser does it. totp
# computes codes like an authenticator app, with openssl.
totp() { # totp BASE32SECRET [STEP_OFFSET]
    local b32 hex counter mac off
    b32=$(printf '%s' "$1" | tr -d ' \n' | tr a-z A-Z)
    while [ $(( ${#b32} % 8 )) -ne 0 ]; do b32="$b32="; done
    hex=$(printf '%s' "$b32" | base32 -d | xxd -p | tr -d '\n')
    counter=$(( $(date +%s) / 30 + ${2:-0} ))
    mac=$(printf '%016x' "$counter" | xxd -r -p | openssl dgst -sha1 -mac HMAC -macopt "hexkey:$hex" | awk '{print $NF}')
    off=$(( 16#${mac:39:1} * 2 ))
    printf '%06d\n' $(( (16#${mac:$off:8} & 0x7fffffff) % 1000000 ))
}
O='Origin: http://notes.test'
echo 'correct-horse-battery' | ctl user create --realm vault bob --password-stdin >/dev/null
export ROUTE=vault
expect 200 "$(req /login -c "$D/vj" -b "$D/vj" -H "$O" --data-urlencode username=bob \
    --data-urlencode password=correct-horse-battery)" "password+totp: the password leads to enrollment"
holds "  ...with the QR code page and no session" bash -c \
    "grep -q 'src=\"/mfa/setup\"' '$D/out' && ! grep -q 'lp-vault[^-]' '$D/hdr'"
expect 200 "$(req /mfa/setup -b "$D/vj")" "  ...the QR code, answered by LoginProxy"
holds "  ...as an SVG that can run nothing" bash -c \
    "grep -qi '^content-type: image/svg+xml' '$D/hdr' && grep -qi \"^content-security-policy: default-src 'none'.*sandbox\" '$D/hdr'"
req '/mfa/setup?format=text' -b "$D/vj" >/dev/null
SECRET=$(cat "$D/out")
expect 200 "$(req /login -c "$D/vj" -b "$D/vj" -H "$O" --data-urlencode otp="$(totp "$SECRET")" \
    --data step=enroll)" "  ...the first code confirms it"
holds "  ...and the recovery codes are offered" grep -q 'format=recovery-codes' "$D/out"
expect 200 "$(req '/mfa/setup?format=recovery-codes' -b "$D/vj")" "  ...shown once"
expect 10 "$(grep -cE '^[0-9A-Z]{5}-[0-9A-Z]{5}$' "$D/out")" "  ...ten of them"
expect 404 "$(req '/mfa/setup?format=recovery-codes' -b "$D/vj")" "  ...and never again"
req /whoami -b "$D/vj" >/dev/null
holds "  ...signed in with password and code" grep -q '"methods": "pwd,otp"' "$D/out"
expect 200 "$(req /login -c "$D/vj2" -b "$D/vj2" -H "$O" --data-urlencode username=bob \
    --data-urlencode password=correct-horse-battery)" "password+totp: next login asks for a code"
holds "  ...on the code page" grep -q 'Enter your code' "$D/out"
CODE=$(totp "$SECRET" 1)
expect 303 "$(req /login -c "$D/vj2" -b "$D/vj2" -H "$O" --data-urlencode otp="$CODE" --data step=code \
    --data next=/whoami)" "  ...and the code signs in"
req /login -c "$D/vj3" -b "$D/vj3" -H "$O" --data-urlencode username=bob \
    --data-urlencode password=correct-horse-battery >/dev/null
expect 401 "$(req /login -c "$D/vj3" -b "$D/vj3" -H "$O" --data-urlencode otp="$CODE" --data step=code)" \
    "  ...but not twice"

ctl user create --realm kiosk carol --no-password >/dev/null
INV=$(ctl user mfa invite --realm kiosk carol 2>/dev/null)
export ROUTE=kiosk
expect 200 "$(req /login -c "$D/kj" -b "$D/kj" -H "$O" --data-urlencode username=carol \
    --data-urlencode invitation="$INV")" "code-only: an enrollment invitation leads to enrollment"
req '/mfa/setup?format=uri' -b "$D/kj" >/dev/null
holds "  ...with an otpauth URI for the app" grep -q '^otpauth://totp/' "$D/out"
KSECRET=$(sed -n 's/.*[?&]secret=\([A-Z2-7]*\).*/\1/p' "$D/out")
expect 200 "$(req /login -c "$D/kj" -b "$D/kj" -H "$O" --data-urlencode otp="$(totp "$KSECRET")" \
    --data step=enroll)" "  ...confirmed by the first code"
expect 303 "$(req /login -c "$D/kj2" -b "$D/kj2" -H "$O" --data-urlencode username=carol \
    --data-urlencode otp="$(totp "$KSECRET" 1)" --data next=/whoami)" "code-only: username and code sign in"
req /whoami -b "$D/kj2" >/dev/null
expect otp "$(field methods)" "  ...by code alone"
unset ROUTE
holds "enrollments audited" audit_has '"event":"auth.mfa_enrolled"'
holds "no secrets, codes or invitations in the logs" bash -c \
    "! grep -qF -e '$SECRET' -e '$KSECRET' -e '$INV' -e '$CODE' '$D/audit.log' '$D/lp.log'"

# Passkeys in a real browser (ADR 0022): a second LoginProxy over TCP on
# localhost, which browsers treat as a secure origin, in front of the
# reference app with passkeys; headless Chrome with a virtual
# authenticator plays the user. Skipped without Node 22+ and Chrome.
CHROME=${CHROME:-$(command -v google-chrome || command -v chromium || command -v chromium-browser || true)}
if [ -n "$CHROME" ] && command -v node >/dev/null && node -e 'process.exit(typeof WebSocket === "function" ? 0 : 1)'; then
    PORT=$(node -e 'const s = require("net").createServer().listen(0, "127.0.0.1", () => { console.log(s.address().port); s.close(); })')
    cat > "$D/pk.yaml" <<EOF
server: {listen: "127.0.0.1:$PORT", trusted_ingress: ["127.0.0.1"]}
administration: {socket: "$D/run/admin-pk.sock"}
audit: {file: "$D/audit-pk.log"}
mfa: {key_file: "$D/mfa.key"}
realms:
  keys: {database: "$D/keys.sqlite", authentication: password+totp, totp: {issuer: "Check"},
         passkeys: {enabled: true, passwordless: true}}
sessions: {database: "$D/sessions-pk.sqlite"}
session_scopes:
  keys: {realm: keys, cookie: {secure: false}, passkeys: {rp_id: localhost, origins: ["http://localhost:$PORT"]}}
applications:
  keys:
    session_scope: keys
    endpoints: {login: "POST /login", logout: "POST /logout", password: "POST /password",
                mfa_setup: "GET /mfa/setup", passkey: "POST /.auth/passkey"}
routes:
  keys: {application: keys, upstream: "unix:$D/run/keys.sock"}
EOF
    "$BIN/loginproxy" -config "$D/pk.yaml" >"$D/lp-pk.log" 2>&1 & pids+=($!)
    "$BIN/refapp" -listen "unix:$D/run/keys.sock" -name keys -auth password+totp -passkey /.auth/passkey \
        -passwordless >>"$D/app.log" 2>&1 & pids+=($!)
    for _ in $(seq 100); do [ -S "$D/run/admin-pk.sock" ] && [ -S "$D/run/keys.sock" ] && break; sleep 0.1; done
    echo 'correct-horse-battery' | LOGINPROXY_ADMIN_SOCKET=$D/run/admin-pk.sock \
        "$BIN/loginproxyctl" user create --realm keys dana --password-stdin >/dev/null
    if ! node "$(dirname "$0")/passkeys.mjs" "http://localhost:$PORT" keys dana correct-horse-battery "$CHROME"; then
        fail=1; echo "--- loginproxy (passkeys) log"; tail -20 "$D/lp-pk.log"
    fi
    holds "passkey enrollment and logins audited" bash -c \
        "grep -q 'auth.mfa_enrolled.*passkey' '$D/audit-pk.log' && grep -q 'methods.\{1,4\}pop' '$D/audit-pk.log'"
else
    echo "skip  passkeys in a browser: needs Node 22+ and Chrome (set CHROME)"
fi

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
