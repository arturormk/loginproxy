# LoginProxy

[![CI](https://github.com/arturormk/loginproxy/actions/workflows/ci.yml/badge.svg)](https://github.com/arturormk/loginproxy/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Authentication and session management as an independent infrastructure
service. Applications run behind LoginProxy and receive a verified user UUID
and session UUID in trusted HTTP headers. They never see usernames, passwords
or session credentials.

New to authentication? Start with [docs/TUTORIAL.md](docs/TUTORIAL.md),
a plain-language introduction to every concept LoginProxy uses, and
[docs/HOWTO-USERS.md](docs/HOWTO-USERS.md) for managing accounts and
setting up passkeys and SSH key logins. Coding
agents building an application behind LoginProxy should read
[docs/TUTORIAL-FOR-AGENTS.md](docs/TUTORIAL-FOR-AGENTS.md).

See [docs/BLUEPRINT.md](docs/BLUEPRINT.md) for the architecture,
[docs/PROTOCOL.md](docs/PROTOCOL.md) for what applications receive and must
do, [docs/INTEGRATION.md](docs/INTEGRATION.md) for adapting an application,
[docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) for installing it,
[docs/OPERATIONS.md](docs/OPERATIONS.md) for running it,
[docs/SECURITY.md](docs/SECURITY.md) for its security model and review,
[docs/TESTING.md](docs/TESTING.md) and [docs/PERFORMANCE.md](docs/PERFORMANCE.md)
for how it is tested and measured, and [docs/adr/](docs/adr/) for the
decisions made during implementation.

> **Status: Milestone 8 (version 1.0 readiness).**
> The following work:
>
> - routing, trusted ingress, header sanitisation and streaming proxying
> - realms, accounts and Argon2id password hashing
> - login, logout, logout everywhere and self-service password change
> - shared-session single sign-on, and LoginProxy-enforced required
>   authentication
> - CSRF protection and rate limiting on authentication endpoints
> - opaque access tokens for scripts, agents and service accounts, and
>   key login: machines sign a challenge with an SSH key for a
>   short-lived token
> - invitation-based registration, with atomic invitation consumption
> - multi-factor authentication per realm: a password and a code from an
>   authenticator app such as Microsoft Authenticator, or a code alone;
>   self-service enrollment by QR code, recovery codes, enrollment
>   invitations and a persistent lockout
> - passkeys: as the second step, or alone for passwordless sign-in, with
>   a browser helper script served by LoginProxy and self-service
>   management
> - an application API through which applications create and manage
>   their own invitations, using capabilities and application keys
> - per-application session variables, forwarded in a header and changed
>   by response patches; session status and variables through the
>   application API
> - administration through `loginproxyctl`
> - cross-origin protection for every session-authenticated write and
>   WebSocket
> - integration and deployment guides, with an end-to-end check in
>   `examples/deployment/check.sh`
> - an audit log of security events, Prometheus metrics, health and
>   readiness checks, and systemd notify and watchdog support
> - verified online backups, documented restoration and migrations
> - refusal of unsafe file permissions and warnings for risky settings
> - a security review, fuzz tests and performance measurements
>
> Open registration and anonymous sessions are not supported. LoginProxy
> has had no independent security audit.
>
> There are no releases yet: build from `main`, and expect configuration
> and protocol details to change before 1.0.

## Layout

| Path | Contents |
|---|---|
| `cmd/loginproxy` | the server |
| `cmd/loginproxyctl` | administration CLI |
| `internal/admin` | administrative API (Unix socket) and its client |
| `internal/appapi` | application API (Unix socket, application keys, capabilities) |
| `internal/audit` | audit records and the audit log file |
| `internal/authreq` | strict parsing of authentication request bodies |
| `internal/backup` | backup sets: creation, manifest, listing, pruning, verification |
| `internal/config` | strict YAML loading and validation |
| `internal/ids` | UUID generation and validation |
| `internal/jsonapi` | strict JSON handling shared by the local APIs |
| `internal/metrics` | Prometheus text metrics, health and readiness endpoints |
| `internal/password` | Argon2id hashing, normalisation, password policy |
| `internal/protocol` | reserved header namespace and protocol header names |
| `internal/proxy` | ingress checks, routing, sanitisation, sessions, authentication operations, proxying |
| `internal/ratelimit` | in-memory failed-attempt limiter |
| `internal/realm` | realm databases, accounts, authentication, invitations, registration |
| `internal/sdnotify` | systemd readiness and watchdog notifications |
| `internal/secret` | generation and hashing of bearer secrets |
| `internal/session` | session database, access tokens, application keys, expiry, revocation |
| `internal/sqlitedb` | shared SQLite opening, file safety, migrations, backup and inspection |
| `internal/unixsock` | private Unix socket listeners, peer credentials |
| `examples/refapp` | reference downstream application (development only) |
| `examples/deployment` | one application behind LoginProxy: configuration, systemd and an end-to-end check |
| `deploy/nginx` | example NGINX configuration |
| `deploy/systemd` | hardened systemd unit |
| `deploy/logrotate` | rotation of the audit log file |
| `loginproxy.example.yaml` | annotated configuration |

## Build and test

```sh
git clone https://github.com/arturormk/loginproxy.git && cd loginproxy
make check   # gofmt, go vet, go test (Go 1.27+)
make race    # tests with the race detector
make build   # bin/loginproxy, bin/loginproxyctl, bin/refapp
make e2e     # the end-to-end check with the built binaries
make fuzz    # each fuzzer for FUZZTIME (default 30s)
make bench   # the benchmarks of docs/PERFORMANCE.md
```

## Try it

[`loginproxy.example.yaml`](loginproxy.example.yaml) describes a real
server: its sockets and databases are under `/run/loginproxy` and
`/var/lib/loginproxy`, and LoginProxy refuses to run as root. To try it as
an ordinary user, write a small configuration in a directory of your own.
Paths in the configuration must be absolute, so the heredoc fills them in:

```sh
B=$PWD/bin
D=$(mktemp -d) && cd "$D"
cat > demo.yaml <<EOF
server: {listen: "127.0.0.1:9000", trusted_ingress: ["127.0.0.1"]}
administration: {socket: "$D/admin.sock"}
realms: {internal: {database: "$D/internal.sqlite"}}
sessions: {database: "$D/sessions.sqlite"}
session_scopes:
  main: {realm: internal, cookie: {secure: false}}   # plain HTTP: development only
applications:
  demo:
    session_scope: main
    authentication: optional
    access_tokens: true
    endpoints: {login: "POST /login", logout: "POST /logout"}
routes:
  demo: {application: demo, upstream: "http://127.0.0.1:8081"}
EOF
$B/loginproxy -check -config demo.yaml
$B/refapp -listen 127.0.0.1:8081 -name demo &
$B/loginproxy -config demo.yaml &
sleep 1

# NGINX would normally set the route header; here curl stands in for it.
curl -H 'X-Gateway-Route: demo' -H 'X-Auth-User-Id: forged' localhost:9000/whoami
curl -i -H 'X-Gateway-Route: demo' localhost:9000/leak
```

The forged identity never reaches the application, and the reserved headers
that `/leak` sets never reach the client.

`cookie: {secure: false}` lets the session cookie work over plain HTTP;
without it, browsers and curl keep the `__Host-` cookie only for HTTPS, and
`loginproxy -check` warns about it. Create an account and log in:

```sh
export LOGINPROXY_ADMIN_SOCKET=$D/admin.sock
$B/loginproxyctl user create --realm internal arturo   # prompts twice for a password
curl -c jar -H 'X-Gateway-Route: demo' \
     --data 'username=arturo&password=...' localhost:9000/login
curl -b jar -H 'X-Gateway-Route: demo' localhost:9000/whoami
```

In a browser, the reference app serves sign-in, account and sign-out pages
at `/login` and `/account`.

Accounts are managed through the administrative socket configured in
`administration.socket`:

```sh
export LOGINPROXY_ADMIN_SOCKET=/run/loginproxy/admin.sock
loginproxyctl realm list
loginproxyctl user create --realm internal arturo        # prompts twice for a password
loginproxyctl user list --realm internal
loginproxyctl user passwd --realm internal arturo
loginproxyctl user disable --realm internal arturo
loginproxyctl user rename --realm internal arturo arturo.r
loginproxyctl user delete --realm internal arturo.r

loginproxyctl session list --realm internal arturo      # active sessions
loginproxyctl session revoke SESSION-UUID
loginproxyctl session revoke-all --realm internal arturo
```

Disabling or deleting an account ends all of its sessions and access tokens
immediately; resetting its password ends its sessions.

Programmatic clients use access tokens, in applications configured with
`access_tokens: true`:

```sh
loginproxyctl user create --realm internal --service backup-agent
TOKEN=$(loginproxyctl token create --realm internal --scope main \
        --name nightly --expires 90d backup-agent)
curl -H "Authorization: Bearer $TOKEN" -H 'X-Gateway-Route: demo' localhost:9000/whoami
loginproxyctl token list --realm internal backup-agent
loginproxyctl token revoke TOKEN-UUID
```

Machines can sign in with an SSH key instead, at an application's
`key_login` endpoint, and receive a token that expires in an hour. The
protocol and a shell client are in docs/PROTOCOL.md under "Key login for
machines":

```sh
loginproxyctl key add --realm internal backup-agent /etc/backup/id_ed25519.pub
loginproxyctl key list --realm internal backup-agent
```

Self-service registration needs a realm with `registration: invitation`
and an application with a `register` endpoint (the `community` realm and
`forum` application in the example configuration):

```sh
TOKEN=$(loginproxyctl invitation create --realm community --app forum --uses 1 --expires 7d)
# hand the invitee https://forum.example/register#$TOKEN
loginproxyctl invitation list --realm community
```

Applications granted capabilities can do the same themselves through the
application API, with a key an administrator issues:

```sh
loginproxyctl app key create forum --name production    # prints the key once
```

Run `loginproxyctl help` for every command. Passwords can also be piped in
with `--password-stdin`; they are never accepted as command-line arguments.

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md). Report security problems privately
as described in [SECURITY.md](SECURITY.md), not in a public issue.

## Licence

[MIT](LICENSE).
