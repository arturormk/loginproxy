# LoginProxy

Authentication and session management as an independent infrastructure
service. Applications run behind LoginProxy and receive a verified user UUID
and session UUID in trusted HTTP headers. They never see usernames, passwords
or session credentials.

See [docs/BLUEPRINT.md](docs/BLUEPRINT.md) for the architecture,
[docs/PROTOCOL.md](docs/PROTOCOL.md) for what applications receive and must
do, [docs/INTEGRATION.md](docs/INTEGRATION.md) for adapting an application,
[docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) for installing and running it, and
[docs/adr/](docs/adr/) for the decisions made during implementation.

> **Status: Milestone 7 (real-world integration).**
> The following work:
>
> - routing, trusted ingress, header sanitisation and streaming proxying
> - realms, accounts and Argon2id password hashing
> - login, logout, logout everywhere and self-service password change
> - shared-session single sign-on, and LoginProxy-enforced required
>   authentication
> - CSRF protection and rate limiting on authentication endpoints
> - opaque access tokens for scripts, agents and service accounts
> - invitation-based registration, with atomic invitation consumption
> - an application API through which applications create and manage
>   their own invitations, using capabilities and application keys
> - per-application session variables, forwarded in a header and changed
>   by response patches; session status and variables through the
>   application API
> - administration through `loginproxyctl`
> - cross-origin protection for every session-authenticated write
> - integration and deployment guides, with an end-to-end check in
>   `examples/deployment/check.sh`
>
> Open registration and anonymous sessions are not supported. Not for
> production use.

## Layout

| Path | Contents |
|---|---|
| `cmd/loginproxy` | the server |
| `cmd/loginproxyctl` | administration CLI |
| `internal/admin` | administrative API (Unix socket) and its client |
| `internal/appapi` | application API (Unix socket, application keys, capabilities) |
| `internal/authreq` | strict parsing of authentication request bodies |
| `internal/config` | strict YAML loading and validation |
| `internal/ids` | UUID generation and validation |
| `internal/jsonapi` | strict JSON handling shared by the local APIs |
| `internal/password` | Argon2id hashing, normalisation, password policy |
| `internal/protocol` | reserved header namespace and protocol header names |
| `internal/proxy` | ingress checks, routing, sanitisation, sessions, authentication operations, proxying |
| `internal/ratelimit` | in-memory failed-attempt limiter |
| `internal/realm` | realm databases, accounts, authentication, invitations, registration |
| `internal/secret` | generation and hashing of bearer secrets |
| `internal/session` | session database, access tokens, application keys, expiry, revocation |
| `internal/sqlitedb` | shared SQLite opening, file safety and migrations |
| `internal/unixsock` | private Unix socket listeners, peer credentials |
| `examples/refapp` | reference downstream application (development only) |
| `examples/deployment` | one application behind LoginProxy: configuration, systemd and an end-to-end check |
| `deploy/nginx` | example NGINX configuration |
| `deploy/systemd` | hardened systemd unit |
| `loginproxy.example.yaml` | annotated configuration |

## Build and test

```sh
make check   # gofmt, go vet, go test (Go 1.27+)
make race    # tests with the race detector
make build   # bin/loginproxy, bin/loginproxyctl, bin/refapp
```

## Try it

```sh
./bin/refapp -listen 127.0.0.1:8081 -name demo &
./bin/loginproxyctl config check --config loginproxy.example.yaml
./bin/loginproxy -config loginproxy.example.yaml &

# NGINX would normally set the route header; here curl stands in for it.
curl -H 'X-Gateway-Route: demo' -H 'X-Auth-User-Id: forged' localhost:9000/whoami
curl -i -H 'X-Gateway-Route: demo' localhost:9000/leak
```

The forged identity never reaches the application, and the reserved headers
that `/leak` sets never reach the client.

To try logging in over plain HTTP, set `cookie: {secure: false}` on the
`main` scope. Without it, browsers and curl keep the `__Host-` cookie only
for HTTPS. Then create an account and log in:

```sh
loginproxyctl user create --realm internal arturo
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
