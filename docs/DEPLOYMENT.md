# Deploying LoginProxy

This guide is for administrators installing LoginProxy on a Linux server,
in front of one or more applications. For adapting an application, see
[INTEGRATION.md](INTEGRATION.md). Running it afterwards (audit records,
metrics, backups, upgrades) is in [OPERATIONS.md](OPERATIONS.md), and the
security model it relies on in [SECURITY.md](SECURITY.md).

## The arrangement

```
client ──TLS──> NGINX ──unix──> LoginProxy ──unix──> application
                 │                  │
                 │ sets the route   │ authenticates, strips and sets
                 │ and forwarding   │ identity headers, streams bodies
                 │ headers          │
```

- **NGINX** terminates TLS and chooses a route for each request
  (`X-Gateway-Route`). It overwrites any route or forwarding header the
  client sent.
- **LoginProxy** accepts connections only from NGINX: on a Unix socket that
  NGINX's group can reach, or over TCP from addresses in `trusted_ingress`.
- **Applications** accept connections only from LoginProxy, because they
  trust the identity headers it sends.

Every hop that trusts the previous one must be unreachable by anyone else.
That is the whole security model, so check it on every server.

## Users, groups and sockets

| Account | Member of | Owns |
|---|---|---|
| `loginproxy` | each application's group | `/run/loginproxy` (0750), `/var/lib/loginproxy` (0700) |
| `www-data` / `nginx` | `loginproxy` | nothing that matters here |
| one per application, e.g. `notes` | — | `/run/notes` (0750) with the socket (0660) |

```sh
useradd --system --home /var/lib/loginproxy --shell /usr/sbin/nologin loginproxy
usermod -aG loginproxy www-data          # NGINX reaches proxy.sock
useradd --system --home /var/lib/notes --shell /usr/sbin/nologin notes
usermod -aG notes loginproxy             # LoginProxy reaches the application, nobody else does
```

Group membership is the access control: add only LoginProxy to an
application's group. The systemd units create the runtime directories with
the right modes. Restart a service after changing its user's groups.

Applications that can only listen on TCP should listen on `127.0.0.1` and
accept the risk that every local user can reach them, or run in a network
namespace that only LoginProxy shares.

## Installing

`quickstart.sh`, at the top of the checkout, does what this section and
the previous one describe. It builds as you, runs the end-to-end check on
the new binaries, and creates the `loginproxy` user and adds NGINX's user
to its group. It then installs the files below, plus a daily backup
timer, and validates the configuration as the service user:

```sh
./quickstart.sh             # install, start nothing
./quickstart.sh --start     # ...and enable and (re)start LoginProxy and its backup timer
./quickstart.sh --mfa-key   # ...and create /etc/loginproxy/mfa.key (ADR 0020)
./quickstart.sh --dry-run   # print what it would change
```

Before each step it shows the commands it will run and asks: `y` runs
the step, `n` skips it, `q` quits. Declining a step that later ones
depend on (the build, the service user, the installation) stops the
script. `--yes` answers yes to every step, for unattended runs; without
it, the script needs a terminal.

It installs in two steps:

- **Program files** (the binaries, the systemd units, the documentation)
  are always replaced by the new version. If an installed unit differs,
  the differences are shown first. Keep local changes to a unit in a
  drop-in (`systemctl edit loginproxy`), which upgrades leave alone.
- **Configuration files** (`loginproxy.yaml`, the logrotate file, the
  NGINX snippet and example site) are installed only if missing, and
  never changed. If one differs from the new version, the script prints
  the differences and the command to edit it by hand (`sudoedit FILE`).

It never touches an MFA key or your NGINX sites. With `--start` it
restarts LoginProxy only after the new binaries accept the
configuration. Application users and NGINX sites remain yours to set up.

By hand:

```sh
make build
install -m 0755 bin/loginproxy bin/loginproxyctl /usr/local/bin/
install -d -m 0750 -o root -g loginproxy /etc/loginproxy
install -m 0640 -o root -g loginproxy loginproxy.example.yaml /etc/loginproxy/loginproxy.yaml
install -m 0644 deploy/systemd/loginproxy*.service deploy/systemd/loginproxy-backup.timer /etc/systemd/system/
install -m 0644 deploy/nginx/loginproxy-common.conf /etc/nginx/snippets/
install -m 0644 deploy/nginx/loginproxy.conf /etc/loginproxy/nginx-example.conf   # adapt into your site
install -m 0644 deploy/logrotate/loginproxy /etc/logrotate.d/   # with audit.file
```

`deploy/nginx/loginproxy.conf` is an example, with placeholder hosts and
no certificates: copied into `conf.d/` as it is, it makes `nginx -t` fail.
Adapt it into your site configuration.

Edit the configuration, then validate it before starting:

```sh
sudo -u loginproxy loginproxy -check -config /etc/loginproxy/loginproxy.yaml
systemctl daemon-reload
systemctl enable --now loginproxy loginproxy-backup.timer
nginx -t && systemctl reload nginx
```

`loginproxy -check` validates the configuration, prints warnings about
settings that are valid but risky, and refuses unsafe file permissions:
a configuration file everyone can write, or a directory on the way to a
database that everyone can write to
([ADR 0019](adr/0019-configuration-and-file-hardening.md)). LoginProxy
also refuses to run as root. The unit runs the check before starting, so
a broken configuration never starts. A restart stops the running process
first, though: run the check before every restart. Missing realm and
session databases are created at start-up, with mode 0600.

The unit is `Type=notify`: `systemctl start` returns when LoginProxy is
serving, and its watchdog restarts LoginProxy if its databases stop
answering.

## Hosts, cookies and single sign-on

Session cookies are host-only (`__Host-lp-<scope>`, `Secure`,
`SameSite=Lax`). Three consequences:

- **The sign-in page must be on the application's host.** A cookie set by
  `https://login.example.org/login` is never sent to
  `https://notes.example.org`. Each application renders its sign-in page on
  its own host. An API-only application can borrow one: an NGINX
  `location` sends `/login` on its host to an application in the same
  scope that renders the form.
- **Single sign-on works between applications on the same host.** Put them
  under different paths (`deploy/nginx/loginproxy.conf` shows both
  layouts) and in the same session scope. Applications on different hosts
  need separate sign-ins, even in the same scope.
- **Plain HTTP needs `cookie: {secure: false}`.** Use it only for
  development; the cookie then loses its `__Host-` prefix.

The cross-origin checks compare `Origin` with `Host` when browsers don't
send `Sec-Fetch-Site`. NGINX must pass the real host
(`proxy_set_header Host $host`, in the snippet). On a non-default port,
use `$host:$server_port` or list the origin in `trusted_origins`.

## Who can reach what

- **A realm is a membership.** Any account in a realm can sign in to any
  scope of that realm, and so to every application in those scopes. Give
  groups of people with different access their own realms.
- **A session scope is a sign-in.** Applications in one scope share
  sessions. Separate scopes on the same realm mean separate sign-ins for the
  same accounts.
- **`authentication: required`** keeps anonymous requests out of an
  application entirely, except for `public_paths`.
- **Access tokens** belong to one scope and may be limited to some of its
  applications with `token create --app`. Limit every token you issue.

For example, two Sideband servers for vaults with different members need
two realms, `team-a` and `team-b`, each with its own scope and the server's
application in it. A person in both teams has two accounts, with different
UUIDs. Two applications with the same members can share a realm and keep
separate scopes, or share a scope if they are served on one host.

## Large files and streaming

LoginProxy streams request and response bodies without buffering, honours
`Expect: 100-continue`, passes range requests through, and stops reading
from an application when the client goes away. The shared NGINX snippet
turns off buffering and the body size limit for the same reason. Keep it
that way, and let the application enforce its own limit. The timeouts that
remain are:

| Where | Setting | Default |
|---|---|---|
| NGINX | `proxy_read_timeout`, `proxy_send_timeout` | 1h in the snippet |
| LoginProxy server | `read_header_timeout`, `idle_timeout` | 10s, 120s |
| LoginProxy route | `response_header_timeout` | none |

None of them limit how long a body may take once it is flowing.

## Accounts and credentials

```sh
loginproxyctl user create --realm team alice              # prompts for a password
loginproxyctl user create --realm team --service claude   # an agent
loginproxyctl token create --realm team --scope notes --app notes --expires 90d claude
loginproxyctl session revoke-all --realm team alice       # sign alice out everywhere
loginproxyctl user disable --realm team alice             # also ends sessions and tokens
```

The administrative socket is mode 0600 and owned by `loginproxy`: run
`loginproxyctl` with `sudo -u loginproxy`, or set
`administration.socket_mode: "0660"` and add administrators to the group.

## State and backups

| Path | Contents | Lose it and |
|---|---|---|
| `/var/lib/loginproxy/realms/*.sqlite` | accounts, password hashes, invitations | every account in the realm is gone |
| `/var/lib/loginproxy/sessions.sqlite` | session and token hashes, application keys | everyone signs in again; tokens and keys must be reissued |

Both are SQLite databases in WAL mode: never copy them with `cp` while
LoginProxy runs. Back them up with the running server:

```sh
sudo -u loginproxy loginproxyctl backup create --keep 14
```

It writes a verified copy of every database, with a manifest of
checksums, under `/var/lib/loginproxy/backups`. Run it from a daily timer
and copy the result off the machine; [OPERATIONS.md](OPERATIONS.md#backups)
has the timer, the restore procedure and the upgrade procedure. Backups
contain password hashes: store them like the originals.

## Logs, audit records and metrics

LoginProxy logs to stderr, captured by the journal (`journalctl -u
loginproxy`). Set `logging.format: json` for machine processing.

Security events (sign-ins, failures, refusals, administrative changes)
are audit records with a fixed vocabulary, listed in
[OPERATIONS.md](OPERATIONS.md#audit-events). To keep them apart from the
journal, with their own retention:

```yaml
audit:
  file: /var/log/loginproxy/audit.log   # the unit creates /var/log/loginproxy
  client_address: full                  # or truncated, none
```

and install the logrotate file above. NGINX passes its `$request_id`
(deploy/nginx/), so audit records match NGINX's access log.

For monitoring, `metrics.listen` serves Prometheus metrics and `/ready`
on a private socket:

```yaml
metrics:
  listen: "unix:/run/loginproxy/metrics.sock"
```

Usernames, passwords, cookies and tokens are never logged.

## Before going live

- [ ] `loginproxy -check` passes as the service user, with no warnings
      you have not decided to accept.
- [ ] Only NGINX can connect to LoginProxy, and only LoginProxy can connect
      to each application (check the socket modes, directory modes and
      group memberships, or `trusted_ingress`).
- [ ] No application is also reachable directly through NGINX or on a
      public address.
- [ ] Every host serving an application with sessions serves its sign-in
      page too.
- [ ] Realms match the groups of people who should have access.
- [ ] Every access token is limited to the applications it needs, and
      expires.
- [ ] `loginproxyctl backup create` runs daily, its backups are copied off
      the machine, and a restore has been rehearsed.
- [ ] Audit records are kept for the period you have decided, and failed
      sign-ins and `/ready` are monitored.
- [ ] `examples/deployment/check.sh` passes with the binaries you are
      deploying.
- [ ] Backends the applications use (VaultDB, databases) are reachable
      only by those applications, never through NGINX or LoginProxy.
