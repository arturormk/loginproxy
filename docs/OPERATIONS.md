# Operating LoginProxy

Running LoginProxy once it is installed ([DEPLOYMENT.md](DEPLOYMENT.md)):
logs and audit records, metrics and health checks, systemd, backups,
restoration and upgrades. The security assumptions behind these
procedures are in [SECURITY.md](SECURITY.md).

## Logs

LoginProxy writes two streams to stderr, which the journal keeps
(`journalctl -u loginproxy`):

- **Operational log**: start-up, configuration warnings, downstream
  errors, database failures with their error text. `logging.level` and
  `logging.format` apply.
- **Audit log**: one record per security event, below. Always written,
  whatever `logging.level` says. With `audit.file` set, it goes to that
  file instead, as JSON lines.

```sh
journalctl -u loginproxy -o cat | jq -c 'select(.msg == "audit")'   # logging.format: json
tail -f /var/log/loginproxy/audit.log | jq -c .                       # audit.file
```

### Audit events

Every record has `msg: "audit"`, `event`, `outcome` and the identifiers
that apply: `app`, `route`, `realm`, `user_id`, `session_id`, `token_id`,
`invitation_id`, `key_id`, `client` (per `audit.client_address`),
`request_id` (from NGINX's `X-Request-Id`), and `peer_uid`/`peer_pid` for
local API callers.

| Outcome | Meaning |
|---|---|
| `success` | the operation was performed |
| `failure` | understood, and the answer is no |
| `refused` | LoginProxy would not process the request |
| `error` | an infrastructure failure prevented the operation |

| Event | Outcomes | Attributes and reasons |
|---|---|---|
| `auth.login` | success, failure, refused, error | failure: `reason=invalid_credentials` with `detail` `wrong_password`, `unknown_user`, `disabled`, `no_password`, `service_account` or `invalid_password`, and `lockout` when a lockout began; success: `session_id`, `remember`, `replaced_session_id` |
| `auth.register` | success, failure, refused, error | failure: `invalid_invitation` (`detail`: `malformed`, `unknown`, `expired`, `revoked`, `used_up` or `wrong_application`, and `invitation_id` when known), `username_unavailable`, `invalid_username`, `password_policy` (with `detail`); success: `user_id`, `invitation_id`, `session_id` |
| `auth.logout`, `auth.logout_all` | success, failure, refused, error | `sessions_revoked` for logout_all |
| `auth.password` | success, failure, refused, error | failure: `unauthenticated`, `invalid_credentials` (with `detail`), `invalid_code` (with `detail`), `password_policy` (with `detail`); refused: `mfa_locked`; success: `sessions_revoked` (other sessions) |
| `auth.login` with MFA | success, failure, refused | failure: `invalid_code` (`detail`: `wrong_code`, `replay`, `invalid_code`, `wrong_recovery_code`; `attempts_left`), `pending_expired`, `enrollment_closed`; refused: `mfa_locked` (`retry_after`); success adds `methods`, and `sessions_revoked` when the login replaced the authenticator |
| `auth.mfa_pending` | success | a first factor passed: `user_id`, `pending_id`, `stage` (`totp`, `totp_enrollment`, `second_factor` or `factor_enrollment`), `operation` |
| `auth.mfa_enrolled`, `auth.mfa_recovery_used` | success | `user_id`, `pending_id`; `factor` (`totp` or `passkey`) and `replaced` for enrollments |
| `auth.login` with passkeys | success, failure | `factor=passkey`; failure: `invalid_credentials` (passwordless) or `invalid_passkey` (second step, with `attempts_left`), `detail`: `malformed`, `invalid_challenge`, `unknown_passkey`, `wrong_user`, `wrong_user_handle`, `bad_signature`, `wrong_origin`, `cross_origin`, `wrong_rp`, `not_present`, `not_verified`, `counter_regressed`, `disabled`, `service_account`; success: `passkey_id`, `methods` (ADR 0022) |
| `auth.passkey_added`, `auth.passkey_renamed`, `auth.passkey_removed` | success, failure, refused | `passkey_id`, `session_id`; `synced` when added; `sessions_revoked` (other sessions) when removed; failure: `invalid_passkey` (with `detail`), `passkey_taken`, `too_many_passkeys`; refused: `last_factor` |
| `auth.passkey` | refused, error | refused: `reason=reauthentication_required` and `action`, for a session older than 10 minutes; error: `step` |
| `auth.mfa_setup` | success | `format`: what the setup endpoint showed (never the content) |
| `auth.key_login` | success, failure, refused, error | failure: `invalid_challenge`, or `invalid_credentials` with `detail` `malformed_signature`, `unsupported_key`, `bad_signature`, `wrong_namespace`, `unknown_key`, `unknown_user`, `disabled` or `not_service_account`, plus `fingerprint` or `key_id` when known and `lockout` when a lockout began; success: `user_id`, `key_id`, `fingerprint`, `token_id` (ADR 0021) |
| `auth.login` and `auth.register` with invitations | failure | `invalid_invitation` (`detail`: as for registration, or `not_enrollment`, `not_registration`, `wrong_user`, `disabled`) |
| `admin.user.mfa.reset`, `admin.user.mfa.invitation`, `admin.user.mfa.open`, `admin.user.mfa.unlock`, `admin.realm.mfa.open` | success, failure, error | `sessions_revoked` and `invitation_id` for reset; `within` for open |
| any `auth.*` | refused | `reason=rate_limited` (`retry_after`) or `reason=malformed` (`problem`) |
| any `auth.*` | error | `step`: what failed |
| `token.rejected` | refused | `reason`: `invalid`, `wrong_scope`, `not_accepted`, `user_disabled`, `user_deleted`, `key_removed` |
| `session.cookie_ignored` | refused | `reason=ambiguous`, `count`: several session cookies in one request, none trusted |
| `session.revoke` | success | `reason` `user_disabled` or `user_deleted`: a session of such an account found and ended at use |
| `request.cross_origin` | refused | `method`, `origin`, `sec_fetch_site`, `upgrade`, `operation` (ADR 0014) |
| `request.rejected` | refused | `reason`: `ambiguous_route`, `dot_segments`, `ambiguous_authorization` |
| `request.untrusted_peer` | refused | `peer`: a TCP peer outside `trusted_ingress` |
| `admin.user.create`, `admin.user.rename`, `admin.user.status`, `admin.user.password`, `admin.user.delete`, `admin.user.sessions.revoke`, `admin.user.tokens.revoke`, `admin.session.revoke`, `admin.token.create`, `admin.token.revoke`, `admin.invitation.create`, `admin.invitation.revoke`, `admin.application_key.create`, `admin.application_key.revoke`, `admin.key.add`, `admin.key.remove`, `admin.user.passkey.remove`, `admin.backup.create` | success, failure, error | `error_code` on failure |
| `appapi.invitation.create`, `appapi.invitation.revoke`, `appapi.session.variables.patch` | success, failure | `application`, `key_id` |
| `appapi.auth` | refused | `reason`: `invalid_key`, `not_configured`, `capability_required` |
| `service.start` | success | `version`, `config_sha256`, `pid` |
| `service.stop` | success | `reason` |
| `service.failure` | error | `step`; the operational log has the error |

Never in either log: passwords, session tokens, access tokens,
application keys, invitation tokens, cookies, request bodies, usernames.
Find the account behind a `user_id` with `loginproxyctl user show --realm
R --id UUID`.

Event names are part of LoginProxy's interface: alerts may rely on them,
and a change to them is announced in the release notes.

### What to watch

| Signal | Likely cause |
|---|---|
| many `auth.login` failures, one `client` | password guessing; the rate limiter answers 429 |
| many `auth.login` failures, many clients, `unknown_user` | credential stuffing |
| `request.cross_origin` | an attack, or an application page on another origin that belongs in `trusted_origins` |
| `token.rejected` with `wrong_scope` | a misconfigured agent, or a leaked token |
| `auth.key_login` failures with `unknown_key` | a machine whose key was removed or never added, or a probe; `fingerprint` names the key |
| many `auth.key_login` successes from one account | a client signing in for every request instead of reusing its token; each creates a token record |
| `request.untrusted_peer` | something other than NGINX connects over TCP |
| `request.rejected` with `dot_segments` | path traversal attempts |
| `auth.login` failures with `invalid_code`, or refusals with `mfa_locked` | someone with the password guessing codes, or a user whose phone clock is off |
| `auth.mfa_recovery_used` | a user lost their authenticator, or someone else holds their password and recovery codes |
| `service.failure` | database or disk problems: see the operational log |

### Retention

LoginProxy does not expire logs. Decide how long to keep audit records
(a common choice is 90 days to a year) and configure it:

- In the journal: `SystemMaxUse=` or `MaxRetentionSec=` in
  `journald.conf`. These apply to all services.
- In `audit.file`: logrotate, with `deploy/logrotate/loginproxy` as a
  start (weekly, 13 weeks). After rotation LoginProxy reopens the file on
  `SIGHUP`; `SIGHUP` reloads nothing else.

Audit records contain user UUIDs and, unless `client_address` is
`truncated` or `none`, client addresses. Treat them as personal data
where that applies.

Session and access-token records stay in the sessions database for 7
days after they end (`loginproxyctl session list --all`), then are
purged.

## Metrics and health

With `metrics.listen` set, the listener answers:

| Path | Answer |
|---|---|
| `/metrics` | Prometheus text format |
| `/health` | `200 ok` while the process serves requests |
| `/ready` | `200 ok` when every database answers, else `503` and the failures |

```sh
curl --unix-socket /run/loginproxy/metrics.sock http://lp/ready
```

There is no authentication: keep the listener on a Unix socket (add the
monitoring user to the `loginproxy` group) or on loopback.

| Metric | Labels | Meaning |
|---|---|---|
| `loginproxy_http_requests_total` | `route`, `class` | requests from NGINX by response class (`2xx`...); `route="none"` when no route matched |
| `loginproxy_http_requests_in_flight` | | requests in progress, streaming bodies included |
| `loginproxy_http_response_header_seconds` | `route` | time until response headers: LoginProxy plus the application's time to respond |
| `loginproxy_http_rejected_total` | `reason` | requests LoginProxy answered itself: `untrusted_peer`, `no_route`, `unknown_route`, `ambiguous_route`, `bad_request`, `dot_segments`, `ambiguous_authorization`, `cross_origin`, `unauthenticated`, `access_token`, `rate_limited`, `malformed_authentication`, `unavailable` |
| `loginproxy_http_forwarded_total` | `app`, `credential` | requests forwarded, by `session`, `access_token` or `none` |
| `loginproxy_upstream_errors_total` | `route`, `kind` | `timeout` or `error` reaching the application |
| `loginproxy_audit_events_total` | `event`, `outcome` | every audit record |
| `loginproxy_api_requests_total` | `api`, `class` | administrative (`admin`) and application API requests |
| `loginproxy_sessions_active` | `scope` | live sessions (lags by up to 10 s) |
| `loginproxy_access_tokens_active` | `scope` | usable access tokens |
| `loginproxy_accounts` | `realm`, `status` | `active` and `disabled` accounts |
| `loginproxy_rate_limit_entries` | `key` | addresses (`ip`) and accounts with recent failures |
| `loginproxy_build_info` | `version`, `go_version` | always 1 |
| `loginproxy_start_time_seconds`, `go_goroutines`, `go_memstats_heap_inuse_bytes`, `process_open_fds`, `process_resident_memory_bytes` | | process health |

Labels only ever hold configuration names and fixed values. Suggested
alerts: `/ready` failing; `rate(loginproxy_audit_events_total{event=
"auth.login",outcome="failure"}[5m])` well above its usual level;
`loginproxy_upstream_errors_total` increasing; `loginproxy_http_rejected_total
{reason="unavailable"}` increasing.

## systemd

The unit in `deploy/systemd/` is `Type=notify`: `systemctl start` returns
once LoginProxy has opened its databases and is accepting connections,
and `systemctl status` shows `Status: "serving"`. With `WatchdogSec=30s`,
LoginProxy reports every 15 seconds that its databases answer; if they do
not for 30 seconds, systemd restarts it, and the journal says why.

| Action | Command |
|---|---|
| check before a restart | `sudo -u loginproxy loginproxy -check -config /etc/loginproxy/loginproxy.yaml` |
| apply a configuration change | `systemctl restart loginproxy` (there is no reload) |
| reopen the audit file | `systemctl kill -s HUP loginproxy` |

`loginproxy -check` also refuses unsafe file permissions and prints
warnings (ADR 0019); the unit runs it before every start.

## Backups

```sh
sudo -u loginproxy loginproxyctl backup create --keep 14   # prints the backup's path
sudo -u loginproxy loginproxyctl backup list
sudo -u loginproxy loginproxyctl backup verify /var/lib/loginproxy/backups/20261217T161500.123Z
```

`backup create` makes a consistent copy of every database while
LoginProxy runs, checks each copy's integrity and writes a manifest with
checksums ([ADR 0017](adr/0017-backups-and-migrations.md)). Run it daily
from the timer in `deploy/systemd/` (`quickstart.sh` installs it):

```sh
install -m 0644 deploy/systemd/loginproxy-backup.service deploy/systemd/loginproxy-backup.timer /etc/systemd/system/
systemctl daemon-reload && systemctl enable --now loginproxy-backup.timer
```

Then copy the newest backup off the machine. Backups hold password hashes
and token verifiers: store and transfer them like the originals,
encrypted.

| File | Contents | Losing it means |
|---|---|---|
| `realms/<realm>.sqlite` | accounts, password hashes, invitations | every account in the realm is gone |
| `sessions.sqlite` | session and access-token hashes, application keys, session variables | everyone signs in again; tokens and keys must be reissued |
| the MFA key (`mfa.key_file`) | **not in backups**: the key that encrypts TOTP secrets and recovery codes | every user of a TOTP realm must enroll again |

The MFA key is deliberately kept out of `backup create`, so a stolen
backup reveals no usable TOTP secrets. Back it up once, separately, when
you create it.

### Restoring

1. Verify the backup: `loginproxyctl backup verify DIR` must report `ok`
   for every database, with a schema no newer than the installed
   LoginProxy supports.
2. Stop LoginProxy: `systemctl stop loginproxy`.
3. Move the current databases aside, with their `-wal` and `-shm` files:
   ```sh
   cd /var/lib/loginproxy
   mkdir -m 700 replaced-$(date +%F)
   mv sessions.sqlite* realms replaced-$(date +%F)/
   ```
4. Copy the backup's files into place, owned by the service:
   ```sh
   install -d -m 700 -o loginproxy -g loginproxy realms
   install -m 600 -o loginproxy -g loginproxy DIR/sessions.sqlite .
   install -m 600 -o loginproxy -g loginproxy DIR/realms/*.sqlite realms/
   ```
5. Start LoginProxy and check `/ready` and `loginproxyctl realm list`.

Restoring only a realm database is possible: sessions of accounts that no
longer exist in it are refused when used. Restoring brings back accounts
deleted since the backup, with their UUIDs, and the sessions and tokens
of that time: revoke what should stay revoked.

## Multi-factor authentication

A realm with `authentication: password+totp` asks for a code from an
authenticator app after the password
([ADR 0020](adr/0020-multi-factor-authentication-totp.md),
docs/PROTOCOL.md). To turn it on:

1. Create the key, once, and give it to the service's user
   (`quickstart.sh --mfa-key` does both):

   ```sh
   sudo loginproxyctl mfa keygen /etc/loginproxy/mfa.key
   sudo chown loginproxy:loginproxy /etc/loginproxy/mfa.key
   ```

   The key is created with mode 0600, and the command never overwrites a
   key. Copy the file somewhere safe,
   apart from the database backups.
2. Configure it and the realm:

   ```yaml
   mfa: {key_file: /etc/loginproxy/mfa.key}
   realms:
     internal:
       database: /var/lib/loginproxy/realms/internal.sqlite
       authentication: password+totp
       totp: {issuer: "Example Corp", enrollment_window: 14d}
   ```

3. Give the realm's applications an enrollment page and
   `endpoints.mfa_setup`; `loginproxy -check` warns about applications
   with a login endpoint but no `mfa_setup`.

Every account without an authenticator enrolls at its next login. With
`enrollment_window`, accounts created later must do so within that time.
Sessions that existed before the switch continue until they end; revoke
them (`loginproxyctl session revoke-all`) to make everyone sign in with a
code at once. To set a deadline for the accounts that existed before the
switch: `loginproxyctl user mfa open --realm internal --all --within 7d`.

**Code-only realms** (`authentication: totp`) log in with a username and a
code; their accounts have no password, and their applications no
`password` endpoint. An account gets its first authenticator through a
registration invitation or an enrollment invitation:

```sh
loginproxyctl user create --realm kiosk carol --no-password
loginproxyctl user mfa invite --realm kiosk carol   # prints the token, once
```

Send the user a link such as `https://app.example/enroll#lpi1_…`; the
login form posts the username and the token instead of a password.

### Helping users

| Situation | Command |
|---|---|
| What does the account have? | `loginproxyctl user mfa status --realm R NAME` |
| Lost phone, has recovery codes | nothing: a recovery code leads the user to set up a new authenticator |
| Lost phone and recovery codes, `password+totp` | `user mfa reset --realm R NAME`: the user enrolls again at the next login with the password |
| Lost phone and recovery codes, `totp`, or the password may be known to someone else | `user mfa reset --realm R NAME --invitation`, and hand the user the token |
| Enrollment deadline passed | `user mfa open --realm R NAME [--within 3d]` |
| Locked out by wrong codes | `user mfa unlock --realm R NAME` |

A reset deletes the authenticator and recovery codes, ends the account's
sessions and any login in progress, and reopens enrollment. In code-only
realms it always prints an enrollment invitation. Administrators never
see a secret or a recovery code.

## Passkeys

Passkeys ([ADR 0022](adr/0022-passkeys.md), docs/PROTOCOL.md) let users
sign in in a way that cannot be phished: as the second step after the
password, or alone in realms that allow it. To turn them on:

1. Have `mfa.key_file` (above): passkeys share the recovery codes.
2. Configure the realm, and the relying party of each of its scopes:

   ```yaml
   realms:
     internal:
       authentication: password+totp
       passkeys: {enabled: true, passwordless: true}
   session_scopes:
     main:
       realm: internal
       passkeys: {rp_id: example.org, origins: ["https://app.example.org"]}
   ```

   **Choose `rp_id` once.** Every passkey is bound to it: changing it later
   makes every registered passkey useless, and users must enroll again.
   Use the registrable domain shared by the applications (`example.org`)
   rather than one host, so a passkey works across them. Two scopes of a
   realm with the same `rp_id` share its passkeys.
3. Give the realm's applications `endpoints.passkey` and pages that use
   it; `examples/refapp` shows each one. Applications that do not offer
   passkeys keep working, and their users keep using codes.

Passkeys never replace recovery codes. In realms that require a second
factor, users cannot remove their last one themselves.

| Situation | Command |
|---|---|
| Which passkeys does the account have? | `loginproxyctl user passkey list --realm R NAME` (also in `user mfa status`) |
| A device with a passkey is lost | `user passkey remove --realm R NAME PASSKEY_ID`: removes it and ends the account's sessions and logins in progress. The user can also do it, from a fresh login on the account page |
| Every device is lost, with the recovery codes | `user mfa reset`, as for authenticator apps: it removes the passkeys too |

An enrollment reached with a recovery code or an enrollment invitation
replaces all of the account's factors: its authenticator app, every
passkey and its recovery codes.

## Upgrades and database migrations

Each database records what it is (`PRAGMA application_id`) and how many
schema migrations it has had (`PRAGMA user_version`). At start-up
LoginProxy applies missing migrations, one transaction per database. A
database with a newer schema than the build knows stops it with
`database schema version N is newer than this LoginProxy supports`.

| Database | Schema version (this release) |
|---|---|
| realm | 3 |
| sessions | 4 |

To upgrade:

1. `loginproxyctl backup create`, and keep that backup until the new
   version has run for a while.
2. Install the new binaries; run `loginproxy -check` with the new binary.
3. `systemctl restart loginproxy`. Migrations run at start, before the
   service reports ready; `loginproxyctl backup verify` on a new backup
   shows the new schema versions.

To downgrade, restore the backup from step 1: older builds cannot open a
migrated database.
