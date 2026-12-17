# ADR 0015 — Audit log

- Status: accepted
- Date: 2026-12-17

## Context

BLUEPRINT §33 asks for security and administrative audit information:
sign-ins, failures, logouts, password changes, account, session, token
and invitation changes, rate limiting, suspicious requests, API
authorisation failures and infrastructure failures. Records must never
contain secrets; usernames and addresses should be minimised and
configurable; records should correlate through non-secret identifiers;
retention must be documented.

Until Milestone 8 these events were ordinary log lines, each with its own
message text and attribute names (`login failed`, `admin operation`,
`application API operation`...). Nothing marked them as security events,
their vocabulary was not stable, and an operator who set `logging.level:
warn` lost every successful sign-in.

The blueprint sketches an `audit.sqlite`. A database would make audit
records queryable through `loginproxyctl`, but every refused request
would then be a synchronous write: an attacker sending malformed or
cross-origin requests would turn them into disk writes, and the audit
database would need its own retention, backup and size limits.

## Decision

### A separate stream with a fixed vocabulary

`internal/audit` writes one structured record per event, with
`msg=audit`, an `event` name and an `outcome`:

- `success`: the operation was performed.
- `failure`: the request was understood and the answer is no (wrong
  password, invalid invitation, password policy).
- `refused`: LoginProxy would not process the request (rate limit,
  malformed, cross-origin, ambiguous, invalid credential).
- `error`: an infrastructure failure prevented the operation.

The level follows the outcome (info, warn, warn, error), and audit
records are written whatever `logging.level` is. Event names are a
compatibility surface, listed in docs/OPERATIONS.md: `auth.login`,
`auth.register`, `auth.logout`, `auth.logout_all`, `auth.password`,
`token.rejected`, `session.cookie_ignored`, `session.revoke`,
`request.rejected`, `request.cross_origin`, `request.untrusted_peer`,
`admin.<operation>`, `appapi.<operation>`, `appapi.auth`,
`service.start`, `service.stop` and `service.failure`. The ad-hoc log
lines they replace are gone; operational messages (routing mistakes,
downstream errors, database details) stay in the operational log.

### Destination: the service log, or a file

```yaml
audit:
  file: /var/log/loginproxy/audit.log   # default: with the service log on stderr
  client_address: full                  # full, truncated or none
```

By default records go to stderr in the service log's format, so the
journal keeps them and nothing needs configuring. With `file`, they are
appended as JSON lines to a file of their own (mode 0600), so their
retention can differ from the journal's. `SIGHUP` reopens the file after
rotation (deploy/logrotate/); it does not reload the configuration.

No database: an audit record costs a buffered write, not a transaction,
and retention is the job of the journal or logrotate.

### What is recorded

- **Identifiers**: realm, application, route, and the UUIDs of the user,
  session, access token, invitation and application key involved. These
  are the correlation keys; they are not credentials (tested by
  `TestIdentifiersAreNotCredentials`).
- **Request ID**: the `X-Request-Id` NGINX sets from `$request_id`
  (deploy/nginx/), when it is 1 to 128 characters of letters, digits and
  `-_.:`. Anything else is ignored, so a client cannot inject text.
- **Client address**: per `client_address`: the full address, its
  network (IPv4 /24, IPv6 /48), or nothing.
- **Local peers**: the UID and PID of the process on the administrative or
  application API socket.
- **Reasons**: fixed codes (`invalid_credentials` with the detail
  `wrong_password`, `unknown_user`, `disabled`...). Client-supplied
  values (`Origin`, `Sec-Fetch-Site`, `Upgrade`) are cut to 200 bytes.
- **Service start**: the version and the SHA-256 of the configuration
  file, so configuration changes show in the audit trail.

Never recorded: passwords, session tokens, access tokens, application
keys, invitation tokens, cookies, request bodies, and usernames. The last
is a choice: the user UUID identifies the account in every event, and
`loginproxyctl user show --id` maps it to a name when needed.

### Counted as metrics

Each record also increments `loginproxy_audit_events_total{event,
outcome}` (ADR 0016), so failed sign-ins and refusals can be alerted on
without parsing logs.

## Consequences

- Operators filter security events with `jq 'select(.msg == "audit")'`
  or read the audit file, and alert on the counter.
- The event vocabulary is versioned with LoginProxy: renaming an event is
  a breaking change for anyone who alerts on it.
- Losing an audit record on a crash is possible (buffered writes). Audit
  records describe what happened; they are not how it happened, so the
  databases stay the authority.
- `TestSecretsNeverLoggedOrForwarded` and `examples/deployment/check.sh`
  check that no secret or username reaches the logs.
