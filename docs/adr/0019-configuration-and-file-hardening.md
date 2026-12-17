# ADR 0019 — Configuration and file hardening

- Status: accepted
- Date: 2026-12-17

## Context

Strict configuration parsing (ADR 0001) rejects unknown keys and invalid
values. It cannot reject what is valid but dangerous: a cookie without
`Secure`, an upstream reached over plain HTTP across a network, a trusted
ingress covering a whole private network. Nor does it look at the
filesystem: a configuration file another user can edit, or a database in
a directory another user can write to, hands that user every account.
Nothing stopped LoginProxy from running as root.

## Decision

### Refuse what makes compromise trivial

At start-up, and in `loginproxy -check` (which the systemd unit runs as
`ExecStartPre`, as the service user), LoginProxy refuses to start when:

- it runs as root;
- the configuration file is writable by every user;
- a directory holding the configuration, a database, the audit log,
  backups or a socket, or any ancestor of one, is writable by every user
  without the sticky bit (anyone could replace its contents).

### Warn about what is probably a mistake

These are logged at start-up and printed by both `loginproxy -check` and
`loginproxyctl config check`; they do not stop LoginProxy:

- the configuration file is writable by its group, or owned by the
  service's own user (which could then rewrite its own configuration);
- a database or the audit log is readable by other users, or the backup
  directory accessible to them;
- a session scope's cookie has `secure: false`;
- an application uses `cross_origin_protection: endpoints`;
- a session scope no application uses;
- a realm with `registration: invitation` but no register endpoint;
- an `http://` upstream that is not a loopback address: identity headers
  would cross a network unencrypted;
- a `trusted_ingress` prefix wider than /24 (IPv4) or /64 (IPv6);
- a metrics listener on a non-loopback TCP address.

### Why warnings and not errors

Each warning has legitimate uses (development over HTTP, an upstream on a
private link, an NGINX pool on a /16). Refusing them would push operators
to work around the checks. Warnings appear every time the service
starts, where they are hard to ignore for long.

### systemd hardening

The unit gains `ProtectProc=invisible`, `ProcSubset=pid` and
`RemoveIPC=yes`. `PrivateUsers=` stays off: it would hide the
supplementary groups through which LoginProxy reaches application
sockets (docs/DEPLOYMENT.md).

## Consequences

- An installation following docs/DEPLOYMENT.md (configuration owned by
  root, mode 0640; state under systemd's `StateDirectory`) starts with no
  warnings.
- Development set-ups in a home directory get warnings about ownership;
  that is intended.
- `loginproxyctl config check` can run anywhere and so checks only the
  configuration; `loginproxy -check` on the server also checks files.
