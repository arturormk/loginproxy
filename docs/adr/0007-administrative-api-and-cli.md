# ADR 0007 — Administrative API and loginproxyctl

- Status: accepted
- Date: 2026-12-16

## Context

BLUEPRINT §26–27 require the following:

- A protected administrative interface, not reachable through the
  public proxy.
- A CLI whose changes take effect consistently with request processing.

## Decision

### Transport and access control

- The administrative API is HTTP/1.1 with JSON, served only on a Unix
  domain socket (`administration.socket`). It is disabled when that setting
  is absent.
- Access is decided by the socket's filesystem permissions. The default mode
  is 0600, so only the service user and root can connect. Modes that grant
  access to others are rejected. A separate administrative credential is not
  needed while the socket is local-only.
- For auditing, each connection's peer UID and PID are read with
  `SO_PEERCRED` (Linux) and logged with every change.
- The admin server has its own read and idle timeouts, separate from the
  streaming proxy.

### API

| Method & path | Purpose |
|---|---|
| `GET /v1/status` | version, realm names |
| `GET /v1/realms` | realms with account counts |
| `GET /v1/realms/{realm}/users[?username=]` | list, or exact case-insensitive lookup |
| `POST /v1/realms/{realm}/users` | create (`password` optional) |
| `GET /v1/realms/{realm}/users/{id}` | show |
| `PATCH /v1/realms/{realm}/users/{id}` | exactly one of `username`, `status` |
| `PUT /v1/realms/{realm}/users/{id}/password` | administrative reset |
| `DELETE /v1/realms/{realm}/users/{id}` | delete, UUID retired |

- **Resources are addressed by UUID.** Usernames are only a lookup filter,
  so a username can never be mistaken for an ID.
- **Requests are parsed strictly:**
  - `Content-Type: application/json` is required;
  - bodies are limited to 64 KiB;
  - unknown fields are rejected;
  - nothing may follow the JSON object.

  Error messages never echo request content, which may include a
  password.
- **Errors use stable codes:** `realm_not_found`, `user_not_found`,
  `username_taken`, `invalid_username`, `password_policy`, `invalid_status`,
  `invalid_request` and `internal`, each with a `reason` where useful.
- **Logs never contain** passwords or usernames (§33). Changes are logged
  with operation, realm, user UUID, peer and result.

### CLI

- `loginproxyctl` talks to the API. It does not open databases directly
  (§26), so every change goes through the same service layer as request
  processing. In Milestone 3 this includes session revocation.
- The socket comes from `--socket`, then `$LOGINPROXY_ADMIN_SOCKET`, then
  `/run/loginproxy/admin.sock`.
- `--realm` is always explicit. A user is selected by name or by `--id`.
- **Passwords are never command-line arguments.** They are read twice,
  without echo, from a terminal, or as exactly one line with
  `--password-stdin`. If stdin is not a terminal and that flag is absent,
  the command refuses.
- `user delete` asks you to retype the username, or needs `--yes`. Without a
  terminal, it refuses unless `--yes` is given.
- `--json` gives machine-readable output.

## Consequences

- Administration requires the server to be running. Offline recovery
  (restoring backups, manual fixes) is a database-level task and will be
  documented with backup procedures (Milestone 8).
- Realm creation is declarative (configuration plus restart), rather than
  the `realm create` command sketched in BLUEPRINT §26.
