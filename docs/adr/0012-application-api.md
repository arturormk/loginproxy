# ADR 0012 — Internal application API

- Status: accepted
- Date: 2026-12-17

## Context

BLUEPRINT §28 gives downstream applications a restricted API for a few
tasks, such as creating registration invitations. It sets these rules:

- Capabilities are explicit and narrow, and nothing is granted by default.
- The calling application is identified by service credentials, never by
  a name it supplies itself.
- Those credentials are unrelated to user sessions.
- The API is not public.
- An application cannot reach usernames, credentials, other applications'
  invitations or general administration.

Sideband, for example, wants to invite people to its own community without
an administrator running `loginproxyctl` each time.

## Decision

### Transport: a separate Unix socket

- The API is served on `application_api.socket`, a Unix socket that is
  separate from the administrative one. It is disabled when not configured.
  - The default mode is `0660`, so applications running as other users can
    be admitted through the service's group.
  - Modes that grant access to everyone are refused.
  - It requires session scopes, because keys are stored in the sessions
    database.
- **Rejected: sharing the administrative socket.** Access to that socket
  is full administration, and mixing the two would make a permissions
  mistake catastrophic.
- **Rejected: one socket per application,** identifying the caller by
  which socket it reached. It needs no keys, but it needs a group per
  application and LoginProxy changing socket ownership. It also stops
  working once an application runs anywhere else.
- Keys keep the door open for a TCP listener later. A separate socket
  keeps the API off the public proxy listener.

### Authentication: application keys

- Every request carries `Authorization: Bearer lpk1_…`.
  - Keys are 32 random bytes; only the SHA-256 is stored.
  - They live in the `application_keys` table of the sessions database
    (schema version 3), alongside the other non-account credentials.
  - Each records its application, a label, its creation and last use, and
    its revocation.
- Administrators manage keys:
  - `loginproxyctl app key create APP` prints the key once, alone on
    stdout.
  - Keys are revoked individually and take effect immediately.
  - Issuing a key for an application without capabilities is refused,
    because it would be useless.
- **A key identifies an application; the configuration says what that
  application may do.** On each request:
  - LoginProxy reads the key's application name.
  - It looks that application up in the current configuration, which
    gives its capabilities and its realm.
  - If the application is no longer configured, or has no capabilities,
    the key opens nothing (401).

  Removing a capability therefore takes effect at the next restart
  without revoking keys.
- Keys do not expire. They are service credentials, rotated by issuing a
  new key and revoking the old one.

### Capabilities

- `applications.<app>.capabilities` lists what the application may do:
  - `invitation.create`
  - `invitation.list`
  - `invitation.revoke`
- Unknown names are configuration errors. `session.status` and
  `session.variables` were rejected as "not supported yet" until
  Milestone 6 added them (ADR 0013).
- `invitation.create` requires the application to have a registration
  endpoint, because its invitations are valid only there.
- A missing capability gets 403 `capability_required`, with the
  capability as the reason.

### Invitations through the API

| Method & path | Capability |
|---|---|
| `GET /v1/application` | none: name, realm and capabilities of the caller |
| `POST /v1/invitations` | `invitation.create` → `{"invitation", "token"}` |
| `GET /v1/invitations[?inactive=true]` | `invitation.list` |
| `GET /v1/invitations/{id}` | `invitation.list` |
| `DELETE /v1/invitations/{id}` | `invitation.revoke` |

- **Scope:**
  - The realm is the application's own realm.
  - Every invitation an application creates is restricted to its own
    registration endpoint, and records it as the creator.
  - An application sees and revokes only invitations it created. Any
    other invitation is reported as not found, so its existence is not
    revealed.
- **Limits are stricter than an administrator's,** so that invitation
  privileges never amount to unrestricted account creation:
  - at most 30 days and 100 uses per invitation (default 7 days, 1 use)
  - at most 1,000 usable invitations held at once per application
- **What an application sees:** an invitation includes the UUIDs of the
  accounts registered with it. Applications receive those UUIDs anyway,
  and this lets them tie an invitation they issued to the profile they
  create. They never see usernames.
- **Logging:** every change is logged with the application, key ID,
  realm, invitation ID and the peer's UID and PID. Tokens and keys are
  never logged.

### Shared JSON handling

Strict request decoding moved from the admin package to `internal/jsonapi`,
and both APIs use it. That means `application/json` only, 64 KiB, no
unknown fields and no trailing data, plus the error envelope
`{"error": {"code", "reason", "message"}}`.

## Consequences

- Applications can run their own invitation flows: "invite a colleague"
  buttons, team links that expire. They never gain the ability to create
  accounts directly or to see anyone's username.
- Deployments that use the API must issue a key and put it in the
  application's configuration. It is a secret on par with a database
  password.
- The same socket, keys and capability checks will carry the session
  status and session variable capabilities of Milestone 6.
