# ADR 0010 — Access tokens and service accounts

- Status: accepted
- Date: 2026-12-16

## Context

BLUEPRINT §18 requires opaque bearer tokens for command-line tools, AI
agents, scripts and service accounts. They must have the following:

- individual revocation
- expiry
- an associated account
- application or scope restrictions
- listing without exposing secrets

Requests must carry the same user UUID protocol as browser sessions, with a
stable, non-secret session reference. Mixed browser and bearer credentials
need an explicit policy. Tokens must never reach applications.

It was decided earlier (Milestone 3 discussion, item 4) that each access
token gets a stable session UUID.

## Decision

### Service accounts

- Accounts have a `kind`: `person` (the default) or `service`, stored in
  the realm database (schema version 2; existing accounts become `person`).
- A service account never has a password:
  - Creating one with a password, or setting one later, is refused.
  - Login attempts fail with the usual `invalid_credentials`, timing
    equalised. The audit reason is `service_account`.
- Access tokens are its only credential.
- Applications receive `X-Auth-User-Kind: person|service`. They can treat
  automation differently, for example in rate limits or in audit trails.

### Access tokens

- **Format:** `lpt1_` followed by 32 random bytes in base64url. Only the
  SHA-256 is stored, in a new `access_tokens` table of the sessions
  database (schema version 2).
  - The prefix differs from session tokens (`lps1_`), so neither can be
    used as the other.
  - The prefix also lets LoginProxy recognise its own tokens without a
    database lookup, and lets secret scanners find leaked ones.
- **Binding:**
  - Each token belongs to one account and one session scope; the realm
    comes from the scope.
  - It may be restricted further to named applications of that scope.
  - It is valid only in applications that set `access_tokens: true`.
    Acceptance is opt-in per application.
- **Identity:** the token's UUID is the `X-Auth-Session-Id` of every
  request made with it, and `X-Auth-Credential` is `access_token`.
  Requests made with one token share that session reference, which is what
  session variables (M6) will hang off.
- **Lifetime:**
  - Default 90 days; any duration of at least one minute; or `never`.
    `never` is meant for service accounts and is recorded in the audit log.
  - `last_used_at` is updated at most once a minute.
- **Issuance:** only administrators can issue tokens, through the admin API
  and `loginproxyctl token create`. The secret is returned once and printed
  alone on stdout. Self-service issuance by users is deferred.
- **Revocation:**
  - individually
  - all tokens of an account
  - automatically when the account is disabled or deleted
  - when the account is found disabled or deleted at use time (safety
    net)
- What does **not** revoke tokens: password resets, self-service password
  changes and `logout_all`. Those end browser sessions, and tokens are
  separate credentials with separate management. An administrator
  responding to a compromise uses `token revoke-all`.

### Request handling

- LoginProxy looks for `Authorization: Bearer lpt1_…`, case-insensitive
  scheme, on every route:
  - A LoginProxy token is **always removed** before forwarding, whether or
    not the application accepts it.
  - Other `Authorization` values (Basic, or bearer tokens the application
    issued itself) pass through untouched and do not authenticate the
    request with LoginProxy.
  - A LoginProxy token alongside any other `Authorization` value is
    ambiguous and gets 400.
- **Explicit failures** (RFC 6750). A presented token is never quietly
  turned into an anonymous request, because programmatic clients need to
  know their credential failed:

  | Situation | Response |
  |---|---|
  | unknown, malformed, expired or revoked | `401`, `WWW-Authenticate: Bearer error="invalid_token"` |
  | application does not accept tokens | `401`, `error="invalid_token"` |
  | valid token for another scope or application | `403`, `error="insufficient_scope"` |
  | store unavailable | `503` |

- **Mixed credentials:** when a request carries both a token and a session
  cookie, the token alone decides the identity. The cookie is ignored
  (still stripped) and its session is untouched. This is deterministic, and
  browsers do not attach bearer tokens on their own, so a token is always a
  deliberate choice by the client.
- Authentication endpoints (login, logout, …) are browser-session
  operations. A request to one that carries a token gets 400.
- In `required` mode a valid token satisfies the requirement. When the
  application accepts tokens, anonymous 401 responses carry
  `WWW-Authenticate: Bearer`.
- CSRF checks do not apply to token requests. Browsers cannot be made to
  attach a bearer token cross-site.
- **Identity headers are all or nothing:** `X-Auth-User-Id`,
  `X-Auth-Session-Id`, `X-Auth-Credential` and `X-Auth-User-Kind` are
  emitted together or not at all. Operations that drop the identity, such
  as a failed login or a logout, leave no fragments.

## Consequences

- Scripts and agents use the same applications and the same identity
  protocol as browsers. Applications can tell the two apart, but do not
  have to.
- Leaked tokens are easy to find (`lpt1_` prefix) and revoke, and they
  cannot be recovered from a copy of the database.
- A token is worth exactly what an account's browser session is worth in
  its scope. Token scopes such as read-only are not part of LoginProxy's
  model; authorisation stays with applications (BLUEPRINT §3.2).
- Invalid-token attempts are logged but not rate-limited. Guessing a
  256-bit token is infeasible, and the shape is checked before any
  database lookup.
