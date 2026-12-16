# ADR 0008 — Sessions and session cookies

- Status: accepted
- Date: 2026-12-16

## Context

Milestone 3 introduces browser sessions (BLUEPRINT §15–19). Several
applications must be able to share one login (single sign-on). Others must
stay isolated. Session credentials must never reach applications. A failure
of the session store must never make an authenticated user look anonymous,
or the reverse.

## Decision

### Session scopes

- A **session scope** (`session_scopes.<name>`) is a single sign-on
  domain. It belongs to exactly one realm. Applications choose a scope with
  `applications.<app>.session_scope`; every application in a scope shares
  its sessions. An application's `realm`, if given, must match its scope's.
- Each scope has its own cookie and its own lifetimes:
  - `idle_timeout`: default 2h, minimum 1m.
  - `absolute_timeout`: default 24h.
  - `remember_me`: disabled unless set.
  - `remember_me_idle_timeout`: default min(remember_me, 7d).
  - Lifetimes are capped at 400 days, the browser limit for cookie
    lifetimes.

### Storage

- All sessions live in one SQLite database (`sessions.database`), opened
  with the same safety rules as realm databases (`internal/sqlitedb`: 0600
  files, WAL, `synchronous=FULL`, `application_id` check, migrations).
- A session has a random UUID, which applications see as
  `X-Auth-Session-Id`, and a separate bearer token, which only the browser
  holds.
  - Tokens are `lps1_` followed by 32 random bytes in base64url.
  - Only their SHA-256 is stored. A copy of the database does not let
    anyone take over a session.
  - Hashing is enough here because tokens carry 256 bits of entropy.
- Each session records its scope, realm, user, creation time, last-seen
  time, idle timeout, absolute expiry and revocation reason.
- `last_seen_at` is written at most once a minute per session, so reads do
  not turn into a write per request.
- Every validation applies the stricter of the policy stored with the
  session and the scope's current policy. Shortening a timeout in the
  configuration therefore takes effect for existing sessions. A session
  whose scope disappeared, or whose scope now names another realm, is
  invalid.
- Revoked and expired records are kept for 7 days for auditing
  (`loginproxyctl session list --all`), then purged by an hourly task.

### Cookies

- The cookie name is `__Host-lp-<scope>`, with attributes
  `Secure; HttpOnly; SameSite=Lax; Path=/` and no `Domain`.
  - The `__Host-` prefix makes browsers refuse the cookie unless it is
    host-only and Secure, so a sibling subdomain cannot plant or overwrite
    it.
  - `cookie.secure: false` exists only for plain-HTTP development. It
    changes the default name to `lp-<scope>`. A name with the `__Host-` or
    `__Secure-` prefix requires `secure`.
- Remember-me sessions get a persistent cookie (`Max-Age` until the
  absolute expiry). Other sessions get a browser-session cookie.
- On every request through any route, LoginProxy removes the cookies of
  **every** scope from the `Cookie` header. It also removes downstream
  `Set-Cookie` headers that name any scope's cookie, including in 1xx
  responses and whatever the case. Applications can neither read nor set
  session cookies.
- Several cookies with the scope's name, which a related domain could
  inject, are ambiguous. All of them are ignored and the event is logged.
- An unknown, expired or revoked token makes the request anonymous and
  clears the cookie in the response.

### Validation per request

- After the token, the account is checked as well. A deleted or disabled
  account revokes the session on the spot (`user_deleted` or
  `user_disabled`), and the request is anonymous. Administrative changes
  already revoke sessions, so this is a safety net. It also covers database
  edits made outside LoginProxy.
- If the session or realm store cannot be read, LoginProxy answers 503. It
  never falls back to anonymous for a request that presented a session.

### Revocation

| Event | Effect |
|---|---|
| logout | the current session |
| logout_all | every session of the user in the realm, across scopes |
| login while a session exists | the previous session (`relogin`) |
| self-service password change | every other session; the current one gets a new token |
| admin password reset, disable, delete | every session of the user |
| `loginproxyctl session revoke[-all]` | as named |

A token can be rotated (new token, same session UUID). This happens after
a password change, so a token observed before the change stops working.

## Consequences

- Single sign-on is a configuration choice per scope, not something each
  application implements.
- Cookie handling needs no cooperation from applications, and they cannot
  weaken it.
- Hosting several scopes on one hostname is fine because the cookie names
  differ. Separating scopes across hostnames is up to the deployment.
- The session database is a single file shared by all realms. Its loss
  logs everyone out but loses no accounts.
