# ADR 0009 — Authentication operations, required authentication and abuse controls

- Status: accepted
- Date: 2026-12-16

## Context

Applications must offer login, logout and password change pages without
ever handling credentials (BLUEPRINT §13–14). They also need to learn the
outcome reliably. Mistakes common to hand-written authentication code
should be impossible by construction:

- unchecked identity on protected pages
- login CSRF
- session fixation
- brute force

The project prefers to enforce such patterns centrally in LoginProxy.
Each application is not trusted to get them right.

## Decision

### Endpoints and order of operations

- An application declares endpoints as `"POST /path"` under
  `applications.<app>.endpoints`: `login`, `logout`, `logout_all` and
  `password`.
- LoginProxy **performs the operation first**, committing session and
  cookie state. It then forwards the request to the application with
  operation headers (docs/PROTOCOL.md), and the application renders the
  outcome.
  - A downstream error does not undo a successful login. The session
    exists and the cookie is set.
  - Logout revokes before forwarding, so a failing application cannot keep
    a session alive.
- Credential fields are removed from the forwarded body:
  - login: `username`, `password` and `remember`
  - password change: `current_password` and `new_password`
- Every other field is forwarded byte for byte, in its original order and
  encoding.

### Request bodies

- `application/json` (one object) and `application/x-www-form-urlencoded`
  are accepted, up to 64 KiB. Other content types get 415.
- The following are rejected with 400 before anything else happens:
  - duplicate fields, including duplicates disguised by JSON escapes
  - field names that differ from a credential field only in case
  - wrong value types
  - trailing data
- A malformed authentication request never reaches the application.

### Login semantics

- **Success:**
  - Any existing session in the scope is revoked (`relogin`).
  - A new session is created, with a new UUID and token, so there is no
    session fixation.
  - The cookie is set.
  - The request is forwarded with the new identity and
    `X-Auth-Result: success`.
- **Failure:**
  - The request is forwarded with **no identity headers at all**, even if
    a valid session cookie was present, and with `X-Auth-Result: failure`
    and `X-Auth-Result-Reason: invalid_credentials`.
  - The existing session is not touched.
  - The reason is the same for unknown users, wrong passwords, disabled
    accounts and accounts without a password. Timing is equalised
    (ADR 0006).
- The audit log records the specific internal reason, the client address
  and the user UUID when known. It never records the username or password.

### Password change

- The operation requires a session. Without one the result is
  `failure / unauthenticated`.
- It verifies the current password with the same constant-work path as
  login, then applies the realm's policy to the new password. Failures are
  `invalid_credentials`, or `password_policy` with the policy rule in
  `X-Auth-Result-Detail`.
- On success, every other session of the user is revoked and the current
  session continues under a fresh token.

### Required authentication

- `authentication: required` makes LoginProxy refuse anonymous requests
  itself:
  - `GET`/`HEAD` redirect (302) to `login_redirect?next=<original URI>`
    when `login_redirect` is configured.
  - Everything else gets 401.
- The following are exempt:
  - the paths in `public_paths` (exact match, or prefix when the entry
    ends in `/`)
  - the configured authentication endpoints
  - the login page itself
- A `next` value starting with `//` is replaced by `/`, so naive
  redirect code in an application cannot be turned into an open redirect.
- `optional`, the default when a scope is set, forwards identity when
  present. `none` ignores sessions, though their cookies are still
  stripped.

### Cross-origin protection

- Authentication endpoints are checked with Go's
  `http.CrossOriginProtection`:
  - `Sec-Fetch-Site` must be `same-origin` or `none`.
  - Without that header, `Origin` must match `Host`.
- `trusted_origins` adds exceptions per application. Requests without
  either header (non-browser clients) are allowed. Rejections get 403 and
  never reach the application.
- This closes login CSRF, where an attacker logs the victim into the
  attacker's account. It also stops forced logout and forced password
  change. Ordinary application routes are left to the application.
  (Superseded for session-authenticated requests by ADR 0014.)

### Rate limiting

- Failed attempts are counted in memory (`login_rate_limit`):
  - per client address: default 20
  - per realm and normalised username for login: default 10
  - per user for password change
- Above the threshold within the window, LoginProxy answers 429 with
  `Retry-After`. The lockout starts at `lockout` and doubles up to
  `max_lockout`.
- A successful login resets the account counter but not the address
  counter.
- Lockouts apply before any password hashing. Locked-out attempts are not
  counted again.
- The state is bounded in size and resets on restart. This is a
  deliberate trade-off: it adds no storage and still blocks online
  guessing.
- Without a client address (a Unix socket listener and no
  `X-Forwarded-For`), all clients share one address counter.

### Caching

- Responses to authentication endpoints, and responses that set or clear
  a session cookie, get `Cache-Control: no-store`.
- Authenticated responses without a `Cache-Control` header get `private`.

## Consequences

- An application needs a page to render and must read `X-Auth-Result`.
  It cannot get the order of operations, CSRF checks or rate limiting
  wrong, because it does none of them.
- Because the operation happens before forwarding, the application cannot
  veto a login. It can still decline to show content: every request
  carries the identity, and the application may log the user out.
- Required mode removes the most common authorisation bug, a forgotten
  identity check. Applications that mix public and private content keep
  using `optional` and check `X-Auth-User-Id`.
