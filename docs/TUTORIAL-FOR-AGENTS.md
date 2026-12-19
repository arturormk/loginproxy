# LoginProxy for agents building downstream services

Audience: a coding agent writing or designing an application ("downstream
service") that runs behind LoginProxy. This is a dense briefing. The
normative contract is [PROTOCOL.md](PROTOCOL.md); when they disagree,
PROTOCOL.md wins. Rationale is in [adr/](adr/). A working implementation of
every page and endpoint is [examples/refapp/](../examples/refapp/); read
`auth.go` before writing sign-in pages.

Status: pre-1.0. Header names and configuration may change. Build from
`main`.

## 1. Mental model

```
client ──TLS──> NGINX ──> LoginProxy ──(unix socket)──> your service ──> your DB / backends
```

- NGINX: TLS, hostnames, picks a route and sends `X-Gateway-Route: <id>`.
- LoginProxy: accounts, credentials, sessions, tokens, MFA, passkeys,
  invitations, CSRF checks for sessions, header sanitisation. Streams
  bodies unbuffered.
- Your service: UI (including the sign-in *pages*), profiles,
  authorisation, business logic, data.

Division of responsibility (do not cross it):

| LoginProxy owns | Your service owns |
|---|---|
| who the caller is (authentication) | what the caller may do (authorisation, roles, ownership) |
| usernames, passwords, TOTP secrets, passkeys, SSH keys, tokens | profiles, display names, emails, preferences keyed by user UUID |
| session cookie, expiry, revocation, logout-everywhere | per-session app data keyed by session UUID (if any) |
| CSRF for session-authenticated unsafe requests and WebSocket upgrades | not using `GET` for state changes; XSS-free pages |
| brute-force limits, MFA lockouts | app-level rate limits if needed (e.g. per user UUID) |

Never implement in the service: password storage, login logic, cookie
sessions, API-key validation for users/agents, TOTP, WebAuthn
verification, "remember me", session expiry. If a design needs one of
these, it is almost always a sign the requirement belongs in LoginProxy
configuration instead (the project prefers central enforcement).

## 2. Trust boundary: the one thing you must get right

All guarantees rest on **only LoginProxy being able to connect to your
service**. Otherwise anyone can send `X-Auth-User-Id` themselves.

- Listen on a **Unix socket**, mode 0660, in a directory whose group only
  LoginProxy's user belongs to. Upstream config: `upstream:
  "unix:/run/<app>/http.sock"`.
- A loopback TCP port is acceptable only when every local user is trusted
  (any local process can connect). LoginProxy warns about `http://`
  upstreams off loopback.
- Make the listen address configurable; support Unix sockets.
- Do not trust `X-Auth-*` headers from any other path (e.g. a second
  listener for admin or health). If you expose a second listener, it must
  ignore identity headers.

## 3. Request headers you receive

Reserved prefixes: `X-Auth-`, `X-Session-`, `X-LoginProxy-` (case-
insensitive; `_` and `.` count as `-`). LoginProxy strips client copies and
strips them from your responses too (except the session-variable patch).
You never see LoginProxy cookies or `lpt1_` bearer tokens.

| Header | Value |
|---|---|
| `X-Auth-User-Id` | user UUID (canonical lower-case v4). Absent = anonymous |
| `X-Auth-Session-Id` | session UUID, or access-token UUID. Stable for the session's life |
| `X-Auth-Credential` | `session` \| `access_token` |
| `X-Auth-User-Kind` | `person` \| `service` |
| `X-Auth-Methods` | comma list: `pwd`, `otp`, `rec`, `pop` (passkey); `token` (admin-issued token) or `key` (SSH key login) |
| `X-Forwarded-For` / `-Proto` / `-Host`, `Host` | client address, scheme, original host |
| `X-LoginProxy-Session-Data` / `-Version` | session variables, if enabled (§9) |

Parsing rules:

- The four identity headers (`User-Id`, `Session-Id`, `Credential`,
  `User-Kind`) are all present or all absent. Partially present or
  malformed → reject (500/400), **do not** treat as anonymous.
- Validate UUIDs strictly; unknown enum values → reject.
- `X-Auth-Methods` is for step-up decisions (e.g. require `pop` or `otp`
  for a sensitive admin page). Treat unknown tokens in the list as
  unknown, not as stronger.

## 4. Identity design rules

- **Primary key for users = `X-Auth-User-Id`.** Never reused, survives
  renames. You never get the username; do not ask LoginProxy for it.
- **Display names / handles / emails** are application data. Ask the user
  on first visit and store against the UUID. Do not use the sign-in
  username as a public handle.
- **Onboarding is lazy and idempotent.** Any unrecognised UUID on any
  request is a user to onboard (default profile, a "choose a handle"
  page, or refuse). This covers failed profile creation after registration
  and users arriving via single sign-on from another app in the scope.
  Use `INSERT … ON CONFLICT DO NOTHING`-style creation.
- Deleting your profile does not delete the LoginProxy account, and vice
  versa: there are no deletion callbacks. Design for orphans on both
  sides.
- **Agents and scripts are `X-Auth-User-Kind: service`.** Model them as
  first-class principals (own permissions, attribution, rate limits),
  not as impersonated humans. If an agent acts for a person, model the
  delegation in your service's data.
- An authenticated identity is not membership. Every user in the realm
  can reach you (unless LoginProxy limits them); decide in your service
  whether this UUID is a member of the thing it asks for.

## 5. Application configuration (what to ask the operator for)

You do not write LoginProxy config, but you should tell the operator what
your service needs. Minimal shape:

```yaml
applications:
  myapp:
    session_scope: main          # SSO domain; apps in a scope share sessions
    authentication: required     # none | optional | required
    login_redirect: "/login"     # required mode: anonymous GET/HEAD → 302 /login?next=…
    public_paths: ["/static/", "/healthz"]   # trailing slash = prefix
    endpoints:                   # LoginProxy performs these, then forwards
      login: "POST /login"
      logout: "POST /logout"
      logout_all: "POST /logout-all"
      password: "POST /password"
      register: "POST /register"           # realm needs registration: invitation
      mfa_setup: "GET /mfa/setup"          # TOTP realms; answered by LoginProxy
      passkey: "POST /.auth/passkey"       # passkey realms; answered by LoginProxy
      key_login: "POST /.auth/key"         # SSH key login; needs access_tokens
    access_tokens: true          # accept lpt1_ bearer tokens
    session_variables: {enabled: true, max_bytes: 4096}
    capabilities: [invitation.create, invitation.list, invitation.revoke,
                   session.status, session.variables]
    # trusted_origins: ["https://other.example"]
    # cross_origin_protection: sessions   # or: endpoints (then you do CSRF)
routes:
  myapp: {application: myapp, upstream: "unix:/run/myapp/http.sock"}
```

Choosing the policy:

- `required` whenever the whole service is for signed-in users. It is
  defence in depth: an authz bug in the service cannot expose data to
  anonymous callers. Non-`GET`/`HEAD` anonymous requests get 401.
- `optional` when anonymous users see something. Then **every** handler
  must branch on presence of identity.
- `none` only for fully public services.

Several routes can map to one application (e.g. API, media, websocket
servers); they share policy, scope and session variables.

Realm-level choices (operator's, but they shape your UI): `authentication:
password | password+totp | totp`, `passkeys: {enabled, passwordless}`,
`registration: admin | invitation`, password/username length limits.

## 6. Authentication endpoints: the pattern

LoginProxy intercepts `POST` on the configured path, performs the
operation, removes credential fields, and **then** forwards the request to
you with the outcome. Your handler only renders. The session/cookie has
already changed; your error response does not undo it.

Forwarded headers:

| Header | Values |
|---|---|
| `X-Auth-Operation` | `login`, `logout`, `logout_all`, `password`, `register` |
| `X-Auth-Result` | `success` \| `failure` \| `pending` |
| `X-Auth-Pending` | `totp`, `totp_enrollment`, `second_factor`, `factor_enrollment` |
| `X-Auth-Factors` | with pending: `totp`, `passkey`, `totp,passkey` |
| `X-Auth-Result-Reason` | `invalid_credentials`, `unauthenticated`, `password_policy`, `invalid_invitation`, `username_unavailable`, `invalid_username`, `invalid_code`, `pending_expired`, `enrollment_closed`, `invalid_passkey` |
| `X-Auth-Result-Detail` | rule for `password_policy` / `invalid_username` (`too_short`, `too_long`, `blank`, `same_as_username`, `invalid_characters`, `invalid_encoding`) |
| `X-Auth-Ended-Session-Id`, `X-Auth-Ended-User-Id` | logout: clean up per-session data |
| `X-Auth-Invitation-Id` | successful registration |
| `X-Auth-Recovery-Codes` | `available` after completing an MFA enrollment |

Handler rules:

1. Missing `X-Auth-Operation` on an endpoint path → misconfiguration;
   refuse (500). Never process credentials yourself.
2. Only `success` means signed in. `failure`, `pending`, and any unknown
   value or unknown `X-Auth-Pending` stage → not signed in. This is what
   keeps older apps safe when new factors appear.
3. Login failure carries **no identity headers** even if an older session
   is still valid. Show a generic "incorrect username or password".
4. Success → `303` to a safe `next`. Validate `next` yourself: plain
   same-site path only, starts with a single `/`, no `//`, no backslash,
   no control characters. Copy `localPath` from `examples/refapp/auth.go`.
5. Non-credential form fields pass through unchanged, so your own `next`,
   CSRF token, display name on registration, etc. reach you. Credential
   fields (`username`, `password`, `remember`, `otp`, `recovery_code`,
   `invitation`, `passkey`, `current_password`, `new_password`) are
   removed.
6. Bodies: form-urlencoded or JSON object, ≤ 64 KiB, no duplicate fields.
   Malformed ones never reach you (400/413/415 from LoginProxy).

Sign-in pages are served by your service on its own host (cookies are
host-only). A pure-API service on its own host can have NGINX route
`/login` on that host to another app in the scope that renders the form.

### State machine for MFA realms

Keep a hidden field on every intermediate page naming the page (`step=code`
/ `step=enroll`) and the factors offered: failure responses do not repeat
`X-Auth-Pending`/`X-Auth-Factors`, so you must re-render from your own
field.

```
POST login {username,password}
  failure/invalid_credentials            → login page
  success                                → done (no MFA, or none needed)
  pending/totp                           → code page
  pending/second_factor + Factors        → page offering code and/or passkey
  pending/totp_enrollment                → enrollment page (QR from mfa_setup)
  pending/factor_enrollment + Factors    → enrollment page offering QR or passkey
POST login {otp} | {recovery_code} | {passkey}   (same endpoint, no username/password)
  success                                → done; if Recovery-Codes: available,
                                           link GET <mfa_setup>?format=recovery-codes (once, 10 min)
  failure/invalid_code | invalid_passkey → same page again
  failure/pending_expired | invalid_credentials → back to step 1
  429 Retry-After                        → locked out (per account, persistent, up to 1 day)
```

- Pending lasts 5 minutes / 5 attempts, held in LoginProxy's own cookie.
- `recovery_code` → `pending` enrollment (replaces all factors).
- `totp` realms: one step, `{username, otp}`; `{username, recovery_code}` →
  enrollment. No `password` endpoint.
- Enrollment invitation (admin-issued, for lost devices): login form posts
  `{username, invitation}` (token from the URL fragment) → enrollment.
- `enrollment_closed` → tell the user to contact an administrator.
- `mfa_setup` GET (answered by LoginProxy): SVG QR (default),
  `?format=uri` (otpauth link for phones), `?format=text` (base32),
  `?format=recovery-codes` (after completion). 404 when nothing pending.
- Registration in MFA realms: step 1 posts `{username, password?,
  invitation, ...own fields}` → `pending` enrollment; the account is only
  created when the first `otp`/`passkey` is posted to `register`. Own
  fields arrive with step 1 only: stash them (e.g. in a short-lived
  server-side record keyed by something in the form), or collect them
  during onboarding instead (simpler, recommended).
- `password` operation in `password+totp` realms also needs `otp`, or
  `passkey` from `LoginProxyPasskey.passwordProof()`.

### Passkeys

- Include `<script src="<passkey endpoint path>"></script>`; it defines
  `LoginProxyPasskey` with `supported()`, `signIn(form, {conditional})`,
  `enroll(form)`, `add(name)`, `passwordProof()`, `list()`,
  `rename(id, name)`, `remove(id)`. Errors are `PasskeyError` with
  `.reason`.
- `signIn`/`enroll` post a new form to `form.action` carrying your
  non-credential fields plus `passkey`. Your handler sees the normal
  `X-Auth-Result`.
- Conditional UI: username input with `autocomplete="username webauthn"`
  and `signIn(form, {conditional: true})` on page load.
- Passwordless success → `X-Auth-Methods: pop`; second step → `pwd,pop`.
- `add`/`remove` need a login within 10 minutes; on
  `reauthentication_required`, send the user through login with `next`
  back to the passkey page. `remove` may fail with `last_factor`.
- Provide a "manage passkeys" page (list/add/rename/remove) in
  passkey-enabled realms.
- Your CSP must allow that same-origin script; it is served by
  LoginProxy on your host.

## 7. Cross-origin protection and HTTP semantics

- Session-cookie requests with unsafe methods (anything but
  `GET`/`HEAD`/`OPTIONS`) or protocol upgrades (WebSocket) are refused 403
  unless `Sec-Fetch-Site` is `same-origin`/`none` (or, absent that, `Origin`
  matches `Host`), or the origin is in `trusted_origins`. Same-site
  sibling subdomains are refused too.
- Consequences for design:
  - **Never change state on `GET`.** `SameSite=Lax` cookies ride on
    cross-site top-level GETs, and LoginProxy cannot protect them.
  - You generally do not need your own CSRF tokens (keep them if you
    like; they pass through).
  - A browser frontend on a different origin calling your API with the
    session needs `trusted_origins`. Prefer serving the frontend and API
    from the same origin.
  - Token and anonymous requests are not origin-checked.
- Caching: LoginProxy adds `Cache-Control: private` to authenticated
  responses lacking one, and `no-store` to auth responses. Set your own if
  you need different behaviour (e.g. public static assets).
- Streaming is transparent: large uploads/downloads, ranges, SSE, long
  polling, WebSockets all work. No response timeout by default; don't add
  buffering assumptions.
- Absolute URLs: your service sees only its socket. Make the public base
  URL configurable; `X-Forwarded-Proto` and `Host` are available.
- Do not emit `X-Auth-*`/`X-Session-*`/`X-LoginProxy-*` headers or
  `Set-Cookie` for LoginProxy's cookie names (`__Host-lp-*`, `lp-*`); they
  are dropped.

## 8. Programmatic clients: tokens and key login

- Clients send `Authorization: Bearer lpt1_…`. Requires `access_tokens:
  true`. LoginProxy strips it and forwards identity with
  `X-Auth-Credential: access_token`; `X-Auth-Session-Id` is the token's
  UUID.
- Your own `Authorization` schemes pass through untouched, but behind
  LoginProxy you should not need them. Do **not** build your own API-key
  system for users or agents.
- Tokens: issued by admins (`loginproxyctl token create --realm R --scope
  S [--app A] --expires 90d ACCOUNT`), bound to one scope, optionally to
  apps, default 90 days, revocable. Refusals are answered by LoginProxy
  (401 `invalid_token`, 403 `insufficient_scope`).
- Key login (preferred for machines with `ssh-keygen`): `GET
  <key_login>` → `{"challenge":"lpc1_…","expires_in":120}`; sign with
  `ssh-keygen -Y sign -n loginproxy`; `POST {challenge, signature}` →
  `{"access_token","token_type","expires_in":3600,"token_id"}`. On 401
  `invalid_token`, repeat. `X-Auth-Methods: key`.
- If you ship a CLI or agent client for your service, implement: token
  from env/file, or key login with automatic re-login on 401. Never
  username/password from scripts.
- Tokens are unaffected by realm MFA; session variables are not available
  to token requests.

## 9. Per-session state

Three options, pick the smallest that fits:

1. **Nothing**: most services need no session state beyond the UUIDs.
2. **Session variables** (≤ 8 KiB, flat JSON of string/number/bool, app-
   private, browser sessions only): language, current workspace, UI
   filters.
   - Read `X-LoginProxy-Session-Data` (base64url JSON, no padding) and
     `X-LoginProxy-Session-Version`.
   - Write by adding `X-LoginProxy-Session-Patch: <base64url merge patch>`
     (`null` deletes) and optionally `X-LoginProxy-Session-If-Version: n`
     to a response. Only when the version header was present.
   - A patch that cannot be applied **replaces your response** (502
     malformed/not enabled, 409 stale version or ended session, 503
     storage). Don't patch on responses you cannot afford to lose; don't
     store secrets (every server of the app sees them).
   - Also via the application API (`session.variables` capability) for
     background jobs.
3. **Your own store keyed by `X-Auth-Session-Id`**, for anything larger.
   Clean up on `X-Auth-Ended-Session-Id` (logout) and periodically via
   `GET /v1/sessions/{id}` (`session.status`), since expiry and
   revocation elsewhere produce no callback.

Persistent preferences belong to the user UUID in your DB, not to the
session.

## 10. Application API

Unix socket (`application_api.socket`), never public. `Authorization:
Bearer lpk1_…` (issued by `loginproxyctl app key create APP`; treat like a
DB password; load from a file or systemd credential). Capabilities come
from LoginProxy config.

| Request | Capability |
|---|---|
| `GET /v1/application` | — (self-description; good startup check) |
| `POST /v1/invitations {name?, expires_in?, max_uses?}` → `{invitation, token}` | `invitation.create` |
| `GET /v1/invitations[?inactive=true]`, `GET /v1/invitations/{id}` | `invitation.list` |
| `DELETE /v1/invitations/{id}` | `invitation.revoke` |
| `GET /v1/sessions/{id}` | `session.status` |
| `GET`/`PATCH /v1/sessions/{id}/variables` | `session.variables` |

- Invitations from an app: valid only at that app's `register` endpoint,
  ≤ 30 days (default 7), ≤ 100 uses (default 1), ≤ 1,000 active per app.
  The token is returned once; deliver it yourself as
  `https://<host>/register#<token>` (fragment keeps it out of logs) and
  have the page copy it into the form's `invitation` field. LoginProxy
  sends no email and does not know who was invited: track that yourself,
  keyed by invitation ID; correlate on `X-Auth-Invitation-Id` at
  registration and `user_ids` from `GET /v1/invitations/{id}`.
- Errors: `{"error":{"code","reason?","message"}}`; 401, 403
  `capability_required`, 404, 409 `version_conflict`, 422.

## 11. Architecture guidance

- **Backends stay out of LoginProxy.** Databases and data services your
  app uses (e.g. VaultDB) are never LoginProxy routes. Your service
  authorises the user, then calls the backend with its *own* credential,
  and records the user UUID itself if attribution is needed.
- **Realm and scope choices** (advise the operator):
  - Same user population → same realm. Different populations (staff vs
    public community) → different realms.
  - Share a scope only between apps of similar sensitivity; a separate
    scope for high-value apps. SSO works only on one host.
  - Multi-tenant designs (e.g. one workspace per tenant): membership is
    your data, not a realm, unless tenants must be fully isolated
    populations (then a realm and scope per tenant, which is heavier to
    operate).
- **Step-up**: for sensitive actions, check `X-Auth-Methods` and, if too
  weak, send the user through login again. "Recent login" is not exposed
  as a header; LoginProxy enforces recency only for passkey management.
- **Authorisation**: implement roles/ACLs in your service keyed by user
  UUID. Bootstrap the first admin by configuration (a UUID in your
  config), not by "first user to sign in".
- **Audit**: log user UUID, session UUID and kind; never expect or log
  usernames or credentials.
- **Health checks**: put them in `public_paths` or on a separate,
  identity-ignoring listener.
- **Testing**: in tests, inject identity headers directly (your service
  trusts its socket); also test that partial/malformed identity headers
  are rejected and that `X-Auth-Result` values other than `success` are
  not-signed-in. For an end-to-end run, follow `make build` and
  `examples/deployment/check.sh`, or the README's "Try it" setup with
  `examples/refapp` standing in.
- **Things that are not supported** (don't design around them): open
  self-registration without invitations, anonymous sessions, email
  sending or verification, social login/OIDC/SAML/LDAP, roles in
  LoginProxy, user lookup by username, account-deletion webhooks,
  clustering (one LoginProxy server, SQLite).

## 12. Checklist for a new service

- [ ] Listens on a Unix socket reachable only by LoginProxy's group.
- [ ] Reads the four identity headers together; rejects partial/malformed.
- [ ] Keys users by `X-Auth-User-Id`; lazy, idempotent onboarding;
      display names are app data.
- [ ] Treats `service` users as agents with their own permissions.
- [ ] Authorisation in the service; LoginProxy policy `required` where
      possible.
- [ ] Sign-in/out/password/register pages that render `X-Auth-Result`,
      refuse requests lacking `X-Auth-Operation`, validate `next`.
- [ ] MFA/passkey pages if the realm uses them; unknown pending stages
      treated as not signed in; hidden step/factor fields.
- [ ] No state changes on `GET`; frontend and API on one origin.
- [ ] No own password, cookie-session, API-key, TOTP or WebAuthn code.
- [ ] Configurable public base URL; no reserved headers emitted.
- [ ] Session data: none, session variables, or own store with cleanup.
- [ ] Application key (if any) loaded from a protected file; only the
      capabilities you use are requested.
- [ ] Tells the operator the exact `applications`/`routes` config needed.
