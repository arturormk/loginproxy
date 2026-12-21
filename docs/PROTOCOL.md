# LoginProxy application protocol

This is the contract between LoginProxy and the applications behind it. It
covers what an application receives and what it must do. The reasons
behind it are in [ADR 0008](adr/0008-sessions-and-cookies.md) and
[ADR 0009](adr/0009-authentication-operations.md),
[ADR 0010](adr/0010-access-tokens-and-service-accounts.md),
[ADR 0011](adr/0011-registration-and-invitations.md),
[ADR 0012](adr/0012-application-api.md),
[ADR 0013](adr/0013-session-variables.md) and
[ADR 0014](adr/0014-cross-origin-protection-for-sessions.md); multi-factor
authentication in [ADR 0020](adr/0020-multi-factor-authentication-totp.md);
passkeys in [ADR 0022](adr/0022-passkeys.md).

Status: Milestone 8 (version 1.0 readiness). Header names are provisional until version 1.0.

## Trust

- Applications must accept connections **only from LoginProxy**, by
  listening on localhost or on a Unix socket that only LoginProxy can
  reach. All of the guarantees below depend on it.
- Every header whose name starts with `X-Auth-`, `X-Session-` or
  `X-LoginProxy-` is reserved. Underscores and dots count as dashes, and
  case is ignored. LoginProxy removes such headers from client requests and
  sets only the ones described here. It also removes them from application
  responses, so applications cannot emit them either.
- Applications never receive LoginProxy's session cookies or access
  tokens. Any `Set-Cookie` they send for such a cookie is dropped.

## Headers on every request

| Header | Meaning |
|---|---|
| `X-Auth-User-Id` | UUID of the authenticated user; absent for anonymous requests |
| `X-Auth-Session-Id` | UUID of the session, or of the access token; stable for its lifetime, including token rotations |
| `X-Auth-Credential` | `session` (browser cookie) or `access_token` (bearer token) |
| `X-Auth-User-Kind` | `person` or `service` (a service account, which only uses access tokens) |
| `X-Auth-Methods` | how the credential was authenticated: `pwd`, `otp`, `rec` (a recovery code), `pop` (a passkey), comma-separated; `token` for access tokens an administrator issued, `key` for those a machine obtained with its SSH key |
| `X-Forwarded-For` | the client address, as one entry |
| `X-Forwarded-Proto` | `http` or `https`, as seen by the ingress |
| `X-Forwarded-Host` | the original `Host` (also kept in `Host`) |

The identity headers are present together or not at all.

The user UUID is stable for the lifetime of the account, including renames.
It is never reused. Use it as the key for anything the application stores
per user.

Each session is unique to one realm and one scope. The same browser may
hold sessions in several scopes. Applications in one scope share sessions,
which is how single sign-on works.

## Access tokens

Programmatic clients such as scripts, command-line tools, AI agents and
service accounts authenticate with `Authorization: Bearer lpt1_…`. This
works only in applications configured with `access_tokens: true`.

- Administrators issue tokens with `loginproxyctl token create`. Each
  token belongs to one account and one session scope, and may be limited
  to some of the scope's applications.
- The application sees the same identity headers as for a browser, with
  `X-Auth-Credential: access_token`. The token's own UUID serves as the
  session ID.
- LoginProxy removes its tokens from `Authorization` before forwarding.
  Other `Authorization` values, such as an application's own bearer tokens
  or Basic credentials, pass through unchanged.
- If a request carries both a token and a session cookie, the token
  decides the identity.
- A presented token that is not accepted is answered by LoginProxy:

  | Status | When |
  |---|---|
  | `401` + `WWW-Authenticate: Bearer error="invalid_token"` | the token is invalid, expired or revoked, or the application does not accept tokens |
  | `403` + `error="insufficient_scope"` | the token belongs to another scope or application |
  | `400` | the request also carries another `Authorization` value, or it is sent to an authentication endpoint |

### Key login for machines

A service account can have SSH public keys instead of, or as well as,
long-lived tokens (ADR 0021). The machine keeps the private key and
exchanges a signed challenge for a short-lived access token. It needs no
clock and no library beyond `ssh-keygen` (OpenSSH 8.1 or later).

- Configure `endpoints.key_login: "POST /path"` in an application with
  `access_tokens: true`. LoginProxy answers both methods on that path
  itself, as JSON, and never forwards them.
- Register keys with `loginproxyctl key add --realm R ACCOUNT FILE`.
  Accepted: Ed25519, ECDSA, FIDO hardware keys (`sk-…`) and RSA of at
  least 3072 bits. A key belongs to one account of a realm.
- **`GET /path`** returns `{"challenge": "lpc1_…", "expires_in": 120}`.
  A challenge is valid for 2 minutes, once, at this application's
  endpoint.
- **`POST /path`** with `challenge` and `signature`, JSON or form-encoded.
  The signature is the output of
  `printf %s "$challenge" | ssh-keygen -Y sign -n loginproxy -f KEY`.

  | Status | Body |
  |---|---|
  | `200` | `{"access_token": "lpt1_…", "token_type": "Bearer", "expires_in": 3600, "token_id": "…"}` |
  | `400` | `{"error": "invalid_challenge"}`: unknown, expired or already used; get a new one. `invalid_request`: malformed body |
  | `401` | `{"error": "invalid_credentials"}`: bad signature or namespace, unknown key, or an account that is disabled or not a service account |
  | `429` | `{"error": "rate_limited"}` with `Retry-After`: too many failures from the client address |
  | `503` | `{"error": "temporarily_unavailable"}` |

- The token is valid in every application of the scope that accepts
  tokens, for `session_scopes.<scope>.key_token_lifetime` (default 1h).
  Requests carry `X-Auth-Methods: key`.
- When a request answers `401 error="invalid_token"`, sign in again. The
  machine does not need to track the expiry.
- Removing the key revokes every token obtained with it.

```sh
url=https://api.example.org/.auth/key
c=$(curl -fsS "$url" | jq -r .challenge)
printf %s "$c" | ssh-keygen -Y sign -n loginproxy -f /etc/machine/id_ed25519 -q > /tmp/sig
TOKEN=$(curl -fsS "$url" --data-urlencode "challenge=$c" --data-urlencode "signature@/tmp/sig" |
  jq -r .access_token)
```

## Authentication policy

Each application has one policy:

- **`none`**: no identity headers.
- **`optional`**: identity headers when the browser has a valid session.
  The application decides what anonymous users may do.
- **`required`**: anonymous requests never reach the application, except
  for the configured `public_paths`, the login page (`login_redirect`) and
  the authentication endpoints.
  - LoginProxy answers anonymous `GET`/`HEAD` requests with
    `302 Location: <login_redirect>?next=<URI>` when `login_redirect` is
    configured.
  - Everything else gets `401`.
  - LoginProxy replaces a `next` that starts with `//` with `/`, but an
    application that redirects to a `next` it received must still accept
    only plain same-site paths. That means rejecting control characters
    (browsers delete tabs and newlines, so `/<TAB>/evil` becomes `//evil`)
    and backslashes. See `localPath` in `examples/refapp/auth.go`.

## Authentication endpoints

An application can offer up to five endpoints, which the operator
configures as `"POST /path"`. LoginProxy carries out the operation **before**
forwarding the request. The application only renders the result. By the
time the application sees the request, the session and the cookie have
already changed, and an error response from the application does not undo
that.

The forwarded request carries:

| Header | Values |
|---|---|
| `X-Auth-Operation` | `login`, `logout`, `logout_all`, `password`, `register` |
| `X-Auth-Result` | `success` or `failure`; `pending` in realms with [multi-factor authentication](#multi-factor-authentication) |
| `X-Auth-Pending` | with `pending`: `totp` or `totp_enrollment`; with [passkeys](#passkeys) also `second_factor` or `factor_enrollment` |
| `X-Auth-Factors` | with `pending`, the factors the step accepts: `totp`, `passkey` or `totp,passkey` |
| `X-Auth-Result-Reason` | on failure: `invalid_credentials`, `unauthenticated`, `password_policy`, `invalid_invitation`, `username_unavailable`, `invalid_username`; with MFA also `invalid_code`, `pending_expired`, `enrollment_closed`; with passkeys `invalid_passkey` |
| `X-Auth-Result-Detail` | for `password_policy`: `too_short`, `too_long`, `blank`, `same_as_username`, `invalid_characters`, `invalid_encoding`; for `invalid_username`: `too_short`, `too_long`, `invalid_characters` |
| `X-Auth-Ended-Session-Id`, `X-Auth-Ended-User-Id` | on logout: the session that ended |
| `X-Auth-Invitation-Id` | on successful registration: the UUID of the invitation used (never its token) |
| `X-Auth-Recovery-Codes` | `available` on the login that completes an MFA enrollment |

A request to an endpoint that lacks `X-Auth-Operation` did not pass through
LoginProxy's endpoint handling, which means the deployment is
misconfigured. Refuse it.

Treat any `X-Auth-Result` other than `success` as "not logged in".
In realms with [multi-factor authentication](#multi-factor-authentication)
there is a third value, `pending`.

### Request bodies

- Bodies are `application/x-www-form-urlencoded` or a JSON object, up to
  64 KiB.
- LoginProxy removes the credential fields and forwards **all other
  fields unchanged**. A form can therefore carry its own data, such as a
  `next` URL or a CSRF token of the application's own.
- Malformed bodies are answered by LoginProxy (400, 413 or 415) and never
  reach the application. Malformed means:
  - duplicate fields
  - credential field names in a different case
  - wrong types, for example a number where the password should be

| Operation | Credential fields (removed) |
|---|---|
| `login` | `username`, `password` (strings); `remember` (JSON boolean, or form `on`/`true`/`1`/`false`/`0`); with MFA also `otp`, `recovery_code`; with passkeys `passkey` |
| `logout`, `logout_all` | none; the body may be empty |
| `password` | `current_password`, `new_password` (strings); with MFA also `otp`, or `passkey` |
| `register` | `username`, `password`, `invitation` (strings); `remember` (as for login); with MFA `otp`, or `passkey` |

### login

- **Success:** headers carry the **new** identity, `X-Auth-User-Id` and
  `X-Auth-Session-Id`. Any previous session in the scope has ended.
  Typical response: `303 See Other` to the page the user came from.
- **Failure:** `invalid_credentials`. There are **no identity headers**,
  even if the browser still has a valid session from before. That session
  stays valid. Show a generic "incorrect username or password" message.
  LoginProxy deliberately does not reveal whether the account exists or is
  disabled.

### logout

- Always `success`, even without a session.
- `X-Auth-User-Id` is absent. The ended session, if there was one, is in
  `X-Auth-Ended-Session-Id` and `X-Auth-Ended-User-Id`, so the application
  can discard its own per-session data.

### logout_all

Ends every session of the user in the realm, including sessions in other
scopes.

- **Success:** as for logout.
- **Failure:** `unauthenticated` if there was no session.

### password

- **Failure:**
  - `unauthenticated` if there is no session.
  - `invalid_credentials` if the current password is wrong. Identity
    headers are present.
  - `password_policy` with `X-Auth-Result-Detail` if the new password is
    not acceptable.
- **Success:** every other session of the user has ended. The current
  session continues; its token was replaced and the new cookie is in the
  response.

### register

Available only in realms configured with `registration: invitation`.
Invitations come from administrators (`loginproxyctl invitation create`)
or from applications with the `invitation.create` capability (see
[Application API](#application-api)).

- **Success:** LoginProxy has created the account, consumed one use of the
  invitation and started a session, exactly as a login does. The headers
  carry the new identity and `X-Auth-Invitation-Id`. The body holds the
  application's own fields, for example a display name: create the
  profile from them.
- **Failure:** there are **no identity headers**, and any session the
  browser already had is left untouched.
  - `invalid_invitation`: the invitation is missing, unknown, expired,
    used up, revoked or meant for another application. LoginProxy does not
    say which. This failure comes before any other check, so a visitor
    without a valid invitation learns nothing about usernames.
  - `username_unavailable`: the name is taken. Ask for another.
  - `invalid_username` or `password_policy`, with the rule in
    `X-Auth-Result-Detail`.

**Invitation links.** Put the token in the URL fragment, as in
`https://app.example/register#lpi1_…`, and have the page copy it into
the form's `invitation` field. Browsers never send fragments to servers,
so the token stays out of access logs and `Referer` headers. See
`examples/refapp/auth.go`.

### Onboarding

Creating an account in LoginProxy and creating a profile in your
application are separate steps (BLUEPRINT §21), and nothing makes them
atomic. Therefore:

- Create profiles **idempotently**, keyed by `X-Auth-User-Id`.
- Treat **any** user UUID you do not recognise, on any request, as a user
  to onboard. Create a default profile, ask for details, or refuse access:
  that is the application's decision. It covers two cases:
  - a profile creation that failed after a successful registration
  - users who registered through another application in the realm and
    reach yours through single sign-on
- Deleting your profile does not delete the LoginProxy account.

### Refusals made by LoginProxy

These responses come from LoginProxy itself and never reach the
application:

| Status | When |
|---|---|
| 400 / 413 / 415 | malformed authentication request |
| 401 / 403 + `WWW-Authenticate: Bearer …` | access token not accepted (see above) |
| 401 / 302 | anonymous request in `required` mode |
| 403 | cross-origin request to an authentication endpoint, or with a session cookie and an unsafe method or a protocol upgrade (see below) |
| 429 + `Retry-After` | too many failed attempts from the client address or for the account |
| 503 | the session or account store is unavailable; never downgraded to anonymous |

### Cross-origin requests with a session

A session cookie is sent by the browser on its own, so LoginProxy makes
sure that requests it authenticates really come from your pages
([ADR 0014](adr/0014-cross-origin-protection-for-sessions.md)). A
request with a session cookie and a method other than `GET`, `HEAD` or
`OPTIONS`, or a protocol upgrade such as a WebSocket handshake, is
refused with `403` when:

- its `Sec-Fetch-Site` is anything but `same-origin` or `none`, which
  includes `same-site` requests from sibling subdomains; or
- without `Sec-Fetch-Site`, its `Origin` does not match `Host`,

unless the origin is listed in `trusted_origins`. Requests without either
header (non-browser clients), access-token requests and anonymous
requests are not checked.

- Keep state-changing operations off `GET`; LoginProxy cannot protect
  them.
- `cross_origin_protection: endpoints` turns this off for an application,
  leaving only authentication endpoints checked. The application must
  then protect its own state-changing routes.

## Multi-factor authentication

The protocol decided in
[ADR 0020](adr/0020-multi-factor-authentication-totp.md).

Applications see it only through the headers and fields below; the
secrets and codes never reach them. The reference app
(`examples/refapp`, run with `-auth password+totp` or `-auth totp`) has
every page this section asks for.

### Realm policy

Each realm sets `authentication`:

| Value | Login requires |
|---|---|
| `password` (default) | a password, as described above |
| `password+totp` | a password, then a TOTP code (two-step login) |
| `totp` | a username and a TOTP code; accounts have no password |

Codes come from any standard TOTP authenticator app, such as Microsoft
Authenticator or Synology Secure SignIn. Access tokens are unaffected.

### New headers and values

| Header | Values |
|---|---|
| `X-Auth-Result` | adds `pending`: the login is not finished, and no session exists yet |
| `X-Auth-Pending` | with `pending`: `totp` (ask for a code) or `totp_enrollment` (show the enrollment page) |
| `X-Auth-Result-Reason` | adds `invalid_code`, `pending_expired`, `enrollment_closed`; and `invalid_invitation` for `login` |
| `X-Auth-Methods` | on every session-authenticated request: comma-separated `pwd`, `otp`, `rec` (recovery code), `pop` (a [passkey](#passkeys)); `token` or `key` for access tokens |
| `X-Auth-Recovery-Codes` | `available` on the success that completes an enrollment |

| Operation | Credential fields added (removed before forwarding) |
|---|---|
| `login` | `otp`, `recovery_code`, `invitation` (strings) |
| `register` | `otp` (string) |
| `password` | `otp` (string), in `password+totp` realms |

In `totp` realms the configuration refuses a `password` endpoint, and
`register` takes no `password`.

### Two-step login (`password+totp`)

1. **Step 1:** the form POSTs `username` and `password` to `login`.
   - A wrong password still gives `failure / invalid_credentials`.
   - A correct one gives `X-Auth-Result: pending`. There are **no
     identity headers** and no session yet. LoginProxy sets its own
     short-lived pending cookie (5 minutes, 5 attempts).
   - Render a code entry page (`X-Auth-Pending: totp`) or an enrollment
     page (`totp_enrollment`).
2. **Step 2:** the page POSTs `otp` (or `recovery_code`) to the **same**
   `login` endpoint, with no `username` or `password`.
   - **Success** is a normal login: new identity headers, and any previous
     session in the scope has ended. `remember` is taken from step 1.
   - **`invalid_code`:** show the code page again.
   - **`pending_expired`:** send the user back to step 1. This is also
     the answer when the browser has no pending login, or one started by
     another application.
   - **`invalid_credentials`:** the account was disabled or changed
     between the steps; send the user back to step 1.
   - **429** with `Retry-After`: too many wrong codes. The lockout is per
     account, grows up to a day, and survives restarts.

A body containing `username` and `password` always starts again at
step 1, and replaces any pending login. A body mixing step 1 and step 2
fields, or sending both `otp` and `recovery_code`, is rejected with 400.
`remember` belongs to step 1.

The pending cookie is named after the scope's session cookie with
`-pending` appended (`__Host-lp-<scope>-pending`). It is `HttpOnly` and
`SameSite=Strict`, never forwarded, and applications cannot set it.

A valid `recovery_code` leads to `pending / totp_enrollment`: the user
sets up a new authenticator, which replaces the old one. A login that
replaces an authenticator, through a recovery code or an enrollment
invitation, also ends every other session of the account, as a password
change does.

### Code-only login (`totp`)

- The form POSTs `username` and `otp` to `login`, and login takes a
  single step. A wrong code, an unknown username and an account without
  an authenticator all give `failure / invalid_credentials`. A `password`
  field is rejected with 400.
- `username` and `recovery_code` lead to `pending / totp_enrollment`: the
  user sets up a new authenticator, then POSTs its first `otp`.
- Repeated wrong codes lock the account for a growing time, up to a day;
  LoginProxy answers such attempts with 429. The lockout is per account
  and survives restarts.
- An account gets its first authenticator through an enrollment
  invitation or a registration (below).

### Enrollment

LoginProxy generates the authenticator secret and shows it only to the
browser. Your application's server never receives it.

- Configure `endpoints.mfa_setup: "GET /path"`. LoginProxy answers this
  path itself; it never reaches the application.
  - **During `pending / totp_enrollment`:**
    - `GET /path` (or `?format=svg`) returns an SVG QR code to show in
      an `<img>`.
    - `GET /path?format=uri` returns the `otpauth://` URI as text. On a
      phone, a link to it can open the authenticator app directly.
    - `GET /path?format=text` returns the secret as grouped base32 text,
      for users who cannot scan.
    - Without an enrollment in progress the answer is 404.
  - **After the success that completes enrollment:** when the response
    carries `X-Auth-Recovery-Codes: available`, link to
    `GET /path?format=recovery-codes`. It shows the recovery codes once,
    within 10 minutes. Tell the user to save them.
- The user confirms the enrollment by POSTing the first code as `otp` to
  the endpoint that started the flow. A `recovery_code` does not confirm
  an enrollment.
- **Registration** in a TOTP realm checks `username`, `password` (not in
  `totp` realms) and `invitation` as usual, then ends in
  `pending / totp_enrollment` instead of a session. The page POSTs the
  first `otp`, alone, to the `register` endpoint. The account is created
  only then, so an abandoned registration leaves no account and uses no
  invitation. The success response carries `X-Auth-Invitation-Id` as
  usual, and the failures of registration (`invalid_invitation`,
  `username_unavailable`) if the invitation or the name was taken in
  between. Fields other than credentials, such as a display name, are
  forwarded with the first step only.
- **Enrollment invitations** come from administrators
  (`loginproxyctl user mfa invite` or `reset`) and let an existing
  account enroll, for example after a lost phone. The login form POSTs
  `username` and `invitation` (no password), which leads to
  `pending / totp_enrollment`; the new authenticator replaces any old one.
  An invitation that is not valid for that account gives
  `failure / invalid_invitation`. As with registration links, carry the
  token in the URL fragment. A login completed this way reports
  `X-Auth-Methods: otp`.
- **`enrollment_closed`:** the account's enrollment deadline has passed.
  Tell the user to contact an administrator.
- Keep a hidden field on the code and enrollment pages saying which one
  it is: a failure with `invalid_code` carries no `X-Auth-Pending`, and
  the application shows the same page again.

### Password change

In `password+totp` realms the `password` operation also requires `otp`.
Without a valid code, the operation fails with `invalid_code`.

## Passkeys

The protocol decided in [ADR 0022](adr/0022-passkeys.md). Passkeys
(WebAuthn) cannot be phished: the browser binds each response to the
page's origin, and the authenticator uses a passkey only for the domain it
was created for. As with codes, applications never see or verify them.
The reference app (`examples/refapp`, run with `-passkey /.auth/passkey`
and `-passwordless`) has every page this section asks for.

### Configuration

```yaml
realms:
  internal:
    authentication: password+totp
    passkeys: {enabled: true, passwordless: true}
session_scopes:
  main:
    realm: internal
    passkeys:
      rp_id: example.org                    # never change it: every passkey is bound to it
      rp_name: "Example Corp"               # default: the TOTP issuer, or the realm's name
      origins: ["https://app.example.org"]  # default: https://<rp_id>
applications:
  app:
    endpoints: {passkey: "POST /.auth/passkey"}
```

- In `password+totp` realms a passkey can replace the code in the second
  step. With `passwordless`, a passkey alone also signs in.
- In `password` and `totp` realms passkeys are only for passwordless
  sign-in, so `passwordless: true` is required.
- Every origin must be `https://` (or `http://localhost`), on the RP ID or
  a subdomain of it.

### The `passkey` endpoint and the helper script

LoginProxy answers this endpoint itself; nothing is forwarded.

- `GET /path` serves the helper script. Include it in the pages that use
  passkeys: `<script src="/.auth/passkey"></script>`. It defines
  `LoginProxyPasskey`:

  | Function | Does |
  |---|---|
  | `signIn(form, {conditional})` | sign in with a passkey: the second step of the pending login, or a passwordless login. With `conditional: true` it waits for the user to pick a passkey in the autofill of a field with `autocomplete="username webauthn"`; it resolves `false` where the browser cannot |
  | `enroll(form)` | create a passkey as the factor of a pending enrollment |
  | `add(name)` | add a passkey from a signed-in session; resolves to the passkey |
  | `passwordProof()` | resolves to the value to send as `passkey` with a password change |
  | `list()`, `rename(id, name)`, `remove(id)` | manage the signed-in user's passkeys |
  | `supported()` | whether the browser can use passkeys |

  `signIn` and `enroll` post a **new form** to `form`'s action. It carries
  the form's other fields, such as `next` or the application's own CSRF
  token, and the passkey, but never `username`, `password`, `otp`,
  `recovery_code` or `invitation`. `remember` is carried only in a
  passwordless sign-in. The others reject with a `PasskeyError`, whose
  `reason` is the endpoint's error code.

- `POST /path` takes `{"action": …}`, and answers JSON with
  `Cache-Control: no-store`. The helper uses it; applications need not.

  | Action | Requires | Answer |
  |---|---|---|
  | `login_options` | nothing, or a pending second step | `{"mode": "passwordless"` or `"second_factor", "publicKey": {…}}`; 409 `no_ceremony` if neither applies |
  | `enroll_options` | a pending `factor_enrollment` | `{"mode": "enrollment", "publicKey": {…}}` |
  | `password_options` | a session | options for the `password` operation |
  | `add_options`, `add` (`credential`, `name`) | a recent session | options; then the new passkey, 201 |
  | `list` | a session | `{"passkeys": [{id, name, rp_id, synced, created_at, last_used_at, …}]}` |
  | `rename` (`id`, `name`) | a session | the passkey |
  | `remove` (`id`) | a recent session | 204; 409 `last_factor` when a realm that requires a factor would be left without one. Ends the account's other sessions |

  `publicKey` is standard WebAuthn JSON, for
  `PublicKeyCredential.parseCreationOptionsFromJSON` and
  `parseRequestOptionsFromJSON`. Without a session the answer is 401
  `unauthenticated`.

- **A recent session** comes from a login in the last 10 minutes. An older
  one gets 403 `reauthentication_required`: send the user through the
  login page, then back. A stolen session older than that cannot add or
  remove passkeys.

### Login with a passkey

The `login` endpoint takes a new credential field, `passkey`: the JSON of
the browser's `PublicKeyCredential`, as a string. It is sent alone,
except for `remember` in a passwordless login; with `username`,
`password`, `otp`, `recovery_code` or `invitation` the request is
rejected with 400.

| Situation | Result |
|---|---|
| **Passwordless** | success with `X-Auth-Methods: pop`. The passkey must verify its user (PIN or biometrics), so `pop` alone is two factors. Any failure is `failure / invalid_credentials`, as for passwords: nothing tells which accounts exist |
| **Second step**, after a correct password | `X-Auth-Pending: second_factor` when the account has passkeys, with `X-Auth-Factors: passkey` or `totp,passkey`. Offer the factors listed. Success gives `pwd,pop`; a passkey that does not verify gives `failure / invalid_passkey` and counts as a wrong code. Accounts without passkeys still get `X-Auth-Pending: totp` |
| **Enrollment**, in realms with passkeys | `X-Auth-Pending: factor_enrollment` with `X-Auth-Factors: totp,passkey` replaces `totp_enrollment`. Offer both: the QR code and its first code as before, or `LoginProxyPasskey.enroll`. It works the same way for forced enrollment, enrollment invitations, recovery codes and registration (posted to `register`) |

An application written before passkeys treats `second_factor` and
`factor_enrollment` as unknown pending stages, that is, as not signed in.
It fails safe, and its users keep using codes; accounts get passkeys only
through an application that offers them.

As with codes, keep a hidden field saying which page posted, and another
with the factors: a failure carries no `X-Auth-Pending` or
`X-Auth-Factors`. The helper forwards both.

An enrollment reached with a recovery code or an enrollment invitation
replaces **all** the account's factors: the authenticator app, every
passkey and the recovery codes.

### Password change

In `password+totp` realms with passkeys, the `password` operation takes
`passkey` (from `LoginProxyPasskey.passwordProof()`) instead of `otp`.
Sending both is rejected with 400; a passkey that does not verify gives
`failure / invalid_passkey`.

## Session variables

An application can keep a few bytes of state with each browser session,
such as a language, the current workspace or a filter, without a session
store of its own. Enable it per application:

```yaml
session_variables: {enabled: true, max_bytes: 4096}   # 256 to 8192
```

**What you receive.** Every request with a live browser session carries:

| Header | Meaning |
|---|---|
| `X-LoginProxy-Session-Data` | your variables: a JSON object, base64url-encoded without padding (`e30` is `{}`) |
| `X-LoginProxy-Session-Version` | the namespace's version: 0 if never written, then +1 per change |

- Anonymous requests and access-token requests carry neither header. When
  the version header is absent, you must not send a patch.
- The namespace belongs to the application. Every route of the
  application sees it, and no other application does, even with single
  sign-on.

**Changing them.** Add a merge patch to the response:

```
X-LoginProxy-Session-Patch: <base64url of {"lang":"fr","draft":null}>
X-LoginProxy-Session-If-Version: 7          optional
```

- Keys you name are set. A `null` deletes a key, and keys you leave out
  are kept.
- Keys are 1 to 64 characters among `A-Z a-z 0-9 _ . -`. Values are
  strings, numbers or booleans: no objects, no arrays.
- The limit applies to the compact JSON of the whole namespace after the
  patch. Base64 padding is accepted.
- **Concurrent requests:** patches that touch different keys all apply.
  For the same key, the last one wins. Send `If-Version` with the version
  you received to apply a patch only if nothing changed in between.
- LoginProxy applies the patch before the response leaves, and removes
  both headers. Patches in trailers or 1xx responses are ignored.
- A patch on a login or registration response applies to the session
  that the operation just created.

**If a patch cannot be applied, your response is replaced.** The client
never sees a page claiming something was saved when it was not:

| Problem | Client receives |
|---|---|
| Variables not enabled; no browser session; malformed, nested, duplicated or oversized patch | `502` |
| `If-Version` stale, or the session ended mid-request | `409` |
| LoginProxy storage failure | `503` |

The cause is in LoginProxy's log. Values are never logged.

**Lifetime.** Variables end with the session: on logout, revocation or
expiry. They survive a password change, because the session continues.
A new login starts with an empty namespace.

Do not store secrets in session variables. Every server of the
application receives them on every request.

## Application API

Applications that need to do more than receive requests, such as inviting
users, call LoginProxy's application API. It is served on a Unix socket
(`application_api.socket`) and never through the public proxy.

- Each request carries an application key, `Authorization: Bearer
  lpk1_…`. An administrator issues it with `loginproxyctl app key create
  APP`. Keep it secret, like a database password.
- LoginProxy identifies the application by its key. What it may do comes
  from `capabilities` in the LoginProxy configuration.

| Request | Capability | Result |
|---|---|---|
| `GET /v1/application` | none | `{"application", "realm", "capabilities"}` |
| `POST /v1/invitations` `{"name"?, "expires_in"?, "max_uses"?}` | `invitation.create` | `201 {"invitation": {…}, "token": "lpi1_…"}` |
| `GET /v1/invitations[?inactive=true]` | `invitation.list` | `{"invitations": [...]}` |
| `GET /v1/invitations/{id}` | `invitation.list` | the invitation, with `user_ids` registered so far |
| `DELETE /v1/invitations/{id}` | `invitation.revoke` | the revoked invitation |
| `GET /v1/sessions/{id}` | `session.status` | `{"id", "user_id", "active", "remember", "created_at", "last_seen_at", "expires_at", "absolute_expires_at", "revoked_at"?, "revoke_reason"?}` |
| `GET /v1/sessions/{id}/variables` | `session.variables` | `{"variables": {…}, "version": n}` |
| `PATCH /v1/sessions/{id}/variables` `{"patch": {…}, "if_version"?}` | `session.variables` | the new `{"variables", "version"}` |

- Invitations created by an application:
  - are valid only at that application's own registration endpoint
  - last at most 30 days (default 7) and allow at most 100 registrations
    (default 1)
  - are capped at 1,000 usable at once per application
- An application sees only its own invitations.
- Session endpoints see only sessions of the application's own session
  scope, and only its own variables. The ID is the `X-Auth-Session-Id`
  that the application received.
  - Status works for ended sessions too, so a background job can tell
    "logged out" from "unknown".
  - Variables exist only for live sessions.
  - Patches follow the same rules as the response header.
- The token is returned once. Deliver it to the invitee yourself, for
  example as a link with the token in the fragment. LoginProxy does not
  send email and never learns who was invited.
- **Errors:** `{"error": {"code", "reason"?, "message"}}`.
  - `401`: missing, invalid or revoked key.
  - `403 capability_required`: the capability is not granted.
  - `404`: unknown invitation or session, including another
    application's.
  - `409 version_conflict`: `if_version` is stale.
  - `422 invalid_invitation_request`: limits exceeded.
  - `422 invalid_session_variables`: reason `malformed`, `invalid_key`,
    `invalid_value` or `too_large`.

```sh
curl --unix-socket /run/loginproxy/app.sock -H "Authorization: Bearer $KEY" \
     -H 'Content-Type: application/json' -d '{"expires_in":"7d"}' \
     http://loginproxy/v1/invitations
```

## Caching

- LoginProxy adds `Cache-Control: no-store` to responses from
  authentication endpoints and to any response that sets or clears a
  session cookie.
- Authenticated responses without their own `Cache-Control` get `private`.
- Applications that want something else must set `Cache-Control` themselves.

## A minimal application

```go
http.HandleFunc("POST /login", func(w http.ResponseWriter, r *http.Request) {
    if r.Header.Get("X-Auth-Operation") != "login" {
        http.Error(w, "misconfigured", 500)
        return
    }
    if r.Header.Get("X-Auth-Result") == "success" {
        http.Redirect(w, r, "/", http.StatusSeeOther)
        return
    }
    renderLoginForm(w, "Incorrect username or password.")
})

http.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) {
    if uid := r.Header.Get("X-Auth-User-Id"); uid != "" {
        fmt.Fprintf(w, "hello, user %s", uid)
    }
})
```

`examples/refapp` implements every endpoint.
