# ADR 0022 — Passkeys

- Status: accepted; implemented
- Date: 2026-12-19

## Context

ADR 0020 added TOTP and deferred passkeys to their own ADR. A TOTP code can
be phished: a look-alike site asks for the password and the code and
relays both within the code's 30 seconds (docs/SECURITY.md). Passkeys
(WebAuthn Level 3, FIDO2) cannot be relayed this way:

- The browser signs a challenge together with the page's origin.
- The authenticator only uses a credential for the domain it was created
  for.

A passkey that verifies its user, by PIN, fingerprint or face, is two
factors in one: something you have and something you know or are.

Requirements agreed for this ADR:

1. In `password+totp` realms, a passkey can replace the code in the
   second step.
2. A realm can also allow **passwordless** login: a passkey alone.
3. Users add passkeys themselves, from a signed-in session after proving
   who they are again, and can choose a passkey at forced enrollment
   instead of TOTP.
4. Realms without passwords at all (passkey-only, registration by
   invitation) are deferred.

Constraints, as in ADR 0020:

- **LoginProxy enforces everything.** Applications render pages and
  never see credentials. They do not verify WebAuthn.
- **Existing realms and applications keep working unchanged** until an
  operator enables passkeys.

What is new:

- **The browser API needs script.** WebAuthn is only reachable from
  JavaScript (`navigator.credentials`), so a plain HTML form is not
  enough.
- **Passkeys are bound to a domain**, the *relying party ID* (RP ID), and
  their responses to the page's origin. Both must come from
  configuration. The `Host` header must not decide them.

## Decision

### Configuration

```yaml
realms:
  internal:
    authentication: password+totp
    passkeys:
      enabled: true          # users may register passkeys
      passwordless: true     # a passkey alone signs in (user verification required)

session_scopes:
  main:
    realm: internal
    passkeys:
      rp_id: example.org                    # required when the realm enables passkeys
      rp_name: "Example Corp"               # shown by the authenticator; default: the realm's TOTP issuer, or its name
      origins: ["https://app.example.org"]  # default: ["https://<rp_id>"]
```

- **The RP ID belongs to the scope.** Cookies are host-only (ADR 0008),
  so the scope already decides where a session is valid.
  - The RP ID must equal, or be a parent domain of, the host of every
    origin listed. Configuration checks this.
  - Each passkey records the RP ID it was created for. Only passkeys of
    the scope's RP ID are offered and accepted.
  - Two scopes of one realm with the same RP ID therefore share the
    realm's passkeys.
- **Origins must be `https://`,** except `http://localhost` for
  development.
- **Any realm may enable passkeys.** Each realm keeps its policy:
  - `password`: passkeys are useful only for passwordless login. Without
    `passwordless` they would add nothing, and configuration refuses
    that combination.
  - `password+totp`: a passkey is a second factor, and with
    `passwordless` also a complete login.
  - `totp`: a passkey is a complete login (`passwordless` is required).
- Realms that enable passkeys require `mfa.key_file`. Recovery codes need
  it (ADR 0020), and passkeys share the recovery codes.
- **Service accounts** never have passkeys. Machines use SSH keys
  (ADR 0021).

### WebAuthn parameters

| Parameter | Value |
|---|---|
| Algorithms offered | ES256 (−7), EdDSA (−8), RS256 (−257), in that order |
| Attestation | `none` requested. Attestation statements are ignored, so any authenticator is accepted, including synced passkeys |
| User verification | `required` for passwordless login and for adding a passkey; `preferred` in the second step after a password |
| Resident key | `required` in passwordless realms (discoverable credentials); otherwise `preferred` |
| User handle | the account's 16-byte UUID. Applications already receive it, and it is not personal data |
| `excludeCredentials` | the account's passkeys for the RP ID, so one authenticator is not registered twice |
| Timeout | 5 minutes |

**What verification checks**, in order (WebAuthn §7):

- `clientDataJSON` has the right `type` and the issued challenge (below),
  and an `origin` in the scope's list. Cross-origin iframes
  (`crossOrigin: true`) are refused.
- `rpIdHash` is SHA-256 of the RP ID.
- The user-present flag is set, and the user-verified flag when user
  verification is required.
- The signature verifies with the stored key over
  `authenticatorData ‖ SHA-256(clientDataJSON)`.
- At registration, the credential's algorithm is one that was offered.
- **Signature counter:** if both the stored counter and the new one are
  non-zero and the new one is not larger, the authenticator may have been
  cloned. The assertion is refused and audited. Synced passkeys report 0
  and are not affected.

**Implementation:**

- Written in-house, as the QR encoder was (ADR 0020), to add no
  dependency:
  - a CBOR decoder for the subset WebAuthn uses: maps, arrays, integers,
    byte and text strings, booleans; definite lengths only; strict, with
    size and depth limits
  - COSE key parsing for the three algorithms
  - verification with the standard library
- Fuzzed like the other parsers of untrusted input.

### Challenges

As in ADR 0021, challenges are **stateless**: 32 bytes with an expiry,
random data and an HMAC under a key generated at process start.

- The MAC also covers:
  - the purpose: `login`, `step2`, `enroll`, `add`, `password`
  - the scope
  - the pending authentication or session the challenge was issued to
    (empty for passwordless login)
- So a challenge cannot be used for another purpose, in another scope,
  or by another browser's login.
- It is valid for 5 minutes.
- It is remembered as used **only after the response it came with
  verifies**. A failed attempt leaves nothing behind (as in the
  ADR 0021 fix).
- A restart invalidates outstanding challenges; the user tries again.

### The `passkey` endpoint

`applications.<app>.endpoints.passkey: "POST /path"`, answered by
LoginProxy, never forwarded. It is allowed only in applications whose
realm enables passkeys.

**`GET /path` serves the browser helper**, a small script that is part
of LoginProxy:

- It is served as `text/javascript` with a version-tagged `ETag`.
- Applications include it with `<script src="/path" defer>`, so their own
  pages need no WebAuthn code.
- It exposes `LoginProxyPasskey`:

| Function | Does |
|---|---|
| `signIn(form, {conditional})` | fetch request options, call `navigator.credentials.get`, put the JSON result in the form's hidden `passkey` field, submit the form. With `conditional`, it waits for passkey autofill on an `autocomplete="username webauthn"` field |
| `enroll(form)` | the same with `navigator.credentials.create`, during an enrollment stage |
| `add(name)` | register an additional passkey from a signed-in session; resolves to the new passkey or a reason |
| `list()`, `remove(id)`, `rename(id, name)` | manage the signed-in user's passkeys |
| `supported()` | whether the browser can use passkeys |

**`POST /path` returns JSON options and manages passkeys.** The body is
`{"action": …}`. As at the other authentication endpoints:

- the cross-origin check applies (ADR 0014)
- bodies are parsed strictly
- responses carry `Cache-Control: no-store`
- bearer tokens are refused

| Action | Requires | Returns |
|---|---|---|
| `login_options` | none; or a pending cookie in a second-step stage | request options. Without a pending login (passwordless): an empty `allowCredentials`. In the second step: the pending account's passkeys for the RP ID |
| `enroll_options` | a pending cookie in an enrollment stage that allows passkeys | creation options for the pending account, or for the prepared registration |
| `password_options` | a session | request options for the session's account, for the `password` operation (below) |
| `add_options` | a **recently authenticated** session (below) | creation options |
| `add` | the same, `credential`, optional `name` | the stored passkey, `201` |
| `list` | a session | the account's passkeys: ID, name, created, last used, synced or not |
| `rename` | a session, `id`, `name` | the passkey |
| `remove` | a recently authenticated session, `id` | `204`; `409 last_factor` if the realm requires a factor and this is the account's last one |

The options are standard WebAuthn JSON (`PublicKeyCredentialCreationOptionsJSON`
and `…RequestOptionsJSON`). They work with `PublicKeyCredential.parse…FromJSON`,
which the helper uses where the browser has it and imitates where it does
not.

**A recently authenticated session** is one created by a login, of any
kind, in the last 10 minutes (`sessions.created_at`). An older session
gets `403 {"error": "reauthentication_required"}`. The application then
sends the user through its login page, which replaces the session with a
fresh one.

This is how "prove who you are again" is met for every kind of account.
It asks for exactly what that account's login asks for: a password and a
code, a passkey, or a code alone. It also needs no new credential fields
on the management actions. A stolen session older than 10 minutes cannot
add or remove passkeys. One younger than that is as powerful as the login
that made it.

### Login: the `passkey` credential field

Ceremonies that create a session go through the existing **`login`**
endpoint, so the application renders their result from `X-Auth-*` headers
exactly as it does today. The new credential field is `passkey`: the JSON
of the `PublicKeyCredential`, as a string, which the helper fills in. It is
removed before forwarding like every credential field.

**Passwordless** (realms with `passwordless: true`):

- The body carries `passkey` alone. `username`, `password` and `otp` with
  it make the request malformed (400).
- LoginProxy looks the credential up by ID in the realm, checks it
  against the scope's RP ID, and verifies with user verification
  required.
- The user handle in the response must be the owner's UUID.
- The account must be an active person account.
- If all holds, a session starts with methods `pop`.
- Any failure gives `failure / invalid_credentials`. Unknown credential,
  wrong owner, bad signature and disabled account are told apart only in
  the audit log. Failures count against the per-address rate limit.
- Usernames are never asked for, so nothing can be learned about which
  accounts exist.

**Second step** (`password+totp`, after a correct password):

- The pending stage depends on the account's factors:

  | Account has | `X-Auth-Pending` | `X-Auth-Factors` |
  |---|---|---|
  | TOTP only | `totp` (unchanged) | `totp` |
  | passkeys only | `second_factor` | `passkey` |
  | both | `second_factor` | `totp,passkey` |

  - An application that predates this ADR treats `second_factor` as a
    failure, so it fails safe.
  - Accounts get passkeys only through an application that supports them.
- The body carries `passkey` instead of `otp`; giving both is malformed.
- User verification is preferred, not required: the password is already
  one factor.
- Success gives methods `pwd,pop`.
- A failure gives `failure / invalid_passkey`. It counts against the
  pending login's attempts and the persistent per-account failure counter
  of ADR 0020, like a wrong code.
- `recovery_code` keeps working, as in ADR 0020.

**Enrollment** (forced enrollment, enrollment invitations, registration,
recovery):

- In realms with passkeys the stage is `factor_enrollment`, with
  `X-Auth-Factors: totp,passkey`. Without passkeys it stays
  `totp_enrollment`.
- The user either confirms a TOTP code, unchanged, or posts `passkey`
  with a registration response from `LoginProxyPasskey.enroll`.
- LoginProxy verifies it against an `enroll` challenge bound to the
  pending row.
- Then it follows ADR 0020's rules:
  - claim the pending authentication before storing
  - re-check the account's state in the transaction that stores the
    factor
  - generate recovery codes if the account has none
  - end other sessions when the enrollment replaces factors

**Replacing factors after recovery:**

- An enrollment reached with a recovery code or an administrator's
  enrollment invitation replaces **all** the account's factors: the TOTP
  secret, every passkey and the remaining recovery codes.
- After a lost or stolen device, synced passkeys on it may be as
  compromised as its authenticator app.

**`password` operation:** in `password+totp` realms, the second-factor
proof may now be `passkey` (from `password_options`) instead of `otp`. An
account whose only factor is a passkey can therefore still change its
password.

**Passkey-only accounts in `password+totp` realms** sign in with
password and passkey, or with the passkey alone in passwordless realms.
Their recovery codes lead back to enrollment, as before.

### Storage

Realm schema version 6:

```sql
CREATE TABLE passkeys (
  id            TEXT PRIMARY KEY,            -- UUID, for administration
  credential_id BLOB NOT NULL UNIQUE,        -- from the authenticator, at most 1023 bytes
  user_id       TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
  rp_id         TEXT NOT NULL,
  public_key    BLOB NOT NULL,               -- COSE_Key
  algorithm     INTEGER NOT NULL,
  sign_count    INTEGER NOT NULL,
  aaguid        BLOB,                        -- the authenticator model, unverified; for display
  backup_eligible INTEGER NOT NULL,          -- synced passkey
  name          TEXT NOT NULL,
  created_at    INTEGER NOT NULL,
  last_used_at  INTEGER
) STRICT;
```

- Public keys are not secret and are stored as they are.
- An account has at most 20 passkeys.
- "Has a factor" (ADR 0020) now means a TOTP secret or at least one
  passkey.

### Protocol additions (docs/PROTOCOL.md)

| Change | Values |
|---|---|
| `X-Auth-Pending` | adds `second_factor`, `factor_enrollment` |
| `X-Auth-Factors` (new) | with a pending result: `totp`, `passkey` or `totp,passkey` |
| `X-Auth-Result-Reason` | adds `invalid_passkey` |
| `X-Auth-Methods` | adds `pop`: proof of possession of a passkey (RFC 8176) |
| Credential fields removed | `login` and `password`: adds `passkey` |
| New endpoint | `passkey` (`GET` script, `POST` JSON), answered by LoginProxy |

In passwordless logins `pop` stands alone, and user verification was
required, so it means two factors. After a password, `pwd,pop`.

### Administration

| Command | Effect |
|---|---|
| `user mfa status <user>` | also lists passkeys: ID, name, RP ID, created, last used, synced |
| `user passkey list <user>` | the account's passkeys |
| `user passkey remove <user> <id>` | remove one; ends the account's sessions and logins in progress |
| `user mfa reset <user>` | also removes every passkey |

The admin API gains the same operations.

**Audit events:**

- `auth.login` with `detail`: `unknown_passkey`, `bad_signature`,
  `wrong_origin`, `wrong_user_handle`, `not_verified`, `counter_regressed`,
  `invalid_challenge`
- `auth.mfa_enrolled` with `factor: passkey`
- `auth.passkey_added`, `auth.passkey_removed`, `auth.passkey_renamed`
- refusals with `reauthentication_required`
- `admin.user.passkey.remove`

Credential IDs are logged as the passkey's UUID, never as the raw ID.

## Alternatives considered

- **A WebAuthn library** (go-webauthn): complete and widely used, but it
  brings CBOR, JOSE and other dependencies, plus features this ADR does
  not use, such as attestation trust chains and metadata services. The
  subset needed is small and fully specified.
- **Verifying attestation** to allow only certain authenticators: this
  rules out synced passkeys, which are what most users have, and needs
  FIDO metadata. It may come later as a per-realm option.
- **Re-entering password and code to add a passkey** instead of a recent
  login: this cannot work for accounts whose only factor is a passkey, or
  that have no password. A recent login covers every case with the
  existing login flow.
- **Posting registration and assertion responses to the `passkey`
  endpoint** instead of `login`: the application would have to learn the
  result from JSON and could not render it the usual way. Logins stay on
  the `login` endpoint.
- **Taking the RP ID from `Host`:** an RP ID chosen by the request is not
  a security boundary. It comes from configuration.
- **Per-user optional passkeys in `password` realms:** see ADR 0020,
  "Realm policy". Passkeys there are for passwordless login only.

## Consequences

- **Applications** that want passkeys:
  - include the helper script
  - add a "Sign in with a passkey" button, or autofill, to the login page
  - handle `second_factor` and `factor_enrollment` with `X-Auth-Factors`
  - offer passkey management on a settings page
  - send users through login when an action reports
    `reauthentication_required`

  Applications that do none of this keep working, and their users keep
  using TOTP. `examples/refapp` must show the whole flow.
- **Phishing resistance:** a user who signs in with a passkey cannot be
  phished through a look-alike site. One who can still choose password
  and code can be, so realms that want only passkeys need the deferred
  passkey-only policy.
- **Operators:**
  - configure the RP ID and origins per scope
  - must not change the RP ID later: that strands every registered
    passkey
- **LoginProxy** gains a CBOR and COSE parser, a WebAuthn verifier and a
  piece of JavaScript it serves. The script is part of the trusted code.
  The end-to-end check runs it in headless Chrome, with a virtual
  authenticator set up through the DevTools protocol, for each of
  registration, passwordless login and the second step. The Go verifier
  is also tested against responses captured from that authenticator and
  against vectors it builds itself, for every algorithm and failure case.
