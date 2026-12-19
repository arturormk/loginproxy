# ADR 0020 — Multi-factor authentication with TOTP and two-step login

- Status: accepted; implemented
- Date: 2026-12-19

## Context

Multi-factor authentication is the top priority after version 1.0
(BLUEPRINT §38). Version 1.0 accepts a password as the only factor
(docs/SECURITY.md).

The requirements:

- Users must be able to use common authenticator apps, specifically
  Microsoft Authenticator and Synology Secure SignIn.
- Each realm chooses its own policy:
  - a password alone, as today
  - a password followed by a code
  - a code alone as a sufficient credential, for low-risk realms
- As with passwords, LoginProxy enforces everything centrally
  (ADR 0009). Applications only render pages and never see secrets.
- Enrollment must not depend on an administrator handling the secret.

What the apps support:

- Both apps implement **TOTP** (RFC 6238) for third-party accounts: the
  user scans an `otpauth://` QR code and the app shows a 6-digit code
  every 30 seconds.
- Their **push approvals** are proprietary. Microsoft's work only for
  Entra ID and Synology's only for DSM, and neither can be used by
  another service.
- **Passkeys** are the stronger, phishing-resistant option, but neither app
  offers them to third-party sites. They remain planned and will get their
  own ADR. Recovery codes, which they also need, are part of this ADR.

## Decision

### Realm policy

`realms.<realm>.authentication` selects the factors:

| Value | Login requires | Notes |
|---|---|---|
| `password` (default) | password | unchanged from ADR 0009 |
| `password+totp` | password, then a TOTP code | two-step login; enrollment is forced |
| `totp` | username and a TOTP code | single factor (NIST SP 800-63B AAL1); for low-risk realms only |

```yaml
mfa:
  key_file: "/etc/loginproxy/mfa.key"   # required if any realm uses TOTP

realms:
  internal:
    authentication: password+totp
    totp:
      issuer: "Example Corp"      # shown in the app; default: the realm name
      enrollment_window: 14d      # optional; see "Forced enrollment"
```

- TOTP is a realm-wide requirement. Per-user opt-in is not offered:
  - it would let a stolen password switch the second factor off
  - it would add a state ("MFA disabled") that has to be protected
- Service accounts and access tokens are unaffected (ADR 0010).
- Changing a realm's policy does not end existing sessions. To make the
  change take effect at once, administrators revoke the realm's sessions.

### TOTP parameters

- **Fixed parameters:** SHA-1, 6 digits, 30-second period. Some
  authenticator apps silently ignore other values and then show wrong
  codes. The parameters are therefore not configurable.
- **Secrets** are 20 random bytes (160 bits, as RFC 4226 recommends).
- **Clock tolerance:** a code is accepted for time steps t−1, t and t+1.
- **No replay:** the account stores the last accepted time step. A code
  for that step or an earlier one is rejected, even if it is otherwise
  valid.
- **Comparison is in constant time.** An unknown user, or an account
  without a secret, is checked against a dummy secret, so timing does not
  reveal which accounts exist (as in ADR 0006).

### Secret storage

- TOTP secrets cannot be hashed, because LoginProxy must read them back
  to check codes. They are encrypted instead:
  - algorithm: AES-256-GCM
  - key: the one in `mfa.key_file`
  - additional data: realm name, user UUID and purpose. A ciphertext
    copied to another row or another realm therefore fails to decrypt.
- **The key file:**
  - contains 32 random bytes (`loginproxyctl mfa keygen`)
  - is checked like other secret files (ADR 0019)
  - may be supplied as a systemd credential
  - is never part of a realm database or of a backup (ADR 0017)
- **Missing or unreadable key:** if any realm uses TOTP, LoginProxy
  refuses to start without the key.
- **Losing the key** means every enrolled user has to enroll again.
  docs/OPERATIONS.md must say to back the key up separately.
- **Key rotation:** each ciphertext starts with a key identifier byte, so
  a later rotation can re-encrypt secrets gradually.
- **Recovery codes** are stored as HMAC-SHA-256 values keyed from the same
  key. A recovery code has about 50 bits of entropy, which a plain hash
  would not protect against offline guessing. With an HMAC, a copy of the
  database alone is useless.
- **Schema:** the realm database gains schema version 4:
  - `mfa_totp`: user, ciphertext, last accepted step, enrollment time
  - `mfa_recovery_codes`: user, HMAC, used-at time
  - `mfa_failures`: subject (an account, or an unknown username), count
    of consecutive failures, locked-until time
  - `users.mfa_enroll_by`: nullable column, the enrollment deadline
  - `invitations.user_id`: nullable column, for enrollment invitations

### Implementation notes

- **Claiming before storing.** An enrollment confirmation first checks
  the code against the pending secret, then consumes the pending
  authentication, and only then stores the factor. Of two concurrent
  confirmations only one can store it; otherwise the recovery codes shown
  to one could be replaced by the other's.
- **Re-checking at confirmation.** The enrollment stage is decided at
  the first step, but the account's state is checked again in the
  transaction that stores the factor. An enrollment that began with a
  password alone is refused if the account has enrolled since, or its
  deadline has passed; otherwise someone holding the password could start
  an enrollment and complete it after the owner enrolled, replacing the
  owner's authenticator. Only an enrollment reached through a recovery
  code, or an administrator's enrollment invitation, replaces a factor.
- **Ending sessions ends logins in progress.** Whatever ends an
  account's sessions (log out everywhere, a password change or reset, a
  disabled account, an MFA reset) also deletes its pending
  authentications, so a login started with a leaked password cannot be
  completed after the password was changed.
- **Replacing a factor ends the other sessions.** After a lost phone,
  whoever has it may also hold a session. A login that replaces the
  factor, through a recovery code or an enrollment invitation, ends every
  other session of the account, as a password change does.
- **What a pending enrollment holds** is sealed as one record: the secret,
  and the enrollment invitation to consume or the prepared registration
  (username, Argon2id hash, invitation ID).
- **Last login** is recorded when the second step completes, not when the
  password is checked.

### Two-step login (`password+totp`)

A login no longer always ends in success or failure. Between the two is a
**pending** state:

1. **Step 1.** The user POSTs `username` and `password` to the `login`
   endpoint.
   - Steps that already exist run unchanged: strict parsing, rate limits,
     one Argon2id verification on every path, status checked after the
     password.
   - A wrong password or a disabled account gives `failure /
     invalid_credentials`, as today.
   - A correct password creates **no session**. Instead LoginProxy:
     - creates a pending authentication
     - sets the pending cookie
     - forwards with `X-Auth-Result: pending` and `X-Auth-Pending: totp`,
       or `totp_enrollment` if the account has no factor yet (see below)
   - The application renders a code entry page or an enrollment page.
2. **Step 2.** The user POSTs `otp` to the **same** `login` endpoint.
   Field rules:
   - The body must not contain `username` or `password`.
   - A body containing `username` and `password` starts a new step 1 and
     discards the pending authentication.
   - A body containing both kinds of field is malformed (400).
   - On success, LoginProxy finishes the login exactly as ADR 0009 does:
     it revokes any previous session in the scope, creates a new session
     with a new ID and token, sets the cookie, and forwards
     `X-Auth-Result: success`. `remember` comes from step 1.
   - A wrong code gives `failure / invalid_code`. The pending state stays,
     so the user can try again.
   - An expired or exhausted pending authentication gives `failure /
     pending_expired`, and the user starts again at step 1.

**The pending authentication:**

- It is a row in the sessions database holding:
  - the hash of an `lpp1_` token
  - scope, realm and user
  - stage (`totp` or `totp_enrollment`)
  - the `remember` flag
  - attempts left (5)
  - expiry (5 minutes)
  - encrypted fields for enrollment and registration (below)
- **The cookie** is the scope's session cookie name with `-pending`
  appended (`__Host-lp-<scope>-pending` by default): `HttpOnly`,
  `Secure`, `SameSite=Strict`, `Path=/`, with `Max-Age` equal to the
  expiry. Configuration refuses a scope cookie name that equals another
  scope's pending cookie name.
- **It is not an identity:**
  - no identity headers are forwarded while it exists
  - `required` mode treats the request as anonymous (the login page and
    endpoints are already exempt)
  - an existing session in the scope is untouched until step 2 succeeds
- It is deleted on success, on expiry and when its attempts run out.
- Step 2 accepts it only on the endpoint and scope that created it.

**A pending result reveals that the password was correct.** This is
inherent to two-step login, and accepted:

- Only someone who already has the password learns it.
- The rate limits of step 1 still apply.
- Unknown users and wrong passwords remain indistinguishable.

**Applications that predate this ADR** treat any result other than
`success` as a failure. They show a generic error and never grant access,
so the change fails safe.

### Code-only login (`totp`)

- The `login` body carries `username` and `otp`, and login takes a single
  step. A `password` field is malformed (400).
- An account without a factor cannot log in. It can only enroll, through
  an invitation (below).
- **Guessing is the main threat.** Three codes are valid at any moment, so
  each guess succeeds with probability 3 in 10⁶. The in-memory rate limit
  of ADR 0009 resets on restart, which is not enough here. Code failures
  are therefore counted **per account in the realm database**
  (`mfa_failures`):
  - From the 5th consecutive failure on, each failure locks the account.
    The lockout starts at 1 minute and doubles with each further failure,
    up to 24 hours. Attempts during a lockout are refused without being
    checked or counted.
  - A success resets the counter.
  - The address and username counters in memory still apply on top.
  - At the 24-hour cap an attacker gets one guess a day, and succeeds
    with probability about 0.1% a year. That is acceptable for AAL1 and
    is documented as such.
- **Unknown usernames are counted the same way,** in the same table and
  on the same code path, keyed by the normalised username. Otherwise an
  account would be locked after 5 failures while an unknown name would
  not, and the extra database write would make failures for real accounts
  slower; either would reveal which usernames exist. These records are
  purged 48 hours after their last change.
- **The lockout can be used for denial of service:** anyone who knows a
  username can lock that user out for up to a day. This is accepted.
  `loginproxyctl user mfa unlock` clears the lockout, and alerts should
  be raised on failed codes (`auth.login` with reason `invalid_code`) and
  on lockouts (reason `mfa_locked`).
- The same persistent counter also covers step 2 of `password+totp`, so
  code guessing with a stolen password is bounded the same way.

### Enrollment

The secret is always generated by LoginProxy, for one attempt, and shown
only to the user's browser. Administrators never see it. There is no
administrator-generated QR code, because such a code would be a
long-lived copy of the credential.

**The enrollment stage** (`X-Auth-Pending: totp_enrollment`):

1. LoginProxy generates a secret and stores it encrypted in the pending
   row.
2. The application's page shows an image from the new endpoint
   `endpoints.mfa_setup: "GET /path"`.
   - **LoginProxy answers this endpoint itself;** it is never forwarded.
   - It requires a pending cookie in the enrollment stage.
   - It returns:
     - by default, an SVG QR code of the `otpauth://totp/<issuer>:<username>?secret=…&issuer=…`
       URI
     - with `?format=uri`, the URI itself as plain text: on a phone, a
       link to it opens the authenticator app
     - with `?format=text`, the secret in grouped base32 as plain text,
       for users who cannot scan
     - 404 without an enrollment in progress
   - Its responses also carry `Content-Security-Policy: default-src
     'none'; sandbox`, so the SVG can run nothing.
   - The response carries `Cache-Control: no-store`.
3. The user scans the code and POSTs the first code as `otp` to the
   endpoint that started the flow.
4. LoginProxy verifies it against the pending secret. If it is correct,
   one realm transaction:
   - stores the secret and the accepted step
   - replaces any previous secret and recovery codes
   - generates 10 new recovery codes
   - clears `mfa_enroll_by`

   Then the session is created as in step 2.
5. **Recovery codes** are shown once, through the same endpoint:
   - `GET <mfa_setup>?format=recovery-codes` returns them as plain text.
   - It works for 10 minutes after enrollment, only with the new session,
     and only once.
   - Success responses carry `X-Auth-Recovery-Codes: available` so the
     application can link to them.
   - The codes never pass through the application's server.

If the user abandons the attempt, the pending row expires and the secret
is gone. A QR code that was shown but never confirmed is useless.

**Limitation:** the application's server never receives the secret, but
script on the application's pages runs on the same origin and could
fetch `mfa_setup`. That is the same trust LoginProxy already places in
those pages' login forms.

**Starting enrollment.** Whoever enrolls first owns the account's factor,
so each way in is limited:

- **`password+totp` (forced enrollment).** A correct password for an
  account without a factor leads to the enrollment stage instead of
  `totp`.
  - With `totp.enrollment_window` set, new accounts get
    `mfa_enroll_by = created + window`.
  - After the deadline, a correct password gives `failure /
    enrollment_closed` until an administrator reopens enrollment
    (`loginproxyctl user mfa open`).
  - Without a window, enrollment stays open. This is the accepted risk for
    existing accounts when a realm first switches to `password+totp`.
    Administrators can close it with `loginproxyctl user mfa open --all
    --within 7d`.
- **Invitations (any MFA realm).**
  - **Registration** in a TOTP realm leads to the enrollment stage
    instead of a session. The account is not created yet: the pending row
    holds the username, the invitation ID and, in `password+totp` realms,
    the Argon2id hash of the password.
    - The account is created when the user confirms the first code. One
      transaction re-checks the invitation, creates the account, stores
      the factor and consumes the invitation, as in ADR 0011.
    - An abandoned registration consumes nothing.
  - **Enrollment invitations** are invitations bound to an existing
    account (new column `invitations.user_id`), with a single use and an
    expiry.
    - They are presented to the `login` endpoint as `username` +
      `invitation`, with no password, and lead to the enrollment stage.
    - Applications cannot create them. Only `loginproxyctl` can.
    - In `totp` realms this is the only way an account gets its first
      factor. Administrators can also issue one in `password+totp` realms.
- **Recovery codes.** In step 2, or in a `totp` login, the user may
  submit `recovery_code` instead of `otp`.
  - A valid code is consumed and leads to the enrollment stage, not to a
    session. A lost phone is replaced in the same flow, without an
    administrator.
  - Confirming the new factor replaces the old secret and the remaining
    recovery codes.
  - Recovery codes count against the same failure limits as `otp`.

### Changes to other operations

- **`password`:** in `password+totp` realms the operation also requires
  `otp`, a credential field. Without it, the operation fails with
  `invalid_code`. A stolen session therefore cannot change the password
  on its own.
- **No self-service removal of a factor.** The realm requires one, so
  there is nothing to switch off. Regenerating recovery codes from an
  application is left to a later ADR.
- **Sessions record the methods used.** `X-Auth-Methods` is forwarded
  with every session-authenticated request:
  - values `pwd`, `otp` and `rec`, from RFC 8176 where it defines them
  - access-token requests carry `token`

### Protocol additions (docs/PROTOCOL.md)

| Change | Values |
|---|---|
| `X-Auth-Result` | adds `pending` |
| `X-Auth-Pending` (new) | `totp`, `totp_enrollment` |
| `X-Auth-Result-Reason` | adds `invalid_code`, `pending_expired`, `enrollment_closed` |
| `X-Auth-Methods` (new) | comma-separated: `pwd`, `otp`, `rec`, `token` |
| `X-Auth-Recovery-Codes` (new) | `available` after enrollment |
| Credential fields removed | `login`: adds `otp`, `recovery_code`, `invitation`; `password`: adds `otp` |
| New endpoint | `mfa_setup` (`GET`), answered by LoginProxy |

Step 2 and the enrollment confirmation are subject to the existing
endpoint rules: cross-origin checks, strict parsing, `no-store`, and
refusal of bearer tokens.

### Administration

`loginproxyctl`:

| Command | Effect |
|---|---|
| `mfa keygen` | create the key file |
| `user mfa status <user>` | show the account's factor state |
| `user mfa reset <user> [--invitation]` | delete the secret and recovery codes, end the user's sessions and logins in progress, reopen enrollment; with `--invitation`, which is implied in `totp` realms, print an enrollment invitation |
| `user mfa invite <user>` | print an enrollment invitation without a reset, for example for a new account of a `totp` realm |
| `user mfa open <user>\|--all [--within <duration>]` | reopen enrollment, or set a deadline for it |
| `user mfa unlock <user>` | clear the persistent failure lockout |

The administrative API gains the same operations (ADR 0007).

**Audit events** (ADR 0015) are recorded with user IDs only, never codes
or secrets:

- `auth.mfa_pending`: a first step passed; with the stage
- `auth.login` failures with reason `invalid_code` (detail
  `wrong_code`, `replay`, `invalid_code`, `wrong_recovery_code`),
  `pending_expired` or `enrollment_closed`; refusals with reason
  `mfa_locked`
- `auth.mfa_enrolled`
- `auth.mfa_recovery_used`
- `auth.mfa_setup`: the QR code, URI, secret or recovery codes were shown;
  with the format, never the content
- `admin.user.mfa.reset`, `admin.user.mfa.invitation`,
  `admin.user.mfa.open`, `admin.user.mfa.unlock`, `admin.realm.mfa.open`

## Alternatives considered

- **One-step login** (`username`, `password` and `otp` in one form):
  - for: simpler, with no pending state
  - against: the application cannot know whether to show the code field,
    there is no place for forced enrollment, and it gives a worse
    experience
- **Push approval:** not available to third parties in either app.
  Building a LoginProxy app is out of scope.
- **SMS or email codes:** LoginProxy delivers nothing (BLUEPRINT §22),
  and SMS is weak.
- **Administrator-generated QR codes:** they leave a permanent copy of
  the credential outside the user's hands. Enrollment invitations replace
  them.
- **Identifying the user by the code alone,** without a username:
  - codes collide between users
  - every user's secret would have to be tried
  - each guess would hit some account with probability proportional to
    the number of users
- **Per-user optional MFA:** see "Realm policy".

## Consequences

- **Effect on applications:**
  - They need a code entry page and an enrollment page.
  - They must handle `X-Auth-Result: pending`.
  - They link to `mfa_setup` for the QR code and the recovery codes.
  - They still never see passwords, codes, TOTP secrets or recovery codes
    server-side.
  - `examples/refapp` must show the full flow.
- **Operators:**
  - must manage and back up one more secret, the MFA key
  - must accept that `totp` realms are single-factor and can have
    accounts locked out deliberately by anyone who knows a username
- **Persistent per-account failure counting** adds a write to the realm
  database on every failed code. Successful logins already write to it.
- **Passkeys** can be added later as another value of `authentication`
  and another pending stage, reusing the pending authentication,
  recovery codes and enrollment invitations.
