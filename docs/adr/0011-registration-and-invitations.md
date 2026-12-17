# ADR 0011 — Registration and invitations

- Status: accepted
- Date: 2026-12-17

## Context

BLUEPRINT §20–22 call for self-service registration as an authentication
operation, with invitations as the first registration policy, and for
account creation to stay separate from each application's own onboarding.
The blueprint's requirements:

- Checking the invitation, creating the account and consuming the
  invitation must be atomic.
- Invitation tokens are credentials. They must not be logged or forwarded.
- Failures must not needlessly reveal which usernames exist.
- Applications may create invitations, but only within narrow limits
  (ADR 0012).

## Decision

### Registration policy per realm

- `realms.<realm>.registration` is `admin` (the default) or `invitation`:
  - `admin`: only administrators create accounts (`loginproxyctl user
    create`).
  - `invitation`: registration endpoints accept a valid invitation.
- `open` and `approval` from the blueprint are rejected as "not supported
  yet". They need their own answers on abuse (sign-up spam, automated
  account creation) and on pending accounts.
- An application declares `endpoints.register: "POST /path"`. This is
  allowed only in an `invitation` realm, so a registration endpoint can
  never silently accept anyone.

### Invitations live in the realm database

- Invitations are stored in two tables of the realm database (schema
  version 3):
  - `invitations`: hashed token, name, optional application restriction,
    creating application, expiry, maximum uses, uses so far, revocation.
  - `invitation_uses`: which account each use created.
- Because invitations and accounts share one SQLite file, one `BEGIN
  IMMEDIATE` transaction covers all of the following:
  - re-checking the invitation
  - inserting the account
  - incrementing the use count
  - recording the use

  A single-use invitation cannot be used twice, even by concurrent
  requests (tested with eight at once).
- The `uses <= max_uses` column constraint backs this up in the schema
  itself.
- **Tokens** are `lpi1_` followed by 32 random bytes in base64url.
  - Only the SHA-256 is stored, as with sessions and access tokens. The
    generation and hashing code moved to `internal/secret`, shared by all
    four kinds of secret.
  - The token is shown once, when the invitation is created.
- **Defaults and limits** (administrators):
  - default: 7 days, 1 use
  - at most 365 days and 1,000 uses
  - there is no `never`
- **An invitation is restricted by:**
  - its realm, always
  - one application's registration endpoint, optionally. This is
    mandatory for invitations that applications create.
- LoginProxy stores no recipient: no email address, no name beyond an
  optional label. Delivering the invitation is the inviter's job
  (BLUEPRINT §22).

### The `register` operation

The operation follows the order of ADR 0009: LoginProxy acts first, then
forwards the request so the application can render the outcome.

1. Refuse with 429 if the client address is locked out.
2. Parse the body strictly. `username`, `password` and `invitation` are
   required strings; `remember` is optional.
3. Remove those four fields. Everything else is forwarded unchanged
   (BLUEPRINT §20 step 9), such as a display name or a biography.
4. Check the invitation. Every invitation problem gives
   `invalid_invitation`, whatever the cause: malformed, unknown, expired,
   used up, revoked, or meant for another application. The log records the
   specific cause and the invitation ID.
5. Check the username and password policies, then check whether the
   username is free (`username_unavailable`).
6. Hash the password, then run the transaction.
7. Start a session exactly as login does: revoke any previous session,
   issue a new ID and token, set the cookie.
8. Forward with the full identity, `X-Auth-Result: success` and
   `X-Auth-Invitation-Id`.

**Why the invitation comes first.** Someone without a valid invitation
learns nothing: not whether a username exists, and not what the policies
are. "Username taken" is therefore revealed only to invitation holders,
who need it to pick a name. Those answers count as failures against the
client address, which bounds how many names one client can probe.

**Failures carry no identity,** as with login. A session the browser
already had is left untouched.

**Created accounts** are always `person` accounts with a password and
status `active`. Pending accounts arrive with the approval policy, and
these rules will apply to them: they get no identity headers and no
session (BLUEPRINT §20).

**If session creation fails** after the account is committed, LoginProxy
answers 503 and logs the user ID. The account and the consumed invitation
stand, and the user can log in. This is rare, and it is better than undoing
a committed registration across two databases.

### Onboarding stays with applications

- LoginProxy does not tell applications to create profiles and does not
  wait for them. The application sees `X-Auth-Operation: register` and
  success, and creates its profile from the forwarded fields.
- It must do so **idempotently**, and must also create a profile for any
  unrecognised user UUID it sees later (BLUEPRINT §21). A failed profile
  creation is then repaired on the next request, and users who registered
  through another application of the realm are onboarded on first sight.
- `examples/refapp` shows both.

### Invitation links

Registration links should carry the token in the URL fragment
(`https://app.example/register#lpi1_…`). Browsers never send the fragment
to a server, so the token stays out of NGINX and application access logs,
and out of `Referer`. A query string would put it in all of them.

## Consequences

- Applications gain registration without ever handling passwords or
  invitation tokens. Every rule of ADR 0009 also covers the `register`
  endpoint: the order of operations, strict body parsing, CSRF checks,
  rate limiting, `no-store` and refusing bearer tokens.
- Realm databases grow two tables. Invitations are never purged. They are
  small, and their use records connect accounts to how they were created.
- Open registration remains a configuration error until it is designed.
