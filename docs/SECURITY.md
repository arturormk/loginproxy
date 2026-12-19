# LoginProxy security

The security model, the assumptions it rests on, how each requirement of
BLUEPRINT §32 is met and tested, the review of the authentication and
session protocols made for Milestone 8, and the known limitations.

This document is the project's own review. LoginProxy has not had an
independent security audit.

## What LoginProxy protects

| Asset | Where | Protection |
|---|---|---|
| Passwords | never stored | Argon2id hashes (ADR 0006); never logged or forwarded |
| Session tokens, access tokens, application keys, invitation tokens | clients only | 256-bit random secrets; only SHA-256 hashes stored; never logged or forwarded |
| The identity an application acts on | `X-Auth-*` headers | set only by LoginProxy; any client-supplied copy, in any spelling, removed |
| SSH public keys of service accounts | realm database | public by nature; a signature over a single-use, server-issued challenge proves the private key (ADR 0021) |
| Account databases and backups | `/var/lib/loginproxy` | mode 0600 files in 0700 directories, service user only |

## Who it defends against

- **Anyone on the internet**: guessing passwords, replaying or forging
  credentials and identity headers, probing routes and paths, sending
  malformed or oversized requests.
- **A hostile web page**, including one on a sibling subdomain of the
  same site, trying to use a signed-in user's browser (CSRF, login CSRF,
  cross-site WebSocket hijacking).
- **An application** behind LoginProxy, limited to its own data: it never
  sees credentials, cannot set LoginProxy's cookies, and reaches only the
  application API capabilities its configuration grants.
- **Leaked secrets**: an access token or session limited in scope and
  lifetime and revocable; a stolen database or backup yields hashes only.

It does not defend against root on the server, a compromised NGINX, or an
application that leaks the data it is given.

## Assumptions

These must hold; docs/DEPLOYMENT.md shows how.

1. **Only NGINX reaches LoginProxy**, through a Unix socket that only
   NGINX's group can open, or TCP from `trusted_ingress` addresses.
   LoginProxy believes the route, client address and scheme NGINX sends.
2. **NGINX overwrites** `X-Gateway-Route`, `X-Forwarded-For`,
   `X-Forwarded-Proto`, `Host` and `X-Request-Id` (deploy/nginx/).
3. **Only LoginProxy reaches each application**, which trusts the
   identity headers it receives and nothing else.
4. **TLS terminates at NGINX** and session cookies are `Secure`.
5. **Applications keep state changes off `GET`** and render no
   attacker-controlled script (an XSS in the application can use the
   session it runs in, though it cannot read the `HttpOnly` cookie).
6. **The clock is roughly right**: expiry uses the system time.
7. **Backups are kept as carefully as the databases.**

## Requirements (BLUEPRINT §32)

| Requirement | How | Tested by |
|---|---|---|
| Secure password hashing | Argon2id, RFC 9106 parameters, rehash on login when parameters change, NFKC normalisation, bounded concurrency (ADR 0006) | password: `TestHashAndVerify`, `TestNeedsRehash`, `TestConcurrencyIsBounded`; realm: `TestHashUpgradedOnLogin`, `TestPasswordNormalisedConsistently` |
| Cryptographically secure tokens | 32 bytes from `crypto/rand`, typed prefixes (`lps1_`, `lpt1_`, `lpk1_`, `lpi1_`) | session: `TestCreateAndValidate`, `TestAccessTokenLifecycle` |
| Protected verifier storage | SHA-256 of each secret; secrets shown once | session: `TestTokensAreStoredHashed`, `TestAccessTokensStoredHashed` |
| Session expiration | idle and absolute, remember-me limits; stricter of creation-time and current policy | session: `TestIdleAndAbsoluteExpiry`, `TestRememberMe`, `TestStricterPolicyApplies` |
| Session revocation | logout, logout everywhere, password change and reset, disable, delete, administrator | session: `TestRevoke`; proxy: `TestLogout`, `TestLogoutAll`, `TestDisabledAccountLosesSession`; admin: `TestAccountChangesRevokeSessions` |
| Session rotation | new token on password change; new session on every login | session: `TestRotate`; proxy: `TestPasswordChange`, `TestReloginReplacesSession` |
| Session fixation | LoginProxy never adopts a client-chosen token; login always issues a new one and revokes the old | proxy: `TestReloginReplacesSession`, `TestLoginFlow` |
| Cookie attributes | `__Host-` prefix, `Secure`, `HttpOnly`, `SameSite=Lax`, `Path=/`; applications cannot set or read them | proxy: `TestLoginFlow`, `TestCookieAmbiguityAndDownstreamCookies`, `FuzzCookieStripping` |
| CSRF for authentication operations | `http.CrossOriginProtection` on every endpoint, always | proxy: `TestCrossOriginLoginRejected` |
| CSRF for session-authenticated requests | same check on unsafe methods and protocol upgrades (ADR 0014) | proxy: `TestCrossOriginSessionRequests` |
| Authentication rate limiting | per client address and per account, exponential lockout, bounded memory | ratelimit: all; proxy: `TestLoginRateLimit`, `TestRegisterRateLimit` |
| Brute force and credential stuffing | the above, generic failures, and failed sign-ins counted for alerting (`loginproxy_audit_events_total`) | as above; see limitations |
| Request size limits | 64 KiB authentication bodies, header size limit, JSON API bodies bounded | authreq: `TestRejects`; proxy: `TestMalformedLoginRejected` |
| Strict authentication parsing | duplicate, case-variant and escaped-duplicate fields refused; one encoding per request | authreq: `TestJSON`, `TestForm`, `TestRejects`, `FuzzCredentialRemoval` |
| Generic failure responses | one `invalid_credentials` result for every login failure | proxy: `TestLoginFailure` |
| Account enumeration | dummy hash for unknown users and accounts without passwords; disabled status revealed only after the right password; `username_unavailable` only with a valid invitation | realm: `TestAuthenticate`; password: `TestVerifyDummy`; proxy: `TestRegisterFailures` |
| Trusted header sanitisation | reserved namespace removed from requests, responses, trailers and 1xx, in every spelling; `Connection` cannot name them | proxy: `TestForgedHeadersRemoved`, `TestResponseHeadersSanitised`, `TestConnectionTokensCannotTargetReservedHeaders`, `TestInformationalResponsesSanitised`, `TestResponseTrailersSanitised`, `FuzzRequestSanitisation` |
| Routing restrictions | exactly one route header naming a configured route; explicit upstreams; no dot segments; no absolute-form targets or `CONNECT` | proxy: `TestRouteResolutionFailures`, `TestDotSegmentsRejected`, `TestRequestTargetForms`, `FuzzPathPrefixEscape` |
| Application API isolation | Unix socket; application keys; capabilities from configuration; own invitations, own scope, own variables only | appapi: `TestAuthentication`, `TestInvitations`, `TestSessionStatus`, `TestSessionVariablesAPI` |
| Administrative API isolation | Unix socket, mode 0600; peer UID and PID audited | admin: `TestUserLifecycle`, `TestPasswordsNeverLogged`; unixsock: `TestListen` |
| Session namespace isolation | variables keyed by session and application; other applications' never forwarded | session: `TestPatchVariables`; proxy: `TestSessionVariablesFlow` |
| Invitation expiry and replay | atomic consumption in the account's transaction; expiry, use counts, revocation | realm: `TestRegisterInvitationChecks`, `TestRegisterConcurrentSingleUse` |
| Database and downstream failures | a store failure is `503`, never anonymous; downstream failure is `502`/`504`, authentication state kept | proxy: `TestSessionStoreFailureIsNotAnonymous`, `TestDownstreamErrorKeepsLogin`, `TestDownstreamFailures` |
| Direct access to downstream services | deployment: application sockets reachable only by LoginProxy's group; `http://` upstreams off loopback warned about (ADR 0019) | config: `TestWarnings`; `examples/deployment/check.sh` |
| Audit logging without credentials | fixed vocabulary, identifiers only, client address policy (ADR 0015) | proxy: `TestSecretsNeverLoggedOrForwarded`, `TestAuditTrail`; audit: all; admin: `TestPasswordsNeverLogged` |
| No caching of sensitive responses | `no-store` on every LoginProxy response and session change; `private` on authenticated responses without `Cache-Control` | proxy: `TestLoginFlow`, `TestRouteResolutionFailures`, `TestAccessTokenAuthentication`, `TestRegisterFlow` |
| Identifiers are not credentials | UUIDs never accepted where secrets are expected | proxy: `TestIdentifiersAreNotCredentials` |

BLUEPRINT §35's security tests are covered by the tests above; how to run
them, and the fuzzers, is in [TESTING.md](TESTING.md).

## Review of the authentication and session protocols (Milestone 8)

The review followed every request type through `internal/proxy` against
the threats above and OWASP's session management, authentication and CSRF
guidance: anonymous, session, access token, each authentication
operation, protocol upgrades, and the application and administrative
APIs. It found and fixed:

1. **Cross-site WebSocket hijacking.** A WebSocket handshake is a `GET`,
   which the cross-origin check let through. A page on a sibling
   subdomain could open a WebSocket with the user's session. Upgrades
   authenticated by a session are now checked as unsafe requests
   (ADR 0014, amended).
2. **Unbounded client values in logs.** `Origin` and `Sec-Fetch-Site`
   were logged in full, up to the 64 KiB header limit. Audit records now
   cut client-supplied values to 200 bytes and ignore malformed request
   IDs.
3. **Write capacity of last-use updates.** Every active credential cost
   a synchronous commit a minute in the request path, capping LoginProxy
   at roughly 1,500 concurrently active sessions before requests queued
   (an availability problem an attacker with many sessions could
   provoke). Writes are now batched (ADR 0018).

Reviewed and found sound:

- Login never carries the identity of an existing session when it fails,
  and replaces it when it succeeds; a failed login leaves the old session
  alone (§14).
- Password change verifies the current password with rate limiting,
  ends every other session and rotates the current one.
- Logout and logout everywhere are origin-checked, so a hostile page
  cannot sign the user out.
- Access tokens are refused at authentication endpoints and ignored
  cookies cannot add a second identity to a token request.
- Every account state change revokes sessions and tokens synchronously;
  validation re-checks the account on every request as a safety net.
- Several cookies with LoginProxy's name in one request are all ignored
  (cookie tossing from a sibling domain), and the `__Host-` prefix stops
  sibling domains from setting them in the first place.
- `next` values handed to applications cannot be protocol-relative.
- Session variable patches cannot change another application's data or
  report success after failing.

## Limitations

Known and accepted for version 1.0:

- **Multi-factor authentication is opt-in per realm** (ADR 0020). In
  realms with `authentication: password` a password is the only factor;
  NIST SP 800-63B suggests 15 characters for single-factor passwords. Set
  `password.min_length` accordingly, or use `password+totp`, or passkeys
  (ADR 0022).
- **Code-only realms (`authentication: totp`) have one factor:** the
  phone. A six-digit code is guessable only through the persistent
  lockout (about one guess a day after the first few), but whoever holds
  the phone, or a copy of its secret, holds the account. Use them for
  low-risk applications, or where a password is impractical; prefer
  `password+totp`.
- **TOTP codes can be phished,** like passwords: a fake login page can
  relay a code within its 30 seconds. Passkeys cannot be relayed (the
  browser binds each response to the page's origin, which LoginProxy
  checks against the configuration), but a user who can still choose a
  password and a code can still be phished that way. Realms that allow
  only passkeys are not supported yet.
- **Passkeys trust the browser and the authenticator.** Attestation is
  not checked, so any authenticator, including a synced one, is
  accepted; a passkey is as safe as the account (Apple, Google, a
  password manager) it syncs through. The `passkey` endpoint's helper
  script runs in the application's pages: a cross-site scripting flaw in
  an application lets an attacker use the session as the application
  could, but never read a passkey. A session from a login in the last
  10 minutes can add and remove passkeys; one stolen in that window can
  add the attacker's.
- **Rate limiting is per process and in memory.** It resets on restart.
  It limits each client address and each account, but not a slow password
  spray from many addresses against many accounts; alert on the failure
  rate instead.
- **Password hashing costs CPU.** Unknown-user sign-ins cost a full hash
  by design. A distributed flood of sign-ins is bounded by
  `password_hashing.max_concurrent`, which keeps the rest of LoginProxy
  responsive but makes sign-ins wait.
- **No limit on sessions per account.** Someone with the password can
  create sessions until they expire.
- **Access tokens are bearer tokens**, not bound to a client. Limit them
  to applications and give them lifetimes. Machines that can sign with an
  SSH key should use key login (ADR 0021): their tokens last
  `key_token_lifetime` (default 1h), and no long-lived secret is stored on
  the machine. A token obtained that way is still a bearer token until it
  expires.
- **Single sign-on is per host.** Cookies are host-only by design.
- **`SameSite=Lax` sends the cookie on top-level `GET` navigations from
  other sites.** LoginProxy cannot protect state changes made by `GET`.
- **Audit records are buffered**: a crash may lose the last ones.
- **One server.** SQLite on local disk; no clustering (BLUEPRINT §38).
- **Backups are not encrypted** by LoginProxy.

## Reporting a vulnerability

Report it privately to the maintainers rather than in a public issue, as
described in the repository's [SECURITY.md](../SECURITY.md).
