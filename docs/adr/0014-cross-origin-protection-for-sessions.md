# ADR 0014 — Cross-origin protection for session-authenticated requests

- Status: accepted, amended by Milestone 8 (protocol upgrades)
- Date: 2026-12-17

## Context

ADR 0009 checks the origin of requests to authentication endpoints only.
Every other application route was left to the application.

Milestone 7 puts real applications behind LoginProxy, starting with
Sideband, whose browser client changes a shared vault through ordinary
`POST`, `PUT` and upload requests. Behind LoginProxy a person's browser
reaches those routes with the session cookie, so any page the browser loads
could try to make it send them. VaultDB, the store underneath, rejected
cookies for exactly this reason (its D25): a cookie is ambient authority.

The cookie's `SameSite=Lax` (ADR 0008) does not settle this:

- It allows requests from sibling subdomains, which count as the same
  site. On a shared parent domain, one compromised or user-content host
  could change another application's data.
- It relies on browser defaults and versions that LoginProxy does not
  control.

Each application could check `Origin` itself. Experience says most will
not, or will get it wrong. LoginProxy already has the check, the
configuration (`trusted_origins`) and the knowledge of which requests a
cookie authenticated. BLUEPRINT §32 leaves CSRF protection of
state-changing operations to applications "unless an explicitly configured
and documented gateway protection provides the required guarantees". This
ADR is that gateway protection; §3.1 (authentication is infrastructure)
argues for providing it.

## Decision

### Every unsafe request authenticated by a session cookie is checked

When a valid session cookie authenticates a request, LoginProxy applies
the same `http.CrossOriginProtection` check as for authentication
endpoints (ADR 0009):

- `GET`, `HEAD` and `OPTIONS` always pass.
- If the request has `Sec-Fetch-Site`, it must be `same-origin` or `none`.
  `same-site`, from a sibling subdomain, is refused.
- Otherwise, if it has `Origin`, the origin's host must match `Host`.
- Requests with neither header pass. They do not come from a browser, so
  the request is not a cross-site forgery.
- Origins in `trusted_origins` pass.

A refused request gets `403 cross-origin request rejected` and never
reaches the application. The session is left alone, because the browser's
user did nothing wrong.

### What is not checked

- **Access-token requests.** A token is sent explicitly by its client;
  browsers never attach it on their own.
- **Anonymous requests**, including requests whose cookie is invalid or
  expired. LoginProxy forwards no identity for them, so there is no
  authority to abuse. An application with its own cookies must protect
  them itself.
- **Applications with `authentication: none`.**

### Default on, with an opt-out per application

```yaml
applications:
  legacy:
    session_scope: web
    cross_origin_protection: endpoints   # default: sessions
```

- `sessions` (the default) checks authentication endpoints and every
  session-authenticated request.
- `endpoints` keeps the behaviour of ADR 0009: only authentication
  endpoints are checked. This is for an application that must accept
  cross-origin form posts with credentials and cannot list the origins in
  advance. Such an application takes on CSRF protection itself.

No option turns off the check on authentication endpoints.

The default changes behaviour for existing configurations. LoginProxy is
before version 1.0, and the configurations that break are exactly the
ones that relied on cross-origin cookie requests. Their administrators
should list those origins in `trusted_origins`.

## Consequences

- Sideband and other applications get CSRF protection for
  cookie-authenticated writes without code of their own. They must keep
  their own state-changing operations off `GET`.
- A browser-based client on another origin must either be listed in
  `trusted_origins` or use an access token.
- Logs show `cross-origin session request rejected` with the `Origin` and
  `Sec-Fetch-Site` values, so the administrator can tell an attack from a
  missing `trusted_origins` entry.
- ADR 0009's statement that "ordinary application routes are left to the
  application" no longer holds for session-authenticated requests.

## Amendment: protocol upgrades (Milestone 8)

The security review of Milestone 8 (docs/SECURITY.md) found that a
WebSocket handshake passed the check: it is a `GET`, and
`CrossOriginProtection` lets safe methods through. A WebSocket is not a
safe request. It opens a two-way channel with the user's authority, and
a page on a sibling subdomain receives the `SameSite=Lax` cookie for it
(cross-site WebSocket hijacking).

A session-authenticated request with an `Upgrade` header is therefore
checked as if its method were unsafe, with the same rules and the same
`trusted_origins`. Browsers always send `Origin` on WebSocket handshakes,
and current ones send `Sec-Fetch-Site`. Upgrades with an access token, or
without a session, are not checked, as above. Refusals are audited as
`request.cross_origin` with an `upgrade` attribute.
