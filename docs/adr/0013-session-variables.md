# ADR 0013 — Limited session variables

- Status: accepted
- Date: 2026-12-17

## Context

BLUEPRINT §23–24 lets an application keep a little state with a browser
session, such as a language, a workspace or a filter, without running its
own session store. The blueprint fixes the rules:

- Variables are namespaced by logical application.
- They are bounded in size.
- They end with the session.
- They never touch identities, credentials or policies.

It leaves the protocol open: the encoding, versioning, patch semantics,
concurrent updates and failure behaviour. This ADR settles them. It also
adds the two application API capabilities that ADR 0012 reserved,
`session.status` and `session.variables`.

## Decision

### Opt-in per application; the namespace is the application

```yaml
applications:
  forum:
    session_scope: web
    session_variables: {enabled: true, max_bytes: 4096}
```

- Nothing changes for applications that do not enable variables. They
  receive no variable headers, and any patch they send is refused. This is
  how an application opts out (§24).
- `session_variables` requires a session scope.
- `max_bytes` defaults to 4096 and must be between 256 and 8192. It bounds
  the compact JSON of the whole namespace. The forwarded header is about a
  third larger, because the JSON is base64url-encoded.
- **The namespace is the application's name**, and LoginProxy derives it
  from the route. Every route of one application shares the namespace.
  Applications that share a session scope (single sign-on) still never see
  each other's variables.
- **Rejected: a configurable namespace name.** It would let two
  applications share variables by configuration. The blueprint says they
  must not share them automatically, and nothing needs it yet.

### Values: one flat JSON object of scalars

- The namespace is a JSON object whose keys match
  `[A-Za-z0-9_.-]{1,64}`. Its values are strings, numbers or booleans.
- Objects and arrays are refused as values. Session variables are not a
  document store (§23).
- Duplicate keys, invalid UTF-8 and trailing data are refused.
  `encoding/json` would otherwise keep the last duplicate silently, and a
  patch must mean exactly one thing.

### Request headers

Only requests with a live browser session reach an application with
variables enabled. Those requests carry:

```
X-LoginProxy-Session-Data: eyJsYW5nIjoiZXMifQ        base64url(JSON), no padding
X-LoginProxy-Session-Version: 7
```

- Both headers are always sent together. An empty namespace is `e30`
  (`{}`) at version 0, so the presence of the version header tells the
  application that it may patch.
- **Base64url rather than raw JSON.** Header values are not a safe channel
  for arbitrary UTF-8 or control characters, and frameworks disagree on
  how to decode them. Base64url is unambiguous everywhere and costs one
  decoding call.
- **The names use the `X-LoginProxy-` prefix,** not the blueprint's
  provisional `X-Session-Data`. Both prefixes are already reserved, so
  client copies are stripped. The prefix says whose protocol it is.
- **Not sent with access tokens.** A token is not a session (ADR 0010).
  Programmatic clients carry their own state.

### Response headers: a merge patch

```
X-LoginProxy-Session-Patch: eyJsYW5nIjoiZnIiLCJ0bXAiOm51bGx9   {"lang":"fr","tmp":null}
X-LoginProxy-Session-If-Version: 7                             optional
```

- The patch follows JSON Merge Patch (RFC 7386), restricted to one level.
  A key with a value sets it, and a key with `null` deletes it. Keys that
  are not mentioned are kept.
- Padding (`=`) is accepted on input, because common libraries add it.
- LoginProxy applies the patch and removes both headers before the
  response leaves. Like every reserved header, they never reach the
  client.
- Patches are read from the final response headers only. Patches in
  trailers and in 1xx responses are stripped and ignored.
- A patch that changes nothing does not bump the version.

### Concurrent updates

- Each patch is applied in one SQLite write transaction: read the
  namespace, merge, check the size, then write with `version + 1`.
- Because keys are merged, two concurrent requests that change different
  keys both persist. Two that change the same key: the later commit wins.
  That is the documented behaviour (§24), not a silent overwrite of
  unrelated values.
- An application that needs more sends `X-LoginProxy-Session-If-Version`
  with the version it was given. If the namespace has changed since then,
  the patch is refused.
- **Rejected: always requiring the version.** Most variables, such as a
  language or a last-used filter, are last-writer-wins by nature. Forcing
  a precondition would turn every pair of parallel requests from one page
  into a conflict.

### Failure is visible: the response is replaced

A patch that cannot be applied is never passed off as a success (§24):

| Cause | Client receives |
|---|---|
| Variables not enabled for the application; no live browser session on the request (anonymous, access token, logout); malformed, duplicated, invalid or oversized patch | `502 Bad Gateway` |
| `If-Version` does not match; the session ended while the request was in flight | `409 Conflict` |
| Database failure | `503 Service Unavailable` |

- The downstream response is discarded, and the cause is logged with the
  application and session ID. Variable values are never logged.
- **This changes what was first proposed,** which was to forward the
  response with a failure header and a log entry. A header the browser
  ignores does not prevent a page from saying "saved" when nothing was
  saved. The application set the header, so it is an application error,
  and the fault surfaces where it is noticed during development.
- An oversized patch is refused whole. No partial application.

### Lifetime

- Variables are stored in the sessions database (schema version 4,
  `session_variables`), keyed by session and application. A foreign key
  with `ON DELETE CASCADE` removes them with their session.
- They are deleted as soon as a session is revoked. The purger also
  deletes those of expired sessions (idle or absolute) on every run,
  without waiting for the retention period that keeps session records.
- Reads happen only for a session already validated as live, so variables
  outlive their session in no observable way.
- Token rotation keeps the session ID, so variables survive a password
  change. A new login creates a new session with an empty namespace.
- **Anonymous sessions are not supported.** The blueprint makes them
  optional. Without them, login needs no migration step and rotation stays
  simple. They can be added later behind a separate opt-in.
- **Rejected: per-variable expiry.** A variable lives as long as its
  session. An application that wants a shorter life stores a timestamp
  next to the value.

### Application API

| Method & path | Capability |
|---|---|
| `GET /v1/sessions/{id}` | `session.status` → id, user, activity and expiry of the session |
| `GET /v1/sessions/{id}/variables` | `session.variables` → `{"variables", "version"}` |
| `PATCH /v1/sessions/{id}/variables` | `session.variables`, body `{"patch", "if_version"?}` → `{"variables", "version"}` |

- An application sees only sessions of its own session scope. Any other
  session ID is reported as not found.
- `session.status` reports ended sessions too, with `active: false` and the
  revocation reason, so a background job can tell "logged out" from
  "unknown".
- `session.variables` requires `session_variables.enabled`. It works only
  on live sessions and only on the caller's own namespace. Failures map to
  `404 session_not_found`, `409 version_conflict` and
  `422 invalid_session_variables`, with reasons `invalid_key`,
  `invalid_value`, `malformed` or `too_large`.
- Patches through the API are logged like other changes made through the
  API, with the keys they changed but not the values.

## Consequences

- Applications get small per-session state with no session store of
  their own. Values stay under the application's control and out of the
  browser.
- A buggy patch breaks the response it rides on. This is deliberate, and
  developers see it at once.
- Every request to an application with variables enabled reads one small
  row. Requests to other applications are unaffected.
- The variable headers are visible to every downstream server of the
  application. They must not hold secrets that the application would not
  put in its own database.
