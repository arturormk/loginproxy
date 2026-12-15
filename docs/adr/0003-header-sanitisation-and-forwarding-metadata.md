# ADR 0003 — Header sanitisation and forwarding metadata

- Status: accepted; response-trailer handling superseded by ADR 0004
- Date: 2026-12-16

## Context

BLUEPRINT §10–11: the identity protocol is only trustworthy if a client can
never deliver a reserved header to a downstream application, and a
downstream application can never deliver one to a client. Sanitisation must
handle case-insensitivity, duplicates and ambiguous representations.

## Decision

### Reserved namespace

Any header whose **normalised** name starts with `X-AUTH-`, `X-SESSION-` or
`X-LOGINPROXY-` is reserved. Normalisation upper-cases the name and replaces
every character other than an ASCII letter or digit with `-`.

This closes the alias problem: CGI, PHP, WSGI, Rack and similar environments
expose both `X-Auth-User-Id` and `X_Auth_User_Id` as `HTTP_X_AUTH_USER_ID`,
so an exact-name filter would let a client forge identity through the
underscore spelling. NGINX drops such headers by default
(`underscores_in_headers off`), but LoginProxy does not rely on that.

### Requests

Before forwarding, LoginProxy removes:

1. every reserved header, under any spelling;
2. every alias of the routing header;
3. forwarding metadata it regenerates: `Forwarded`, `X-Forwarded-For`,
   `X-Forwarded-Host`, `X-Forwarded-Proto`, `X-Forwarded-Port`,
   `X-Forwarded-Prefix`, `X-Real-Ip` (any spelling);
4. `Connection` tokens naming any of the above, so the hop-by-hop mechanism
   cannot be used to delete headers LoginProxy inserts;
5. reserved names from declared request trailers.

Unrelated headers, including `Cookie` and `Authorization`, pass unchanged in
Milestone 1. From Milestone 3, LoginProxy's own cookie and bearer token are
consumed (BLUEPRINT §11).

### Regenerated forwarding metadata

- `X-Forwarded-For`: a **single** address, the external client. It is taken
  from the last entry of the canonical `X-Forwarded-For` sent by the trusted
  ingress (NGINX is configured to set `$remote_addr`). Earlier entries are
  client-controlled and are discarded. If the ingress supplies none, the TCP
  peer address is used; for a Unix listener the header is omitted.
- `X-Forwarded-Proto`: the ingress value if it is exactly `http` or `https`,
  otherwise `http`.
- `X-Forwarded-Host`: the request's `Host`.
- `Host` is preserved so applications can generate absolute URLs.

### Responses

Reserved headers are removed from downstream responses, including `101
Switching Protocols` responses. From Milestone 3 onward, LoginProxy reads and
consumes the headers meant for it (operation results, session patches) before
this removal, and downstream attempts to set LoginProxy cookies are blocked.

### Transparency

- `DisableCompression` is set on upstream transports. Otherwise Go adds
  `Accept-Encoding: gzip` to requests that lack it and silently decompresses
  the response.
- Ordinary bodies are streamed. The server has no read or write timeout,
  only `read_header_timeout` and `idle_timeout`. Server-sent events and
  unknown-length responses are flushed immediately.

## Consequences

- Downstream applications receive one client address and need not parse
  proxy chains.
- Any future header in the internal protocol must use one of the reserved
  prefixes. Otherwise it is not protected by sanitisation.
- Response trailers are passed through without filtering. They cannot set
  cookies in browsers, and LoginProxy will never read control data from
  them.
