# ADR 0002 — Trusted ingress and route resolution

- Status: accepted
- Date: 2026-12-16

## Context

BLUEPRINT §7 and §11: LoginProxy sits behind NGINX, which selects a route by
setting an explicitly configured route identifier. Clients must never select
arbitrary destinations, and routing information may only be accepted from
trusted sources.

## Decision

### Ingress

- **TCP listener:** `server.trusted_ingress` (IP addresses or CIDR prefixes)
  is mandatory. Connections from any other peer receive `403` and are
  closed; nothing is forwarded. Prefixes of length 0 (`0.0.0.0/0`, `::/0`)
  are rejected as configuration errors. IPv4-mapped IPv6 addresses are
  normalised.
- **Unix socket listener:** every peer is trusted; access is controlled by
  filesystem permissions. `trusted_ingress` is rejected with a Unix listener
  so that nobody believes it adds protection. The socket is created under
  umask `0177`, then set to `socket_mode` (default `0660`); modes granting
  access to other users are rejected. A stale socket is replaced, but any
  other file at that path is an error.

Because untrusted peers are refused outright, every header that reaches route
resolution comes from a trusted ingress.

### Routes

- The routing header defaults to `X-Gateway-Route` (`server.route_header`). It
  may not be a reserved internal-protocol name or a header with an
  established meaning (`Host`, `Cookie`, `Authorization`, forwarding headers,
  hop-by-hop headers, …).
- Resolution considers **every** copy of the routing header, including
  copies whose names differ only in case or by `_`/`.` instead of `-`.
  - no value → `404`
  - more than one value → `400` (ambiguous)
  - one value that is not exactly a configured route identifier → `404`
- Route identifiers and application names match
  `^[a-z0-9][a-z0-9._-]{0,63}$`; values are compared exactly (no case
  folding, no list parsing).
- Hostname- and path-based routing (BLUEPRINT §7, "may") is not implemented;
  NGINX performs that selection and expresses it as a route identifier.

### Upstreams

- Only `http://host:port[/prefix]`, `https://host:port[/prefix]` and
  `unix:/absolute/path` are accepted. An explicit port is required. User
  information, query strings, fragments, escaped or unclean path prefixes
  are rejected.
- Transports ignore `HTTP_PROXY`/`HTTPS_PROXY` so the configured destination
  is always the real destination.
- The request target cannot override the destination: absolute-form targets
  are rewritten to the configured upstream, `CONNECT` is refused (`400`),
  and `OPTIONS *` is answered by `net/http` without being forwarded.

### LoginProxy-generated errors

Plain text, `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`.
Details go to the log, not the response.

| Situation | Status |
|---|---|
| Untrusted peer | 403 |
| Missing or unknown route | 404 |
| Ambiguous route, `CONNECT`, non-origin-form target | 400 |
| Downstream unreachable or failed | 502 |
| `response_header_timeout` exceeded | 504 |

## Consequences

A misconfigured NGINX location that omits the route header is visible
immediately as a `404` with a specific log line, never as traffic to a
default destination.
