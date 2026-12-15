# ADR 0004 — Go 1.27; Rewrite-based proxying; response and path hardening

- Status: accepted
- Date: 2026-12-16
- Supersedes: the toolchain parts of ADR 0001; the response-trailer
  consequence of ADR 0003

## Context

ADR 0001 kept the code compatible with Go 1.18, which no longer receives
security fixes. Go 1.27 is now installed.

After the Milestone 1 commit, an automated security review found three
problems. Two of them matter under Go ≥ 1.20:

1. Response **trailers** with reserved names were passed to clients
   (ADR 0003 had accepted this).
2. Since Go 1.20, `ReverseProxy` forwards **1xx informational responses**
   (e.g. `103 Early Hints`) by copying their headers straight to the client.
   `ModifyResponse` is never called for them, so reserved headers leaked.
3. **Dot segments** in the request path escaped an upstream path prefix.
   Neither `net/http` nor NGINX (`proxy_pass` without a URI) normalises
   paths, so `GET /../admin` on a route with upstream `…/media` reached
   `/media/../admin`, which the upstream resolves to `/admin`.

## Decision

- `go.mod` declares `go 1.27`. Modern standard-library facilities are used
  freely: `log/slog`, `errors.Join`, `ServeMux` method patterns,
  `sync.WaitGroup.Go`, range-over-int.
- The proxy uses `ReverseProxy.Rewrite` instead of `Director`.
  - `Rewrite` runs after hop-by-hop headers, including any named in
    `Connection`, and `X-Forwarded-*` have been removed from the outbound
    request. Headers it sets therefore cannot be deleted by the client.
  - Forwarding metadata is passed from the handler to `Rewrite` in the
    request context, instead of rewriting `RemoteAddr`.
  - `SetURL` joins the upstream path prefix, then `Host` is restored to the
    client's value.
- **1xx responses:** the `ResponseWriter` given to `ReverseProxy` is wrapped,
  so `WriteHeader` with a 1xx code other than 101 first strips reserved
  headers. The wrapper exposes `Unwrap()`, so `http.ResponseController` can
  still flush and hijack.
- **Trailers:** `ModifyResponse` removes reserved names from the announced
  trailers. The body is wrapped so that, at EOF (when trailer values
  arrive), reserved trailers are removed again before `ReverseProxy` copies
  them. 101 responses are skipped, because their body is the raw
  connection.
- **Dot segments:** requests whose decoded path contains a `.` or `..`
  segment are rejected with `400`. `\` counts as a separator and `;`
  parameters are ignored, because some servers treat `\..` and `..;` as
  parent references. Legitimate clients never send such paths; browsers
  resolve them before sending.

Each fix has a regression test, confirmed to fail without the fix.

## Consequences

- From Milestone 3, any header LoginProxy adds to a response (for example
  `Set-Cookie`) must be added in `ModifyResponse`, not before calling
  `ServeHTTP`. `ReverseProxy` clears the `ResponseWriter` header map after
  each 1xx response. Downstream 1xx responses must also be prevented from
  setting LoginProxy cookies.
- Logging is structured (slog): text or JSON, selected in the configuration.
