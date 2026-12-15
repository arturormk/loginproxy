# ADR 0001 — Record architecture decisions; implementation baseline

- Status: accepted; toolchain parts superseded by ADR 0004
- Date: 2026-12-16

## Context

BLUEPRINT §5 and §39 require implementation choices and architectural
decisions to be documented as development proceeds.

## Decision

Decisions are recorded as numbered ADRs in `docs/adr/`. An ADR is never
rewritten after acceptance; a later ADR supersedes it.

The implementation baseline for Milestone 1 is:

- **Language and toolchain.** Go, module path `loginproxy`. The code is kept
  compatible with Go 1.18, the toolchain currently available on the
  development machine. Go 1.18 no longer receives security fixes, so the
  minimum version will be raised to a supported release before any
  deployment (see *Consequences*).
- **HTTP proxying.** `net/http/httputil.ReverseProxy` from the standard
  library, one instance and one `http.Transport` per route. It provides
  hop-by-hop header handling, protocol upgrades (WebSocket), streaming,
  immediate flushing of server-sent events and unknown-length bodies, and
  request cancellation.
- **Configuration.** YAML via `gopkg.in/yaml.v3`, decoded strictly
  (`KnownFields`): unknown keys are errors. The schema only contains settings
  that are implemented; future keys are added with their milestone.
- **Durations** accept Go syntax plus whole days (`30d`), and must be strings.
- **Third-party dependencies** are limited to `gopkg.in/yaml.v3` at this
  stage. Planned additions: `golang.org/x/crypto/argon2` (Milestone 2) and a
  SQLite driver (Milestone 2; `modernc.org/sqlite` is preferred so builds stay
  `CGO_ENABLED=0`, subject to its minimum Go version).

## Consequences

- Go 1.18 predates `log/slog`, `errors.Join` and `ReverseProxy.Rewrite`;
  Milestone 1 uses `log`, a custom multi-error type and `Director`. Upgrading
  the toolchain (≥ 1.22) should happen before Milestone 2, together with a
  move to `Rewrite` and structured logging.
- Strict decoding means the illustrative configuration in BLUEPRINT §30 is
  not yet accepted as a whole; that is intentional.
