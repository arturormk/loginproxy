# ADR 0018 — Batched last-use times

- Status: accepted
- Date: 2026-12-17

## Context

A session's idle timeout needs its last-seen time. ADR 0008 limited the
update to once a minute per session, and access tokens and application
keys did the same with their last-used times. Each update was its own
transaction, committed with `synchronous=FULL`, in the request path.

Milestone 8's benchmarks (docs/PERFORMANCE.md) measured the cost on an
NVMe disk with btrfs: about 11 ms per commit, and under concurrency much
worse, because SQLite serialises writers and its busy handler sleeps
between retries. With an update on every validation, the whole process
managed about 25 validations a second. With the once-a-minute limit,
that caps LoginProxy at roughly 1,500 sessions active within any minute
before requests queue behind the database, and each of those requests
waits for a disk flush. BLUEPRINT §29 asks for exactly this to be
designed out.

## Decision

Validations record last-use times in memory. A background goroutine
writes all pending times in one transaction every 10 seconds, and
`Close`, `Purge` and `Backup` write them first.

- Every read of a session, token or key applies its pending time, so
  idle expiry, `loginproxyctl session list` and the application API see
  current values.
- Writes use `max(stored, pending)`, so an older time never overwrites a
  newer one, and skip revoked records.
- A failed flush keeps the times pending and retries.
- Revocations, logins, password changes and every other state change are
  still committed synchronously before the response.

## Consequences

- Validation no longer writes in the request path: 13.5 µs per
  validation in the worst case, against 40.7 ms before (5.6 µs once the
  connection pool was fixed, docs/PERFORMANCE.md). 10,000 pending
  updates are written in about 50 ms.
- A crash or power loss loses at most 10 seconds of last-use times. The
  only effect is that a session may idle-expire up to 10 seconds early.
  It can never extend a session or resurrect a revoked one.
- The purger must flush before deciding which sessions are idle, or it
  would delete the variables of sessions that are still in use
  (`TestPurgeSeesPendingActivity`).
- `loginproxy_sessions_active` (ADR 0016) counts from stored times and
  can lag by the flush interval.
