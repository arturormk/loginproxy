# ADR 0016 — Metrics, health checks and systemd integration

- Status: accepted
- Date: 2026-12-17

## Context

BLUEPRINT §33 asks for health checks and operational metrics that do not
reveal private authentication information, and §37 for systemd
integration. Until Milestone 8, LoginProxy offered neither: systemd
considered it started as soon as the process existed, before databases
and sockets were open, and nothing measured traffic, refusals or failures
except reading logs.

## Decision

### One private listener

```yaml
metrics:
  listen: "unix:/run/loginproxy/metrics.sock"   # or "127.0.0.1:9464"
```

serves:

- `GET /metrics`: the Prometheus text format (0.0.4).
- `GET /health`: `200 ok` while the process serves requests (liveness).
- `GET /ready`: `200 ok` when every database answers a read of its
  header, else `503` listing the failures (readiness).

There is no authentication, so the listener must be private: a Unix
socket (default mode 0660), or TCP with an explicit host. A non-loopback
address is accepted with a warning (ADR 0019). The proxy listener never
serves these paths: everything that reaches it is a route.

### No client library

`internal/metrics` is a small registry (counters, gauges, histograms, and
gauges computed at scrape time) and the text format, about 400 lines.
The Prometheus client library would bring a dependency tree larger than
LoginProxy for a format that fits on one page.

### What is measured, and what never is

Labels are configuration names (route, application, session scope,
realm) or fixed vocabularies (status class, rejection reason, audit event
and outcome, credential type). Nothing derived from a request becomes a
label: an unknown route is counted under `route="none"`, never under its
name. No user, session, token, address or username appears anywhere.

The metrics are listed in docs/OPERATIONS.md. The main ones:

- `loginproxy_http_requests_total{route,class}`,
  `loginproxy_http_requests_in_flight`,
  `loginproxy_http_response_header_seconds{route}` (time to response
  headers: total duration means nothing for streamed bodies).
- `loginproxy_http_rejected_total{reason}`: requests LoginProxy answered
  itself.
- `loginproxy_http_forwarded_total{app,credential}`.
- `loginproxy_upstream_errors_total{route,kind}`.
- `loginproxy_audit_events_total{event,outcome}` (ADR 0015).
- `loginproxy_api_requests_total{api,class}`.
- Read at scrape time: `loginproxy_sessions_active{scope}`,
  `loginproxy_access_tokens_active{scope}`,
  `loginproxy_accounts{realm,status}`,
  `loginproxy_rate_limit_entries{key}`.
- Process: build information, start time, goroutines, heap, open file
  descriptors, resident memory.

### systemd: notify and watchdog

The unit is `Type=notify`. LoginProxy sends `READY=1` once its databases
are open and every listener is accepting, so `After=loginproxy.service`
in NGINX's ordering means something, and `STOPPING=1` when it begins to
shut down. `internal/sdnotify` implements the datagram protocol directly
(no libsystemd).

With `WatchdogSec=30s`, LoginProxy sends `WATCHDOG=1` every 15 seconds,
but only after the readiness checks pass. A process whose databases stop
answering, or that is stuck, is restarted by systemd. Restarting does not
fix a full disk, but it does recover from a wedged database handle, and
the restart is visible in `systemctl status` and the journal.

Socket activation was considered and left out: LoginProxy restarts in
well under a second, and passing several listeners with their modes
through systemd would complicate configuration for little gain.

## Consequences

- Monitoring needs access to the metrics socket: add the Prometheus
  user to the `loginproxy` group, or listen on loopback.
- Cardinality is bounded by the configuration.
- Metrics are per process and reset at restart, like the rate limiter.
- The unit file's hardening keeps working with notify: the notification
  socket is `AF_UNIX`.
