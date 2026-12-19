# Testing LoginProxy

| Command | What it runs | Time |
|---|---|---|
| `make check` | gofmt, `go vet`, every unit and integration test, fuzz seed corpora | ~30 s |
| `make race` | the tests under the race detector | ~1 min |
| `make e2e` | builds, then `examples/deployment/check.sh`: the real binaries on Unix sockets | ~15 s |
| `make fuzz` | each fuzzer for `FUZZTIME` (default 30s) | ~3 min |
| `make bench` | the benchmarks of [PERFORMANCE.md](PERFORMANCE.md) | ~3 min |

Run `make check race e2e` before every commit that touches request
handling; add `make fuzz` when changing parsing or sanitisation.

## Unit and integration tests

Each package tests itself (BLUEPRINT §35, unit testing). The proxy tests
(`internal/proxy`) are the integration tests: they run LoginProxy with
real realm and sessions databases in front of an HTTP server that reports
what it received, over loopback TCP, and cover the integration list of
§35: login with and without an existing session, required and optional
authentication, credential removal, logout and revocation, password
changes, registration and invitations, single sign-on and realm
isolation, access tokens, session variables under concurrency, and
failures of the store and the downstream server. `internal/admin`,
`internal/appapi` and `cmd/loginproxyctl` test the APIs and the CLI
through real Unix sockets.

## Security tests

Every attack listed in §35 has a test; [SECURITY.md](SECURITY.md) maps
each requirement to them. Cross-cutting ones are in
`internal/proxy/security_test.go`:

- `TestSecretsNeverLoggedOrForwarded` runs every credential-bearing
  operation with recognisable secrets and checks that none reaches the
  logs, the audit log or the application, and that no username is
  logged.
- `TestIdentifiersAreNotCredentials` tries to authenticate with session,
  user and token UUIDs.
- `TestAuditTrail` and `TestMetricsCount` check correlation identifiers
  and that nothing request-supplied becomes a metric label.

## Fuzzing

| Fuzzer | Property |
|---|---|
| `authreq.FuzzCredentialRemoval` | after credential fields are removed, no field matching them in any case remains |
| `proxy.FuzzRequestSanitisation` | no reserved or routing header survives, in any spelling |
| `proxy.FuzzPathPrefixEscape` | an accepted path cannot leave an upstream's path prefix, with `/` or `\` separators and `;` parameters |
| `proxy.FuzzCookieStripping` | no LoginProxy session cookie reaches the application |
| `session.FuzzParsePatch` | session variable patches never crash the parser; accepted ones encode to JSON objects |
| `config.FuzzParse` | no configuration crashes the loader; accepted ones validate again |
| `sshsig.FuzzParse` | no signature body crashes the SSHSIG parser or verifier |
| `webauthn.FuzzCBOR` | no input crashes the CBOR decoder; whatever it accepts re-encodes to the same value |
| `webauthn.FuzzParseResponses` | no passkey registration or assertion crashes parsing or verification |

`make fuzz FUZZTIME=10m` for a longer run. A failing input is saved under
the package's `testdata/fuzz/` and becomes a regression test: commit it
with the fix.

## End to end

`examples/deployment/check.sh` starts the built `loginproxy` and the
reference application on Unix sockets in a temporary directory and plays
NGINX, a browser and an agent: sign-in, cross-origin refusal, forged
headers, access tokens, 40 MiB uploads and downloads, ranges, server-sent
events, then the operator's view: audit records with request IDs and no
secrets, metrics, readiness, a verified backup and audit-file rotation.
Run it with the binaries you deploy.

When Node 22+ and Chrome are installed (`CHROME` names another binary), it
also runs `examples/deployment/passkeys.mjs`: headless Chrome with a
WebAuthn virtual authenticator, set up through the DevTools protocol,
uses the reference app's pages through a second LoginProxy on localhost.
It enrolls a passkey, signs in with it as the second step and
passwordless (from autofill and from a button), changes the password with
it and is refused removal of its last factor. That exercises the helper
script LoginProxy serves, which no Go test runs. Without them the check
prints a `skip` line.

systemd behaviour (`Type=notify`, watchdog) was checked with
`systemd-run --user -p Type=notify -p WatchdogSec=4s bin/loginproxy …`;
`internal/sdnotify` tests the protocol itself.
