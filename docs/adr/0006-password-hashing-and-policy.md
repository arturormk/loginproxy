# ADR 0006 — Password hashing and policy

- Status: accepted
- Date: 2026-12-16

## Context

BLUEPRINT §16 and §32 require the following:

- Passwords are stored only as Argon2id hashes, with configurable
  parameters.
- Authentication failures are generic and do not allow account
  enumeration.

## Decision

### Hashing

- Argon2id from `golang.org/x/crypto/argon2`, with a 16-byte random salt and
  a 32-byte key. Hashes are stored in the PHC string format:
  `$argon2id$v=19$m=…,t=…,p=…$salt$hash`.
- The parameters are configured globally under `password_hashing`. The
  defaults are RFC 9106's second recommendation: 64 MiB, t=3, p=4. New
  parameters must meet the OWASP minimum: at least 7 MiB, and memory ×
  iterations ≥ 36 MiB.
- Parsing of stored hashes is strict: exact field order, canonical numbers,
  strict base64, and bounds on memory, iterations, salt and key length. A
  corrupted or tampered row therefore cannot request unbounded work.
- Verification uses the parameters stored in the hash. When they differ
  from the current ones, a successful login re-hashes the password. The new
  hash replaces the old one only if the stored hash has not changed in the
  meantime (compare-and-swap).
- **Concurrency limit:** a semaphore limits simultaneous hash operations
  (`max_concurrent`, default = number of CPUs). Each operation takes
  `memory` RAM, so a burst of logins queues instead of exhausting memory.
  Waiting respects request cancellation.

### Timing and enumeration

`Realm.Authenticate` performs exactly one Argon2id verification on every
path. An unknown user, or an account without a password, is verified against
a dummy hash created at start-up. All failures return `ErrInvalidCredentials`.

The precise reason is available only through `*AuthError`, for audit logs:
`unknown_user`, `no_password`, `wrong_password`, `disabled`, or
`invalid_password`.

Account status is checked after the password, so whether an account is
disabled is never observable without its password. Storage errors are
returned as errors, never as failed logins (§11, "fail safely").

### Normalisation and policy

- Every password, at creation and at login, is normalised the same way:
  - it must be valid UTF-8;
  - it is converted to NFKC (NIST SP 800-63B), so the same password typed
    on different devices and keyboards hashes identically;
  - control characters are rejected;
  - it may be at most 1024 bytes.
- The per-realm policy counts code points after normalisation. The default
  is 12–256 characters, configurable within 8–512. Passwords made only of
  spaces, or equal (case-insensitively) to the username, are rejected.
  There are no composition rules, as NIST recommends.
- A password breach blocklist is deferred.

## Consequences

- Changing the normalisation form later would invalidate every stored hash.
  NFKC is therefore fixed for the life of the hash format.
- `max_concurrent × memory` is the peak hashing memory. Deployments must
  size it (for example, 4 × 64 MiB = 256 MiB).
- Login rate limiting (Milestone 3) is still required: the semaphore bounds
  resource use, not guessing.
