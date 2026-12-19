# ADR 0021 — Machine keys: SSH-signed challenges for service accounts

- Status: accepted; implemented
- Date: 2026-12-19

## Context

Service accounts (ADR 0010) authenticate only with access tokens, which an
administrator issues and then installs on the machine. These are bearer
secrets:

- whoever copies one can use it until it expires or is revoked
- they are typically long-lived, because expiry is awkward for a machine
- they sit in a configuration file on the machine

docs/SECURITY.md lists this as a limitation.

Machines should be able to prove who they are with a cryptographic key.
The private key stays on the machine, and nothing stored there can be
replayed elsewhere.

Constraints:

- **TLS ends at NGINX** (ADR 0002). Client certificates would have to be
  verified by NGINX and passed in a header. The trust decision would then
  live in NGINX configuration, against the principle that LoginProxy
  enforces authentication centrally. The proof must therefore be made at
  the HTTP layer.
- **Machines may have no reliable clock.** Examples are embedded devices
  without a battery-backed clock and freshly booted virtual machines. The
  proof must not depend on the client knowing the time.
- **Clients should need no special library.** A shell script on a minimal
  host should be able to authenticate.
- **Requests to applications should not change.** ADR 0010's token path,
  identity protocol and revocation rules are settled and tested.

`ssh-keygen -Y sign` (OpenSSH 8.1 and later) produces detached signatures
in the SSHSIG format. It works with every OpenSSH key type, including
keys held in ssh-agent and FIDO hardware keys (`sk-` types). It also
separates uses by a *namespace*, so a signature made for one purpose
(`git`, `file`) cannot be used for another.

## Decision

A service account may have registered **SSH public keys**. A machine holding
the private key exchanges a signature over a **server-issued challenge** for
an ordinary **short-lived access token**. Every request after that uses the
unchanged ADR 0010 token path.

### Keys

- Keys are **account credentials**, like passwords, and live in the realm
  database (realm schema version 5, table `ssh_keys`).
  - Deleting the account deletes its keys.
  - Disabling the account keeps them, but they cannot be used until the
    account is enabled again.
- **Only service accounts** may have keys. A key would let a person bypass
  the realm's password and second-factor policy (ADR 0020).
- Accepted types:
  - `ssh-ed25519`
  - `ecdsa-sha2-nistp256/384/521`
  - `sk-ssh-ed25519@openssh.com` and `sk-ecdsa-sha2-nistp256@openssh.com`
    (hardware keys)
  - `ssh-rsa` keys of at least 3072 bits, with SHA-2 signatures only
- Certificates are refused.
- A key is identified by its SHA-256 fingerprint (`SHA256:…`, as
  `ssh-keygen -l` prints it).
  - A fingerprint is **unique within a realm**: one key, one account. The
    client therefore never has to say which account it is.
  - An account may have at most 20 keys.
- Each key has an optional name (default: the comment of the public key
  line), its creation time and its last use.
- Only administrators add and remove keys, through the admin API and
  `loginproxyctl key`. Only the public key is ever submitted.

### Key login endpoint

`applications.<app>.endpoints.key_login: "POST /path"`

- Only for applications that set `access_tokens: true`.
- **LoginProxy answers it itself and never forwards it**, as with
  `mfa_setup`.
- Responses are JSON with `Cache-Control: no-store`.
- No session cookie is read or set, and the cross-origin check does not
  apply: this is not a browser operation.
- An `Authorization: Bearer lpt1_…` header is refused with 400, as at the
  other authentication endpoints.

**Step 1: `GET /path` returns a challenge.**

```json
{"challenge": "lpc1_…", "expires_in": 120}
```

The challenge is stateless:

- It is `lpc1_` followed by the base64url encoding of
  `expiry ‖ 16 random bytes ‖ HMAC-SHA256(expiry ‖ random ‖ application)`,
  with the MAC truncated to 16 bytes.
- The HMAC key is random and generated when the process starts. A restart
  therefore invalidates every outstanding challenge, which costs a client
  one retry.
- Issuing a challenge stores nothing, so unauthenticated clients cannot
  consume memory.
- A challenge is valid for 120 seconds, measured by LoginProxy's clock.
  That allows time to touch a hardware key.
- It is valid only at the endpoint of the application that issued it.

**Step 2: `POST /path` exchanges the signed challenge for a token.** The
body is JSON or form-encoded, parsed strictly like other authentication
bodies:

| Field | Value |
|---|---|
| `challenge` | the challenge, unchanged |
| `signature` | the armored output of `ssh-keygen -Y sign -n loginproxy` over the challenge's exact bytes, with no newline |

The answer:

```json
{"access_token": "lpt1_…", "token_type": "Bearer", "expires_in": 3600, "token_id": "…"}
```

LoginProxy, in order:

1. Checks the challenge's MAC, application and expiry, and that it has
   not been used. A bad, expired or used challenge gets
   `400 {"error": "invalid_challenge"}`. The client should fetch a new
   one. Nothing is stored at this point.
2. Each challenge can be exchanged **once**:
   - Used challenges are remembered in memory until they expire.
   - A challenge is marked used only after its signature verifies with a
     registered key of an active service account (step 4), atomically, so
     one of several concurrent exchanges succeeds. A failed attempt
     leaves nothing behind. Unauthenticated clients therefore cannot fill
     the memory, and a valid signature cannot be replayed.
   - At most 100 000 challenges are remembered at a time. Past that limit
     LoginProxy answers 503; only key holders can reach it.
3. Parses the SSHSIG blob and checks:
   - namespace `loginproxy`, so that git or file signatures made with the
     same key cannot be replayed here
   - hash `sha256` or `sha512`
   - an accepted key type, and the signature over the challenge
4. Looks up the key by fingerprint in the application's realm. The
   account must exist, be active and be a service account.
5. Issues an access token for the application's session scope:
   - not restricted to particular applications, the same reach as a
     browser session in that scope
   - lifetime `session_scopes.<scope>.key_token_lifetime`: default 1 hour,
     at least 1 minute, at most 30 days
   - the key recorded on the token (`key_id`; sessions schema version 6)
6. Records the key's last use.

Failures of steps 3 and 4 all get the same answer,
`401 {"error": "invalid_credentials"}`:

- unknown key, bad signature or wrong namespace
- the account is disabled, deleted or a person
- the key type is not accepted

The audit log records the specific reason. Failures count against the
per-address login rate limit, and a client that is locked out gets 429.
Malformed bodies get 400.

The namespace is fixed rather than configurable: the challenge already
binds the signature to this server and application.

### Using the token

Nothing changes from ADR 0010, except:

- `X-Auth-Methods` is `key` instead of `token`, so applications can tell a
  key-backed token from one an administrator issued.
- **Revocation by key.** Removing a key revokes every token issued with it
  (reason `key_removed`).
  - Each use of such a token also checks that its key still exists. This
    is the same safety net as the account check: a key removed while the
    sessions database was unreachable still stops working.
- Disabling or deleting the account revokes its tokens, as before.

A token expiring is the client's cue to sign in again: on
`401 error="invalid_token"`, fetch a challenge, sign it and retry. The
machine needs no clock and no knowledge of the lifetime, which is also
returned as `expires_in` for clients that want to renew early.

### Long-lived tokens remain

Administrator-issued tokens (ADR 0010), including `never`, stay available
for service accounts with or without keys. Some clients cannot run
`ssh-keygen` or handle a second request, and for them a long-lived token
is the practical choice. Keys are the recommended option, not a mandatory
one.

### Administration

Admin API:

```
POST   /v1/realms/{realm}/users/{id}/keys          {"public_key", "name"?} -> key
GET    /v1/realms/{realm}/users/{id}/keys          -> {"keys"}
DELETE /v1/realms/{realm}/users/{id}/keys/{key}    -> {"key", "tokens_revoked"}
```

CLI:

```
loginproxyctl key add    --realm R (NAME | --id ID) [--name LABEL] [FILE | -]
loginproxyctl key list   --realm R (NAME | --id ID)
loginproxyctl key remove --realm R (NAME | --id ID) KEY_ID|FINGERPRINT
```

`{key}` is a key ID or a fingerprint. Account listings show each
account's number of keys. Adding and removing
keys are audited (`admin.key.add`, `admin.key.remove`). A key login is
audited as `auth.key_login`.

### A client in shell

```sh
url=https://api.example.org/.auth/key
c=$(curl -fsS "$url" | jq -r .challenge)
sig=$(printf %s "$c" | ssh-keygen -Y sign -n loginproxy -f /etc/machine/id_ed25519 -q)
TOKEN=$(jq -n --arg c "$c" --arg s "$sig" '{challenge:$c, signature:$s}' |
  curl -fsS -H 'Content-Type: application/json' --data @- "$url" | jq -r .access_token)
```

## Alternatives considered

- **Mutual TLS.** NGINX would make the trust decision (see Context).
  Certificates also need a certificate authority and renewal, which is
  exactly the expiry problem this ADR avoids.
- **HTTP Message Signatures (RFC 9421) on every request.** This binds every
  request to the key, which is stronger than a short-lived token. But every
  client would need a signing library, plain `curl` would stop working,
  request bodies would need digests, and every request would pay for a
  signature check. Once tokens last an hour, the extra protection is small.
- **Client timestamps instead of challenges** (as in `private_key_jwt`).
  This saves a round trip, but requires the client to have a correct clock.
- **JWTs signed with the key.** JWTs suit OAuth tooling but need a JOSE
  library on the client. SSH keys and `ssh-keygen` are already on almost
  every machine, along with agents and hardware-key support.
- **Binding tokens to the key for each request (DPoP-style).** Deferred.
  The short lifetime bounds how long a leaked token is useful, and a
  per-request proof would bring back RFC 9421's client burden.
- **A new `machine` account kind.** Deferred until a use case needs
  applications to tell machines apart from other automation.
  `X-Auth-Methods: key` already says how a token was obtained.

## Consequences

- A machine can authenticate without holding a long-lived secret LoginProxy
  could leak, and without a clock. The private key can live in ssh-agent, a
  TPM-backed agent or a hardware key.
- A token stolen from a key-authenticated machine is useful for at most
  `key_token_lifetime`.
- Each key login creates an access token record. A client that signs in
  far more often than its tokens expire fills the sessions database until
  the purge (retention as for other tokens). The rate limit bounds failed
  attempts but not successful ones; the audit log shows the rate.
- Applications and their requests are unchanged. Only `X-Auth-Methods`
  gains the value `key`.
- One more endpoint is answered by LoginProxy itself, and LoginProxy now
  parses SSHSIG, a small and well-specified format, using
  `golang.org/x/crypto/ssh` for keys and signature checks.
