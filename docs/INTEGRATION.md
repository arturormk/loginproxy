# Putting an application behind LoginProxy

This guide is for people adapting an application to run behind LoginProxy.
[PROTOCOL.md](PROTOCOL.md) is the exact contract, and
[DEPLOYMENT.md](DEPLOYMENT.md) covers installing and running everything.
A worked example with an end-to-end check is at the end, followed by how
applications that keep their data in VaultDB fit in.

## What changes in the application

An application behind LoginProxy stops doing authentication. It keeps
everything else.

| The application no longer... | ...because LoginProxy |
|---|---|
| stores usernames, passwords or password hashes | keeps accounts in its realm databases |
| renders login logic, sets or checks auth cookies | performs login, logout and password changes, and owns the session cookie |
| validates API keys for people and agents | checks its own access tokens (`lpt1_…`) |
| guards forms and WebSockets against cross-site requests made with the session | refuses them by default ([ADR 0014](adr/0014-cross-origin-protection-for-sessions.md)) |
| implements expiry, "remember me" or revocation | enforces them, and `loginproxyctl` revokes |

It still owns its user interface (including the sign-in form), its own
profiles, its permissions and its data.

## Checklist

1. **Listen only where LoginProxy can reach.** Prefer a Unix socket with
   mode 0660 in a directory whose group only LoginProxy belongs to. A
   loopback port is reachable by every local user, who could then send any
   identity headers. Everything else depends on this.

2. **Read the identity from the headers.** `X-Auth-User-Id` is the user's
   UUID; `X-Auth-Session-Id`, `X-Auth-Credential` (`session` or
   `access_token`) and `X-Auth-User-Kind` (`person` or `service`) come with
   it. The four are present together or not at all. Reject a request whose
   headers are present but malformed instead of treating it as anonymous.

3. **Key everything on the UUID.** It never changes, even when the account
   is renamed, and is never reused. LoginProxy never tells the application
   the username. If people need a visible name, the application asks for one
   and stores it against the UUID, as Sideband does with handles (its
   decision D11).

4. **Decide who may do what.** LoginProxy says who is asking; whether they
   may is the application's decision. The coarsest control is in
   LoginProxy: who has an account in the realm, `authentication: required`,
   and which applications each access token is limited to.

5. **Render the sign-in pages, on the application's own host.** The session
   cookie is host-only, so the form must post to an endpoint on the host
   where the application is served. The application declares the endpoints
   (`endpoints: {login: "POST /login", ...}`) and LoginProxy performs the
   operation before forwarding the request, with the result in
   `X-Auth-Result`. An API-only application served on a host of its own
   can borrow a sign-in page from another application in its scope: NGINX
   sends `/login` on that host to the application that renders the form.

6. **Send browsers to sign in.** With `authentication: required` and
   `login_redirect: "/login"`, LoginProxy answers an anonymous `GET` or
   `HEAD` with `302` to `/login?next=<path>`. Other anonymous requests get
   `401`. Paths in `public_paths` stay open.

7. **Agents and scripts use access tokens.** Set `access_tokens: true`, make
   a service account (`loginproxyctl user create --service`) and issue it a
   token limited to the application (`token create --app`). The token is
   removed from `Authorization` before the request is forwarded. The
   application's own `Authorization` values pass through, but behind
   LoginProxy they are no longer needed. Machines that can run `ssh-keygen`
   are better served by a `key_login` endpoint and an SSH key
   (`loginproxyctl key add`): they hold no long-lived secret and get
   short-lived tokens (docs/PROTOCOL.md, "Key login for machines").

8. **Leave bodies to stream.** LoginProxy does not buffer requests or
   responses: uploads, downloads, range requests, `Expect: 100-continue`,
   server-sent events and long polls work as they do without it. It never
   reads the body of a request it refuses. The default route has no
   response timeout; set `response_header_timeout` on a route only if the
   application must answer quickly.

9. **Keep links absolute where needed.** Behind NGINX and LoginProxy the
   application cannot see its public URL from its socket; let it be
   configured if it builds absolute links. `X-Forwarded-Proto` and `Host`
   are also forwarded.

10. **Don't emit reserved headers.** LoginProxy removes any `X-Auth-*`,
    `X-Session-*` or `X-LoginProxy-*` header from responses, except for the
    documented session variable patch.

## Example: an application with its own sign-in page

[examples/deployment/](../examples/deployment/) holds one application,
`notes`, served at `https://notes.example.org`:

| File | What it is |
|---|---|
| [loginproxy.yaml](../examples/deployment/loginproxy.yaml) | the realm, scope, application and route |
| [application.service](../examples/deployment/application.service) | systemd unit giving the application a socket only LoginProxy can reach |
| [check.sh](../examples/deployment/check.sh) | end-to-end check |

The NGINX side is a single `location` using
[deploy/nginx/loginproxy-common.conf](../deploy/nginx/loginproxy-common.conf).

`check.sh` starts LoginProxy and the reference app (standing in for
`notes`) on Unix sockets in a temporary directory, then plays NGINX, a
browser and an agent:

```sh
make build
examples/deployment/check.sh
```

It checks that:

- an anonymous browser is redirected to the sign-in page, which itself
  stays open, and an anonymous write is refused;
- signing in gives a session the application sees as the user's UUID,
  never the username;
- a same-origin write with the session works, and a cross-site one is
  refused;
- forged identity headers are treated as anonymous;
- an agent's token reaches the application as a service account, uploads
  40 MiB byte for byte and downloads 40 MiB;
- a session reads the right bytes of a range, and receives server-sent
  events as they are sent;
- a token limited to another application is refused (403);
- after signing out, the session is refused.

## Applications that keep their data in VaultDB

VaultDB is a data substrate, not an application behind LoginProxy. Each
instance serves one Obsidian vault to trusted local services, over its
own listener with its own token. It has no web interface and no user
accounts. An application that uses it supplies the web interface and the
middleware:

```
browser / agent ──> NGINX ──> LoginProxy ──> application ──VaultDB's token──> VaultDB
```

- **Only the application is a LoginProxy route.** VaultDB never appears in
  NGINX or LoginProxy configuration. Only the trusted services that use it
  can reach its port: on the same computer, or over a private network
  path when it runs elsewhere (Sideband's D5).
- **The application authorises.** It reads the user's UUID from
  LoginProxy, decides what that user may do with the vault, and calls
  VaultDB as itself.
- **The application attributes.** VaultDB sees one trusted client. If notes
  must record who wrote them, the application writes the UUID or its own
  name for the user into them.
- **Large files pass through the application.** When the application
  streams a vault file to a browser, LoginProxy passes it through
  unbuffered, ranges included, as `check.sh` shows.

### Sideband

Sideband is the first such application: a chat and collaboration server,
one per vault, with VaultDB as its store. It has chosen LoginProxy as its
authentication layer (its decision D11):

- It identifies participants by the UUID, with a handle chosen by each
  participant on first use.
- It treats `X-Auth-User-Kind: service` as an agent.
- It listens on a Unix socket that only LoginProxy can reach.
- The members of a vault's Sideband are the accounts of one realm, with a
  session scope per vault.
- It reaches VaultDB through VaultDB's own listener with VaultDB's token.

LoginProxy needs nothing new for it. The integration will be checked end
to end when Sideband's server exists (its milestone M2).
