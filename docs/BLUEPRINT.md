# LoginProxy

**Authentication and session management as an independent infrastructure service.**

## 1. Motivation

Virtually every Internet-facing application requires some form of authentication. Consequently, application developers repeatedly implement user databases, password storage, login and logout mechanisms, session management, access tokens, account registration and associated security measures.

These implementations are often unrelated to the actual purpose of the application. They consume development time, introduce dependencies on particular frameworks and technologies, and create opportunities for security vulnerabilities.

LoginProxy proposes extracting these responsibilities into an independent infrastructure service.

Instead of implementing authentication, applications will operate behind LoginProxy and receive verified identity information through trusted HTTP headers.

An application should be able to identify an authenticated user without knowing their username, password, authentication mechanism or session credentials.

LoginProxy originates from the development of VaultDB and Sideband, but it is intended to be a completely independent, general-purpose project.

Its architecture must not depend on either application.

## 2. Objectives

LoginProxy shall provide:

- Centralised authentication for Internet-facing applications.
- Independent or shared user databases.
- Permanent, globally unique user identifiers.
- Browser-based and programmatic authentication.
- Session creation, validation, expiration and revocation.
- Remember Me functionality.
- Single sign-on across appropriately configured applications.
- Limited, application-independent session storage.
- User registration and invitation management.
- Command-line user administration.
- A protected administrative API.
- A restricted API for downstream applications.
- Configurable routing to multiple downstream servers.
- Transparent proxying of ordinary HTTP requests and responses.
- Integration with NGINX and other existing reverse proxies.

Downstream applications should require minimal application-specific authentication code and no direct access to authentication databases.

## 3. Architectural principles

### 3.1. Authentication is infrastructure

Authentication should be implemented independently of the applications that require it.

Applications should not need libraries, frameworks or database infrastructure specifically to validate passwords or maintain authenticated sessions.

LoginProxy shall provide these capabilities through standard HTTP mechanisms, making it independent of the programming languages and frameworks used by downstream applications.

### 3.2. Authentication is not authorisation

LoginProxy determines whether a request represents a successfully authenticated identity.

Downstream applications determine what that identity is permitted to do.

LoginProxy may implement coarse-grained access requirements, such as requiring authentication before forwarding requests to particular routes.

It shall not implement application-specific permissions, roles, ownership rules or business logic.

### 3.3. Credentials are not personal information

A username is an authentication credential.

Even if a username resembles an email address, LoginProxy shall not assume that it represents a valid email address, belongs to a particular person or can be used to communicate with that person.

LoginProxy shall not disclose usernames, passwords, email addresses or other personal information to downstream applications.

Applications requiring personal information must obtain it independently.

### 3.4. Identity is independent of application profiles

LoginProxy accounts represent authenticated entities, which may be humans, software applications, AI agents or automated services.

Application-specific user profiles shall be maintained by the applications themselves.

An authenticated identity does not necessarily imply that the corresponding user has been enrolled in a particular application or has permission to use it.

### 3.5. Existing infrastructure should be reused

LoginProxy shall complement rather than replace existing infrastructure such as NGINX.

TLS termination, certificate management and public-facing HTTP connection handling should ordinarily be delegated to established reverse-proxy software.

LoginProxy shall use mature libraries for HTTP proxying, password hashing, cryptographic randomness and database access.

It shall not implement proprietary cryptographic algorithms.

### 3.6. Minimal interference

LoginProxy shall interfere with application traffic only to the extent required to perform its responsibilities.

It shall not interpret, modify or buffer ordinary application request and response bodies unnecessarily.

Applications retain control of their interfaces, response bodies, status codes and application-specific behaviour, except where LoginProxy must enforce its own security or availability policies.

### 3.7. Security through separation

Authentication credentials, authentication sessions, application profiles and application permissions shall remain separate.

Downstream applications shall receive only the identity information and infrastructure capabilities explicitly required for their operation.

## 4. General architecture

LoginProxy will ordinarily be deployed between an Internet-facing reverse proxy and one or more downstream application servers.

The expected deployment architecture is:

    Internet
        |
        | HTTPS
        |
      NGINX
        |
        | Private HTTP or Unix domain socket
        |
    LoginProxy
        |
        +-------------------+
        |                   |
     Sideband           Wherzdat
        |
        | VaultDB's own token
        |
     VaultDB

Applications may rely on backend services of their own. VaultDB, for example, serves an Obsidian vault to the trusted local services that use it, such as Sideband. It has no web interface and no user authentication, and it is never placed behind LoginProxy: the applications using it supply the web interface, the middleware and the integration with LoginProxy.

NGINX is responsible for:

- HTTPS termination.
- TLS certificate management.
- Public domain and URL routing.
- Identification of LoginProxy routes.
- Public connection management.
- Other conventional edge-proxy responsibilities.

LoginProxy is responsible for:

- Authentication.
- User databases.
- Sessions.
- Authentication operations.
- Access tokens.
- Registration and invitations.
- Trusted identity headers.
- Limited session variables.
- Forwarding requests to configured downstream servers.

Downstream servers are responsible for:

- Application-specific authorisation.
- Application-specific user profiles.
- Application business logic.
- Persistent application data.
- User interfaces.
- Application response generation.
- Application-specific communication with users.

All ordinary request and response traffic passes through LoginProxy.

LoginProxy shall process responses when necessary to manage authentication cookies, session variables and other internal protocol headers.

Response bodies should otherwise be streamed unchanged.

## 5. Implementation technology

LoginProxy shall be implemented in Go.

Go is considered particularly appropriate due to its established HTTP networking libraries, reverse-proxy support, concurrency facilities, efficient streaming capabilities and straightforward deployment model.

The project shall favour:

- Standard Go libraries wherever appropriate.
- Mature, established third-party libraries.
- Minimal external runtime dependencies.
- Portable executables.
- Compatibility with conventional Linux server deployments.
- Straightforward integration with existing system administration tools.

SQLite shall be the initial database technology.

Database abstractions should allow alternative implementations to be introduced if justified by operational requirements, without introducing unnecessary complexity into the initial implementation.

The initial project components will include:

- `loginproxy`: the LoginProxy server.
- `loginproxyctl`: the administrative command-line utility.
- `loginproxy.yaml`: the proposed primary configuration file.
- `loginproxy.service`: a systemd service definition for Linux deployments.

Exact implementation choices, including library selection and package organisation, shall be documented during development.

## 6. Routes, applications, realms and session scopes

LoginProxy shall distinguish between four independent concepts.

### 6.1. Routes

A route identifies a particular downstream server.

A route contains information such as:

- Route identifier.
- Downstream URL or socket.
- Associated logical application.
- Optional route-specific access policies.
- Optional route-specific authentication endpoints.
- Relevant HTTP proxy parameters.

Several routes may belong to the same application.

For example, an application could eventually expose separate servers for its API, media delivery and search facilities, while remaining a single logical application.

### 6.2. Applications

An application represents a logical service using LoginProxy.

An application determines:

- Its authentication realm.
- Its session scope.
- Its authentication requirements.
- Its authentication endpoint configuration.
- Its application session namespace.
- Its permitted internal API capabilities.

Multiple downstream servers belonging to the same application may share application session variables and authentication policies.

### 6.3. Authentication realms

A realm represents an independent population of authentication accounts.

Each realm maintains its own:

- User database.
- Account status information.
- Password policy.
- Registration policy.
- Authentication security policy.
- Administrative scope.

Usernames must be unique within a realm.

The same username may exist in multiple realms without implying that the corresponding accounts represent the same entity.

Applications may share a realm or use independent realms.

### 6.4. Session scopes

A session scope determines where a particular authenticated session is recognised.

Applications sharing an authentication realm may:

- Require independent authentication sessions.
- Share authentication sessions.
- Participate in a common single sign-on arrangement.

Applications sharing sessions must belong to compatible authentication realms and security policies.

Sharing credentials does not automatically imply sharing sessions.

## 7. Integration with NGINX

The preferred deployment places LoginProxy downstream of NGINX.

NGINX identifies the intended route and forwards requests to LoginProxy using an explicitly configured route identifier.

For example:

    location / {
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-For $remote_addr;

        proxy_set_header X-Gateway-Route sideband;

        proxy_pass http://127.0.0.1:9000;
    }

LoginProxy resolves the `sideband` route identifier using its own configuration.

Route identifiers are preferred over destination ports or URLs supplied through HTTP headers.

The client shall never be able to select arbitrary network destinations through LoginProxy.

NGINX shall overwrite externally supplied routing headers, and LoginProxy shall accept routing information only from trusted sources.

Unknown, missing or ambiguous route identifiers shall result in request rejection unless another explicitly configured routing mechanism resolves the request.

LoginProxy may also support routing based on hostname, URL path and other configured request attributes.

All routing mechanisms must resolve to explicitly configured destinations.

The project shall provide example NGINX configurations covering:

- Multiple applications using different hostnames.
- Multiple applications using different URL paths.
- Multiple downstream servers implementing a single application.
- Browser-based sessions.
- Programmatic API access.
- Large file uploads and downloads.
- Streaming responses.
- WebSocket connections where supported.
- Appropriate HTTP buffering and timeout settings.

## 8. Permanent user identities

Every authentication account shall receive an automatically generated UUID upon creation.

The UUID shall be:

- Generated using an appropriate cryptographically secure random UUID mechanism.
- Globally unique across all realms managed by LoginProxy.
- Immutable.
- Independent of the username.
- Independent of the password.
- Independent of application-specific information.
- Never reassigned to another account.

Deleting an account shall not make its UUID available for reuse.

Changing a username or password shall not affect the account UUID.

Applications should use the UUID as the permanent identifier of the authenticated entity.

For example, an application may associate documents, posts, inventory records or permissions with a LoginProxy user UUID.

Applications sharing a realm shall receive the same user UUID for the same authentication account.

An account created in another realm shall receive a different UUID, even if its username and password are identical.

LoginProxy user UUIDs are identifiers, not credentials.

Possession of a UUID shall never be sufficient to authenticate a request.

## 9. Session identities and credentials

LoginProxy shall distinguish between:

- User UUID.
- Session UUID.
- Secret session token.

The user UUID permanently identifies an authentication account.

The session UUID identifies an individual session.

The secret session token is the credential used to demonstrate possession of that session.

Applications shall receive session UUIDs but shall never receive the corresponding secret session tokens.

Knowing a session UUID must not allow an application or external client to impersonate the session owner.

Session tokens shall be generated using a cryptographically secure random number generator with sufficient entropy.

The persistent session database should store a secure verifier or hash of the token rather than its reusable plaintext value.

A single user may have multiple sessions simultaneously, corresponding to different devices, browsers or clients.

Sessions shall support:

- Creation timestamps.
- Last access timestamps.
- Idle expiration.
- Absolute expiration.
- Remember Me policies.
- Explicit revocation.
- Application or session-scope restrictions.

Session credentials shall be renewed when required by authentication security policies.

An anonymous session transitioning to an authenticated session must receive a new session credential. LoginProxy shall prevent reuse of the previous anonymous credential as an authenticated credential.

Session UUIDs shall also change when a new logical session is established.

## 10. Trusted HTTP identity protocol

The proposed fundamental identity headers are:

    X-Auth-User-ID: <user-uuid>
    X-Auth-Session-ID: <session-uuid>

These names are provisional and may be refined before the protocol is formalised.

The presence of an authenticated user UUID in a request received through the trusted LoginProxy connection shall indicate that LoginProxy has successfully authenticated the request.

An authenticated user UUID shall never be generated from identity information asserted by the external client.

For anonymous requests:

- The user UUID header shall be absent.
- The session UUID header may be present if anonymous session functionality is enabled.

A session UUID without a user UUID indicates an anonymous session, not an authenticated user.

LoginProxy shall not disclose to downstream applications:

- Usernames.
- Passwords.
- Password hashes.
- Authentication cookie values.
- Secret session tokens.
- Access tokens used to authenticate requests.
- Email addresses.
- Telephone numbers.
- Personal identity attributes.
- Other account credentials.

There shall be no optional mechanism for disclosing usernames or personal profile information. This restriction is an intentional architectural decision.

Additional internal protocol headers may communicate authentication operation results and application session variables, but shall not disclose authentication credentials or personal identity attributes.

## 11. Trust boundaries and header sanitisation

The security of the trusted HTTP identity protocol depends on the integrity of the connection between LoginProxy and the downstream application.

Downstream applications shall not be directly accessible to untrusted clients.

Depending on deployment requirements, downstream servers may be exposed through:

- Loopback HTTP listeners in a trusted local environment.
- Unix domain sockets with appropriate filesystem permissions.
- Protected private networks.
- Authenticated and encrypted remote connections.

Unix domain sockets are preferred where isolation from other local processes is required.

Before authentication or forwarding, LoginProxy shall remove all externally supplied headers reserved for its internal protocol.

This includes:

- Authentication identity headers.
- Session identity headers.
- Authentication operation headers.
- Internal application session headers.
- Other reserved metadata.

Header sanitisation must account for case-insensitive header names, duplicate values and ambiguous representations.

Routing headers shall be accepted only from explicitly trusted ingress sources.

LoginProxy shall also remove or regenerate forwarding metadata according to its configured trust boundaries.

LoginProxy shall consume its own authentication cookies and authentication bearer tokens before forwarding requests. Unrelated application cookies and headers should remain unaffected unless an explicit security policy requires otherwise.

Downstream response headers intended for LoginProxy shall be processed and removed before the response is forwarded to the external client.

Downstream applications shall not be permitted to overwrite LoginProxy-managed authentication cookies or generate trusted authentication identity metadata.

Authentication infrastructure failures must fail safely.

In particular, LoginProxy shall never treat an inability to validate an existing session as successful authentication.

## 12. Ordinary request processing

For an ordinary HTTP request, LoginProxy shall:

1. Validate the trusted ingress connection.
2. Resolve the intended downstream route and application.
3. Remove externally supplied reserved headers.
4. Extract recognised authentication credentials.
5. Validate any supplied session or access token.
6. Determine the authenticated user and session UUIDs.
7. Apply the route's authentication policy.
8. Insert the verified identity headers where applicable.
9. Insert permitted application session variables where applicable.
10. Remove authentication credentials that must not reach the application.
11. Forward the request.
12. Process relevant downstream response headers.
13. Forward the response to the client.

Two principal authentication policies shall be supported.

### Optional authentication

Requests may be forwarded whether or not they are authenticated.

Authenticated requests receive a verified user UUID.

Anonymous requests do not receive a user UUID.

The downstream application decides what functionality anonymous users may access.

An unrecognised or expired credential may be treated as unauthenticated according to policy. An internal authentication validation failure must not silently be treated as an ordinary anonymous request.

### Required authentication

Unauthenticated requests are rejected by LoginProxy, except for explicitly permitted authentication and public endpoints.

This mode allows an application to be protected without implementing its own authentication requirements.

Authentication and authorisation remain separate: required authentication establishes identity, not application-specific permissions.

## 13. Authentication endpoints

LoginProxy shall recognise configurable authentication endpoints for:

- Login.
- Logout.
- Password change.
- Registration.

Endpoint recognition shall consider the HTTP method as well as an explicitly configured URL path.

Applications may expose authentication endpoints at URLs appropriate to their existing APIs and interfaces.

For example:

- `POST /api/login`
- `POST /login`
- `POST /api/logout`
- `POST /api/change-password`
- `POST /api/register`

LoginProxy shall standardise authentication request fields while allowing endpoint locations to vary between applications.

JSON shall be the initial supported structured authentication request format.

Support for conventional HTML form encoding may also be implemented.

Authentication request bodies shall be subject to strict size limits and structured parsing.

Ambiguous inputs, malformed requests and unexpected credential representations shall be rejected rather than processed heuristically.

Ordinary application requests shall not be subjected to authentication-specific body parsing.

## 14. Login workflow

An example login request is:

    POST /api/login
    Content-Type: application/json

    {
      "username": "arturo",
      "password": "example-password",
      "remember": true
    }

LoginProxy shall:

1. Identify the application and its authentication realm.
2. Validate the request format.
3. Apply rate-limiting and brute-force protection.
4. Verify the authentication credentials.
5. Create or renew an authenticated session upon success.
6. Apply the requested and permitted Remember Me policy.
7. Generate the corresponding authentication response metadata.
8. Remove authentication fields from the request body.
9. Forward the sanitised request to the downstream application.

A successful login request shall be forwarded with verified identity headers.

An unsuccessful login request shall not acquire an authenticated identity as a result of the attempted login.

If a client already has an authenticated session when attempting another login, LoginProxy must distinguish the existing session from the attempted authentication. A failed login must never imply that the attempted account was successfully authenticated.

An authenticated session must not silently switch between users.

The downstream application may receive an explicit operation result indicating whether the login succeeded or failed.

The downstream application is responsible for generating its usual login response, such as:

- A JSON response.
- A redirect.
- An HTML page.
- A success notification.
- An appropriate generic authentication failure message.

LoginProxy shall manage its authentication cookies or other client-side session credential delivery.

Authentication decisions and session state changes remain authoritative in LoginProxy, independently of the presentation generated by the downstream application.

A downstream application failure must not be mistaken for an authentication failure, nor shall it cause an ambiguous or undocumented session state.

The final protocol shall explicitly define these failure semantics.

## 15. Logout workflow

LoginProxy shall intercept configured logout requests.

It shall:

1. Identify the current session.
2. Invalidate the relevant session credential.
3. Revoke the session.
4. Arrange for the client authentication cookie to be cleared where applicable.
5. Forward the logout request and its operation result to the downstream application.

A revoked session shall not continue to authenticate subsequent requests.

The ordinary authenticated user UUID header shall not be used to represent an identity that has already been logged out.

Any notification of the terminated session must use explicitly defined operation or lifecycle metadata.

Downstream applications may perform their own logout-related actions, but authentication revocation shall not depend on their success.

Logout scope shall be configurable or explicitly defined, distinguishing logout from a particular session from revocation of broader shared authentication sessions.

## 16. Password management

Passwords shall be stored exclusively as secure password hashes.

LoginProxy shall use an established implementation of Argon2id or another appropriately established password-hashing mechanism if operational requirements justify an alternative.

Password hashes shall use suitable salts and configurable security parameters.

Plaintext passwords shall never be persisted.

Password change requests shall require appropriate current authentication and verification of the existing password.

Upon a successful password change, LoginProxy shall:

- Store the new password hash.
- Apply the configured session revocation policy.
- Renew the current session credentials where appropriate.
- Remove old and new passwords from the forwarded request.
- Forward the operation result.

Administrative password resets shall be supported.

LoginProxy shall not assume that an email address is associated with an authentication account.

Email-based forgotten-password recovery is outside the initial project scope.

Recovery mechanisms independent of email, such as recovery codes, may be evaluated in later development stages.

## 17. Remember Me and session expiration

Remember Me shall be a session property, not a user account property.

A user may establish multiple sessions with different:

- Creation dates.
- Idle expiration limits.
- Absolute expiration limits.
- Remember Me settings.
- Expiration dates.
- Revocation states.

Browser-based sessions without Remember Me may use non-persistent cookies and a comparatively short configured session lifetime.

Remember Me sessions may use persistent cookies with longer configured lifetimes.

All sessions, including persistent sessions, must have appropriate expiration and revocation mechanisms.

The effective session lifetime shall be determined by the stricter applicable security policies.

Remember Me shall not imply indefinite authentication.

## 18. Browser and programmatic authentication

LoginProxy shall support browser-based authentication using HTTP cookies.

Authentication cookies shall use appropriate security attributes, including Secure, HttpOnly and SameSite settings, and carefully controlled domain and path scopes.

LoginProxy shall also support programmatic authentication through opaque bearer tokens.

For example:

    Authorization: Bearer <access-token>

Access tokens shall be suitable for use by:

- Command-line utilities.
- AI agents.
- MCP clients where applicable.
- Automated scripts.
- External application clients.
- Service accounts.

Access tokens shall support:

- Secure generation.
- Individual revocation.
- Expiration dates.
- Account association.
- Application or session-scope restrictions.
- Administrative listing without exposing reusable token secrets.

Access token authentication shall provide the same permanent user UUID protocol as browser authentication.

The implementation shall define a stable, non-secret session reference for token-authenticated requests, including whether several requests using the same access token share a service session.

Conflicting browser and bearer credentials must be handled according to an explicit policy and must not create ambiguous identities.

Long-lived authentication tokens shall not be forwarded to downstream applications.

Opaque tokens and server-side validation are preferred for the initial implementation.

JWT-based authentication is not a requirement for version 1.0.

## 19. Single sign-on

Applications sharing an authentication realm may participate in common authentication session scopes.

This shall allow, for example:

- Authentication in Sideband to establish an identity recognised by another application in the same scope.
- Several downstream servers implementing one application to recognise the same session.
- Related applications to share authentication without sharing their application data.

Single sign-on across paths on the same hostname shall be the initial priority.

Single sign-on across trusted subdomains may be supported with appropriately configured cookie and session policies. The wider trust boundary of shared parent-domain cookies must be considered explicitly.

Independent Internet domains cannot share ordinary browser cookies.

Cross-domain single sign-on shall be considered a later development stage and should use an established protocol such as OpenID Connect.

LoginProxy shall not invent an insecure proprietary cross-domain credential exchange.

## 20. User registration

Registration shall be an authentication operation handled by LoginProxy.

Applications remain responsible for presenting registration interfaces and collecting application-specific profile information.

LoginProxy shall support configurable registration policies.

The proposed policies are:

- Administrative registration.
- Invitation-based registration.
- Open registration.
- Registration requiring administrative approval.

Administrative and invitation-based registration shall be the initial priorities.

Public registration and approval workflows may be introduced in subsequent development stages.

A registration request may contain both authentication fields and application-specific fields.

For example:

    POST /api/register
    Content-Type: application/json

    {
      "username": "arturo",
      "password": "example-password",
      "invitation": "invitation-token",
      "display_name": "Arturo",
      "biography": "Software developer and AI enthusiast."
    }

LoginProxy shall:

1. Identify the authentication realm.
2. Verify that registration is permitted.
3. Validate any required invitation.
4. Validate the username and password.
5. Generate a permanent user UUID.
6. Create the authentication account.
7. Atomically consume the invitation where applicable.
8. Create an authenticated session if immediate activation is permitted.
9. Remove authentication fields from the forwarded request.
10. Forward the remaining application-specific fields and operation result.

A downstream application might therefore receive:

    POST /api/register
    X-Auth-User-ID: <user-uuid>
    X-Auth-Session-ID: <session-uuid>
    Content-Type: application/json

    {
      "display_name": "Arturo",
      "biography": "Software developer and AI enthusiast."
    }

An authenticated user UUID shall only be supplied if the newly registered account is permitted to authenticate and the request has established a valid authenticated identity.

Pending or disabled accounts shall not receive authenticated identity headers.

Registration failure responses must not unnecessarily disclose existing usernames or other private account information.

## 21. Application onboarding

Authentication account creation and application-specific onboarding shall be regarded as independent operations.

A user may have an authentication account without having a profile in a particular application.

When an application receives a verified user UUID that it does not recognise, it may:

- Automatically create an application profile.
- Request additional profile information.
- Require an application-specific invitation.
- Require administrative approval.
- Deny application access.

Application profiles should be designed to support idempotent creation.

This avoids requiring distributed transactions between LoginProxy and downstream application databases.

If LoginProxy successfully creates an account but the corresponding application fails to create its profile, the authentication account remains valid.

The application may complete its onboarding procedure during a subsequent request.

Similarly, deleting an application-specific user profile shall not automatically delete the LoginProxy authentication account.

Application-level invitations for existing authenticated identities may be implemented entirely by the downstream application.

## 22. Registration invitations

LoginProxy shall support registration invitations as an alternative to unrestricted public account creation.

An invitation authorises registration within an explicitly defined realm and, where appropriate, for a particular application.

Invitations may have:

- Automatically generated identifiers.
- Secure, unpredictable invitation tokens.
- Creation timestamps.
- Expiration dates.
- Maximum permitted uses.
- Remaining uses.
- Application restrictions.
- Realm restrictions.
- Revocation status.
- Creating administrator or application identifiers.

Invitation tokens shall be treated as credentials.

They shall not be exposed in ordinary logs or forwarded to downstream applications after processing.

The invitation database should store secure token verifiers instead of reusable invitation tokens.

Invitation validation, account creation and invitation consumption must be atomic.

Applications may be granted permission to create invitations through the internal application API.

For example, Sideband may request a single-use invitation valid for seven days.

LoginProxy returns the invitation information necessary for Sideband to construct a registration link.

Sideband is responsible for communicating that invitation to its intended recipient.

LoginProxy shall not send registration emails or require knowledge of invitation recipients' email addresses.

An application's invitation privileges shall not automatically confer general user administration privileges.

## 23. Limited application session variables

LoginProxy shall optionally provide a limited session variable facility.

This facility is intended for small amounts of transient application state, such as:

- Language selection.
- Current workspace.
- Navigation preferences.
- Selected filters.
- Small application flags.
- Temporary identifiers.

It is not intended to replace application databases or general-purpose session storage systems.

Session variables shall be:

- Associated with a session UUID.
- Namespaced by logical application.
- Accessible only to authorised applications.
- Subject to configurable size limits.
- Automatically expired or removed with the corresponding session.
- Separated from authentication and security metadata.

Several downstream servers belonging to the same logical application may share a session namespace.

Different logical applications shall not automatically share session variables merely because they share authentication sessions.

An initial configurable limit of approximately 4 KiB per application namespace may be evaluated, taking into account the actual encoding overhead and HTTP infrastructure header limits.

The final limits shall be established during implementation.

Session variables may support simple JSON-compatible values.

The architecture shall not require elaborate query mechanisms or arbitrary data structures.

## 24. Session variable protocol

One proposed mechanism for transporting small session variable objects is through internal HTTP headers.

An application request might include:

    X-Session-Data: {"selected_vault":"projects"}
    X-Session-Version: 12

An application response might contain:

    X-Session-Patch: {"selected_vault":"research"}

LoginProxy would:

1. Load the application's permitted session variables.
2. Insert those variables into the forwarded request.
3. Examine the downstream response for permitted updates.
4. Apply session changes atomically.
5. Remove internal session headers.
6. Forward the downstream response.

The exact encoding, versioning and patch semantics shall be specified during implementation.

In particular:

- All externally supplied session control headers shall be removed.
- Header representations must be safe and unambiguous.
- Application namespace selection shall be controlled by LoginProxy.
- Session variable updates shall never modify authentication identities, credentials or security policies.
- Concurrent updates must not silently overwrite unrelated values.
- Conflicting updates shall have documented behaviour.
- Invalid or oversized updates shall be rejected.
- Session update failures shall not be silently presented as successful persistence.

An application should be able to opt out of receiving session variables.

Anonymous sessions may be supported where explicitly enabled.

If permitted anonymous session variables are migrated during login, this must occur without compromising session rotation or authentication security.

## 25. Application-managed session storage

The session UUID provided by LoginProxy shall allow applications to maintain arbitrary application-specific session data independently.

An application requiring larger, more complex or specialised session storage may store its own data using the session UUID as a key.

The choice of database, data model and storage technology shall remain entirely under the application's control.

Applications shall not require access to the LoginProxy session database.

LoginProxy may provide a restricted internal API for querying the validity or expiration of sessions associated with an application.

This would allow applications to periodically remove obsolete session data.

Session lifecycle notifications may be considered later, but reliable event delivery is not required for the initial version.

Persistent application user preferences should be associated with the user UUID rather than the session UUID and should remain the responsibility of the application.

## 26. Command-line administration

The `loginproxyctl` utility shall provide the principal initial administration interface.

Proposed commands include:

    loginproxyctl realm list
    loginproxyctl realm create internal

    loginproxyctl user list --realm internal
    loginproxyctl user create --realm internal arturo
    loginproxyctl user delete --realm internal arturo
    loginproxyctl user passwd --realm internal arturo
    loginproxyctl user rename --realm internal arturo newname
    loginproxyctl user enable --realm internal arturo
    loginproxyctl user disable --realm internal arturo

    loginproxyctl session list --realm internal
    loginproxyctl session list --realm internal --user arturo
    loginproxyctl session revoke <session-uuid>
    loginproxyctl session revoke-all --realm internal --user arturo

    loginproxyctl token create --realm internal --user arturo
    loginproxyctl token list --realm internal --user arturo
    loginproxyctl token revoke <token-id>

    loginproxyctl invitation create --realm internal
    loginproxyctl invitation list --realm internal
    loginproxyctl invitation revoke <invitation-id>

The eventual command syntax may differ from these examples.

User listings should provide useful administrative information, including:

- Username.
- User UUID.
- Realm.
- Account creation date.
- Account status.
- Last successful login.
- Last authenticated access.
- Number of active sessions.

Session listings should provide:

- Session UUID.
- Associated user.
- Session creation date.
- Last access date.
- Expiration date.
- Remember Me status.
- Session scope.
- Revocation status.

Reusable credentials and password hashes shall not appear in ordinary listing output.

Passwords shall ordinarily be entered interactively without echoing them.

Command-line passwords should be avoided because of exposure through shell history and process information.

Controlled non-interactive administrative mechanisms may also be provided, such as secure standard-input handling.

Machine-readable output, such as JSON, should be available to support automated administration.

Administrative mutations shall use the authoritative service or storage layer so that session revocation and account status changes take effect consistently.

## 27. Administrative API

LoginProxy shall expose a protected interface implementing administrative functionality.

The command-line utility may use this interface rather than accessing authentication databases directly.

The administrative API shall support appropriately authorised:

- Realm management.
- User management.
- Password resets.
- Account activation and deactivation.
- Session inspection and revocation.
- Access token management.
- Invitation management.
- Operational status inspection.

Administrative interfaces shall not be exposed through the public Internet-facing proxy configuration by default.

They should operate over a dedicated protected listener or Unix domain socket.

Administrative API access shall use appropriate operating-system permissions or independently configured administrative credentials.

Administrative privileges shall remain distinct from ordinary user authentication.

## 28. Internal application API

Downstream applications shall have access to a restricted internal LoginProxy API.

The application API may support:

- Creating registration invitations.
- Listing invitations created by that application.
- Revoking permitted invitations.
- Querying invitation status.
- Querying permitted session validity and expiration.
- Managing limited application session variables where justified.

Applications shall receive explicit, narrowly scoped capabilities.

An example capability configuration is:

    applications:
      sideband:
        realm: community
        capabilities:
          - invitation.create
          - invitation.list
          - invitation.revoke
          - session.status

      notes:
        realm: internal
        capabilities:
          - session.status

Applications shall authenticate to the internal API using dedicated service credentials or appropriately isolated operating-system communication channels.

Service credentials shall be unrelated to end-user session credentials.

The internal API shall derive the calling application's identity from its authenticated service credentials, not from an unverified application name supplied in a request.

Applications shall not automatically gain access to:

- Usernames.
- User credential databases.
- Password hashes.
- Other applications' invitations.
- Unrelated application session variables.
- General account administration.
- Session secrets or access token secrets.

An application must not be able to impersonate a user or change the authenticated identity of a session through the internal API.

The internal application API shall not be publicly exposed by default.

## 29. Database architecture

SQLite is the preferred initial storage mechanism.

Separate authentication realms should use independent databases or another storage arrangement providing equivalent isolation.

An illustrative filesystem structure is:

    loginproxy/
        loginproxy.yaml

        realms/
            internal.sqlite
            community.sqlite

        sessions.sqlite
        audit.sqlite

The exact physical organisation of databases remains an implementation decision.

The storage architecture shall distinguish between:

- Long-lived authentication account data.
- Active and revoked session records.
- Access token records.
- Registration invitation records.
- Small application session data.
- Security and administrative audit information.

The initial implementation should favour simplicity, durability and transactional consistency.

Operations requiring atomic changes must be designed around appropriate database transaction boundaries.

For example, registration and invitation consumption must not be split across independent stores without an appropriate consistency mechanism.

Session invalidation must become effective consistently across request processing and administrative operations.

High-frequency last-access updates should be designed to avoid unnecessary write amplification while preserving appropriate expiration and reporting semantics.

Alternative session storage backends, such as Redis or Valkey, may be evaluated if actual workloads justify them.

Such changes should not require downstream applications to modify their authentication integration.

Database formats, migrations, backup procedures and restoration procedures shall be documented.

Authentication databases and their backups shall be protected by appropriate filesystem permissions and other operational security measures.

## 30. Configuration

LoginProxy shall use a declarative configuration mechanism.

YAML is the proposed initial format.

The configuration should separate listener settings, trusted ingress sources, realms, session scopes, applications and routes.

An illustrative configuration follows:

    server:
      listen: "127.0.0.1:9000"

      trusted_ingress:
        - "127.0.0.1"

    administration:
      socket: "/run/loginproxy/admin.sock"

    application_api:
      socket: "/run/loginproxy/application.sock"

    realms:
      internal:
        database: "/var/lib/loginproxy/realms/internal.sqlite"

        registration:
          mode: administrative

      community:
        database: "/var/lib/loginproxy/realms/community.sqlite"

        registration:
          mode: invitation

    session_scopes:
      internal:
        realm: internal
        idle_timeout: 2h
        absolute_timeout: 24h
        remember_me: 30d

      community:
        realm: community
        idle_timeout: 1h
        absolute_timeout: 12h
        remember_me: 14d

    applications:
      notes:
        realm: internal
        session_scope: internal
        authentication: optional

        endpoints:
          login: "POST /api/login"
          logout: "POST /api/logout"
          password: "POST /api/password"

      sideband:
        realm: internal
        session_scope: internal
        authentication: optional

        capabilities:
          - session.status

        endpoints:
          login: "POST /login"
          logout: "POST /logout"
          password: "POST /change-password"

      public-sideband:
        realm: community
        session_scope: community
        authentication: optional

        capabilities:
          - invitation.create
          - invitation.list
          - invitation.revoke

        endpoints:
          login: "POST /login"
          logout: "POST /logout"
          register: "POST /register"

    routes:
      notes-api:
        application: notes
        upstream: "http://127.0.0.1:8081"

      notes-media:
        application: notes
        upstream: "http://127.0.0.1:8082"

      sideband:
        application: sideband
        upstream: "http://127.0.0.1:8083"

      public-sideband:
        application: public-sideband
        upstream: "http://127.0.0.1:8084"

This configuration is illustrative rather than a formal specification.

In particular, service credential configuration, cookie policies, endpoint-to-route mappings and security policies require further definition.

The implementation must validate configuration before accepting traffic.

Invalid configurations, inconsistent realm relationships, ambiguous endpoint declarations and unsafe routes must be rejected.

Configuration defaults should favour secure deployments.

## 31. HTTP transparency and streaming

LoginProxy must be suitable for applications transmitting large binary files and continuous streams.

This requirement is particularly relevant to applications built on VaultDB, such as Sideband, which may serve videos and other arbitrary files contained in an Obsidian vault.

LoginProxy shall not buffer complete ordinary request or response bodies in memory.

It should preserve appropriate HTTP semantics for:

- Large file uploads.
- Large file downloads.
- HTTP range requests.
- Partial-content responses.
- Conditional requests.
- Streaming responses.
- Server-sent events.
- WebSocket upgrades.
- Request cancellation.
- Connection termination.
- HTTP status codes.
- Content encoding.
- Content types.
- Relevant response headers.

Authentication requests may be buffered within strictly controlled limits because LoginProxy must interpret their contents.

Ordinary application requests shall be streamed without authentication-specific body inspection.

LoginProxy shall handle hop-by-hop HTTP headers, forwarded metadata and proxy connection behaviour correctly using established HTTP libraries.

Authentication state shall ordinarily be validated when a request or upgraded connection is established.

The behaviour of already-running downloads, streams and upgraded connections following session revocation must be documented. Version 1.0 need not guarantee immediate termination of every in-flight operation unless that capability is explicitly implemented.

The performance and memory overhead of proxying shall be measured using representative workloads.

## 32. Security requirements

LoginProxy is security-sensitive infrastructure.

Security requirements shall be considered essential functionality rather than optional enhancements.

Before production use, LoginProxy shall implement and test:

- Secure password hashing.
- Cryptographically secure token generation.
- Protected storage of session and access-token verifiers.
- Session expiration.
- Session revocation.
- Session rotation.
- Protection against session fixation.
- Appropriate cookie security attributes.
- Cross-site request forgery protection for authentication operations.
- Authentication rate limiting.
- Brute-force and credential-stuffing protections.
- Request size limits.
- Strict authentication request parsing.
- Generic authentication failure responses.
- Protection against account enumeration.
- Trusted header sanitisation.
- Routing restrictions.
- Application API isolation.
- Administrative API isolation.
- Application session namespace isolation.
- Invitation expiration and replay protection.
- Safe handling of database and downstream server failures.
- Protection against unauthorised direct access to downstream services.
- Audit logging without credential disclosure.

Applications using cookie-based authentication remain responsible for protecting their own state-changing operations against CSRF, unless an explicitly configured and documented gateway protection provides the required guarantees.

The application-facing protocol shall communicate identity but shall not imply that a request is authorised for a particular business operation.

LoginProxy should prevent caching of sensitive authentication responses and session-control metadata.

Authenticated application content must not be inadvertently disclosed through intermediary caches.

The service should use current established security guidance, including relevant OWASP recommendations.

Security assumptions and limitations shall be documented explicitly.

## 33. Audit logging and operational information

LoginProxy shall maintain useful operational and security audit information.

Relevant events may include:

- Successful login.
- Failed login.
- Logout.
- Password change.
- Account creation.
- Account deletion.
- Account activation and deactivation.
- Session creation and revocation.
- Access token creation and revocation.
- Invitation creation, consumption and revocation.
- Administrative operations.
- Rate-limit activation.
- Suspicious or malformed requests.
- Internal API authorisation failures.
- Configuration and database failures.

Logs must never contain plaintext passwords, reusable password reset secrets, session tokens, access tokens, invitation tokens or unredacted authentication request bodies.

The handling of usernames, IP addresses and other potentially identifying operational information shall be minimised and configurable where appropriate.

Audit records should support correlation through non-secret identifiers.

The service should expose appropriate health checks and operational metrics without revealing private authentication information.

Log retention and storage requirements shall be documented.

## 34. Failure handling

LoginProxy shall define clear failure semantics for:

- Invalid credentials.
- Expired sessions.
- Disabled accounts.
- Unknown routes.
- Invalid registration invitations.
- Duplicate or conflicting account registration.
- Database unavailability.
- Session storage failures.
- Downstream connection failures.
- Downstream response timeouts.
- Invalid application API requests.
- Concurrent session variable updates.

Authentication infrastructure failures shall fail safely.

A distinction must be maintained between:

- A failed authentication attempt.
- An authenticated request that fails application authorisation.
- An authentication infrastructure error.
- A downstream application error.

LoginProxy may generate its own HTTP error responses when forwarding would violate access policies or when completing the requested operation is impossible.

Ordinary application errors shall otherwise remain under the control of the downstream application.

Authentication state changes and application state changes are not part of a common distributed transaction.

Their ordering, persistence and retry behaviour shall be documented.

LoginProxy shall not attempt to automatically reverse independent application changes.

## 35. Testing strategy

LoginProxy shall be developed with comprehensive automated testing.

### Unit testing

Unit tests shall cover:

- Password hashing and verification.
- User UUID generation.
- Session UUID generation.
- Session token generation and validation.
- Session expiration.
- Session revocation.
- Username uniqueness.
- Authentication realm isolation.
- Route resolution.
- Header sanitisation.
- Authentication endpoint parsing.
- Invitation validation.
- Session variable limits and updates.
- Capability evaluation.
- Configuration validation.

### Integration testing

Integration tests shall use representative downstream HTTP servers to verify:

- Successful and unsuccessful login.
- Login when a session already exists.
- Authenticated and anonymous requests.
- Required and optional authentication.
- Credential removal from forwarded requests.
- Logout and session revocation.
- Password changes.
- Administrative password resets.
- Registration and invitation consumption.
- Application onboarding retries.
- Session sharing.
- Realm isolation.
- Access token authentication.
- Internal API restrictions.
- Concurrent session variable modifications.
- Error handling and recovery.

### Security testing

Security tests shall include attempts to:

- Forge authentication headers.
- Forge or manipulate route identifiers.
- Access unauthorised downstream destinations.
- Reuse revoked or expired credentials.
- Authenticate using only a user UUID or session UUID.
- Exploit ambiguous or duplicated headers.
- Bypass registration policies.
- Reuse single-use invitations.
- Access another application's session variables.
- Invoke unauthorised internal API operations.
- Exploit session fixation.
- Submit oversized authentication requests.
- Bypass CSRF protections.
- Expose credentials through logs or forwarded requests.

### Performance testing

Performance tests shall measure:

- Authentication request throughput.
- Ordinary authenticated request overhead.
- Anonymous request overhead.
- Concurrent session validation.
- Database contention.
- Large upload and download throughput.
- Memory consumption during streaming.
- HTTP range-request handling.
- Behaviour under downstream failures.
- Latency introduced by LoginProxy.

Actual performance measurements should guide optimisation rather than speculative requirements.

## 36. Experimental development

LoginProxy should initially be developed and tested independently of VaultDB and Sideband.

A small reference downstream application shall be created to exercise the protocol.

This reference application may provide:

- A registration form.
- A login form.
- A logout action.
- A password change form.
- An identity inspection endpoint displaying only permitted metadata.
- A session variable demonstration.
- An invitation creation demonstration.
- Protected and anonymous endpoints.
- File upload and download endpoints.
- Streaming response endpoints.

The reference application shall not become a dependency of LoginProxy.

Once the initial architecture has been validated, Sideband, with VaultDB as its backend, should serve as the real-world integration target. VaultDB itself is never placed behind LoginProxy (§4).

Vault files served through Sideband will be particularly useful for validating transparent binary file handling, and agents using Sideband for validating programmatic authentication.

Sideband will be particularly useful for testing registration, invitations, application profiles, session variables and authentication of both humans and AI agents.

Development findings should be documented, particularly where empirical results invalidate architectural assumptions.

## 37. Proposed development milestones

### Milestone 1 — Minimum functional proxy

- Go project structure.
- Configuration loading and validation.
- Trusted ingress handling.
- Explicit route resolution.
- HTTP reverse proxying.
- Reserved header sanitisation.
- Reference downstream application.
- Basic NGINX integration.

### Milestone 2 — Authentication accounts

- SQLite storage.
- Authentication realms.
- Permanent user UUID generation.
- Secure password hashing.
- Administrative account management.
- Account activation and deactivation.
- Username and password changes.

### Milestone 3 — Authenticated sessions

- Login.
- Logout.
- Session tokens and UUIDs.
- Cookie management.
- Session validation.
- Idle and absolute expiration.
- Remember Me.
- Session revocation.
- Trusted identity headers.
- Optional and required authentication modes.

### Milestone 4 — Multiple applications and programmatic access

- Multiple routes.
- Multiple downstream applications.
- Shared and independent realms.
- Shared session scopes.
- Same-host single sign-on.
- Opaque programmatic access tokens.
- Service account support.

### Milestone 5 — Registration and invitations

- Standardised registration requests.
- Administrative registration.
- Invitation-based registration.
- Credential removal from forwarded registration requests.
- Independent application onboarding.
- Protected application API.
- Application-scoped invitation capabilities.

### Milestone 6 — Limited session variables

- Application session namespaces.
- Bounded session storage.
- Response-driven session updates.
- Concurrent update handling.
- Session status queries.
- Automatic session variable expiration.

### Milestone 7 — Real-world integration

- Integration of applications using VaultDB as their backend (VaultDB itself stays private to them).
- Sideband integration.
- Human and AI agent authentication.
- Large binary file handling.
- Streaming and HTTP range requests.
- Integration documentation.
- Operational deployment documentation.

### Milestone 8 — Version 1.0 readiness

- Completion of security requirements.
- Automated security and integration testing.
- Configuration hardening.
- Database migration and backup procedures.
- Audit logging.
- Operational metrics.
- systemd integration.
- Performance measurements.
- Review of the authentication and session protocols.

Earlier milestones may provide useful experimental implementations, but they must not be considered production-ready until the relevant security requirements have been completed and verified.

## 38. Version 1.0 non-goals

LoginProxy version 1.0 shall not attempt to become a comprehensive enterprise identity provider.

The following are outside the initial scope:

- Real-world identity verification.
- Personal user profiles.
- Email address management.
- Email verification or delivery.
- SMS authentication.
- Social login.
- Enterprise directory integration.
- LDAP integration.
- SAML integration.
- Cross-domain identity federation.
- General-purpose database storage.
- Complex application session storage.
- Application-specific roles and permissions.
- Application business logic.
- Graphical administrative interfaces.
- Distributed authentication databases.
- Highly available multi-server clustering.
- Replacement of NGINX.
- TLS certificate provisioning.

Open registration and established federation protocols may be considered after the core architecture has been validated.

Multi-factor authentication was planned as the top priority after version 1.0. Once the core architecture was validated it was brought forward and is implemented before 1.0: authenticator codes (TOTP) with recovery codes and enrollment invitations (ADR 0020), SSH key login for service accounts (ADR 0021), and passkeys as a second factor or for passwordless sign-in (ADR 0022). Realms that allow only passkeys remain deferred. The other features listed above come after version 1.0.

These future features should not dictate unnecessary complexity in the first implementation.

## 39. Documentation deliverables

The project should eventually provide:

- This architectural blueprint.
- A formal trusted HTTP header protocol specification.
- Authentication request and operation result specifications.
- Configuration documentation.
- Administrative CLI documentation.
- Administrative API documentation.
- Internal application API documentation.
- NGINX integration examples.
- Application integration examples.
- Database and storage documentation.
- Deployment and operational security guidance.
- Testing documentation.
- Documented architectural decisions.
- Release notes.

Protocol specifications should clearly identify security-sensitive behaviours and compatibility guarantees.

Changes to the protocol should be versioned where appropriate.

## 40. Criteria for success

LoginProxy will be successful if an application can be deployed behind it without implementing its own authentication infrastructure.

A downstream application should be able to obtain the permanent identity of the requesting user and the current session simply by reading trusted HTTP headers.

The application should not need to:

- Store usernames.
- Store passwords or password hashes.
- Implement password verification.
- Generate authentication session tokens.
- Validate authentication cookies.
- Manage Remember Me functionality.
- Implement access token validation.
- Maintain authentication expiration policies.
- Implement credential revocation.
- Maintain an authentication user database.

An application should be free to concentrate on:

- Its own user profiles.
- Application permissions.
- Application data.
- Application-specific session state.
- Business logic.
- User experience.

LoginProxy should be equally useful to applications implemented in Go, Rust, Python, JavaScript, PHP or other technologies.

It should enable multiple applications to share authenticated identities while preserving independent application data and independently defined authorisation policies.

It should also allow new applications to join an existing infrastructure without requiring a new authentication implementation.

Ultimately, authentication should become a deployment consideration rather than a repeated application development task.

**LoginProxy — Build applications, not authentication systems.**
