package proxy

import (
	"bytes"
	"context"
	"errors"
	"io"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"loginproxy/internal/authreq"
	"loginproxy/internal/config"
	"loginproxy/internal/password"
	"loginproxy/internal/protocol"
	"loginproxy/internal/realm"
	"loginproxy/internal/session"
)

// Operation results.
const (
	resultSuccess = "success"
	resultFailure = "failure"

	reasonInvalidCredentials = "invalid_credentials"
	reasonUnauthenticated    = "unauthenticated"
	reasonPasswordPolicy     = "password_policy"
	reasonInvalidInvitation  = "invalid_invitation"
	reasonUsernameTaken      = "username_unavailable"
	reasonInvalidUsername    = "invalid_username"
)

// authenticate resolves the request's session, runs authentication
// operations and enforces the application's policy. It returns false when
// it has already written the response.
func (p *Proxy) authenticate(w http.ResponseWriter, r *http.Request, a *app, fi *forwardInfo, tokens []string) bool {
	var sess *session.Session
	switch len(tokens) {
	case 0:
	case 1:
		s, kind, err := p.resolve(r.Context(), a, tokens[0])
		switch {
		case err == nil:
			sess = &s
			fi.userKind = string(kind)
		case errors.Is(err, session.ErrNoSession):
			// Unknown, expired or revoked: anonymous, and tell the browser
			// to forget the cookie.
			fi.clearCookie = clearingCookie(a.cookieName, a.cookieSecure)
		default:
			// Never treat a failure to validate as anonymous (§11).
			p.log.Error("session validation failed", "app", a.name, "err", err)
			httpError(w, http.StatusServiceUnavailable)
			return false
		}
	default:
		// Several cookies with our name: ambiguous (possibly a cookie
		// injected from a sibling domain). Trust none of them.
		p.log.Warn("request carried several session cookies; ignoring all", "app", a.name, "count", len(tokens))
	}

	if op, ok := a.endpoints[r.Method+" "+r.URL.Path]; ok {
		return p.operation(w, r, a, fi, sess, op)
	}
	if sess != nil {
		// A session cookie is ambient authority: a page on another site
		// could make the browser send it. Unsafe methods must therefore
		// come from the application's own origin (ADR 0014). Check
		// allows GET, HEAD and OPTIONS, and non-browser clients.
		if a.csrfSessions {
			if err := a.csrf.Check(r); err != nil {
				p.log.Warn("cross-origin session request rejected", "app", a.name, "method", r.Method,
					"origin", r.Header.Get("Origin"), "sec_fetch_site", r.Header.Get("Sec-Fetch-Site"))
				httpErrorMsg(w, http.StatusForbidden, "cross-origin request rejected")
				return false
			}
		}
		fi.userID, fi.sessionID, fi.credential = sess.UserID, sess.ID, protocol.CredentialSession
		return true
	}
	if a.mode == config.AuthRequired && !a.isPublic(r.URL.Path) {
		p.unauthenticated(w, r, a, fi)
		return false
	}
	return true
}

// resolve validates a session token and confirms that its account still
// exists and is active.
func (p *Proxy) resolve(ctx context.Context, a *app, token string) (session.Session, realm.Kind, error) {
	if p.sessions == nil || a.realm == nil {
		return session.Session{}, "", errors.New("authentication is not configured")
	}
	s, err := p.sessions.Validate(ctx, a.scope, token)
	if err != nil {
		return session.Session{}, "", err
	}
	kind, reason, err := p.accountState(ctx, a, s.UserID)
	if err != nil {
		return session.Session{}, "", err
	}
	if reason == "" {
		return s, kind, nil
	}
	// Normally the administrative change already revoked the session;
	// this is the safety net.
	if err := p.sessions.Revoke(ctx, s.ID, reason); err != nil && !errors.Is(err, session.ErrNoSession) {
		p.log.Error("could not revoke session of unavailable account", "session_id", s.ID, "err", err)
	}
	return session.Session{}, "", session.ErrNoSession
}

// accountState looks up the account behind a credential. A non-empty
// revocation reason means the account may no longer authenticate.
func (p *Proxy) accountState(ctx context.Context, a *app, userID string) (kind realm.Kind, revokeReason string, err error) {
	u, err := a.realm.User(ctx, userID)
	switch {
	case errors.Is(err, realm.ErrNotFound):
		return "", session.ReasonUserDeleted, nil
	case err != nil:
		return "", "", err
	case u.Status != realm.StatusActive:
		return u.Kind, session.ReasonUserDisabled, nil
	}
	return u.Kind, "", nil
}

// bearerError answers a request whose access token was not accepted
// (RFC 6750 §3). Programmatic clients get an explicit failure rather than
// being served as anonymous.
func bearerError(w http.ResponseWriter, status int, code, desc string) {
	w.Header().Set("WWW-Authenticate", `Bearer error="`+code+`", error_description="`+desc+`"`)
	httpErrorMsg(w, status, desc)
}

// authenticateToken authenticates a request that carries a LoginProxy
// access token. It returns false when it has already written the response.
func (p *Proxy) authenticateToken(w http.ResponseWriter, r *http.Request, a *app, fi *forwardInfo, secret string) bool {
	ctx := r.Context()
	if a.mode == config.AuthNone || !a.accessTokens {
		p.log.Warn("access token sent to an application that does not accept access tokens", "app", a.name, "client", fi.client)
		bearerError(w, http.StatusUnauthorized, "invalid_token", "this application does not accept access tokens")
		return false
	}
	if _, isEndpoint := a.endpoints[r.Method+" "+r.URL.Path]; isEndpoint {
		httpErrorMsg(w, http.StatusBadRequest, "authentication endpoints do not accept access tokens")
		return false
	}
	if p.sessions == nil || a.realm == nil {
		p.log.Error("access token authentication without sessions or realm", "app", a.name)
		httpError(w, http.StatusServiceUnavailable)
		return false
	}
	t, err := p.sessions.ValidateToken(ctx, secret)
	switch {
	case errors.Is(err, session.ErrNoToken):
		p.log.Warn("invalid access token", "app", a.name, "client", fi.client)
		bearerError(w, http.StatusUnauthorized, "invalid_token", "the access token is invalid, expired or revoked")
		return false
	case err != nil:
		p.log.Error("access token validation failed", "app", a.name, "err", err)
		httpError(w, http.StatusServiceUnavailable)
		return false
	}
	if t.Scope != a.scope || !t.Allows(a.name) {
		p.log.Warn("access token used outside its scope", "app", a.name, "token_id", t.ID, "client", fi.client)
		bearerError(w, http.StatusForbidden, "insufficient_scope", "the access token is not valid for this application")
		return false
	}
	kind, reason, err := p.accountState(ctx, a, t.UserID)
	if err != nil {
		p.log.Error("account lookup failed", "app", a.name, "err", err)
		httpError(w, http.StatusServiceUnavailable)
		return false
	}
	if reason != "" {
		if err := p.sessions.RevokeToken(ctx, t.ID, reason); err != nil && !errors.Is(err, session.ErrNoToken) {
			p.log.Error("could not revoke access token of unavailable account", "token_id", t.ID, "err", err)
		}
		bearerError(w, http.StatusUnauthorized, "invalid_token", "the access token is invalid, expired or revoked")
		return false
	}
	fi.userID, fi.sessionID = t.UserID, t.ID
	fi.credential, fi.userKind = protocol.CredentialAccessToken, string(kind)
	return true
}

// isPublic reports whether a path is reachable without a session in
// required mode. The login page is always public, or the redirect to it
// would loop.
func (a *app) isPublic(path string) bool {
	if a.loginRedirect != "" {
		if lp, _, _ := strings.Cut(a.loginRedirect, "?"); path == lp {
			return true
		}
	}
	for _, pp := range a.publicPaths {
		if strings.HasSuffix(pp, "/") {
			if strings.HasPrefix(path, pp) {
				return true
			}
		} else if path == pp {
			return true
		}
	}
	return false
}

// unauthenticated answers a request that requires authentication.
func (p *Proxy) unauthenticated(w http.ResponseWriter, r *http.Request, a *app, fi *forwardInfo) {
	if fi.clearCookie != nil {
		w.Header().Add("Set-Cookie", fi.clearCookie.String())
	}
	if a.loginRedirect != "" && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
		next := r.URL.RequestURI()
		// Never hand an application a protocol-relative "next" that a
		// naive redirect would send off-site.
		if strings.HasPrefix(next, "//") || strings.HasPrefix(next, "/\\") {
			next = "/"
		}
		sep := "?"
		if strings.Contains(a.loginRedirect, "?") {
			sep = "&"
		}
		w.Header().Set("Location", a.loginRedirect+sep+"next="+url.QueryEscape(next))
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusFound)
		return
	}
	if a.accessTokens {
		w.Header().Set("WWW-Authenticate", "Bearer")
	}
	httpErrorMsg(w, http.StatusUnauthorized, "authentication required")
}

// operation runs a configured authentication operation. Session state is
// changed by LoginProxy before the request is forwarded; the application
// then renders the result from the operation headers.
func (p *Proxy) operation(w http.ResponseWriter, r *http.Request, a *app, fi *forwardInfo, sess *session.Session, op string) bool {
	fi.operation = op
	fi.noStore = true
	if err := a.csrf.Check(r); err != nil {
		p.log.Warn("cross-origin authentication request rejected", "app", a.name, "operation", op,
			"origin", r.Header.Get("Origin"), "sec_fetch_site", r.Header.Get("Sec-Fetch-Site"))
		httpErrorMsg(w, http.StatusForbidden, "cross-origin request rejected")
		return false
	}
	if p.sessions == nil || a.realm == nil {
		p.log.Error("authentication operation without sessions or realm", "app", a.name)
		httpError(w, http.StatusServiceUnavailable)
		return false
	}
	switch op {
	case config.OpLogin:
		return p.login(w, r, a, fi, sess)
	case config.OpLogout:
		return p.logout(w, r, a, fi, sess)
	case config.OpLogoutAll:
		return p.logoutAll(w, r, a, fi, sess)
	case config.OpPassword:
		return p.changePassword(w, r, a, fi, sess)
	case config.OpRegister:
		return p.register(w, r, a, fi, sess)
	}
	httpError(w, http.StatusInternalServerError)
	return false
}

func (p *Proxy) ipKey(fi *forwardInfo) string {
	if fi.haveClient {
		return "ip:" + fi.client.String()
	}
	return "ip:unknown"
}

// throttled answers 429 if any key is locked out.
func (p *Proxy) throttled(w http.ResponseWriter, a *app, op string, limiters ...func() time.Duration) bool {
	var wait time.Duration
	for _, f := range limiters {
		wait = max(wait, f())
	}
	if wait <= 0 {
		return false
	}
	p.log.Warn("authentication attempt refused by rate limit", "app", a.name, "operation", op, "retry_after", wait.Round(time.Second))
	w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(wait.Seconds()))))
	httpErrorMsg(w, http.StatusTooManyRequests, "too many attempts; try again later")
	return true
}

func (p *Proxy) badRequest(w http.ResponseWriter, a *app, op string, err error) {
	status, msg := http.StatusBadRequest, "malformed authentication request"
	var ae *authreq.Error
	if errors.As(err, &ae) {
		status, msg = ae.Status, ae.Message
	}
	p.log.Warn("malformed authentication request", "app", a.name, "operation", op, "problem", msg)
	httpErrorMsg(w, status, msg)
}

// replaceBody forwards the application fields of a parsed body.
func replaceBody(r *http.Request, b *authreq.Body) {
	data, _ := b.Encode()
	r.Body = io.NopCloser(bytes.NewReader(data))
	r.ContentLength = int64(len(data))
	r.TransferEncoding = nil
	r.GetBody = nil
}

func (p *Proxy) unavailable(w http.ResponseWriter, a *app, op, what string, err error) bool {
	p.log.Error("authentication operation failed", "app", a.name, "operation", op, "step", what, "err", err)
	httpError(w, http.StatusServiceUnavailable)
	return false
}

func (p *Proxy) login(w http.ResponseWriter, r *http.Request, a *app, fi *forwardInfo, sess *session.Session) bool {
	ctx := r.Context()
	ipKey := p.ipKey(fi)
	if p.throttled(w, a, config.OpLogin, func() time.Duration { return p.ipLimit.Blocked(ipKey) }) {
		return false
	}
	body, err := authreq.Parse(r, "username", "password", "remember")
	if err != nil {
		p.badRequest(w, a, config.OpLogin, err)
		return false
	}
	username, err := body.String("username")
	if err == nil {
		_, err = body.String("password")
	}
	var remember bool
	if err == nil {
		remember, err = body.Bool("remember")
	}
	if err != nil {
		p.badRequest(w, a, config.OpLogin, err)
		return false
	}
	pw, _ := body.String("password")
	acctKey := "login:" + a.realm.Name() + ":" + realm.Key(username)
	if p.throttled(w, a, config.OpLogin, func() time.Duration { return p.acctLimit.Blocked(acctKey) }) {
		return false
	}
	body.Remove("username", "password", "remember")
	replaceBody(r, body)

	u, err := a.realm.Authenticate(ctx, username, pw)
	var ae *realm.AuthError
	switch {
	case errors.As(err, &ae):
		lock := max(p.ipLimit.Fail(ipKey), p.acctLimit.Fail(acctKey))
		attrs := []any{"app", a.name, "realm", a.realm.Name(), "reason", ae.Reason, "client", fi.client}
		if ae.UserID != "" {
			attrs = append(attrs, "user_id", ae.UserID)
		}
		if lock > 0 {
			attrs = append(attrs, "lockout", lock)
		}
		p.log.Warn("login failed", attrs...)
		// A failed login never carries an identity, not even that of an
		// existing session, so it cannot be mistaken for success (§14).
		// The existing session itself is left untouched.
		fi.result, fi.reason = resultFailure, reasonInvalidCredentials
		return true
	case err != nil:
		return p.unavailable(w, a, config.OpLogin, "authenticate", err)
	}
	p.acctLimit.Reset(acctKey)

	ns, ok := p.startSession(ctx, w, a, fi, config.OpLogin, sess, u, remember)
	if !ok {
		return false
	}
	p.log.Info("login succeeded", "app", a.name, "realm", a.realm.Name(), "user_id", u.ID,
		"session_id", ns.ID, "remember", ns.Remember, "client", fi.client)
	return true
}

// startSession gives the request a new session for u, replacing any
// existing one: no session fixation, and no silent switch between users.
func (p *Proxy) startSession(ctx context.Context, w http.ResponseWriter, a *app, fi *forwardInfo, op string,
	sess *session.Session, u realm.User, remember bool) (session.Session, bool) {
	if sess != nil {
		if err := p.sessions.Revoke(ctx, sess.ID, session.ReasonRelogin); err != nil && !errors.Is(err, session.ErrNoSession) {
			return session.Session{}, p.unavailable(w, a, op, "revoke previous session", err)
		}
	}
	ns, token, err := p.sessions.Create(ctx, a.scope, u.ID, remember)
	if err != nil {
		return session.Session{}, p.unavailable(w, a, op, "create session", err)
	}
	var persist time.Time
	if ns.Remember {
		persist = ns.AbsoluteExpiresAt
	}
	fi.setCookie = sessionCookie(a.cookieName, token, a.cookieSecure, persist, p.now())
	fi.clearCookie = nil
	fi.userID, fi.sessionID = ns.UserID, ns.ID
	fi.credential, fi.userKind = protocol.CredentialSession, string(u.Kind)
	fi.result = resultSuccess
	return ns, true
}

// register creates an account with an invitation (BLUEPRINT §20) and
// starts a session for it. The account, the invitation's consumption and
// the forwarded request's identity all come from LoginProxy; the
// application receives only its own fields, to create a profile.
func (p *Proxy) register(w http.ResponseWriter, r *http.Request, a *app, fi *forwardInfo, sess *session.Session) bool {
	ctx := r.Context()
	ipKey := p.ipKey(fi)
	if p.throttled(w, a, config.OpRegister, func() time.Duration { return p.ipLimit.Blocked(ipKey) }) {
		return false
	}
	body, err := authreq.Parse(r, "username", "password", "invitation", "remember")
	var reg realm.Registration
	if err == nil {
		reg.Username, err = body.String("username")
	}
	if err == nil {
		reg.Password, err = body.String("password")
	}
	if err == nil {
		reg.Invitation, err = body.String("invitation")
	}
	var remember bool
	if err == nil {
		remember, err = body.Bool("remember")
	}
	if err != nil {
		p.badRequest(w, a, config.OpRegister, err)
		return false
	}
	body.Remove("username", "password", "invitation", "remember")
	replaceBody(r, body)
	reg.Application = a.name

	u, inv, err := a.realm.Register(ctx, reg)
	var (
		ie *realm.InvitationError
		ue *realm.UsernameError
		pe *password.PolicyError
	)
	switch {
	case errors.As(err, &ie):
		lock := p.ipLimit.Fail(ipKey)
		attrs := []any{"app", a.name, "realm", a.realm.Name(), "reason", ie.Reason, "client", fi.client}
		if ie.InvitationID != "" {
			attrs = append(attrs, "invitation_id", ie.InvitationID)
		}
		if lock > 0 {
			attrs = append(attrs, "lockout", lock)
		}
		p.log.Warn("registration refused: invitation not accepted", attrs...)
		fi.result, fi.reason = resultFailure, reasonInvalidInvitation
		return true
	case errors.Is(err, realm.ErrUsernameTaken):
		// Only someone holding a valid invitation gets this far. Counting
		// it as a failure bounds how many names they can probe.
		p.ipLimit.Fail(ipKey)
		p.log.Info("registration refused: username taken", "app", a.name, "realm", a.realm.Name(), "client", fi.client)
		fi.result, fi.reason = resultFailure, reasonUsernameTaken
		return true
	case errors.As(err, &ue):
		fi.result, fi.reason, fi.detail = resultFailure, reasonInvalidUsername, ue.Reason
		return true
	case errors.As(err, &pe):
		fi.result, fi.reason, fi.detail = resultFailure, reasonPasswordPolicy, pe.Reason
		return true
	case err != nil:
		return p.unavailable(w, a, config.OpRegister, "register", err)
	}

	// The account exists from here on, whatever happens to the session.
	ns, ok := p.startSession(ctx, w, a, fi, config.OpRegister, sess, u, remember)
	if !ok {
		p.log.Error("account was registered but no session could be started; the user can log in",
			"app", a.name, "user_id", u.ID, "invitation_id", inv.ID)
		return false
	}
	fi.invitationID = inv.ID
	p.log.Info("registration succeeded", "app", a.name, "realm", a.realm.Name(), "user_id", u.ID,
		"session_id", ns.ID, "invitation_id", inv.ID, "client", fi.client)
	return true
}

func (p *Proxy) logout(w http.ResponseWriter, r *http.Request, a *app, fi *forwardInfo, sess *session.Session) bool {
	if sess != nil {
		if err := p.sessions.Revoke(r.Context(), sess.ID, session.ReasonLogout); err != nil && !errors.Is(err, session.ErrNoSession) {
			return p.unavailable(w, a, config.OpLogout, "revoke session", err)
		}
		fi.endedSessionID, fi.endedUserID = sess.ID, sess.UserID
		p.log.Info("logout", "app", a.name, "user_id", sess.UserID, "session_id", sess.ID)
	}
	// Logging out without a session is not an error: the outcome the
	// client asked for holds.
	fi.clearCookie = clearingCookie(a.cookieName, a.cookieSecure)
	fi.result = resultSuccess
	return true
}

func (p *Proxy) logoutAll(w http.ResponseWriter, r *http.Request, a *app, fi *forwardInfo, sess *session.Session) bool {
	if sess == nil {
		fi.result, fi.reason = resultFailure, reasonUnauthenticated
		return true
	}
	n, err := p.sessions.RevokeUser(r.Context(), sess.Realm, sess.UserID, "", session.ReasonLogoutAll)
	if err != nil {
		return p.unavailable(w, a, config.OpLogoutAll, "revoke sessions", err)
	}
	fi.endedSessionID, fi.endedUserID = sess.ID, sess.UserID
	fi.clearCookie = clearingCookie(a.cookieName, a.cookieSecure)
	fi.result = resultSuccess
	p.log.Info("logout from all sessions", "app", a.name, "user_id", sess.UserID, "sessions", n)
	return true
}

func (p *Proxy) changePassword(w http.ResponseWriter, r *http.Request, a *app, fi *forwardInfo, sess *session.Session) bool {
	ctx := r.Context()
	body, err := authreq.Parse(r, "current_password", "new_password")
	var cur, next string
	if err == nil {
		cur, err = body.String("current_password")
	}
	if err == nil {
		next, err = body.String("new_password")
	}
	if err != nil {
		p.badRequest(w, a, config.OpPassword, err)
		return false
	}
	body.Remove("current_password", "new_password")
	replaceBody(r, body)

	if sess == nil {
		fi.result, fi.reason = resultFailure, reasonUnauthenticated
		return true
	}
	fi.userID, fi.sessionID, fi.credential = sess.UserID, sess.ID, protocol.CredentialSession

	ipKey := p.ipKey(fi)
	acctKey := "password:" + sess.Realm + ":" + sess.UserID
	if p.throttled(w, a, config.OpPassword,
		func() time.Duration { return p.ipLimit.Blocked(ipKey) },
		func() time.Duration { return p.acctLimit.Blocked(acctKey) }) {
		return false
	}

	_, err = a.realm.VerifyPassword(ctx, sess.UserID, cur)
	var ae *realm.AuthError
	switch {
	case errors.As(err, &ae):
		p.ipLimit.Fail(ipKey)
		p.acctLimit.Fail(acctKey)
		p.log.Warn("password change refused: current password not verified", "app", a.name,
			"user_id", sess.UserID, "reason", ae.Reason, "client", fi.client)
		fi.result, fi.reason = resultFailure, reasonInvalidCredentials
		return true
	case err != nil:
		return p.unavailable(w, a, config.OpPassword, "verify current password", err)
	}
	p.acctLimit.Reset(acctKey)

	_, err = a.realm.SetPassword(ctx, sess.UserID, next)
	var pe *password.PolicyError
	switch {
	case errors.As(err, &pe):
		fi.result, fi.reason, fi.detail = resultFailure, reasonPasswordPolicy, pe.Reason
		return true
	case err != nil:
		return p.unavailable(w, a, config.OpPassword, "set password", err)
	}

	// Every other session of the user ends; this one continues with a
	// fresh token (decision recorded in ADR 0009).
	n, err := p.sessions.RevokeUser(ctx, sess.Realm, sess.UserID, sess.ID, session.ReasonPasswordChange)
	if err != nil {
		return p.unavailable(w, a, config.OpPassword, "revoke other sessions (password was changed)", err)
	}
	ns, token, err := p.sessions.Rotate(ctx, sess.ID)
	if err != nil {
		return p.unavailable(w, a, config.OpPassword, "rotate session (password was changed)", err)
	}
	var persist time.Time
	if ns.Remember {
		persist = ns.AbsoluteExpiresAt
	}
	fi.setCookie = sessionCookie(a.cookieName, token, a.cookieSecure, persist, p.now())
	fi.result = resultSuccess
	p.log.Info("password changed", "app", a.name, "user_id", sess.UserID, "other_sessions_revoked", n)
	return true
}
