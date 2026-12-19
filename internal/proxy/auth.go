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

	"github.com/arturormk/loginproxy/internal/audit"
	"github.com/arturormk/loginproxy/internal/authreq"
	"github.com/arturormk/loginproxy/internal/config"
	"github.com/arturormk/loginproxy/internal/password"
	"github.com/arturormk/loginproxy/internal/protocol"
	"github.com/arturormk/loginproxy/internal/realm"
	"github.com/arturormk/loginproxy/internal/session"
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
			p.failure(r, fi, "validate session", err)
			httpError(w, http.StatusServiceUnavailable)
			return false
		}
	default:
		// Several cookies with our name: ambiguous (possibly a cookie
		// injected from a sibling domain). Trust none of them.
		p.audit(r, fi, "session.cookie_ignored", audit.Refused, "reason", "ambiguous", "count", len(tokens))
	}

	if op, ok := a.endpoints[r.Method+" "+r.URL.Path]; ok {
		return p.operation(w, r, a, fi, sess, op)
	}
	if sess != nil {
		// A session cookie is ambient authority: a page on another site
		// could make the browser send it. Unsafe methods and protocol
		// upgrades must therefore come from the application's own origin
		// (ADR 0014). Non-browser clients pass.
		if a.csrfSessions {
			if err := checkSessionOrigin(a.csrf, r); err != nil {
				p.crossOrigin(r, fi, "")
				httpErrorMsg(w, http.StatusForbidden, "cross-origin request rejected")
				return false
			}
		}
		fi.userID, fi.sessionID, fi.credential = sess.UserID, sess.ID, protocol.CredentialSession
		fi.methods = strings.Join(sess.Methods, ",")
		return true
	}
	if a.mode == config.AuthRequired && !a.isPublic(r.URL.Path) {
		p.unauthenticated(w, r, a, fi)
		return false
	}
	return true
}

// checkSessionOrigin applies the cross-origin check to a request a session
// cookie authenticates. CrossOriginProtection lets GET, HEAD and OPTIONS
// through, but a WebSocket handshake is a GET that opens a two-way channel
// with the user's authority: a page on a sibling subdomain, which counts as
// same-site and so receives SameSite=Lax cookies, could otherwise drive it
// (cross-site WebSocket hijacking). Upgrades are checked as unsafe
// requests; browsers always send Origin with them.
func checkSessionOrigin(c *http.CrossOriginProtection, r *http.Request) error {
	if r.Header.Get("Upgrade") != "" {
		u := *r
		u.Method = http.MethodPost
		return c.Check(&u)
	}
	return c.Check(r)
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
	} else {
		p.aud.Log(ctx, "session.revoke", audit.Success, "app", a.name, "realm", a.realm.Name(),
			"user_id", s.UserID, "session_id", s.ID, "reason", reason)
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
		p.tokenRejected(r, fi, "reason", "not_accepted")
		bearerError(w, http.StatusUnauthorized, "invalid_token", "this application does not accept access tokens")
		return false
	}
	if _, isEndpoint := a.endpoints[r.Method+" "+r.URL.Path]; isEndpoint {
		httpErrorMsg(w, http.StatusBadRequest, "authentication endpoints do not accept access tokens")
		return false
	}
	if p.sessions == nil || a.realm == nil {
		p.failure(r, fi, "access token authentication", errors.New("no sessions database or realm"))
		httpError(w, http.StatusServiceUnavailable)
		return false
	}
	t, err := p.sessions.ValidateToken(ctx, secret)
	switch {
	case errors.Is(err, session.ErrNoToken):
		p.tokenRejected(r, fi, "reason", "invalid")
		bearerError(w, http.StatusUnauthorized, "invalid_token", "the access token is invalid, expired or revoked")
		return false
	case err != nil:
		p.failure(r, fi, "validate access token", err)
		httpError(w, http.StatusServiceUnavailable)
		return false
	}
	if t.Scope != a.scope || !t.Allows(a.name) {
		p.tokenRejected(r, fi, "reason", "wrong_scope", "token_id", t.ID, "user_id", t.UserID)
		bearerError(w, http.StatusForbidden, "insufficient_scope", "the access token is not valid for this application")
		return false
	}
	kind, reason, err := p.accountState(ctx, a, t.UserID)
	if err != nil {
		p.failure(r, fi, "look up account", err)
		httpError(w, http.StatusServiceUnavailable)
		return false
	}
	if reason != "" {
		if err := p.sessions.RevokeToken(ctx, t.ID, reason); err != nil && !errors.Is(err, session.ErrNoToken) {
			p.log.Error("could not revoke access token of unavailable account", "token_id", t.ID, "err", err)
		}
		p.tokenRejected(r, fi, "reason", reason, "token_id", t.ID, "user_id", t.UserID)
		bearerError(w, http.StatusUnauthorized, "invalid_token", "the access token is invalid, expired or revoked")
		return false
	}
	if t.KeyID != "" {
		// Removing the key normally revoked its tokens already; this is
		// the safety net (ADR 0021).
		ok, err := a.realm.HasKey(ctx, t.KeyID, t.UserID)
		if err != nil {
			p.failure(r, fi, "look up SSH key", err)
			httpError(w, http.StatusServiceUnavailable)
			return false
		}
		if !ok {
			if err := p.sessions.RevokeToken(ctx, t.ID, session.ReasonKeyRemoved); err != nil && !errors.Is(err, session.ErrNoToken) {
				p.log.Error("could not revoke access token of removed SSH key", "token_id", t.ID, "err", err)
			}
			p.tokenRejected(r, fi, "reason", session.ReasonKeyRemoved, "token_id", t.ID, "user_id", t.UserID)
			bearerError(w, http.StatusUnauthorized, "invalid_token", "the access token is invalid, expired or revoked")
			return false
		}
	}
	fi.userID, fi.sessionID = t.UserID, t.ID
	fi.credential, fi.userKind = protocol.CredentialAccessToken, string(kind)
	fi.methods = t.Methods()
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
	p.m.rejected.Inc(rejectUnauthenticated)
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
		p.crossOrigin(r, fi, op)
		httpErrorMsg(w, http.StatusForbidden, "cross-origin request rejected")
		return false
	}
	if p.sessions == nil || a.realm == nil {
		p.failure(r, fi, op, errors.New("no sessions database or realm"))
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
	case config.OpMFASetup:
		return p.mfaSetup(w, r, a, fi, sess)
	case config.OpPasskey:
		return p.passkeyEndpoint(w, r, a, fi, sess)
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

// tokenRejected records an access token that was not accepted.
func (p *Proxy) tokenRejected(r *http.Request, fi *forwardInfo, attrs ...any) {
	p.m.rejected.Inc(rejectToken)
	p.audit(r, fi, "token.rejected", audit.Refused, attrs...)
}

// crossOrigin records a request refused by the cross-origin check. op is
// the authentication operation, if any.
func (p *Proxy) crossOrigin(r *http.Request, fi *forwardInfo, op string) {
	p.m.rejected.Inc(rejectCrossOrigin)
	attrs := []any{"method", r.Method, "origin", clip(r.Header.Get("Origin")),
		"sec_fetch_site", clip(r.Header.Get("Sec-Fetch-Site"))}
	if up := r.Header.Get("Upgrade"); up != "" {
		attrs = append(attrs, "upgrade", clip(up))
	}
	if op != "" {
		attrs = append(attrs, "operation", op)
	}
	p.audit(r, fi, "request.cross_origin", audit.Refused, attrs...)
}

// clip bounds a client-supplied value recorded in the audit log.
func clip(s string) string {
	const max = 200
	if len(s) <= max {
		return s
	}
	return s[:max] + "..."
}

// failure records an infrastructure failure that prevented authentication:
// in the operational log with the error, and as an audit event.
func (p *Proxy) failure(r *http.Request, fi *forwardInfo, step string, err error) {
	p.m.rejected.Inc(rejectUnavailable)
	p.log.Error("authentication infrastructure failure", "app", fi.app.name, "step", step, "err", err)
	p.audit(r, fi, "service.failure", audit.Error, "step", step)
}

// throttled answers 429 if any key is locked out.
func (p *Proxy) throttled(w http.ResponseWriter, r *http.Request, fi *forwardInfo, op string, limiters ...func() time.Duration) bool {
	var wait time.Duration
	for _, f := range limiters {
		wait = max(wait, f())
	}
	if wait <= 0 {
		return false
	}
	p.m.rejected.Inc(rejectRateLimited)
	p.audit(r, fi, "auth."+op, audit.Refused, "reason", "rate_limited", "retry_after", wait.Round(time.Second).String())
	w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(wait.Seconds()))))
	httpErrorMsg(w, http.StatusTooManyRequests, "too many attempts; try again later")
	return true
}

func (p *Proxy) badRequest(w http.ResponseWriter, r *http.Request, fi *forwardInfo, op string, err error) {
	status, msg := http.StatusBadRequest, "malformed authentication request"
	var ae *authreq.Error
	if errors.As(err, &ae) {
		status, msg = ae.Status, ae.Message
	}
	p.m.rejected.Inc(rejectMalformedAuth)
	p.audit(r, fi, "auth."+op, audit.Refused, "reason", "malformed", "problem", msg)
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

func (p *Proxy) unavailable(w http.ResponseWriter, r *http.Request, fi *forwardInfo, op, what string, err error) bool {
	p.m.rejected.Inc(rejectUnavailable)
	p.log.Error("authentication operation failed", "app", fi.app.name, "operation", op, "step", what, "err", err)
	p.audit(r, fi, "auth."+op, audit.Error, "step", what)
	httpError(w, http.StatusServiceUnavailable)
	return false
}

func (p *Proxy) login(w http.ResponseWriter, r *http.Request, a *app, fi *forwardInfo, sess *session.Session) bool {
	if a.realm.UsesMFA() {
		return p.loginMFA(w, r, a, fi, sess)
	}
	ctx := r.Context()
	ipKey := p.ipKey(fi)
	if p.throttled(w, r, fi, config.OpLogin, func() time.Duration { return p.ipLimit.Blocked(ipKey) }) {
		return false
	}
	fields := []string{"username", "password", "remember"}
	if a.rp != nil {
		fields = append(fields, "passkey")
	}
	body, err := authreq.Parse(r, fields...)
	if err != nil {
		p.badRequest(w, r, fi, config.OpLogin, err)
		return false
	}
	if body.Has("passkey") {
		if body.Has("username") || body.Has("password") {
			p.badRequest(w, r, fi, config.OpLogin, &authreq.Error{Status: http.StatusBadRequest, Message: "a passkey is sent alone"})
			return false
		}
		return p.loginPasskey(w, r, a, fi, sess, body)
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
		p.badRequest(w, r, fi, config.OpLogin, err)
		return false
	}
	pw, _ := body.String("password")
	acctKey := "login:" + a.realm.Name() + ":" + realm.Key(username)
	if p.throttled(w, r, fi, config.OpLogin, func() time.Duration { return p.acctLimit.Blocked(acctKey) }) {
		return false
	}
	body.Remove("username", "password", "remember")
	replaceBody(r, body)

	u, err := a.realm.Authenticate(ctx, username, pw)
	var ae *realm.AuthError
	switch {
	case errors.As(err, &ae):
		lock := max(p.ipLimit.Fail(ipKey), p.acctLimit.Fail(acctKey))
		attrs := []any{"reason", reasonInvalidCredentials, "detail", ae.Reason}
		if ae.UserID != "" {
			attrs = append(attrs, "user_id", ae.UserID)
		}
		if lock > 0 {
			attrs = append(attrs, "lockout", lock.String())
		}
		p.audit(r, fi, "auth.login", audit.Failure, attrs...)
		// A failed login never carries an identity, not even that of an
		// existing session, so it cannot be mistaken for success (§14).
		// The existing session itself is left untouched.
		fi.result, fi.reason = resultFailure, reasonInvalidCredentials
		return true
	case err != nil:
		return p.unavailable(w, r, fi, config.OpLogin, "authenticate", err)
	}
	p.acctLimit.Reset(acctKey)

	ns, ok := p.startSession(ctx, w, r, a, fi, config.OpLogin, sess, u, remember, []string{session.MethodPassword})
	if !ok {
		return false
	}
	p.audit(r, fi, "auth.login", audit.Success, append([]any{"user_id", u.ID, "session_id", ns.ID,
		"remember", ns.Remember}, replaced(sess)...)...)
	return true
}

// startSession gives the request a new session for u, replacing any
// existing one: no session fixation, and no silent switch between users.
func (p *Proxy) startSession(ctx context.Context, w http.ResponseWriter, r *http.Request, a *app, fi *forwardInfo, op string,
	sess *session.Session, u realm.User, remember bool, methods []string) (session.Session, bool) {
	if sess != nil {
		if err := p.sessions.Revoke(ctx, sess.ID, session.ReasonRelogin); err != nil && !errors.Is(err, session.ErrNoSession) {
			return session.Session{}, p.unavailable(w, r, fi, op, "revoke previous session", err)
		}
	}
	ns, token, err := p.sessions.CreateWith(ctx, a.scope, u.ID, remember, methods)
	if err != nil {
		return session.Session{}, p.unavailable(w, r, fi, op, "create session", err)
	}
	var persist time.Time
	if ns.Remember {
		persist = ns.AbsoluteExpiresAt
	}
	fi.setCookie = sessionCookie(a.cookieName, token, a.cookieSecure, persist, p.now())
	fi.clearCookie = nil
	fi.userID, fi.sessionID = ns.UserID, ns.ID
	fi.credential, fi.userKind = protocol.CredentialSession, string(u.Kind)
	fi.methods = strings.Join(ns.Methods, ",")
	fi.result = resultSuccess
	return ns, true
}

// replaced names the session a new one replaced, for the audit record.
func replaced(sess *session.Session) []any {
	if sess == nil {
		return nil
	}
	return []any{"replaced_session_id", sess.ID}
}

// register creates an account with an invitation (BLUEPRINT §20) and
// starts a session for it. The account, the invitation's consumption and
// the forwarded request's identity all come from LoginProxy; the
// application receives only its own fields, to create a profile.
func (p *Proxy) register(w http.ResponseWriter, r *http.Request, a *app, fi *forwardInfo, sess *session.Session) bool {
	if a.realm.UsesMFA() {
		return p.registerMFA(w, r, a, fi, sess)
	}
	ctx := r.Context()
	ipKey := p.ipKey(fi)
	if p.throttled(w, r, fi, config.OpRegister, func() time.Duration { return p.ipLimit.Blocked(ipKey) }) {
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
		p.badRequest(w, r, fi, config.OpRegister, err)
		return false
	}
	body.Remove("username", "password", "invitation", "remember")
	replaceBody(r, body)
	reg.Application = a.name

	u, inv, err := a.realm.Register(ctx, reg)
	if err != nil {
		return p.registrationFailed(w, r, fi, ipKey, err)
	}

	// The account exists from here on, whatever happens to the session.
	ns, ok := p.startSession(ctx, w, r, a, fi, config.OpRegister, sess, u, remember, []string{session.MethodPassword})
	if !ok {
		p.log.Error("account was registered but no session could be started; the user can log in",
			"app", a.name, "user_id", u.ID, "invitation_id", inv.ID)
		p.audit(r, fi, "auth.register", audit.Success, "user_id", u.ID, "invitation_id", inv.ID, "session", "not_started")
		return false
	}
	fi.invitationID = inv.ID
	p.audit(r, fi, "auth.register", audit.Success, append([]any{"user_id", u.ID, "session_id", ns.ID,
		"invitation_id", inv.ID}, replaced(sess)...)...)
	return true
}

// registrationFailed answers a registration that was not accepted.
func (p *Proxy) registrationFailed(w http.ResponseWriter, r *http.Request, fi *forwardInfo, ipKey string, err error) bool {
	var (
		ie *realm.InvitationError
		ue *realm.UsernameError
		pe *password.PolicyError
	)
	switch {
	case errors.As(err, &ie):
		p.invitationFailed(r, fi, "auth.register", ipKey, ie)
		return true
	case errors.Is(err, realm.ErrUsernameTaken):
		// Only someone holding a valid invitation gets this far. Counting
		// it as a failure bounds how many names they can probe.
		p.ipLimit.Fail(ipKey)
		p.audit(r, fi, "auth.register", audit.Failure, "reason", reasonUsernameTaken)
		fi.result, fi.reason = resultFailure, reasonUsernameTaken
		return true
	case errors.As(err, &ue):
		p.audit(r, fi, "auth.register", audit.Failure, "reason", reasonInvalidUsername, "detail", ue.Reason)
		fi.result, fi.reason, fi.detail = resultFailure, reasonInvalidUsername, ue.Reason
		return true
	case errors.As(err, &pe):
		p.audit(r, fi, "auth.register", audit.Failure, "reason", reasonPasswordPolicy, "detail", pe.Reason)
		fi.result, fi.reason, fi.detail = resultFailure, reasonPasswordPolicy, pe.Reason
		return true
	}
	return p.unavailable(w, r, fi, config.OpRegister, "register", err)
}

func (p *Proxy) logout(w http.ResponseWriter, r *http.Request, a *app, fi *forwardInfo, sess *session.Session) bool {
	if sess != nil {
		if err := p.sessions.Revoke(r.Context(), sess.ID, session.ReasonLogout); err != nil && !errors.Is(err, session.ErrNoSession) {
			return p.unavailable(w, r, fi, config.OpLogout, "revoke session", err)
		}
		fi.endedSessionID, fi.endedUserID = sess.ID, sess.UserID
		p.audit(r, fi, "auth.logout", audit.Success, "user_id", sess.UserID, "session_id", sess.ID)
	}
	// Logging out without a session is not an error: the outcome the
	// client asked for holds.
	fi.clearCookie = clearingCookie(a.cookieName, a.cookieSecure)
	fi.result = resultSuccess
	return true
}

func (p *Proxy) logoutAll(w http.ResponseWriter, r *http.Request, a *app, fi *forwardInfo, sess *session.Session) bool {
	if sess == nil {
		p.audit(r, fi, "auth.logout_all", audit.Failure, "reason", reasonUnauthenticated)
		fi.result, fi.reason = resultFailure, reasonUnauthenticated
		return true
	}
	n, err := p.sessions.RevokeUser(r.Context(), sess.Realm, sess.UserID, "", session.ReasonLogoutAll)
	if err != nil {
		return p.unavailable(w, r, fi, config.OpLogoutAll, "revoke sessions", err)
	}
	fi.endedSessionID, fi.endedUserID = sess.ID, sess.UserID
	fi.clearCookie = clearingCookie(a.cookieName, a.cookieSecure)
	fi.result = resultSuccess
	p.audit(r, fi, "auth.logout_all", audit.Success, "user_id", sess.UserID, "session_id", sess.ID, "sessions_revoked", n)
	return true
}

func (p *Proxy) changePassword(w http.ResponseWriter, r *http.Request, a *app, fi *forwardInfo, sess *session.Session) bool {
	ctx := r.Context()
	fields := []string{"current_password", "new_password"}
	if a.realm.UsesMFA() {
		// A stolen session alone must not be able to change the password
		// (ADR 0020): it needs a code, or a passkey (ADR 0022).
		fields = append(fields, "otp")
		if a.rp != nil {
			fields = append(fields, "passkey")
		}
	}
	body, err := authreq.Parse(r, fields...)
	var cur, next, code, passkey string
	if err == nil {
		cur, err = body.String("current_password")
	}
	if err == nil {
		next, err = body.String("new_password")
	}
	switch {
	case err != nil || !a.realm.UsesMFA():
	case body.Has("otp") && body.Has("passkey"):
		err = &authreq.Error{Status: http.StatusBadRequest, Message: "send a code or a passkey, not both"}
	case body.Has("passkey"):
		passkey, err = body.String("passkey")
	default:
		code, err = body.String("otp")
	}
	if err != nil {
		p.badRequest(w, r, fi, config.OpPassword, err)
		return false
	}
	body.Remove(fields...)
	replaceBody(r, body)

	if sess == nil {
		p.audit(r, fi, "auth.password", audit.Failure, "reason", reasonUnauthenticated)
		fi.result, fi.reason = resultFailure, reasonUnauthenticated
		return true
	}
	fi.userID, fi.sessionID, fi.credential = sess.UserID, sess.ID, protocol.CredentialSession
	fi.methods = strings.Join(sess.Methods, ",")

	ipKey := p.ipKey(fi)
	acctKey := "password:" + sess.Realm + ":" + sess.UserID
	if p.throttled(w, r, fi, config.OpPassword,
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
		p.audit(r, fi, "auth.password", audit.Failure, "reason", reasonInvalidCredentials, "detail", ae.Reason,
			"user_id", sess.UserID, "session_id", sess.ID)
		fi.result, fi.reason = resultFailure, reasonInvalidCredentials
		return true
	case err != nil:
		return p.unavailable(w, r, fi, config.OpPassword, "verify current password", err)
	}
	p.acctLimit.Reset(acctKey)
	if a.realm.UsesMFA() {
		ok := false
		if passkey != "" {
			ok = p.passwordPasskey(w, r, a, fi, sess, passkey)
		} else {
			ok = p.passwordCode(w, r, a, fi, sess, code)
		}
		if !ok {
			return false
		}
		if fi.result != "" {
			return true
		}
	}

	_, err = a.realm.SetPassword(ctx, sess.UserID, next)
	var pe *password.PolicyError
	switch {
	case errors.As(err, &pe):
		p.audit(r, fi, "auth.password", audit.Failure, "reason", reasonPasswordPolicy, "detail", pe.Reason,
			"user_id", sess.UserID, "session_id", sess.ID)
		fi.result, fi.reason, fi.detail = resultFailure, reasonPasswordPolicy, pe.Reason
		return true
	case err != nil:
		return p.unavailable(w, r, fi, config.OpPassword, "set password", err)
	}

	// Every other session of the user ends; this one continues with a
	// fresh token (decision recorded in ADR 0009).
	n, err := p.sessions.RevokeUser(ctx, sess.Realm, sess.UserID, sess.ID, session.ReasonPasswordChange)
	if err != nil {
		return p.unavailable(w, r, fi, config.OpPassword, "revoke other sessions (password was changed)", err)
	}
	ns, token, err := p.sessions.Rotate(ctx, sess.ID)
	if err != nil {
		return p.unavailable(w, r, fi, config.OpPassword, "rotate session (password was changed)", err)
	}
	var persist time.Time
	if ns.Remember {
		persist = ns.AbsoluteExpiresAt
	}
	fi.setCookie = sessionCookie(a.cookieName, token, a.cookieSecure, persist, p.now())
	fi.result = resultSuccess
	p.audit(r, fi, "auth.password", audit.Success, "user_id", sess.UserID, "session_id", sess.ID, "sessions_revoked", n)
	return true
}
