package proxy

import (
	"context"
	"errors"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/arturormk/loginproxy/internal/audit"
	"github.com/arturormk/loginproxy/internal/authreq"
	"github.com/arturormk/loginproxy/internal/config"
	"github.com/arturormk/loginproxy/internal/ids"
	"github.com/arturormk/loginproxy/internal/qr"
	"github.com/arturormk/loginproxy/internal/realm"
	"github.com/arturormk/loginproxy/internal/session"
	"github.com/arturormk/loginproxy/internal/totp"
)

// Multi-factor authentication (ADR 0020): two-step login in realms whose
// authentication is password+totp, and the enrollment endpoint.

const (
	resultPending = "pending"

	reasonInvalidCode      = "invalid_code"
	reasonPendingExpired   = "pending_expired"
	reasonEnrollmentClosed = "enrollment_closed"
)

// loginFields are the credential fields of a login in a TOTP realm.
var loginFields = []string{"username", "password", "remember", "otp", "recovery_code"}

// loginMFA is the login operation of a realm that uses TOTP. A body with
// username and password is the first step; one with otp or recovery_code
// continues the pending login the browser holds.
func (p *Proxy) loginMFA(w http.ResponseWriter, r *http.Request, a *app, fi *forwardInfo, sess *session.Session) bool {
	ctx := r.Context()
	ipKey := p.ipKey(fi)
	if p.throttled(w, r, fi, config.OpLogin, func() time.Duration { return p.ipLimit.Blocked(ipKey) }) {
		return false
	}
	body, err := authreq.Parse(r, loginFields...)
	if err != nil {
		p.badRequest(w, r, fi, config.OpLogin, err)
		return false
	}
	first := body.Has("username") || body.Has("password")
	second := body.Has("otp") || body.Has("recovery_code")
	if first && second || body.Has("otp") && body.Has("recovery_code") || second && body.Has("remember") {
		p.badRequest(w, r, fi, config.OpLogin, &authreq.Error{Status: http.StatusBadRequest,
			Message: "a login step sends username and password, or one code"})
		return false
	}
	if second {
		return p.loginCode(w, r, a, fi, sess, body)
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
	body.Remove(loginFields...)
	replaceBody(r, body)

	u, err := a.realm.CheckPassword(ctx, username, pw)
	var ae *realm.AuthError
	switch {
	case errors.As(err, &ae):
		p.passwordFailed(r, fi, ipKey, acctKey, ae)
		return true
	case err != nil:
		return p.unavailable(w, r, fi, config.OpLogin, "authenticate", err)
	}
	p.acctLimit.Reset(acctKey)

	// A new first step replaces whatever pending login the browser had.
	if !p.dropPending(ctx, w, r, a, fi) {
		return false
	}
	st, err := a.realm.MFAState(ctx, u.ID)
	if err != nil {
		return p.unavailable(w, r, fi, config.OpLogin, "read factor state", err)
	}
	stage := session.StageTOTP
	if !st.Enrolled {
		if !st.EnrollmentOpen(p.now()) {
			p.audit(r, fi, "auth.login", audit.Failure, "reason", reasonEnrollmentClosed, "user_id", u.ID)
			fi.result, fi.reason = resultFailure, reasonEnrollmentClosed
			return true
		}
		stage = session.StageTOTPEnrollment
	}
	return p.beginPending(w, r, a, fi, u.ID, config.OpLogin, stage, []string{session.MethodPassword}, remember)
}

// passwordFailed records a wrong first factor and sets the failure result.
func (p *Proxy) passwordFailed(r *http.Request, fi *forwardInfo, ipKey, acctKey string, ae *realm.AuthError) {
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
	fi.result, fi.reason = resultFailure, reasonInvalidCredentials
}

// beginPending starts a pending authentication and tells the application
// what the user must do next. No session exists yet, and any existing
// session is left as it is.
func (p *Proxy) beginPending(w http.ResponseWriter, r *http.Request, a *app, fi *forwardInfo,
	userID, op, stage string, methods []string, remember bool) bool {
	ctx := r.Context()
	pend := session.Pending{ID: ids.NewUUID(), Scope: a.scope, UserID: userID, Application: a.name,
		Operation: op, Stage: stage, Methods: methods, Remember: remember}
	if stage == session.StageTOTPEnrollment {
		var err error
		if pend.Data, err = a.realm.SealPending(a.realm.NewTOTPSecret(), pend.ID); err != nil {
			return p.unavailable(w, r, fi, op, "seal enrollment secret", err)
		}
	}
	pend, token, err := p.sessions.CreatePending(ctx, pend)
	if err != nil {
		return p.unavailable(w, r, fi, op, "create pending authentication", err)
	}
	fi.pendingCookie = pendingCookie(a.pendingCookie, token, a.cookieSecure, session.PendingLifetime)
	fi.result, fi.pending = resultPending, stage
	p.audit(r, fi, "auth.mfa_pending", audit.Success, "operation", op, "user_id", userID,
		"pending_id", pend.ID, "stage", stage)
	return true
}

// findPending returns the browser's pending authentication for this
// application and operation. ok is false when there is none that can be
// used; the response then clears the cookie.
func (p *Proxy) findPending(ctx context.Context, a *app, fi *forwardInfo, op string) (session.Pending, bool, error) {
	if len(fi.pendingTokens) != 1 {
		// None, or several: a cookie injected from a sibling domain could
		// make it ambiguous. Trust none.
		return session.Pending{}, false, nil
	}
	pend, err := p.sessions.GetPending(ctx, a.scope, fi.pendingTokens[0])
	switch {
	case errors.Is(err, session.ErrNoPending):
		return session.Pending{}, false, nil
	case err != nil:
		return session.Pending{}, false, err
	case pend.Application != a.name || (op != "" && pend.Operation != op):
		return session.Pending{}, false, nil
	}
	return pend, true, nil
}

// dropPending deletes the browser's pending authentication, if any, and
// clears its cookie.
func (p *Proxy) dropPending(ctx context.Context, w http.ResponseWriter, r *http.Request, a *app, fi *forwardInfo) bool {
	if len(fi.pendingTokens) == 0 {
		return true
	}
	for _, t := range fi.pendingTokens {
		pend, err := p.sessions.GetPending(ctx, a.scope, t)
		switch {
		case errors.Is(err, session.ErrNoPending):
		case err != nil:
			return p.unavailable(w, r, fi, config.OpLogin, "read pending authentication", err)
		default:
			if err := p.sessions.DeletePending(ctx, pend.ID); err != nil {
				return p.unavailable(w, r, fi, config.OpLogin, "delete pending authentication", err)
			}
		}
	}
	fi.pendingCookie = clearingPendingCookie(a.pendingCookie, a.cookieSecure)
	return true
}

// loginCode is the second step of a login: a TOTP code or a recovery code
// for the pending login, or the first code from a newly enrolled app.
func (p *Proxy) loginCode(w http.ResponseWriter, r *http.Request, a *app, fi *forwardInfo, sess *session.Session, body *authreq.Body) bool {
	ctx := r.Context()
	kind := "otp"
	if body.Has("recovery_code") {
		kind = "recovery_code"
	}
	code, err := body.String(kind)
	if err != nil {
		p.badRequest(w, r, fi, config.OpLogin, err)
		return false
	}
	body.Remove(loginFields...)
	replaceBody(r, body)

	pend, ok, err := p.findPending(ctx, a, fi, config.OpLogin)
	if err != nil {
		return p.unavailable(w, r, fi, config.OpLogin, "read pending authentication", err)
	}
	if !ok {
		if len(fi.pendingTokens) > 0 {
			fi.pendingCookie = clearingPendingCookie(a.pendingCookie, a.cookieSecure)
		}
		p.audit(r, fi, "auth.login", audit.Failure, "reason", reasonPendingExpired)
		fi.result, fi.reason = resultFailure, reasonPendingExpired
		return true
	}
	attrs := []any{"user_id", pend.UserID, "pending_id", pend.ID, "stage", pend.Stage}

	switch {
	case pend.Stage == session.StageTOTP && kind == "otp":
		err = a.realm.VerifyTOTP(ctx, pend.UserID, code)
	case pend.Stage == session.StageTOTP:
		err = a.realm.UseRecoveryCode(ctx, pend.UserID, code)
	case kind == "otp":
		secret, oerr := a.realm.OpenPending(pend.Data, pend.ID)
		if oerr != nil {
			return p.unavailable(w, r, fi, config.OpLogin, "open enrollment secret", oerr)
		}
		err = a.realm.CheckEnrollmentCode(secret, code)
	default:
		// A recovery code does not confirm an enrollment.
		err = &realm.AuthError{Reason: "invalid_code", UserID: pend.UserID}
	}
	if !p.codeOutcome(w, r, a, fi, pend, err, attrs) {
		return false
	}
	if fi.result != "" {
		return true
	}

	switch {
	case pend.Stage == session.StageTOTP && kind == "recovery_code":
		// The lost authenticator is replaced in the same flow.
		data, err := a.realm.SealPending(a.realm.NewTOTPSecret(), pend.ID)
		if err != nil {
			return p.unavailable(w, r, fi, config.OpLogin, "seal enrollment secret", err)
		}
		methods := append(slices.Clone(pend.Methods), session.MethodRecoveryCode)
		if _, err := p.sessions.AdvancePending(ctx, pend.ID, session.StageTOTPEnrollment, methods, data); errors.Is(err, session.ErrNoPending) {
			return p.pendingGone(r, a, fi, attrs)
		} else if err != nil {
			return p.unavailable(w, r, fi, config.OpLogin, "advance pending authentication", err)
		}
		// The same token, with a cookie lifetime matching the new expiry.
		fi.pendingCookie = pendingCookie(a.pendingCookie, fi.pendingTokens[0], a.cookieSecure, session.PendingLifetime)
		fi.result, fi.pending = resultPending, session.StageTOTPEnrollment
		p.audit(r, fi, "auth.mfa_recovery_used", audit.Success, attrs...)
		return true

	case pend.Stage == session.StageTOTP:
		if err := p.sessions.ConsumePending(ctx, pend.ID); errors.Is(err, session.ErrNoPending) {
			return p.pendingGone(r, a, fi, attrs)
		} else if err != nil {
			return p.unavailable(w, r, fi, config.OpLogin, "complete pending authentication", err)
		}
		return p.completeLogin(w, r, a, fi, sess, pend, append(slices.Clone(pend.Methods), session.MethodOTP), nil)

	default: // enrollment confirmed
		// Claim the attempt first: of two concurrent confirmations only
		// one may store the factor, or the recovery codes shown to the
		// winner could be replaced by the loser's.
		if err := p.sessions.ConsumePending(ctx, pend.ID); errors.Is(err, session.ErrNoPending) {
			return p.pendingGone(r, a, fi, attrs)
		} else if err != nil {
			return p.unavailable(w, r, fi, config.OpLogin, "complete pending authentication", err)
		}
		secret, err := a.realm.OpenPending(pend.Data, pend.ID)
		if err != nil {
			return p.unavailable(w, r, fi, config.OpLogin, "open enrollment secret", err)
		}
		codes, err := a.realm.EnrollTOTP(ctx, pend.UserID, secret, code)
		var ae *realm.AuthError
		switch {
		case errors.As(err, &ae), errors.Is(err, realm.ErrNotFound), errors.Is(err, realm.ErrServiceAccount):
			// The account changed since the first step, or the code
			// expired in the instant between the check and here.
			fi.pendingCookie = clearingPendingCookie(a.pendingCookie, a.cookieSecure)
			p.audit(r, fi, "auth.login", audit.Failure, append(attrs, "reason", reasonInvalidCredentials, "detail", errString(err))...)
			fi.result, fi.reason = resultFailure, reasonInvalidCredentials
			return true
		case err != nil:
			return p.unavailable(w, r, fi, config.OpLogin, "store enrolled factor", err)
		}
		p.audit(r, fi, "auth.mfa_enrolled", audit.Success, attrs...)
		return p.completeLogin(w, r, a, fi, sess, pend, append(slices.Clone(pend.Methods), session.MethodOTP), codes)
	}
}

func errString(err error) string {
	var ae *realm.AuthError
	if errors.As(err, &ae) {
		return ae.Reason
	}
	return err.Error()
}

// codeOutcome handles the result of checking a code. It returns false if it
// answered the request itself, and sets a failure result when the code was
// not accepted; with neither, the code was right.
func (p *Proxy) codeOutcome(w http.ResponseWriter, r *http.Request, a *app, fi *forwardInfo, pend session.Pending, err error, attrs []any) bool {
	ctx := r.Context()
	var (
		ae *realm.AuthError
		le *realm.LockedError
	)
	switch {
	case err == nil:
		return true
	case errors.As(err, &le):
		wait := time.Until(le.Until)
		p.m.rejected.Inc(rejectRateLimited)
		p.audit(r, fi, "auth.login", audit.Refused, append(attrs, "reason", "mfa_locked",
			"retry_after", wait.Round(time.Second).String())...)
		w.Header().Set("Retry-After", strconv.Itoa(max(1, int(math.Ceil(wait.Seconds())))))
		httpErrorMsg(w, http.StatusTooManyRequests, "too many attempts; try again later")
		return false
	case errors.As(err, &ae):
		switch ae.Reason {
		case "disabled", "unknown_user", "no_factor":
			// The account changed since the first step.
			if err := p.sessions.DeletePending(ctx, pend.ID); err != nil {
				return p.unavailable(w, r, fi, config.OpLogin, "delete pending authentication", err)
			}
			fi.pendingCookie = clearingPendingCookie(a.pendingCookie, a.cookieSecure)
			p.audit(r, fi, "auth.login", audit.Failure, append(attrs, "reason", reasonInvalidCredentials, "detail", ae.Reason)...)
			fi.result, fi.reason = resultFailure, reasonInvalidCredentials
			return true
		}
		p.ipLimit.Fail(p.ipKey(fi))
		left, err := p.sessions.PendingFailed(ctx, pend.ID)
		if err != nil {
			return p.unavailable(w, r, fi, config.OpLogin, "count failed code", err)
		}
		if left == 0 {
			fi.pendingCookie = clearingPendingCookie(a.pendingCookie, a.cookieSecure)
		}
		p.audit(r, fi, "auth.login", audit.Failure, append(attrs, "reason", reasonInvalidCode, "detail", ae.Reason,
			"attempts_left", left)...)
		fi.result, fi.reason = resultFailure, reasonInvalidCode
		return true
	}
	return p.unavailable(w, r, fi, config.OpLogin, "check code", err)
}

// pendingGone answers a completion that lost a race with another one.
func (p *Proxy) pendingGone(r *http.Request, a *app, fi *forwardInfo, attrs []any) bool {
	fi.pendingCookie = clearingPendingCookie(a.pendingCookie, a.cookieSecure)
	p.audit(r, fi, "auth.login", audit.Failure, append(attrs, "reason", reasonPendingExpired)...)
	fi.result, fi.reason = resultFailure, reasonPendingExpired
	return true
}

// completeLogin starts the session of a login whose last step succeeded.
func (p *Proxy) completeLogin(w http.ResponseWriter, r *http.Request, a *app, fi *forwardInfo, sess *session.Session,
	pend session.Pending, methods []string, recoveryCodes []string) bool {
	ctx := r.Context()
	u, err := a.realm.User(ctx, pend.UserID)
	if err != nil {
		return p.unavailable(w, r, fi, config.OpLogin, "look up account", err)
	}
	if err := a.realm.RecordLogin(ctx, u.ID); err != nil {
		return p.unavailable(w, r, fi, config.OpLogin, "record login", err)
	}
	fi.pendingCookie = clearingPendingCookie(a.pendingCookie, a.cookieSecure)
	ns, ok := p.startSession(ctx, w, r, a, fi, config.OpLogin, sess, u, pend.Remember, methods)
	if !ok {
		return false
	}
	if recoveryCodes != nil {
		sealed, err := a.realm.SealPending([]byte(strings.Join(recoveryCodes, "\n")+"\n"), ns.ID)
		if err == nil {
			err = p.sessions.SaveRecoveryCodes(ctx, ns.ID, sealed)
		}
		if err != nil {
			// The login stands; the user can have the codes reissued.
			p.log.Error("could not keep recovery codes for display", "app", a.name, "user_id", u.ID, "err", err)
		} else {
			fi.recoveryCodes = "available"
		}
	}
	p.audit(r, fi, "auth.login", audit.Success, append([]any{"user_id", u.ID, "session_id", ns.ID,
		"remember", ns.Remember, "methods", fi.methods}, replaced(sess)...)...)
	return true
}

// mfaSetup answers the application's mfa_setup endpoint itself: the QR
// code, URI or secret of the enrollment in progress, or the recovery codes
// an enrollment just issued. Nothing is forwarded.
func (p *Proxy) mfaSetup(w http.ResponseWriter, r *http.Request, a *app, fi *forwardInfo, sess *session.Session) bool {
	ctx := r.Context()
	q := r.URL.Query()
	format := q.Get("format")
	if len(q) > 1 || (len(q) == 1 && !q.Has("format")) || len(q["format"]) > 1 {
		httpErrorMsg(w, http.StatusBadRequest, "the only parameter is format")
		return false
	}
	switch format {
	case "", "svg", "uri", "text":
	case "recovery-codes":
		if sess == nil {
			httpErrorMsg(w, http.StatusNotFound, "no recovery codes to show")
			return false
		}
		sealed, err := p.sessions.TakeRecoveryCodes(ctx, sess.ID)
		if errors.Is(err, session.ErrNoPending) {
			httpErrorMsg(w, http.StatusNotFound, "no recovery codes to show")
			return false
		}
		var codes []byte
		if err == nil {
			codes, err = a.realm.OpenPending(sealed, sess.ID)
		}
		if err != nil {
			return p.unavailable(w, r, fi, config.OpMFASetup, "read recovery codes", err)
		}
		p.audit(r, fi, "auth.mfa_setup", audit.Success, "format", format, "user_id", sess.UserID, "session_id", sess.ID)
		setupResponse(w, "text/plain; charset=utf-8", codes)
		return false
	default:
		httpErrorMsg(w, http.StatusBadRequest, "format must be svg, uri, text or recovery-codes")
		return false
	}

	pend, ok, err := p.findPending(ctx, a, fi, "")
	if err != nil {
		return p.unavailable(w, r, fi, config.OpMFASetup, "read pending authentication", err)
	}
	if !ok || pend.Stage != session.StageTOTPEnrollment {
		httpErrorMsg(w, http.StatusNotFound, "no enrollment in progress")
		return false
	}
	secret, err := a.realm.OpenPending(pend.Data, pend.ID)
	if err != nil {
		return p.unavailable(w, r, fi, config.OpMFASetup, "open enrollment secret", err)
	}
	u, err := a.realm.User(ctx, pend.UserID)
	if err != nil {
		return p.unavailable(w, r, fi, config.OpMFASetup, "look up account", err)
	}
	uri := a.realm.TOTPURI(u.Username, secret)
	p.audit(r, fi, "auth.mfa_setup", audit.Success, "format", format, "user_id", pend.UserID, "pending_id", pend.ID)
	switch format {
	case "uri":
		setupResponse(w, "text/plain; charset=utf-8", []byte(uri+"\n"))
	case "text":
		setupResponse(w, "text/plain; charset=utf-8", []byte(totp.FormatSecret(secret)+"\n"))
	default:
		code, err := qr.Encode([]byte(uri), qr.Medium)
		if err != nil {
			return p.unavailable(w, r, fi, config.OpMFASetup, "encode QR code", err)
		}
		setupResponse(w, "image/svg+xml", []byte(code.SVG(4)))
	}
	return false
}

// setupResponse writes a response of the mfa_setup endpoint. It carries a
// secret: never cached, never sniffed, and an SVG may run nothing.
func setupResponse(w http.ResponseWriter, ctype string, body []byte) {
	h := w.Header()
	h.Set("Content-Type", ctype)
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; sandbox")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

// passwordCode checks the code a password change needs in a realm that
// uses TOTP. It returns false if it answered the request itself, and sets
// a failure result if the code was not accepted.
func (p *Proxy) passwordCode(w http.ResponseWriter, r *http.Request, a *app, fi *forwardInfo, sess *session.Session, code string) bool {
	err := a.realm.VerifyTOTP(r.Context(), sess.UserID, code)
	var (
		ae *realm.AuthError
		le *realm.LockedError
	)
	switch {
	case err == nil:
		return true
	case errors.As(err, &le):
		wait := time.Until(le.Until)
		p.m.rejected.Inc(rejectRateLimited)
		p.audit(r, fi, "auth.password", audit.Refused, "reason", "mfa_locked", "user_id", sess.UserID,
			"retry_after", wait.Round(time.Second).String())
		w.Header().Set("Retry-After", strconv.Itoa(max(1, int(math.Ceil(wait.Seconds())))))
		httpErrorMsg(w, http.StatusTooManyRequests, "too many attempts; try again later")
		return false
	case errors.As(err, &ae):
		p.ipLimit.Fail(p.ipKey(fi))
		p.audit(r, fi, "auth.password", audit.Failure, "reason", reasonInvalidCode, "detail", ae.Reason,
			"user_id", sess.UserID, "session_id", sess.ID)
		fi.result, fi.reason = resultFailure, reasonInvalidCode
		return true
	}
	return p.unavailable(w, r, fi, config.OpPassword, "check code", err)
}
