package proxy

import (
	"errors"
	"net/http"
	"slices"
	"time"

	"github.com/arturormk/loginproxy/internal/audit"
	"github.com/arturormk/loginproxy/internal/authreq"
	"github.com/arturormk/loginproxy/internal/config"
	"github.com/arturormk/loginproxy/internal/realm"
	"github.com/arturormk/loginproxy/internal/session"
)

// Registration in realms that use TOTP (ADR 0020). The first step checks
// the invitation, the username and the password, and leads to enrolling an
// authenticator; the account is created only when its first code is
// confirmed, so no account ever exists without a factor.

var registerMFAFields = []string{"username", "password", "invitation", "remember", "otp", "passkey"}

func (p *Proxy) registerMFA(w http.ResponseWriter, r *http.Request, a *app, fi *forwardInfo, sess *session.Session) bool {
	ctx := r.Context()
	ipKey := p.ipKey(fi)
	if p.throttled(w, r, fi, config.OpRegister, func() time.Duration { return p.ipLimit.Blocked(ipKey) }) {
		return false
	}
	body, err := authreq.Parse(r, registerMFAFields...)
	if err != nil {
		p.badRequest(w, r, fi, config.OpRegister, err)
		return false
	}
	malformed := func(msg string) bool {
		p.badRequest(w, r, fi, config.OpRegister, &authreq.Error{Status: http.StatusBadRequest, Message: msg})
		return false
	}
	codeOnly := a.realm.CodeOnly()
	switch {
	case body.Has("otp") || body.Has("passkey"):
		if body.Has("username") || body.Has("password") || body.Has("invitation") || body.Has("remember") ||
			body.Has("otp") && body.Has("passkey") {
			return malformed("a registration step sends the account's details, or one code or passkey")
		}
		if body.Has("passkey") {
			return p.registerPasskey(w, r, a, fi, sess, body)
		}
		return p.registerCode(w, r, a, fi, sess, body)
	case codeOnly && body.Has("password"):
		return malformed("accounts of this realm have no password")
	}

	var reg realm.Registration
	reg.Username, err = body.String("username")
	if err == nil && !codeOnly {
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
	body.Remove(registerMFAFields...)
	replaceBody(r, body)
	reg.Application = a.name

	pr, _, err := a.realm.PrepareRegistration(ctx, reg, !codeOnly)
	if err != nil {
		return p.registrationFailed(w, r, fi, ipKey, err)
	}
	if !p.dropPending(ctx, w, r, a, fi) {
		return false
	}
	methods := []string{session.MethodPassword}
	if codeOnly {
		methods = []string{}
	}
	return p.beginPending(w, r, a, fi, "", config.OpRegister, a.enrollmentStage(), methods, remember,
		&enrollment{Registration: &pr})
}

// registerCode confirms the authenticator of a pending registration and
// creates the account.
func (p *Proxy) registerCode(w http.ResponseWriter, r *http.Request, a *app, fi *forwardInfo, sess *session.Session, body *authreq.Body) bool {
	ctx := r.Context()
	code, err := body.String("otp")
	if err != nil {
		p.badRequest(w, r, fi, config.OpRegister, err)
		return false
	}
	body.Remove(registerMFAFields...)
	replaceBody(r, body)

	pend, e, ok := p.registrationPending(w, r, a, fi)
	if !ok {
		return fi.result != ""
	}
	attrs := []any{"pending_id", pend.ID, "stage", pend.Stage, "factor", factorTOTP}
	if !p.codeOutcome(w, r, a, fi, pend, a.realm.CheckEnrollmentCode(e.Secret, code), attrs, reasonInvalidCode) {
		return false
	}
	if fi.result != "" {
		return true
	}
	return p.finishRegistration(w, r, a, fi, sess, pend, attrs, session.MethodOTP, func() (realm.User, realm.Invitation, []string, error) {
		return a.realm.RegisterWithTOTP(ctx, *e.Registration, e.Secret, code)
	})
}

// registrationPending returns the browser's pending registration and its
// enrollment. When ok is false the request was answered: a failure result
// is set, or the response was written.
func (p *Proxy) registrationPending(w http.ResponseWriter, r *http.Request, a *app, fi *forwardInfo) (session.Pending, *enrollment, bool) {
	pend, ok, err := p.findPending(r.Context(), a, fi, config.OpRegister)
	if err != nil {
		p.unavailable(w, r, fi, config.OpRegister, "read pending authentication", err)
		return session.Pending{}, nil, false
	}
	if !ok {
		if len(fi.pendingTokens) > 0 {
			fi.pendingCookie = clearingPendingCookie(a.pendingCookie, a.cookieSecure)
		}
		p.audit(r, fi, "auth.register", audit.Failure, "reason", reasonPendingExpired)
		fi.result, fi.reason = resultFailure, reasonPendingExpired
		return session.Pending{}, nil, false
	}
	e, err := openEnrollment(a.realm, pend)
	if errors.Is(err, errBadEnrollment) || err == nil && e.Registration == nil {
		p.pendingGone(r, a, fi, []any{"pending_id", pend.ID, "stage", pend.Stage})
		return session.Pending{}, nil, false
	} else if err != nil {
		p.unavailable(w, r, fi, config.OpRegister, "open enrollment secret", err)
		return session.Pending{}, nil, false
	}
	return pend, e, true
}

// finishRegistration creates the account of a confirmed pending
// registration, with register, and starts its session.
func (p *Proxy) finishRegistration(w http.ResponseWriter, r *http.Request, a *app, fi *forwardInfo, sess *session.Session,
	pend session.Pending, attrs []any, method string, register func() (realm.User, realm.Invitation, []string, error)) bool {
	ctx := r.Context()
	// Claim the attempt before creating the account, as for logins.
	if err := p.sessions.ConsumePending(ctx, pend.ID); errors.Is(err, session.ErrNoPending) {
		return p.pendingGone(r, a, fi, attrs)
	} else if err != nil {
		return p.unavailable(w, r, fi, config.OpRegister, "complete pending authentication", err)
	}
	fi.pendingCookie = clearingPendingCookie(a.pendingCookie, a.cookieSecure)
	u, inv, codes, err := register()
	var (
		ae *realm.AuthError
		pe *realm.PasskeyError
	)
	switch {
	case errors.As(err, &ae):
		// The code expired in the instant between the check and here.
		return p.pendingGone(r, a, fi, attrs)
	case errors.Is(err, realm.ErrPasskeyTaken), errors.As(err, &pe):
		p.audit(r, fi, "auth.register", audit.Failure, append(attrs, "reason", reasonInvalidPasskey, "detail", passkeyErrorDetail(err))...)
		fi.result, fi.reason = resultFailure, reasonInvalidPasskey
		return true
	case err != nil:
		// The invitation was used up or revoked, or the username taken,
		// since the first step.
		return p.registrationFailed(w, r, fi, p.ipKey(fi), err)
	}
	p.audit(r, fi, "auth.mfa_enrolled", audit.Success, append(attrs, "user_id", u.ID)...)

	// The account exists from here on, whatever happens to the session.
	ns, ok := p.startSession(ctx, w, r, a, fi, config.OpRegister, sess, u, pend.Remember,
		append(slices.Clone(pend.Methods), method))
	if !ok {
		p.log.Error("account was registered but no session could be started; the user can log in",
			"app", a.name, "user_id", u.ID, "invitation_id", inv.ID)
		p.audit(r, fi, "auth.register", audit.Success, "user_id", u.ID, "invitation_id", inv.ID, "session", "not_started")
		return false
	}
	fi.invitationID = inv.ID
	p.keepRecoveryCodes(ctx, a, fi, ns, codes)
	p.audit(r, fi, "auth.register", audit.Success, append([]any{"user_id", u.ID, "session_id", ns.ID,
		"invitation_id", inv.ID, "methods", fi.methods}, replaced(sess)...)...)
	return true
}
