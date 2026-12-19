package proxy

import (
	"context"
	"encoding/json"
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
var loginFields = []string{"username", "password", "remember", "otp", "recovery_code", "invitation", "passkey"}

// loginMFA is the login operation of a realm that uses TOTP. It sorts the
// body into one of the login steps:
//
//   - username and password: the first step of a password+totp login
//   - username and otp or recovery_code: a code-only login
//   - username and invitation: an enrollment invitation
//   - otp or recovery_code alone: the next step of the pending login the
//     browser holds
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
	has := body.Has
	codes := 0
	for _, f := range []string{"otp", "recovery_code"} {
		if has(f) {
			codes++
		}
	}
	malformed := func(msg string) bool {
		p.badRequest(w, r, fi, config.OpLogin, &authreq.Error{Status: http.StatusBadRequest, Message: msg})
		return false
	}
	switch {
	case has("passkey"):
		if has("username") || has("password") || has("invitation") || codes > 0 {
			return malformed("a passkey is sent alone")
		}
		return p.loginPasskey(w, r, a, fi, sess, body)
	case codes > 1:
		return malformed("a login step sends one code")
	case has("invitation"):
		if has("password") || codes > 0 {
			return malformed("an enrollment invitation is sent with the username alone")
		}
		return p.loginInvitation(w, r, a, fi, body)
	case a.realm.CodeOnly() && has("password"):
		return malformed("this realm logs in with a code, not a password")
	case a.realm.CodeOnly() && has("username"):
		if codes == 0 {
			return malformed("a login sends a username and a code")
		}
		return p.loginCodeOnly(w, r, a, fi, sess, body)
	case has("username") || has("password"):
		if codes > 0 {
			return malformed("a login step sends username and password, or one code")
		}
	case codes == 1 && has("remember"):
		return malformed("remember belongs to the first login step")
	case codes == 1:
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
		p.credentialsFailed(r, fi, ipKey, acctKey, ae)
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
	if st.Enrolled {
		if st.Passkeys == 0 || a.rp == nil {
			return p.beginPending(w, r, a, fi, u.ID, config.OpLogin, session.StageTOTP, []string{session.MethodPassword}, remember, nil)
		}
		if !p.beginPending(w, r, a, fi, u.ID, config.OpLogin, session.StageSecondFactor, []string{session.MethodPassword}, remember, nil) {
			return false
		}
		fi.factors = factorPasskey
		if st.TOTP {
			fi.factors = factorTOTP + "," + factorPasskey
		}
		return true
	}
	if !st.EnrollmentOpen(p.now()) {
		p.audit(r, fi, "auth.login", audit.Failure, "reason", reasonEnrollmentClosed, "user_id", u.ID)
		fi.result, fi.reason = resultFailure, reasonEnrollmentClosed
		return true
	}
	return p.beginPending(w, r, a, fi, u.ID, config.OpLogin, a.enrollmentStage(),
		[]string{session.MethodPassword}, remember, &enrollment{})
}

// loginCodeOnly is a login with a username and a code, in realms whose
// authentication is "totp". A TOTP code logs in at once; a recovery code
// leads to enrolling a new authenticator.
func (p *Proxy) loginCodeOnly(w http.ResponseWriter, r *http.Request, a *app, fi *forwardInfo, sess *session.Session, body *authreq.Body) bool {
	ctx := r.Context()
	ipKey := p.ipKey(fi)
	kind := "otp"
	if body.Has("recovery_code") {
		kind = "recovery_code"
	}
	username, err := body.String("username")
	var code string
	if err == nil {
		code, err = body.String(kind)
	}
	var remember bool
	if err == nil {
		remember, err = body.Bool("remember")
	}
	if err != nil {
		p.badRequest(w, r, fi, config.OpLogin, err)
		return false
	}
	acctKey := "login:" + a.realm.Name() + ":" + realm.Key(username)
	if p.throttled(w, r, fi, config.OpLogin, func() time.Duration { return p.acctLimit.Blocked(acctKey) }) {
		return false
	}
	body.Remove(loginFields...)
	replaceBody(r, body)

	var u realm.User
	if kind == "otp" {
		u, err = a.realm.AuthenticateTOTP(ctx, username, code)
	} else {
		u, err = a.realm.AuthenticateRecoveryCode(ctx, username, code)
	}
	var (
		ae *realm.AuthError
		le *realm.LockedError
	)
	switch {
	case errors.As(err, &le):
		p.mfaLocked(w, r, fi, "auth.login", le)
		return false
	case errors.As(err, &ae):
		p.credentialsFailed(r, fi, ipKey, acctKey, ae)
		return true
	case err != nil:
		return p.unavailable(w, r, fi, config.OpLogin, "authenticate", err)
	}
	p.acctLimit.Reset(acctKey)
	if !p.dropPending(ctx, w, r, a, fi) {
		return false
	}
	if kind == "recovery_code" {
		p.audit(r, fi, "auth.mfa_recovery_used", audit.Success, "user_id", u.ID)
		return p.beginPending(w, r, a, fi, u.ID, config.OpLogin, a.enrollmentStage(),
			[]string{session.MethodRecoveryCode}, remember, &enrollment{})
	}
	return p.completeLogin(w, r, a, fi, sess, u.ID, remember, []string{session.MethodOTP}, nil, false)
}

// loginInvitation starts an enrollment with an administrator's enrollment
// invitation: the username and the invitation, no password. The invitation
// is consumed when the first code is confirmed.
func (p *Proxy) loginInvitation(w http.ResponseWriter, r *http.Request, a *app, fi *forwardInfo, body *authreq.Body) bool {
	ctx := r.Context()
	ipKey := p.ipKey(fi)
	username, err := body.String("username")
	var token string
	if err == nil {
		token, err = body.String("invitation")
	}
	var remember bool
	if err == nil {
		remember, err = body.Bool("remember")
	}
	if err != nil {
		p.badRequest(w, r, fi, config.OpLogin, err)
		return false
	}
	body.Remove(loginFields...)
	replaceBody(r, body)

	u, inv, err := a.realm.CheckEnrollmentInvitation(ctx, username, token)
	var ie *realm.InvitationError
	switch {
	case errors.As(err, &ie):
		p.invitationFailed(r, fi, "auth.login", ipKey, ie)
		return true
	case err != nil:
		return p.unavailable(w, r, fi, config.OpLogin, "check invitation", err)
	}
	if !p.dropPending(ctx, w, r, a, fi) {
		return false
	}
	return p.beginPending(w, r, a, fi, u.ID, config.OpLogin, a.enrollmentStage(),
		[]string{}, remember, &enrollment{InvitationID: inv.ID})
}

// invitationFailed records an invitation that was not accepted.
func (p *Proxy) invitationFailed(r *http.Request, fi *forwardInfo, event, ipKey string, ie *realm.InvitationError) {
	lock := p.ipLimit.Fail(ipKey)
	attrs := []any{"reason", reasonInvalidInvitation, "detail", ie.Reason}
	if ie.InvitationID != "" {
		attrs = append(attrs, "invitation_id", ie.InvitationID)
	}
	if lock > 0 {
		attrs = append(attrs, "lockout", lock.String())
	}
	p.audit(r, fi, event, audit.Failure, attrs...)
	fi.result, fi.reason = resultFailure, reasonInvalidInvitation
}

// mfaLocked answers an attempt on an account locked by wrong codes.
func (p *Proxy) mfaLocked(w http.ResponseWriter, r *http.Request, fi *forwardInfo, event string, le *realm.LockedError, attrs ...any) {
	wait := time.Until(le.Until)
	p.m.rejected.Inc(rejectRateLimited)
	if le.UserID != "" {
		attrs = append(attrs, "user_id", le.UserID)
	}
	p.audit(r, fi, event, audit.Refused, append(attrs, "reason", "mfa_locked",
		"retry_after", wait.Round(time.Second).String())...)
	w.Header().Set("Retry-After", strconv.Itoa(max(1, int(math.Ceil(wait.Seconds())))))
	httpErrorMsg(w, http.StatusTooManyRequests, "too many attempts; try again later")
}

// enrollment is what a pending authentication in the enrollment stage
// holds, sealed with the realm's MFA key and bound to the pending ID.
type enrollment struct {
	Secret []byte `json:"secret"`
	// InvitationID is the enrollment invitation to consume.
	InvitationID string `json:"invitation_id,omitempty"`
	// Registration is the account to create at confirmation.
	Registration *realm.PreparedRegistration `json:"registration,omitempty"`
}

func sealEnrollment(rl *realm.Realm, pendingID string, e *enrollment) ([]byte, error) {
	data, err := json.Marshal(e)
	if err != nil {
		return nil, err
	}
	return rl.SealPending(data, pendingID)
}

// openEnrollment returns the enrollment a pending authentication holds.
// errBadEnrollment means the pending authentication cannot be completed:
// it holds none, or one in an older format.
func openEnrollment(rl *realm.Realm, pend session.Pending) (*enrollment, error) {
	if !session.IsEnrollment(pend.Stage) || len(pend.Data) == 0 {
		return nil, errBadEnrollment
	}
	data, err := rl.OpenPending(pend.Data, pend.ID)
	if err != nil {
		return nil, err
	}
	var e enrollment
	if json.Unmarshal(data, &e) != nil || len(e.Secret) == 0 {
		return nil, errBadEnrollment
	}
	return &e, nil
}

var errBadEnrollment = errors.New("pending authentication holds no usable enrollment")

// credentialsFailed records a wrong first factor, or a wrong code in a
// code-only login, and sets the failure result.
func (p *Proxy) credentialsFailed(r *http.Request, fi *forwardInfo, ipKey, acctKey string, ae *realm.AuthError) {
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
// session is left as it is. An enrollment stage needs e; its secret is
// generated here. userID is empty for a registration.
func (p *Proxy) beginPending(w http.ResponseWriter, r *http.Request, a *app, fi *forwardInfo,
	userID, op, stage string, methods []string, remember bool, e *enrollment) bool {
	ctx := r.Context()
	pend := session.Pending{ID: ids.NewUUID(), Scope: a.scope, UserID: userID, Application: a.name,
		Operation: op, Stage: stage, Methods: methods, Remember: remember}
	attrs := []any{"operation", op, "pending_id", pend.ID, "stage", stage}
	if userID != "" {
		attrs = append(attrs, "user_id", userID)
	}
	if e != nil {
		e.Secret = a.realm.NewTOTPSecret()
		var err error
		if pend.Data, err = sealEnrollment(a.realm, pend.ID, e); err != nil {
			return p.unavailable(w, r, fi, op, "seal enrollment secret", err)
		}
		if e.InvitationID != "" {
			attrs = append(attrs, "invitation_id", e.InvitationID)
		}
		if e.Registration != nil {
			attrs = append(attrs, "invitation_id", e.Registration.InvitationID)
		}
	}
	pend, token, err := p.sessions.CreatePending(ctx, pend)
	if err != nil {
		return p.unavailable(w, r, fi, op, "create pending authentication", err)
	}
	fi.pendingCookie = pendingCookie(a.pendingCookie, token, a.cookieSecure, session.PendingLifetime)
	fi.result, fi.pending, fi.factors = resultPending, stage, stageFactors(stage)
	p.audit(r, fi, "auth.mfa_pending", audit.Success, attrs...)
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

	secondStep := session.IsSecondStep(pend.Stage)
	switch {
	case secondStep && kind == "otp":
		err = a.realm.VerifyTOTP(ctx, pend.UserID, code)
		var ae *realm.AuthError
		if errors.As(err, &ae) && ae.Reason == "no_factor" && pend.Stage == session.StageSecondFactor {
			// An account with passkeys but no authenticator app: a wrong
			// code, not a changed account.
			ae.Reason = "no_totp"
		}
	case secondStep:
		err = a.realm.UseRecoveryCode(ctx, pend.UserID, code)
	case kind == "otp":
		e, oerr := openEnrollment(a.realm, pend)
		if errors.Is(oerr, errBadEnrollment) {
			return p.pendingGone(r, a, fi, attrs)
		} else if oerr != nil {
			return p.unavailable(w, r, fi, config.OpLogin, "open enrollment secret", oerr)
		}
		err = a.realm.CheckEnrollmentCode(e.Secret, code)
	default:
		// A recovery code does not confirm an enrollment.
		err = &realm.AuthError{Reason: "invalid_code", UserID: pend.UserID}
	}
	if !p.codeOutcome(w, r, a, fi, pend, err, attrs, reasonInvalidCode) {
		return false
	}
	if fi.result != "" {
		return true
	}

	switch {
	case secondStep && kind == "recovery_code":
		// The lost authenticator is replaced in the same flow.
		data, err := sealEnrollment(a.realm, pend.ID, &enrollment{Secret: a.realm.NewTOTPSecret()})
		if err != nil {
			return p.unavailable(w, r, fi, config.OpLogin, "seal enrollment secret", err)
		}
		methods := append(slices.Clone(pend.Methods), session.MethodRecoveryCode)
		stage := a.enrollmentStage()
		if _, err := p.sessions.AdvancePending(ctx, pend.ID, stage, methods, data); errors.Is(err, session.ErrNoPending) {
			return p.pendingGone(r, a, fi, attrs)
		} else if err != nil {
			return p.unavailable(w, r, fi, config.OpLogin, "advance pending authentication", err)
		}
		// The same token, with a cookie lifetime matching the new expiry.
		fi.pendingCookie = pendingCookie(a.pendingCookie, fi.pendingTokens[0], a.cookieSecure, session.PendingLifetime)
		fi.result, fi.pending, fi.factors = resultPending, stage, stageFactors(stage)
		p.audit(r, fi, "auth.mfa_recovery_used", audit.Success, attrs...)
		return true

	case secondStep:
		if err := p.sessions.ConsumePending(ctx, pend.ID); errors.Is(err, session.ErrNoPending) {
			return p.pendingGone(r, a, fi, attrs)
		} else if err != nil {
			return p.unavailable(w, r, fi, config.OpLogin, "complete pending authentication", err)
		}
		return p.completeLogin(w, r, a, fi, sess, pend.UserID, pend.Remember, append(slices.Clone(pend.Methods), session.MethodOTP), nil, false)

	default: // enrollment confirmed
		e, err := openEnrollment(a.realm, pend)
		if err != nil {
			return p.unavailable(w, r, fi, config.OpLogin, "open enrollment secret", err)
		}
		return p.finishEnrollment(w, r, a, fi, sess, pend, e, attrs, factorTOTP, func(mode realm.EnrollMode) ([]string, error) {
			if e.InvitationID != "" {
				return a.realm.EnrollWithInvitation(ctx, pend.UserID, e.InvitationID, e.Secret, code)
			}
			return a.realm.EnrollTOTP(ctx, pend.UserID, e.Secret, code, mode)
		})
	}
}

// finishEnrollment stores the factor a login's enrollment stage confirmed,
// with enroll, and starts the session.
func (p *Proxy) finishEnrollment(w http.ResponseWriter, r *http.Request, a *app, fi *forwardInfo, sess *session.Session,
	pend session.Pending, e *enrollment, attrs []any, factor string, enroll func(realm.EnrollMode) ([]string, error)) bool {
	// Claim the attempt first: of two concurrent confirmations only one
	// may store the factor, or the recovery codes shown to the winner
	// could be replaced by the loser's.
	if err := p.sessions.ConsumePending(r.Context(), pend.ID); errors.Is(err, session.ErrNoPending) {
		return p.pendingGone(r, a, fi, attrs)
	} else if err != nil {
		return p.unavailable(w, r, fi, config.OpLogin, "complete pending authentication", err)
	}
	// A factor replaced after a lost device ends the account's other
	// sessions, as a password change does: whoever has the device may hold
	// one. Only a recovery code or an invitation allows replacing factors;
	// otherwise the realm refuses if one was enrolled since the first step.
	replacing := e.InvitationID != "" || slices.Contains(pend.Methods, session.MethodRecoveryCode)
	mode := realm.EnrollFirst
	if replacing {
		mode = realm.EnrollReplace
	}
	codes, err := enroll(mode)
	var (
		ae *realm.AuthError
		ie *realm.InvitationError
		pe *realm.PasskeyError
	)
	switch {
	case errors.As(err, &ie):
		// Revoked or expired since the first step.
		fi.pendingCookie = clearingPendingCookie(a.pendingCookie, a.cookieSecure)
		p.invitationFailed(r, fi, "auth.login", p.ipKey(fi), ie)
		return true
	case errors.Is(err, realm.ErrPasskeyTaken), errors.As(err, &pe):
		fi.pendingCookie = clearingPendingCookie(a.pendingCookie, a.cookieSecure)
		p.audit(r, fi, "auth.login", audit.Failure, append(attrs, "reason", reasonInvalidPasskey, "detail", passkeyErrorDetail(err))...)
		fi.result, fi.reason = resultFailure, reasonInvalidPasskey
		return true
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
	p.audit(r, fi, "auth.mfa_enrolled", audit.Success, append(attrs, "factor", factor, "replaced", replacing)...)
	return p.completeLogin(w, r, a, fi, sess, pend.UserID, pend.Remember,
		append(slices.Clone(pend.Methods), factorMethod(factor)), codes, replacing)
}

func factorMethod(factor string) string {
	if factor == factorPasskey {
		return session.MethodPasskey
	}
	return session.MethodOTP
}

func passkeyErrorDetail(err error) string {
	var pe *realm.PasskeyError
	if errors.As(err, &pe) {
		return pe.Reason
	}
	return "passkey_taken"
}

// enrollmentStage is the stage of an enrollment in this application.
func (a *app) enrollmentStage() string {
	if a.rp != nil {
		return session.StageFactorEnrollment
	}
	return session.StageTOTPEnrollment
}

// stageFactors is X-Auth-Factors for a stage, where the stage decides it.
func stageFactors(stage string) string {
	switch stage {
	case session.StageTOTP, session.StageTOTPEnrollment:
		return factorTOTP
	case session.StageFactorEnrollment:
		return factorTOTP + "," + factorPasskey
	}
	return ""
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
func (p *Proxy) codeOutcome(w http.ResponseWriter, r *http.Request, a *app, fi *forwardInfo, pend session.Pending, err error, attrs []any, failReason string) bool {
	ctx := r.Context()
	event := "auth." + pend.Operation
	var (
		ae *realm.AuthError
		le *realm.LockedError
	)
	switch {
	case err == nil:
		return true
	case errors.As(err, &le):
		p.mfaLocked(w, r, fi, event, le, attrs...)
		return false
	case errors.As(err, &ae):
		switch ae.Reason {
		case "disabled", "unknown_user", "no_factor":
			// The account changed since the first step.
			if err := p.sessions.DeletePending(ctx, pend.ID); err != nil {
				return p.unavailable(w, r, fi, pend.Operation, "delete pending authentication", err)
			}
			fi.pendingCookie = clearingPendingCookie(a.pendingCookie, a.cookieSecure)
			p.audit(r, fi, event, audit.Failure, append(attrs, "reason", reasonInvalidCredentials, "detail", ae.Reason)...)
			fi.result, fi.reason = resultFailure, reasonInvalidCredentials
			return true
		}
		p.ipLimit.Fail(p.ipKey(fi))
		left, err := p.sessions.PendingFailed(ctx, pend.ID)
		if err != nil {
			return p.unavailable(w, r, fi, pend.Operation, "count failed code", err)
		}
		if left == 0 {
			fi.pendingCookie = clearingPendingCookie(a.pendingCookie, a.cookieSecure)
		}
		p.audit(r, fi, event, audit.Failure, append(attrs, "reason", failReason, "detail", ae.Reason,
			"attempts_left", left)...)
		fi.result, fi.reason = resultFailure, failReason
		return true
	}
	return p.unavailable(w, r, fi, pend.Operation, "check code", err)
}

// pendingGone answers a completion that lost a race with another one.
func (p *Proxy) pendingGone(r *http.Request, a *app, fi *forwardInfo, attrs []any) bool {
	fi.pendingCookie = clearingPendingCookie(a.pendingCookie, a.cookieSecure)
	p.audit(r, fi, "auth."+fi.operation, audit.Failure, append(attrs, "reason", reasonPendingExpired)...)
	fi.result, fi.reason = resultFailure, reasonPendingExpired
	return true
}

// completeLogin starts the session of a login whose last step succeeded.
// endOthers ends every other session of the account, after its factor was
// replaced.
func (p *Proxy) completeLogin(w http.ResponseWriter, r *http.Request, a *app, fi *forwardInfo, sess *session.Session,
	userID string, remember bool, methods []string, recoveryCodes []string, endOthers bool) bool {
	ctx := r.Context()
	u, err := a.realm.User(ctx, userID)
	if err != nil {
		return p.unavailable(w, r, fi, config.OpLogin, "look up account", err)
	}
	if err := a.realm.RecordLogin(ctx, u.ID); err != nil {
		return p.unavailable(w, r, fi, config.OpLogin, "record login", err)
	}
	fi.pendingCookie = clearingPendingCookie(a.pendingCookie, a.cookieSecure)
	ns, ok := p.startSession(ctx, w, r, a, fi, config.OpLogin, sess, u, remember, methods)
	if !ok {
		return false
	}
	p.keepRecoveryCodes(ctx, a, fi, ns, recoveryCodes)
	attrs := []any{"user_id", u.ID, "session_id", ns.ID, "remember", ns.Remember, "methods", fi.methods}
	if fi.passkeyID != "" {
		attrs = append(attrs, "passkey_id", fi.passkeyID)
	}
	if endOthers {
		n, err := p.sessions.RevokeUser(ctx, a.realm.Name(), u.ID, ns.ID, session.ReasonMFAReplaced)
		if err != nil {
			// The new session stands; the others are reported, not hidden.
			p.log.Error("could not end the other sessions after a factor was replaced",
				"app", a.name, "user_id", u.ID, "err", err)
		}
		attrs = append(attrs, "sessions_revoked", n)
	}
	p.audit(r, fi, "auth.login", audit.Success, append(attrs, replaced(sess)...)...)
	return true
}

// keepRecoveryCodes keeps the recovery codes an enrollment issued, sealed,
// for the new session to show once through the mfa_setup endpoint.
func (p *Proxy) keepRecoveryCodes(ctx context.Context, a *app, fi *forwardInfo, ns session.Session, codes []string) {
	if codes == nil {
		return
	}
	sealed, err := a.realm.SealPending([]byte(strings.Join(codes, "\n")+"\n"), ns.ID)
	if err == nil {
		err = p.sessions.SaveRecoveryCodes(ctx, ns.ID, sealed)
	}
	if err != nil {
		// The login stands; the user can have the codes reissued.
		p.log.Error("could not keep recovery codes for display", "app", a.name, "user_id", ns.UserID, "err", err)
		return
	}
	fi.recoveryCodes = "available"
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
	var e *enrollment
	if ok {
		e, err = openEnrollment(a.realm, pend)
	}
	if !ok || errors.Is(err, errBadEnrollment) {
		httpErrorMsg(w, http.StatusNotFound, "no enrollment in progress")
		return false
	}
	if err != nil {
		return p.unavailable(w, r, fi, config.OpMFASetup, "open enrollment secret", err)
	}
	secret := e.Secret
	var username string
	if e.Registration != nil {
		username = e.Registration.Username
	} else {
		u, err := a.realm.User(ctx, pend.UserID)
		if err != nil {
			return p.unavailable(w, r, fi, config.OpMFASetup, "look up account", err)
		}
		username = u.Username
	}
	uri := a.realm.TOTPURI(username, secret)
	attrs := []any{"format", format, "pending_id", pend.ID}
	if pend.UserID != "" {
		attrs = append(attrs, "user_id", pend.UserID)
	}
	p.audit(r, fi, "auth.mfa_setup", audit.Success, attrs...)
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
		p.mfaLocked(w, r, fi, "auth.password", le, "session_id", sess.ID)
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
