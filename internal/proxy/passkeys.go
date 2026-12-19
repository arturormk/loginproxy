package proxy

import (
	"bytes"
	"errors"
	"net/http"
	"slices"
	"time"

	"github.com/arturormk/loginproxy/internal/audit"
	"github.com/arturormk/loginproxy/internal/authreq"
	"github.com/arturormk/loginproxy/internal/config"
	"github.com/arturormk/loginproxy/internal/ids"
	"github.com/arturormk/loginproxy/internal/realm"
	"github.com/arturormk/loginproxy/internal/session"
	"github.com/arturormk/loginproxy/internal/webauthn"
)

// Passkeys (ADR 0022): the passkey credential field of the login,
// register and password operations.

const (
	passkeyChallengeTTL = 5 * time.Minute

	reasonInvalidPasskey = "invalid_passkey"

	factorTOTP    = "totp"
	factorPasskey = "passkey"
)

// Purposes a passkey challenge is bound to.
const (
	purposeLogin    = "login"    // passwordless
	purposeStep2    = "step2"    // second step, bound to the pending login
	purposeEnroll   = "enroll"   // enrollment, bound to the pending authentication
	purposeAdd      = "add"      // from a session, bound to it
	purposePassword = "password" // password change, bound to the session
)

// passkeyBinding is what a passkey challenge's MAC covers besides itself.
// The leading NUL keeps it apart from the application names key_login
// challenges are bound to.
func passkeyBinding(purpose, scope, id string) string {
	return "\x00passkey\x00" + purpose + "\x00" + scope + "\x00" + id
}

// issuePasskeyChallenge returns a new WebAuthn challenge.
func (p *Proxy) issuePasskeyChallenge(purpose, scope, id string) []byte {
	return []byte(p.passkeyChallenges.issue(passkeyBinding(purpose, scope, id), p.now()))
}

// checkPasskeyChallenge reports whether a response's challenge was issued
// for this purpose, scope and pending authentication or session, and is
// unexpired and unused. It remembers nothing.
func (p *Proxy) checkPasskeyChallenge(ch []byte, purpose, scope, id string) error {
	_, err := p.passkeyChallenges.check(passkeyBinding(purpose, scope, id), string(ch), p.now())
	return err
}

// claimPasskeyChallenge marks a challenge used, once its response has
// verified: only holders of a registered passkey can fill the used set.
func (p *Proxy) claimPasskeyChallenge(ch []byte, purpose, scope, id string) error {
	return p.passkeyChallenges.claim(passkeyBinding(purpose, scope, id), string(ch), p.now())
}

// failure reasons of a passkey response that did not reach the realm.
const (
	detailMalformed        = "malformed"
	detailInvalidChallenge = "invalid_challenge"
	detailWrongUserHandle  = "wrong_user_handle"
)

// assertionVerifier checks an assertion against a stored credential: the
// signature and flags, and that its user handle, if any, names the owner.
// A user handle is required when passwordless.
func (a *app) assertionVerifier(as *webauthn.Assertion, passwordless bool) func(string, webauthn.StoredCredential) (webauthn.AssertionResult, error) {
	return func(owner string, cred webauthn.StoredCredential) (webauthn.AssertionResult, error) {
		h := as.UserHandle()
		if h != nil || passwordless {
			want, err := ids.UUIDBytes(owner)
			if err != nil || !bytes.Equal(h, want) {
				return webauthn.AssertionResult{}, &webauthn.Error{Reason: detailWrongUserHandle}
			}
		}
		return a.rp.VerifyAssertion(as, as.Challenge(), cred, passwordless)
	}
}

// loginPasskey is a login request carrying the passkey field alone, with
// remember in a passwordless login. Which ceremony it completes depends on
// the browser's pending authentication and on the challenge the response
// signed:
//
//   - in an enrollment stage: the registration of a passkey as the factor
//   - in the second_factor stage, unless it answers a passwordless
//     challenge: the second step
//   - otherwise, in passwordless realms: a passwordless login
func (p *Proxy) loginPasskey(w http.ResponseWriter, r *http.Request, a *app, fi *forwardInfo, sess *session.Session, body *authreq.Body) bool {
	ctx := r.Context()
	raw, err := body.String("passkey")
	var remember bool
	if err == nil {
		remember, err = body.Bool("remember")
	}
	if err == nil && a.rp == nil {
		err = &authreq.Error{Status: http.StatusBadRequest, Message: "this realm does not use passkeys"}
	}
	if err != nil {
		p.badRequest(w, r, fi, config.OpLogin, err)
		return false
	}
	hasRemember := body.Has("remember")
	body.Remove(loginFields...)
	replaceBody(r, body)

	pend, ok, err := p.findPending(ctx, a, fi, config.OpLogin)
	if err != nil {
		return p.unavailable(w, r, fi, config.OpLogin, "read pending authentication", err)
	}
	if ok && session.IsEnrollment(pend.Stage) {
		if hasRemember {
			p.badRequest(w, r, fi, config.OpLogin, &authreq.Error{Status: http.StatusBadRequest,
				Message: "remember belongs to the first login step"})
			return false
		}
		return p.enrollPasskey(w, r, a, fi, sess, pend, raw)
	}
	as, perr := webauthn.ParseAssertion([]byte(raw))
	// With a second step pending, only a response to a passwordless
	// challenge is a passwordless login; anything else is a failed step.
	secondStep := ok && pend.Stage == session.StageSecondFactor &&
		(perr != nil || p.checkPasskeyChallenge(as.Challenge(), purposeLogin, a.scope, "") != nil)
	switch {
	case secondStep || ok && !a.realm.Passwordless():
		if hasRemember {
			p.badRequest(w, r, fi, config.OpLogin, &authreq.Error{Status: http.StatusBadRequest,
				Message: "remember belongs to the first login step"})
			return false
		}
		return p.secondStepPasskey(w, r, a, fi, sess, pend, as, perr)
	case a.realm.Passwordless():
		return p.passwordless(w, r, a, fi, sess, as, perr, remember)
	}
	if len(fi.pendingTokens) > 0 {
		fi.pendingCookie = clearingPendingCookie(a.pendingCookie, a.cookieSecure)
	}
	p.audit(r, fi, "auth.login", audit.Failure, "reason", reasonPendingExpired)
	fi.result, fi.reason = resultFailure, reasonPendingExpired
	return true
}

// passwordless is a login with a passkey alone.
func (p *Proxy) passwordless(w http.ResponseWriter, r *http.Request, a *app, fi *forwardInfo, sess *session.Session,
	as *webauthn.Assertion, perr error, remember bool) bool {
	ctx := r.Context()
	failed := func(detail, userID string, attrs ...any) bool {
		lock := p.ipLimit.Fail(p.ipKey(fi))
		attrs = append(attrs, "reason", reasonInvalidCredentials, "detail", detail, "factor", factorPasskey)
		if userID != "" {
			attrs = append(attrs, "user_id", userID)
		}
		if lock > 0 {
			attrs = append(attrs, "lockout", lock.String())
		}
		p.audit(r, fi, "auth.login", audit.Failure, attrs...)
		fi.result, fi.reason = resultFailure, reasonInvalidCredentials
		return true
	}
	if perr != nil {
		return failed(detailMalformed, "")
	}
	ch := as.Challenge()
	if p.checkPasskeyChallenge(ch, purposeLogin, a.scope, "") != nil {
		return failed(detailInvalidChallenge, "")
	}
	u, pk, err := a.realm.AuthenticatePasskey(ctx, a.rp.ID, as.CredentialID(), "", a.assertionVerifier(as, true))
	var ae *realm.AuthError
	switch {
	case errors.As(err, &ae):
		return failed(ae.Reason, ae.UserID)
	case err != nil:
		return p.unavailable(w, r, fi, config.OpLogin, "authenticate passkey", err)
	}
	if err := p.claimPasskeyChallenge(ch, purposeLogin, a.scope, ""); errors.Is(err, errChallengeFull) {
		return p.unavailable(w, r, fi, config.OpLogin, "remember passkey challenge", err)
	} else if err != nil {
		return failed(detailInvalidChallenge, u.ID, "passkey_id", pk.ID)
	}
	// A login replaces whatever pending login the browser had.
	if !p.dropPending(ctx, w, r, a, fi) {
		return false
	}
	fi.passkeyID = pk.ID
	return p.completeLogin(w, r, a, fi, sess, u.ID, remember, []string{session.MethodPasskey}, nil, false)
}

// secondStepPasskey is the second step of a login with a passkey.
func (p *Proxy) secondStepPasskey(w http.ResponseWriter, r *http.Request, a *app, fi *forwardInfo, sess *session.Session,
	pend session.Pending, as *webauthn.Assertion, perr error) bool {
	ctx := r.Context()
	attrs := []any{"user_id", pend.UserID, "pending_id", pend.ID, "stage", pend.Stage, "factor", factorPasskey}
	var (
		ch  []byte
		pk  realm.Passkey
		err error
	)
	switch {
	case !session.IsSecondStep(pend.Stage):
		err = &realm.AuthError{Reason: "not_second_step", UserID: pend.UserID}
	case perr != nil:
		err = &realm.AuthError{Reason: detailMalformed, UserID: pend.UserID}
	case p.checkPasskeyChallenge(as.Challenge(), purposeStep2, a.scope, pend.ID) != nil:
		err = &realm.AuthError{Reason: detailInvalidChallenge, UserID: pend.UserID}
	default:
		ch = as.Challenge()
		_, pk, err = a.realm.AuthenticatePasskey(ctx, a.rp.ID, as.CredentialID(), pend.UserID, a.assertionVerifier(as, false))
	}
	if !p.codeOutcome(w, r, a, fi, pend, err, attrs, reasonInvalidPasskey) {
		return false
	}
	if fi.result != "" {
		return true
	}
	attrs = append(attrs, "passkey_id", pk.ID)
	if err := p.claimPasskeyChallenge(ch, purposeStep2, a.scope, pend.ID); errors.Is(err, errChallengeFull) {
		return p.unavailable(w, r, fi, config.OpLogin, "remember passkey challenge", err)
	} else if err != nil {
		// The same response was used concurrently; the other use wins.
		return p.pendingGone(r, a, fi, attrs)
	}
	if err := p.sessions.ConsumePending(ctx, pend.ID); errors.Is(err, session.ErrNoPending) {
		return p.pendingGone(r, a, fi, attrs)
	} else if err != nil {
		return p.unavailable(w, r, fi, config.OpLogin, "complete pending authentication", err)
	}
	fi.passkeyID = pk.ID
	return p.completeLogin(w, r, a, fi, sess, pend.UserID, pend.Remember,
		append(slices.Clone(pend.Methods), session.MethodPasskey), nil, false)
}

// verifyEnrollmentPasskey checks a registration response for a pending
// enrollment. A failure is an *realm.AuthError, for codeOutcome.
func (p *Proxy) verifyEnrollmentPasskey(a *app, pend session.Pending, raw string) (webauthn.Credential, []byte, error) {
	fail := func(reason string) (webauthn.Credential, []byte, error) {
		return webauthn.Credential{}, nil, &realm.AuthError{Reason: reason, UserID: pend.UserID}
	}
	if pend.Stage != session.StageFactorEnrollment {
		// An enrollment begun before passkeys were enabled offers TOTP.
		return fail("passkeys_not_offered")
	}
	reg, err := webauthn.ParseRegistration([]byte(raw))
	if err != nil {
		return fail(detailMalformed)
	}
	ch := reg.Challenge()
	if p.checkPasskeyChallenge(ch, purposeEnroll, a.scope, pend.ID) != nil {
		return fail(detailInvalidChallenge)
	}
	cred, err := a.rp.VerifyRegistration(reg, ch, a.realm.Passwordless())
	var we *webauthn.Error
	if errors.As(err, &we) {
		return fail(we.Reason)
	} else if err != nil {
		return webauthn.Credential{}, nil, err
	}
	return cred, ch, nil
}

// enrollPasskey confirms an enrollment stage of a login with a passkey.
func (p *Proxy) enrollPasskey(w http.ResponseWriter, r *http.Request, a *app, fi *forwardInfo, sess *session.Session,
	pend session.Pending, raw string) bool {
	attrs := []any{"user_id", pend.UserID, "pending_id", pend.ID, "stage", pend.Stage, "factor", factorPasskey}
	e, err := openEnrollment(a.realm, pend)
	if errors.Is(err, errBadEnrollment) {
		return p.pendingGone(r, a, fi, attrs)
	} else if err != nil {
		return p.unavailable(w, r, fi, config.OpLogin, "open enrollment secret", err)
	}
	cred, ch, err := p.verifyEnrollmentPasskey(a, pend, raw)
	if !p.codeOutcome(w, r, a, fi, pend, err, attrs, reasonInvalidPasskey) {
		return false
	}
	if fi.result != "" {
		return true
	}
	if err := p.claimPasskeyChallenge(ch, purposeEnroll, a.scope, pend.ID); errors.Is(err, errChallengeFull) {
		return p.unavailable(w, r, fi, config.OpLogin, "remember passkey challenge", err)
	} else if err != nil {
		return p.pendingGone(r, a, fi, attrs)
	}
	return p.finishEnrollment(w, r, a, fi, sess, pend, e, attrs, factorPasskey, func(mode realm.EnrollMode) ([]string, error) {
		if e.InvitationID != "" {
			return a.realm.EnrollPasskeyWithInvitation(r.Context(), pend.UserID, e.InvitationID, a.rp.ID, cred, "")
		}
		return a.realm.EnrollPasskey(r.Context(), pend.UserID, a.rp.ID, cred, "", mode)
	})
}

// registerPasskey confirms a pending registration with a passkey and
// creates the account.
func (p *Proxy) registerPasskey(w http.ResponseWriter, r *http.Request, a *app, fi *forwardInfo, sess *session.Session, body *authreq.Body) bool {
	ctx := r.Context()
	raw, err := body.String("passkey")
	if err == nil && a.rp == nil {
		err = &authreq.Error{Status: http.StatusBadRequest, Message: "this realm does not use passkeys"}
	}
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
	attrs := []any{"pending_id", pend.ID, "stage", pend.Stage, "factor", factorPasskey}
	cred, ch, err := p.verifyEnrollmentPasskey(a, pend, raw)
	if !p.codeOutcome(w, r, a, fi, pend, err, attrs, reasonInvalidPasskey) {
		return false
	}
	if fi.result != "" {
		return true
	}
	if err := p.claimPasskeyChallenge(ch, purposeEnroll, a.scope, pend.ID); errors.Is(err, errChallengeFull) {
		return p.unavailable(w, r, fi, config.OpRegister, "remember passkey challenge", err)
	} else if err != nil {
		return p.pendingGone(r, a, fi, attrs)
	}
	return p.finishRegistration(w, r, a, fi, sess, pend, attrs, session.MethodPasskey, func() (realm.User, realm.Invitation, []string, error) {
		return a.realm.RegisterWithPasskey(ctx, *e.Registration, a.rp.ID, cred, "")
	})
}

// passwordPasskey checks the passkey a password change gives instead of a
// code. It returns false if it answered the request itself, and sets a
// failure result if the passkey was not accepted.
func (p *Proxy) passwordPasskey(w http.ResponseWriter, r *http.Request, a *app, fi *forwardInfo, sess *session.Session, raw string) bool {
	as, err := webauthn.ParseAssertion([]byte(raw))
	var pk realm.Passkey
	switch {
	case err != nil:
		err = &realm.AuthError{Reason: detailMalformed, UserID: sess.UserID}
	case p.checkPasskeyChallenge(as.Challenge(), purposePassword, a.scope, sess.ID) != nil:
		err = &realm.AuthError{Reason: detailInvalidChallenge, UserID: sess.UserID}
	default:
		_, pk, err = a.realm.AuthenticatePasskey(r.Context(), a.rp.ID, as.CredentialID(), sess.UserID, a.assertionVerifier(as, false))
		if err == nil {
			if cerr := p.claimPasskeyChallenge(as.Challenge(), purposePassword, a.scope, sess.ID); errors.Is(cerr, errChallengeFull) {
				return p.unavailable(w, r, fi, config.OpPassword, "remember passkey challenge", cerr)
			} else if cerr != nil {
				err = &realm.AuthError{Reason: detailInvalidChallenge, UserID: sess.UserID}
			}
		}
	}
	var (
		ae *realm.AuthError
		le *realm.LockedError
	)
	switch {
	case err == nil:
		fi.passkeyID = pk.ID
		return true
	case errors.As(err, &le):
		p.mfaLocked(w, r, fi, "auth.password", le, "session_id", sess.ID)
		return false
	case errors.As(err, &ae):
		p.ipLimit.Fail(p.ipKey(fi))
		p.audit(r, fi, "auth.password", audit.Failure, "reason", reasonInvalidPasskey, "detail", ae.Reason,
			"user_id", sess.UserID, "session_id", sess.ID)
		fi.result, fi.reason = resultFailure, reasonInvalidPasskey
		return true
	}
	return p.unavailable(w, r, fi, config.OpPassword, "check passkey", err)
}
