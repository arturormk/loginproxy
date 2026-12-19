package proxy

import (
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/arturormk/loginproxy/internal/audit"
	"github.com/arturormk/loginproxy/internal/authreq"
	"github.com/arturormk/loginproxy/internal/config"
	"github.com/arturormk/loginproxy/internal/ids"
	"github.com/arturormk/loginproxy/internal/realm"
	"github.com/arturormk/loginproxy/internal/session"
	"github.com/arturormk/loginproxy/internal/webauthn"
)

// The passkey endpoint (ADR 0022), answered by LoginProxy: GET serves the
// browser helper, POST returns WebAuthn options and manages the signed-in
// user's passkeys. Nothing is forwarded.

//go:embed passkey.js
var passkeyScript []byte

var passkeyScriptETag = func() string {
	h := sha256.Sum256(passkeyScript)
	return `"` + hex.EncodeToString(h[:8]) + `"`
}()

// RecentAuthentication is how old a session may be to add or remove
// passkeys: it must come from a login this recent.
const RecentAuthentication = 10 * time.Minute

const passkeyTimeout = passkeyChallengeTTL

// Error codes of the passkey endpoint.
const (
	pkErrInvalidRequest  = "invalid_request"
	pkErrUnauthenticated = "unauthenticated"
	pkErrReauth          = "reauthentication_required"
	pkErrNoCeremony      = "no_ceremony"
	pkErrInvalidPasskey  = "invalid_passkey"
	pkErrNotFound        = "passkey_not_found"
	pkErrTaken           = "passkey_taken"
	pkErrLastFactor      = "last_factor"
	pkErrUnavailable     = "unavailable"
)

var passkeyFields = []string{"action", "credential", "name", "id"}

func b64url(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func credentialDescriptors(list []realm.PasskeyDescriptor) []map[string]any {
	out := make([]map[string]any, 0, len(list))
	for _, d := range list {
		m := map[string]any{"type": "public-key", "id": b64url(d.CredentialID)}
		if len(d.Transports) > 0 {
			m["transports"] = d.Transports
		}
		out = append(out, m)
	}
	return out
}

func (p *Proxy) passkeyEndpoint(w http.ResponseWriter, r *http.Request, a *app, fi *forwardInfo, sess *session.Session) bool {
	if r.Method == http.MethodGet {
		h := w.Header()
		h.Set("Content-Type", "text/javascript; charset=utf-8")
		h.Set("Cache-Control", "no-cache")
		h.Set("ETag", passkeyScriptETag)
		h.Set("X-Content-Type-Options", "nosniff")
		if r.Header.Get("If-None-Match") == passkeyScriptETag {
			w.WriteHeader(http.StatusNotModified)
			return false
		}
		h.Set("Content-Length", strconv.Itoa(len(passkeyScript)))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(passkeyScript)
		return false
	}
	if a.rp == nil {
		keyError(w, http.StatusNotFound, pkErrInvalidRequest, "this realm does not use passkeys")
		return false
	}
	body, err := authreq.Parse(r, passkeyFields...)
	var action string
	if err == nil {
		action, err = body.String("action")
	}
	known := 0
	for _, k := range passkeyFields {
		if body != nil && body.Has(k) {
			known++
		}
	}
	if err == nil && body.Len() != known {
		// Nothing is forwarded, so nothing else belongs in the body.
		err = errors.New("unexpected fields")
	}
	if err != nil {
		keyError(w, http.StatusBadRequest, pkErrInvalidRequest, "a JSON object with action, and credential, name or id as the action needs")
		return false
	}
	return p.passkeyAction(w, r, a, fi, sess, action, body)
}

// passkeyAction runs one POST action.
func (p *Proxy) passkeyAction(w http.ResponseWriter, r *http.Request, a *app, fi *forwardInfo, sess *session.Session,
	action string, body *authreq.Body) bool {
	switch action {
	case "login_options", "enroll_options", "password_options", "add_options", "add", "list", "rename", "remove":
	default:
		keyError(w, http.StatusBadRequest, pkErrInvalidRequest, "unknown action")
		return false
	}
	switch action {
	case "login_options":
		return p.loginOptions(w, r, a, fi)
	case "enroll_options":
		return p.enrollOptions(w, r, a, fi)
	}
	if sess == nil {
		keyError(w, http.StatusUnauthorized, pkErrUnauthenticated, "sign in first")
		return false
	}
	fi.userID, fi.sessionID = sess.UserID, sess.ID
	recent := func() bool {
		if p.now().Sub(sess.CreatedAt) <= RecentAuthentication {
			return true
		}
		p.audit(r, fi, "auth.passkey", audit.Refused, "action", action, "reason", pkErrReauth,
			"user_id", sess.UserID, "session_id", sess.ID)
		keyError(w, http.StatusForbidden, pkErrReauth, "sign in again to manage passkeys")
		return false
	}
	switch action {
	case "password_options":
		return p.requestOptions(w, r, a, fi, sess.UserID, purposePassword, sess.ID, "preferred", "password")
	case "add_options":
		return recent() && p.addOptions(w, r, a, fi, sess)
	case "add":
		return recent() && p.addPasskey(w, r, a, fi, sess, body)
	case "list":
		return p.listPasskeys(w, r, a, fi, sess)
	case "rename":
		return p.renamePasskey(w, r, a, fi, sess, body)
	case "remove":
		return recent() && p.removePasskey(w, r, a, fi, sess, body)
	}
	keyError(w, http.StatusBadRequest, pkErrInvalidRequest, "unknown action")
	return false
}

func (p *Proxy) passkeyUnavailable(w http.ResponseWriter, r *http.Request, fi *forwardInfo, what string, err error) bool {
	p.m.rejected.Inc(rejectUnavailable)
	p.log.Error("passkey operation failed", "app", fi.app.name, "step", what, "err", err)
	p.audit(r, fi, "auth.passkey", audit.Error, "step", what)
	keyError(w, http.StatusServiceUnavailable, pkErrUnavailable, "try again later")
	return false
}

// loginOptions answers login_options: for the second step of the
// browser's pending login, or for a passwordless login.
func (p *Proxy) loginOptions(w http.ResponseWriter, r *http.Request, a *app, fi *forwardInfo) bool {
	pend, ok, err := p.findPending(r.Context(), a, fi, config.OpLogin)
	if err != nil {
		return p.passkeyUnavailable(w, r, fi, "read pending authentication", err)
	}
	if ok && pend.Stage == session.StageSecondFactor {
		return p.requestOptions(w, r, a, fi, pend.UserID, purposeStep2, pend.ID, "preferred", "second_factor")
	}
	if !a.realm.Passwordless() {
		keyError(w, http.StatusConflict, pkErrNoCeremony, "no login waiting for a passkey")
		return false
	}
	return p.requestOptions(w, r, a, fi, "", purposeLogin, "", "required", "passwordless")
}

// requestOptions writes PublicKeyCredentialRequestOptionsJSON, allowing
// the account's passkeys, or any discoverable one when userID is empty.
func (p *Proxy) requestOptions(w http.ResponseWriter, r *http.Request, a *app, fi *forwardInfo,
	userID, purpose, bind, uv, mode string) bool {
	allow := []map[string]any{}
	if userID != "" {
		list, err := a.realm.PasskeyDescriptors(r.Context(), userID, a.rp.ID)
		if err != nil {
			return p.passkeyUnavailable(w, r, fi, "list passkeys", err)
		}
		allow = credentialDescriptors(list)
	}
	keyJSON(w, http.StatusOK, map[string]any{
		"mode": mode,
		"publicKey": map[string]any{
			"challenge":        b64url(p.issuePasskeyChallenge(purpose, a.scope, bind)),
			"timeout":          passkeyTimeout.Milliseconds(),
			"rpId":             a.rp.ID,
			"allowCredentials": allow,
			"userVerification": uv,
		},
	})
	return false
}

// creationOptions writes PublicKeyCredentialCreationOptionsJSON for an
// account.
func (p *Proxy) creationOptions(w http.ResponseWriter, r *http.Request, a *app, fi *forwardInfo,
	userID, username, purpose, bind, uv, mode string) bool {
	handle, err := ids.UUIDBytes(userID)
	if err != nil {
		return p.passkeyUnavailable(w, r, fi, "encode user handle", err)
	}
	exclude, err := a.realm.PasskeyDescriptors(r.Context(), userID, a.rp.ID)
	if err != nil {
		return p.passkeyUnavailable(w, r, fi, "list passkeys", err)
	}
	params := make([]map[string]any, 0, len(webauthn.Algorithms))
	for _, alg := range webauthn.Algorithms {
		params = append(params, map[string]any{"type": "public-key", "alg": alg})
	}
	resident := "preferred"
	if a.realm.Passwordless() {
		resident = "required"
	}
	keyJSON(w, http.StatusOK, map[string]any{
		"mode": mode,
		"publicKey": map[string]any{
			"rp":                 map[string]any{"id": a.rp.ID, "name": a.rpName},
			"user":               map[string]any{"id": b64url(handle), "name": username, "displayName": username},
			"challenge":          b64url(p.issuePasskeyChallenge(purpose, a.scope, bind)),
			"pubKeyCredParams":   params,
			"timeout":            passkeyTimeout.Milliseconds(),
			"excludeCredentials": credentialDescriptors(exclude),
			"authenticatorSelection": map[string]any{
				"residentKey":        resident,
				"requireResidentKey": resident == "required",
				"userVerification":   uv,
			},
			"attestation": "none",
		},
	})
	return false
}

// enrollOptions answers enroll_options, for the browser's pending
// enrollment, of a login or a registration.
func (p *Proxy) enrollOptions(w http.ResponseWriter, r *http.Request, a *app, fi *forwardInfo) bool {
	ctx := r.Context()
	pend, ok, err := p.findPending(ctx, a, fi, "")
	if err != nil {
		return p.passkeyUnavailable(w, r, fi, "read pending authentication", err)
	}
	if !ok || pend.Stage != session.StageFactorEnrollment {
		keyError(w, http.StatusConflict, pkErrNoCeremony, "no enrollment waiting for a passkey")
		return false
	}
	e, err := openEnrollment(a.realm, pend)
	if errors.Is(err, errBadEnrollment) {
		keyError(w, http.StatusConflict, pkErrNoCeremony, "no enrollment waiting for a passkey")
		return false
	} else if err != nil {
		return p.passkeyUnavailable(w, r, fi, "open enrollment", err)
	}
	userID, username := pend.UserID, ""
	if e.Registration != nil {
		userID, username = e.Registration.UserID, e.Registration.Username
	} else {
		u, err := a.realm.User(ctx, pend.UserID)
		if err != nil {
			return p.passkeyUnavailable(w, r, fi, "look up account", err)
		}
		username = u.Username
	}
	if userID == "" {
		// A registration prepared by an older version.
		keyError(w, http.StatusConflict, pkErrNoCeremony, "start the registration again")
		return false
	}
	uv := "preferred"
	if a.realm.Passwordless() {
		uv = "required"
	}
	return p.creationOptions(w, r, a, fi, userID, username, purposeEnroll, pend.ID, uv, "enrollment")
}

func (p *Proxy) addOptions(w http.ResponseWriter, r *http.Request, a *app, fi *forwardInfo, sess *session.Session) bool {
	u, err := a.realm.User(r.Context(), sess.UserID)
	if err != nil {
		return p.passkeyUnavailable(w, r, fi, "look up account", err)
	}
	return p.creationOptions(w, r, a, fi, u.ID, u.Username, purposeAdd, sess.ID, "required", "add")
}

func (p *Proxy) addPasskey(w http.ResponseWriter, r *http.Request, a *app, fi *forwardInfo, sess *session.Session, body *authreq.Body) bool {
	raw, name := bodyString(body, "credential"), bodyString(body, "name")
	attrs := []any{"user_id", sess.UserID, "session_id", sess.ID}
	failed := func(detail string) bool {
		p.ipLimit.Fail(p.ipKey(fi))
		p.audit(r, fi, "auth.passkey_added", audit.Failure, append(attrs, "reason", pkErrInvalidPasskey, "detail", detail)...)
		keyError(w, http.StatusBadRequest, pkErrInvalidPasskey, "the passkey could not be verified")
		return false
	}
	reg, err := webauthn.ParseRegistration([]byte(raw))
	if err != nil {
		return failed(detailMalformed)
	}
	ch := reg.Challenge()
	if p.checkPasskeyChallenge(ch, purposeAdd, a.scope, sess.ID) != nil {
		return failed(detailInvalidChallenge)
	}
	cred, err := a.rp.VerifyRegistration(reg, ch, true)
	var we *webauthn.Error
	if errors.As(err, &we) {
		return failed(we.Reason)
	} else if err != nil {
		return p.passkeyUnavailable(w, r, fi, "verify registration", err)
	}
	if err := p.claimPasskeyChallenge(ch, purposeAdd, a.scope, sess.ID); errors.Is(err, errChallengeFull) {
		return p.passkeyUnavailable(w, r, fi, "remember passkey challenge", err)
	} else if err != nil {
		return failed(detailInvalidChallenge)
	}
	pk, err := a.realm.AddPasskey(r.Context(), sess.UserID, a.rp.ID, cred, name)
	var (
		pe *realm.PasskeyError
		ae *realm.AuthError
	)
	switch {
	case errors.Is(err, realm.ErrServiceAccount), errors.As(err, &ae):
		p.audit(r, fi, "auth.passkey_added", audit.Refused, append(attrs, "reason", errString(err))...)
		keyError(w, http.StatusForbidden, "not_allowed", "this account cannot have passkeys")
		return false
	case errors.Is(err, realm.ErrPasskeyTaken):
		p.audit(r, fi, "auth.passkey_added", audit.Failure, append(attrs, "reason", pkErrTaken)...)
		keyError(w, http.StatusConflict, pkErrTaken, "this passkey is registered already")
		return false
	case errors.As(err, &pe):
		p.audit(r, fi, "auth.passkey_added", audit.Failure, append(attrs, "reason", pe.Reason)...)
		keyError(w, http.StatusConflict, pe.Reason, pe.Message)
		return false
	case err != nil:
		return p.passkeyUnavailable(w, r, fi, "store passkey", err)
	}
	p.audit(r, fi, "auth.passkey_added", audit.Success, append(attrs, "passkey_id", pk.ID, "synced", pk.Synced)...)
	keyJSON(w, http.StatusCreated, pk)
	return false
}

func (p *Proxy) listPasskeys(w http.ResponseWriter, r *http.Request, a *app, fi *forwardInfo, sess *session.Session) bool {
	list, err := a.realm.Passkeys(r.Context(), sess.UserID)
	if err != nil {
		return p.passkeyUnavailable(w, r, fi, "list passkeys", err)
	}
	keyJSON(w, http.StatusOK, map[string]any{"passkeys": list})
	return false
}

func (p *Proxy) renamePasskey(w http.ResponseWriter, r *http.Request, a *app, fi *forwardInfo, sess *session.Session, body *authreq.Body) bool {
	pk, err := a.realm.RenamePasskey(r.Context(), sess.UserID, bodyString(body, "id"), bodyString(body, "name"))
	var pe *realm.PasskeyError
	switch {
	case errors.Is(err, realm.ErrPasskeyNotFound):
		keyError(w, http.StatusNotFound, pkErrNotFound, "no such passkey")
		return false
	case errors.As(err, &pe):
		keyError(w, http.StatusBadRequest, pe.Reason, pe.Message)
		return false
	case err != nil:
		return p.passkeyUnavailable(w, r, fi, "rename passkey", err)
	}
	p.audit(r, fi, "auth.passkey_renamed", audit.Success, "user_id", sess.UserID, "session_id", sess.ID, "passkey_id", pk.ID)
	keyJSON(w, http.StatusOK, pk)
	return false
}

func (p *Proxy) removePasskey(w http.ResponseWriter, r *http.Request, a *app, fi *forwardInfo, sess *session.Session, body *authreq.Body) bool {
	// Realms with a second factor keep at least one.
	pk, err := a.realm.RemovePasskey(r.Context(), sess.UserID, bodyString(body, "id"), a.realm.UsesMFA())
	attrs := []any{"user_id", sess.UserID, "session_id", sess.ID}
	switch {
	case errors.Is(err, realm.ErrPasskeyNotFound):
		keyError(w, http.StatusNotFound, pkErrNotFound, "no such passkey")
		return false
	case errors.Is(err, realm.ErrLastFactor):
		p.audit(r, fi, "auth.passkey_removed", audit.Refused, append(attrs, "reason", pkErrLastFactor)...)
		keyError(w, http.StatusConflict, pkErrLastFactor, "this is the account's last factor; enroll another first")
		return false
	case err != nil:
		return p.passkeyUnavailable(w, r, fi, "remove passkey", err)
	}
	// As after a password change, the account's other sessions and logins
	// in progress end: one may have been started with this passkey, on a
	// lost device. This session continues.
	n, err := p.sessions.RevokeUser(r.Context(), sess.Realm, sess.UserID, sess.ID, session.ReasonPasskeyRemoved)
	if err != nil {
		// The passkey is gone; the failure is reported, not hidden.
		p.log.Error("could not end the other sessions after a passkey was removed",
			"app", a.name, "user_id", sess.UserID, "err", err)
	}
	p.audit(r, fi, "auth.passkey_removed", audit.Success, append(attrs, "passkey_id", pk.ID, "sessions_revoked", n)...)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
	return false
}

func bodyString(b *authreq.Body, key string) string {
	s, _ := b.String(key)
	return s
}
