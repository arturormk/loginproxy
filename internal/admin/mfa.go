package admin

import (
	"context"
	"net/http"
	"net/url"
	"time"

	"github.com/arturormk/loginproxy/internal/config"
	"github.com/arturormk/loginproxy/internal/realm"
	"github.com/arturormk/loginproxy/internal/session"
)

// Multi-factor administration (ADR 0020):
//
//	GET    /v1/realms/{realm}/users/{id}/mfa              -> MFAStatus
//	POST   /v1/realms/{realm}/users/{id}/mfa/reset        {"invitation"?, "expires_in"?} -> MFAResetResult
//	POST   /v1/realms/{realm}/users/{id}/mfa/invitations  {"expires_in"?} -> CreatedInvitation
//	PUT    /v1/realms/{realm}/users/{id}/mfa/enrollment   {"within"?} -> MFAStatus
//	PUT    /v1/realms/{realm}/mfa/enrollment              {"within"?} -> {"accounts"}
//	DELETE /v1/realms/{realm}/users/{id}/mfa/lock         -> MFAStatus
//
// Administrators never see a TOTP secret or a recovery code. An account
// gets a new factor only by enrolling it itself, through its password
// while enrollment is open, or through an enrollment invitation.

// DefaultEnrollmentInvitationLifetime applies when expires_in is omitted.
const DefaultEnrollmentInvitationLifetime = realm.DefaultEnrollmentInvitationLifetime

// MFAStatus is an account's factor state.
type MFAStatus struct {
	Realm  string `json:"realm"`
	UserID string `json:"user_id"`
	// Authentication is the realm's: password+totp or totp.
	Authentication string `json:"authentication"`
	realm.MFAState
	// PasskeyList is the account's passkeys (ADR 0022).
	PasskeyList []realm.Passkey `json:"passkeys"`
}

// MFAResetRequest is the body of POST .../mfa/reset.
type MFAResetRequest struct {
	// Invitation asks for an enrollment invitation; it is implied in
	// realms that log in with codes alone.
	Invitation bool   `json:"invitation,omitempty"`
	ExpiresIn  string `json:"expires_in,omitempty"`
}

// MFAResetResult is returned by POST .../mfa/reset.
type MFAResetResult struct {
	MFAStatus
	SessionsRevoked int `json:"sessions_revoked"`
	// Invitation and Token are set when an enrollment invitation was
	// created. The token is shown once.
	Invitation *realm.Invitation `json:"invitation,omitempty"`
	Token      string            `json:"token,omitempty"`
}

// EnrollmentInvitationRequest is the body of POST .../mfa/invitations.
type EnrollmentInvitationRequest struct {
	ExpiresIn string `json:"expires_in,omitempty"`
}

// OpenEnrollmentRequest is the body of PUT .../mfa/enrollment. Within, a
// duration such as "7d", sets a deadline; omitted, enrollment stays open
// with none.
type OpenEnrollmentRequest struct {
	Within string `json:"within,omitempty"`
}

type openAllResult struct {
	Accounts int `json:"accounts"`
}

func (s *Server) registerMFA() {
	s.mux.HandleFunc("GET /v1/realms/{realm}/users/{id}/mfa", s.withMFA(s.mfaStatus))
	s.mux.HandleFunc("POST /v1/realms/{realm}/users/{id}/mfa/reset", s.withMFA(s.mfaReset))
	s.mux.HandleFunc("POST /v1/realms/{realm}/users/{id}/mfa/invitations", s.withMFA(s.mfaInvitation))
	s.mux.HandleFunc("PUT /v1/realms/{realm}/users/{id}/mfa/enrollment", s.withMFA(s.mfaOpen))
	s.mux.HandleFunc("PUT /v1/realms/{realm}/mfa/enrollment", s.withMFA(s.mfaOpenAll))
	s.mux.HandleFunc("DELETE /v1/realms/{realm}/users/{id}/mfa/lock", s.withMFA(s.mfaUnlock))
}

func (s *Server) withMFA(h realmHandler) http.HandlerFunc {
	return s.withRealm(func(w http.ResponseWriter, r *http.Request, rl *realm.Realm) {
		if !rl.UsesMFA() {
			writeError(w, http.StatusConflict, "mfa_not_enabled", "", "realm "+rl.Name()+" does not use TOTP")
			return
		}
		h(w, r, rl)
	})
}

// personAccount returns the account named by the path, refusing service
// accounts, which have no second factor.
func (s *Server) personAccount(w http.ResponseWriter, r *http.Request, rl *realm.Realm) (realm.User, bool) {
	u, err := rl.User(r.Context(), r.PathValue("id"))
	if err == nil && u.Kind == realm.KindService {
		err = realm.ErrServiceAccount
	}
	if err != nil {
		s.fail(w, r, err)
		return realm.User{}, false
	}
	return u, true
}

func (s *Server) statusOf(ctx context.Context, rl *realm.Realm, id string) (MFAStatus, error) {
	st, err := rl.MFAState(ctx, id)
	auth := config.AuthPasswordTOTP
	if rl.CodeOnly() {
		auth = config.AuthTOTP
	}
	list := []realm.Passkey{}
	if err == nil {
		list, err = rl.Passkeys(ctx, id)
	}
	return MFAStatus{Realm: rl.Name(), UserID: id, Authentication: auth, MFAState: st, PasskeyList: list}, err
}

func (s *Server) respondStatus(w http.ResponseWriter, r *http.Request, rl *realm.Realm, id string) {
	st, err := s.statusOf(r.Context(), rl, id)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) mfaStatus(w http.ResponseWriter, r *http.Request, rl *realm.Realm) {
	if u, ok := s.personAccount(w, r, rl); ok {
		s.respondStatus(w, r, rl, u.ID)
	}
}

func invitationLifetime(w http.ResponseWriter, s string) (time.Duration, bool) {
	d, ok := ParseInvitationLifetime(s, DefaultEnrollmentInvitationLifetime)
	if !ok {
		writeError(w, http.StatusUnprocessableEntity, "invalid_invitation_request", "invalid_expiry",
			`expires_in must be a duration such as "7d" or "12h"`)
	}
	return d, ok
}

// POST .../mfa/reset: the factor and recovery codes are deleted, the
// sessions and logins in progress end, and enrollment reopens.
func (s *Server) mfaReset(w http.ResponseWriter, r *http.Request, rl *realm.Realm) {
	var req MFAResetRequest
	if !decode(w, r, &req) {
		return
	}
	u, ok := s.personAccount(w, r, rl)
	if !ok {
		return
	}
	invite := req.Invitation || rl.CodeOnly()
	lifetime := time.Duration(0)
	if invite {
		if lifetime, ok = invitationLifetime(w, req.ExpiresIn); !ok {
			return
		}
	}
	ctx := r.Context()
	err := rl.ResetMFA(ctx, u.ID)
	n := 0
	if err == nil {
		n, err = s.revokeUser(ctx, rl, u.ID, session.ReasonMFAReset)
	}
	var (
		inv   realm.Invitation
		token string
	)
	if err == nil && invite {
		inv, token, err = rl.CreateEnrollmentInvitation(ctx, u.ID, lifetime)
	}
	attrs := []any{"sessions_revoked", n}
	if inv.ID != "" {
		attrs = append(attrs, "invitation_id", inv.ID)
	}
	s.audit(r, "user.mfa.reset", rl, u.ID, err, attrs...)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	st, err := s.statusOf(ctx, rl, u.ID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	res := MFAResetResult{MFAStatus: st, SessionsRevoked: n}
	if invite {
		res.Invitation, res.Token = &inv, token
	}
	writeJSON(w, http.StatusOK, res)
}

// POST .../mfa/invitations: an enrollment invitation, which replaces any
// factor the account has once it is used.
func (s *Server) mfaInvitation(w http.ResponseWriter, r *http.Request, rl *realm.Realm) {
	var req EnrollmentInvitationRequest
	if !decode(w, r, &req) {
		return
	}
	u, ok := s.personAccount(w, r, rl)
	if !ok {
		return
	}
	lifetime, ok := invitationLifetime(w, req.ExpiresIn)
	if !ok {
		return
	}
	inv, token, err := rl.CreateEnrollmentInvitation(r.Context(), u.ID, lifetime)
	s.audit(r, "user.mfa.invitation", rl, u.ID, err, "invitation_id", inv.ID, "expires_in", lifetime)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, CreatedInvitation{Invitation: inv, Token: token})
}

// deadline parses an enrollment deadline: nil for none.
func (s *Server) deadline(w http.ResponseWriter, within string) (*time.Time, bool) {
	if within == "" {
		return nil, true
	}
	d, err := config.ParseDuration(within)
	if err != nil || d.D() <= 0 {
		writeError(w, http.StatusUnprocessableEntity, "invalid_request", "invalid_within",
			`within must be a duration such as "7d" or "12h"`)
		return nil, false
	}
	t := time.Now().Add(d.D())
	return &t, true
}

func (s *Server) mfaOpen(w http.ResponseWriter, r *http.Request, rl *realm.Realm) {
	var req OpenEnrollmentRequest
	if !decode(w, r, &req) {
		return
	}
	u, ok := s.personAccount(w, r, rl)
	if !ok {
		return
	}
	until, ok := s.deadline(w, req.Within)
	if !ok {
		return
	}
	err := rl.OpenEnrollment(r.Context(), u.ID, until)
	s.audit(r, "user.mfa.open", rl, u.ID, err, "within", req.Within)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.respondStatus(w, r, rl, u.ID)
}

func (s *Server) mfaOpenAll(w http.ResponseWriter, r *http.Request, rl *realm.Realm) {
	var req OpenEnrollmentRequest
	if !decode(w, r, &req) {
		return
	}
	until, ok := s.deadline(w, req.Within)
	if !ok {
		return
	}
	n, err := rl.OpenEnrollmentAll(r.Context(), until)
	s.audit(r, "realm.mfa.open", rl, "", err, "within", req.Within, "accounts", n)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, openAllResult{Accounts: n})
}

func (s *Server) mfaUnlock(w http.ResponseWriter, r *http.Request, rl *realm.Realm) {
	u, ok := s.personAccount(w, r, rl)
	if !ok {
		return
	}
	err := rl.UnlockMFA(r.Context(), u.ID)
	s.audit(r, "user.mfa.unlock", rl, u.ID, err)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.respondStatus(w, r, rl, u.ID)
}

// Client methods.

func mfaPath(realmName, id string) string { return userPath(realmName, id) + "/mfa" }

// MFAStatus returns an account's factor state.
func (c *Client) MFAStatus(ctx context.Context, realmName, id string) (MFAStatus, error) {
	var st MFAStatus
	err := c.do(ctx, http.MethodGet, mfaPath(realmName, id), nil, &st)
	return st, err
}

// ResetMFA deletes an account's factor and recovery codes and ends its
// sessions; see MFAResetRequest.
func (c *Client) ResetMFA(ctx context.Context, realmName, id string, req MFAResetRequest) (MFAResetResult, error) {
	var res MFAResetResult
	err := c.do(ctx, http.MethodPost, mfaPath(realmName, id)+"/reset", req, &res)
	return res, err
}

// CreateEnrollmentInvitation issues an enrollment invitation for an
// account.
func (c *Client) CreateEnrollmentInvitation(ctx context.Context, realmName, id, expiresIn string) (CreatedInvitation, error) {
	var ci CreatedInvitation
	err := c.do(ctx, http.MethodPost, mfaPath(realmName, id)+"/invitations", EnrollmentInvitationRequest{ExpiresIn: expiresIn}, &ci)
	return ci, err
}

// OpenEnrollment reopens an account's enrollment, with a deadline unless
// within is "".
func (c *Client) OpenEnrollment(ctx context.Context, realmName, id, within string) (MFAStatus, error) {
	var st MFAStatus
	err := c.do(ctx, http.MethodPut, mfaPath(realmName, id)+"/enrollment", OpenEnrollmentRequest{Within: within}, &st)
	return st, err
}

// OpenEnrollmentAll sets the enrollment deadline of every account of the
// realm without a factor, and returns how many there are.
func (c *Client) OpenEnrollmentAll(ctx context.Context, realmName, within string) (int, error) {
	var res openAllResult
	err := c.do(ctx, http.MethodPut, "/v1/realms/"+url.PathEscape(realmName)+"/mfa/enrollment", OpenEnrollmentRequest{Within: within}, &res)
	return res.Accounts, err
}

// UnlockMFA clears an account's failed-code lockout.
func (c *Client) UnlockMFA(ctx context.Context, realmName, id string) (MFAStatus, error) {
	var st MFAStatus
	err := c.do(ctx, http.MethodDelete, mfaPath(realmName, id)+"/lock", nil, &st)
	return st, err
}
