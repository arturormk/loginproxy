// Package admin implements the administrative API (BLUEPRINT §27) and its
// client. The API is served only on a Unix domain socket; who may connect is
// decided by the socket's filesystem permissions.
//
// Endpoints (JSON):
//
//	GET    /v1/status
//	GET    /v1/realms
//	GET    /v1/realms/{realm}/users[?username=NAME]
//	POST   /v1/realms/{realm}/users                {"username", "password"?}
//	GET    /v1/realms/{realm}/users/{id}
//	PATCH  /v1/realms/{realm}/users/{id}           {"username"} or {"status"}
//	PUT    /v1/realms/{realm}/users/{id}/password  {"password"}
//	DELETE /v1/realms/{realm}/users/{id}
//	DELETE /v1/realms/{realm}/users/{id}/sessions  -> {"revoked"}
//	GET    /v1/sessions[?realm=R&user_id=ID&inactive=true]
//	GET    /v1/sessions/{id}
//	DELETE /v1/sessions/{id}
//	POST   /v1/realms/{realm}/users/{id}/tokens    {"scope", "name"?, "expires_in"?, "applications"?} -> {"token", "secret"}
//	DELETE /v1/realms/{realm}/users/{id}/tokens    -> {"revoked"}
//	GET    /v1/tokens[?realm=R&user_id=ID&inactive=true]
//	GET    /v1/tokens/{id}
//	DELETE /v1/tokens/{id}
//	POST   /v1/realms/{realm}/invitations          {"name"?, "application"?, "expires_in"?, "max_uses"?} -> {"invitation", "token"}
//	GET    /v1/realms/{realm}/invitations[?application=A&created_by=APP&inactive=true]
//	GET    /v1/realms/{realm}/invitations/{id}
//	DELETE /v1/realms/{realm}/invitations/{id}     -> the revoked invitation
//	GET    /v1/applications
//	POST   /v1/applications/{app}/keys             {"name"?} -> {"key", "secret"}
//	GET    /v1/application-keys[?application=A&inactive=true]
//	GET    /v1/application-keys/{id}
//	DELETE /v1/application-keys/{id}
//	POST   /v1/backups                             {"keep"?} -> {"path", "manifest", "pruned"}
//	GET    /v1/backups                             -> {"directory", "backups"}
//
// Multi-factor administration is listed in mfa.go, SSH keys in keys.go.
//
// POST .../users accepts "kind": "service" to create a service account,
// which has no password and authenticates only with access tokens.
//
// Accounts are reported with their numbers of active sessions and access
// tokens. Disabling or deleting an account revokes all its sessions and
// access tokens; resetting its password revokes its sessions.
//
// Errors are {"error": {"code", "reason"?, "message"}} with a matching HTTP
// status. Passwords are accepted in request bodies only and are never logged
// or returned.
package admin

import (
	"errors"
	"log/slog"
	"net/http"

	"github.com/arturormk/loginproxy/internal/audit"
	"github.com/arturormk/loginproxy/internal/config"
	"github.com/arturormk/loginproxy/internal/jsonapi"

	"github.com/arturormk/loginproxy/internal/password"
	"github.com/arturormk/loginproxy/internal/realm"
	"github.com/arturormk/loginproxy/internal/session"
	"github.com/arturormk/loginproxy/internal/unixsock"
	"github.com/arturormk/loginproxy/internal/version"
)

// maxBody bounds request bodies; administrative requests are tiny.
const maxBody = jsonapi.MaxBody

// Server serves the administrative API.
type Server struct {
	realms   *realm.Manager
	sessions *session.Manager
	apps     map[string]*config.Application
	log      *slog.Logger
	aud      *audit.Logger
	backups  *backups
	mux      *http.ServeMux
}

// SetAudit sets the audit log that records every administrative change.
func (s *Server) SetAudit(a *audit.Logger) *Server {
	s.aud = a
	return s
}

// SetApplications tells the server which applications are configured, for
// invitations restricted to an application and for application keys.
func (s *Server) SetApplications(apps map[string]*config.Application) *Server {
	s.apps = apps
	return s
}

// NewServer returns the administrative API handler. sessions may be nil
// when no session scopes are configured.
func NewServer(realms *realm.Manager, sessions *session.Manager, logger *slog.Logger) *Server {
	if logger == nil {
		logger = slog.Default()
	}
	s := &Server{realms: realms, sessions: sessions, log: logger.With("component", "admin"), mux: http.NewServeMux()}
	s.mux.HandleFunc("GET /v1/status", s.status)
	s.mux.HandleFunc("GET /v1/realms", s.listRealms)
	s.mux.HandleFunc("GET /v1/realms/{realm}/users", s.withRealm(s.listUsers))
	s.mux.HandleFunc("POST /v1/realms/{realm}/users", s.withRealm(s.createUser))
	s.mux.HandleFunc("GET /v1/realms/{realm}/users/{id}", s.withRealm(s.getUser))
	s.mux.HandleFunc("PATCH /v1/realms/{realm}/users/{id}", s.withRealm(s.patchUser))
	s.mux.HandleFunc("PUT /v1/realms/{realm}/users/{id}/password", s.withRealm(s.setPassword))
	s.mux.HandleFunc("DELETE /v1/realms/{realm}/users/{id}", s.withRealm(s.deleteUser))
	s.mux.HandleFunc("DELETE /v1/realms/{realm}/users/{id}/sessions", s.withSessions(s.withRealm(s.revokeUserSessions)))
	s.mux.HandleFunc("GET /v1/sessions", s.withSessions(s.listSessions))
	s.mux.HandleFunc("GET /v1/sessions/{id}", s.withSessions(s.getSession))
	s.mux.HandleFunc("DELETE /v1/sessions/{id}", s.withSessions(s.revokeSession))
	s.mux.HandleFunc("POST /v1/realms/{realm}/users/{id}/tokens", s.withSessions(s.withRealm(s.createToken)))
	s.mux.HandleFunc("DELETE /v1/realms/{realm}/users/{id}/tokens", s.withSessions(s.withRealm(s.revokeUserTokens)))
	s.mux.HandleFunc("GET /v1/tokens", s.withSessions(s.listTokens))
	s.mux.HandleFunc("GET /v1/tokens/{id}", s.withSessions(s.getToken))
	s.mux.HandleFunc("DELETE /v1/tokens/{id}", s.withSessions(s.revokeToken))
	s.mux.HandleFunc("POST /v1/realms/{realm}/invitations", s.withRealm(s.createInvitation))
	s.mux.HandleFunc("GET /v1/realms/{realm}/invitations", s.withRealm(s.listInvitations))
	s.mux.HandleFunc("GET /v1/realms/{realm}/invitations/{id}", s.withRealm(s.getInvitation))
	s.mux.HandleFunc("DELETE /v1/realms/{realm}/invitations/{id}", s.withRealm(s.revokeInvitation))
	s.mux.HandleFunc("GET /v1/applications", s.listApplications)
	s.mux.HandleFunc("POST /v1/applications/{app}/keys", s.withSessions(s.createAppKey))
	s.mux.HandleFunc("GET /v1/application-keys", s.withSessions(s.listAppKeys))
	s.mux.HandleFunc("GET /v1/application-keys/{id}", s.withSessions(s.getAppKey))
	s.mux.HandleFunc("DELETE /v1/application-keys/{id}", s.withSessions(s.revokeAppKey))
	s.mux.HandleFunc("POST /v1/backups", s.withBackups(s.createBackup))
	s.mux.HandleFunc("GET /v1/backups", s.withBackups(s.listBackups))
	s.registerMFA()
	s.registerKeys()
	s.registerPasskeys()
	return s
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	s.mux.ServeHTTP(w, r)
}

// Wire types shared with the client.

// StatusInfo is returned by GET /v1/status.
type StatusInfo struct {
	Version string   `json:"version"`
	Realms  []string `json:"realms"`
}

// RealmInfo is one entry of GET /v1/realms.
type RealmInfo struct {
	Name        string `json:"name"`
	Users       int    `json:"users"`
	ActiveUsers int    `json:"active_users"`
}

// CreateUserRequest is the body of POST /v1/realms/{realm}/users.
type CreateUserRequest struct {
	Username string  `json:"username"`
	Password *string `json:"password,omitempty"`
	// Kind is "person" (default) or "service". Service accounts cannot
	// have a password.
	Kind string `json:"kind,omitempty"`
}

// PatchUserRequest is the body of PATCH /v1/realms/{realm}/users/{id}.
// Exactly one field must be set.
type PatchUserRequest struct {
	Username *string `json:"username,omitempty"`
	Status   *string `json:"status,omitempty"`
}

// PasswordRequest is the body of PUT .../password.
type PasswordRequest struct {
	Password string `json:"password"`
}

// ErrorBody is the error response envelope.
type ErrorBody = jsonapi.ErrorBody

type usersResponse struct {
	Users []User `json:"users"`
}

type realmsResponse struct {
	Realms []RealmInfo `json:"realms"`
}

func (s *Server) status(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, StatusInfo{Version: version.Version, Realms: s.realms.Names()})
}

func (s *Server) listRealms(w http.ResponseWriter, r *http.Request) {
	out := realmsResponse{Realms: []RealmInfo{}}
	for _, name := range s.realms.Names() {
		rl, _ := s.realms.Get(name)
		total, active, err := rl.Counts(r.Context())
		if err != nil {
			s.fail(w, r, err)
			return
		}
		out.Realms = append(out.Realms, RealmInfo{Name: name, Users: total, ActiveUsers: active})
	}
	writeJSON(w, http.StatusOK, out)
}

type realmHandler func(http.ResponseWriter, *http.Request, *realm.Realm)

func (s *Server) withRealm(h realmHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		rl, ok := s.realms.Get(r.PathValue("realm"))
		if !ok {
			writeError(w, http.StatusNotFound, "realm_not_found", "", "no such realm")
			return
		}
		h(w, r, rl)
	}
}

func (s *Server) listUsers(w http.ResponseWriter, r *http.Request, rl *realm.Realm) {
	if r.URL.Query().Has("username") {
		u, err := rl.UserByName(r.Context(), r.URL.Query().Get("username"))
		switch {
		case errors.Is(err, realm.ErrNotFound):
			writeJSON(w, http.StatusOK, usersResponse{Users: []User{}})
		case err != nil:
			s.fail(w, r, err)
		default:
			s.respondUsers(w, r, rl, u)
		}
		return
	}
	users, err := rl.Users(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.respondUsers(w, r, rl, users...)
}

func (s *Server) respondUsers(w http.ResponseWriter, r *http.Request, rl *realm.Realm, users ...realm.User) {
	out, err := s.decorate(r.Context(), rl, users...)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, usersResponse{Users: out})
}

func (s *Server) respondUser(w http.ResponseWriter, r *http.Request, rl *realm.Realm, status int, u realm.User) {
	out, err := s.decorate(r.Context(), rl, u)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, status, out[0])
}

func (s *Server) getUser(w http.ResponseWriter, r *http.Request, rl *realm.Realm) {
	u, err := rl.User(r.Context(), r.PathValue("id"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.respondUser(w, r, rl, http.StatusOK, u)
}

func (s *Server) createUser(w http.ResponseWriter, r *http.Request, rl *realm.Realm) {
	var req CreateUserRequest
	if !decode(w, r, &req) {
		return
	}
	var (
		u   realm.User
		err error
	)
	switch realm.Kind(req.Kind) {
	case "", realm.KindPerson:
		u, err = rl.CreateUser(r.Context(), req.Username, req.Password)
	case realm.KindService:
		if req.Password != nil {
			err = realm.ErrServiceAccount
			break
		}
		u, err = rl.CreateServiceAccount(r.Context(), req.Username)
	default:
		writeError(w, http.StatusUnprocessableEntity, "invalid_kind", "", `kind must be "person" or "service"`)
		return
	}
	s.audit(r, "user.create", rl, u.ID, err, "kind", u.Kind)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.respondUser(w, r, rl, http.StatusCreated, u)
}

func (s *Server) patchUser(w http.ResponseWriter, r *http.Request, rl *realm.Realm) {
	var req PatchUserRequest
	if !decode(w, r, &req) {
		return
	}
	id := r.PathValue("id")
	var (
		u   realm.User
		err error
		op  string
	)
	switch {
	case req.Username != nil && req.Status == nil:
		op = "user.rename"
		u, err = rl.Rename(r.Context(), id, *req.Username)
	case req.Status != nil && req.Username == nil:
		op = "user.status"
		var st realm.Status
		if st, err = realm.ParseStatus(*req.Status); err != nil {
			writeError(w, http.StatusUnprocessableEntity, "invalid_status", "", err.Error())
			return
		}
		u, err = rl.SetStatus(r.Context(), id, st)
	default:
		writeError(w, http.StatusBadRequest, "invalid_request", "", "set exactly one of username or status")
		return
	}
	var extra []any
	if err == nil && u.Status == realm.StatusDisabled {
		var n, t int
		n, t, err = s.revokeEverything(r.Context(), rl, id, session.ReasonUserDisabled)
		extra = []any{"sessions_revoked", n, "tokens_revoked", t}
	}
	s.audit(r, op, rl, id, err, extra...)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.respondUser(w, r, rl, http.StatusOK, u)
}

func (s *Server) setPassword(w http.ResponseWriter, r *http.Request, rl *realm.Realm) {
	var req PasswordRequest
	if !decode(w, r, &req) {
		return
	}
	id := r.PathValue("id")
	u, err := rl.SetPassword(r.Context(), id, req.Password)
	n := 0
	if err == nil {
		n, err = s.revokeUser(r.Context(), rl, id, session.ReasonPasswordReset)
	}
	s.audit(r, "user.password", rl, id, err, "sessions_revoked", n)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.respondUser(w, r, rl, http.StatusOK, u)
}

func (s *Server) deleteUser(w http.ResponseWriter, r *http.Request, rl *realm.Realm) {
	id := r.PathValue("id")
	err := rl.Delete(r.Context(), id)
	n, t := 0, 0
	if err == nil {
		n, t, err = s.revokeEverything(r.Context(), rl, id, session.ReasonUserDeleted)
	}
	s.audit(r, "user.delete", rl, id, err, "sessions_revoked", n, "tokens_revoked", t)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// audit logs an administrative mutation with the identity of the local
// process that requested it. Usernames and passwords are never logged.
func (s *Server) audit(r *http.Request, op string, rl *realm.Realm, userID string, err error, extra ...any) {
	attrs := []any{"realm", rl.Name()}
	if userID != "" {
		attrs = append(attrs, "user_id", userID)
	}
	s.auditOp(r, op, err, append(attrs, extra...)...)
}

// auditOp records an administrative mutation, which may not concern a
// realm, as the audit event "admin.<op>", with the identity of the local
// process that requested it.
func (s *Server) auditOp(r *http.Request, op string, err error, extra ...any) {
	attrs := extra
	if p, ok := unixsock.PeerFromContext(r.Context()); ok {
		attrs = append(attrs, "peer_uid", p.UID, "peer_pid", p.PID)
	}
	outcome := audit.Success
	if err != nil {
		code, _, _, status := classify(err)
		outcome = audit.Failure
		if status == http.StatusInternalServerError {
			outcome = audit.Error
		}
		attrs = append(attrs, "error_code", code)
	}
	s.aud.Log(r.Context(), "admin."+op, outcome, attrs...)
}

// errBackup stands for a failed backup in the audit log, whose details
// are in the operational log.
var errBackup = errors.New("backup failed")

// classify maps service errors onto API errors.
func classify(err error) (code, reason, message string, status int) {
	var ue *realm.UsernameError
	var pe *password.PolicyError
	var te *session.TokenError
	var ire *realm.InvitationRequestError
	var ke *realm.KeyError
	switch {
	case errors.Is(err, realm.ErrNotFound):
		return "user_not_found", "", "no such user", http.StatusNotFound
	case errors.Is(err, session.ErrNoSession):
		return "session_not_found", "", "no such session", http.StatusNotFound
	case errors.Is(err, session.ErrNoToken):
		return "token_not_found", "", "no such access token", http.StatusNotFound
	case errors.Is(err, realm.ErrServiceAccount):
		return "service_account", "", "service accounts have no password or second factor", http.StatusUnprocessableEntity
	case errors.Is(err, realm.ErrKeyNotFound):
		return "key_not_found", "", "no such SSH key", http.StatusNotFound
	case errors.Is(err, realm.ErrPasskeyNotFound):
		return "passkey_not_found", "", "no such passkey", http.StatusNotFound
	case errors.Is(err, realm.ErrKeyTaken):
		return "key_taken", "", "the key is already registered in this realm", http.StatusConflict
	case errors.Is(err, realm.ErrPersonKey):
		return "not_service_account", "", "only service accounts may have SSH keys", http.StatusUnprocessableEntity
	case errors.As(err, &ke):
		return "invalid_key", ke.Reason, ke.Message, http.StatusUnprocessableEntity
	case errors.Is(err, realm.ErrMFAUnavailable):
		return "mfa_not_enabled", "", "the realm does not use TOTP", http.StatusConflict
	case errors.As(err, &te):
		return "invalid_token_request", te.Reason, te.Message, http.StatusUnprocessableEntity
	case errors.Is(err, realm.ErrInvitationNotFound):
		return "invitation_not_found", "", "no such invitation", http.StatusNotFound
	case errors.As(err, &ire):
		return "invalid_invitation_request", ire.Reason, ire.Message, http.StatusUnprocessableEntity
	case errors.Is(err, session.ErrNoAppKey):
		return "application_key_not_found", "", "no such application key", http.StatusNotFound
	case errors.Is(err, realm.ErrUsernameTaken):
		return "username_taken", "", "username already in use", http.StatusConflict
	case errors.As(err, &ue):
		return "invalid_username", ue.Reason, ue.Message, http.StatusUnprocessableEntity
	case errors.As(err, &pe):
		return "password_policy", pe.Reason, pe.Message, http.StatusUnprocessableEntity
	}
	return "internal", "", "internal error", http.StatusInternalServerError
}

func (s *Server) fail(w http.ResponseWriter, r *http.Request, err error) {
	code, reason, message, status := classify(err)
	if status == http.StatusInternalServerError {
		s.log.Error("admin request failed", "method", r.Method, "path", r.URL.Path, "err", err)
	}
	writeError(w, status, code, reason, message)
}

func decode(w http.ResponseWriter, r *http.Request, v any) bool { return jsonapi.Decode(w, r, v) }

func writeJSON(w http.ResponseWriter, status int, v any) { jsonapi.WriteJSON(w, status, v) }

func writeError(w http.ResponseWriter, status int, code, reason, message string) {
	jsonapi.WriteError(w, status, code, reason, message)
}
