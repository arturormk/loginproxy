package appapi

import (
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/arturormk/loginproxy/internal/jsonapi"
	"github.com/arturormk/loginproxy/internal/session"
)

// SessionStatus is returned by GET /v1/sessions/{id}. It describes a
// session of the caller's own session scope, live or ended.
type SessionStatus struct {
	ID                string     `json:"id"`
	UserID            string     `json:"user_id"`
	Active            bool       `json:"active"`
	Remember          bool       `json:"remember"`
	CreatedAt         time.Time  `json:"created_at"`
	LastSeenAt        time.Time  `json:"last_seen_at"`
	ExpiresAt         time.Time  `json:"expires_at"`
	AbsoluteExpiresAt time.Time  `json:"absolute_expires_at"`
	RevokedAt         *time.Time `json:"revoked_at,omitempty"`
	RevokeReason      string     `json:"revoke_reason,omitempty"`
}

// Variables is the body of variable responses.
type Variables struct {
	Variables session.Vars `json:"variables"`
	Version   int64        `json:"version"`
}

// PatchVariablesRequest is the body of PATCH /v1/sessions/{id}/variables.
type PatchVariablesRequest struct {
	Patch     json.RawMessage `json:"patch"`
	IfVersion *int64          `json:"if_version,omitempty"`
}

func sessionNotFound(w http.ResponseWriter) {
	jsonapi.WriteError(w, http.StatusNotFound, "session_not_found", "", "no such session")
}

// session returns a session of the caller's scope. Sessions of other
// scopes are reported as not found, so their existence is not revealed.
func (s *Server) session(w http.ResponseWriter, r *http.Request, c *caller, live bool) (session.Session, bool) {
	ss, err := s.sessions.Get(r.Context(), r.PathValue("id"))
	if err == nil && (ss.Scope != c.cfg.SessionScope || (live && !ss.Active)) {
		err = session.ErrNoSession
	}
	switch {
	case errors.Is(err, session.ErrNoSession):
		sessionNotFound(w)
		return session.Session{}, false
	case err != nil:
		s.fail(w, err)
		return session.Session{}, false
	}
	return ss, true
}

func (s *Server) sessionStatus(w http.ResponseWriter, r *http.Request, c *caller) {
	ss, ok := s.session(w, r, c, false)
	if !ok {
		return
	}
	jsonapi.WriteJSON(w, http.StatusOK, SessionStatus{
		ID: ss.ID, UserID: ss.UserID, Active: ss.Active, Remember: ss.Remember,
		CreatedAt: ss.CreatedAt, LastSeenAt: ss.LastSeenAt, ExpiresAt: ss.ExpiresAt, AbsoluteExpiresAt: ss.AbsoluteExpiresAt,
		RevokedAt: ss.RevokedAt, RevokeReason: ss.RevokeReason,
	})
}

func (s *Server) getVariables(w http.ResponseWriter, r *http.Request, c *caller) {
	ss, ok := s.session(w, r, c, true)
	if !ok {
		return
	}
	v, ver, err := s.sessions.Variables(r.Context(), ss.ID, c.name)
	if err != nil {
		s.fail(w, err)
		return
	}
	jsonapi.WriteJSON(w, http.StatusOK, Variables{Variables: v, Version: ver})
}

func invalidVars(w http.ResponseWriter, reason, msg string) {
	jsonapi.WriteError(w, http.StatusUnprocessableEntity, "invalid_session_variables", reason, msg)
}

func (s *Server) patchVariables(w http.ResponseWriter, r *http.Request, c *caller) {
	var req PatchVariablesRequest
	if !jsonapi.Decode(w, r, &req) {
		return
	}
	if len(req.Patch) == 0 {
		invalidVars(w, "malformed", "patch is required")
		return
	}
	limit := c.cfg.SessionVariables.MaxBytes
	patch, err := session.ParsePatch(req.Patch, limit)
	var ve *session.VarsError
	if errors.As(err, &ve) {
		invalidVars(w, ve.Reason, ve.Message)
		return
	}
	id := r.PathValue("id")
	v, ver, err := s.sessions.PatchVariables(r.Context(), session.PatchRequest{
		Scope: c.cfg.SessionScope, SessionID: id, App: c.name, Patch: patch, IfVersion: req.IfVersion, MaxBytes: limit,
	})
	if err == nil || !errors.Is(err, session.ErrNoSession) {
		s.audit(r, c, "session.variables.patch", err, "session_id", id, "keys", patch.Keys())
	}
	switch {
	case err == nil:
		jsonapi.WriteJSON(w, http.StatusOK, Variables{Variables: v, Version: ver})
	case errors.Is(err, session.ErrNoSession):
		sessionNotFound(w)
	case errors.Is(err, session.ErrVersionConflict):
		jsonapi.WriteError(w, http.StatusConflict, "version_conflict", "", "the session variables changed since if_version")
	case errors.As(err, &ve):
		invalidVars(w, ve.Reason, ve.Message)
	default:
		s.fail(w, err)
	}
}
