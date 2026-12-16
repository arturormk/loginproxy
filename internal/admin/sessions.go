package admin

import (
	"context"
	"net/http"
	"net/url"

	"loginproxy/internal/ids"
	"loginproxy/internal/realm"
	"loginproxy/internal/session"
	"loginproxy/internal/unixsock"
)

// User is an account as the API reports it.
type User struct {
	realm.User
	ActiveSessions int `json:"active_sessions"`
	ActiveTokens   int `json:"active_tokens"`
}

type sessionsResponse struct {
	Sessions []session.Session `json:"sessions"`
}

// RevokeResult reports how many sessions an operation revoked.
type RevokeResult struct {
	Revoked int `json:"revoked"`
}

// withSessions wraps handlers that need the session store.
func (s *Server) withSessions(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.sessions == nil {
			writeError(w, http.StatusNotFound, "sessions_not_configured", "", "no session scopes are configured")
			return
		}
		h(w, r)
	}
}

// decorate adds active session counts to accounts.
func (s *Server) decorate(ctx context.Context, rl *realm.Realm, users ...realm.User) ([]User, error) {
	out := make([]User, len(users))
	var counts, tokens map[string]int
	if s.sessions != nil && len(users) > 0 {
		var err error
		if counts, err = s.sessions.ActiveCounts(ctx, rl.Name()); err != nil {
			return nil, err
		}
		if tokens, err = s.sessions.ActiveTokenCounts(ctx, rl.Name()); err != nil {
			return nil, err
		}
	}
	for i, u := range users {
		out[i] = User{User: u, ActiveSessions: counts[u.ID], ActiveTokens: tokens[u.ID]}
	}
	return out, nil
}

// revokeUser ends every session of an account after an administrative
// change that must take effect immediately.
func (s *Server) revokeUser(ctx context.Context, rl *realm.Realm, id, reason string) (int, error) {
	if s.sessions == nil {
		return 0, nil
	}
	return s.sessions.RevokeUser(ctx, rl.Name(), id, "", reason)
}

// revokeEverything ends every session and access token of an account, for
// administrative changes that must lock it out completely.
func (s *Server) revokeEverything(ctx context.Context, rl *realm.Realm, id, reason string) (sessions, tokens int, err error) {
	if s.sessions == nil {
		return 0, 0, nil
	}
	if sessions, err = s.sessions.RevokeUser(ctx, rl.Name(), id, "", reason); err != nil {
		return 0, 0, err
	}
	tokens, err = s.sessions.RevokeUserTokens(ctx, rl.Name(), id, reason)
	return sessions, tokens, err
}

// GET /v1/sessions?realm=R&user_id=ID&inactive=true
func (s *Server) listSessions(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f := session.Filter{Realm: q.Get("realm"), UserID: q.Get("user_id"), Inactive: q.Get("inactive") == "true"}
	if f.Realm != "" {
		if _, ok := s.realms.Get(f.Realm); !ok {
			writeError(w, http.StatusNotFound, "realm_not_found", "", "no such realm")
			return
		}
	}
	list, err := s.sessions.List(r.Context(), f)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, sessionsResponse{Sessions: list})
}

func sessionID(w http.ResponseWriter, r *http.Request) (string, bool) {
	id := r.PathValue("id")
	if _, err := ids.ParseUUID(id); err != nil {
		writeError(w, http.StatusNotFound, "session_not_found", "", "no such session")
		return "", false
	}
	return id, true
}

// GET /v1/sessions/{id}
func (s *Server) getSession(w http.ResponseWriter, r *http.Request) {
	id, ok := sessionID(w, r)
	if !ok {
		return
	}
	sess, err := s.sessions.Get(r.Context(), id)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, sess)
}

// DELETE /v1/sessions/{id}
func (s *Server) revokeSession(w http.ResponseWriter, r *http.Request) {
	id, ok := sessionID(w, r)
	if !ok {
		return
	}
	err := s.sessions.Revoke(r.Context(), id, session.ReasonAdmin)
	s.auditSession(r, id, err)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// DELETE /v1/realms/{realm}/users/{id}/sessions
func (s *Server) revokeUserSessions(w http.ResponseWriter, r *http.Request, rl *realm.Realm) {
	id := r.PathValue("id")
	if _, err := rl.User(r.Context(), id); err != nil {
		s.fail(w, r, err)
		return
	}
	n, err := s.revokeUser(r.Context(), rl, id, session.ReasonAdmin)
	s.audit(r, "user.sessions.revoke", rl, id, err, "sessions_revoked", n)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, RevokeResult{Revoked: n})
}

func (s *Server) auditSession(r *http.Request, id string, err error) {
	attrs := []any{"op", "session.revoke", "session_id", id}
	if p, ok := unixsock.PeerFromContext(r.Context()); ok {
		attrs = append(attrs, "peer_uid", p.UID, "peer_pid", p.PID)
	}
	if err != nil {
		s.log.Warn("admin operation", append(attrs, "result", "failed", "error_code", errorCode(err))...)
		return
	}
	s.log.Info("admin operation", append(attrs, "result", "ok")...)
}

// Sessions lists sessions; empty filter fields match everything.
func (c *Client) Sessions(ctx context.Context, realmName, userID string, inactive bool) ([]session.Session, error) {
	q := url.Values{}
	if realmName != "" {
		q.Set("realm", realmName)
	}
	if userID != "" {
		q.Set("user_id", userID)
	}
	if inactive {
		q.Set("inactive", "true")
	}
	path := "/v1/sessions"
	if len(q) > 0 {
		path += "?" + q.Encode()
	}
	var r sessionsResponse
	err := c.do(ctx, http.MethodGet, path, nil, &r)
	return r.Sessions, err
}

// Session returns one session.
func (c *Client) Session(ctx context.Context, id string) (session.Session, error) {
	var s session.Session
	err := c.do(ctx, http.MethodGet, "/v1/sessions/"+url.PathEscape(id), nil, &s)
	return s, err
}

// RevokeSession ends one session.
func (c *Client) RevokeSession(ctx context.Context, id string) error {
	return c.do(ctx, http.MethodDelete, "/v1/sessions/"+url.PathEscape(id), nil, nil)
}

// RevokeUserSessions ends every session of an account.
func (c *Client) RevokeUserSessions(ctx context.Context, realmName, id string) (int, error) {
	var res RevokeResult
	err := c.do(ctx, http.MethodDelete, userPath(realmName, id)+"/sessions", nil, &res)
	return res.Revoked, err
}
