package admin

import (
	"context"
	"net/http"
	"net/url"
	"time"

	"loginproxy/internal/config"
	"loginproxy/internal/ids"
	"loginproxy/internal/realm"
	"loginproxy/internal/session"
	"loginproxy/internal/unixsock"
)

// DefaultTokenLifetime applies when a token request names no lifetime.
const DefaultTokenLifetime = 90 * 24 * time.Hour

// CreateTokenRequest is the body of POST .../users/{id}/tokens.
type CreateTokenRequest struct {
	Scope string `json:"scope"`
	Name  string `json:"name,omitempty"`
	// ExpiresIn is a duration such as "30d" or "12h", or "never". Empty
	// means DefaultTokenLifetime.
	ExpiresIn    string   `json:"expires_in,omitempty"`
	Applications []string `json:"applications,omitempty"`
}

// CreatedToken is returned once, when a token is issued. Secret is the
// bearer credential; it cannot be retrieved again.
type CreatedToken struct {
	Token  session.AccessToken `json:"token"`
	Secret string              `json:"secret"`
}

type tokensResponse struct {
	Tokens []session.AccessToken `json:"tokens"`
}

func parseLifetime(s string) (time.Duration, bool) {
	switch s {
	case "":
		return DefaultTokenLifetime, true
	case "never":
		return 0, true
	}
	d, err := config.ParseDuration(s)
	if err != nil || d.D() == 0 {
		return 0, false
	}
	return d.D(), true
}

// POST /v1/realms/{realm}/users/{id}/tokens
func (s *Server) createToken(w http.ResponseWriter, r *http.Request, rl *realm.Realm) {
	var req CreateTokenRequest
	if !decode(w, r, &req) {
		return
	}
	id := r.PathValue("id")
	u, err := rl.User(r.Context(), id)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if u.Status != realm.StatusActive {
		writeError(w, http.StatusConflict, "user_disabled", "", "cannot issue a token to a disabled account")
		return
	}
	if pol, ok := s.sessions.Policy(req.Scope); ok && pol.Realm != rl.Name() {
		writeError(w, http.StatusUnprocessableEntity, "invalid_token_request", "realm_mismatch",
			"session scope "+req.Scope+" belongs to realm "+pol.Realm)
		return
	}
	lifetime, ok := parseLifetime(req.ExpiresIn)
	if !ok {
		writeError(w, http.StatusUnprocessableEntity, "invalid_token_request", "invalid_expiry",
			`expires_in must be a duration such as "30d" or "12h", or "never"`)
		return
	}
	tok, secret, err := s.sessions.CreateToken(r.Context(), session.TokenRequest{
		Scope: req.Scope, UserID: u.ID, Name: req.Name, Lifetime: lifetime, Applications: req.Applications,
	})
	tokenID := tok.ID
	s.audit(r, "token.create", rl, id, err, "token_id", tokenID, "scope", req.Scope, "never_expires", lifetime == 0)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusCreated, CreatedToken{Token: tok, Secret: secret})
}

// DELETE /v1/realms/{realm}/users/{id}/tokens
func (s *Server) revokeUserTokens(w http.ResponseWriter, r *http.Request, rl *realm.Realm) {
	id := r.PathValue("id")
	if _, err := rl.User(r.Context(), id); err != nil {
		s.fail(w, r, err)
		return
	}
	n, err := s.sessions.RevokeUserTokens(r.Context(), rl.Name(), id, session.ReasonAdmin)
	s.audit(r, "user.tokens.revoke", rl, id, err, "tokens_revoked", n)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, RevokeResult{Revoked: n})
}

// GET /v1/tokens?realm=R&user_id=ID&inactive=true
func (s *Server) listTokens(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f := session.Filter{Realm: q.Get("realm"), UserID: q.Get("user_id"), Inactive: q.Get("inactive") == "true"}
	if f.Realm != "" {
		if _, ok := s.realms.Get(f.Realm); !ok {
			writeError(w, http.StatusNotFound, "realm_not_found", "", "no such realm")
			return
		}
	}
	list, err := s.sessions.Tokens(r.Context(), f)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, tokensResponse{Tokens: list})
}

func tokenID(w http.ResponseWriter, r *http.Request) (string, bool) {
	id := r.PathValue("id")
	if _, err := ids.ParseUUID(id); err != nil {
		writeError(w, http.StatusNotFound, "token_not_found", "", "no such access token")
		return "", false
	}
	return id, true
}

// GET /v1/tokens/{id}
func (s *Server) getToken(w http.ResponseWriter, r *http.Request) {
	id, ok := tokenID(w, r)
	if !ok {
		return
	}
	t, err := s.sessions.Token(r.Context(), id)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, t)
}

// DELETE /v1/tokens/{id}
func (s *Server) revokeToken(w http.ResponseWriter, r *http.Request) {
	id, ok := tokenID(w, r)
	if !ok {
		return
	}
	err := s.sessions.RevokeToken(r.Context(), id, session.ReasonAdmin)
	attrs := []any{"op", "token.revoke", "token_id", id}
	if p, ok := unixsock.PeerFromContext(r.Context()); ok {
		attrs = append(attrs, "peer_uid", p.UID, "peer_pid", p.PID)
	}
	if err != nil {
		s.log.Warn("admin operation", append(attrs, "result", "failed", "error_code", errorCode(err))...)
		s.fail(w, r, err)
		return
	}
	s.log.Info("admin operation", append(attrs, "result", "ok")...)
	w.WriteHeader(http.StatusNoContent)
}

// CreateToken issues an access token for an account.
func (c *Client) CreateToken(ctx context.Context, realmName, userID string, req CreateTokenRequest) (CreatedToken, error) {
	var out CreatedToken
	err := c.do(ctx, http.MethodPost, userPath(realmName, userID)+"/tokens", req, &out)
	return out, err
}

// Tokens lists access tokens; empty filter fields match everything.
func (c *Client) Tokens(ctx context.Context, realmName, userID string, inactive bool) ([]session.AccessToken, error) {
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
	path := "/v1/tokens"
	if len(q) > 0 {
		path += "?" + q.Encode()
	}
	var r tokensResponse
	err := c.do(ctx, http.MethodGet, path, nil, &r)
	return r.Tokens, err
}

// Token returns one access token.
func (c *Client) Token(ctx context.Context, id string) (session.AccessToken, error) {
	var t session.AccessToken
	err := c.do(ctx, http.MethodGet, "/v1/tokens/"+url.PathEscape(id), nil, &t)
	return t, err
}

// RevokeToken ends one access token.
func (c *Client) RevokeToken(ctx context.Context, id string) error {
	return c.do(ctx, http.MethodDelete, "/v1/tokens/"+url.PathEscape(id), nil, nil)
}

// RevokeUserTokens ends every access token of an account.
func (c *Client) RevokeUserTokens(ctx context.Context, realmName, id string) (int, error) {
	var res RevokeResult
	err := c.do(ctx, http.MethodDelete, userPath(realmName, id)+"/tokens", nil, &res)
	return res.Revoked, err
}

// CreateServiceAccount creates a service account.
func (c *Client) CreateServiceAccount(ctx context.Context, realmName, username string) (User, error) {
	var u User
	err := c.do(ctx, http.MethodPost, usersPath(realmName), CreateUserRequest{Username: username, Kind: string(realm.KindService)}, &u)
	return u, err
}
