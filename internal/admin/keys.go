package admin

import (
	"context"
	"net/http"
	"net/url"

	"github.com/arturormk/loginproxy/internal/realm"
	"github.com/arturormk/loginproxy/internal/session"
)

// SSH keys of service accounts (ADR 0021):
//
//	POST   /v1/realms/{realm}/users/{id}/keys        {"public_key", "name"?} -> key
//	GET    /v1/realms/{realm}/users/{id}/keys        -> {"keys"}
//	DELETE /v1/realms/{realm}/users/{id}/keys/{key}  -> {"key", "tokens_revoked"}
//
// {key} is a key ID or a SHA256: fingerprint.

// AddKeyRequest is the body of POST .../keys.
type AddKeyRequest struct {
	// PublicKey is one line in authorized_keys format.
	PublicKey string `json:"public_key"`
	// Name defaults to the public key's comment.
	Name string `json:"name,omitempty"`
}

// RemovedKey is the answer to DELETE .../keys/{key}.
type RemovedKey struct {
	Key           realm.SSHKey `json:"key"`
	TokensRevoked int          `json:"tokens_revoked"`
}

type keysResponse struct {
	Keys []realm.SSHKey `json:"keys"`
}

func (s *Server) registerKeys() {
	s.mux.HandleFunc("POST /v1/realms/{realm}/users/{id}/keys", s.withRealm(s.addKey))
	s.mux.HandleFunc("GET /v1/realms/{realm}/users/{id}/keys", s.withRealm(s.listKeys))
	s.mux.HandleFunc("DELETE /v1/realms/{realm}/users/{id}/keys/{key...}", s.withRealm(s.removeKey))
}

func (s *Server) addKey(w http.ResponseWriter, r *http.Request, rl *realm.Realm) {
	var req AddKeyRequest
	if !decode(w, r, &req) {
		return
	}
	id := r.PathValue("id")
	k, err := rl.AddKey(r.Context(), id, req.PublicKey, req.Name)
	s.audit(r, "key.add", rl, id, err, "key_id", k.ID, "fingerprint", k.Fingerprint)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, k)
}

func (s *Server) listKeys(w http.ResponseWriter, r *http.Request, rl *realm.Realm) {
	keys, err := rl.Keys(r.Context(), r.PathValue("id"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, keysResponse{Keys: keys})
}

func (s *Server) removeKey(w http.ResponseWriter, r *http.Request, rl *realm.Realm) {
	id := r.PathValue("id")
	if _, err := rl.User(r.Context(), id); err != nil {
		s.fail(w, r, err)
		return
	}
	k, err := rl.RemoveKey(r.Context(), id, r.PathValue("key"))
	n := 0
	if err == nil && s.sessions != nil {
		// Should this fail, the tokens still stop working at their next
		// use, when LoginProxy finds the key gone.
		n, err = s.sessions.RevokeKeyTokens(r.Context(), rl.Name(), k.ID, session.ReasonKeyRemoved)
	}
	s.audit(r, "key.remove", rl, id, err, "key_id", k.ID, "fingerprint", k.Fingerprint, "tokens_revoked", n)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, RemovedKey{Key: k, TokensRevoked: n})
}

// AddKey registers an SSH public key for a service account.
func (c *Client) AddKey(ctx context.Context, realmName, userID string, req AddKeyRequest) (realm.SSHKey, error) {
	var k realm.SSHKey
	err := c.do(ctx, http.MethodPost, userPath(realmName, userID)+"/keys", req, &k)
	return k, err
}

// Keys lists the SSH keys of an account.
func (c *Client) Keys(ctx context.Context, realmName, userID string) ([]realm.SSHKey, error) {
	var r keysResponse
	err := c.do(ctx, http.MethodGet, userPath(realmName, userID)+"/keys", nil, &r)
	return r.Keys, err
}

// RemoveKey deletes an SSH key, named by ID or fingerprint, and revokes
// the access tokens obtained with it.
func (c *Client) RemoveKey(ctx context.Context, realmName, userID, ref string) (RemovedKey, error) {
	var out RemovedKey
	err := c.do(ctx, http.MethodDelete, userPath(realmName, userID)+"/keys/"+url.PathEscape(ref), nil, &out)
	return out, err
}
