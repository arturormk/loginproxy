package admin

import (
	"context"
	"net/http"
	"net/url"

	"github.com/arturormk/loginproxy/internal/realm"
	"github.com/arturormk/loginproxy/internal/session"
)

// Passkeys (ADR 0022):
//
//	GET    /v1/realms/{realm}/users/{id}/passkeys       -> {"passkeys"}
//	DELETE /v1/realms/{realm}/users/{id}/passkeys/{pk}  -> {"passkey", "sessions_revoked"}
//
// Removing a passkey ends the account's sessions and logins in progress:
// it is what an administrator does when a device is lost. Unlike removal
// by the user, it may remove the last factor; the user then enrolls again
// at the next login, or with an enrollment invitation.

// RemovedPasskey is the answer to DELETE .../passkeys/{pk}.
type RemovedPasskey struct {
	Passkey         realm.Passkey `json:"passkey"`
	SessionsRevoked int           `json:"sessions_revoked"`
}

type passkeysResponse struct {
	Passkeys []realm.Passkey `json:"passkeys"`
}

func (s *Server) registerPasskeys() {
	s.mux.HandleFunc("GET /v1/realms/{realm}/users/{id}/passkeys", s.withRealm(s.listPasskeys))
	s.mux.HandleFunc("DELETE /v1/realms/{realm}/users/{id}/passkeys/{pk}", s.withRealm(s.removePasskey))
}

func (s *Server) listPasskeys(w http.ResponseWriter, r *http.Request, rl *realm.Realm) {
	list, err := rl.Passkeys(r.Context(), r.PathValue("id"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, passkeysResponse{Passkeys: list})
}

func (s *Server) removePasskey(w http.ResponseWriter, r *http.Request, rl *realm.Realm) {
	id := r.PathValue("id")
	if _, err := rl.User(r.Context(), id); err != nil {
		s.fail(w, r, err)
		return
	}
	pk, err := rl.RemovePasskey(r.Context(), id, r.PathValue("pk"), false)
	n := 0
	if err == nil {
		n, err = s.revokeUser(r.Context(), rl, id, session.ReasonPasskeyRemoved)
	}
	s.audit(r, "user.passkey.remove", rl, id, err, "passkey_id", pk.ID, "sessions_revoked", n)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, RemovedPasskey{Passkey: pk, SessionsRevoked: n})
}

// Passkeys lists the passkeys of an account.
func (c *Client) Passkeys(ctx context.Context, realmName, userID string) ([]realm.Passkey, error) {
	var r passkeysResponse
	err := c.do(ctx, http.MethodGet, userPath(realmName, userID)+"/passkeys", nil, &r)
	return r.Passkeys, err
}

// RemovePasskey deletes a passkey and ends the account's sessions.
func (c *Client) RemovePasskey(ctx context.Context, realmName, userID, passkeyID string) (RemovedPasskey, error) {
	var out RemovedPasskey
	err := c.do(ctx, http.MethodDelete, userPath(realmName, userID)+"/passkeys/"+url.PathEscape(passkeyID), nil, &out)
	return out, err
}
