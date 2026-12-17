package admin

import (
	"context"
	"net/http"
	"net/url"
	"slices"
	"time"

	"github.com/arturormk/loginproxy/internal/config"
	"github.com/arturormk/loginproxy/internal/realm"
	"github.com/arturormk/loginproxy/internal/session"
)

// Invitation defaults (BLUEPRINT §22).
const (
	DefaultInvitationLifetime = 7 * 24 * time.Hour
	DefaultInvitationUses     = 1
)

// CreateInvitationRequest is the body of POST /v1/realms/{realm}/invitations.
type CreateInvitationRequest struct {
	Name string `json:"name,omitempty"`
	// Application restricts the invitation to that application's
	// registration endpoint.
	Application string `json:"application,omitempty"`
	// ExpiresIn is a duration such as "7d" or "12h". Empty means
	// DefaultInvitationLifetime.
	ExpiresIn string `json:"expires_in,omitempty"`
	// MaxUses is the number of registrations allowed; 0 means
	// DefaultInvitationUses.
	MaxUses int `json:"max_uses,omitempty"`
}

// CreatedInvitation is returned once, when an invitation is created. Token
// is the credential to hand to the invitee; it cannot be retrieved again.
type CreatedInvitation struct {
	Invitation realm.Invitation `json:"invitation"`
	Token      string           `json:"token"`
}

type invitationsResponse struct {
	Invitations []realm.Invitation `json:"invitations"`
}

// ApplicationInfo describes a configured application.
type ApplicationInfo struct {
	Name           string   `json:"name"`
	Realm          string   `json:"realm,omitempty"`
	SessionScope   string   `json:"session_scope,omitempty"`
	Authentication string   `json:"authentication"`
	Registration   bool     `json:"registration"`
	AccessTokens   bool     `json:"access_tokens"`
	Capabilities   []string `json:"capabilities"`
	// SessionVariables is the namespace limit in bytes; 0: disabled.
	SessionVariables int `json:"session_variables"`
}

// CreateAppKeyRequest is the body of POST /v1/applications/{app}/keys.
type CreateAppKeyRequest struct {
	Name string `json:"name,omitempty"`
}

// CreatedAppKey is returned once, when an application key is issued.
type CreatedAppKey struct {
	Key    session.AppKey `json:"key"`
	Secret string         `json:"secret"`
}

type appKeysResponse struct {
	Keys []session.AppKey `json:"keys"`
}

type applicationsResponse struct {
	Applications []ApplicationInfo `json:"applications"`
}

// ParseInvitationLifetime parses an invitation's expires_in, applying the
// default for "".
func ParseInvitationLifetime(s string, def time.Duration) (time.Duration, bool) {
	if s == "" {
		return def, true
	}
	d, err := config.ParseDuration(s)
	if err != nil || d.D() <= 0 {
		return 0, false
	}
	return d.D(), true
}

// registrationApps returns the applications of a realm that have a
// registration endpoint.
func (s *Server) registrationApps(realmName string) []string {
	var out []string
	for name, a := range s.apps {
		if a.RealmName == realmName && a.Endpoints.Register != "" {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return out
}

// POST /v1/realms/{realm}/invitations
func (s *Server) createInvitation(w http.ResponseWriter, r *http.Request, rl *realm.Realm) {
	var req CreateInvitationRequest
	if !decode(w, r, &req) {
		return
	}
	apps := s.registrationApps(rl.Name())
	switch {
	case len(apps) == 0:
		writeError(w, http.StatusConflict, "registration_disabled", "",
			"no application of realm "+rl.Name()+" has a registration endpoint")
		return
	case req.Application != "" && !slices.Contains(apps, req.Application):
		writeError(w, http.StatusUnprocessableEntity, "invalid_invitation_request", "unknown_application",
			"application "+req.Application+" has no registration endpoint in realm "+rl.Name())
		return
	}
	lifetime, ok := ParseInvitationLifetime(req.ExpiresIn, DefaultInvitationLifetime)
	if !ok {
		writeError(w, http.StatusUnprocessableEntity, "invalid_invitation_request", "invalid_expiry",
			`expires_in must be a duration such as "7d" or "12h"`)
		return
	}
	if req.MaxUses == 0 {
		req.MaxUses = DefaultInvitationUses
	}
	inv, token, err := rl.CreateInvitation(r.Context(), realm.InvitationRequest{
		Name: req.Name, Application: req.Application, Lifetime: lifetime, MaxUses: req.MaxUses,
	})
	s.audit(r, "invitation.create", rl, "", err, "invitation_id", inv.ID, "application", req.Application,
		"max_uses", req.MaxUses, "expires_in", lifetime)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, CreatedInvitation{Invitation: inv, Token: token})
}

// GET /v1/realms/{realm}/invitations?application=A&created_by=APP&inactive=true
func (s *Server) listInvitations(w http.ResponseWriter, r *http.Request, rl *realm.Realm) {
	q := r.URL.Query()
	list, err := rl.Invitations(r.Context(), realm.InvitationFilter{
		Application: q.Get("application"), CreatedByApplication: q.Get("created_by"), Inactive: q.Get("inactive") == "true",
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, invitationsResponse{Invitations: list})
}

// GET /v1/realms/{realm}/invitations/{id}
func (s *Server) getInvitation(w http.ResponseWriter, r *http.Request, rl *realm.Realm) {
	inv, err := rl.Invitation(r.Context(), r.PathValue("id"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, inv)
}

// DELETE /v1/realms/{realm}/invitations/{id}
func (s *Server) revokeInvitation(w http.ResponseWriter, r *http.Request, rl *realm.Realm) {
	id := r.PathValue("id")
	inv, err := rl.RevokeInvitation(r.Context(), id, session.ReasonAdmin)
	s.audit(r, "invitation.revoke", rl, "", err, "invitation_id", id)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, inv)
}

// GET /v1/applications
func (s *Server) listApplications(w http.ResponseWriter, r *http.Request) {
	out := applicationsResponse{Applications: []ApplicationInfo{}}
	names := make([]string, 0, len(s.apps))
	for n := range s.apps {
		names = append(names, n)
	}
	slices.Sort(names)
	for _, n := range names {
		a := s.apps[n]
		caps := a.Capabilities
		if caps == nil {
			caps = []string{}
		}
		out.Applications = append(out.Applications, ApplicationInfo{
			Name: n, Realm: a.RealmName, SessionScope: a.SessionScope, Authentication: a.Authentication,
			Registration: a.Endpoints.Register != "", AccessTokens: a.AccessTokens, Capabilities: caps,
			SessionVariables: a.SessionVariables.MaxBytes,
		})
	}
	writeJSON(w, http.StatusOK, out)
}

// POST /v1/applications/{app}/keys
func (s *Server) createAppKey(w http.ResponseWriter, r *http.Request) {
	var req CreateAppKeyRequest
	if !decode(w, r, &req) {
		return
	}
	name := r.PathValue("app")
	a, ok := s.apps[name]
	if !ok {
		writeError(w, http.StatusNotFound, "application_not_found", "", "no such application")
		return
	}
	if len(a.Capabilities) == 0 {
		writeError(w, http.StatusConflict, "no_capabilities", "",
			"application "+name+" has no capabilities, so a key would be useless")
		return
	}
	k, secret, err := s.sessions.CreateAppKey(r.Context(), name, req.Name)
	s.auditOp(r, "application_key.create", err, "application", name, "key_id", k.ID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, CreatedAppKey{Key: k, Secret: secret})
}

// GET /v1/application-keys?application=A&inactive=true
func (s *Server) listAppKeys(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	list, err := s.sessions.AppKeys(r.Context(), q.Get("application"), q.Get("inactive") == "true")
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, appKeysResponse{Keys: list})
}

// GET /v1/application-keys/{id}
func (s *Server) getAppKey(w http.ResponseWriter, r *http.Request) {
	k, err := s.sessions.AppKey(r.Context(), r.PathValue("id"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, k)
}

// DELETE /v1/application-keys/{id}
func (s *Server) revokeAppKey(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	err := s.sessions.RevokeAppKey(r.Context(), id, session.ReasonAdmin)
	s.auditOp(r, "application_key.revoke", err, "key_id", id)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func invitationsPath(realmName string) string {
	return "/v1/realms/" + url.PathEscape(realmName) + "/invitations"
}

// CreateInvitation issues an invitation.
func (c *Client) CreateInvitation(ctx context.Context, realmName string, req CreateInvitationRequest) (CreatedInvitation, error) {
	var out CreatedInvitation
	err := c.do(ctx, http.MethodPost, invitationsPath(realmName), req, &out)
	return out, err
}

// Invitations lists a realm's invitations; empty filter fields match
// everything.
func (c *Client) Invitations(ctx context.Context, realmName, application string, inactive bool) ([]realm.Invitation, error) {
	q := url.Values{}
	if application != "" {
		q.Set("application", application)
	}
	if inactive {
		q.Set("inactive", "true")
	}
	path := invitationsPath(realmName)
	if len(q) > 0 {
		path += "?" + q.Encode()
	}
	var r invitationsResponse
	err := c.do(ctx, http.MethodGet, path, nil, &r)
	return r.Invitations, err
}

// Invitation returns one invitation.
func (c *Client) Invitation(ctx context.Context, realmName, id string) (realm.Invitation, error) {
	var inv realm.Invitation
	err := c.do(ctx, http.MethodGet, invitationsPath(realmName)+"/"+url.PathEscape(id), nil, &inv)
	return inv, err
}

// RevokeInvitation ends an invitation.
func (c *Client) RevokeInvitation(ctx context.Context, realmName, id string) (realm.Invitation, error) {
	var inv realm.Invitation
	err := c.do(ctx, http.MethodDelete, invitationsPath(realmName)+"/"+url.PathEscape(id), nil, &inv)
	return inv, err
}

// Applications lists the configured applications.
func (c *Client) Applications(ctx context.Context) ([]ApplicationInfo, error) {
	var r applicationsResponse
	err := c.do(ctx, http.MethodGet, "/v1/applications", nil, &r)
	return r.Applications, err
}

// CreateAppKey issues an application key.
func (c *Client) CreateAppKey(ctx context.Context, app, name string) (CreatedAppKey, error) {
	var out CreatedAppKey
	err := c.do(ctx, http.MethodPost, "/v1/applications/"+url.PathEscape(app)+"/keys", CreateAppKeyRequest{Name: name}, &out)
	return out, err
}

// AppKeys lists application keys.
func (c *Client) AppKeys(ctx context.Context, app string, inactive bool) ([]session.AppKey, error) {
	q := url.Values{}
	if app != "" {
		q.Set("application", app)
	}
	if inactive {
		q.Set("inactive", "true")
	}
	path := "/v1/application-keys"
	if len(q) > 0 {
		path += "?" + q.Encode()
	}
	var r appKeysResponse
	err := c.do(ctx, http.MethodGet, path, nil, &r)
	return r.Keys, err
}

// AppKey returns one application key.
func (c *Client) AppKey(ctx context.Context, id string) (session.AppKey, error) {
	var k session.AppKey
	err := c.do(ctx, http.MethodGet, "/v1/application-keys/"+url.PathEscape(id), nil, &k)
	return k, err
}

// RevokeAppKey ends an application key.
func (c *Client) RevokeAppKey(ctx context.Context, id string) error {
	return c.do(ctx, http.MethodDelete, "/v1/application-keys/"+url.PathEscape(id), nil, nil)
}
