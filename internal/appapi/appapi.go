// Package appapi implements the internal application API (BLUEPRINT §28):
// the narrow interface through which downstream applications use the
// capabilities their configuration grants them.
//
// The API is served only on a Unix domain socket. Every request must carry
// an application key (Authorization: Bearer lpk1_...), issued by an
// administrator with "loginproxyctl app key create". The calling
// application is derived from the key, never from anything else in the
// request, and its capabilities from the configuration.
//
// Endpoints (JSON):
//
//	GET    /v1/application                 the caller's name, realm and capabilities
//	POST   /v1/invitations                 invitation.create  {"name"?, "expires_in"?, "max_uses"?} -> {"invitation", "token"}
//	GET    /v1/invitations[?inactive=true] invitation.list
//	GET    /v1/invitations/{id}            invitation.list
//	DELETE /v1/invitations/{id}            invitation.revoke  -> the revoked invitation
//	GET    /v1/sessions/{id}               session.status     -> the session's status
//	GET    /v1/sessions/{id}/variables     session.variables  -> {"variables", "version"}
//	PATCH  /v1/sessions/{id}/variables     session.variables  {"patch", "if_version"?} -> {"variables", "version"}
//
// An application only ever sees the invitations it created itself, and
// they are valid only at its own registration endpoint. It sees only
// sessions of its own session scope, and only its own session variables.
// Nothing in this API exposes usernames, credentials, session tokens or
// other applications' data.
package appapi

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/arturormk/loginproxy/internal/admin"
	"github.com/arturormk/loginproxy/internal/audit"
	"github.com/arturormk/loginproxy/internal/config"
	"github.com/arturormk/loginproxy/internal/jsonapi"
	"github.com/arturormk/loginproxy/internal/realm"
	"github.com/arturormk/loginproxy/internal/session"
	"github.com/arturormk/loginproxy/internal/unixsock"
)

// Limits on invitations created by applications. They are stricter than
// an administrator's: an application's invitation privileges must not
// amount to unrestricted account creation (BLUEPRINT §22).
const (
	DefaultInvitationLifetime = 7 * 24 * time.Hour
	MaxInvitationLifetime     = 30 * 24 * time.Hour
	MaxInvitationUses         = 100
	// MaxLiveInvitations bounds how many usable invitations one
	// application may hold at a time.
	MaxLiveInvitations = 1000
)

// Server serves the application API.
type Server struct {
	realms   *realm.Manager
	sessions *session.Manager
	apps     map[string]*config.Application
	log      *slog.Logger
	aud      *audit.Logger
	mux      *http.ServeMux
}

// SetAudit sets the audit log that records changes and refused requests.
func (s *Server) SetAudit(a *audit.Logger) *Server {
	s.aud = a
	return s
}

// NewServer returns the application API handler.
func NewServer(realms *realm.Manager, sessions *session.Manager, apps map[string]*config.Application, logger *slog.Logger) *Server {
	if logger == nil {
		logger = slog.Default()
	}
	s := &Server{realms: realms, sessions: sessions, apps: apps, log: logger.With("component", "appapi"), mux: http.NewServeMux()}
	s.mux.HandleFunc("GET /v1/application", s.auth("", s.whoami))
	s.mux.HandleFunc("POST /v1/invitations", s.auth(config.CapInvitationCreate, s.createInvitation))
	s.mux.HandleFunc("GET /v1/invitations", s.auth(config.CapInvitationList, s.listInvitations))
	s.mux.HandleFunc("GET /v1/invitations/{id}", s.auth(config.CapInvitationList, s.getInvitation))
	s.mux.HandleFunc("DELETE /v1/invitations/{id}", s.auth(config.CapInvitationRevoke, s.revokeInvitation))
	s.mux.HandleFunc("GET /v1/sessions/{id}", s.auth(config.CapSessionStatus, s.sessionStatus))
	s.mux.HandleFunc("GET /v1/sessions/{id}/variables", s.auth(config.CapSessionVariables, s.getVariables))
	s.mux.HandleFunc("PATCH /v1/sessions/{id}/variables", s.auth(config.CapSessionVariables, s.patchVariables))
	return s
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	s.mux.ServeHTTP(w, r)
}

// caller is an authenticated application.
type caller struct {
	name  string
	keyID string
	cfg   *config.Application
	realm *realm.Realm
}

type handler func(http.ResponseWriter, *http.Request, *caller)

func unauthorized(w http.ResponseWriter, msg string) {
	w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
	jsonapi.WriteError(w, http.StatusUnauthorized, "unauthenticated", "", msg)
}

// auth authenticates the calling application and checks the capability
// the endpoint needs ("" for none).
func (s *Server) auth(capability string, h handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		vals := r.Header.Values("Authorization")
		if len(vals) != 1 {
			unauthorized(w, "an application key is required (Authorization: Bearer lpk1_...)")
			return
		}
		scheme, key, ok := strings.Cut(vals[0], " ")
		if !ok || !strings.EqualFold(scheme, "Bearer") {
			unauthorized(w, "an application key is required (Authorization: Bearer lpk1_...)")
			return
		}
		k, err := s.sessions.ValidateAppKey(r.Context(), strings.TrimSpace(key))
		switch {
		case errors.Is(err, session.ErrNoAppKey):
			s.aud.Log(r.Context(), "appapi.auth", audit.Refused, append([]any{"reason", "invalid_key"}, peerAttrs(r.Context())...)...)
			unauthorized(w, "the application key is invalid or revoked")
			return
		case err != nil:
			s.log.Error("application key validation failed", "err", err)
			s.aud.Log(r.Context(), "service.failure", audit.Error, "component", "appapi", "step", "validate application key")
			jsonapi.WriteError(w, http.StatusServiceUnavailable, "unavailable", "", "service unavailable")
			return
		}
		// The key names the application; the configuration says what it
		// may do. A key outlives a configuration change only as far as the
		// new configuration allows.
		cfg, ok := s.apps[k.Application]
		var rl *realm.Realm
		if ok {
			rl, ok = s.realms.Get(cfg.RealmName)
		}
		if !ok || len(cfg.Capabilities) == 0 {
			s.aud.Log(r.Context(), "appapi.auth", audit.Refused, append([]any{"reason", "not_configured",
				"application", k.Application, "key_id", k.ID}, peerAttrs(r.Context())...)...)
			unauthorized(w, "the application has no access to this API")
			return
		}
		c := &caller{name: k.Application, keyID: k.ID, cfg: cfg, realm: rl}
		if capability != "" && !cfg.HasCapability(capability) {
			s.aud.Log(r.Context(), "appapi.auth", audit.Refused, append([]any{"reason", "capability_required",
				"application", c.name, "key_id", c.keyID, "capability", capability}, peerAttrs(r.Context())...)...)
			jsonapi.WriteError(w, http.StatusForbidden, "capability_required", capability,
				"this application lacks the "+capability+" capability")
			return
		}
		h(w, r, c)
	}
}

func peerAttrs(ctx context.Context) []any {
	if p, ok := unixsock.PeerFromContext(ctx); ok {
		return []any{"peer_uid", p.UID, "peer_pid", p.PID}
	}
	return nil
}

// audit records a change made through the API as the audit event
// "appapi.<op>".
func (s *Server) audit(r *http.Request, c *caller, op string, err error, extra ...any) {
	attrs := append([]any{"application", c.name, "key_id", c.keyID, "realm", c.realm.Name()}, extra...)
	attrs = append(attrs, peerAttrs(r.Context())...)
	outcome := audit.Success
	if err != nil {
		outcome = audit.Failure
		attrs = append(attrs, "problem", err.Error())
	}
	s.aud.Log(r.Context(), "appapi."+op, outcome, attrs...)
}

// Info is returned by GET /v1/application.
type Info struct {
	Application  string   `json:"application"`
	Realm        string   `json:"realm"`
	Capabilities []string `json:"capabilities"`
}

func (s *Server) whoami(w http.ResponseWriter, r *http.Request, c *caller) {
	jsonapi.WriteJSON(w, http.StatusOK, Info{Application: c.name, Realm: c.realm.Name(), Capabilities: c.cfg.Capabilities})
}

// CreateInvitationRequest is the body of POST /v1/invitations.
type CreateInvitationRequest struct {
	Name      string `json:"name,omitempty"`
	ExpiresIn string `json:"expires_in,omitempty"` // default 7d, at most 30d
	MaxUses   int    `json:"max_uses,omitempty"`   // default 1, at most 100
}

func invalid(w http.ResponseWriter, reason, msg string) {
	jsonapi.WriteError(w, http.StatusUnprocessableEntity, "invalid_invitation_request", reason, msg)
}

func (s *Server) createInvitation(w http.ResponseWriter, r *http.Request, c *caller) {
	var req CreateInvitationRequest
	if !jsonapi.Decode(w, r, &req) {
		return
	}
	lifetime, ok := admin.ParseInvitationLifetime(req.ExpiresIn, DefaultInvitationLifetime)
	if !ok || lifetime > MaxInvitationLifetime {
		invalid(w, "invalid_expiry", `expires_in must be a duration of at most 30 days, such as "7d" or "12h"`)
		return
	}
	if req.MaxUses == 0 {
		req.MaxUses = 1
	}
	if req.MaxUses < 0 || req.MaxUses > MaxInvitationUses {
		invalid(w, "invalid_uses", "max_uses must be between 1 and 100")
		return
	}
	live, err := c.realm.Invitations(r.Context(), realm.InvitationFilter{CreatedByApplication: c.name})
	if err != nil {
		s.fail(w, err)
		return
	}
	if len(live) >= MaxLiveInvitations {
		jsonapi.WriteError(w, http.StatusConflict, "too_many_invitations", "",
			"this application already holds the maximum number of usable invitations; revoke some first")
		return
	}
	// Always restricted to the caller's own registration endpoint.
	inv, token, err := c.realm.CreateInvitation(r.Context(), realm.InvitationRequest{
		Name: req.Name, Application: c.name, CreatedByApplication: c.name, Lifetime: lifetime, MaxUses: req.MaxUses,
	})
	s.audit(r, c, "invitation.create", err, "invitation_id", inv.ID, "max_uses", req.MaxUses, "expires_in", lifetime)
	if err != nil {
		s.fail(w, err)
		return
	}
	jsonapi.WriteJSON(w, http.StatusCreated, admin.CreatedInvitation{Invitation: inv, Token: token})
}

type invitationsResponse struct {
	Invitations []realm.Invitation `json:"invitations"`
}

func (s *Server) listInvitations(w http.ResponseWriter, r *http.Request, c *caller) {
	list, err := c.realm.Invitations(r.Context(), realm.InvitationFilter{
		CreatedByApplication: c.name, Inactive: r.URL.Query().Get("inactive") == "true",
	})
	if err != nil {
		s.fail(w, err)
		return
	}
	jsonapi.WriteJSON(w, http.StatusOK, invitationsResponse{Invitations: list})
}

// own returns an invitation the caller created. Other invitations are
// reported as not found, so their existence is not revealed.
func (s *Server) own(w http.ResponseWriter, r *http.Request, c *caller) (realm.Invitation, bool) {
	inv, err := c.realm.Invitation(r.Context(), r.PathValue("id"))
	if err == nil && inv.CreatedByApplication != c.name {
		err = realm.ErrInvitationNotFound
	}
	if err != nil {
		s.fail(w, err)
		return realm.Invitation{}, false
	}
	return inv, true
}

func (s *Server) getInvitation(w http.ResponseWriter, r *http.Request, c *caller) {
	if inv, ok := s.own(w, r, c); ok {
		jsonapi.WriteJSON(w, http.StatusOK, inv)
	}
}

func (s *Server) revokeInvitation(w http.ResponseWriter, r *http.Request, c *caller) {
	inv, ok := s.own(w, r, c)
	if !ok {
		return
	}
	id := inv.ID
	inv, err := c.realm.RevokeInvitation(r.Context(), id, "application")
	s.audit(r, c, "invitation.revoke", err, "invitation_id", id)
	if err != nil {
		s.fail(w, err)
		return
	}
	jsonapi.WriteJSON(w, http.StatusOK, inv)
}

func (s *Server) fail(w http.ResponseWriter, err error) {
	var ire *realm.InvitationRequestError
	switch {
	case errors.Is(err, realm.ErrInvitationNotFound):
		jsonapi.WriteError(w, http.StatusNotFound, "invitation_not_found", "", "no such invitation")
	case errors.As(err, &ire):
		invalid(w, ire.Reason, ire.Message)
	default:
		s.log.Error("application API request failed", "err", err)
		jsonapi.WriteError(w, http.StatusInternalServerError, "internal", "", "internal error")
	}
}
