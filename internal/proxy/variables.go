package proxy

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"loginproxy/internal/protocol"
	"loginproxy/internal/session"
)

// Session variables (ADR 0013): LoginProxy forwards an application's
// namespace with each request that has a live browser session, and applies
// the merge patch the application returns. A patch that cannot be applied
// replaces the response with an error, so a failed update is never
// presented as a success.

// varsState is what a request knows about its session variables.
type varsState struct {
	loaded  bool
	data    string // base64url JSON
	version int64
}

// loadVariables reads the namespace of an application with variables
// enabled, if the request has a browser session. It returns false when it
// has already written the response.
func (p *Proxy) loadVariables(w http.ResponseWriter, r *http.Request, a *app, fi *forwardInfo) bool {
	if a.varsMax == 0 || fi.credential != protocol.CredentialSession || fi.sessionID == "" {
		return true
	}
	v, ver, err := p.sessions.Variables(r.Context(), fi.sessionID, a.name)
	if err != nil {
		p.log.Error("loading session variables failed", "app", a.name, "session_id", fi.sessionID, "err", err)
		httpError(w, http.StatusServiceUnavailable)
		return false
	}
	fi.vars = varsState{loaded: true, data: base64.RawURLEncoding.EncodeToString(v.Encode()), version: ver}
	return true
}

func (fi *forwardInfo) applyVars(h http.Header) {
	if fi.vars.loaded {
		h.Set(protocol.HeaderSessionData, fi.vars.data)
		h.Set(protocol.HeaderSessionVersion, strconv.FormatInt(fi.vars.version, 10))
	}
}

// varsFailure is returned from ModifyResponse when a patch is refused; the
// error handler answers with its status instead of the downstream response.
type varsFailure struct {
	status int
	msg    string
}

func (e *varsFailure) Error() string { return "session variable update refused: " + e.msg }

// applyPatch applies the session variable patch of a downstream response,
// if there is one. It must run before reserved headers are removed.
func (p *Proxy) applyPatch(ctx context.Context, h http.Header, fi *forwardInfo) error {
	patches := headerValues(h, protocol.HeaderSessionPatch)
	conds := headerValues(h, protocol.HeaderSessionIfVersion)
	if len(patches) == 0 && len(conds) == 0 {
		return nil
	}
	a := fi.app
	attrs := []any{"app", a.name}
	if fi.sessionID != "" {
		attrs = append(attrs, "session_id", fi.sessionID)
	}
	refuse := func(status int, msg string) error {
		p.log.Warn("session variable patch refused", append(attrs, "status", status, "problem", msg)...)
		return &varsFailure{status, msg}
	}
	switch {
	case a.varsMax == 0:
		return refuse(http.StatusBadGateway, "session variables are not enabled for this application")
	case !fi.vars.loaded:
		return refuse(http.StatusBadGateway, "the request has no browser session to store session variables in")
	case len(patches) != 1:
		return refuse(http.StatusBadGateway, "exactly one session patch header is allowed")
	case len(conds) > 1:
		return refuse(http.StatusBadGateway, "at most one If-Version header is allowed")
	}
	var ifVersion *int64
	if len(conds) == 1 {
		v, err := strconv.ParseInt(strings.TrimSpace(conds[0]), 10, 64)
		if err != nil || v < 0 {
			return refuse(http.StatusBadGateway, "the If-Version header is not a version number")
		}
		ifVersion = &v
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(strings.TrimSpace(patches[0]), "="))
	if err != nil {
		return refuse(http.StatusBadGateway, "the session patch is not base64url")
	}
	patch, err := session.ParsePatch(raw, a.varsMax)
	if err == nil {
		_, _, err = p.sessions.PatchVariables(ctx, session.PatchRequest{
			Scope: a.scope, SessionID: fi.sessionID, App: a.name, Patch: patch, IfVersion: ifVersion, MaxBytes: a.varsMax,
		})
	}
	var ve *session.VarsError
	switch {
	case err == nil:
		return nil
	case errors.As(err, &ve):
		return refuse(http.StatusBadGateway, "invalid session patch ("+ve.Reason+"): "+ve.Message)
	case errors.Is(err, session.ErrVersionConflict):
		return refuse(http.StatusConflict, "session variables changed since the request (If-Version)")
	case errors.Is(err, session.ErrNoSession):
		return refuse(http.StatusConflict, "the session ended while the request was in flight")
	}
	p.log.Error("storing session variables failed", append(attrs, "err", err)...)
	return &varsFailure{http.StatusServiceUnavailable, "storage failure"}
}

// varsFailureResponse answers a request whose session patch was refused.
// Session cookie changes made by the request's authentication operation
// still reach the client, so its cookie matches the server's state.
func varsFailureResponse(w http.ResponseWriter, r *http.Request, vf *varsFailure) {
	if fi := infoFrom(r.Context()); fi != nil {
		switch {
		case fi.setCookie != nil:
			w.Header().Add("Set-Cookie", fi.setCookie.String())
		case fi.clearCookie != nil:
			w.Header().Add("Set-Cookie", fi.clearCookie.String())
		}
	}
	msg := http.StatusText(vf.status)
	if vf.status == http.StatusConflict {
		msg = "the request conflicted with a concurrent change; try again"
	}
	httpErrorMsg(w, vf.status, msg)
}
