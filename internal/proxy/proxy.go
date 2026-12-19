// Package proxy implements LoginProxy's request handling: trusted ingress
// checks, route resolution, header sanitisation, session authentication,
// authentication operations, and streaming reverse proxying to explicitly
// configured downstream servers.
package proxy

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/arturormk/loginproxy/internal/audit"
	"github.com/arturormk/loginproxy/internal/config"
	"github.com/arturormk/loginproxy/internal/metrics"
	"github.com/arturormk/loginproxy/internal/protocol"
	"github.com/arturormk/loginproxy/internal/ratelimit"
	"github.com/arturormk/loginproxy/internal/realm"
	"github.com/arturormk/loginproxy/internal/session"
	"github.com/arturormk/loginproxy/internal/webauthn"
)

// Deps are the services the proxy authenticates against. They may be nil
// when no application uses authentication.
type Deps struct {
	Realms   *realm.Manager
	Sessions *session.Manager
	Logger   *slog.Logger
	// Audit receives security events; nil discards them.
	Audit *audit.Logger
	// Metrics receives the proxy's metrics; nil discards them.
	Metrics *metrics.Registry
}

// Proxy is the http.Handler that serves all ingress traffic.
type Proxy struct {
	routeHeader string
	routes      map[string]*route
	apps        map[string]*app
	ingress     *ingress
	sessions    *session.Manager
	// ourCookies holds the lower-cased names of every scope's session
	// cookie. They are stripped from all requests and responses.
	ourCookies map[string]bool
	ipLimit    *ratelimit.Limiter
	acctLimit  *ratelimit.Limiter
	log        *slog.Logger
	aud        *audit.Logger
	m          *proxyMetrics
	now        func() time.Time
	// challenges serves key_login endpoints (ADR 0021).
	challenges *challenges
	// passkeyChallenges serves WebAuthn ceremonies (ADR 0022).
	passkeyChallenges *challenges
}

type route struct {
	id  string
	app *app
	rp  *httputil.ReverseProxy
}

// app is an application's resolved authentication configuration.
type app struct {
	name         string
	mode         string
	scope        string
	realm        *realm.Realm
	cookieName   string
	cookieSecure bool
	// pendingCookie carries pending authentications (ADR 0020).
	pendingCookie string
	publicPaths   []string
	loginRedirect string
	endpoints     map[string]string
	csrf          *http.CrossOriginProtection
	// csrfSessions extends csrf from authentication endpoints to every
	// session-authenticated request (ADR 0014).
	csrfSessions bool
	accessTokens bool
	// keyTokenLifetime is the lifetime of tokens from key_login.
	keyTokenLifetime time.Duration
	// rp is the scope's WebAuthn relying party; nil when the realm does
	// not enable passkeys (ADR 0022).
	rp     *webauthn.RelyingParty
	rpName string
	// varsMax is the session variable limit in bytes; 0 means disabled.
	varsMax int
}

// forwardInfo carries what ServeHTTP decided about a request to the Rewrite
// and ModifyResponse hooks.
type forwardInfo struct {
	client     netip.Addr
	haveClient bool
	proto      string
	host       string
	route      string
	requestID  string

	// Identity, inserted as trusted headers.
	userID, sessionID, credential, userKind string
	methods                                 string

	// Authentication operation metadata.
	operation, result, reason, detail string
	endedSessionID, endedUserID       string
	invitationID                      string
	pending, recoveryCodes            string
	factors                           string
	// passkeyID is the passkey an operation used, for the audit log.
	passkeyID string

	// pendingTokens are the request's pending authentication cookies.
	pendingTokens []string

	app  *app
	vars varsState

	// Response instructions.
	setCookie   *http.Cookie
	clearCookie *http.Cookie
	// pendingCookie sets or clears the pending authentication cookie.
	pendingCookie *http.Cookie
	noStore       bool
}

// cookies returns the Set-Cookie instructions for the response.
func (fi *forwardInfo) cookies() []*http.Cookie {
	var out []*http.Cookie
	switch {
	case fi.setCookie != nil:
		out = append(out, fi.setCookie)
	case fi.clearCookie != nil:
		out = append(out, fi.clearCookie)
	}
	if fi.pendingCookie != nil {
		out = append(out, fi.pendingCookie)
	}
	return out
}

type forwardKey struct{}

func infoFrom(ctx context.Context) *forwardInfo {
	fi, _ := ctx.Value(forwardKey{}).(*forwardInfo)
	return fi
}

// New builds a Proxy from a validated configuration.
func New(cfg *config.Config, deps Deps) *Proxy {
	logger := deps.Logger
	if logger == nil {
		logger = slog.Default()
	}
	rl := cfg.LoginRateLimit
	p := &Proxy{
		routeHeader: cfg.Server.RouteHeader,
		routes:      make(map[string]*route, len(cfg.Routes)),
		apps:        make(map[string]*app, len(cfg.Applications)),
		ingress: &ingress{
			unix:     cfg.Server.ListenNetwork == "unix",
			prefixes: cfg.Server.IngressPrefixes,
		},
		sessions:   deps.Sessions,
		ourCookies: map[string]bool{},
		ipLimit: ratelimit.New(ratelimit.Config{Threshold: rl.PerIP, Lockout: rl.Lockout.D(),
			MaxLockout: rl.MaxLockout.D(), Window: rl.Window.D()}),
		acctLimit: ratelimit.New(ratelimit.Config{Threshold: rl.PerAccount, Lockout: rl.Lockout.D(),
			MaxLockout: rl.MaxLockout.D(), Window: rl.Window.D()}),
		log: logger,
		aud: deps.Audit,
		m:   newProxyMetrics(deps.Metrics),
		now: time.Now,

		challenges:        newChallenges(challengeTTL),
		passkeyChallenges: newChallenges(passkeyChallengeTTL),
	}
	if deps.Metrics != nil {
		deps.Metrics.NewCollected("loginproxy_rate_limit_entries",
			"Client addresses and accounts with recent authentication failures held by the rate limiter.",
			[]string{"key"}, func() []metrics.Sample {
				return []metrics.Sample{
					{Labels: []string{"ip"}, Value: float64(p.ipLimit.Len())},
					{Labels: []string{"account"}, Value: float64(p.acctLimit.Len())},
				}
			})
	}
	for _, sc := range cfg.SessionScopes {
		p.ourCookies[strings.ToLower(sc.Cookie.Name)] = true
		p.ourCookies[strings.ToLower(sc.Cookie.PendingName())] = true
	}
	for name, ac := range cfg.Applications {
		a := &app{name: name, mode: ac.Authentication}
		if ac.Authentication != config.AuthNone {
			sc := cfg.SessionScopes[ac.SessionScope]
			a.scope = ac.SessionScope
			a.cookieName = sc.Cookie.Name
			a.pendingCookie = sc.Cookie.PendingName()
			a.cookieSecure = sc.Cookie.IsSecure()
			a.publicPaths = ac.PublicPaths
			a.loginRedirect = ac.LoginRedirect
			a.endpoints = ac.Endpoint
			a.accessTokens = ac.AccessTokens
			a.keyTokenLifetime = sc.KeyTokenLifetime.D()
			if sc.Passkeys != nil {
				a.rp = &webauthn.RelyingParty{ID: sc.Passkeys.RPID, Origins: sc.Passkeys.Origins}
				a.rpName = sc.Passkeys.RPName
			}
			if ac.SessionVariables.Enabled {
				a.varsMax = ac.SessionVariables.MaxBytes
			}
			if deps.Realms != nil {
				a.realm, _ = deps.Realms.Get(sc.Realm)
			}
			a.csrf = http.NewCrossOriginProtection()
			a.csrfSessions = ac.CrossOriginProtection == config.CrossOriginSessions
			for _, o := range ac.TrustedOrigins {
				_ = a.csrf.AddTrustedOrigin(o) // validated by config
			}
		}
		p.apps[name] = a
	}
	for id, rc := range cfg.Routes {
		p.routes[id] = &route{id: id, app: p.apps[rc.Application], rp: p.newReverseProxy(id, rc)}
	}
	return p
}

// RunMaintenance periodically drops stale rate-limit entries until ctx ends.
func (p *Proxy) RunMaintenance(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			p.ipLimit.Sweep()
			p.acctLimit.Sweep()
			p.challenges.sweep(p.now())
			p.passkeyChallenges.sweep(p.now())
		}
	}
}

func (p *Proxy) newReverseProxy(id string, rc *config.Route) *httputil.ReverseProxy {
	target := rc.Target.URL
	return &httputil.ReverseProxy{
		// Rewrite runs after hop-by-hop headers, including any named in
		// Connection, and X-Forwarded-* have been removed from the outbound
		// request, so nothing set here can be stripped by the client.
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)
			// Preserve the original Host so downstream applications can
			// generate correct absolute URLs.
			pr.Out.Host = pr.In.Host
			if fi := infoFrom(pr.In.Context()); fi != nil {
				fi.apply(pr.Out.Header)
			}
			sanitizeTrailerDeclarations(pr.Out.Trailer, p.routeHeader)
		},
		Transport:      newTransport(rc),
		BufferPool:     copyBuffers,
		ModifyResponse: p.modifyResponse,
		ErrorHandler:   p.errorHandler(id),
		ErrorLog:       slog.NewLogLogger(p.log.Handler(), slog.LevelError),
	}
}

// copyBuffers recycles the buffers ReverseProxy copies bodies through,
// which it would otherwise allocate for every request (docs/PERFORMANCE.md).
var copyBuffers = &bufferPool{p: sync.Pool{New: func() any { b := make([]byte, 32<<10); return &b }}}

type bufferPool struct{ p sync.Pool }

func (b *bufferPool) Get() []byte  { return *b.p.Get().(*[]byte) }
func (b *bufferPool) Put(v []byte) { b.p.Put(&v) }

// apply writes forwarding metadata and the trusted identity protocol
// headers onto an outbound request.
func (fi *forwardInfo) apply(h http.Header) {
	if fi.haveClient {
		h.Set("X-Forwarded-For", fi.client.String())
	}
	h.Set("X-Forwarded-Proto", fi.proto)
	if fi.host != "" {
		h.Set("X-Forwarded-Host", fi.host)
	}
	set := func(k, v string) {
		if v != "" {
			h.Set(k, v)
		}
	}
	// Identity headers go out together or not at all: an operation that
	// drops the identity (failed login, logout) must not leave fragments.
	if fi.userID != "" {
		set(protocol.HeaderUserID, fi.userID)
		set(protocol.HeaderSessionID, fi.sessionID)
		set(protocol.HeaderCredential, fi.credential)
		set(protocol.HeaderUserKind, fi.userKind)
		set(protocol.HeaderMethods, fi.methods)
	}
	set(protocol.HeaderOperation, fi.operation)
	set(protocol.HeaderResult, fi.result)
	set(protocol.HeaderPending, fi.pending)
	set(protocol.HeaderFactors, fi.factors)
	set(protocol.HeaderResultReason, fi.reason)
	set(protocol.HeaderResultDetail, fi.detail)
	set(protocol.HeaderEndedSessionID, fi.endedSessionID)
	set(protocol.HeaderEndedUserID, fi.endedUserID)
	set(protocol.HeaderInvitationID, fi.invitationID)
	set(protocol.HeaderRecoveryCodes, fi.recoveryCodes)
	fi.applyVars(h)
}

func newTransport(rc *config.Route) *http.Transport {
	dialer := &net.Dialer{Timeout: rc.DialTimeout.D(), KeepAlive: 30 * time.Second}
	dial := dialer.DialContext
	if rc.Target.Network == "unix" {
		sock := rc.Target.SocketPath
		dial = func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "unix", sock)
		}
	}
	return &http.Transport{
		// Never consult HTTP_PROXY and friends: destinations are exactly
		// what the configuration says.
		Proxy:       nil,
		DialContext: dial,
		// Without this, the transport would add Accept-Encoding: gzip and
		// transparently decompress responses, altering them in transit.
		DisableCompression:    true,
		MaxIdleConns:          100,
		MaxIdleConnsPerHost:   32,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		ResponseHeaderTimeout: rc.ResponseHeaderTimeout.D(),
	}
}

// modifyResponse processes a downstream response before it is streamed to
// the client. Headers LoginProxy adds are added here, never earlier:
// ReverseProxy clears the client header map after forwarding a 1xx.
func (p *Proxy) modifyResponse(res *http.Response) error {
	if fi := infoFrom(res.Request.Context()); fi != nil && res.StatusCode != http.StatusSwitchingProtocols {
		if err := p.applyPatch(res.Request.Context(), res.Header, fi); err != nil {
			return err
		}
	}
	sanitizeResponseHeaders(res.Header)
	if n := dropOurSetCookies(res.Header, p.ourCookies); n > 0 {
		p.log.Warn("downstream tried to set a LoginProxy session cookie; removed", "count", n)
	}
	if fi := infoFrom(res.Request.Context()); fi != nil {
		cookies := fi.cookies()
		for _, c := range cookies {
			res.Header.Add("Set-Cookie", c.String())
		}
		switch {
		case fi.noStore || len(cookies) > 0:
			// Responses that change session state must never be cached.
			res.Header.Set("Cache-Control", "no-store")
		case fi.userID != "" && res.Header.Get("Cache-Control") == "":
			// Authenticated content must not land in shared caches unless
			// the application explicitly says it may.
			res.Header.Set("Cache-Control", "private")
		}
	}
	if res.StatusCode != http.StatusSwitchingProtocols && res.Body != nil {
		// Reserved names must neither be announced as trailers nor sent as
		// trailers. Trailer values only arrive when the body reaches EOF,
		// so they are filtered again at that point. (101 responses are
		// skipped: their body is the raw connection.)
		sanitizeResponseHeaders(res.Trailer)
		res.Body = &trailerFilter{ReadCloser: res.Body, res: res}
	}
	return nil
}

// trailerFilter removes reserved trailers once the body, and therefore the
// trailer section, has been read completely.
type trailerFilter struct {
	io.ReadCloser
	res *http.Response
}

func (t *trailerFilter) Read(b []byte) (int, error) {
	n, err := t.ReadCloser.Read(b)
	if err == io.EOF {
		sanitizeResponseHeaders(t.res.Trailer)
	}
	return n, err
}

// responseWriter sanitises the headers of informational (1xx) responses,
// which ReverseProxy forwards directly without calling ModifyResponse.
type responseWriter struct {
	http.ResponseWriter
	ourCookies map[string]bool
}

func (w *responseWriter) WriteHeader(code int) {
	if code >= 100 && code < 200 && code != http.StatusSwitchingProtocols {
		sanitizeResponseHeaders(w.Header())
		dropOurSetCookies(w.Header(), w.ourCookies)
	}
	w.ResponseWriter.WriteHeader(code)
}

// Unwrap lets http.ResponseController reach Flush and Hijack.
func (w *responseWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (p *Proxy) errorHandler(routeID string) func(http.ResponseWriter, *http.Request, error) {
	return func(w http.ResponseWriter, r *http.Request, err error) {
		if errors.Is(err, context.Canceled) {
			// The client went away; there is nobody to answer.
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		var vf *varsFailure
		if errors.As(err, &vf) {
			varsFailureResponse(w, r, vf)
			return
		}
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			p.m.upstream.Inc(routeID, "timeout")
			p.log.Warn("downstream timeout", "route", routeID, "err", err)
			httpError(w, http.StatusGatewayTimeout)
			return
		}
		p.m.upstream.Inc(routeID, "error")
		p.log.Warn("downstream error", "route", routeID, "err", err)
		httpError(w, http.StatusBadGateway)
	}
}

// ServeHTTP implements the ordinary request pipeline of BLUEPRINT §12.
func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	mw := &measuredWriter{ResponseWriter: w, start: time.Now()}
	p.m.inFlight.Add(1)
	var routeID string
	// Deferred: ReverseProxy panics with http.ErrAbortHandler when the
	// client goes away in the middle of a response.
	defer func() {
		p.m.inFlight.Add(-1)
		p.m.record(routeID, mw)
	}()
	routeID = p.serve(mw, r)
}

// serve processes a request and returns the route it resolved to, if any.
func (p *Proxy) serve(w http.ResponseWriter, r *http.Request) (routeID string) {
	// 1. Only trusted ingress sources may talk to LoginProxy.
	if !p.ingress.trusted(r) {
		p.m.rejected.Inc(rejectUntrusted)
		p.aud.Log(r.Context(), "request.untrusted_peer", audit.Refused, "peer", r.RemoteAddr)
		w.Header().Set("Connection", "close")
		httpError(w, http.StatusForbidden)
		return
	}

	// 2. Resolve the route named by the trusted ingress. Every copy of the
	// routing header, including disguised aliases, is considered; anything
	// other than exactly one value naming a configured route is rejected.
	names := headerValues(r.Header, p.routeHeader)
	if len(names) > 1 {
		p.rejected(r, "", rejectAmbiguousRoute)
		httpError(w, http.StatusBadRequest)
		return
	}
	var rt *route
	if len(names) == 1 {
		rt = p.routes[names[0]]
	}
	if rt == nil {
		if len(names) == 0 {
			p.m.rejected.Inc(rejectNoRoute)
			p.log.Warn("rejected request without route header", "header", p.routeHeader)
		} else {
			p.m.rejected.Inc(rejectUnknownRoute)
			p.log.Warn("rejected request for unknown route", "route", names[0])
		}
		httpError(w, http.StatusNotFound)
		return
	}

	routeID = rt.id
	if r.Method == http.MethodConnect || !strings.HasPrefix(r.URL.Path, "/") {
		p.m.rejected.Inc(rejectBadRequest)
		httpError(w, http.StatusBadRequest)
		return
	}
	// Dot segments would let a request escape an upstream path prefix
	// ("/media" + "/../admin"), because neither net/http nor NGINX
	// (proxy_pass without a URI) normalises the path before it gets here.
	if hasDotSegment(r.URL.Path) {
		p.rejected(r, rt.id, rejectDotSegments)
		httpError(w, http.StatusBadRequest)
		return
	}

	// Read forwarding metadata from the trusted ingress before it is
	// stripped; Rewrite regenerates it.
	client, haveClient := p.ingress.clientAddr(r)
	fi := &forwardInfo{client: client, haveClient: haveClient, proto: forwardedProto(r), host: r.Host,
		app: rt.app, route: rt.id, requestID: requestID(r)}

	// 3. Remove reserved and regenerated headers. The request is shallow
	// copied so the server's view of it is left intact; ReverseProxy makes
	// its own deep copy before forwarding.
	out := r.WithContext(context.WithValue(r.Context(), forwardKey{}, fi))
	out.Header = r.Header.Clone()
	sanitizeRequestHeaders(out.Header, p.routeHeader)

	// 4-10. Authenticate, apply the application's policy, run
	// authentication operations. Session cookies and access tokens never
	// reach applications.
	a := rt.app
	bearer, ok := takeBearer(out.Header)
	if !ok {
		p.rejected(r, rt.id, rejectAmbiguousAuth)
		httpErrorMsg(w, http.StatusBadRequest, "ambiguous Authorization header")
		return
	}
	var cookies []string
	if len(p.ourCookies) > 0 {
		var names []string
		if a.mode != config.AuthNone {
			names = []string{a.cookieName, a.pendingCookie}
		}
		found := takeCookies(out.Header, p.ourCookies, names...)
		if a.mode != config.AuthNone {
			cookies, fi.pendingTokens = found[a.cookieName], found[a.pendingCookie]
		}
	}
	if bearer == "" && a.endpoints[out.Method+" "+out.URL.Path] == config.OpKeyLogin {
		// Answered by LoginProxy; the application never sees it.
		p.keyLogin(w, out, a, fi)
		return
	}
	switch {
	case bearer != "":
		// An access token is the request's only credential; session
		// cookies sent alongside it are ignored (ADR 0010).
		if !p.authenticateToken(w, out, a, fi, bearer) {
			return
		}
	case a.mode != config.AuthNone:
		if !p.authenticate(w, out, a, fi, cookies) {
			return
		}
		if !p.loadVariables(w, out, a, fi) {
			return
		}
	}

	// 11-13. Forward and stream the response.
	cred := fi.credential
	if cred == "" {
		cred = "none"
	}
	p.m.forwarded.Inc(a.name, cred)
	rt.rp.ServeHTTP(&responseWriter{ResponseWriter: w, ourCookies: p.ourCookies}, out)
	return
}

// rejected records a request refused as malformed or suspicious before it
// was attributed to an application.
func (p *Proxy) rejected(r *http.Request, routeID, reason string) {
	p.m.rejected.Inc(reason)
	attrs := []any{"reason", reason}
	if routeID != "" {
		attrs = append(attrs, "route", routeID)
	}
	client, ok := p.ingress.clientAddr(r)
	attrs = append(attrs, p.aud.Client(client, ok)...)
	if id := requestID(r); id != "" {
		attrs = append(attrs, "request_id", id)
	}
	p.aud.Log(r.Context(), "request.rejected", audit.Refused, attrs...)
}

// audit records a security event about a request attributed to an
// application, with the identifiers that correlate it.
func (p *Proxy) audit(r *http.Request, fi *forwardInfo, event, outcome string, attrs ...any) {
	base := []any{"app", fi.app.name, "route", fi.route}
	if fi.app.realm != nil {
		base = append(base, "realm", fi.app.realm.Name())
	}
	base = append(base, attrs...)
	base = append(base, p.aud.Client(fi.client, fi.haveClient)...)
	if fi.requestID != "" {
		base = append(base, "request_id", fi.requestID)
	}
	p.aud.Log(r.Context(), event, outcome, base...)
}

// requestID returns the request identifier set by NGINX ($request_id in
// X-Request-Id), for correlating audit records with NGINX and application
// logs. Anything that does not look like an identifier is ignored.
func requestID(r *http.Request) string {
	vs := r.Header.Values("X-Request-Id")
	if len(vs) != 1 || len(vs[0]) == 0 || len(vs[0]) > 128 {
		return ""
	}
	for _, c := range []byte(vs[0]) {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '-', c == '_', c == '.', c == ':':
		default:
			return ""
		}
	}
	return vs[0]
}

// hasDotSegment reports whether a decoded URL path contains "." or ".."
// segments. Backslashes count as separators and ";" parameters are ignored,
// because some servers interpret "\.." and "..;" as parent references.
func hasDotSegment(path string) bool {
	for _, seg := range strings.FieldsFunc(path, func(c rune) bool { return c == '/' || c == '\\' }) {
		if i := strings.IndexByte(seg, ';'); i >= 0 {
			seg = seg[:i]
		}
		if seg == "." || seg == ".." {
			return true
		}
	}
	return false
}

// httpError writes a minimal LoginProxy-generated error response.
func httpError(w http.ResponseWriter, code int) {
	httpErrorMsg(w, code, http.StatusText(code))
}

func httpErrorMsg(w http.ResponseWriter, code int, msg string) {
	h := w.Header()
	h.Set("Content-Type", "text/plain; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(code)
	_, _ = io.WriteString(w, msg+"\n")
}
