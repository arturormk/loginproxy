// Package proxy implements LoginProxy's request handling: trusted ingress
// checks, route resolution, header sanitisation and streaming reverse
// proxying to explicitly configured downstream servers.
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
	"time"

	"loginproxy/internal/config"
)

// Proxy is the http.Handler that serves all ingress traffic.
type Proxy struct {
	routeHeader string
	routes      map[string]*route
	ingress     *ingress
	log         *slog.Logger
}

type route struct {
	id          string
	application string
	rp          *httputil.ReverseProxy
}

// forwardInfo carries what ServeHTTP learnt from the trusted ingress to the
// Rewrite hook, which builds the outbound request.
type forwardInfo struct {
	client     netip.Addr
	haveClient bool
	proto      string
	host       string
}

type forwardKey struct{}

// New builds a Proxy from a validated configuration.
func New(cfg *config.Config, logger *slog.Logger) *Proxy {
	if logger == nil {
		logger = slog.Default()
	}
	p := &Proxy{
		routeHeader: cfg.Server.RouteHeader,
		routes:      make(map[string]*route, len(cfg.Routes)),
		ingress: &ingress{
			unix:     cfg.Server.ListenNetwork == "unix",
			prefixes: cfg.Server.IngressPrefixes,
		},
		log: logger,
	}
	for id, rc := range cfg.Routes {
		p.routes[id] = &route{
			id:          id,
			application: rc.Application,
			rp:          p.newReverseProxy(id, rc),
		}
	}
	return p
}

func (p *Proxy) newReverseProxy(id string, rc *config.Route) *httputil.ReverseProxy {
	target := rc.Target.URL
	routeHeader := p.routeHeader
	return &httputil.ReverseProxy{
		// Rewrite runs after hop-by-hop headers, including any named in
		// Connection, and X-Forwarded-* have been removed from the outbound
		// request, so nothing set here can be stripped by the client.
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)
			// Preserve the original Host so downstream applications can
			// generate correct absolute URLs.
			pr.Out.Host = pr.In.Host

			fi, _ := pr.In.Context().Value(forwardKey{}).(*forwardInfo)
			if fi != nil {
				if fi.haveClient {
					pr.Out.Header.Set("X-Forwarded-For", fi.client.String())
				}
				pr.Out.Header.Set("X-Forwarded-Proto", fi.proto)
				if fi.host != "" {
					pr.Out.Header.Set("X-Forwarded-Host", fi.host)
				}
			}
			sanitizeTrailerDeclarations(pr.Out.Trailer, routeHeader)
		},
		Transport:      newTransport(rc),
		ModifyResponse: modifyResponse,
		ErrorHandler:   p.errorHandler(id),
		ErrorLog:       slog.NewLogLogger(p.log.Handler(), slog.LevelError),
	}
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

func modifyResponse(res *http.Response) error {
	sanitizeResponseHeaders(res.Header)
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

func (t *trailerFilter) Read(p []byte) (int, error) {
	n, err := t.ReadCloser.Read(p)
	if err == io.EOF {
		sanitizeResponseHeaders(t.res.Trailer)
	}
	return n, err
}

// responseWriter sanitises the headers of informational (1xx) responses,
// which ReverseProxy forwards directly without calling ModifyResponse.
type responseWriter struct {
	http.ResponseWriter
}

func (w *responseWriter) WriteHeader(code int) {
	if code >= 100 && code < 200 && code != http.StatusSwitchingProtocols {
		sanitizeResponseHeaders(w.Header())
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
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			p.log.Warn("downstream timeout", "route", routeID, "err", err)
			httpError(w, http.StatusGatewayTimeout)
			return
		}
		p.log.Warn("downstream error", "route", routeID, "err", err)
		httpError(w, http.StatusBadGateway)
	}
}

// ServeHTTP implements the ordinary request pipeline of BLUEPRINT §12 as far
// as the current milestone reaches: ingress validation, route resolution,
// header sanitisation and forwarding.
func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// 1. Only trusted ingress sources may talk to LoginProxy.
	if !p.ingress.trusted(r) {
		p.log.Warn("refused request from untrusted peer", "peer", r.RemoteAddr)
		w.Header().Set("Connection", "close")
		httpError(w, http.StatusForbidden)
		return
	}

	// 2. Resolve the route named by the trusted ingress. Every copy of the
	// routing header, including disguised aliases, is considered; anything
	// other than exactly one value naming a configured route is rejected.
	names := headerValues(r.Header, p.routeHeader)
	if len(names) > 1 {
		p.log.Warn("rejected request with ambiguous route", "values", len(names))
		httpError(w, http.StatusBadRequest)
		return
	}
	var rt *route
	if len(names) == 1 {
		rt = p.routes[names[0]]
	}
	if rt == nil {
		if len(names) == 0 {
			p.log.Warn("rejected request without route header", "header", p.routeHeader)
		} else {
			p.log.Warn("rejected request for unknown route", "route", names[0])
		}
		httpError(w, http.StatusNotFound)
		return
	}

	if r.Method == http.MethodConnect || !strings.HasPrefix(r.URL.Path, "/") {
		httpError(w, http.StatusBadRequest)
		return
	}
	// Dot segments would let a request escape an upstream path prefix
	// ("/media" + "/../admin"), because neither net/http nor NGINX
	// (proxy_pass without a URI) normalises the path before it gets here.
	if hasDotSegment(r.URL.Path) {
		p.log.Warn("rejected request with dot segments in path", "route", rt.id)
		httpError(w, http.StatusBadRequest)
		return
	}

	// Read forwarding metadata from the trusted ingress before it is
	// stripped; Rewrite regenerates it.
	client, haveClient := p.ingress.clientAddr(r)
	fi := &forwardInfo{client: client, haveClient: haveClient, proto: forwardedProto(r), host: r.Host}

	// 3. Remove reserved and regenerated headers. The request is shallow
	// copied so the server's view of it is left intact; ReverseProxy makes
	// its own deep copy before forwarding.
	out := r.WithContext(context.WithValue(r.Context(), forwardKey{}, fi))
	out.Header = r.Header.Clone()
	sanitizeRequestHeaders(out.Header, p.routeHeader)

	// 4-10 (authentication) arrive in Milestone 3.

	// 11-13. Forward and stream the response.
	rt.rp.ServeHTTP(&responseWriter{ResponseWriter: w}, out)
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
	h := w.Header()
	h.Set("Content-Type", "text/plain; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(code)
	_, _ = w.Write([]byte(http.StatusText(code) + "\n"))
}
