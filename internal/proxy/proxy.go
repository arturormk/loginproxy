// Package proxy implements LoginProxy's request handling: trusted ingress
// checks, route resolution, header sanitisation and streaming reverse
// proxying to explicitly configured downstream servers.
package proxy

import (
	"context"
	"errors"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"strings"
	"time"

	"loginproxy/internal/config"
)

// Proxy is the http.Handler that serves all ingress traffic.
type Proxy struct {
	routeHeader string
	routes      map[string]*route
	ingress     *ingress
	log         *log.Logger
}

type route struct {
	id          string
	application string
	rp          *httputil.ReverseProxy
}

// New builds a Proxy from a validated configuration.
func New(cfg *config.Config, logger *log.Logger) *Proxy {
	if logger == nil {
		logger = log.Default()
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
	target := rc.Target
	routeHeader := p.routeHeader
	return &httputil.ReverseProxy{
		Director: func(out *http.Request) {
			out.URL.Scheme = target.URL.Scheme
			out.URL.Host = target.URL.Host
			if prefix := target.URL.Path; prefix != "" {
				out.URL.Path = prefix + out.URL.Path
				if out.URL.RawPath != "" {
					out.URL.RawPath = prefix + out.URL.RawPath
				}
			}
			// The original Host header is preserved so that downstream
			// applications can generate correct absolute URLs.
			sanitizeTrailerDeclarations(out.Trailer, routeHeader)
		},
		Transport:      newTransport(rc),
		ModifyResponse: modifyResponse,
		ErrorHandler:   p.errorHandler(id),
		ErrorLog:       p.log,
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
	return nil
}

func (p *Proxy) errorHandler(routeID string) func(http.ResponseWriter, *http.Request, error) {
	return func(w http.ResponseWriter, r *http.Request, err error) {
		if errors.Is(err, context.Canceled) {
			// The client went away; there is nobody to answer.
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			p.log.Printf("route %s: downstream timeout: %v", routeID, err)
			httpError(w, http.StatusGatewayTimeout)
			return
		}
		p.log.Printf("route %s: downstream error: %v", routeID, err)
		httpError(w, http.StatusBadGateway)
	}
}

// ServeHTTP implements the ordinary request pipeline of BLUEPRINT §12 as far
// as Milestone 1 reaches: ingress validation, route resolution, header
// sanitisation and forwarding.
func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// 1. Only trusted ingress sources may talk to LoginProxy.
	if !p.ingress.trusted(r) {
		p.log.Printf("refused request from untrusted peer %s", r.RemoteAddr)
		w.Header().Set("Connection", "close")
		httpError(w, http.StatusForbidden)
		return
	}

	// 2. Resolve the route named by the trusted ingress. Every copy of the
	// routing header, including disguised aliases, is considered; anything
	// other than exactly one value naming a configured route is rejected.
	names := headerValues(r.Header, p.routeHeader)
	if len(names) > 1 {
		p.log.Printf("rejected request with %d routing header values", len(names))
		httpError(w, http.StatusBadRequest)
		return
	}
	var rt *route
	if len(names) == 1 {
		rt = p.routes[names[0]]
	}
	if rt == nil {
		if len(names) == 0 {
			p.log.Printf("rejected request without a %s header", p.routeHeader)
		} else {
			p.log.Printf("rejected request for unknown route %q", names[0])
		}
		httpError(w, http.StatusNotFound)
		return
	}

	if r.Method == http.MethodConnect || !strings.HasPrefix(r.URL.Path, "/") {
		httpError(w, http.StatusBadRequest)
		return
	}

	// Read forwarding metadata from the trusted ingress before it is
	// stripped, then regenerate it.
	client, haveClient := p.ingress.clientAddr(r)
	proto := forwardedProto(r)

	// 3. Remove reserved and regenerated headers. The request is shallow
	// copied so the server's view of it is left intact; ReverseProxy makes
	// its own deep copy before forwarding.
	out := r.WithContext(r.Context())
	out.Header = r.Header.Clone()
	sanitizeRequestHeaders(out.Header, p.routeHeader)

	out.Header.Set("X-Forwarded-Proto", proto)
	if r.Host != "" {
		out.Header.Set("X-Forwarded-Host", r.Host)
	}
	// ReverseProxy appends the host part of RemoteAddr to X-Forwarded-For.
	// Pointing it at the client address yields a single-entry header
	// holding the external client as seen by the trusted ingress.
	if haveClient {
		out.RemoteAddr = net.JoinHostPort(client.String(), "0")
	} else {
		out.RemoteAddr = ""
	}

	// 4-10 (authentication) arrive in Milestone 3.

	// 11-13. Forward and stream the response.
	rt.rp.ServeHTTP(w, out)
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
