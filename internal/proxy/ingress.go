package proxy

import (
	"net"
	"net/http"
	"net/netip"
	"strings"
)

// ingress decides whether a connection comes from a trusted reverse proxy and
// derives the external client's address from the metadata it supplies.
type ingress struct {
	// unix is true when LoginProxy listens on a Unix domain socket. Every
	// peer is then trusted, because access is controlled by filesystem
	// permissions on the socket.
	unix     bool
	prefixes []netip.Prefix
}

// peerAddr returns the address of the directly connected peer, if any.
func peerAddr(r *http.Request) (netip.Addr, bool) {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return netip.Addr{}, false
	}
	a, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}, false
	}
	return a.Unmap().WithZone(""), true
}

// trusted reports whether the request arrived from a trusted ingress.
func (g *ingress) trusted(r *http.Request) bool {
	if g.unix {
		return true
	}
	a, ok := peerAddr(r)
	if !ok {
		return false
	}
	for _, p := range g.prefixes {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// clientAddr returns the external client's address. It must only be called
// for requests from a trusted ingress. The last X-Forwarded-For entry is the
// one appended by the trusted ingress itself; earlier entries were supplied
// by the client or by proxies LoginProxy has no reason to trust.
//
// When no usable X-Forwarded-For entry exists, the directly connected peer
// is used for TCP, and the address is unknown for Unix sockets.
func (g *ingress) clientAddr(r *http.Request) (netip.Addr, bool) {
	// Only the canonical header counts: it is the one the trusted ingress
	// sets. Disguised aliases such as X_Forwarded_For are client-supplied.
	if vs := r.Header.Values("X-Forwarded-For"); len(vs) > 0 {
		last := vs[len(vs)-1]
		if i := strings.LastIndexByte(last, ','); i >= 0 {
			last = last[i+1:]
		}
		if a, err := netip.ParseAddr(strings.TrimSpace(last)); err == nil {
			return a.Unmap().WithZone(""), true
		}
	}
	if g.unix {
		return netip.Addr{}, false
	}
	return peerAddr(r)
}

// forwardedProto returns the scheme reported by the trusted ingress, or
// "http" when it reports nothing usable.
func forwardedProto(r *http.Request) string {
	vs := r.Header.Values("X-Forwarded-Proto")
	if len(vs) == 1 {
		switch p := strings.ToLower(strings.TrimSpace(vs[0])); p {
		case "http", "https":
			return p
		}
	}
	if r.TLS != nil {
		return "https"
	}
	return "http"
}
