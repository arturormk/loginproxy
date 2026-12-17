package proxy

import (
	"net/http"
	"net/textproto"
	"strings"

	"github.com/arturormk/loginproxy/internal/protocol"
)

// Forwarding metadata that LoginProxy regenerates from its own view of the
// request. Client-supplied values are always removed (BLUEPRINT §11).
var regeneratedHeaders = []string{
	"Forwarded",
	"X-Forwarded-For",
	"X-Forwarded-Host",
	"X-Forwarded-Proto",
	"X-Forwarded-Port",
	"X-Forwarded-Prefix",
	"X-Real-Ip",
}

// isStripped reports whether a request header must be removed before
// forwarding: it is reserved for the internal protocol, it is an alias of the
// routing header, or it is forwarding metadata that LoginProxy regenerates.
func isStripped(name, routeHeader string) bool {
	if protocol.IsReserved(name) || protocol.SameName(name, routeHeader) {
		return true
	}
	for _, h := range regeneratedHeaders {
		if protocol.SameName(name, h) {
			return true
		}
	}
	return false
}

// sanitizeRequestHeaders removes every stripped header from h, whatever its
// case, separators or number of values. It also drops tokens naming such
// headers from Connection, so that a client cannot use the hop-by-hop
// mechanism to make the reverse proxy delete headers LoginProxy inserts.
func sanitizeRequestHeaders(h http.Header, routeHeader string) {
	for name := range h {
		if isStripped(name, routeHeader) {
			delete(h, name)
		}
	}
	filterConnectionTokens(h, func(token string) bool {
		return !isStripped(token, routeHeader)
	})
}

// sanitizeResponseHeaders removes reserved internal-protocol headers from a
// downstream response so that they never reach the external client.
func sanitizeResponseHeaders(h http.Header) {
	for name := range h {
		if protocol.IsReserved(name) {
			delete(h, name)
		}
	}
}

// sanitizeTrailerDeclarations removes reserved names from a request's
// declared trailers.
func sanitizeTrailerDeclarations(t http.Header, routeHeader string) {
	for name := range t {
		if isStripped(name, routeHeader) {
			delete(t, name)
		}
	}
}

func filterConnectionTokens(h http.Header, keep func(string) bool) {
	values, ok := h["Connection"]
	if !ok {
		return
	}
	var kept []string
	for _, v := range values {
		for _, tok := range strings.Split(v, ",") {
			tok = textproto.TrimString(tok)
			if tok != "" && keep(tok) {
				kept = append(kept, tok)
			}
		}
	}
	if len(kept) == 0 {
		delete(h, "Connection")
		return
	}
	h["Connection"] = []string{strings.Join(kept, ", ")}
}

// headerValues returns every value of every header in h whose name is an
// alias of name, so that duplicated or disguised copies are all visible.
func headerValues(h http.Header, name string) []string {
	var out []string
	for k, vs := range h {
		if protocol.SameName(k, name) {
			out = append(out, vs...)
		}
	}
	return out
}
