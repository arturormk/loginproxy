package proxy

import (
	"net/http"
	"time"

	"github.com/arturormk/loginproxy/internal/metrics"
)

// proxyMetrics are the proxy's operational metrics (ADR 0016). Security
// events are counted by the audit log as loginproxy_audit_events_total.
type proxyMetrics struct {
	requests   *metrics.Counter
	inFlight   *metrics.Gauge
	headerTime *metrics.Histogram
	rejected   *metrics.Counter
	forwarded  *metrics.Counter
	upstream   *metrics.Counter
}

func newProxyMetrics(r *metrics.Registry) *proxyMetrics {
	if r == nil {
		r = metrics.NewRegistry()
	}
	return &proxyMetrics{
		requests: r.NewCounter("loginproxy_http_requests_total",
			"Requests received from the trusted ingress, by route and response status class.", "route", "class"),
		inFlight: r.NewGauge("loginproxy_http_requests_in_flight",
			"Requests being processed, including streaming bodies."),
		headerTime: r.NewHistogram("loginproxy_http_response_header_seconds",
			"Time from receiving a request to sending response headers, by route. Includes authentication and the application's own time to respond.",
			metrics.DurationBuckets, "route"),
		rejected: r.NewCounter("loginproxy_http_rejected_total",
			"Requests LoginProxy answered itself instead of forwarding, by reason.", "reason"),
		forwarded: r.NewCounter("loginproxy_http_forwarded_total",
			"Requests forwarded to applications, by application and credential (session, access_token or none).", "app", "credential"),
		upstream: r.NewCounter("loginproxy_upstream_errors_total",
			"Failures reaching an application, by route and kind (timeout or error).", "route", "kind"),
	}
}

// Rejection reasons, the values of loginproxy_http_rejected_total{reason}.
const (
	rejectUntrusted       = "untrusted_peer"
	rejectNoRoute         = "no_route"
	rejectUnknownRoute    = "unknown_route"
	rejectAmbiguousRoute  = "ambiguous_route"
	rejectBadRequest      = "bad_request"
	rejectDotSegments     = "dot_segments"
	rejectAmbiguousAuth   = "ambiguous_authorization"
	rejectCrossOrigin     = "cross_origin"
	rejectUnauthenticated = "unauthenticated"
	rejectToken           = "access_token"
	rejectRateLimited     = "rate_limited"
	rejectMalformedAuth   = "malformed_authentication"
	rejectUnavailable     = "unavailable"
)

// measuredWriter records the status and the time response headers were
// sent. Unwrap keeps Flush and Hijack reachable.
type measuredWriter struct {
	http.ResponseWriter
	start  time.Time
	code   int
	header time.Duration
}

func (w *measuredWriter) WriteHeader(code int) {
	if w.code == 0 && (code >= 200 || code == http.StatusSwitchingProtocols) {
		w.code = code
		w.header = time.Since(w.start)
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *measuredWriter) Write(b []byte) (int, error) {
	if w.code == 0 {
		w.code = http.StatusOK
		w.header = time.Since(w.start)
	}
	return w.ResponseWriter.Write(b)
}

func (w *measuredWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// record counts a finished request.
func (m *proxyMetrics) record(route string, w *measuredWriter) {
	if route == "" {
		route = "none"
	}
	m.requests.Inc(route, metrics.StatusClass(w.code))
	if w.code != 0 {
		m.headerTime.Observe(w.header.Seconds(), route)
	}
}
