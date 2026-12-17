package metrics

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestExposition(t *testing.T) {
	r := NewRegistry()
	c := r.NewCounter("t_requests_total", "Requests.", "route", "class")
	c.Inc("b", "2xx")
	c.Add(2, "a", "5xx")
	c.Inc("b", "2xx")
	g := r.NewGauge("t_in_flight", "In flight.")
	g.Add(3)
	g.Add(-1)
	h := r.NewHistogram("t_seconds", "Latency.", []float64{0.1, 1}, "route")
	h.Observe(0.05, "a")
	h.Observe(0.5, "a")
	h.Observe(5, "a")
	r.NewCollected("t_sessions", "Sessions.", []string{"scope"}, func() []Sample {
		return []Sample{{Labels: []string{`we"b`}, Value: 4}}
	})
	var b strings.Builder
	if _, err := r.WriteTo(&b); err != nil {
		t.Fatal(err)
	}
	want := `# HELP t_requests_total Requests.
# TYPE t_requests_total counter
t_requests_total{route="a",class="5xx"} 2
t_requests_total{route="b",class="2xx"} 2
# HELP t_in_flight In flight.
# TYPE t_in_flight gauge
t_in_flight 2
# HELP t_seconds Latency.
# TYPE t_seconds histogram
t_seconds_bucket{route="a",le="0.1"} 1
t_seconds_bucket{route="a",le="1"} 2
t_seconds_bucket{route="a",le="+Inf"} 3
t_seconds_sum{route="a"} 5.55
t_seconds_count{route="a"} 3
# HELP t_sessions Sessions.
# TYPE t_sessions gauge
t_sessions{scope="we\"b"} 4
`
	if b.String() != want {
		t.Errorf("got\n%s\nwant\n%s", b.String(), want)
	}
}

func TestNilMetricsAreNoOps(t *testing.T) {
	var c *Counter
	var g *Gauge
	var h *Histogram
	c.Inc("x")
	g.Add(1)
	h.Observe(1)
}

func TestHandler(t *testing.T) {
	r := NewRegistry()
	RegisterProcess(r, "test", time.Unix(1000, 0))
	fail := true
	h := Handler(r, []Check{
		{Name: "ok", Check: func(context.Context) error { return nil }},
		{Name: "db", Check: func(context.Context) error {
			if fail {
				return errors.New("disk on fire")
			}
			return nil
		}},
	})
	get := func(path string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("GET", path, nil))
		return rec
	}
	if rec := get("/metrics"); rec.Code != 200 || !strings.Contains(rec.Body.String(), `loginproxy_build_info{version="test"`) ||
		!strings.HasPrefix(rec.Header().Get("Content-Type"), "text/plain; version=0.0.4") {
		t.Errorf("metrics: %d %q\n%s", rec.Code, rec.Header().Get("Content-Type"), rec.Body)
	}
	if rec := get("/health"); rec.Code != 200 {
		t.Errorf("health: %d", rec.Code)
	}
	if rec := get("/ready"); rec.Code != http.StatusServiceUnavailable || rec.Body.String() != "db: disk on fire\n" {
		t.Errorf("ready while failing: %d %q", rec.Code, rec.Body)
	}
	fail = false
	if rec := get("/ready"); rec.Code != 200 {
		t.Errorf("ready: %d %q", rec.Code, rec.Body)
	}
	if rec := get("/other"); rec.Code != 404 {
		t.Errorf("unknown path: %d", rec.Code)
	}
}

func TestStatusClass(t *testing.T) {
	for code, want := range map[int]string{200: "2xx", 302: "3xx", 404: "4xx", 503: "5xx", 42: "other"} {
		if got := StatusClass(code); got != want {
			t.Errorf("%d: %s", code, got)
		}
	}
}
