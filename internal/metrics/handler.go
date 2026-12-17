package metrics

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"runtime"
	"sort"
	"strings"
	"time"
)

// Check is a named readiness check, such as reading a database.
type Check struct {
	Name  string
	Check func(context.Context) error
}

// Ready runs every check, each bounded by timeout, and returns the failures
// by check name.
func Ready(ctx context.Context, checks []Check, timeout time.Duration) map[string]error {
	failed := map[string]error{}
	for _, c := range checks {
		cctx, cancel := context.WithTimeout(ctx, timeout)
		if err := c.Check(cctx); err != nil {
			failed[c.Name] = err
		}
		cancel()
	}
	return failed
}

// Handler serves:
//
//	GET /metrics       the registry in the Prometheus text format
//	GET /health        200 while the process serves requests (liveness)
//	GET /ready         200 when every check passes, else 503 listing failures
func Handler(r *Registry, checks []Check) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		_, _ = r.WriteTo(w)
	})
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintln(w, "ok")
	})
	mux.HandleFunc("GET /ready", func(w http.ResponseWriter, req *http.Request) {
		failed := Ready(req.Context(), checks, 2*time.Second)
		if len(failed) == 0 {
			fmt.Fprintln(w, "ok")
			return
		}
		names := make([]string, 0, len(failed))
		for n := range failed {
			names = append(names, n)
		}
		sort.Strings(names)
		w.WriteHeader(http.StatusServiceUnavailable)
		for _, n := range names {
			fmt.Fprintf(w, "%s: %v\n", n, failed[n])
		}
	})
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if w.Header().Get("Content-Type") == "" {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		}
		mux.ServeHTTP(w, req)
	})
}

// RegisterProcess adds build, start time and Go runtime metrics.
func RegisterProcess(r *Registry, version string, started time.Time) {
	r.NewCollected("loginproxy_build_info", "LoginProxy version; always 1.", []string{"version", "go_version"},
		func() []Sample { return []Sample{{Labels: []string{version, runtime.Version()}, Value: 1}} })
	r.NewCollected("loginproxy_start_time_seconds", "When the process started, in Unix seconds.", nil,
		func() []Sample { return []Sample{{Value: float64(started.Unix())}} })
	r.NewCollected("go_goroutines", "Number of goroutines.", nil,
		func() []Sample { return []Sample{{Value: float64(runtime.NumGoroutine())}} })
	r.NewCollected("go_memstats_heap_inuse_bytes", "Heap memory in use.", nil, func() []Sample {
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return []Sample{{Value: float64(m.HeapInuse)}}
	})
	if runtime.GOOS == "linux" {
		r.NewCollected("process_open_fds", "Open file descriptors.", nil, func() []Sample {
			ents, err := os.ReadDir("/proc/self/fd")
			if err != nil {
				return nil
			}
			return []Sample{{Value: float64(len(ents))}}
		})
		r.NewCollected("process_resident_memory_bytes", "Resident memory.", nil, func() []Sample {
			data, err := os.ReadFile("/proc/self/statm")
			if err != nil {
				return nil
			}
			var size, resident int64
			if _, err := fmt.Sscan(strings.TrimSpace(string(data)), &size, &resident); err != nil {
				return nil
			}
			return []Sample{{Value: float64(resident * int64(os.Getpagesize()))}}
		})
	}
}

// StatusClass returns "2xx" and so on for an HTTP status code.
func StatusClass(code int) string {
	if code < 100 || code > 599 {
		return "other"
	}
	return string(rune('0'+code/100)) + "xx"
}

// CountRequests counts the requests h answers in c, by api and status
// class.
func CountRequests(c *Counter, api string, h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sw := &statusWriter{ResponseWriter: w, code: http.StatusOK}
		h.ServeHTTP(sw, r)
		c.Inc(api, StatusClass(sw.code))
	})
}

type statusWriter struct {
	http.ResponseWriter
	code    int
	written bool
}

func (w *statusWriter) WriteHeader(code int) {
	if !w.written {
		w.code, w.written = code, true
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	w.written = true
	return w.ResponseWriter.Write(b)
}

func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
