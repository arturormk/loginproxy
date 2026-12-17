package proxy

import (
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"
)

// Benchmarks for BLUEPRINT §35 (performance testing). Each request goes
// over real loopback TCP connections, client -> LoginProxy -> application,
// and is compared with the same request sent straight to the application.
// Results and the machine they were measured on are in
// docs/PERFORMANCE.md. Run with:
//
//	go test ./internal/proxy -run '^$' -bench . -benchmem

var block = make([]byte, 256<<10)

// benchApp answers "ok", streams /download?size=N bytes, and discards
// uploads.
var benchApp = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/download":
		n, _ := strconv.ParseInt(r.URL.Query().Get("size"), 10, 64)
		w.Header().Set("Content-Length", strconv.FormatInt(n, 10))
		for n > 0 {
			k := min(n, int64(len(block)))
			if _, err := w.Write(block[:k]); err != nil {
				return
			}
			n -= k
		}
	case "/upload":
		io.Copy(io.Discard, r.Body)
		io.WriteString(w, "ok")
	default:
		io.WriteString(w, "ok")
	}
})

type benchTarget struct {
	name  string
	url   string
	route string
	hdr   map[string]string
}

func benchSetup(b *testing.B) (*authEnv, []benchTarget, *http.Client) {
	e := newAuthEnvWith(b, benchApp)
	u := e.user("arturo", "example-password")
	r := e.login("app", "arturo", "example-password", nil)
	if r.status != 200 {
		b.Fatalf("login: %d", r.status)
	}
	cookie := r.token(cookieName)
	_, secret := e.token("web", u.ID)
	targets := []benchTarget{
		{"direct", e.upstream, "", nil},
		{"anonymous", e.srv.URL, "plain", nil},
		{"session", e.srv.URL, "app", withCookie(cookie)},
		{"token", e.srv.URL, "api", bearer(secret)},
	}
	client := &http.Client{Transport: &http.Transport{
		Proxy: nil, DisableCompression: true, MaxIdleConns: 512, MaxIdleConnsPerHost: 512,
	}}
	b.Cleanup(client.CloseIdleConnections)
	return e, targets, client
}

func (t benchTarget) do(b *testing.B, c *http.Client, method, path string, body io.Reader, size int64) {
	req, _ := http.NewRequest(method, t.url+path, body)
	if t.route != "" {
		req.Header.Set("X-Gateway-Route", t.route)
	}
	for k, v := range t.hdr {
		req.Header.Set(k, v)
	}
	if body != nil {
		req.ContentLength = size
	}
	res, err := c.Do(req)
	if err != nil {
		b.Fatal(err)
	}
	n, _ := io.Copy(io.Discard, res.Body)
	res.Body.Close()
	if res.StatusCode != 200 {
		b.Fatalf("%s %s: status %d", t.name, path, res.StatusCode)
	}
	if method == http.MethodGet && strings.HasPrefix(path, "/download") && n != size {
		b.Fatalf("short download: %d of %d", n, size)
	}
}

// BenchmarkRequest measures one small request at a time: the latency
// LoginProxy adds.
func BenchmarkRequest(b *testing.B) {
	_, targets, c := benchSetup(b)
	for _, t := range targets {
		b.Run(t.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				t.do(b, c, http.MethodGet, "/data", nil, 0)
			}
		})
	}
}

// BenchmarkRequestParallel measures throughput with concurrent clients,
// including contention on the sessions database.
func BenchmarkRequestParallel(b *testing.B) {
	_, targets, c := benchSetup(b)
	for _, t := range targets {
		b.Run(t.name, func(b *testing.B) {
			b.SetParallelism(8)
			b.RunParallel(func(pb *testing.PB) {
				for pb.Next() {
					t.do(b, c, http.MethodGet, "/data", nil, 0)
				}
			})
		})
	}
}

const bigBody = 64 << 20

// BenchmarkDownload measures streaming throughput and allocation for a
// 64 MiB response. Allocations per operation must stay far below the body
// size: bodies are streamed, never buffered.
func BenchmarkDownload(b *testing.B) {
	_, targets, c := benchSetup(b)
	for _, t := range targets[:3] {
		b.Run(t.name, func(b *testing.B) {
			b.SetBytes(bigBody)
			b.ReportAllocs()
			for b.Loop() {
				t.do(b, c, http.MethodGet, "/download?size="+strconv.Itoa(bigBody), nil, bigBody)
			}
		})
	}
}

// BenchmarkUpload measures streaming a 64 MiB request body.
func BenchmarkUpload(b *testing.B) {
	_, targets, c := benchSetup(b)
	for _, t := range targets[:3] {
		b.Run(t.name, func(b *testing.B) {
			b.SetBytes(bigBody)
			b.ReportAllocs()
			for b.Loop() {
				t.do(b, c, http.MethodPost, "/upload", io.LimitReader(zeroReader{}, bigBody), bigBody)
			}
		})
	}
}

// BenchmarkRange measures a small range read of a large resource.
func BenchmarkRange(b *testing.B) {
	_, targets, c := benchSetup(b)
	// The benchmark app ignores Range; what is measured is the cost of
	// passing the header and a short response, which is what LoginProxy
	// adds to a range request.
	for _, t := range targets[:3] {
		t.hdr = mergeHdr(t.hdr, "Range", "bytes=1000-1999")
		b.Run(t.name, func(b *testing.B) {
			for b.Loop() {
				t.do(b, c, http.MethodGet, "/download?size=1000", nil, 1000)
			}
		})
	}
}

func mergeHdr(h map[string]string, kv ...string) map[string]string {
	out := map[string]string{}
	for k, v := range h {
		out[k] = v
	}
	for i := 0; i+1 < len(kv); i += 2 {
		out[kv[i]] = kv[i+1]
	}
	return out
}
