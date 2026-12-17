package proxy

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/arturormk/loginproxy/internal/audit"
	"github.com/arturormk/loginproxy/internal/config"
	"github.com/arturormk/loginproxy/internal/protocol"
)

// recorder is a downstream server that remembers the last request headers.
type recorder struct {
	mu   sync.Mutex
	last *http.Request
	hits int
}

func (rec *recorder) record(r *http.Request) {
	rec.mu.Lock()
	defer rec.mu.Unlock()
	rec.last = r.Clone(r.Context())
	rec.hits++
}

func (rec *recorder) get() (*http.Request, int) {
	rec.mu.Lock()
	defer rec.mu.Unlock()
	return rec.last, rec.hits
}

type env struct {
	t       *testing.T
	proxy   *httptest.Server
	rec     *recorder
	logBuf  *bytes.Buffer
	logMu   *sync.Mutex
	handler http.Handler
}

// newEnv starts a downstream server with the given handler (or a default
// one that echoes its view of the request) and a LoginProxy in front of it.
func newEnv(t *testing.T, downstream http.Handler, configure func(upstream string) string) *env {
	t.Helper()
	rec := &recorder{}
	if downstream == nil {
		downstream = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprintf(w, "path=%s query=%s host=%s", r.URL.Path, r.URL.RawQuery, r.Host)
		})
	}
	ds := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec.record(r)
		downstream.ServeHTTP(w, r)
	}))
	t.Cleanup(ds.Close)

	yaml := defaultConfig(ds.URL)
	if configure != nil {
		yaml = configure(ds.URL)
	}
	cfg, err := config.Parse([]byte(yaml))
	if err != nil {
		t.Fatal(err)
	}
	buf := &bytes.Buffer{}
	mu := &sync.Mutex{}
	logger := slog.New(slog.NewTextHandler(lockedWriter{mu, buf}, nil))
	h := New(cfg, Deps{Logger: logger, Audit: audit.New(lockedWriter{mu, buf}, false, audit.ClientFull)})
	ps := httptest.NewServer(h)
	t.Cleanup(ps.Close)
	return &env{t: t, proxy: ps, rec: rec, logBuf: buf, logMu: mu, handler: h}
}

type lockedWriter struct {
	mu *sync.Mutex
	w  io.Writer
}

func (l lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

func defaultConfig(upstream string) string {
	return fmt.Sprintf(`
server:
  listen: "127.0.0.1:9000"
  trusted_ingress: ["127.0.0.1", "::1"]
applications:
  demo: {}
routes:
  demo:
    application: demo
    upstream: %q
  prefixed:
    application: demo
    upstream: "%s/base"
`, upstream, upstream)
}

// client never adds Accept-Encoding, so tests see exactly what they send.
var client = &http.Client{Transport: &http.Transport{DisableCompression: true, Proxy: nil}}

func (e *env) do(method, path string, hdr http.Header, body io.Reader) *http.Response {
	e.t.Helper()
	req, err := http.NewRequest(method, e.proxy.URL+path, body)
	if err != nil {
		e.t.Fatal(err)
	}
	for k, vs := range hdr {
		req.Header[k] = vs // bypass canonicalisation on purpose
	}
	res, err := client.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(func() { res.Body.Close() })
	return res
}

func routeTo(id string) http.Header { return http.Header{"X-Gateway-Route": {id}} }

func readBody(t *testing.T, res *http.Response) string {
	t.Helper()
	b, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestForwardsToConfiguredRoute(t *testing.T) {
	e := newEnv(t, nil, nil)
	res := e.do("GET", "/a/b%2Fc?x=1&y=2", routeTo("demo"), nil)
	if res.StatusCode != 200 {
		t.Fatalf("status %d", res.StatusCode)
	}
	got := readBody(t, res)
	want := fmt.Sprintf("path=/a/b/c query=x=1&y=2 host=%s", strings.TrimPrefix(e.proxy.URL, "http://"))
	if got != want {
		t.Errorf("body %q, want %q", got, want)
	}
	last, _ := e.rec.get()
	if last.URL.RawPath != "/a/b%2Fc" {
		t.Errorf("escaped path not preserved: %q", last.URL.RawPath)
	}
	if last.Header.Get("User-Agent") != "Go-http-client/1.1" {
		// The test client's user agent must pass through unchanged.
		t.Errorf("user agent %q", last.Header.Get("User-Agent"))
	}
}

func TestPathPrefix(t *testing.T) {
	e := newEnv(t, nil, nil)
	got := readBody(t, e.do("GET", "/x", routeTo("prefixed"), nil))
	if !strings.HasPrefix(got, "path=/base/x ") {
		t.Errorf("body %q", got)
	}
}

func TestRouteResolutionFailures(t *testing.T) {
	e := newEnv(t, nil, nil)
	cases := []struct {
		name string
		hdr  http.Header
		want int
	}{
		{"missing", nil, 404},
		{"unknown", routeTo("nope"), 404},
		{"case differs", routeTo("DEMO"), 404},
		{"comma list", routeTo("demo,demo"), 404},
		{"duplicated", http.Header{"X-Gateway-Route": {"demo", "demo"}}, 400},
		{"duplicated by case", http.Header{"X-Gateway-Route": {"demo"}, "x-gateway-route": {"demo"}}, 400},
		{"underscore alias", http.Header{"X-Gateway-Route": {"demo"}, "X_Gateway_Route": {"prefixed"}}, 400},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			res := e.do("GET", "/", c.hdr, nil)
			if res.StatusCode != c.want {
				t.Errorf("status %d, want %d", res.StatusCode, c.want)
			}
			if res.Header.Get("Cache-Control") != "no-store" {
				t.Error("error response is cacheable")
			}
		})
	}
	if _, hits := e.rec.get(); hits != 0 {
		t.Errorf("downstream received %d requests", hits)
	}
}

func TestUntrustedIngressRefused(t *testing.T) {
	e := newEnv(t, nil, func(up string) string {
		return strings.Replace(defaultConfig(up), `["127.0.0.1", "::1"]`, `["10.0.0.0/8"]`, 1)
	})
	res := e.do("GET", "/", routeTo("demo"), nil)
	if res.StatusCode != http.StatusForbidden {
		t.Errorf("status %d, want 403", res.StatusCode)
	}
	if _, hits := e.rec.get(); hits != 0 {
		t.Error("untrusted request reached downstream")
	}
}

func TestForgedHeadersRemoved(t *testing.T) {
	e := newEnv(t, nil, nil)
	hdr := routeTo("demo")
	forged := []string{
		"X-Auth-User-Id", "x-auth-user-id", "X_Auth_User_Id", "x_auth_session_id",
		"X-Auth-Session-Id", "X-Session-Data", "X-Session-Version", "X_Session_Data",
		"X-LoginProxy-Result", "X-Loginproxy-Anything",
	}
	for _, h := range forged {
		hdr[h] = []string{"forged"}
	}
	hdr["X-Gateway-Route"] = []string{"demo"}
	hdr["X-App-Header"] = []string{"kept"}
	hdr["Authorization"] = []string{"Basic kept"}
	hdr["Cookie"] = []string{"app=kept"}
	e.do("GET", "/", hdr, nil)

	last, _ := e.rec.get()
	for name, vs := range last.Header {
		if protocol.IsReserved(name) || protocol.SameName(name, "X-Gateway-Route") {
			t.Errorf("header %s: %v reached downstream", name, vs)
		}
		for _, v := range vs {
			if v == "forged" {
				t.Errorf("forged value reached downstream in %s", name)
			}
		}
	}
	for _, h := range []string{"X-App-Header", "Authorization", "Cookie"} {
		if last.Header.Get(h) == "" {
			t.Errorf("unrelated header %s was removed", h)
		}
	}
}

func TestForwardingMetadata(t *testing.T) {
	e := newEnv(t, nil, nil)

	// The trusted ingress reports the client as the last X-Forwarded-For
	// entry; earlier entries are client-controlled and must be dropped.
	e.do("GET", "/", http.Header{
		"X-Gateway-Route":   {"demo"},
		"X-Forwarded-For":   {"6.6.6.6, 203.0.113.7"},
		"X-Forwarded-Proto": {"https"},
		"X-Forwarded-Host":  {"evil.example"},
		"Forwarded":         {"for=6.6.6.6;proto=http"},
		"X-Real-Ip":         {"6.6.6.6"},
		"X_Forwarded_For":   {"6.6.6.6"},
	}, nil)
	last, _ := e.rec.get()
	if got := last.Header.Values("X-Forwarded-For"); len(got) != 1 || got[0] != "203.0.113.7" {
		t.Errorf("X-Forwarded-For = %q", got)
	}
	if got := last.Header.Get("X-Forwarded-Proto"); got != "https" {
		t.Errorf("X-Forwarded-Proto = %q", got)
	}
	if got := last.Header.Get("X-Forwarded-Host"); got != strings.TrimPrefix(e.proxy.URL, "http://") {
		t.Errorf("X-Forwarded-Host = %q", got)
	}
	for _, h := range []string{"Forwarded", "X-Real-Ip", "X_Forwarded_For"} {
		if _, ok := last.Header[h]; ok {
			t.Errorf("%s reached downstream", h)
		}
	}

	// Without X-Forwarded-For the connected peer is the client.
	e.do("GET", "/", http.Header{"X-Gateway-Route": {"demo"}, "X-Forwarded-Proto": {"gopher"}}, nil)
	last, _ = e.rec.get()
	if got := last.Header.Get("X-Forwarded-For"); got != "127.0.0.1" {
		t.Errorf("X-Forwarded-For = %q", got)
	}
	if got := last.Header.Get("X-Forwarded-Proto"); got != "http" {
		t.Errorf("invalid proto not replaced: %q", got)
	}
}

func TestNoAddedCompression(t *testing.T) {
	e := newEnv(t, nil, nil)
	e.do("GET", "/", routeTo("demo"), nil)
	last, _ := e.rec.get()
	if ae := last.Header.Get("Accept-Encoding"); ae != "" {
		t.Errorf("proxy added Accept-Encoding %q", ae)
	}
}

func TestResponseHeadersSanitised(t *testing.T) {
	e := newEnv(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Auth-User-Id", "leak")
		w.Header()["X_Session_Patch"] = []string{`{"a":1}`}
		w.Header().Set("X-Loginproxy-Thing", "leak")
		w.Header().Set("X-App", "kept")
		w.WriteHeader(201)
	}), nil)
	res := e.do("GET", "/", routeTo("demo"), nil)
	if res.StatusCode != 201 {
		t.Errorf("status %d", res.StatusCode)
	}
	for name := range res.Header {
		if protocol.IsReserved(name) {
			t.Errorf("reserved response header %s reached the client", name)
		}
	}
	if res.Header.Get("X-App") != "kept" {
		t.Error("application response header removed")
	}
}

func TestConnectionTokensCannotTargetReservedHeaders(t *testing.T) {
	h := http.Header{
		"Connection":     {"keep-alive, X-Auth-User-Id", "x_session_data,X-Custom"},
		"X-Auth-User-Id": {"x"},
		"X-Custom":       {"y"},
	}
	sanitizeRequestHeaders(h, "X-Gateway-Route")
	if got := h.Get("Connection"); got != "keep-alive, X-Custom" {
		t.Errorf("Connection = %q", got)
	}
	h = http.Header{"Connection": {"X-Auth-User-Id"}}
	sanitizeRequestHeaders(h, "X-Gateway-Route")
	if _, ok := h["Connection"]; ok {
		t.Error("empty Connection header kept")
	}
}

func TestLargeUploadStreams(t *testing.T) {
	e := newEnv(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := sha256.New()
		n, _ := io.Copy(h, r.Body)
		fmt.Fprintf(w, "%d %s", n, hex.EncodeToString(h.Sum(nil)))
	}), nil)
	const size = 64 << 20
	src := io.LimitReader(zeroReader{}, size)
	want := sha256.New()
	io.Copy(want, io.LimitReader(zeroReader{}, size))
	res := e.do("POST", "/upload", routeTo("demo"), src)
	got := readBody(t, res)
	if got != fmt.Sprintf("%d %s", size, hex.EncodeToString(want.Sum(nil))) {
		t.Errorf("upload mismatch: %s", got)
	}
}

type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = 0
	}
	return len(p), nil
}

func TestRangeAndConditionalRequests(t *testing.T) {
	content := strings.Repeat("0123456789", 100)
	modtime := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	e := newEnv(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("ETag", `"v1"`)
		http.ServeContent(w, r, "f.txt", modtime, strings.NewReader(content))
	}), nil)

	hdr := routeTo("demo")
	hdr["Range"] = []string{"bytes=10-19"}
	res := e.do("GET", "/f.txt", hdr, nil)
	if res.StatusCode != http.StatusPartialContent {
		t.Fatalf("status %d", res.StatusCode)
	}
	if res.Header.Get("Content-Range") != "bytes 10-19/1000" {
		t.Errorf("Content-Range %q", res.Header.Get("Content-Range"))
	}
	if body := readBody(t, res); body != "0123456789" {
		t.Errorf("body %q", body)
	}

	hdr = routeTo("demo")
	hdr["If-None-Match"] = []string{`"v1"`}
	if res := e.do("GET", "/f.txt", hdr, nil); res.StatusCode != http.StatusNotModified {
		t.Errorf("conditional status %d", res.StatusCode)
	}
}

func TestServerSentEventsAreNotBuffered(t *testing.T) {
	release := make(chan struct{})
	e := newEnv(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, "data: first\n\n")
		w.(http.Flusher).Flush()
		<-release
		fmt.Fprint(w, "data: second\n\n")
	}), nil)
	defer close(release)

	res := e.do("GET", "/events", routeTo("demo"), nil)
	line := make(chan string, 1)
	go func() {
		l, _ := bufio.NewReader(res.Body).ReadString('\n')
		line <- l
	}()
	select {
	case l := <-line:
		if l != "data: first\n" {
			t.Errorf("first line %q", l)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("first event was not delivered while the stream was open")
	}
}

func TestProtocolUpgrade(t *testing.T) {
	e := newEnv(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Upgrade") != "echo" {
			http.Error(w, "no upgrade", 400)
			return
		}
		conn, brw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		brw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: echo\r\nX-Auth-User-Id: leak\r\n\r\n")
		brw.Flush()
		line, _ := brw.ReadString('\n')
		brw.WriteString("echo:" + line)
		brw.Flush()
	}), nil)

	conn, err := net.Dial("tcp", strings.TrimPrefix(e.proxy.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	fmt.Fprint(conn, "GET /ws HTTP/1.1\r\nHost: example\r\nX-Gateway-Route: demo\r\nConnection: Upgrade\r\nUpgrade: echo\r\nX-Auth-User-Id: forged\r\n\r\n")
	br := bufio.NewReader(conn)
	res, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.StatusCode != 101 {
		t.Fatalf("status %d", res.StatusCode)
	}
	if res.Header.Get("X-Auth-User-Id") != "" {
		t.Error("reserved header leaked in upgrade response")
	}
	fmt.Fprint(conn, "hello\n")
	line, _ := br.ReadString('\n')
	if line != "echo:hello\n" {
		t.Errorf("echo %q", line)
	}
	last, _ := e.rec.get()
	if last.Header.Get("X-Auth-User-Id") != "" {
		t.Error("forged header reached downstream on upgrade")
	}
}

func TestUnixSocketUpstream(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "ds.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "via unix ", r.URL.Path)
	})}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })

	e := newEnv(t, nil, func(string) string {
		return fmt.Sprintf(`
server: {listen: "127.0.0.1:9000", trusted_ingress: ["127.0.0.1"]}
applications: {demo: {}}
routes: {demo: {application: demo, upstream: "unix:%s"}}
`, sock)
	})
	if got := readBody(t, e.do("GET", "/p", routeTo("demo"), nil)); got != "via unix /p" {
		t.Errorf("body %q", got)
	}
}

func TestDownstreamFailures(t *testing.T) {
	// Reserve a port and close it so nothing listens there.
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	dead := ln.Addr().String()
	ln.Close()

	e := newEnv(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(500 * time.Millisecond)
	}), func(up string) string {
		return fmt.Sprintf(`
server: {listen: "127.0.0.1:9000", trusted_ingress: ["127.0.0.1"]}
applications: {demo: {}}
routes:
  dead: {application: demo, upstream: "http://%s"}
  slow: {application: demo, upstream: %q, response_header_timeout: "100ms"}
`, dead, up)
	})
	if res := e.do("GET", "/", routeTo("dead"), nil); res.StatusCode != http.StatusBadGateway {
		t.Errorf("dead upstream status %d", res.StatusCode)
	}
	if res := e.do("GET", "/", routeTo("slow"), nil); res.StatusCode != http.StatusGatewayTimeout {
		t.Errorf("slow upstream status %d", res.StatusCode)
	}
}

func TestRequestTargetForms(t *testing.T) {
	e := newEnv(t, nil, nil)
	send := func(raw string) *http.Response {
		conn, err := net.Dial("tcp", strings.TrimPrefix(e.proxy.URL, "http://"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		fmt.Fprint(conn, raw)
		res, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}

	// The asterisk form is answered by net/http itself and never forwarded.
	send("OPTIONS * HTTP/1.1\r\nHost: x\r\nX-Gateway-Route: demo\r\n\r\n")
	if _, hits := e.rec.get(); hits != 0 {
		t.Error("OPTIONS * was forwarded")
	}

	// An absolute-form target cannot select another destination.
	res := send("GET http://evil.example:1/x HTTP/1.1\r\nHost: x\r\nX-Gateway-Route: demo\r\n\r\n")
	if res.StatusCode != 200 {
		t.Fatalf("status %d", res.StatusCode)
	}
	if _, hits := e.rec.get(); hits != 1 {
		t.Error("absolute-form request did not reach the configured upstream")
	}

	// CONNECT is refused.
	res = send("CONNECT evil.example:443 HTTP/1.1\r\nHost: evil.example:443\r\nX-Gateway-Route: demo\r\n\r\n")
	if res.StatusCode != 400 {
		t.Errorf("CONNECT status %d", res.StatusCode)
	}
}

func TestDotSegmentsRejected(t *testing.T) {
	e := newEnv(t, nil, nil)
	for _, path := range []string{
		"/../secret",
		"/a/../../secret",
		"/./x",
		"/%2e%2e/secret",
		"/%2E%2E%2fsecret",
		"/..%5csecret",
		"/..;/secret",
		"/a/.",
	} {
		conn, err := net.Dial("tcp", strings.TrimPrefix(e.proxy.URL, "http://"))
		if err != nil {
			t.Fatal(err)
		}
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: x\r\nX-Gateway-Route: prefixed\r\n\r\n", path)
		res, err := http.ReadResponse(bufio.NewReader(conn), nil)
		conn.Close()
		if err != nil {
			t.Fatal(err)
		}
		if res.StatusCode != http.StatusBadRequest {
			t.Errorf("%s: status %d, want 400", path, res.StatusCode)
		}
	}
	if _, hits := e.rec.get(); hits != 0 {
		t.Errorf("downstream received %d requests", hits)
	}

	// Dots inside ordinary segment names are fine.
	got := readBody(t, e.do("GET", "/a/..b/c.d/...", routeTo("prefixed"), nil))
	if !strings.HasPrefix(got, "path=/base/a/..b/c.d/... ") {
		t.Errorf("body %q", got)
	}
}

func TestInformationalResponsesSanitised(t *testing.T) {
	e := newEnv(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Link", "</style.css>; rel=preload; as=style")
		w.Header().Set("X-Auth-User-Id", "leak")
		w.Header()["X_Session_Patch"] = []string{"leak"}
		w.WriteHeader(http.StatusEarlyHints)
		w.Header().Del("Link")
		w.Header().Del("X-Auth-User-Id")
		delete(w.Header(), "X_Session_Patch")
		fmt.Fprint(w, "done")
	}), nil)

	conn, err := net.Dial("tcp", strings.TrimPrefix(e.proxy.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	fmt.Fprint(conn, "GET / HTTP/1.1\r\nHost: x\r\nX-Gateway-Route: demo\r\n\r\n")
	br := bufio.NewReader(conn)
	hints, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	if hints.StatusCode != http.StatusEarlyHints || hints.Header.Get("Link") == "" {
		t.Fatalf("early hints not forwarded: %d %v", hints.StatusCode, hints.Header)
	}
	for name := range hints.Header {
		if protocol.IsReserved(name) {
			t.Errorf("reserved header %s leaked in 1xx response", name)
		}
	}
	final, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	if body := readBody(t, final); final.StatusCode != 200 || body != "done" {
		t.Errorf("final response %d %q", final.StatusCode, body)
	}
}

func TestResponseTrailersSanitised(t *testing.T) {
	e := newEnv(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Trailer", "X-Auth-User-Id, X-Checksum")
		w.Header().Add("Trailer", "X_Session_Patch")
		fmt.Fprint(w, "body")
		w.(http.Flusher).Flush()
		w.Header().Set("X-Auth-User-Id", "leak")
		w.Header().Set("X-Checksum", "abc")
		w.Header()["X_Session_Patch"] = []string{"leak"}
		// Undeclared trailer, sent with the TrailerPrefix mechanism.
		w.Header().Set(http.TrailerPrefix+"X-Loginproxy-Late", "leak")
	}), nil)
	res := e.do("GET", "/", routeTo("demo"), nil)
	for _, v := range res.Header.Values("Trailer") {
		if strings.Contains(strings.ToLower(v), "auth") || strings.Contains(strings.ToLower(v), "session") {
			t.Errorf("reserved trailer announced: %q", v)
		}
	}
	if body := readBody(t, res); body != "body" {
		t.Errorf("body %q", body)
	}
	if res.Trailer.Get("X-Checksum") != "abc" {
		t.Errorf("ordinary trailer lost: %v", res.Trailer)
	}
	for name := range res.Trailer {
		if protocol.IsReserved(name) {
			t.Errorf("reserved trailer %s reached the client", name)
		}
	}
}
