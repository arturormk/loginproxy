package proxy

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/arturormk/loginproxy/internal/protocol"
)

// These tests cover BLUEPRINT §31 (large binary files, streaming and range
// requests): bodies must flow through LoginProxy as they arrive, never be
// collected first, and range semantics must be left to the application.

// releaser returns a channel and an idempotent function that closes it. The
// function is also registered as a test cleanup, so a blocked downstream
// handler is always released before its server is shut down.
func releaser(t *testing.T) (chan struct{}, func()) {
	ch := make(chan struct{})
	var once sync.Once
	release := func() { once.Do(func() { close(ch) }) }
	t.Cleanup(release)
	return ch, release
}

func TestUploadIsForwardedProgressively(t *testing.T) {
	const part = 1 << 20
	gotFirst, signal := releaser(t)
	e := newEnv(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := io.ReadFull(r.Body, make([]byte, part)); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		signal()
		n, _ := io.Copy(io.Discard, r.Body)
		fmt.Fprint(w, part+n)
	}), nil)

	// The client holds back the second half of the upload until the
	// downstream application has received the first half. A proxy that
	// collects the request body before forwarding it would deadlock here.
	pr, pw := io.Pipe()
	go func() {
		pw.Write(make([]byte, part))
		select {
		case <-gotFirst:
		case <-time.After(5 * time.Second):
			pw.CloseWithError(errors.New("downstream did not receive the start of the upload while it was in progress"))
			return
		}
		pw.Write(make([]byte, part))
		pw.Close()
	}()
	res := e.do("POST", "/upload", routeTo("demo"), pr)
	if body := readBody(t, res); body != strconv.Itoa(2*part) {
		t.Errorf("downstream received %s bytes", body)
	}
}

func TestUploadContentLengthPreserved(t *testing.T) {
	// Applications enforce upload limits on Content-Length before reading;
	// LoginProxy must not turn a sized upload into a chunked one.
	e := newEnv(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n, _ := io.Copy(io.Discard, r.Body)
		fmt.Fprintf(w, "%d %d %v", r.ContentLength, n, r.TransferEncoding)
	}), nil)
	const size = 4 << 20
	res := e.do("PUT", "/blob", routeTo("demo"), bytes.NewReader(make([]byte, size)))
	if got, want := readBody(t, res), fmt.Sprintf("%d %d []", size, size); got != want {
		t.Errorf("downstream saw %q, want %q", got, want)
	}
}

func TestDownloadIsForwardedProgressively(t *testing.T) {
	const total, first = 8 << 20, 1 << 20
	release, unblock := releaser(t)
	var gaveUp atomic.Bool
	e := newEnv(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Length", strconv.Itoa(total))
		w.Write(make([]byte, first))
		select {
		case <-release:
		case <-r.Context().Done():
			return
		case <-time.After(5 * time.Second):
			// Finish anyway, so that a proxy that collects responses
			// fails this test instead of hanging it.
			gaveUp.Store(true)
		}
		w.Write(make([]byte, total-first))
	}), nil)

	res := e.do("GET", "/big.bin", routeTo("demo"), nil)
	if res.ContentLength != total {
		t.Errorf("Content-Length %d", res.ContentLength)
	}
	// Most of the first megabyte must arrive while the application is still
	// holding back the rest; only small write buffers may sit in between.
	got := make(chan error, 1)
	go func() {
		_, err := io.ReadFull(res.Body, make([]byte, first/2))
		got <- err
	}()
	select {
	case err := <-got:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("download was not forwarded until the application finished it")
	}
	if gaveUp.Load() {
		t.Fatal("download was not forwarded until the application finished it")
	}
	unblock()
	n, err := io.Copy(io.Discard, res.Body)
	if err != nil || n != total-first/2 {
		t.Errorf("rest of download: %d bytes, %v", n, err)
	}
}

func TestSlowBodyOutlivesResponseHeaderTimeout(t *testing.T) {
	// response_header_timeout bounds the wait for headers only; a body that
	// takes longer to produce must not be cut off.
	e := newEnv(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		for range 6 {
			w.Write([]byte("."))
			w.(http.Flusher).Flush()
			time.Sleep(100 * time.Millisecond)
		}
	}), func(upstream string) string {
		return defaultConfig(upstream) + `
  slow:
    application: demo
    upstream: "` + upstream + `"
    response_header_timeout: 200ms
`
	})
	res := e.do("GET", "/slow", routeTo("slow"), nil)
	if body := readBody(t, res); res.StatusCode != http.StatusOK || body != "......" {
		t.Errorf("status %d, body %q", res.StatusCode, body)
	}
}

func TestClientDisconnectStopsDownstream(t *testing.T) {
	// The stream is "endless" up to a limit far beyond what socket buffers
	// hold, so that a proxy that collects responses fails instead of hanging.
	const limit = 256 << 20
	stopped := make(chan struct{})
	var exhausted atomic.Bool
	e := newEnv(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer close(stopped)
		buf := make([]byte, 32<<10)
		for sent := 0; ; sent += len(buf) {
			if sent >= limit {
				exhausted.Store(true)
				return
			}
			if _, err := w.Write(buf); err != nil {
				return
			}
			w.(http.Flusher).Flush()
			select {
			case <-r.Context().Done():
				return
			default:
			}
		}
	}), nil)

	res := e.do("GET", "/endless", routeTo("demo"), nil)
	if _, err := io.ReadFull(res.Body, make([]byte, 64<<10)); err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	select {
	case <-stopped:
		if exhausted.Load() {
			t.Fatal("the whole stream was produced before the client could read it")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("downstream kept streaming after the client went away")
	}
}

func TestRangeRequestVariants(t *testing.T) {
	content := strings.Repeat("0123456789", 100)
	modtime := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	e := newEnv(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("ETag", `"v1"`)
		http.ServeContent(w, r, "f.bin", modtime, strings.NewReader(content))
	}), nil)

	type want struct {
		status       int
		contentRange string
		body         string
	}
	tests := []struct {
		name   string
		method string
		hdr    map[string]string
		want   want
	}{
		{"suffix", "GET", map[string]string{"Range": "bytes=-5"},
			want{206, "bytes 995-999/1000", "56789"}},
		{"open ended", "GET", map[string]string{"Range": "bytes=997-"},
			want{206, "bytes 997-999/1000", "789"}},
		{"if-range current", "GET", map[string]string{"Range": "bytes=0-4", "If-Range": `"v1"`},
			want{206, "bytes 0-4/1000", "01234"}},
		{"if-range stale", "GET", map[string]string{"Range": "bytes=0-4", "If-Range": `"v0"`},
			want{200, "", content}},
		{"unsatisfiable", "GET", map[string]string{"Range": "bytes=2000-"},
			want{416, "bytes */1000", ""}},
		{"head", "HEAD", nil, want{200, "", ""}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			hdr := routeTo("demo")
			for k, v := range tc.hdr {
				hdr[k] = []string{v}
			}
			res := e.do(tc.method, "/f.bin", hdr, nil)
			body := readBody(t, res)
			if res.StatusCode != tc.want.status {
				t.Fatalf("status %d", res.StatusCode)
			}
			if got := res.Header.Get("Content-Range"); got != tc.want.contentRange {
				t.Errorf("Content-Range %q", got)
			}
			if tc.want.status != 416 && body != tc.want.body {
				t.Errorf("body %q", body)
			}
			if tc.want.status == 200 && res.Header.Get("Accept-Ranges") != "bytes" {
				t.Errorf("Accept-Ranges %q", res.Header.Get("Accept-Ranges"))
			}
		})
	}

	t.Run("multiple ranges", func(t *testing.T) {
		hdr := routeTo("demo")
		hdr["Range"] = []string{"bytes=0-1,13-15"}
		res := e.do("GET", "/f.bin", hdr, nil)
		if res.StatusCode != 206 {
			t.Fatalf("status %d", res.StatusCode)
		}
		mt, params, err := mime.ParseMediaType(res.Header.Get("Content-Type"))
		if err != nil || mt != "multipart/byteranges" {
			t.Fatalf("Content-Type %q", res.Header.Get("Content-Type"))
		}
		mr := multipart.NewReader(res.Body, params["boundary"])
		var got []string
		for {
			p, err := mr.NextPart()
			if err == io.EOF {
				break
			}
			if err != nil {
				t.Fatal(err)
			}
			b, _ := io.ReadAll(p)
			got = append(got, p.Header.Get("Content-Range")+"="+string(b))
		}
		if want := "bytes 0-1/1000=01 bytes 13-15/1000=345"; strings.Join(got, " ") != want {
			t.Errorf("parts %q", got)
		}
	})
}

// countingReader counts how many bytes of a request body the client sent.
type countingReader struct {
	r io.Reader
	n atomic.Int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n.Add(int64(n))
	return n, err
}

// expectClient waits for 100 Continue before sending a request body.
var expectClient = &http.Client{Transport: &http.Transport{
	DisableCompression: true, Proxy: nil, ExpectContinueTimeout: 10 * time.Second}}

func expectUpload(t *testing.T, url, route string, size int64, hdr map[string]string) (*http.Response, *countingReader) {
	t.Helper()
	body := &countingReader{r: io.LimitReader(zeroReader{}, size)}
	req, err := http.NewRequest("POST", url, body)
	if err != nil {
		t.Fatal(err)
	}
	req.ContentLength = size
	req.Header.Set("Expect", "100-continue")
	req.Header.Set("X-Gateway-Route", route)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	res, err := expectClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { res.Body.Close() })
	return res, body
}

func TestExpectContinue(t *testing.T) {
	const size = 16 << 20
	e := newEnv(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/too-big" {
			http.Error(w, "too big", http.StatusRequestEntityTooLarge)
			return
		}
		n, _ := io.Copy(io.Discard, r.Body)
		fmt.Fprint(w, n)
	}), nil)

	t.Run("accepted", func(t *testing.T) {
		res, sent := expectUpload(t, e.proxy.URL+"/upload", "demo", size, nil)
		if body := readBody(t, res); res.StatusCode != 200 || body != strconv.Itoa(size) {
			t.Errorf("status %d, body %q", res.StatusCode, body)
		}
		if sent.n.Load() != size {
			t.Errorf("client sent %d bytes", sent.n.Load())
		}
	})

	t.Run("refused by application", func(t *testing.T) {
		// LoginProxy must not ask for the body before the application does,
		// or every refused upload would be transferred for nothing.
		res, sent := expectUpload(t, e.proxy.URL+"/too-big", "demo", size, nil)
		if res.StatusCode != http.StatusRequestEntityTooLarge {
			t.Errorf("status %d", res.StatusCode)
		}
		if n := sent.n.Load(); n != 0 {
			t.Errorf("client was asked for %d bytes of a refused upload", n)
		}
	})
}

func TestUnauthenticatedUploadNotRead(t *testing.T) {
	e := newAuthEnv(t)
	res, sent := expectUpload(t, e.srv.URL+"/upload", "locked401", 16<<20, nil)
	if res.StatusCode != http.StatusUnauthorized {
		t.Errorf("status %d", res.StatusCode)
	}
	if n := sent.n.Load(); n != 0 {
		t.Errorf("client was asked for %d bytes of an unauthenticated upload", n)
	}
	if e.downstreamHits() != 0 {
		t.Error("unauthenticated upload reached the application")
	}
}

func TestAuthenticatedStreaming(t *testing.T) {
	content := strings.Repeat("abcdefghij", 1000)
	e := newAuthEnvWith(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user := r.Header.Get(protocol.HeaderUserID)
		switch r.Method {
		case "GET":
			w.Header().Set("X-Seen-User", user)
			http.ServeContent(w, r, "f.bin", time.Time{}, strings.NewReader(content))
		default:
			h := sha256.New()
			n, _ := io.Copy(h, r.Body)
			fmt.Fprintf(w, "%d %s %s", n, hex.EncodeToString(h.Sum(nil))[:8], user)
		}
	}))
	u := e.user("arturo", "example-password")

	// An agent uploads a large file with an access token.
	_, secret := e.token("web", u.ID)
	const size = 32 << 20
	want := sha256.New()
	io.Copy(want, io.LimitReader(zeroReader{}, size))
	res, _ := expectUpload(t, e.srv.URL+"/files", "cli", size, bearer(secret))
	if got, w := readBody(t, res), fmt.Sprintf("%d %s %s", size, hex.EncodeToString(want.Sum(nil))[:8], u.ID); got != w {
		t.Errorf("token upload: %q, want %q", got, w)
	}

	// A person downloads part of it with a browser session.
	cookie := e.login("app", "arturo", "example-password", nil).token(cookieName)
	hdr := withCookie(cookie)
	hdr["Range"] = "bytes=10-14"
	r := e.req("cli", "GET", "/files/f.bin", "", "", hdr)
	if r.status != 206 || r.raw != "abcde" || r.header.Get("Content-Range") != "bytes 10-14/10000" {
		t.Errorf("ranged download: %d %q %v", r.status, r.raw, r.header)
	}
	if r.header.Get("X-Seen-User") != u.ID || r.header.Get("Cache-Control") != "private" {
		t.Errorf("ranged download headers: %v", r.header)
	}

	// Without credentials, nothing reaches the application.
	hits := e.downstreamHits()
	if r := e.req("cli", "GET", "/files/f.bin", "", "", map[string]string{"Range": "bytes=0-1"}); r.status != 401 {
		t.Errorf("anonymous range request: %d", r.status)
	}
	if e.downstreamHits() != hits {
		t.Error("anonymous range request reached the application")
	}
}
