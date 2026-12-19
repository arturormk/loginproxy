// Command refapp is a small reference downstream application used to
// exercise LoginProxy during development (BLUEPRINT §36). It is not a
// dependency of LoginProxy and must never be exposed directly to clients.
//
// Endpoints:
//
//	GET  /            index page
//	GET  /whoami      identity information received from LoginProxy (JSON)
//	GET  /headers     every request header received (JSON, for sanitisation checks)
//	GET  /protected   401 unless LoginProxy supplied an authenticated user
//	POST /upload      streams the body and reports its size and SHA-256
//	GET  /download    deterministic content of ?size= bytes, with Range support
//	GET  /events      server-sent events, ?n= ticks one second apart
//	GET  /leak        sets reserved response headers, which LoginProxy must strip
//	GET  /login       sign-in form; POST /login renders the LoginProxy result
//	POST /logout      LoginProxy logout endpoint
//	POST /logout-all  LoginProxy "log out everywhere" endpoint
//	GET  /account     password change form; POST /password renders the result
//	GET  /register    registration form; POST /register renders the result
//	GET  /enroll      form for an enrollment invitation (/enroll#lpi1_...)
//	GET  /profile     the application's own profile, created on first sight
//	GET  /prefs       the session variables received; POST /prefs sets them
//
// Configure the POST endpoints as the application's LoginProxy endpoints
// (see loginproxy.example.yaml).
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"html/template"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	headerUserID     = "X-Auth-User-Id"
	headerSessionID  = "X-Auth-Session-Id"
	headerCredential = "X-Auth-Credential"
	headerUserKind   = "X-Auth-User-Kind"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:8081", `"host:port" or "unix:/path"`)
	name := flag.String("name", "refapp", "name shown in responses, to tell instances apart")
	auth := flag.String("auth", authPassword, "the realm's authentication: password, password+totp or totp")
	passkey := flag.String("passkey", "", "path of LoginProxy's passkey endpoint, to offer passkeys (ADR 0022)")
	passwordless := flag.Bool("passwordless", false, "offer sign-in with a passkey alone (needs -passkey)")
	flag.Parse()
	switch *auth {
	case authPassword, authPasswordTOTP, authTOTP:
	default:
		log.Fatalf("-auth must be %s, %s or %s", authPassword, authPasswordTOTP, authTOTP)
	}

	mux := http.NewServeMux()
	app := &app{name: *name, auth: *auth, passkey: *passkey, passwordless: *passwordless}
	mux.HandleFunc("/", app.index)
	mux.HandleFunc("/whoami", app.whoami)
	mux.HandleFunc("/headers", app.headers)
	mux.HandleFunc("/protected", app.protected)
	mux.HandleFunc("/upload", app.upload)
	mux.HandleFunc("/download", app.download)
	mux.HandleFunc("/events", app.events)
	mux.HandleFunc("/leak", app.leak)
	mux.HandleFunc("/login", app.login)
	mux.HandleFunc("POST /logout", app.logout)
	mux.HandleFunc("POST /logout-all", app.logoutAll)
	mux.HandleFunc("GET /account", app.account)
	mux.HandleFunc("POST /password", app.password)
	mux.HandleFunc("/register", app.register)
	mux.HandleFunc("GET /enroll", app.enroll)
	mux.HandleFunc("GET /profile", app.profile)
	mux.HandleFunc("/prefs", app.prefs)

	ln, err := listenOn(*listen)
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("refapp %q listening on %s", *name, *listen)
	srv := &http.Server{Handler: logRequests(mux), ReadHeaderTimeout: 10 * time.Second}
	log.Fatal(srv.Serve(ln))
}

func listenOn(addr string) (net.Listener, error) {
	if strings.HasPrefix(addr, "unix:") {
		path := strings.TrimPrefix(addr, "unix:")
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		return net.Listen("unix", path)
	}
	return net.Listen("tcp", addr)
}

func logRequests(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		h.ServeHTTP(w, r)
		log.Printf("%s %s user=%q session=%q (%v)", r.Method, r.URL.RequestURI(),
			r.Header.Get(headerUserID), r.Header.Get(headerSessionID), time.Since(start).Round(time.Microsecond))
	})
}

type app struct {
	name         string
	auth         string
	passkey      string // LoginProxy's passkey endpoint, or empty
	passwordless bool
	profiles     profiles
}

type identity struct {
	App            string `json:"app"`
	Authenticated  bool   `json:"authenticated"`
	UserID         string `json:"user_id,omitempty"`
	SessionID      string `json:"session_id,omitempty"`
	Credential     string `json:"credential,omitempty"` // session or access_token
	UserKind       string `json:"user_kind,omitempty"`  // person or service
	Methods        string `json:"methods,omitempty"`    // pwd, otp, rec, pop, token, key
	Host           string `json:"host"`
	ForwardedFor   string `json:"forwarded_for,omitempty"`
	ForwardedProto string `json:"forwarded_proto,omitempty"`
}

func (a *app) identity(r *http.Request) identity {
	uid := r.Header.Get(headerUserID)
	return identity{
		App:            a.name,
		Authenticated:  uid != "",
		UserID:         uid,
		SessionID:      r.Header.Get(headerSessionID),
		Credential:     r.Header.Get(headerCredential),
		UserKind:       r.Header.Get(headerUserKind),
		Methods:        r.Header.Get(headerMethods),
		Host:           r.Host,
		ForwardedFor:   r.Header.Get("X-Forwarded-For"),
		ForwardedProto: r.Header.Get("X-Forwarded-Proto"),
	}
}

var indexTmpl = template.Must(template.New("index").Parse(`<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>{{.App}} · LoginProxy reference app</title>
<style>body{font:15px/1.5 system-ui,sans-serif;max-width:46rem;margin:2rem auto;padding:0 1rem}
code{background:#f2f2f2;padding:0 .25em}dt{font-weight:600}</style></head>
<body>
<h1>{{.App}}</h1>
<p>{{if .Authenticated}}Authenticated as user <code>{{.UserID}}</code>{{else}}Anonymous request{{end}}
{{if .SessionID}} in session <code>{{.SessionID}}</code>{{end}}.</p>
<dl>
<dt><a href="whoami">whoami</a></dt><dd>Identity metadata received from LoginProxy.</dd>
<dt><a href="headers">headers</a></dt><dd>All request headers received; reserved headers must never appear unless LoginProxy set them.</dd>
<dt><a href="protected">protected</a></dt><dd>Requires an authenticated user.</dd>
<dt><a href="download?size=10485760">download</a></dt><dd>10 MiB of generated data; supports Range requests.</dd>
<dt><a href="events?n=5">events</a></dt><dd>Five server-sent events, one per second.</dd>
<dt><a href="leak">leak</a></dt><dd>Sets reserved response headers that LoginProxy must remove.</dd>
<dt><a href="prefs">prefs</a></dt><dd>Session variables; <code>POST prefs</code> with form fields sets them.</dd>
</dl>
<p>{{if .Authenticated}}<a href="/account">Account</a>
<form method="post" action="/logout" style="display:inline"><button>Sign out</button></form>
{{else}}<a href="/login">Sign in</a>{{end}}</p>
<p><code>POST upload</code> streams the request body and reports its size and SHA-256;
try <code>curl --data-binary @file</code>.</p>
</body></html>
`))

func (a *app) index(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = indexTmpl.Execute(w, a.identity(r))
}

func writeJSON(w http.ResponseWriter, code int, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

func (a *app) whoami(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, a.identity(r))
}

func (a *app) headers(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"app":     a.name,
		"method":  r.Method,
		"uri":     r.RequestURI,
		"host":    r.Host,
		"headers": r.Header,
	})
}

func (a *app) protected(w http.ResponseWriter, r *http.Request) {
	id := a.identity(r)
	if !id.Authenticated {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "authentication required"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"message": "welcome", "user_id": id.UserID})
}

func (a *app) upload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost && r.Method != http.MethodPut {
		w.Header().Set("Allow", "POST, PUT")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	h := sha256.New()
	start := time.Now()
	n, err := io.Copy(h, r.Body)
	if err != nil {
		http.Error(w, "upload interrupted", http.StatusBadRequest)
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"bytes":   n,
		"sha256":  hex.EncodeToString(h.Sum(nil)),
		"seconds": time.Since(start).Seconds(),
	})
}

func (a *app) download(w http.ResponseWriter, r *http.Request) {
	size, err := strconv.ParseInt(r.URL.Query().Get("size"), 10, 64)
	if err != nil || size < 0 || size > 64<<30 {
		size = 1 << 20
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("ETag", fmt.Sprintf(`"gen-%d"`, size))
	http.ServeContent(w, r, "", time.Time{}, &generated{size: size})
}

// generated is a deterministic io.ReadSeeker of the given size, so that
// downloads and range requests can be verified without storing files.
type generated struct {
	size, off int64
}

func (g *generated) Read(p []byte) (int, error) {
	if g.off >= g.size {
		return 0, io.EOF
	}
	if rem := g.size - g.off; int64(len(p)) > rem {
		p = p[:rem]
	}
	for i := range p {
		p[i] = byte((g.off + int64(i)) % 251)
	}
	g.off += int64(len(p))
	return len(p), nil
}

func (g *generated) Seek(offset int64, whence int) (int64, error) {
	switch whence {
	case io.SeekStart:
	case io.SeekCurrent:
		offset += g.off
	case io.SeekEnd:
		offset += g.size
	default:
		return 0, errors.New("invalid whence")
	}
	if offset < 0 {
		return 0, errors.New("negative position")
	}
	g.off = offset
	return offset, nil
}

func (a *app) events(w http.ResponseWriter, r *http.Request) {
	n, err := strconv.Atoi(r.URL.Query().Get("n"))
	if err != nil || n <= 0 || n > 3600 {
		n = 10
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for i := 1; i <= n; i++ {
		fmt.Fprintf(w, "id: %d\ndata: {\"tick\":%d,\"app\":%q}\n\n", i, i, a.name)
		flusher.Flush()
		if i == n {
			break
		}
		select {
		case <-ticker.C:
		case <-r.Context().Done():
			return
		}
	}
}

func (a *app) leak(w http.ResponseWriter, r *http.Request) {
	w.Header().Set(headerUserID, "downstream-must-not-set-this")
	w.Header().Set("X-Session-Patch", `{"leaked":true}`)
	w.Header().Set("X-Loginproxy-Internal", "leak")
	w.Header().Set("X-Refapp", "this header should reach the client")
	writeJSON(w, http.StatusOK, map[string]string{
		"message": "check the response headers: only X-Refapp should be present",
	})
}
