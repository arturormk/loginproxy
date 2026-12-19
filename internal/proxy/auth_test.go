package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/arturormk/loginproxy/internal/audit"
	"github.com/arturormk/loginproxy/internal/config"
	"github.com/arturormk/loginproxy/internal/metrics"
	"github.com/arturormk/loginproxy/internal/password"
	"github.com/arturormk/loginproxy/internal/protocol"
	"github.com/arturormk/loginproxy/internal/realm"
	"github.com/arturormk/loginproxy/internal/session"
)

// echo is what the downstream test application reports about each request.
type echo struct {
	Path      string            `json:"path"`
	Headers   map[string]string `json:"headers"`
	Cookie    string            `json:"cookie"`
	Body      string            `json:"body"`
	Auth      string            `json:"auth"`
	BodyCType string            `json:"body_ctype"`
}

type authEnv struct {
	proxy    *Proxy
	t        testing.TB
	upstream string // the downstream server's URL
	srv      *httptest.Server
	realm    *realm.Realm
	sessions *session.Manager
	logs     *syncBuf
	// audit holds only the audit records, in text form; they are also
	// in logs.
	audit   *syncBuf
	metrics *metrics.Registry
	hits    *int
	mu      *sync.Mutex
	// downstream behaviour overrides
	status    int
	setCookie []string
	respHdr   http.Header
}

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

const authConfig = `
server: {listen: "127.0.0.1:9000", trusted_ingress: ["127.0.0.1"]}
realms: {internal: {database: %[1]s/internal.sqlite, password: {min_length: 8}, registration: invitation}}
sessions: {database: %[1]s/sessions.sqlite}
session_scopes:
  web: {realm: internal, remember_me: 30d}
  other: {realm: internal}
login_rate_limit: {per_ip: 6, per_account: 3, lockout: 1m}
applications:
  app:
    session_scope: web
    trusted_origins: ["https://trusted.example"]
    endpoints:
      login: "POST /login"
      logout: "POST /logout"
      logout_all: "POST /logout-all"
      password: "POST /password"
      register: "POST /register"
  sso: {session_scope: web, endpoints: {register: "POST /signup"}}
  isolated: {session_scope: other, endpoints: {login: "POST /login"}}
  locked:
    session_scope: web
    authentication: required
    public_paths: ["/public/", "/health"]
    login_redirect: "/login"
    endpoints: {login: "POST /login"}
  locked401: {session_scope: web, authentication: required}
  plain: {}
  legacy: {session_scope: web, cross_origin_protection: endpoints}
  api: {session_scope: web, access_tokens: true, endpoints: {logout: "POST /logout", key_login: "POST /.auth/key"}}
  cli: {session_scope: web, authentication: required, access_tokens: true}
  otherapi: {session_scope: other, access_tokens: true, endpoints: {key_login: "POST /.auth/key"}}
  vars:
    session_scope: web
    access_tokens: true
    session_variables: {enabled: true, max_bytes: 256}
    endpoints: {login: "POST /login", logout: "POST /logout"}
routes:
  app: {application: app, upstream: %[2]q}
  sso: {application: sso, upstream: %[2]q}
  isolated: {application: isolated, upstream: %[2]q}
  locked: {application: locked, upstream: %[2]q}
  locked401: {application: locked401, upstream: %[2]q}
  plain: {application: plain, upstream: %[2]q}
  legacy: {application: legacy, upstream: %[2]q}
  api: {application: api, upstream: %[2]q}
  cli: {application: cli, upstream: %[2]q}
  otherapi: {application: otherapi, upstream: %[2]q}
  vars: {application: vars, upstream: %[2]q}
  vars2: {application: vars, upstream: %[2]q}
`

func newAuthEnv(t testing.TB) *authEnv { return newAuthEnvWith(t, nil) }

// newAuthEnvWith is newAuthEnv with a custom downstream handler; nil means
// the default one that echoes its view of the request as JSON.
func newAuthEnvWith(t testing.TB, downstream http.Handler) *authEnv {
	t.Helper()
	return buildAuthEnv(t, authConfig, nil, downstream)
}

// buildAuthEnv starts LoginProxy with a configuration template (%[1]s is a
// temporary directory, %[2]q the downstream URL) whose realm is "internal".
func buildAuthEnv(t testing.TB, configTemplate string, mfa *realm.MFAOptions, downstream http.Handler) *authEnv {
	t.Helper()
	e := &authEnv{t: t, hits: new(int), mu: &sync.Mutex{}, status: 200, logs: &syncBuf{}}
	ds := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		e.mu.Lock()
		*e.hits++
		if downstream != nil {
			e.mu.Unlock()
			downstream.ServeHTTP(w, r)
			return
		}
		status, cookies, extra := e.status, e.setCookie, e.respHdr.Clone()
		e.mu.Unlock()
		body, _ := io.ReadAll(r.Body)
		ec := echo{Path: r.URL.Path, Headers: map[string]string{}, Cookie: r.Header.Get("Cookie"),
			Body: string(body), BodyCType: r.Header.Get("Content-Type"), Auth: r.Header.Get("Authorization")}
		for k := range r.Header {
			if protocol.IsReserved(k) {
				ec.Headers[k] = r.Header.Get(k)
			}
		}
		for _, c := range cookies {
			w.Header().Add("Set-Cookie", c)
		}
		for k, vs := range extra {
			w.Header()[k] = vs
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		json.NewEncoder(w).Encode(ec)
	}))
	t.Cleanup(ds.Close)
	e.upstream = ds.URL

	dir := t.TempDir()
	cfg, err := config.Parse([]byte(fmt.Sprintf(configTemplate, dir, ds.URL)))
	if err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.NewTextHandler(e.logs, nil))
	hasher, _ := password.NewHasher(password.Params{Memory: 64, Iterations: 1, Parallelism: 1}, 4)
	st, _, err := realm.OpenStore(context.Background(), "internal", filepath.Join(dir, "internal.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	e.realm = realm.New("internal", st, realm.Options{
		Usernames: realm.DefaultUsernamePolicy,
		Passwords: password.Policy{MinLength: 8, MaxLength: 64},
		Hasher:    hasher, Logger: logger, MFA: mfa,
		Passkeys: realm.PasskeyOptions{Enabled: cfg.Realms["internal"].Passkeys.Enabled,
			Passwordless: cfg.Realms["internal"].Passkeys.Passwordless},
	})
	e.sessions, _, err = session.Open(context.Background(), filepath.Join(dir, "sessions.sqlite"),
		session.PoliciesFromConfig(cfg), logger)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { e.sessions.Close(); e.realm.Close() })

	e.metrics = metrics.NewRegistry()
	e.audit = &syncBuf{}
	h := New(cfg, Deps{Realms: realm.NewManager(e.realm), Sessions: e.sessions, Logger: logger,
		Audit: audit.New(io.MultiWriter(e.logs, e.audit), false, audit.ClientFull).CountInto(e.metrics), Metrics: e.metrics})
	e.proxy = h
	e.srv = httptest.NewServer(h)
	t.Cleanup(e.srv.Close)
	return e
}

func (e *authEnv) user(name, pw string) realm.User {
	e.t.Helper()
	u, err := e.realm.CreateUser(context.Background(), name, &pw)
	if err != nil {
		e.t.Fatal(err)
	}
	return u
}

type reply struct {
	status int
	header http.Header
	echo   echo
	raw    string
}

// token returns the session token set by the response, "" if cleared, or
// "-" if the response did not touch the cookie.
func (r reply) token(name string) string {
	for _, c := range r.header.Values("Set-Cookie") {
		if strings.HasPrefix(c, name+"=") {
			v, _, _ := strings.Cut(strings.TrimPrefix(c, name+"="), ";")
			return v
		}
	}
	return "-"
}

func (r reply) setCookie(name string) string {
	for _, c := range r.header.Values("Set-Cookie") {
		if strings.HasPrefix(c, name+"=") {
			return c
		}
	}
	return ""
}

// req sends a request through LoginProxy. hdr may set Cookie, Origin, etc.
func (e *authEnv) req(route, method, path, ctype, body string, hdr map[string]string) reply {
	e.t.Helper()
	r, _ := http.NewRequest(method, e.srv.URL+path, strings.NewReader(body))
	r.Header.Set("X-Gateway-Route", route)
	if ctype != "" {
		r.Header.Set("Content-Type", ctype)
	}
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	res, err := noRedirect.Do(r)
	if err != nil {
		e.t.Fatal(err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	rep := reply{status: res.StatusCode, header: res.Header, raw: string(raw)}
	json.Unmarshal(raw, &rep.echo)
	return rep
}

var noRedirect = &http.Client{
	Transport:     &http.Transport{DisableCompression: true, Proxy: nil},
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

const cookieName = "__Host-lp-web"

func withCookie(token string) map[string]string {
	return map[string]string{"Cookie": cookieName + "=" + token}
}

func (e *authEnv) login(route, username, pw string, extra map[string]string) reply {
	return e.req(route, "POST", "/login", "application/json",
		fmt.Sprintf(`{"username":%q,"password":%q}`, username, pw), extra)
}

func (e *authEnv) downstreamHits() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return *e.hits
}

func TestLoginFlow(t *testing.T) {
	e := newAuthEnv(t)
	u := e.user("arturo", "example-password")

	r := e.req("app", "POST", "/login", "application/json",
		`{"display_name":"Arturo","username":"Arturo","password":"example-password","remember":false}`,
		map[string]string{"X-Auth-Result": "forged", "Cookie": "theme=dark"})
	if r.status != 200 {
		t.Fatalf("status %d: %s", r.status, r.raw)
	}
	h := r.echo.Headers
	if h["X-Auth-Operation"] != "login" || h["X-Auth-Result"] != "success" || h["X-Auth-User-Id"] != u.ID || h["X-Auth-Session-Id"] == "" {
		t.Errorf("downstream headers %v", h)
	}
	if r.echo.Body != `{"display_name":"Arturo"}` || r.echo.BodyCType != "application/json" {
		t.Errorf("forwarded body %q (%s)", r.echo.Body, r.echo.BodyCType)
	}
	if r.echo.Cookie != "theme=dark" {
		t.Errorf("downstream cookie %q", r.echo.Cookie)
	}
	sc := r.setCookie(cookieName)
	for _, attr := range []string{"Path=/", "HttpOnly", "Secure", "SameSite=Lax"} {
		if !strings.Contains(sc, attr) {
			t.Errorf("cookie %q lacks %s", sc, attr)
		}
	}
	if strings.Contains(sc, "Max-Age") || strings.Contains(sc, "Domain") {
		t.Errorf("non-remember cookie should be a host-only session cookie: %q", sc)
	}
	if r.header.Get("Cache-Control") != "no-store" {
		t.Errorf("login response Cache-Control %q", r.header.Get("Cache-Control"))
	}
	token := r.token(cookieName)
	if strings.Contains(r.raw, token) {
		t.Error("token reached the application")
	}

	// The session authenticates later requests.
	r2 := e.req("app", "GET", "/whoami", "", "", map[string]string{"Cookie": "theme=dark; " + cookieName + "=" + token})
	if r2.echo.Headers["X-Auth-User-Id"] != u.ID || r2.echo.Headers["X-Auth-Session-Id"] != h["X-Auth-Session-Id"] {
		t.Errorf("identity %v", r2.echo.Headers)
	}
	if r2.echo.Headers["X-Auth-Operation"] != "" {
		t.Error("operation header on ordinary request")
	}
	if r2.echo.Cookie != "theme=dark" {
		t.Errorf("session cookie forwarded: %q", r2.echo.Cookie)
	}
	if r2.header.Get("Cache-Control") != "private" {
		t.Errorf("authenticated response Cache-Control %q", r2.header.Get("Cache-Control"))
	}
	if r2.token(cookieName) != "-" {
		t.Error("ordinary request touched the cookie")
	}

	// Anonymous requests carry no identity.
	r3 := e.req("app", "GET", "/whoami", "", "", nil)
	if len(r3.echo.Headers) != 0 {
		t.Errorf("anonymous headers %v", r3.echo.Headers)
	}
}

func TestFormLoginAndRememberMe(t *testing.T) {
	e := newAuthEnv(t)
	e.user("arturo", "example-password")
	r := e.req("app", "POST", "/login", "application/x-www-form-urlencoded",
		"username=arturo&password=example-password&remember=on&next=%2Fhome", nil)
	if r.echo.Headers["X-Auth-Result"] != "success" || r.echo.Body != "next=%2Fhome" {
		t.Fatalf("form login: %v %q", r.echo.Headers, r.echo.Body)
	}
	sc := r.setCookie(cookieName)
	if !strings.Contains(sc, "Max-Age=2591") && !strings.Contains(sc, "Max-Age=2592000") {
		t.Errorf("remember-me cookie should last 30 days: %q", sc)
	}
	// Remember me is unavailable in the "other" scope.
	r = e.req("isolated", "POST", "/login", "application/json",
		`{"username":"arturo","password":"example-password","remember":true}`, nil)
	if sc := r.setCookie("__Host-lp-other"); sc == "" || strings.Contains(sc, "Max-Age") {
		t.Errorf("remember me granted where disabled: %q", sc)
	}
}

func TestLoginFailure(t *testing.T) {
	e := newAuthEnv(t)
	a := e.user("arturo", "example-password")
	e.user("other", "other-password")

	for _, tc := range []struct{ user, pw string }{{"arturo", "wrong-password"}, {"nobody", "example-password"}} {
		r := e.login("app", tc.user, tc.pw, map[string]string{"X-Auth-User-Id": a.ID})
		h := r.echo.Headers
		if r.status != 200 || h["X-Auth-Result"] != "failure" || h["X-Auth-Result-Reason"] != "invalid_credentials" {
			t.Errorf("%s: %d %v", tc.user, r.status, h)
		}
		if h["X-Auth-User-Id"] != "" || h["X-Auth-Session-Id"] != "" {
			t.Errorf("%s: failed login carried identity %v", tc.user, h)
		}
		if r.echo.Body != "{}" || r.token(cookieName) != "-" {
			t.Errorf("%s: body %q, cookie %q", tc.user, r.echo.Body, r.token(cookieName))
		}
	}

	// With an existing session, a failed login carries no identity and
	// leaves the session intact.
	tok := e.login("app", "arturo", "example-password", nil).token(cookieName)
	r := e.login("app", "other", "wrong-password", withCookie(tok))
	if r.echo.Headers["X-Auth-User-Id"] != "" || r.token(cookieName) != "-" {
		t.Errorf("failed login with session: %v, cookie %q", r.echo.Headers, r.token(cookieName))
	}
	if got := e.req("app", "GET", "/", "", "", withCookie(tok)); got.echo.Headers["X-Auth-User-Id"] != a.ID {
		t.Error("existing session lost after a failed login")
	}

	logs := e.logs.String()
	if strings.Contains(logs, "wrong-password") || strings.Contains(logs, "example-password") || strings.Contains(logs, "nobody") {
		t.Errorf("credentials in logs:\n%s", logs)
	}
	if !strings.Contains(logs, "detail=unknown_user") || !strings.Contains(logs, "detail=wrong_password") {
		t.Errorf("failure reasons not audited:\n%s", logs)
	}
}

func TestReloginReplacesSession(t *testing.T) {
	e := newAuthEnv(t)
	a := e.user("arturo", "example-password")
	b := e.user("other", "other-password")

	r1 := e.login("app", "arturo", "example-password", nil)
	t1, s1 := r1.token(cookieName), r1.echo.Headers["X-Auth-Session-Id"]
	r2 := e.login("app", "arturo", "example-password", withCookie(t1))
	t2, s2 := r2.token(cookieName), r2.echo.Headers["X-Auth-Session-Id"]
	if t2 == t1 || s2 == s1 || t2 == "-" {
		t.Fatal("login did not issue a new session")
	}
	if got := e.req("app", "GET", "/", "", "", withCookie(t1)); got.echo.Headers["X-Auth-User-Id"] != "" {
		t.Error("previous session still valid")
	}

	// Logging in as someone else switches explicitly, never silently.
	r3 := e.login("app", "other", "other-password", withCookie(t2))
	if r3.echo.Headers["X-Auth-User-Id"] != b.ID {
		t.Errorf("identity after switch %v", r3.echo.Headers)
	}
	if got := e.req("app", "GET", "/", "", "", withCookie(t2)); got.echo.Headers["X-Auth-User-Id"] == a.ID {
		t.Error("first user's session survived the switch")
	}
}

func TestLogout(t *testing.T) {
	e := newAuthEnv(t)
	a := e.user("arturo", "example-password")
	r := e.login("app", "arturo", "example-password", nil)
	tok, sid := r.token(cookieName), r.echo.Headers["X-Auth-Session-Id"]

	out := e.req("app", "POST", "/logout", "", "", withCookie(tok))
	h := out.echo.Headers
	if h["X-Auth-Operation"] != "logout" || h["X-Auth-Result"] != "success" ||
		h["X-Auth-Ended-Session-Id"] != sid || h["X-Auth-Ended-User-Id"] != a.ID {
		t.Errorf("logout headers %v", h)
	}
	if h["X-Auth-User-Id"] != "" {
		t.Error("logged-out identity presented as authenticated")
	}
	if out.token(cookieName) != "" || !strings.Contains(out.setCookie(cookieName), "Max-Age=0") {
		t.Errorf("cookie not cleared: %q", out.setCookie(cookieName))
	}
	after := e.req("app", "GET", "/", "", "", withCookie(tok))
	if after.echo.Headers["X-Auth-User-Id"] != "" {
		t.Error("revoked session still authenticates")
	}
	if after.token(cookieName) != "" {
		t.Error("stale cookie not cleared on next request")
	}

	// Logging out without a session succeeds quietly.
	anon := e.req("app", "POST", "/logout", "", "", nil)
	if anon.echo.Headers["X-Auth-Result"] != "success" || anon.echo.Headers["X-Auth-Ended-Session-Id"] != "" {
		t.Errorf("anonymous logout %v", anon.echo.Headers)
	}
}

func TestLogoutAll(t *testing.T) {
	e := newAuthEnv(t)
	e.user("arturo", "example-password")
	b := e.user("other", "other-password")
	t1 := e.login("app", "arturo", "example-password", nil).token(cookieName)
	t2 := e.login("app", "arturo", "example-password", nil).token(cookieName)
	t3 := e.req("isolated", "POST", "/login", "application/json", `{"username":"arturo","password":"example-password"}`, nil).token("__Host-lp-other")
	tb := e.login("app", "other", "other-password", nil).token(cookieName)

	r := e.req("app", "POST", "/logout-all", "", "", withCookie(t1))
	if r.echo.Headers["X-Auth-Result"] != "success" || r.token(cookieName) != "" {
		t.Errorf("logout-all %v", r.echo.Headers)
	}
	for _, tok := range []string{t1, t2} {
		if e.req("app", "GET", "/", "", "", withCookie(tok)).echo.Headers["X-Auth-User-Id"] != "" {
			t.Error("session survived logout-all")
		}
	}
	if e.req("isolated", "GET", "/", "", "", map[string]string{"Cookie": "__Host-lp-other=" + t3}).echo.Headers["X-Auth-User-Id"] != "" {
		t.Error("session in another scope of the same realm survived logout-all")
	}
	if e.req("app", "GET", "/", "", "", withCookie(tb)).echo.Headers["X-Auth-User-Id"] != b.ID {
		t.Error("another user's session was revoked")
	}
	if r := e.req("app", "POST", "/logout-all", "", "", nil); r.echo.Headers["X-Auth-Result-Reason"] != "unauthenticated" {
		t.Errorf("anonymous logout-all %v", r.echo.Headers)
	}
}

func TestPasswordChange(t *testing.T) {
	e := newAuthEnv(t)
	a := e.user("arturo", "example-password")
	cur := e.login("app", "arturo", "example-password", nil)
	tok, sid := cur.token(cookieName), cur.echo.Headers["X-Auth-Session-Id"]
	other := e.login("app", "arturo", "example-password", nil).token(cookieName)

	change := func(token, current, next string) reply {
		return e.req("app", "POST", "/password", "application/json",
			fmt.Sprintf(`{"current_password":%q,"new_password":%q,"note":"x"}`, current, next), withCookie(token))
	}

	r := change(tok, "wrong-password", "brand-new-password")
	if h := r.echo.Headers; h["X-Auth-Result"] != "failure" || h["X-Auth-Result-Reason"] != "invalid_credentials" || h["X-Auth-User-Id"] != a.ID {
		t.Errorf("wrong current password: %v", h)
	}
	if r.echo.Body != `{"note":"x"}` {
		t.Errorf("passwords forwarded: %q", r.echo.Body)
	}
	r = change(tok, "example-password", "short")
	if h := r.echo.Headers; h["X-Auth-Result-Reason"] != "password_policy" || h["X-Auth-Result-Detail"] != "too_short" {
		t.Errorf("weak password: %v", h)
	}

	r = change(tok, "example-password", "brand-new-password")
	if h := r.echo.Headers; h["X-Auth-Result"] != "success" || h["X-Auth-Session-Id"] != sid {
		t.Fatalf("change: %v", h)
	}
	fresh := r.token(cookieName)
	if fresh == "-" || fresh == tok {
		t.Fatal("session token not rotated")
	}
	if e.req("app", "GET", "/", "", "", withCookie(tok)).echo.Headers["X-Auth-User-Id"] != "" {
		t.Error("old token still valid after rotation")
	}
	if got := e.req("app", "GET", "/", "", "", withCookie(fresh)).echo.Headers; got["X-Auth-Session-Id"] != sid {
		t.Errorf("rotated session lost its identity: %v", got)
	}
	if e.req("app", "GET", "/", "", "", withCookie(other)).echo.Headers["X-Auth-User-Id"] != "" {
		t.Error("other session survived the password change")
	}
	if _, err := e.realm.Authenticate(context.Background(), "arturo", "brand-new-password"); err != nil {
		t.Errorf("new password not stored: %v", err)
	}

	if r := change("", "a", "b"); r.echo.Headers["X-Auth-Result-Reason"] != "unauthenticated" || r.echo.Body != `{"note":"x"}` {
		t.Errorf("anonymous change: %v %q", r.echo.Headers, r.echo.Body)
	}
}

func TestRequiredAuthentication(t *testing.T) {
	e := newAuthEnv(t)
	e.user("arturo", "example-password")

	r := e.req("locked", "GET", "/docs/x?y=1", "", "", nil)
	if r.status != http.StatusFound || r.header.Get("Location") != "/login?next=%2Fdocs%2Fx%3Fy%3D1" {
		t.Errorf("redirect %d %q", r.status, r.header.Get("Location"))
	}
	if r := e.req("locked", "GET", "//evil.example/x", "", "", nil); r.header.Get("Location") != "/login?next=%2F" {
		t.Errorf("protocol-relative next not neutralised: %q", r.header.Get("Location"))
	}
	if r := e.req("locked", "POST", "/docs", "", "", nil); r.status != http.StatusUnauthorized {
		t.Errorf("POST status %d", r.status)
	}
	if r := e.req("locked401", "GET", "/docs", "", "", nil); r.status != http.StatusUnauthorized {
		t.Errorf("no-redirect app status %d", r.status)
	}
	before := e.downstreamHits()
	for _, path := range []string{"/public/style.css", "/health"} {
		if r := e.req("locked", "GET", path, "", "", nil); r.status != 200 {
			t.Errorf("public %s: %d", path, r.status)
		}
	}
	if r := e.req("locked", "GET", "/login", "", "", nil); r.status != 200 {
		t.Errorf("login page not reachable: %d", r.status)
	}
	if r := e.req("locked", "GET", "/healthz", "", "", nil); r.status != http.StatusFound {
		t.Errorf("/healthz should not be public: %d", r.status)
	}
	if e.downstreamHits() != before+3 {
		t.Error("unauthenticated request reached the application")
	}

	// The login endpoint is reachable, and its session unlocks the app.
	tok := e.login("locked", "arturo", "example-password", nil).token(cookieName)
	if r := e.req("locked", "GET", "/docs", "", "", withCookie(tok)); r.status != 200 || r.echo.Headers["X-Auth-User-Id"] == "" {
		t.Errorf("authenticated: %d %v", r.status, r.echo.Headers)
	}
	// Expired or revoked cookies are cleared while being refused.
	if r := e.req("locked401", "GET", "/", "", "", withCookie("lps1_"+strings.Repeat("A", 43))); r.status != 401 || r.token(cookieName) != "" {
		t.Errorf("stale cookie: %d %q", r.status, r.token(cookieName))
	}
}

func TestSingleSignOnAndIsolation(t *testing.T) {
	e := newAuthEnv(t)
	a := e.user("arturo", "example-password")
	tok := e.login("app", "arturo", "example-password", nil).token(cookieName)
	ck := map[string]string{"Cookie": cookieName + "=" + tok + "; __Host-lp-other=lps1_" + strings.Repeat("B", 43) + "; keep=1"}

	if r := e.req("sso", "GET", "/", "", "", ck); r.echo.Headers["X-Auth-User-Id"] != a.ID || r.echo.Cookie != "keep=1" {
		t.Errorf("sso app: %v cookie %q", r.echo.Headers, r.echo.Cookie)
	}
	if r := e.req("isolated", "GET", "/", "", "", ck); r.echo.Headers["X-Auth-User-Id"] != "" || r.echo.Cookie != "keep=1" {
		t.Errorf("other scope: %v cookie %q", r.echo.Headers, r.echo.Cookie)
	}
	if r := e.req("plain", "GET", "/", "", "", ck); len(r.echo.Headers) != 0 || r.echo.Cookie != "keep=1" {
		t.Errorf("plain app: %v cookie %q", r.echo.Headers, r.echo.Cookie)
	}
}

func TestCookieAmbiguityAndDownstreamCookies(t *testing.T) {
	e := newAuthEnv(t)
	e.user("arturo", "example-password")
	tok := e.login("app", "arturo", "example-password", nil).token(cookieName)

	dup := map[string]string{"Cookie": cookieName + "=" + tok + "; " + cookieName + "=lps1_" + strings.Repeat("C", 43)}
	if r := e.req("app", "GET", "/", "", "", dup); r.echo.Headers["X-Auth-User-Id"] != "" {
		t.Error("duplicated session cookie accepted")
	}

	e.mu.Lock()
	e.setCookie = []string{cookieName + "=attacker; Path=/", "__host-LP-web=x", "app=1; Path=/"}
	e.mu.Unlock()
	r := e.req("app", "GET", "/", "", "", withCookie(tok))
	got := r.header.Values("Set-Cookie")
	if len(got) != 1 || got[0] != "app=1; Path=/" {
		t.Errorf("Set-Cookie reaching client: %q", got)
	}
}

func TestCrossOriginLoginRejected(t *testing.T) {
	e := newAuthEnv(t)
	e.user("arturo", "example-password")
	self := e.srv.URL
	cases := []struct {
		hdr  map[string]string
		want int
	}{
		{map[string]string{"Sec-Fetch-Site": "cross-site"}, 403},
		{map[string]string{"Origin": "https://evil.example"}, 403},
		{map[string]string{"Sec-Fetch-Site": "same-origin"}, 200},
		{map[string]string{"Origin": self}, 200},
		{map[string]string{"Origin": "https://trusted.example", "Sec-Fetch-Site": "cross-site"}, 200},
		{nil, 200}, // non-browser client
	}
	for _, c := range cases {
		r := e.login("app", "arturo", "example-password", c.hdr)
		if r.status != c.want {
			t.Errorf("%v: status %d, want %d", c.hdr, r.status, c.want)
		}
	}
	before := e.downstreamHits()
	e.req("app", "POST", "/logout", "", "", map[string]string{"Sec-Fetch-Site": "cross-site"})
	if e.downstreamHits() != before {
		t.Error("cross-site logout reached the application")
	}
}

func TestCrossOriginSessionRequests(t *testing.T) {
	e := newAuthEnv(t)
	u := e.user("arturo", "example-password")
	cookie := e.login("app", "arturo", "example-password", nil).token(cookieName)
	_, secret := e.token("web", u.ID)
	with := func(base map[string]string, kv ...string) map[string]string {
		h := map[string]string{}
		for k, v := range base {
			h[k] = v
		}
		for i := 0; i < len(kv); i += 2 {
			h[kv[i]] = kv[i+1]
		}
		return h
	}
	session := withCookie(cookie)
	cases := []struct {
		name, route, method string
		hdr                 map[string]string
		want                int
	}{
		{"cross-site POST with session", "app", "POST", with(session, "Sec-Fetch-Site", "cross-site"), 403},
		{"same-site sibling PUT with session", "app", "PUT", with(session, "Sec-Fetch-Site", "same-site"), 403},
		{"foreign Origin DELETE with session", "app", "DELETE", with(session, "Origin", "https://evil.example"), 403},
		{"same-origin POST with session", "app", "POST", with(session, "Sec-Fetch-Site", "same-origin"), 200},
		{"own Origin POST with session", "app", "POST", with(session, "Origin", e.srv.URL), 200},
		{"trusted origin POST with session", "app", "POST", with(session, "Origin", "https://trusted.example", "Sec-Fetch-Site", "cross-site"), 200},
		{"non-browser POST with session", "app", "POST", session, 200},
		{"cross-site GET with session", "app", "GET", with(session, "Sec-Fetch-Site", "cross-site"), 200},
		{"cross-site POST, anonymous", "app", "POST", map[string]string{"Sec-Fetch-Site": "cross-site"}, 200},
		{"cross-site POST with token", "api", "POST", with(bearer(secret), "Sec-Fetch-Site", "cross-site"), 200},
		{"cross-site POST, endpoints only", "legacy", "POST", with(session, "Sec-Fetch-Site", "cross-site"), 200},
		{"cross-site WebSocket with session", "app", "GET", with(session, "Connection", "Upgrade", "Upgrade", "websocket",
			"Sec-Fetch-Site", "cross-site", "Origin", "https://evil.example"), 403},
		{"same-site sibling WebSocket with session", "app", "GET", with(session, "Connection", "Upgrade", "Upgrade", "websocket",
			"Sec-Fetch-Site", "same-site", "Origin", "https://sibling.example"), 403},
		{"WebSocket with session, Origin only", "app", "GET", with(session, "Connection", "Upgrade", "Upgrade", "websocket",
			"Origin", "https://evil.example"), 403},
		{"same-origin WebSocket with session", "app", "GET", with(session, "Connection", "Upgrade", "Upgrade", "websocket",
			"Sec-Fetch-Site", "same-origin", "Origin", e.srv.URL), 200},
		{"cross-site WebSocket with token", "api", "GET", with(bearer(secret), "Connection", "Upgrade", "Upgrade", "websocket",
			"Sec-Fetch-Site", "cross-site", "Origin", "https://sibling.example"), 200},
		{"cross-site WebSocket, anonymous", "app", "GET", map[string]string{"Connection": "Upgrade", "Upgrade": "websocket",
			"Sec-Fetch-Site": "cross-site"}, 200},
	}
	for _, c := range cases {
		before := e.downstreamHits()
		r := e.req(c.route, c.method, "/data", "text/plain", "x", c.hdr)
		if r.status != c.want {
			t.Errorf("%s: status %d, want %d", c.name, r.status, c.want)
		}
		if reached := e.downstreamHits() != before; reached != (c.want == 200) {
			t.Errorf("%s: reached application = %v", c.name, reached)
		}
	}
	// A refused request does not end the session.
	if r := e.req("app", "GET", "/data", "", "", session); r.echo.Headers["X-Auth-User-Id"] != u.ID {
		t.Error("session lost after a refused cross-origin request")
	}
}

func TestLoginRateLimit(t *testing.T) {
	e := newAuthEnv(t)
	e.user("arturo", "example-password")
	for i := range 3 {
		if r := e.login("app", "arturo", "nope-nope", nil); r.status != 200 {
			t.Fatalf("attempt %d: %d", i+1, r.status)
		}
	}
	r := e.login("app", "arturo", "example-password", nil)
	if r.status != http.StatusTooManyRequests || r.header.Get("Retry-After") == "" {
		t.Fatalf("locked account: %d %q", r.status, r.header.Get("Retry-After"))
	}
	if r := e.login("app", "ARTURO", "example-password", nil); r.status != http.StatusTooManyRequests {
		t.Error("lockout bypassed by changing case")
	}
	// Other accounts are unaffected until the per-IP limit (6 failures)
	// is reached; refused attempts do not count as failures.
	for i := range 3 {
		if r := e.login("app", "someone", "nope-nope", nil); r.status != 200 {
			t.Fatalf("other account attempt %d: %d", i+1, r.status)
		}
	}
	if r := e.login("app", "another", "nope-nope", nil); r.status != http.StatusTooManyRequests {
		t.Errorf("per-IP limit not applied: %d", r.status)
	}
}

func TestMalformedLoginRejected(t *testing.T) {
	e := newAuthEnv(t)
	cases := []struct{ ctype, body string }{
		{"application/json", `{"username":"a","password":"b"`},
		{"application/json", `{"username":"a","Password":"b"}`},
		{"application/json", `{"username":"a"}`},
		{"application/json", `{"username":"a","password":1}`},
		{"application/json", `{"username":"a","password":"b","remember":"yes"}`},
		{"text/plain", "username=a&password=b"},
	}
	for _, c := range cases {
		if r := e.req("app", "POST", "/login", c.ctype, c.body, nil); r.status < 400 || r.status >= 500 {
			t.Errorf("%s %s: status %d", c.ctype, c.body, r.status)
		}
	}
	if e.downstreamHits() != 0 {
		t.Error("malformed authentication request reached the application")
	}
}

func TestDisabledAccountLosesSession(t *testing.T) {
	e := newAuthEnv(t)
	a := e.user("arturo", "example-password")
	tok := e.login("app", "arturo", "example-password", nil).token(cookieName)
	// Disable directly in the realm, bypassing the admin API's revocation.
	e.realm.SetStatus(context.Background(), a.ID, realm.StatusDisabled)
	if r := e.req("app", "GET", "/", "", "", withCookie(tok)); r.echo.Headers["X-Auth-User-Id"] != "" {
		t.Error("disabled account still authenticated")
	}
	e.realm.SetStatus(context.Background(), a.ID, realm.StatusActive)
	if r := e.req("app", "GET", "/", "", "", withCookie(tok)); r.echo.Headers["X-Auth-User-Id"] != "" {
		t.Error("session of a disabled account came back after re-enabling")
	}
}

func TestDownstreamErrorKeepsLogin(t *testing.T) {
	e := newAuthEnv(t)
	a := e.user("arturo", "example-password")
	e.mu.Lock()
	e.status = 500
	e.mu.Unlock()
	r := e.login("app", "arturo", "example-password", nil)
	if r.status != 500 || r.token(cookieName) == "-" {
		t.Fatalf("status %d cookie %q", r.status, r.token(cookieName))
	}
	e.mu.Lock()
	e.status = 200
	e.mu.Unlock()
	if got := e.req("app", "GET", "/", "", "", withCookie(r.token(cookieName))); got.echo.Headers["X-Auth-User-Id"] != a.ID {
		t.Error("session from a login answered with 500 is not valid")
	}
}

func TestSessionStoreFailureIsNotAnonymous(t *testing.T) {
	e := newAuthEnv(t)
	e.user("arturo", "example-password")
	tok := e.login("app", "arturo", "example-password", nil).token(cookieName)
	e.sessions.Close()
	before := e.downstreamHits()
	if r := e.req("app", "GET", "/", "", "", withCookie(tok)); r.status != http.StatusServiceUnavailable {
		t.Errorf("status %d", r.status)
	}
	if r := e.login("app", "arturo", "example-password", nil); r.status != http.StatusServiceUnavailable {
		t.Errorf("login status %d", r.status)
	}
	if e.downstreamHits() != before {
		t.Error("request forwarded despite session store failure")
	}
	// Anonymous requests to optional-auth applications are unaffected.
	if r := e.req("app", "GET", "/", "", "", nil); r.status != 200 {
		t.Errorf("anonymous status %d", r.status)
	}
}

func (e *authEnv) token(scope, userID string, apps ...string) (session.AccessToken, string) {
	e.t.Helper()
	tok, secret, err := e.sessions.CreateToken(context.Background(), session.TokenRequest{
		Scope: scope, UserID: userID, Name: "test", Applications: apps})
	if err != nil {
		e.t.Fatal(err)
	}
	return tok, secret
}

func bearer(secret string) map[string]string {
	return map[string]string{"Authorization": "Bearer " + secret}
}

func TestAccessTokenAuthentication(t *testing.T) {
	e := newAuthEnv(t)
	svc, err := e.realm.CreateServiceAccount(context.Background(), "backup-agent")
	if err != nil {
		t.Fatal(err)
	}
	tok, secret := e.token("web", svc.ID)

	r := e.req("api", "GET", "/data", "", "", bearer(secret))
	h := r.echo.Headers
	if r.status != 200 || h["X-Auth-User-Id"] != svc.ID || h["X-Auth-Session-Id"] != tok.ID ||
		h["X-Auth-Credential"] != "access_token" || h["X-Auth-User-Kind"] != "service" {
		t.Fatalf("token request: %d %v", r.status, h)
	}
	if r.echo.Auth != "" || strings.Contains(r.raw, secret) {
		t.Error("access token reached the application")
	}
	if r.header.Get("Cache-Control") != "private" || r.token(cookieName) != "-" {
		t.Errorf("response headers %v", r.header)
	}
	// The session reference is stable across requests.
	if r2 := e.req("api", "GET", "/data", "", "", bearer(secret)); r2.echo.Headers["X-Auth-Session-Id"] != tok.ID {
		t.Error("token session reference changed")
	}
	// Required mode accepts the token; lower-case scheme is fine.
	if r := e.req("cli", "GET", "/x", "", "", map[string]string{"Authorization": "bearer " + secret}); r.status != 200 || r.echo.Headers["X-Auth-User-Id"] != svc.ID {
		t.Errorf("required app: %d %v", r.status, r.echo.Headers)
	}
}

func TestAccessTokenRefusals(t *testing.T) {
	e := newAuthEnv(t)
	u := e.user("arturo", "example-password")
	_, secret := e.token("web", u.ID)
	_, cliOnly := e.token("web", u.ID, "cli")
	before := e.downstreamHits()

	cases := []struct {
		name, route string
		hdr         map[string]string
		status      int
		wwwAuth     string
	}{
		{"invalid", "api", bearer("lpt1_" + strings.Repeat("A", 43)), 401, `error="invalid_token"`},
		{"malformed", "api", bearer("lpt1_short"), 401, `error="invalid_token"`},
		{"app without tokens", "app", bearer(secret), 401, `error="invalid_token"`},
		{"app without auth", "plain", bearer(secret), 401, `error="invalid_token"`},
		{"other scope", "otherapi", bearer(secret), 403, `error="insufficient_scope"`},
		{"restricted to cli", "api", bearer(cliOnly), 403, `error="insufficient_scope"`},
		{"endpoint", "api", bearer(secret), 400, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			method, path := "GET", "/"
			if c.name == "endpoint" {
				method, path = "POST", "/logout"
			}
			r := e.req(c.route, method, path, "", "", c.hdr)
			if r.status != c.status || !strings.Contains(r.header.Get("WWW-Authenticate"), c.wwwAuth) {
				t.Errorf("status %d, WWW-Authenticate %q", r.status, r.header.Get("WWW-Authenticate"))
			}
		})
	}
	if e.downstreamHits() != before {
		t.Error("a refused token request reached an application")
	}
	if r := e.req("cli", "GET", "/", "", "", nil); r.status != 401 || r.header.Get("WWW-Authenticate") != "Bearer" {
		t.Errorf("anonymous on token app: %d %q", r.status, r.header.Get("WWW-Authenticate"))
	}
	if logs := e.logs.String(); strings.Contains(logs, secret[5:]) || strings.Contains(logs, cliOnly[5:]) {
		t.Error("token secret in logs")
	}
}

func TestAuthorizationHeaderHandling(t *testing.T) {
	e := newAuthEnv(t)
	u := e.user("arturo", "example-password")
	_, secret := e.token("web", u.ID)

	// Credentials that are not LoginProxy access tokens belong to the
	// application and pass through untouched; the request is anonymous.
	for _, v := range []string{"Bearer app-issued-token", "Basic dXNlcjpwYXNz"} {
		r := e.req("api", "GET", "/", "", "", map[string]string{"Authorization": v})
		if r.status != 200 || r.echo.Auth != v || r.echo.Headers["X-Auth-User-Id"] != "" {
			t.Errorf("%s: %d auth %q headers %v", v, r.status, r.echo.Auth, r.echo.Headers)
		}
	}

	// An access token next to another Authorization value is ambiguous.
	req, _ := http.NewRequest("GET", e.srv.URL+"/", nil)
	req.Header.Set("X-Gateway-Route", "api")
	req.Header.Add("Authorization", "Bearer "+secret)
	req.Header.Add("Authorization", "Basic dXNlcjpwYXNz")
	res, err := noRedirect.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 400 {
		t.Errorf("two Authorization headers: %d", res.StatusCode)
	}
}

func TestAccessTokenWinsOverCookie(t *testing.T) {
	e := newAuthEnv(t)
	person := e.user("arturo", "example-password")
	svc, _ := e.realm.CreateServiceAccount(context.Background(), "robot")
	cookie := e.login("app", "arturo", "example-password", nil).token(cookieName)
	tok, secret := e.token("web", svc.ID)

	hdr := map[string]string{"Authorization": "Bearer " + secret, "Cookie": cookieName + "=" + cookie + "; keep=1"}
	r := e.req("api", "GET", "/", "", "", hdr)
	if r.echo.Headers["X-Auth-User-Id"] != svc.ID || r.echo.Headers["X-Auth-Session-Id"] != tok.ID || r.echo.Cookie != "keep=1" {
		t.Errorf("mixed credentials: %v cookie %q", r.echo.Headers, r.echo.Cookie)
	}
	// The cookie session is untouched and still identifies the person.
	if r := e.req("api", "GET", "/", "", "", withCookie(cookie)); r.echo.Headers["X-Auth-User-Id"] != person.ID ||
		r.echo.Headers["X-Auth-Credential"] != "session" || r.echo.Headers["X-Auth-User-Kind"] != "person" {
		t.Errorf("cookie session: %v", r.echo.Headers)
	}
}

func TestAccessTokenOfDisabledAccount(t *testing.T) {
	e := newAuthEnv(t)
	svc, _ := e.realm.CreateServiceAccount(context.Background(), "robot")
	tok, secret := e.token("web", svc.ID)
	e.realm.SetStatus(context.Background(), svc.ID, realm.StatusDisabled)
	if r := e.req("api", "GET", "/", "", "", bearer(secret)); r.status != 401 {
		t.Errorf("disabled account: %d", r.status)
	}
	e.realm.SetStatus(context.Background(), svc.ID, realm.StatusActive)
	if r := e.req("api", "GET", "/", "", "", bearer(secret)); r.status != 401 {
		t.Error("token came back after re-enabling the account")
	}
	if got, _ := e.sessions.Token(context.Background(), tok.ID); got.RevokeReason != session.ReasonUserDisabled {
		t.Errorf("revoke reason %q", got.RevokeReason)
	}
}

func TestLogoutLeavesNoIdentityFragments(t *testing.T) {
	e := newAuthEnv(t)
	e.user("arturo", "example-password")
	tok := e.login("app", "arturo", "example-password", nil).token(cookieName)
	r := e.req("app", "POST", "/logout", "", "", withCookie(tok))
	for _, k := range []string{"X-Auth-User-Id", "X-Auth-Session-Id", "X-Auth-Credential", "X-Auth-User-Kind"} {
		if v := r.echo.Headers[k]; v != "" {
			t.Errorf("%s = %q after logout", k, v)
		}
	}
	r = e.login("app", "arturo", "wrong-password", withCookie(e.login("app", "arturo", "example-password", nil).token(cookieName)))
	if len(r.echo.Headers["X-Auth-User-Kind"]) != 0 || len(r.echo.Headers["X-Auth-Credential"]) != 0 {
		t.Errorf("failed login leaked identity fragments: %v", r.echo.Headers)
	}
}
