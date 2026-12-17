package proxy

import (
	"context"
	"encoding/base64"
	"net/http"
	"strings"
	"testing"
)

func b64(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }

func unb64(t *testing.T, s string) string {
	t.Helper()
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		t.Fatalf("decoding %q: %v", s, err)
	}
	return string(b)
}

// respond makes the downstream application answer with these headers
// (name, value pairs) until the next call.
func (e *authEnv) respond(kv ...string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.respHdr = http.Header{}
	for i := 0; i < len(kv); i += 2 {
		e.respHdr.Add(kv[i], kv[i+1])
	}
}

func TestSessionVariablesFlow(t *testing.T) {
	e := newAuthEnv(t)
	e.user("arturo", "example-password")

	// A patch on the login response lands in the new session.
	e.respond("X-LoginProxy-Session-Patch", b64(`{"lang":"es"}`))
	r := e.login("vars", "arturo", "example-password", nil)
	if r.status != 200 || r.echo.Headers["X-Loginproxy-Session-Version"] != "0" ||
		unb64(t, r.echo.Headers["X-Loginproxy-Session-Data"]) != "{}" {
		t.Fatalf("login: status %d, headers %v: %s", r.status, r.echo.Headers, r.raw)
	}
	tok := r.token(cookieName)
	if r.header.Get("X-LoginProxy-Session-Patch") != "" {
		t.Error("patch header reached the client")
	}
	e.respond()

	// Forged client headers are replaced; another route of the same
	// application shares the namespace.
	r = e.req("vars2", "GET", "/", "", "", map[string]string{
		"Cookie": cookieName + "=" + tok, "X-LoginProxy-Session-Data": b64(`{"admin":true}`), "X-Session-Data": "x"})
	h := r.echo.Headers
	if unb64(t, h["X-Loginproxy-Session-Data"]) != `{"lang":"es"}` || h["X-Loginproxy-Session-Version"] != "1" || h["X-Session-Data"] != "" {
		t.Fatalf("headers %v", h)
	}

	// Merge, padding accepted, conditional on the current version.
	e.respond("X-LoginProxy-Session-Patch", base64.URLEncoding.EncodeToString([]byte(`{"ws":"projects","lang":null}`)),
		"X-LoginProxy-Session-If-Version", "1")
	if r = e.req("vars", "POST", "/x", "", "", withCookie(tok)); r.status != 200 {
		t.Fatalf("conditional patch: %d %s", r.status, r.raw)
	}
	// The same precondition is now stale: 409, and nothing changes.
	if r = e.req("vars", "POST", "/x", "", "", withCookie(tok)); r.status != http.StatusConflict {
		t.Fatalf("stale patch: %d %s", r.status, r.raw)
	}
	e.respond()
	r = e.req("vars", "GET", "/", "", "", withCookie(tok))
	if unb64(t, r.echo.Headers["X-Loginproxy-Session-Data"]) != `{"ws":"projects"}` || r.echo.Headers["X-Loginproxy-Session-Version"] != "2" {
		t.Fatalf("after patches %v", r.echo.Headers)
	}

	// Other applications in the same scope see nothing.
	r = e.req("app", "GET", "/", "", "", withCookie(tok))
	if _, ok := r.echo.Headers["X-Loginproxy-Session-Data"]; ok || r.echo.Headers["X-Auth-User-Id"] == "" {
		t.Errorf("app headers %v", r.echo.Headers)
	}

	// Logout ends the variables with the session.
	e.req("vars", "POST", "/logout", "application/json", "{}", withCookie(tok))
	if strings.Contains(e.logs.String(), "projects") {
		t.Error("variable value logged")
	}
}

func TestSessionPatchRefused(t *testing.T) {
	e := newAuthEnv(t)
	u := e.user("arturo", "example-password")
	tok := e.login("vars", "arturo", "example-password", nil).token(cookieName)
	_, secret := e.token("web", u.ID, "vars")
	big := `{"x":"` + strings.Repeat("a", 300) + `"}`

	cases := []struct {
		name, route string
		hdr         map[string]string
		resp        []string
		status      int
	}{
		{"not enabled", "app", withCookie(tok), []string{"X-LoginProxy-Session-Patch", b64(`{"a":1}`)}, 502},
		{"anonymous", "vars", nil, []string{"X-LoginProxy-Session-Patch", b64(`{"a":1}`)}, 502},
		{"access token", "vars", bearer(secret), []string{"X-LoginProxy-Session-Patch", b64(`{"a":1}`)}, 502},
		{"not base64", "vars", withCookie(tok), []string{"X-LoginProxy-Session-Patch", `{"a":1}`}, 502},
		{"nested", "vars", withCookie(tok), []string{"X-LoginProxy-Session-Patch", b64(`{"a":{"b":1}}`)}, 502},
		{"duplicate key", "vars", withCookie(tok), []string{"X-LoginProxy-Session-Patch", b64(`{"a":1,"a":2}`)}, 502},
		{"too large", "vars", withCookie(tok), []string{"X-LoginProxy-Session-Patch", b64(big)}, 502},
		{"two patches", "vars", withCookie(tok), []string{"X-LoginProxy-Session-Patch", b64(`{"a":1}`), "X_LoginProxy_Session_Patch", b64(`{"b":1}`)}, 502},
		{"bad version", "vars", withCookie(tok), []string{"X-LoginProxy-Session-Patch", b64(`{"a":1}`), "X-LoginProxy-Session-If-Version", "x"}, 502},
		{"version alone", "vars", withCookie(tok), []string{"X-LoginProxy-Session-If-Version", "0"}, 502},
		{"conflict", "vars", withCookie(tok), []string{"X-LoginProxy-Session-Patch", b64(`{"a":1}`), "X-LoginProxy-Session-If-Version", "5"}, 409},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e.respond(c.resp...)
			r := e.req(c.route, "GET", "/", "", "", c.hdr)
			if r.status != c.status || strings.Contains(r.raw, `"path"`) {
				t.Errorf("status %d, body %q", r.status, r.raw)
			}
		})
	}
	e.respond()
	v, ver, err := e.sessions.Variables(context.Background(), e.req("vars", "GET", "/", "", "", withCookie(tok)).echo.Headers["X-Auth-Session-Id"], "vars")
	if err != nil || len(v) != 0 || ver != 0 {
		t.Errorf("refused patches changed the namespace: %s v%d %v", v.Encode(), ver, err)
	}
}
