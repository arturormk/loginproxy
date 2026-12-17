package proxy

import (
	"strings"
	"testing"

	"github.com/arturormk/loginproxy/internal/realm"
)

// Security tests for BLUEPRINT §35 that cut across features. The others
// sit with the feature they attack: forged headers and routes in
// proxy_test.go, fixation, CSRF, rate limits and token scope in
// auth_test.go, invitation replay in register_test.go and the realm
// package, session variable isolation in variables_test.go and the appapi
// package, oversized requests in the authreq package.

// TestSecretsNeverLoggedOrForwarded runs every credential-bearing
// operation with recognisable secrets and checks that none of them reaches
// the operational log, the audit log or the application, and that
// usernames are never logged.
func TestSecretsNeverLoggedOrForwarded(t *testing.T) {
	e := newAuthEnv(t)
	const (
		name     = "secret-user-name"
		pw       = "Secret-Password-One"
		newPw    = "Secret-Password-Two"
		joiner   = "secret-joiner-name"
		joinerPw = "Secret-Password-Three"
	)
	u := e.user(name, pw)
	_, invite := e.invitation(realm.InvitationRequest{})
	_, tokenSecret := e.token("web", u.ID)

	var seen []string // everything the application received
	collect := func(r reply) reply {
		seen = append(seen, r.echo.Body, r.echo.Cookie, r.echo.Auth)
		for k, v := range r.echo.Headers {
			seen = append(seen, k+": "+v)
		}
		return r
	}
	sameOrigin := map[string]string{"Sec-Fetch-Site": "same-origin"}
	cookie := collect(e.login("app", name, "wrong-password", nil)).token(cookieName)
	if cookie != "-" {
		t.Fatal("failed login set a cookie")
	}
	cookie = collect(e.login("app", name, pw, sameOrigin)).token(cookieName)
	session := withCookie(cookie)
	collect(e.req("app", "GET", "/data", "", "", session))
	collect(e.req("app", "POST", "/password", "application/json",
		`{"current_password":"`+pw+`","new_password":"`+newPw+`"}`, withCookie(cookie)))
	collect(e.req("api", "GET", "/data", "", "", bearer(tokenSecret)))
	collect(e.req("app", "GET", "/data", "", "", map[string]string{"Authorization": "Bearer lpt1_" + strings.Repeat("A", 43)}))
	collect(e.register("app", "/register", joiner, joinerPw, invite, nil))
	collect(e.register("app", "/register", joiner, joinerPw, invite, nil)) // replayed invitation
	collect(e.req("app", "POST", "/logout", "", "", sameOrigin))

	secrets := []string{pw, newPw, joinerPw, invite, tokenSecret, cookie, "lps1_", "lpt1_", "lpi1_"}
	logs := e.logs.String()
	forwarded := strings.Join(seen, "\n")
	for _, s := range secrets {
		if strings.Contains(logs, s) {
			t.Errorf("secret %.12s... in the logs", s)
		}
		if strings.Contains(forwarded, s) {
			t.Errorf("secret %.12s... forwarded to the application", s)
		}
	}
	for _, n := range []string{name, joiner} {
		if strings.Contains(logs, n) {
			t.Errorf("username %s in the logs", n)
		}
	}
	// The operations did happen and were audited.
	for _, want := range []string{
		"event=auth.login outcome=failure", "event=auth.login outcome=success",
		"event=auth.password outcome=success", "event=token.rejected outcome=refused",
		"event=auth.register outcome=success", "event=auth.register outcome=failure",
	} {
		if !strings.Contains(e.audit.String(), want) {
			t.Errorf("not audited: %s", want)
		}
	}
}

// TestIdentifiersAreNotCredentials tries to authenticate with the public
// UUIDs of a session, a user and an access token, which applications see
// and may log.
func TestIdentifiersAreNotCredentials(t *testing.T) {
	e := newAuthEnv(t)
	u := e.user("arturo", "example-password")
	r := e.login("app", "arturo", "example-password", nil)
	sessionID := r.echo.Headers["X-Auth-Session-Id"]
	tok, _ := e.token("web", u.ID)
	if sessionID == "" {
		t.Fatal("no session")
	}
	for _, c := range []struct {
		name string
		hdr  map[string]string
	}{
		{"session UUID as cookie", withCookie(sessionID)},
		{"user UUID as cookie", withCookie(u.ID)},
		{"token UUID as bearer", bearer(tok.ID)},
		{"token UUID with token prefix", bearer("lpt1_" + tok.ID)},
		{"session UUID as identity header", map[string]string{"X-Auth-Session-Id": sessionID, "X-Auth-User-Id": u.ID}},
	} {
		r := e.req("cli", "GET", "/data", "", "", c.hdr)
		if r.status != 401 {
			t.Errorf("%s: status %d, want 401", c.name, r.status)
		}
	}
}

// TestAuditTrail checks the audit records' correlation identifiers and the
// client address policy.
func TestAuditTrail(t *testing.T) {
	e := newAuthEnv(t)
	e.user("arturo", "example-password")
	r := e.login("app", "arturo", "example-password", map[string]string{"X-Request-Id": "req-42"})
	rec := e.audit.String()
	for _, want := range []string{
		"event=auth.login outcome=success", "app=app", "route=app", "realm=internal",
		"user_id=" + r.echo.Headers["X-Auth-User-Id"], "session_id=" + r.echo.Headers["X-Auth-Session-Id"],
		"client=127.0.0.1", "request_id=req-42",
	} {
		if !strings.Contains(rec, want) {
			t.Errorf("audit record lacks %s:\n%s", want, rec)
		}
	}
	// A request ID that is not an identifier is ignored, not logged.
	e.login("app", "arturo", "wrong-password", map[string]string{"X-Request-Id": "a b\" injected=1"})
	if strings.Contains(e.audit.String(), "injected") {
		t.Errorf("malformed request ID logged:\n%s", e.audit.String())
	}
	// Client-supplied header values are bounded.
	e.req("app", "POST", "/data", "", "", map[string]string{
		"Cookie": cookieName + "=" + r.token(cookieName), "Origin": "https://" + strings.Repeat("x", 5000) + ".example"})
	if strings.Contains(e.audit.String(), strings.Repeat("x", 300)) {
		t.Error("long Origin recorded in full")
	}
}

// TestMetricsCount checks that requests, rejections and audit events are
// counted, and that no metric is labelled with anything request-supplied.
func TestMetricsCount(t *testing.T) {
	e := newAuthEnv(t)
	e.user("arturo", "example-password")
	e.login("app", "arturo", "example-password", nil)
	e.login("app", "arturo", "wrong-password", nil)
	e.req("cli", "GET", "/data", "", "", nil)
	e.req("no-such-route-xyz", "GET", "/", "", "", nil)
	var b strings.Builder
	e.metrics.WriteTo(&b)
	out := b.String()
	for _, want := range []string{
		`loginproxy_http_requests_total{route="app",class="2xx"} 2`,
		`loginproxy_http_requests_total{route="cli",class="4xx"} 1`,
		`loginproxy_http_requests_total{route="none",class="4xx"} 1`,
		`loginproxy_http_rejected_total{reason="unauthenticated"} 1`,
		`loginproxy_http_rejected_total{reason="unknown_route"} 1`,
		`loginproxy_http_forwarded_total{app="app",credential="none"} 1`,
		`loginproxy_http_forwarded_total{app="app",credential="session"} 1`,
		`loginproxy_audit_events_total{event="auth.login",outcome="failure"} 1`,
		`loginproxy_audit_events_total{event="auth.login",outcome="success"} 1`,
		`loginproxy_http_response_header_seconds_count{route="app"} 2`,
		`loginproxy_http_requests_in_flight 0`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %s", want)
		}
	}
	if strings.Contains(out, "no-such-route-xyz") || strings.Contains(out, "arturo") {
		t.Errorf("request data in metric labels:\n%s", out)
	}
}
