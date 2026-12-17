package proxy

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/arturormk/loginproxy/internal/realm"
)

func (e *authEnv) invitation(req realm.InvitationRequest) (realm.Invitation, string) {
	e.t.Helper()
	if req.Lifetime == 0 {
		req.Lifetime = time.Hour
	}
	if req.MaxUses == 0 {
		req.MaxUses = 1
	}
	inv, tok, err := e.realm.CreateInvitation(context.Background(), req)
	if err != nil {
		e.t.Fatal(err)
	}
	return inv, tok
}

func (e *authEnv) register(route, path, username, pw, invitation string, hdr map[string]string) reply {
	return e.req(route, "POST", path, "application/json",
		fmt.Sprintf(`{"username":%q,"password":%q,"invitation":%q,"display_name":"New User"}`, username, pw, invitation), hdr)
}

func TestRegisterFlow(t *testing.T) {
	e := newAuthEnv(t)
	inv, tok := e.invitation(realm.InvitationRequest{})

	r := e.register("app", "/register", "newbie", "newbie-password", tok, map[string]string{"X-Auth-Invitation-Id": "forged"})
	h := r.echo.Headers
	if r.status != 200 || h["X-Auth-Operation"] != "register" || h["X-Auth-Result"] != "success" {
		t.Fatalf("status %d, headers %v: %s", r.status, h, r.raw)
	}
	u, err := e.realm.UserByName(context.Background(), "newbie")
	if err != nil {
		t.Fatal(err)
	}
	if h["X-Auth-User-Id"] != u.ID || h["X-Auth-Session-Id"] == "" || h["X-Auth-Credential"] != "session" ||
		h["X-Auth-User-Kind"] != "person" || h["X-Auth-Invitation-Id"] != inv.ID {
		t.Errorf("identity headers %v", h)
	}
	// Credentials, including the invitation token, never reach the
	// application; its own fields do.
	if r.echo.Body != `{"display_name":"New User"}` {
		t.Errorf("forwarded body %q", r.echo.Body)
	}
	if strings.Contains(r.raw, tok) || strings.Contains(e.logs.String(), tok) {
		t.Error("invitation token leaked to the application or the log")
	}
	if strings.Contains(e.logs.String(), "newbie") {
		t.Error("username logged")
	}
	token := r.token(cookieName)
	if token == "-" || token == "" || r.header.Get("Cache-Control") != "no-store" {
		t.Fatalf("no session cookie (%q), Cache-Control %q", token, r.header.Get("Cache-Control"))
	}
	if w := e.req("app", "GET", "/whoami", "", "", withCookie(token)); w.echo.Headers["X-Auth-User-Id"] != u.ID {
		t.Errorf("new session does not authenticate: %v", w.echo.Headers)
	}
	// The single-use invitation is spent.
	r = e.register("app", "/register", "second", "second-password", tok, nil)
	if r.echo.Headers["X-Auth-Result"] != "failure" || r.echo.Headers["X-Auth-Result-Reason"] != "invalid_invitation" {
		t.Errorf("reused invitation: %v", r.echo.Headers)
	}
	// Form encoding works too, with remember me.
	_, tok2 := e.invitation(realm.InvitationRequest{})
	r = e.req("app", "POST", "/register", "application/x-www-form-urlencoded",
		"username=former&password=former-password&invitation="+tok2+"&remember=on&next=%2F", nil)
	if r.echo.Headers["X-Auth-Result"] != "success" || r.echo.Body != "next=%2F" || !strings.Contains(r.setCookie(cookieName), "Max-Age") {
		t.Errorf("form registration: %v %q %q", r.echo.Headers, r.echo.Body, r.setCookie(cookieName))
	}
}

func TestRegisterFailures(t *testing.T) {
	e := newAuthEnv(t)
	existing := e.user("taken", "taken-password")
	_, tok := e.invitation(realm.InvitationRequest{MaxUses: 5})
	_, ssoOnly := e.invitation(realm.InvitationRequest{Application: "sso"})

	// A session that was present before a failed registration does not
	// appear as the identity of the failure.
	lr := e.login("app", "taken", "taken-password", nil)
	session := lr.token(cookieName)

	cases := []struct {
		name, user, pw, inv, reason, detail string
	}{
		{"no invitation", "fresh", "fresh-password", "", "invalid_invitation", ""},
		{"unknown invitation", "fresh", "fresh-password", "lpi1_" + strings.Repeat("A", 43), "invalid_invitation", ""},
		{"other application", "fresh", "fresh-password", ssoOnly, "invalid_invitation", ""},
		{"taken", "TAKEN", "fresh-password", tok, "username_unavailable", ""},
		{"bad username", "-bad-", "fresh-password", tok, "invalid_username", "invalid_characters"},
		{"short password", "fresh", "short", tok, "password_policy", "too_short"},
	}
	for _, c := range cases {
		r := e.register("app", "/register", c.user, c.pw, c.inv, withCookie(session))
		h := r.echo.Headers
		if r.status != 200 || h["X-Auth-Result"] != "failure" || h["X-Auth-Result-Reason"] != c.reason || h["X-Auth-Result-Detail"] != c.detail {
			t.Errorf("%s: status %d, headers %v", c.name, r.status, h)
		}
		if h["X-Auth-User-Id"] != "" || h["X-Auth-Session-Id"] != "" || h["X-Auth-Invitation-Id"] != "" {
			t.Errorf("%s: identity on failure %v", c.name, h)
		}
		if r.token(cookieName) != "-" {
			t.Errorf("%s: failure touched the session cookie", c.name)
		}
	}
	if w := e.req("app", "GET", "/whoami", "", "", withCookie(session)); w.echo.Headers["X-Auth-User-Id"] != existing.ID {
		t.Error("failed registration ended the existing session")
	}

	// The invitation restricted to "sso" works there, and replaces the
	// session the browser had (shared scope).
	r := e.register("sso", "/signup", "ssouser", "ssouser-password", ssoOnly, withCookie(session))
	if r.echo.Headers["X-Auth-Result"] != "success" || r.echo.Headers["X-Auth-User-Id"] == existing.ID {
		t.Fatalf("registration at sso: %v", r.echo.Headers)
	}
	if w := e.req("app", "GET", "/whoami", "", "", withCookie(session)); w.echo.Headers["X-Auth-User-Id"] != "" {
		t.Error("previous session survived a registration in the same scope")
	}

	// Malformed requests never reach the application.
	before := e.downstreamHits()
	for _, body := range []string{
		`{"username":"x","password":"y"}`,
		`{"username":"x","password":"y","invitation":5}`,
		`{"username":"x","password":"y","invitation":"a","Invitation":"b"}`,
	} {
		if r := e.req("app", "POST", "/register", "application/json", body, nil); r.status != 400 {
			t.Errorf("%s: status %d", body, r.status)
		}
	}
	if e.downstreamHits() != before {
		t.Error("malformed registration reached the application")
	}
	// Bearer tokens are not accepted at registration endpoints, and
	// cross-origin browser submissions are refused.
	if r := e.req("app", "POST", "/register", "application/json", `{}`, map[string]string{"Sec-Fetch-Site": "cross-site"}); r.status != 403 {
		t.Errorf("cross-site registration: %d", r.status)
	}
}

func TestRegisterRateLimit(t *testing.T) {
	e := newAuthEnv(t)
	// per_ip is 6 in the test configuration.
	for i := range 6 {
		r := e.register("app", "/register", "guess", "guess-password", "lpi1_"+strings.Repeat(string(rune('A'+i)), 43), nil)
		if r.echo.Headers["X-Auth-Result-Reason"] != "invalid_invitation" {
			t.Fatalf("attempt %d: %d %v", i, r.status, r.echo.Headers)
		}
	}
	_, tok := e.invitation(realm.InvitationRequest{})
	r := e.register("app", "/register", "guess", "guess-password", tok, nil)
	if r.status != 429 || r.header.Get("Retry-After") == "" {
		t.Errorf("after repeated failures: %d", r.status)
	}
}
