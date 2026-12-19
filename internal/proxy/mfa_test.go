package proxy

import (
	"context"
	"encoding/base32"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/arturormk/loginproxy/internal/mfakey"
	"github.com/arturormk/loginproxy/internal/protocol"
	"github.com/arturormk/loginproxy/internal/realm"
	"github.com/arturormk/loginproxy/internal/totp"
)

const mfaConfig = `
server: {listen: "127.0.0.1:9000", trusted_ingress: ["127.0.0.1"]}
mfa: {key_file: %[1]s/mfa.key}
realms: {internal: {database: %[1]s/internal.sqlite, password: {min_length: 8}, authentication: password+totp, registration: invitation}}
sessions: {database: %[1]s/sessions.sqlite}
session_scopes: {web: {realm: internal, remember_me: 30d}}
login_rate_limit: {per_ip: 50, per_account: 3, lockout: 1m}
applications:
  app:
    session_scope: web
    endpoints:
      login: "POST /login"
      logout: "POST /logout"
      password: "POST /password"
      register: "POST /register"
      mfa_setup: "GET /mfa/setup"
  other: {session_scope: web, endpoints: {login: "POST /login", mfa_setup: "GET /mfa/setup"}}
routes:
  app: {application: app, upstream: %[2]q}
  other: {application: other, upstream: %[2]q}
`

const pendingName = "__Host-lp-web-pending"

func newMFAEnv(t *testing.T) *authEnv {
	t.Helper()
	key, err := mfakey.Parse(mfakey.Generate())
	if err != nil {
		t.Fatal(err)
	}
	return buildAuthEnv(t, mfaConfig, &realm.MFAOptions{Key: key, Issuer: "Example"}, nil)
}

// browser keeps the cookies LoginProxy sets, like a browser would.
type browser struct {
	e       *authEnv
	route   string
	session string
	pending string
}

func (b *browser) send(method, path, ctype, body string) reply {
	b.e.t.Helper()
	var parts []string
	if b.session != "" {
		parts = append(parts, cookieName+"="+b.session)
	}
	if b.pending != "" {
		parts = append(parts, pendingName+"="+b.pending)
	}
	hdr := map[string]string{}
	if len(parts) > 0 {
		hdr["Cookie"] = strings.Join(parts, "; ")
	}
	rep := b.e.req(b.route, method, path, ctype, body, hdr)
	if v := rep.token(cookieName); v != "-" {
		b.session = v
	}
	if v := rep.token(pendingName); v != "-" {
		b.pending = v
	}
	return rep
}

func (b *browser) post(path, body string) reply {
	return b.send("POST", path, "application/json", body)
}

func result(rep reply) string {
	h := rep.echo.Headers
	return strings.Trim(h[protocol.HeaderResult]+" "+h[protocol.HeaderPending]+h[protocol.HeaderResultReason], " ")
}

// enroll takes a new account through its first login and returns the
// secret its app was given and its recovery codes.
func enroll(t *testing.T, e *authEnv, b *browser, name string) ([]byte, []string) {
	t.Helper()
	e.user(name, "example-password")
	if rep := b.post("/login", fmt.Sprintf(`{"username":%q,"password":"example-password"}`, name)); result(rep) != "pending totp_enrollment" {
		t.Fatalf("first step: %d %s %v", rep.status, rep.raw, rep.echo.Headers)
	}
	text := b.send("GET", "/mfa/setup?format=text", "", "")
	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ReplaceAll(strings.TrimSpace(text.raw), " ", ""))
	if text.status != 200 || err != nil || len(secret) != totp.SecretSize {
		t.Fatalf("secret: %d %q %v", text.status, text.raw, err)
	}
	rep := b.post("/login", `{"otp":"`+totp.Code(secret, totp.Step(time.Now()))+`"}`)
	if result(rep) != "success" || rep.echo.Headers[protocol.HeaderRecoveryCodes] != "available" {
		t.Fatalf("confirmation: %d %s %v", rep.status, rep.raw, rep.echo.Headers)
	}
	codes := b.send("GET", "/mfa/setup?format=recovery-codes", "", "")
	list := strings.Fields(codes.raw)
	if codes.status != 200 || len(list) != realm.RecoveryCodeCount {
		t.Fatalf("recovery codes: %d %q", codes.status, codes.raw)
	}
	return secret, list
}

// nextCode returns a valid code that has not been used: the one of the
// next time step, which the clock tolerance accepts.
func nextCode(secret []byte, ahead int64) string {
	return totp.Code(secret, totp.Step(time.Now())+ahead)
}

func TestMFAEnrollmentAndLogin(t *testing.T) {
	e := newMFAEnv(t)
	b := &browser{e: e, route: "app"}
	u := e.user("ana", "example-password")

	// First step: no session and no identity, only a pending cookie.
	rep := b.post("/login", `{"username":"ana","password":"example-password","remember":true,"next":"/home"}`)
	if result(rep) != "pending totp_enrollment" || rep.echo.Headers[protocol.HeaderUserID] != "" ||
		rep.token(cookieName) != "-" || b.pending == "" {
		t.Fatalf("first step: %s %v %v", rep.raw, rep.echo.Headers, rep.header.Values("Set-Cookie"))
	}
	if c := rep.setCookie(pendingName); !strings.Contains(c, "HttpOnly") || !strings.Contains(c, "SameSite=Strict") ||
		!strings.Contains(c, "Secure") || !strings.Contains(c, "Max-Age=300") {
		t.Errorf("pending cookie %q", c)
	}
	if rep.echo.Body != `{"next":"/home"}` || rep.header.Get("Cache-Control") != "no-store" {
		t.Errorf("forwarded body %q, cache %q", rep.echo.Body, rep.header.Get("Cache-Control"))
	}

	// The setup endpoint, answered by LoginProxy itself.
	hits := e.downstreamHits()
	svg := b.send("GET", "/mfa/setup", "", "")
	if svg.status != 200 || svg.header.Get("Content-Type") != "image/svg+xml" || !strings.HasPrefix(svg.raw, "<svg") ||
		svg.header.Get("Cache-Control") != "no-store" || !strings.Contains(svg.header.Get("Content-Security-Policy"), "default-src 'none'") {
		t.Errorf("svg: %d %v %.60s", svg.status, svg.header, svg.raw)
	}
	uri := b.send("GET", "/mfa/setup?format=uri", "", "")
	parsed, err := url.Parse(strings.TrimSpace(uri.raw))
	if err != nil || parsed.Scheme != "otpauth" || parsed.Path != "/Example:ana" || parsed.Query().Get("issuer") != "Example" {
		t.Fatalf("uri %q", uri.raw)
	}
	secret, _ := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(parsed.Query().Get("secret"))
	if e.downstreamHits() != hits {
		t.Error("mfa_setup was forwarded")
	}

	// A wrong code keeps the pending login.
	rep = b.post("/login", `{"otp":"`+nextCode(secret, 5)+`"}`)
	if result(rep) != "failure invalid_code" || rep.echo.Headers[protocol.HeaderUserID] != "" {
		t.Fatalf("wrong code: %s %v", rep.raw, rep.echo.Headers)
	}
	confirm := nextCode(secret, 0)
	rep = b.post("/login", `{"otp":"`+confirm+`","next":"/home"}`)
	h := rep.echo.Headers
	if result(rep) != "success" || h[protocol.HeaderUserID] != u.ID || h[protocol.HeaderMethods] != "pwd,otp" ||
		h[protocol.HeaderRecoveryCodes] != "available" || b.session == "" || rep.token(pendingName) != "" {
		t.Fatalf("confirmation: %s %v %v", rep.raw, h, rep.header.Values("Set-Cookie"))
	}
	if rep.echo.Body != `{"next":"/home"}` || strings.Contains(rep.echo.Cookie, "lp-web") {
		t.Errorf("forwarded body %q cookie %q", rep.echo.Body, rep.echo.Cookie)
	}
	// remember from the first step applies.
	if c := rep.setCookie(cookieName); !strings.Contains(c, "Max-Age=") {
		t.Errorf("remembered session cookie %q", c)
	}

	codes := b.send("GET", "/mfa/setup?format=recovery-codes", "", "")
	if codes.status != 200 || len(strings.Fields(codes.raw)) != realm.RecoveryCodeCount || codes.header.Get("Content-Type") != "text/plain; charset=utf-8" {
		t.Errorf("recovery codes: %d %q", codes.status, codes.raw)
	}
	if again := b.send("GET", "/mfa/setup?format=recovery-codes", "", ""); again.status != 404 {
		t.Errorf("recovery codes shown twice: %d", again.status)
	}
	// The session carries its methods on ordinary requests.
	if rep := b.send("GET", "/page", "", ""); rep.echo.Headers[protocol.HeaderMethods] != "pwd,otp" {
		t.Errorf("methods on later request: %v", rep.echo.Headers)
	}

	// Later logins ask for a code.
	b2 := &browser{e: e, route: "app"}
	if rep := b2.post("/login", `{"username":"ana","password":"example-password"}`); result(rep) != "pending totp" {
		t.Fatalf("second login: %s %v", rep.raw, rep.echo.Headers)
	}
	if rep := b2.send("GET", "/mfa/setup", "", ""); rep.status != 404 {
		t.Errorf("setup outside enrollment: %d", rep.status)
	}
	// The enrollment code itself cannot be used again.
	if rep := b2.post("/login", `{"otp":"`+confirm+`"}`); result(rep) != "failure invalid_code" {
		t.Errorf("replayed code: %v", rep.echo.Headers)
	}
	rep = b2.post("/login", `{"otp":"`+nextCode(secret, 1)+`"}`)
	if result(rep) != "success" || rep.echo.Headers[protocol.HeaderMethods] != "pwd,otp" || rep.echo.Headers[protocol.HeaderRecoveryCodes] != "" {
		t.Fatalf("code login: %s %v", rep.raw, rep.echo.Headers)
	}
	if !strings.Contains(e.audit.String(), "auth.mfa_enrolled") || strings.Contains(e.logs.String(), secret32(secret)) {
		t.Error("audit missing enrollment, or secret logged")
	}
}

func secret32(s []byte) string { return totp.EncodeSecret(s) }

func TestMFARecoveryCodeReenrolls(t *testing.T) {
	e := newMFAEnv(t)
	thief := &browser{e: e, route: "app"}
	oldSecret, codes := enroll(t, e, thief, "ana")

	b := &browser{e: e, route: "app"}
	b.post("/login", `{"username":"ana","password":"example-password"}`)
	if rep := b.post("/login", `{"recovery_code":"bad"}`); result(rep) != "failure invalid_code" {
		t.Errorf("malformed recovery code: %v", rep.echo.Headers)
	}
	rep := b.post("/login", `{"recovery_code":"`+strings.ToLower(codes[0])+`"}`)
	if result(rep) != "pending totp_enrollment" || !strings.Contains(rep.setCookie(pendingName), "Max-Age=300") {
		t.Fatalf("recovery code: %s %v", rep.raw, rep.echo.Headers)
	}
	uri := b.send("GET", "/mfa/setup?format=uri", "", "")
	parsed, _ := url.Parse(strings.TrimSpace(uri.raw))
	secret, _ := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(parsed.Query().Get("secret"))
	if string(secret) == string(oldSecret) {
		t.Fatal("same secret after recovery")
	}
	// A recovery code does not confirm an enrollment.
	if rep := b.post("/login", `{"recovery_code":"`+codes[1]+`"}`); result(rep) != "failure invalid_code" {
		t.Errorf("recovery code as confirmation: %v", rep.echo.Headers)
	}
	rep = b.post("/login", `{"otp":"`+nextCode(secret, 0)+`"}`)
	if result(rep) != "success" || rep.echo.Headers[protocol.HeaderMethods] != "pwd,rec,otp" {
		t.Fatalf("re-enrollment: %s %v", rep.raw, rep.echo.Headers)
	}
	// Whoever had the lost phone may hold a session: it has ended, the new
	// one has not.
	if rep := thief.send("GET", "/", "", ""); rep.echo.Headers[protocol.HeaderUserID] != "" {
		t.Error("the other session survived the replacement")
	}
	if rep := b.send("GET", "/", "", ""); rep.echo.Headers[protocol.HeaderUserID] == "" {
		t.Error("the new session was ended")
	}
	if !strings.Contains(e.audit.String(), "sessions_revoked=1") {
		t.Error("ended sessions not audited")
	}

	// The old authenticator and the old recovery codes are gone.
	b3 := &browser{e: e, route: "app"}
	b3.post("/login", `{"username":"ana","password":"example-password"}`)
	if rep := b3.post("/login", `{"otp":"`+nextCode(oldSecret, 1)+`"}`); result(rep) != "failure invalid_code" {
		t.Errorf("old secret accepted: %v", rep.echo.Headers)
	}
	if rep := b3.post("/login", `{"recovery_code":"`+codes[2]+`"}`); result(rep) != "failure invalid_code" {
		t.Errorf("old recovery code accepted: %v", rep.echo.Headers)
	}
}

func TestMFAPendingRules(t *testing.T) {
	e := newMFAEnv(t)
	secret, _ := enroll(t, e, &browser{e: e, route: "app"}, "ana")

	// No pending login, or a forged one.
	b := &browser{e: e, route: "app"}
	if rep := b.post("/login", `{"otp":"123456"}`); result(rep) != "failure pending_expired" || rep.token(pendingName) != "-" {
		t.Errorf("without pending: %v %v", rep.echo.Headers, rep.header.Values("Set-Cookie"))
	}
	b.pending = "lpp1_" + strings.Repeat("A", 43)
	if rep := b.post("/login", `{"otp":"123456"}`); result(rep) != "failure pending_expired" || rep.token(pendingName) != "" {
		t.Errorf("forged pending: %v %v", rep.echo.Headers, rep.header.Values("Set-Cookie"))
	}

	// A pending login belongs to the application that started it.
	b.post("/login", `{"username":"ana","password":"example-password"}`)
	other := &browser{e: e, route: "other", pending: b.pending}
	if rep := other.post("/login", `{"otp":"`+nextCode(secret, 1)+`"}`); result(rep) != "failure pending_expired" {
		t.Errorf("pending used by another application: %v", rep.echo.Headers)
	}

	// Malformed steps never reach the application.
	hits := e.downstreamHits()
	for _, body := range []string{
		`{"username":"ana","password":"example-password","otp":"123456"}`,
		`{"otp":"123456","recovery_code":"ABCDE-FGHJK"}`,
		`{"otp":"123456","remember":true}`,
		`{"OTP":"123456"}`,
		`{"otp":123456}`,
		`{}`,
	} {
		if rep := b.post("/login", body); rep.status != 400 {
			t.Errorf("%s: status %d", body, rep.status)
		}
	}
	if e.downstreamHits() != hits {
		t.Error("malformed login forwarded")
	}

	// An existing session is untouched by a first step and replaced on
	// success.
	if rep := b.post("/login", `{"otp":"`+nextCode(secret, 1)+`"}`); result(rep) != "success" {
		t.Fatalf("login: %v", rep.echo.Headers)
	}
	first := b.session
	if rep := b.post("/login", `{"username":"ana","password":"example-password"}`); result(rep) != "pending totp" || b.session != first {
		t.Fatalf("relogin first step: %v", rep.echo.Headers)
	}
	if rep := b.send("GET", "/page", "", ""); rep.echo.Headers[protocol.HeaderUserID] == "" {
		t.Error("existing session ended by a first step")
	}
	// A new first step replaces the pending login.
	oldPending := b.pending
	b.post("/login", `{"username":"ana","password":"example-password"}`)
	if b.pending == oldPending {
		t.Error("pending login not replaced")
	}
	stale := &browser{e: e, route: "app", pending: oldPending}
	if rep := stale.post("/login", `{"otp":"`+nextCode(secret, 0)+`"}`); result(rep) != "failure pending_expired" {
		t.Errorf("replaced pending still usable: %v", rep.echo.Headers)
	}

	// The application cannot set the pending cookie.
	e.mu.Lock()
	e.setCookie = []string{pendingName + "=lpp1_x; Path=/"}
	e.mu.Unlock()
	if rep := b.send("GET", "/page", "", ""); rep.setCookie(pendingName) != "" {
		t.Error("downstream set the pending cookie")
	}
}

func TestMFALockout(t *testing.T) {
	e := newMFAEnv(t)
	secret, _ := enroll(t, e, &browser{e: e, route: "app"}, "ana")
	b := &browser{e: e, route: "app"}
	b.post("/login", `{"username":"ana","password":"example-password"}`)
	for i := 1; i <= 5; i++ {
		rep := b.post("/login", `{"otp":"`+nextCode(secret, 7)+`"}`)
		if result(rep) != "failure invalid_code" {
			t.Fatalf("attempt %d: %v", i, rep.echo.Headers)
		}
		if i == 5 && rep.token(pendingName) != "" {
			t.Error("exhausted pending cookie not cleared")
		}
	}
	// The pending login is used up, and the account is locked.
	if rep := b.post("/login", `{"otp":"`+nextCode(secret, 1)+`"}`); result(rep) != "failure pending_expired" {
		t.Errorf("after five failures: %v", rep.echo.Headers)
	}
	b.post("/login", `{"username":"ana","password":"example-password"}`)
	rep := b.post("/login", `{"otp":"`+nextCode(secret, 1)+`"}`)
	if rep.status != http.StatusTooManyRequests || rep.header.Get("Retry-After") == "" {
		t.Fatalf("locked account: %d %v", rep.status, rep.header)
	}
	if !strings.Contains(e.audit.String(), "reason=mfa_locked") {
		t.Error("lockout not audited")
	}
}

func TestMFAAccountChanges(t *testing.T) {
	e := newMFAEnv(t)
	ctx := context.Background()
	secret, _ := enroll(t, e, &browser{e: e, route: "app"}, "ana")
	u, _ := e.realm.UserByName(ctx, "ana")

	// Disabled between the steps.
	b := &browser{e: e, route: "app"}
	b.post("/login", `{"username":"ana","password":"example-password"}`)
	e.realm.SetStatus(ctx, u.ID, realm.StatusDisabled)
	if rep := b.post("/login", `{"otp":"`+nextCode(secret, 1)+`"}`); result(rep) != "failure invalid_credentials" || rep.token(pendingName) != "" {
		t.Errorf("disabled between steps: %v", rep.echo.Headers)
	}
	e.realm.SetStatus(ctx, u.ID, realm.StatusActive)

	// Enrollment closed for an account without a factor.
	bea := e.user("bea", "example-password")
	past := time.Now().Add(-time.Hour)
	e.realm.OpenEnrollment(ctx, bea.ID, &past)
	if rep := b.post("/login", `{"username":"bea","password":"example-password"}`); result(rep) != "failure enrollment_closed" || b.pending == "" && rep.token(pendingName) != "-" {
		t.Errorf("closed enrollment: %v", rep.echo.Headers)
	}
	// A wrong password says nothing about the factor.
	if rep := b.post("/login", `{"username":"bea","password":"wrong-password"}`); result(rep) != "failure invalid_credentials" {
		t.Errorf("wrong password: %v", rep.echo.Headers)
	}
}

func TestMFAPasswordChange(t *testing.T) {
	e := newMFAEnv(t)
	b := &browser{e: e, route: "app"}
	secret, _ := enroll(t, e, b, "ana")

	if rep := b.post("/password", `{"current_password":"example-password","new_password":"another-password"}`); rep.status != 400 {
		t.Errorf("without code: %d", rep.status)
	}
	rep := b.post("/password", `{"current_password":"example-password","new_password":"another-password","otp":"`+nextCode(secret, 6)+`"}`)
	if result(rep) != "failure invalid_code" {
		t.Errorf("wrong code: %v", rep.echo.Headers)
	}
	rep = b.post("/password", `{"current_password":"example-password","new_password":"another-password","otp":"`+nextCode(secret, 1)+`"}`)
	if result(rep) != "success" || strings.Contains(rep.echo.Body, "otp") {
		t.Fatalf("password change: %s %v", rep.echo.Body, rep.echo.Headers)
	}
	if _, err := e.realm.CheckPassword(context.Background(), "ana", "another-password"); err != nil {
		t.Errorf("new password: %v", err)
	}
}

func TestMFASetupEndpoint(t *testing.T) {
	e := newMFAEnv(t)
	b := &browser{e: e, route: "app"}
	for path, want := range map[string]int{
		"/mfa/setup":                       404,
		"/mfa/setup?format=recovery-codes": 404,
		"/mfa/setup?format=png":            400,
		"/mfa/setup?format=svg&x=1":        400,
		"/mfa/setup?format=svg&format=uri": 400,
	} {
		if rep := b.send("GET", path, "", ""); rep.status != want {
			t.Errorf("%s: %d, want %d", path, rep.status, want)
		}
	}
	// POST is not the endpoint: it goes to the application.
	if rep := b.post("/mfa/setup", `{}`); rep.status != 200 || rep.echo.Path != "/mfa/setup" {
		t.Errorf("POST: %d %+v", rep.status, rep.echo)
	}

	// A pending login of the application in its code stage shows nothing.
	enroll(t, e, &browser{e: e, route: "app"}, "ana")
	b.post("/login", `{"username":"ana","password":"example-password"}`)
	if rep := b.send("GET", "/mfa/setup?format=text", "", ""); rep.status != 404 {
		t.Errorf("secret shown outside enrollment: %d", rep.status)
	}
}

func TestMFAConcurrentConfirmation(t *testing.T) {
	e := newMFAEnv(t)
	e.user("ana", "example-password")
	b := &browser{e: e, route: "app"}
	b.post("/login", `{"username":"ana","password":"example-password"}`)
	text := b.send("GET", "/mfa/setup?format=text", "", "")
	secret, _ := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ReplaceAll(strings.TrimSpace(text.raw), " ", ""))
	code := nextCode(secret, 0)

	var wg sync.WaitGroup
	var mu sync.Mutex
	var wins []reply
	for range 6 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c := &browser{e: e, route: "app", pending: b.pending}
			rep := c.post("/login", `{"otp":"`+code+`"}`)
			if result(rep) == "success" {
				mu.Lock()
				wins = append(wins, rep)
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if len(wins) != 1 {
		t.Fatalf("%d confirmations succeeded", len(wins))
	}
	// The codes shown to the winner are the ones that work.
	winner := &browser{e: e, route: "app", session: wins[0].token(cookieName)}
	codes := strings.Fields(winner.send("GET", "/mfa/setup?format=recovery-codes", "", "").raw)
	u, _ := e.realm.UserByName(context.Background(), "ana")
	if len(codes) != realm.RecoveryCodeCount || e.realm.UseRecoveryCode(context.Background(), u.ID, codes[0]) != nil {
		t.Errorf("winner's recovery codes do not work: %v", codes)
	}
}

// Two enrollments started with the password while the account had no
// factor: once one is confirmed, the other cannot replace it.
func TestMFAEnrollmentCannotReplaceFactor(t *testing.T) {
	e := newMFAEnv(t)
	e.user("ana", "example-password")
	owner := &browser{e: e, route: "app"}
	other := &browser{e: e, route: "app"}
	owner.post("/login", `{"username":"ana","password":"example-password"}`)
	if rep := other.post("/login", `{"username":"ana","password":"example-password"}`); result(rep) != "pending totp_enrollment" {
		t.Fatalf("second enrollment: %q", result(rep))
	}
	readSecret := func(b *browser) []byte {
		text := b.send("GET", "/mfa/setup?format=text", "", "")
		s, _ := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ReplaceAll(strings.TrimSpace(text.raw), " ", ""))
		return s
	}
	ownerSecret, otherSecret := readSecret(owner), readSecret(other)
	if rep := owner.post("/login", `{"otp":"`+nextCode(ownerSecret, 0)+`"}`); result(rep) != "success" {
		t.Fatalf("owner enrollment: %q", result(rep))
	}
	rep := other.post("/login", `{"otp":"`+nextCode(otherSecret, 0)+`"}`)
	if result(rep) != "failure invalid_credentials" || !strings.Contains(rep.setCookie(pendingName), "Max-Age=0") {
		t.Fatalf("second enrollment confirmed: %q", result(rep))
	}
	u, _ := e.realm.UserByName(context.Background(), "ana")
	if e.realm.VerifyTOTP(context.Background(), u.ID, nextCode(ownerSecret, 1)) != nil {
		t.Error("owner's authenticator replaced")
	}
}
