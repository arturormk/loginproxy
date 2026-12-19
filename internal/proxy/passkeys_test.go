package proxy

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/arturormk/loginproxy/internal/ids"
	"github.com/arturormk/loginproxy/internal/mfakey"
	"github.com/arturormk/loginproxy/internal/protocol"
	"github.com/arturormk/loginproxy/internal/realm"
	"github.com/arturormk/loginproxy/internal/webauthn"
	"github.com/arturormk/loginproxy/internal/webauthn/webauthntest"
)

const passkeyConfig = `
server: {listen: "127.0.0.1:9000", trusted_ingress: ["127.0.0.1"]}
mfa: {key_file: %[1]s/mfa.key}
realms: {internal: {database: %[1]s/internal.sqlite, password: {min_length: 8}, authentication: password+totp,
  registration: invitation, passkeys: {enabled: true, passwordless: true}}}
sessions: {database: %[1]s/sessions.sqlite}
session_scopes: {web: {realm: internal, remember_me: 30d, passkeys: {rp_id: example.org, origins: ["https://app.example.org"]}}}
login_rate_limit: {per_ip: 50, per_account: 3, lockout: 1m}
applications:
  app:
    session_scope: web
    endpoints:
      login: "POST /login"
      password: "POST /password"
      register: "POST /register"
      mfa_setup: "GET /mfa/setup"
      passkey: "POST /.auth/passkey"
routes:
  app: {application: app, upstream: %[2]q}
`

func newPasskeyEnv(t *testing.T) *authEnv {
	t.Helper()
	key, err := mfakey.Parse(mfakey.Generate())
	if err != nil {
		t.Fatal(err)
	}
	return buildAuthEnv(t, passkeyConfig, &realm.MFAOptions{Key: key, Issuer: "Example"}, nil)
}

func newPasskey() *webauthntest.Authenticator {
	return webauthntest.New("example.org", "https://app.example.org")
}

// pendingID returns the ID of the browser's pending authentication.
func (b *browser) pendingID() string {
	b.e.t.Helper()
	pend, err := b.e.sessions.GetPending(context.Background(), "web", b.pending)
	if err != nil {
		b.e.t.Fatal(err)
	}
	return pend.ID
}

func passkeyBody(field, credential string, extra ...string) string {
	m := map[string]any{field: credential}
	for i := 0; i+1 < len(extra); i += 2 {
		m[extra[i]] = extra[i+1]
	}
	b, _ := json.Marshal(m)
	return string(b)
}

func handle(t *testing.T, id string) []byte {
	b, err := ids.UUIDBytes(id)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// enrollPasskey takes a new account through its first login, enrolling
// a passkey, and returns its recovery codes.
func enrollPasskey(t *testing.T, e *authEnv, b *browser, name string, pk *webauthntest.Authenticator) (realm.User, []string) {
	t.Helper()
	u := e.user(name, "example-password")
	rep := b.post("/login", `{"username":"`+name+`","password":"example-password"}`)
	if result(rep) != "pending factor_enrollment" || rep.echo.Headers[protocol.HeaderFactors] != "totp,passkey" {
		t.Fatalf("first step: %s %v", rep.raw, rep.echo.Headers)
	}
	ch := e.proxy.issuePasskeyChallenge(purposeEnroll, "web", b.pendingID())
	rep = b.post("/login", passkeyBody("passkey", pk.Register(ch)))
	h := rep.echo.Headers
	if result(rep) != "success" || h[protocol.HeaderUserID] != u.ID || h[protocol.HeaderMethods] != "pwd,pop" ||
		h[protocol.HeaderRecoveryCodes] != "available" {
		t.Fatalf("enrollment: %d %s %v", rep.status, rep.raw, h)
	}
	codes := b.send("GET", "/mfa/setup?format=recovery-codes", "", "")
	return u, strings.Fields(codes.raw)
}

func TestPasskeyEnrollmentAndLogins(t *testing.T) {
	e := newPasskeyEnv(t)
	pk := newPasskey()
	b := &browser{e: e, route: "app"}

	// A response to a challenge of another purpose is refused and costs an
	// attempt.
	u := e.user("ana", "example-password")
	if rep := b.post("/login", `{"username":"ana","password":"example-password"}`); result(rep) != "pending factor_enrollment" {
		t.Fatalf("first step: %v", rep.echo.Headers)
	}
	wrong := e.proxy.issuePasskeyChallenge(purposeLogin, "web", "")
	if rep := b.post("/login", passkeyBody("passkey", pk.Register(wrong))); result(rep) != "failure invalid_passkey" {
		t.Fatalf("wrong challenge: %v", rep.echo.Headers)
	}
	ch := e.proxy.issuePasskeyChallenge(purposeEnroll, "web", b.pendingID())
	rep := b.post("/login", passkeyBody("passkey", pk.Register(ch)))
	if result(rep) != "success" || rep.echo.Headers[protocol.HeaderMethods] != "pwd,pop" {
		t.Fatalf("enrollment: %s %v", rep.raw, rep.echo.Headers)
	}
	if !strings.Contains(e.audit.String(), "factor=passkey") {
		t.Error("enrollment audit lacks the factor")
	}

	// Second step: the account has a passkey only.
	b2 := &browser{e: e, route: "app"}
	rep = b2.post("/login", `{"username":"ana","password":"example-password"}`)
	if result(rep) != "pending second_factor" || rep.echo.Headers[protocol.HeaderFactors] != "passkey" {
		t.Fatalf("second login: %v", rep.echo.Headers)
	}
	// A code is a wrong code, and the pending login survives it.
	if rep := b2.post("/login", `{"otp":"123456"}`); result(rep) != "failure invalid_code" {
		t.Fatalf("code without TOTP: %v", rep.echo.Headers)
	}
	if rep := b2.post("/login", passkeyBody("passkey", pk.Assert([]byte("not a challenge"), nil))); result(rep) != "failure invalid_passkey" {
		t.Fatalf("bad challenge: %v", rep.echo.Headers)
	}
	ch = e.proxy.issuePasskeyChallenge(purposeStep2, "web", b2.pendingID())
	other := newPasskey()
	if rep := b2.post("/login", passkeyBody("passkey", other.Assert(ch, nil))); result(rep) != "failure invalid_passkey" {
		t.Fatalf("unknown passkey: %v", rep.echo.Headers)
	}
	rep = b2.post("/login", passkeyBody("passkey", pk.Assert(ch, handle(t, u.ID)), "next", "/home"))
	if result(rep) != "success" || rep.echo.Headers[protocol.HeaderMethods] != "pwd,pop" || rep.echo.Body != `{"next":"/home"}` {
		t.Fatalf("second step: %s %v", rep.raw, rep.echo.Headers)
	}

	// Passwordless.
	b3 := &browser{e: e, route: "app"}
	ch = e.proxy.issuePasskeyChallenge(purposeLogin, "web", "")
	if rep := b3.post("/login", passkeyBody("passkey", pk.Assert(ch, nil))); result(rep) != "failure invalid_credentials" {
		t.Fatalf("no user handle: %v", rep.echo.Headers)
	}
	if rep := b3.post("/login", passkeyBody("passkey", pk.Assert(ch, handle(t, ids.NewUUID())))); result(rep) != "failure invalid_credentials" {
		t.Fatalf("wrong user handle: %v", rep.echo.Headers)
	}
	resp := pk.Assert(ch, handle(t, u.ID))
	rep = b3.send("POST", "/login", "application/json", `{"passkey":`+mustJSON(resp)+`,"remember":true}`)
	if result(rep) != "success" || rep.echo.Headers[protocol.HeaderMethods] != "pop" || rep.echo.Headers[protocol.HeaderUserID] != u.ID {
		t.Fatalf("passwordless: %s %v", rep.raw, rep.echo.Headers)
	}
	if c := rep.setCookie(cookieName); !strings.Contains(c, "Max-Age=") {
		t.Errorf("remember ignored: %q", c)
	}
	// A response is used once.
	if rep := (&browser{e: e, route: "app"}).post("/login", passkeyBody("passkey", resp)); result(rep) != "failure invalid_credentials" {
		t.Fatalf("replay: %v", rep.echo.Headers)
	}
	// Without user verification a passkey alone is not enough.
	pk.Flags &^= webauthntest.FlagUV
	ch = e.proxy.issuePasskeyChallenge(purposeLogin, "web", "")
	if rep := (&browser{e: e, route: "app"}).post("/login", passkeyBody("passkey", pk.Assert(ch, handle(t, u.ID)))); result(rep) != "failure invalid_credentials" {
		t.Fatalf("without UV: %v", rep.echo.Headers)
	}
	if !strings.Contains(e.audit.String(), "detail=not_verified") {
		t.Error("audit lacks not_verified")
	}

	// Malformed combinations.
	for _, body := range []string{
		`{"passkey":"{}","username":"ana"}`,
		`{"passkey":"{}","otp":"123456"}`,
		`{"passkey":"{}","password":"example-password"}`,
	} {
		if rep := b3.post("/login", body); rep.status != 400 {
			t.Errorf("%s: %d", body, rep.status)
		}
	}
	// The credential never reaches the application.
	if strings.Contains(rep.echo.Body, "passkey") {
		t.Errorf("forwarded body %q", rep.echo.Body)
	}
}

func mustJSON(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func TestPasskeyRecoveryReplacesAllFactors(t *testing.T) {
	e := newPasskeyEnv(t)
	pk := newPasskey()
	b := &browser{e: e, route: "app"}
	u, codes := enrollPasskey(t, e, b, "ana", pk)
	if len(codes) != realm.RecoveryCodeCount {
		t.Fatalf("codes %v", codes)
	}

	b2 := &browser{e: e, route: "app"}
	if rep := b2.post("/login", `{"username":"ana","password":"example-password"}`); result(rep) != "pending second_factor" {
		t.Fatal(rep.echo.Headers)
	}
	rep := b2.post("/login", `{"recovery_code":"`+codes[0]+`"}`)
	if result(rep) != "pending factor_enrollment" || rep.echo.Headers[protocol.HeaderFactors] != "totp,passkey" {
		t.Fatalf("recovery: %v", rep.echo.Headers)
	}
	// Enroll a new passkey: the old one is gone.
	fresh := newPasskey()
	ch := e.proxy.issuePasskeyChallenge(purposeEnroll, "web", b2.pendingID())
	rep = b2.post("/login", passkeyBody("passkey", fresh.Register(ch)))
	if result(rep) != "success" || rep.echo.Headers[protocol.HeaderMethods] != "pwd,rec,pop" {
		t.Fatalf("re-enrollment: %v", rep.echo.Headers)
	}
	list, _ := e.realm.Passkeys(context.Background(), u.ID)
	if len(list) != 1 {
		t.Fatalf("passkeys after recovery: %v", list)
	}
	ch = e.proxy.issuePasskeyChallenge(purposeLogin, "web", "")
	if rep := (&browser{e: e, route: "app"}).post("/login", passkeyBody("passkey", pk.Assert(ch, handle(t, u.ID)))); result(rep) != "failure invalid_credentials" {
		t.Errorf("old passkey after recovery: %v", rep.echo.Headers)
	}
	// The first browser's session ended with the replacement.
	if rep := b.send("GET", "/page", "", ""); rep.echo.Headers[protocol.HeaderUserID] != "" {
		t.Errorf("old session survived: %v", rep.echo.Headers)
	}
}

func TestPasskeyPasswordChange(t *testing.T) {
	e := newPasskeyEnv(t)
	pk := newPasskey()
	b := &browser{e: e, route: "app"}
	enrollPasskey(t, e, b, "ana", pk)
	sid := b.send("GET", "/page", "", "").echo.Headers[protocol.HeaderSessionID]

	body := func(credential string) string {
		return `{"current_password":"example-password","new_password":"another-password","passkey":` + mustJSON(credential) + `}`
	}
	wrong := e.proxy.issuePasskeyChallenge(purposeStep2, "web", sid)
	if rep := b.post("/password", body(pk.Assert(wrong, nil))); result(rep) != "failure invalid_passkey" {
		t.Fatalf("wrong purpose: %v", rep.echo.Headers)
	}
	if rep := b.post("/password", `{"current_password":"example-password","new_password":"another-password","otp":"1","passkey":"{}"}`); rep.status != 400 {
		t.Errorf("both: %d", rep.status)
	}
	ch := e.proxy.issuePasskeyChallenge(purposePassword, "web", sid)
	if rep := b.post("/password", body(pk.Assert(ch, nil))); result(rep) != "success" {
		t.Fatalf("password change: %s %v", rep.raw, rep.echo.Headers)
	}
}

func TestPasskeyRegistration(t *testing.T) {
	e := newPasskeyEnv(t)
	_, token, err := e.realm.CreateInvitation(context.Background(), realm.InvitationRequest{Name: "team", MaxUses: 1, Lifetime: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	b := &browser{e: e, route: "app"}
	rep := b.post("/register", `{"username":"carol","password":"example-password","invitation":"`+token+`"}`)
	if result(rep) != "pending factor_enrollment" {
		t.Fatalf("register: %s %v", rep.raw, rep.echo.Headers)
	}
	if rep := b.post("/register", `{"otp":"1","passkey":"{}"}`); rep.status != 400 {
		t.Errorf("both: %d", rep.status)
	}
	pk := newPasskey()
	ch := e.proxy.issuePasskeyChallenge(purposeEnroll, "web", b.pendingID())
	rep = b.post("/register", passkeyBody("passkey", pk.Register(ch)))
	h := rep.echo.Headers
	if result(rep) != "success" || h[protocol.HeaderMethods] != "pwd,pop" || h[protocol.HeaderInvitationID] == "" {
		t.Fatalf("confirmation: %s %v", rep.raw, h)
	}
	// The passkey was created for the account's final UUID.
	ch = e.proxy.issuePasskeyChallenge(purposeLogin, "web", "")
	rep = (&browser{e: e, route: "app"}).post("/login", passkeyBody("passkey", pk.Assert(ch, handle(t, h[protocol.HeaderUserID]))))
	if result(rep) != "success" {
		t.Fatalf("passwordless after registration: %v", rep.echo.Headers)
	}
}

func TestPasswordlessInPasswordRealm(t *testing.T) {
	cfg := strings.Replace(strings.Replace(passkeyConfig, "authentication: password+totp,", "", 1),
		`      mfa_setup: "GET /mfa/setup"`+"\n", "", 1)
	e := buildAuthEnv(t, cfg, nil, nil)
	u := e.user("ana", "example-password")
	pk := newPasskey()
	ch := []byte("registration-challenge-0123456789")
	reg, err := webauthn.ParseRegistration([]byte(pk.Register(ch)))
	if err != nil {
		t.Fatal(err)
	}
	cred, err := (&webauthn.RelyingParty{ID: "example.org", Origins: []string{"https://app.example.org"}}).VerifyRegistration(reg, ch, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.realm.AddPasskey(context.Background(), u.ID, "example.org", cred, ""); err != nil {
		t.Fatal(err)
	}
	// Passwords still work, without a second step.
	b := &browser{e: e, route: "app"}
	if rep := b.post("/login", `{"username":"ana","password":"example-password"}`); result(rep) != "success" {
		t.Fatalf("password: %v", rep.echo.Headers)
	}
	login := e.proxy.issuePasskeyChallenge(purposeLogin, "web", "")
	rep := (&browser{e: e, route: "app"}).post("/login", passkeyBody("passkey", pk.Assert(login, handle(t, u.ID))))
	if result(rep) != "success" || rep.echo.Headers[protocol.HeaderMethods] != "pop" {
		t.Fatalf("passwordless: %s %v", rep.raw, rep.echo.Headers)
	}
}
