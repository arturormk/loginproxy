package proxy

import (
	"context"
	"encoding/base32"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/arturormk/loginproxy/internal/mfakey"
	"github.com/arturormk/loginproxy/internal/protocol"
	"github.com/arturormk/loginproxy/internal/realm"
	"github.com/arturormk/loginproxy/internal/totp"
)

// Phase 3 of ADR 0020: code-only realms, enrollment invitations and
// registration in realms that use TOTP.

const codeOnlyConfig = `
server: {listen: "127.0.0.1:9000", trusted_ingress: ["127.0.0.1"]}
mfa: {key_file: %[1]s/mfa.key}
realms: {internal: {database: %[1]s/internal.sqlite, authentication: totp, registration: invitation}}
sessions: {database: %[1]s/sessions.sqlite}
session_scopes: {web: {realm: internal, remember_me: 30d}}
login_rate_limit: {per_ip: 50, per_account: 20, lockout: 1m}
applications:
  app:
    session_scope: web
    endpoints:
      login: "POST /login"
      logout: "POST /logout"
      register: "POST /register"
      mfa_setup: "GET /mfa/setup"
routes:
  app: {application: app, upstream: %[2]q}
`

func newCodeOnlyEnv(t *testing.T) *authEnv {
	t.Helper()
	key, err := mfakey.Parse(mfakey.Generate())
	if err != nil {
		t.Fatal(err)
	}
	return buildAuthEnv(t, codeOnlyConfig, &realm.MFAOptions{Key: key, Issuer: "Example", CodeOnly: true}, nil)
}

// setupSecret reads the secret of the browser's enrollment in progress.
func setupSecret(t *testing.T, b *browser) []byte {
	t.Helper()
	text := b.send("GET", "/mfa/setup?format=text", "", "")
	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ReplaceAll(strings.TrimSpace(text.raw), " ", ""))
	if text.status != 200 || err != nil || len(secret) != totp.SecretSize {
		t.Fatalf("secret: %d %q %v", text.status, text.raw, err)
	}
	return secret
}

func invitation(t *testing.T, e *authEnv, uses int) (realm.Invitation, string) {
	t.Helper()
	inv, token, err := e.realm.CreateInvitation(context.Background(), realm.InvitationRequest{Lifetime: time.Hour, MaxUses: uses})
	if err != nil {
		t.Fatal(err)
	}
	return inv, token
}

func TestMFARegistration(t *testing.T) {
	e := newMFAEnv(t)
	ctx := context.Background()
	inv, token := invitation(t, e, 1)
	b := &browser{e: e, route: "app"}

	// A bad invitation is refused before anything else.
	if rep := b.post("/register", `{"username":"ana","password":"example-password","invitation":"lpi1_nope"}`); result(rep) != "failure invalid_invitation" {
		t.Fatalf("bad invitation: %q", result(rep))
	}
	rep := b.post("/register", fmt.Sprintf(`{"username":"ana","password":"example-password","invitation":%q,"remember":true}`, token))
	if result(rep) != "pending totp_enrollment" || rep.echo.Headers[protocol.HeaderUserID] != "" || strings.Contains(rep.echo.Body, "example-password") {
		t.Fatalf("first step: %q %v %s", result(rep), rep.echo.Headers, rep.echo.Body)
	}
	if _, err := e.realm.UserByName(ctx, "ana"); err == nil {
		t.Fatal("account created before its authenticator was confirmed")
	}
	// The account is named in the authenticator app.
	if uri := b.send("GET", "/mfa/setup?format=uri", "", ""); !strings.Contains(uri.raw, "Example:ana?") {
		t.Errorf("URI %q", uri.raw)
	}
	secret := setupSecret(t, b)

	// The registration's code belongs to the register endpoint.
	if rep := b.post("/login", `{"otp":"`+nextCode(secret, 0)+`"}`); result(rep) != "failure pending_expired" {
		t.Errorf("code sent to login: %q", result(rep))
	}
	b.post("/register", `{"username":"ana","password":"example-password","invitation":"`+token+`","remember":true}`)
	secret = setupSecret(t, b)
	if rep := b.post("/register", `{"otp":"`+nextCode(secret, 5)+`"}`); result(rep) != "failure invalid_code" {
		t.Errorf("wrong code: %q", result(rep))
	}
	if rep := b.post("/register", `{"otp":"`+nextCode(secret, 0)+`","username":"ana"}`); rep.status != 400 {
		t.Errorf("mixed step: %d", rep.status)
	}
	rep = b.post("/register", `{"otp":"`+nextCode(secret, 0)+`"}`)
	h := rep.echo.Headers
	if result(rep) != "success" || h[protocol.HeaderInvitationID] != inv.ID || h[protocol.HeaderMethods] != "pwd,otp" ||
		h[protocol.HeaderRecoveryCodes] != "available" || h[protocol.HeaderUserID] == "" {
		t.Fatalf("confirmation: %q %v", result(rep), h)
	}
	if !strings.Contains(rep.setCookie(cookieName), "Max-Age=") {
		t.Error("remember not kept from the first step")
	}
	if codes := strings.Fields(b.send("GET", "/mfa/setup?format=recovery-codes", "", "").raw); len(codes) != realm.RecoveryCodeCount {
		t.Errorf("recovery codes %v", codes)
	}
	u, err := e.realm.UserByName(ctx, "ana")
	if st, _ := e.realm.MFAState(ctx, u.ID); err != nil || !st.Enrolled {
		t.Fatalf("account %+v %v", st, err)
	}
	if after, _ := e.realm.Invitation(ctx, inv.ID); after.State != realm.InvitationUsedUp {
		t.Errorf("invitation %s", after.State)
	}

	// The new account logs in with its password and the app.
	c := &browser{e: e, route: "app"}
	c.post("/login", `{"username":"ana","password":"example-password"}`)
	if rep := c.post("/login", `{"otp":"`+nextCode(secret, 1)+`"}`); result(rep) != "success" {
		t.Errorf("login: %q", result(rep))
	}
}

func TestMFAEnrollmentInvitationLogin(t *testing.T) {
	e := newMFAEnv(t)
	ctx := context.Background()
	b := &browser{e: e, route: "app"}
	old, _ := enroll(t, e, b, "ana")
	u, _ := e.realm.UserByName(ctx, "ana")
	inv, token, err := e.realm.CreateEnrollmentInvitation(ctx, u.ID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	c := &browser{e: e, route: "app"}
	if rep := c.post("/login", `{"username":"ana","password":"example-password","invitation":"`+token+`"}`); rep.status != 400 {
		t.Errorf("invitation with password: %d", rep.status)
	}
	if rep := c.post("/login", `{"username":"bea","invitation":"`+token+`"}`); result(rep) != "failure invalid_invitation" {
		t.Errorf("other account: %q", result(rep))
	}
	if rep := c.post("/login", `{"username":"ana","invitation":"`+token+`"}`); result(rep) != "pending totp_enrollment" {
		t.Fatalf("invitation: %q", result(rep))
	}
	secret := setupSecret(t, c)
	rep := c.post("/login", `{"otp":"`+nextCode(secret, 0)+`"}`)
	if result(rep) != "success" || rep.echo.Headers[protocol.HeaderMethods] != "otp" || rep.echo.Headers[protocol.HeaderUserID] != u.ID {
		t.Fatalf("confirmation: %q %v", result(rep), rep.echo.Headers)
	}
	if e.realm.VerifyTOTP(ctx, u.ID, nextCode(old, 1)) == nil {
		t.Error("old authenticator still works")
	}
	if rep := b.send("GET", "/", "", ""); rep.echo.Headers[protocol.HeaderUserID] != "" {
		t.Error("the other session survived the replacement")
	}
	if rep := c.send("GET", "/", "", ""); rep.echo.Headers[protocol.HeaderUserID] != u.ID {
		t.Error("the new session was ended")
	}
	if after, _ := e.realm.Invitation(ctx, inv.ID); after.State != realm.InvitationUsedUp {
		t.Errorf("invitation %s", after.State)
	}
	d := &browser{e: e, route: "app"}
	if rep := d.post("/login", `{"username":"ana","invitation":"`+token+`"}`); result(rep) != "failure invalid_invitation" {
		t.Errorf("reused: %q", result(rep))
	}

	// Revoked between the steps.
	_, token2, _ := e.realm.CreateEnrollmentInvitation(ctx, u.ID, time.Hour)
	f := &browser{e: e, route: "app"}
	f.post("/login", `{"username":"ana","invitation":"`+token2+`"}`)
	s2 := setupSecret(t, f)
	invs, _ := e.realm.Invitations(ctx, realm.InvitationFilter{})
	for _, i := range invs {
		e.realm.RevokeInvitation(ctx, i.ID, "test")
	}
	if rep := f.post("/login", `{"otp":"`+nextCode(s2, 0)+`"}`); result(rep) != "failure invalid_invitation" {
		t.Errorf("revoked meanwhile: %q", result(rep))
	}
	if e.realm.VerifyTOTP(ctx, u.ID, nextCode(secret, 1)) != nil {
		t.Error("factor replaced with a revoked invitation")
	}
}

func TestCodeOnlyLogin(t *testing.T) {
	e := newCodeOnlyEnv(t)
	ctx := context.Background()
	u, err := e.realm.CreateUser(ctx, "ana", nil)
	if err != nil {
		t.Fatal(err)
	}
	b := &browser{e: e, route: "app"}

	// No factor yet: nothing logs in; an enrollment invitation is the way in.
	if rep := b.post("/login", `{"username":"ana","otp":"123456"}`); result(rep) != "failure invalid_credentials" {
		t.Errorf("before enrollment: %q", result(rep))
	}
	_, token, _ := e.realm.CreateEnrollmentInvitation(ctx, u.ID, time.Hour)
	if rep := b.post("/login", `{"username":"ana","invitation":"`+token+`"}`); result(rep) != "pending totp_enrollment" {
		t.Fatalf("invitation: %q", result(rep))
	}
	secret := setupSecret(t, b)
	rep := b.post("/login", `{"otp":"`+nextCode(secret, 0)+`"}`)
	if result(rep) != "success" || rep.echo.Headers[protocol.HeaderRecoveryCodes] != "available" {
		t.Fatalf("enrollment: %q %v", result(rep), rep.echo.Headers)
	}
	codes := strings.Fields(b.send("GET", "/mfa/setup?format=recovery-codes", "", "").raw)

	// A username and a code log in, in one step.
	c := &browser{e: e, route: "app"}
	for _, body := range []string{
		`{"username":"ana","password":"x","otp":"123456"}`,
		`{"username":"ana","password":"x"}`,
		`{"username":"ana"}`,
		`{"username":"ana","otp":"123456","recovery_code":"AAAAA-AAAAA"}`,
	} {
		if rep := c.post("/login", body); rep.status != 400 {
			t.Errorf("%s: %d", body, rep.status)
		}
	}
	code := nextCode(secret, 1)
	rep = c.post("/login", `{"username":"ana","otp":"`+code+`","remember":true}`)
	if result(rep) != "success" || rep.echo.Headers[protocol.HeaderMethods] != "otp" || rep.echo.Headers[protocol.HeaderUserID] != u.ID {
		t.Fatalf("login: %q %v", result(rep), rep.echo.Headers)
	}
	if rep := (&browser{e: e, route: "app"}).post("/login", `{"username":"ana","otp":"`+code+`"}`); result(rep) != "failure invalid_credentials" {
		t.Errorf("replayed code: %q", result(rep))
	}
	if rep := (&browser{e: e, route: "app"}).post("/login", `{"username":"nobody","otp":"123456"}`); result(rep) != "failure invalid_credentials" {
		t.Errorf("unknown user: %q", result(rep))
	}

	// A recovery code leads to a new authenticator.
	d := &browser{e: e, route: "app"}
	if rep := d.post("/login", `{"username":"ana","recovery_code":"`+codes[0]+`"}`); result(rep) != "pending totp_enrollment" {
		t.Fatalf("recovery code: %q", result(rep))
	}
	fresh := setupSecret(t, d)
	rep = d.post("/login", `{"otp":"`+nextCode(fresh, 0)+`"}`)
	if result(rep) != "success" || rep.echo.Headers[protocol.HeaderMethods] != "rec,otp" {
		t.Fatalf("re-enrollment: %q %v", result(rep), rep.echo.Headers)
	}
	if e.realm.VerifyTOTP(ctx, u.ID, nextCode(secret, -1)) == nil {
		t.Error("old authenticator still works")
	}
}

func TestCodeOnlyLockout(t *testing.T) {
	e := newCodeOnlyEnv(t)
	ctx := context.Background()
	u, _ := e.realm.CreateUser(ctx, "ana", nil)
	secret := e.realm.NewTOTPSecret()
	if _, err := e.realm.EnrollTOTP(ctx, u.ID, secret, totp.Code(secret, totp.Step(time.Now())), realm.EnrollFirst); err != nil {
		t.Fatal(err)
	}
	b := &browser{e: e, route: "app"}
	locked := false
	for i := range 8 {
		rep := b.post("/login", `{"username":"ana","otp":"`+nextCode(secret, 10)+`"}`)
		if rep.status == 429 {
			// The realm locks from the fifth consecutive failure.
			locked = i >= 4
			if rep.header.Get("Retry-After") == "" {
				t.Error("no Retry-After")
			}
			break
		}
	}
	if !locked {
		t.Fatal("wrong codes never locked the account")
	}
	// Even the right code waits for the lock.
	if rep := b.post("/login", `{"username":"ana","otp":"`+nextCode(secret, 1)+`"}`); rep.status != 429 {
		t.Errorf("right code during lockout: %d", rep.status)
	}
	if !strings.Contains(e.audit.String(), "reason=mfa_locked") {
		t.Error("lockout not audited")
	}
}

func TestCodeOnlyRegistration(t *testing.T) {
	e := newCodeOnlyEnv(t)
	ctx := context.Background()
	_, token := invitation(t, e, 1)
	b := &browser{e: e, route: "app"}
	if rep := b.post("/register", `{"username":"ana","password":"example-password","invitation":"`+token+`"}`); rep.status != 400 {
		t.Errorf("password in a code-only realm: %d", rep.status)
	}
	if rep := b.post("/register", `{"username":"ana","invitation":"`+token+`"}`); result(rep) != "pending totp_enrollment" {
		t.Fatalf("first step: %q", result(rep))
	}
	secret := setupSecret(t, b)
	rep := b.post("/register", `{"otp":"`+nextCode(secret, 0)+`"}`)
	if result(rep) != "success" || rep.echo.Headers[protocol.HeaderMethods] != "otp" {
		t.Fatalf("confirmation: %q %v", result(rep), rep.echo.Headers)
	}
	u, err := e.realm.UserByName(ctx, "ana")
	if err != nil || u.HasPassword {
		t.Fatalf("account %+v %v", u, err)
	}
	if rep := (&browser{e: e, route: "app"}).post("/login", `{"username":"ana","otp":"`+nextCode(secret, 1)+`"}`); result(rep) != "success" {
		t.Errorf("login: %q", result(rep))
	}
}
