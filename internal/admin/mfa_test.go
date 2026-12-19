package admin

import (
	"strings"
	"testing"
	"time"

	"github.com/arturormk/loginproxy/internal/mfakey"
	"github.com/arturormk/loginproxy/internal/realm"
	"github.com/arturormk/loginproxy/internal/totp"
)

func startMFA(t *testing.T, codeOnly bool) *fixture {
	t.Helper()
	key, err := mfakey.Parse(mfakey.Generate())
	if err != nil {
		t.Fatal(err)
	}
	return startWith(t, map[string]*realm.MFAOptions{
		"internal": {Key: key, Issuer: "Example", CodeOnly: codeOnly},
	})
}

func TestMFAAdministration(t *testing.T) {
	f := startMFA(t, false)
	c := f.client
	pw := "example-password"
	u, err := c.CreateUser(ctx, "internal", "ana", &pw)
	if err != nil {
		t.Fatal(err)
	}
	st, err := c.MFAStatus(ctx, "internal", u.ID)
	if err != nil || st.Enrolled || st.Authentication != "password+totp" || st.UserID != u.ID {
		t.Fatalf("status %+v %v", st, err)
	}

	// Realms without TOTP, service accounts and unknown accounts.
	cu, _ := c.CreateUser(ctx, "community", "bea", &pw)
	if _, err := c.MFAStatus(ctx, "community", cu.ID); apiCode(err) != "mfa_not_enabled" {
		t.Errorf("realm without TOTP: %v", err)
	}
	svc, _ := c.CreateServiceAccount(ctx, "internal", "robot")
	if _, err := c.ResetMFA(ctx, "internal", svc.ID, MFAResetRequest{}); apiCode(err) != "service_account" {
		t.Errorf("service account: %v", err)
	}
	if _, err := c.MFAStatus(ctx, "internal", "00000000-0000-4000-8000-000000000000"); apiCode(err) != "user_not_found" {
		t.Errorf("unknown account: %v", err)
	}

	// Deadlines.
	st, err = c.OpenEnrollment(ctx, "internal", u.ID, "7d")
	if err != nil || st.EnrollBy == nil || st.EnrollBy.Before(time.Now().Add(6*24*time.Hour)) {
		t.Errorf("open with deadline %+v %v", st, err)
	}
	if st, err = c.OpenEnrollment(ctx, "internal", u.ID, ""); err != nil || st.EnrollBy != nil {
		t.Errorf("open without deadline %+v %v", st, err)
	}
	if _, err := c.OpenEnrollment(ctx, "internal", u.ID, "soon"); apiCode(err) != "invalid_request" {
		t.Errorf("bad within: %v", err)
	}
	if n, err := c.OpenEnrollmentAll(ctx, "internal", "1d"); err != nil || n != 1 {
		t.Errorf("open all = %d %v", n, err)
	}

	// An enrollment invitation; its token is shown once.
	ci, err := c.CreateEnrollmentInvitation(ctx, "internal", u.ID, "1h")
	if err != nil || ci.Invitation.EnrollmentFor != u.ID || !strings.HasPrefix(ci.Token, realm.InvitationPrefix) {
		t.Fatalf("invitation %+v %v", ci, err)
	}
	if strings.Contains(f.logs.String(), ci.Token) {
		t.Error("token logged")
	}

	// Reset ends the sessions; with --invitation it issues one.
	if _, _, err := f.sessions.Create(ctx, "web", u.ID, false); err != nil {
		t.Fatal(err)
	}
	res, err := c.ResetMFA(ctx, "internal", u.ID, MFAResetRequest{})
	if err != nil || res.SessionsRevoked != 1 || res.Token != "" || res.Invitation != nil {
		t.Fatalf("reset %+v %v", res, err)
	}
	res, err = c.ResetMFA(ctx, "internal", u.ID, MFAResetRequest{Invitation: true, ExpiresIn: "2d"})
	if err != nil || res.Token == "" || res.Invitation == nil || res.Invitation.EnrollmentFor != u.ID {
		t.Fatalf("reset with invitation %+v %v", res, err)
	}

	for _, ev := range []string{"admin.user.mfa.reset", "admin.user.mfa.invitation", "admin.user.mfa.open", "admin.realm.mfa.open"} {
		if !strings.Contains(f.logs.String(), ev) {
			t.Errorf("no audit event %s", ev)
		}
	}
}

func TestMFAAdministrationCodeOnly(t *testing.T) {
	f := startMFA(t, true)
	c := f.client
	u, err := c.CreateUser(ctx, "internal", "ana", nil)
	if err != nil {
		t.Fatal(err)
	}
	// In code-only realms, a reset always issues an invitation: it is the
	// account's only way back in.
	res, err := c.ResetMFA(ctx, "internal", u.ID, MFAResetRequest{})
	if err != nil || res.Token == "" || res.Authentication != "totp" {
		t.Fatalf("reset %+v %v", res, err)
	}
}

func TestMFAUnlock(t *testing.T) {
	f := startMFA(t, true)
	c := f.client
	u, _ := c.CreateUser(ctx, "internal", "ana", nil)
	rl, _ := f.realms.Get("internal")
	secret := rl.NewTOTPSecret()
	if _, err := rl.EnrollTOTP(ctx, u.ID, secret, totp.Code(secret, totp.Step(time.Now())), realm.EnrollFirst); err != nil {
		t.Fatal(err)
	}
	wrong := totp.Code(secret, totp.Step(time.Now())+10)
	for range 6 {
		rl.AuthenticateTOTP(ctx, "ana", wrong)
	}
	st, err := c.MFAStatus(ctx, "internal", u.ID)
	if err != nil || st.LockedUntil == nil || st.Failures < 5 {
		t.Fatalf("not locked: %+v %v", st, err)
	}
	if st, err = c.UnlockMFA(ctx, "internal", u.ID); err != nil || st.LockedUntil != nil || st.Failures != 0 {
		t.Errorf("unlock: %+v %v", st, err)
	}
	if _, err := c.UnlockMFA(ctx, "community", u.ID); apiCode(err) != "mfa_not_enabled" {
		t.Errorf("realm without TOTP: %v", err)
	}
}
