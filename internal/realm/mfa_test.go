package realm

import (
	"bytes"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/arturormk/loginproxy/internal/mfakey"
	"github.com/arturormk/loginproxy/internal/password"
	"github.com/arturormk/loginproxy/internal/totp"
)

// clock is a settable time source for the realm.
type clock struct{ t time.Time }

func (c *clock) now() time.Time          { return c.t }
func (c *clock) advance(d time.Duration) { c.t = c.t.Add(d) }

func newMFARealm(t *testing.T, window time.Duration) (*Realm, *clock) {
	t.Helper()
	key, err := mfakey.Parse(mfakey.Generate())
	if err != nil {
		t.Fatal(err)
	}
	s, _, err := OpenStore(ctx, "internal", filepath.Join(t.TempDir(), "internal.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	r := New("internal", s, Options{
		Usernames: DefaultUsernamePolicy,
		Passwords: password.Policy{MinLength: 8, MaxLength: 64},
		Hasher:    testHasher(t),
		MFA:       &MFAOptions{Key: key, Issuer: "Example", EnrollmentWindow: window},
	})
	t.Cleanup(func() { r.Close() })
	c := &clock{t: time.Date(2027, 1, 4, 9, 0, 0, 0, time.UTC)}
	r.now = c.now
	return r, c
}

func reason(err error) string {
	var ae *AuthError
	if errors.As(err, &ae) {
		return ae.Reason
	}
	return "not an AuthError: " + errString(err)
}

func errString(err error) string {
	if err == nil {
		return "<nil>"
	}
	return err.Error()
}

// enrolled creates an account and enrolls a factor, returning the account,
// its secret and its recovery codes.
func enrolled(t *testing.T, r *Realm, c *clock, name string) (User, []byte, []string) {
	t.Helper()
	u, err := r.CreateUser(ctx, name, ptr("example-password"))
	if err != nil {
		t.Fatal(err)
	}
	secret := r.NewTOTPSecret()
	codes, err := r.EnrollTOTP(ctx, u.ID, secret, totp.Code(secret, totp.Step(c.now())), EnrollReplace)
	if err != nil {
		t.Fatal(err)
	}
	// The enrollment used the current step; later checks start afresh.
	c.advance(totp.Period)
	return u, secret, codes
}

func TestEnrollTOTP(t *testing.T) {
	r, c := newMFARealm(t, 0)
	u, err := r.CreateUser(ctx, "ana", ptr("example-password"))
	if err != nil {
		t.Fatal(err)
	}
	st, err := r.MFAState(ctx, u.ID)
	if err != nil || st.Enrolled || st.EnrollBy != nil || !st.EnrollmentOpen(c.now()) {
		t.Fatalf("initial state %+v, %v", st, err)
	}

	secret := r.NewTOTPSecret()
	if uri := r.TOTPURI("ana", secret); !strings.HasPrefix(uri, "otpauth://totp/Example:ana?") {
		t.Errorf("URI %s", uri)
	}
	cur := totp.Code(secret, totp.Step(c.now()))
	wrong := totp.Code(secret, totp.Step(c.now())+5)
	if _, err := r.EnrollTOTP(ctx, u.ID, secret, wrong, EnrollFirst); reason(err) != "wrong_code" {
		t.Errorf("wrong code: %v", err)
	}
	if _, err := r.EnrollTOTP(ctx, u.ID, secret, "12345", EnrollFirst); reason(err) != "invalid_code" {
		t.Errorf("malformed code: %v", err)
	}
	codes, err := r.EnrollTOTP(ctx, u.ID, secret, cur, EnrollFirst)
	if err != nil {
		t.Fatal(err)
	}
	if len(codes) != RecoveryCodeCount || len(codes[0]) != 11 || codes[0][5] != '-' {
		t.Errorf("recovery codes %v", codes)
	}
	st, _ = r.MFAState(ctx, u.ID)
	if !st.Enrolled || st.RecoveryCodesLeft != RecoveryCodeCount || st.EnrollmentOpen(c.now()) {
		t.Errorf("enrolled state %+v", st)
	}

	// The code used for enrollment cannot log in.
	if err := r.VerifyTOTP(ctx, u.ID, cur); reason(err) != "replay" {
		t.Errorf("enrollment code reused: %v", err)
	}

	// The secret is stored encrypted.
	var stored []byte
	r.store.db.QueryRow("SELECT secret FROM mfa_totp WHERE user_id = ?", u.ID).Scan(&stored)
	if len(stored) == 0 || bytes.Contains(stored, secret) {
		t.Error("secret not encrypted")
	}

	// A first enrollment cannot replace a factor enrolled meanwhile, as
	// when two enrollments began before either was confirmed; only a
	// replacement can.
	c.advance(totp.Period)
	other := r.NewTOTPSecret()
	if _, err := r.EnrollTOTP(ctx, u.ID, other, totp.Code(other, totp.Step(c.now())), EnrollFirst); reason(err) != "already_enrolled" {
		t.Errorf("first enrollment over a factor: %v", err)
	}
	if err := r.VerifyTOTP(ctx, u.ID, totp.Code(secret, totp.Step(c.now()))); err != nil {
		t.Errorf("factor replaced: %v", err)
	}
	c.advance(totp.Period)
	if _, err := r.EnrollTOTP(ctx, u.ID, other, totp.Code(other, totp.Step(c.now())), EnrollReplace); err != nil {
		t.Errorf("replacement: %v", err)
	}

	svc, _ := r.CreateServiceAccount(ctx, "robot")
	if _, err := r.EnrollTOTP(ctx, svc.ID, secret, totp.Code(secret, totp.Step(c.now())), EnrollReplace); !errors.Is(err, ErrServiceAccount) {
		t.Errorf("service account enrolled: %v", err)
	}
}

func TestVerifyTOTP(t *testing.T) {
	r, c := newMFARealm(t, 0)
	u, secret, _ := enrolled(t, r, c, "ana")
	code := totp.Code(secret, totp.Step(c.now()))
	if err := r.VerifyTOTP(ctx, u.ID, code[:3]+" "+code[3:]); err != nil {
		t.Fatalf("valid code: %v", err)
	}
	if err := r.VerifyTOTP(ctx, u.ID, code); reason(err) != "replay" {
		t.Errorf("replay: %v", err)
	}
	if err := r.VerifyTOTP(ctx, u.ID, totp.Code(secret, totp.Step(c.now())+3)); reason(err) != "wrong_code" {
		t.Errorf("wrong code: %v", err)
	}
	if err := r.VerifyTOTP(ctx, u.ID, "abcdef"); reason(err) != "invalid_code" {
		t.Errorf("malformed: %v", err)
	}
	other, _ := r.CreateUser(ctx, "bea", ptr("example-password"))
	if err := r.VerifyTOTP(ctx, other.ID, code); reason(err) != "no_factor" {
		t.Errorf("no factor: %v", err)
	}
	if err := r.VerifyTOTP(ctx, u.ID, code); !errors.Is(err, ErrInvalidCredentials) {
		t.Error("code failures must match ErrInvalidCredentials")
	}

	// A disabled account with a valid code is refused, without a failure.
	c.advance(totp.Period)
	r.SetStatus(ctx, u.ID, StatusDisabled)
	before, _ := r.MFAState(ctx, u.ID)
	if err := r.VerifyTOTP(ctx, u.ID, totp.Code(secret, totp.Step(c.now()))); reason(err) != "disabled" {
		t.Errorf("disabled: %v", err)
	}
	if after, _ := r.MFAState(ctx, u.ID); after.Failures != before.Failures {
		t.Errorf("disabled account counted a failure: %d -> %d", before.Failures, after.Failures)
	}
}

func TestLockout(t *testing.T) {
	r, c := newMFARealm(t, 0)
	u, secret, _ := enrolled(t, r, c, "ana")
	wrong := func() string { return totp.Code(secret, totp.Step(c.now())+10) }
	right := func() string { return totp.Code(secret, totp.Step(c.now())) }

	for i := 1; i <= lockThreshold; i++ {
		if err := r.VerifyTOTP(ctx, u.ID, wrong()); reason(err) != "wrong_code" {
			t.Fatalf("failure %d: %v", i, err)
		}
	}
	var le *LockedError
	if err := r.VerifyTOTP(ctx, u.ID, right()); !errors.As(err, &le) || le.UserID != u.ID || !le.Until.Equal(c.now().Add(firstLockout)) {
		t.Fatalf("locked: %v", err)
	}
	st, _ := r.MFAState(ctx, u.ID)
	if st.Failures != lockThreshold || st.LockedUntil == nil {
		t.Errorf("state %+v", st)
	}

	// The next failure doubles the lockout.
	c.advance(firstLockout)
	r.VerifyTOTP(ctx, u.ID, wrong())
	if err := r.VerifyTOTP(ctx, u.ID, right()); !errors.As(err, &le) || !le.Until.Equal(c.now().Add(2*firstLockout)) {
		t.Fatalf("doubled lockout: %v", err)
	}
	// It never exceeds the cap.
	for range 20 {
		c.advance(maxLockout)
		r.VerifyTOTP(ctx, u.ID, wrong())
	}
	if err := r.VerifyTOTP(ctx, u.ID, right()); !errors.As(err, &le) || !le.Until.Equal(c.now().Add(maxLockout)) {
		t.Fatalf("capped lockout: %v", err)
	}

	// A success after the lockout resets the count.
	c.advance(maxLockout)
	if err := r.VerifyTOTP(ctx, u.ID, right()); err != nil {
		t.Fatalf("after lockout: %v", err)
	}
	if st, _ := r.MFAState(ctx, u.ID); st.Failures != 0 || st.LockedUntil != nil {
		t.Errorf("not reset: %+v", st)
	}

	// Administrators can unlock.
	for range lockThreshold {
		r.VerifyTOTP(ctx, u.ID, wrong())
	}
	if err := r.UnlockMFA(ctx, u.ID); err != nil {
		t.Fatal(err)
	}
	c.advance(totp.Period)
	if err := r.VerifyTOTP(ctx, u.ID, right()); err != nil {
		t.Errorf("after unlock: %v", err)
	}
}

func TestAuthenticateTOTP(t *testing.T) {
	r, c := newMFARealm(t, 0)
	u, secret, _ := enrolled(t, r, c, "Ana")
	got, err := r.AuthenticateTOTP(ctx, "ana", totp.Code(secret, totp.Step(c.now())))
	if err != nil || got.ID != u.ID || got.LastLoginAt == nil {
		t.Fatalf("login = %+v, %v", got, err)
	}
	if _, err := r.AuthenticateTOTP(ctx, "ana", "nope"); reason(err) != "invalid_code" {
		t.Errorf("malformed: %v", err)
	}
	svc, _ := r.CreateServiceAccount(ctx, "robot")
	if _, err := r.AuthenticateTOTP(ctx, "robot", "123456"); reason(err) != "service_account" {
		t.Errorf("service account: %v", err)
	}
	_ = svc

	// Unknown usernames are counted and locked exactly like accounts, so
	// the answers do not reveal which usernames exist.
	for _, name := range []string{"ana", "nobody"} {
		for i := 1; i <= lockThreshold; i++ {
			_, err := r.AuthenticateTOTP(ctx, name, totp.Code(secret, totp.Step(c.now())+10))
			if !errors.Is(err, ErrInvalidCredentials) {
				t.Fatalf("%s failure %d: %v", name, i, err)
			}
		}
		var le *LockedError
		if _, err := r.AuthenticateTOTP(ctx, name, "123456"); !errors.As(err, &le) || !le.Until.Equal(c.now().Add(firstLockout)) {
			t.Errorf("%s not locked: %v", name, err)
		}
	}
	var n int
	r.store.db.QueryRow("SELECT count(*) FROM mfa_failures WHERE subject = 'n:nobody'").Scan(&n)
	if n != 1 {
		t.Error("unknown username not recorded")
	}
	// Records of unknown usernames are purged once stale.
	c.advance(failureRetention + time.Minute)
	r.AuthenticateTOTP(ctx, "someone-else", "123456")
	r.store.db.QueryRow("SELECT count(*) FROM mfa_failures WHERE subject = 'n:nobody'").Scan(&n)
	if n != 0 {
		t.Error("stale unknown username kept")
	}
}

func TestRecoveryCodes(t *testing.T) {
	r, c := newMFARealm(t, 0)
	u, _, codes := enrolled(t, r, c, "ana")
	if err := r.UseRecoveryCode(ctx, u.ID, strings.ToLower(codes[0])); err != nil {
		t.Fatalf("recovery code: %v", err)
	}
	if err := r.UseRecoveryCode(ctx, u.ID, codes[0]); reason(err) != "wrong_recovery_code" {
		t.Errorf("reused recovery code: %v", err)
	}
	if err := r.UseRecoveryCode(ctx, u.ID, "not a code!"); reason(err) != "invalid_code" {
		t.Errorf("malformed: %v", err)
	}
	if st, _ := r.MFAState(ctx, u.ID); st.RecoveryCodesLeft != RecoveryCodeCount-1 || st.Failures != 1 {
		t.Errorf("state %+v", st)
	}
	got, err := r.AuthenticateRecoveryCode(ctx, "ana", strings.ReplaceAll(codes[1], "-", " "))
	if err != nil || got.ID != u.ID {
		t.Errorf("recovery login: %+v, %v", got, err)
	}
	// Codes of one account are useless for another.
	other, _, _ := enrolled(t, r, c, "bea")
	if err := r.UseRecoveryCode(ctx, other.ID, codes[2]); reason(err) != "wrong_recovery_code" {
		t.Errorf("cross-account code: %v", err)
	}

	for in, want := range map[string]string{"abcde-fghjk": "ABCDEFGHJK", "O0IL1 ABCDE": "00111ABCDE"} {
		if got, ok := normalizeRecoveryCode(in); !ok || got != want {
			t.Errorf("normalize %q = %q, %v", in, got, ok)
		}
	}
	for _, in := range []string{"ABCDE", "ABCDEFGHJKM", "ABCDE-FGHJU", strings.Repeat("-", 40)} {
		if _, ok := normalizeRecoveryCode(in); ok {
			t.Errorf("normalize %q accepted", in)
		}
	}
}

func TestEnrollmentWindowAndReset(t *testing.T) {
	r, c := newMFARealm(t, 14*24*time.Hour)
	u, err := r.CreateUser(ctx, "ana", ptr("example-password"))
	if err != nil {
		t.Fatal(err)
	}
	st, _ := r.MFAState(ctx, u.ID)
	if st.EnrollBy == nil || !st.EnrollBy.Equal(c.now().Add(14*24*time.Hour)) || !st.EnrollmentOpen(c.now()) {
		t.Fatalf("deadline %+v", st)
	}
	if st.EnrollmentOpen(c.now().Add(15 * 24 * time.Hour)) {
		t.Error("enrollment open after the deadline")
	}
	// A first enrollment confirmed after the deadline is refused, even if
	// it began before.
	{
		c.advance(15 * 24 * time.Hour)
		late := r.NewTOTPSecret()
		if _, err := r.EnrollTOTP(ctx, u.ID, late, totp.Code(late, totp.Step(c.now())), EnrollFirst); reason(err) != "enrollment_closed" {
			t.Errorf("enrollment after the deadline: %v", err)
		}
		c.advance(-15 * 24 * time.Hour)
	}
	if err := r.OpenEnrollment(ctx, u.ID, nil); err != nil {
		t.Fatal(err)
	}
	if st, _ := r.MFAState(ctx, u.ID); st.EnrollBy != nil {
		t.Errorf("not reopened: %+v", st)
	}
	until := c.now().Add(time.Hour)
	if n, err := r.OpenEnrollmentAll(ctx, &until); err != nil || n != 1 {
		t.Errorf("OpenEnrollmentAll = %d, %v", n, err)
	}

	u2, _, _ := enrolled(t, r, c, "bea")
	if n, _ := r.OpenEnrollmentAll(ctx, nil); n != 1 {
		t.Errorf("enrolled accounts must be skipped, changed %d", n)
	}
	if err := r.ResetMFA(ctx, u2.ID); err != nil {
		t.Fatal(err)
	}
	st, _ = r.MFAState(ctx, u2.ID)
	if st.Enrolled || st.RecoveryCodesLeft != 0 || st.EnrollBy == nil || !st.EnrollBy.Equal(c.now().Add(14*24*time.Hour)) {
		t.Errorf("after reset %+v", st)
	}
	if err := r.ResetMFA(ctx, "00000000-0000-4000-8000-000000000000"); !errors.Is(err, ErrNotFound) {
		t.Errorf("reset of unknown user: %v", err)
	}
}

func TestDeleteRemovesMFA(t *testing.T) {
	r, c := newMFARealm(t, 0)
	u, secret, _ := enrolled(t, r, c, "ana")
	r.VerifyTOTP(ctx, u.ID, totp.Code(secret, totp.Step(c.now())+10))
	if err := r.Delete(ctx, u.ID); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		"SELECT count(*) FROM mfa_totp",
		"SELECT count(*) FROM mfa_recovery_codes",
		"SELECT count(*) FROM mfa_failures",
	} {
		var n int
		if err := r.store.db.QueryRow(q).Scan(&n); err != nil || n != 0 {
			t.Errorf("%s = %d, %v", q, n, err)
		}
	}
}

func TestMFAUnavailable(t *testing.T) {
	r := newRealm(t)
	u, _ := r.CreateUser(ctx, "ana", ptr("example-password"))
	if err := r.VerifyTOTP(ctx, u.ID, "123456"); !errors.Is(err, ErrMFAUnavailable) {
		t.Errorf("VerifyTOTP: %v", err)
	}
	if _, err := r.AuthenticateTOTP(ctx, "ana", "123456"); !errors.Is(err, ErrMFAUnavailable) {
		t.Errorf("AuthenticateTOTP: %v", err)
	}
	if st, err := r.MFAState(ctx, u.ID); err != nil || st.EnrollBy != nil {
		t.Errorf("state without MFA: %+v, %v", st, err)
	}
}

func TestPendingSeal(t *testing.T) {
	r, _ := newMFARealm(t, 0)
	ct, err := r.SealPending([]byte("secret"), "p1")
	if err != nil {
		t.Fatal(err)
	}
	if pt, err := r.OpenPending(ct, "p1"); err != nil || string(pt) != "secret" {
		t.Errorf("OpenPending = %q, %v", pt, err)
	}
	if _, err := r.OpenPending(ct, "p2"); err == nil {
		t.Error("opened under another ID")
	}
}
