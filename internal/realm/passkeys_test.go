package realm

import (
	"bytes"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"github.com/arturormk/loginproxy/internal/totp"
	"github.com/arturormk/loginproxy/internal/webauthn"
)

func newPasskeyRealm(t *testing.T) (*Realm, *clock) {
	t.Helper()
	r, c := newMFARealm(t, 0)
	r.passkeys = PasskeyOptions{Enabled: true, Passwordless: true}
	return r, c
}

func testCredential() webauthn.Credential {
	id := make([]byte, 32)
	_, _ = rand.Read(id)
	return webauthn.Credential{ID: id, PublicKey: []byte{0xa0}, Algorithm: webauthn.AlgES256,
		AAGUID: make([]byte, 16), BackupEligible: true, Transports: []string{"internal", "hybrid", "BAD!"}}
}

// accept is a verifier that accepts any assertion of the expected owner
// and reports the given counter.
func accept(want string, count uint32) func(string, webauthn.StoredCredential) (webauthn.AssertionResult, error) {
	return func(owner string, _ webauthn.StoredCredential) (webauthn.AssertionResult, error) {
		if want != "" && owner != want {
			return webauthn.AssertionResult{}, &webauthn.Error{Reason: "wrong_user_handle"}
		}
		return webauthn.AssertionResult{SignCount: count, UserVerified: true}, nil
	}
}

func reject(reason string) func(string, webauthn.StoredCredential) (webauthn.AssertionResult, error) {
	return func(string, webauthn.StoredCredential) (webauthn.AssertionResult, error) {
		return webauthn.AssertionResult{}, &webauthn.Error{Reason: reason}
	}
}

func TestAddAndAuthenticatePasskey(t *testing.T) {
	r, c := newPasskeyRealm(t)
	u, err := r.CreateUser(ctx, "alice", ptr("example-password"))
	if err != nil {
		t.Fatal(err)
	}
	cred := testCredential()
	pk, err := r.AddPasskey(ctx, u.ID, "example.org", cred, "  Laptop ")
	if err != nil {
		t.Fatal(err)
	}
	if pk.Name != "Laptop" || !pk.Synced || pk.AAGUID != "" || pk.RPID != "example.org" || pk.LastUsedAt != nil {
		t.Errorf("passkey %+v", pk)
	}
	if _, err := r.AddPasskey(ctx, u.ID, "example.org", cred, ""); !errors.Is(err, ErrPasskeyTaken) {
		t.Errorf("duplicate: %v", err)
	}
	st, _ := r.MFAState(ctx, u.ID)
	if !st.Enrolled || st.TOTP || st.Passkeys != 1 {
		t.Errorf("state %+v", st)
	}
	ds, err := r.PasskeyDescriptors(ctx, u.ID, "example.org")
	if err != nil || len(ds) != 1 || !bytes.Equal(ds[0].CredentialID, cred.ID) || len(ds[0].Transports) != 2 {
		t.Errorf("descriptors %+v %v", ds, err)
	}
	if ds, _ := r.PasskeyDescriptors(ctx, u.ID, "other.org"); len(ds) != 0 {
		t.Errorf("descriptors of another RP: %v", ds)
	}

	// Passwordless.
	c.advance(time.Minute)
	got, used, err := r.AuthenticatePasskey(ctx, "example.org", cred.ID, "", accept(u.ID, 7))
	if err != nil || got.ID != u.ID || used.ID != pk.ID || used.LastUsedAt == nil {
		t.Fatalf("authenticate: %+v %+v %v", got, used, err)
	}
	// Second step, for the right account and for another.
	if _, _, err := r.AuthenticatePasskey(ctx, "example.org", cred.ID, u.ID, accept(u.ID, 8)); err != nil {
		t.Fatal(err)
	}
	bob, _ := r.CreateUser(ctx, "bob", ptr("example-password"))
	if _, _, err := r.AuthenticatePasskey(ctx, "example.org", cred.ID, bob.ID, accept("", 9)); reason(err) != "wrong_user" {
		t.Errorf("another account's passkey: %v", err)
	}
	// Unknown, other RP ID, failed verification.
	if _, _, err := r.AuthenticatePasskey(ctx, "example.org", []byte("nope"), "", accept("", 0)); reason(err) != "unknown_passkey" {
		t.Errorf("unknown: %v", err)
	}
	if _, _, err := r.AuthenticatePasskey(ctx, "other.org", cred.ID, "", accept("", 0)); reason(err) != "unknown_passkey" {
		t.Errorf("other RP: %v", err)
	}
	if _, _, err := r.AuthenticatePasskey(ctx, "example.org", cred.ID, "", reject("bad_signature")); reason(err) != "bad_signature" {
		t.Errorf("bad signature: %v", err)
	}
	// Disabled accounts cannot sign in, either way.
	if _, err := r.SetStatus(ctx, u.ID, StatusDisabled); err != nil {
		t.Fatal(err)
	}
	if _, _, err := r.AuthenticatePasskey(ctx, "example.org", cred.ID, "", accept(u.ID, 10)); reason(err) != "disabled" {
		t.Errorf("disabled, passwordless: %v", err)
	}
	if _, _, err := r.AuthenticatePasskey(ctx, "example.org", cred.ID, u.ID, accept(u.ID, 10)); reason(err) != "disabled" {
		t.Errorf("disabled, second step: %v", err)
	}
}

func TestPasskeySecondStepLockout(t *testing.T) {
	r, _ := newPasskeyRealm(t)
	u, _ := r.CreateUser(ctx, "alice", ptr("example-password"))
	cred := testCredential()
	if _, err := r.AddPasskey(ctx, u.ID, "example.org", cred, ""); err != nil {
		t.Fatal(err)
	}
	for range lockThreshold {
		_, _, _ = r.AuthenticatePasskey(ctx, "example.org", cred.ID, u.ID, reject("bad_signature"))
	}
	var le *LockedError
	if _, _, err := r.AuthenticatePasskey(ctx, "example.org", cred.ID, u.ID, accept(u.ID, 0)); !errors.As(err, &le) {
		t.Fatalf("after failures: %v", err)
	}
	// Passwordless failures do not lock the account: anyone who learned a
	// credential ID could otherwise lock its owner out.
	if err := r.UnlockMFA(ctx, u.ID); err != nil {
		t.Fatal(err)
	}
	for range 2 * lockThreshold {
		_, _, _ = r.AuthenticatePasskey(ctx, "example.org", cred.ID, "", reject("bad_signature"))
	}
	if _, _, err := r.AuthenticatePasskey(ctx, "example.org", cred.ID, u.ID, accept(u.ID, 0)); err != nil {
		t.Errorf("after passwordless failures: %v", err)
	}
}

func TestPasskeyLimitsAndNames(t *testing.T) {
	r, _ := newPasskeyRealm(t)
	u, _ := r.CreateUser(ctx, "alice", ptr("example-password"))
	for i := range MaxPasskeysPerAccount {
		if _, err := r.AddPasskey(ctx, u.ID, "example.org", testCredential(), ""); err != nil {
			t.Fatal(i, err)
		}
	}
	var pe *PasskeyError
	if _, err := r.AddPasskey(ctx, u.ID, "example.org", testCredential(), ""); !errors.As(err, &pe) || pe.Reason != "too_many_passkeys" {
		t.Errorf("over the limit: %v", err)
	}
	if _, err := r.AddPasskey(ctx, u.ID, "example.org", testCredential(), "a\x00b"); !errors.As(err, &pe) || pe.Reason != "invalid_name" {
		t.Errorf("control character: %v", err)
	}
	svc, _ := r.CreateServiceAccount(ctx, "ci-runner")
	if _, err := r.AddPasskey(ctx, svc.ID, "example.org", testCredential(), ""); !errors.Is(err, ErrServiceAccount) {
		t.Errorf("service account: %v", err)
	}
	r.passkeys.Enabled = false
	if _, err := r.AddPasskey(ctx, u.ID, "example.org", testCredential(), ""); !errors.Is(err, ErrPasskeysDisabled) {
		t.Errorf("disabled realm: %v", err)
	}
}

func TestRemoveRenamePasskey(t *testing.T) {
	r, c := newPasskeyRealm(t)
	u, _ := r.CreateUser(ctx, "alice", ptr("example-password"))
	a, _ := r.AddPasskey(ctx, u.ID, "example.org", testCredential(), "a")
	b, _ := r.AddPasskey(ctx, u.ID, "example.org", testCredential(), "b")
	if p, err := r.RenamePasskey(ctx, u.ID, a.ID, "renamed"); err != nil || p.Name != "renamed" {
		t.Errorf("rename: %+v %v", p, err)
	}
	bob, _ := r.CreateUser(ctx, "bob", ptr("example-password"))
	if _, err := r.RenamePasskey(ctx, bob.ID, a.ID, "x"); !errors.Is(err, ErrPasskeyNotFound) {
		t.Errorf("rename another's: %v", err)
	}
	if _, err := r.RemovePasskey(ctx, bob.ID, a.ID, false); !errors.Is(err, ErrPasskeyNotFound) {
		t.Errorf("remove another's: %v", err)
	}
	if _, err := r.RemovePasskey(ctx, u.ID, a.ID, true); err != nil {
		t.Fatal(err)
	}
	if _, err := r.RemovePasskey(ctx, u.ID, b.ID, true); !errors.Is(err, ErrLastFactor) {
		t.Errorf("last factor: %v", err)
	}
	// With TOTP besides, the last passkey can go.
	secret := r.NewTOTPSecret()
	if _, err := r.EnrollTOTP(ctx, u.ID, secret, totp.Code(secret, totp.Step(c.now())), EnrollFirst); reason(err) != "already_enrolled" {
		t.Errorf("first enrollment with a passkey: %v", err)
	}
	if _, err := r.EnrollTOTP(ctx, u.ID, secret, totp.Code(secret, totp.Step(c.now())), EnrollReplace); err != nil {
		t.Fatal(err)
	}
	// Replacing removed the passkey.
	if list, _ := r.Passkeys(ctx, u.ID); len(list) != 0 {
		t.Errorf("passkeys after a replacing enrollment: %v", list)
	}
}

func TestEnrollPasskey(t *testing.T) {
	r, _ := newPasskeyRealm(t)
	u, _, _ := enrolled(t, r, &clock{t: r.now()}, "alice")
	cred := testCredential()
	if _, err := r.EnrollPasskey(ctx, u.ID, "example.org", cred, "", EnrollFirst); reason(err) != "already_enrolled" {
		t.Errorf("first enrollment over TOTP: %v", err)
	}
	codes, err := r.EnrollPasskey(ctx, u.ID, "example.org", cred, "", EnrollReplace)
	if err != nil || len(codes) != RecoveryCodeCount {
		t.Fatalf("replace: %v %v", codes, err)
	}
	st, _ := r.MFAState(ctx, u.ID)
	if st.TOTP || st.Passkeys != 1 || st.RecoveryCodesLeft != RecoveryCodeCount {
		t.Errorf("state %+v", st)
	}
	// Reset removes passkeys too.
	if err := r.ResetMFA(ctx, u.ID); err != nil {
		t.Fatal(err)
	}
	if st, _ := r.MFAState(ctx, u.ID); st.Enrolled || st.Passkeys != 0 {
		t.Errorf("after reset %+v", st)
	}
	// Then a first enrollment works.
	if _, err := r.EnrollPasskey(ctx, u.ID, "example.org", testCredential(), "Phone", EnrollFirst); err != nil {
		t.Fatal(err)
	}
	if n, _ := r.OpenEnrollmentAll(ctx, nil); n != 0 {
		t.Errorf("enrollment reopened for %d accounts with a passkey", n)
	}
}

func TestRegisterWithPasskey(t *testing.T) {
	r, _ := newPasskeyRealm(t)
	_, token, err := r.CreateInvitation(ctx, InvitationRequest{Name: "team", Lifetime: time.Hour, MaxUses: 1})
	if err != nil {
		t.Fatal(err)
	}
	pr, _, err := r.PrepareRegistration(ctx, Registration{Username: "carol", Password: "example-password", Invitation: token}, true)
	if err != nil {
		t.Fatal(err)
	}
	if pr.UserID == "" {
		t.Fatal("prepared registration has no account ID")
	}
	u, _, codes, err := r.RegisterWithPasskey(ctx, pr, "example.org", testCredential(), "")
	if err != nil || len(codes) != RecoveryCodeCount {
		t.Fatal(codes, err)
	}
	// The account has the UUID the passkey was created for.
	if u.ID != pr.UserID {
		t.Errorf("account %s, prepared %s", u.ID, pr.UserID)
	}
	if st, _ := r.MFAState(ctx, u.ID); st.Passkeys != 1 {
		t.Errorf("state %+v", st)
	}
}
