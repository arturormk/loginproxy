package realm

import (
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/arturormk/loginproxy/internal/totp"
)

func TestEnrollmentInvitation(t *testing.T) {
	r, c := newMFARealm(t, 0)
	u, secret, _ := enrolled(t, r, c, "ana")
	bea, _ := r.CreateUser(ctx, "bea", nil)

	inv, token, err := r.CreateEnrollmentInvitation(ctx, u.ID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if inv.EnrollmentFor != u.ID || inv.MaxUses != 1 || !inv.Active() {
		t.Fatalf("invitation %+v", inv)
	}
	var ire *InvitationRequestError
	if _, _, err := r.CreateEnrollmentInvitation(ctx, u.ID, 0); !errors.As(err, &ire) || ire.Reason != "invalid_expiry" {
		t.Errorf("zero lifetime: %v", err)
	}
	svc, _ := r.CreateServiceAccount(ctx, "robot")
	if _, _, err := r.CreateEnrollmentInvitation(ctx, svc.ID, time.Hour); !errors.Is(err, ErrServiceAccount) {
		t.Errorf("service account: %v", err)
	}

	// It works only for its account, and never registers.
	if _, _, err := r.CheckEnrollmentInvitation(ctx, "bea", token); invitationReason(err) != "wrong_user" {
		t.Errorf("other account: %v", err)
	}
	if _, _, err := r.CheckEnrollmentInvitation(ctx, "nobody", token); invitationReason(err) != "wrong_user" {
		t.Errorf("unknown account: %v", err)
	}
	if _, _, err := r.Register(ctx, Registration{Username: "cyd", Password: "example-password", Invitation: token}); invitationReason(err) != "not_registration" {
		t.Errorf("registration with an enrollment invitation: %v", err)
	}
	reg, regToken, _ := r.CreateInvitation(ctx, InvitationRequest{Lifetime: time.Hour, MaxUses: 5})
	if _, _, err := r.CheckEnrollmentInvitation(ctx, "ana", regToken); invitationReason(err) != "not_enrollment" {
		t.Errorf("enrollment with a registration invitation %s: %v", reg.ID, err)
	}

	got, ginv, err := r.CheckEnrollmentInvitation(ctx, "ANA", token)
	if err != nil || got.ID != u.ID || ginv.ID != inv.ID {
		t.Fatalf("check: %+v %+v %v", got, ginv, err)
	}

	// It replaces the existing factor and is used up.
	fresh := r.NewTOTPSecret()
	if _, err := r.EnrollWithInvitation(ctx, u.ID, inv.ID, fresh, totp.Code(secret, totp.Step(c.now()))); reason(err) != "wrong_code" {
		t.Errorf("old secret's code: %v", err)
	}
	codes, err := r.EnrollWithInvitation(ctx, u.ID, inv.ID, fresh, totp.Code(fresh, totp.Step(c.now())))
	if err != nil || len(codes) != RecoveryCodeCount {
		t.Fatalf("enroll: %v %v", codes, err)
	}
	c.advance(totp.Period)
	if err := r.VerifyTOTP(ctx, u.ID, totp.Code(fresh, totp.Step(c.now()))); err != nil {
		t.Errorf("new factor: %v", err)
	}
	if err := r.VerifyTOTP(ctx, u.ID, totp.Code(secret, totp.Step(c.now()))); reason(err) != "wrong_code" {
		t.Errorf("old factor still works: %v", err)
	}
	if _, _, err := r.CheckEnrollmentInvitation(ctx, "ana", token); invitationReason(err) != InvitationUsedUp {
		t.Errorf("reused: %v", err)
	}
	if _, err := r.EnrollWithInvitation(ctx, u.ID, inv.ID, fresh, totp.Code(fresh, totp.Step(c.now()))); invitationReason(err) != InvitationUsedUp {
		t.Errorf("enrolled twice: %v", err)
	}
	if after, _ := r.Invitation(ctx, inv.ID); len(after.UserIDs) != 1 || after.UserIDs[0] != u.ID {
		t.Errorf("use not recorded: %+v", after)
	}

	// Disabled, revoked, expired; deleting the account revokes it.
	inv2, token2, _ := r.CreateEnrollmentInvitation(ctx, bea.ID, time.Hour)
	r.SetStatus(ctx, bea.ID, StatusDisabled)
	if _, _, err := r.CheckEnrollmentInvitation(ctx, "bea", token2); invitationReason(err) != "disabled" {
		t.Errorf("disabled: %v", err)
	}
	s := r.NewTOTPSecret()
	if _, err := r.EnrollWithInvitation(ctx, bea.ID, inv2.ID, s, totp.Code(s, totp.Step(c.now()))); invitationReason(err) != "disabled" {
		t.Errorf("disabled enrollment: %v", err)
	}
	r.SetStatus(ctx, bea.ID, StatusActive)
	c.advance(2 * time.Hour)
	if _, _, err := r.CheckEnrollmentInvitation(ctx, "bea", token2); invitationReason(err) != InvitationExpired {
		t.Errorf("expired: %v", err)
	}
	inv3, _, _ := r.CreateEnrollmentInvitation(ctx, bea.ID, time.Hour)
	if err := r.Delete(ctx, bea.ID); err != nil {
		t.Fatal(err)
	}
	if after, _ := r.Invitation(ctx, inv3.ID); after.State != InvitationRevoked || after.RevokeReason != "user_deleted" {
		t.Errorf("not revoked with the account: %+v", after)
	}
}

func TestRegisterWithTOTP(t *testing.T) {
	r, c := newMFARealm(t, 0)
	_, token, _ := r.CreateInvitation(ctx, InvitationRequest{Lifetime: time.Hour, MaxUses: 1})
	reg := Registration{Username: "ana", Password: "example-password", Invitation: token}

	pr, inv, err := r.PrepareRegistration(ctx, reg, true)
	if err != nil || pr.PasswordHash == "" || pr.InvitationID != inv.ID {
		t.Fatalf("prepare: %+v %v", pr, err)
	}
	// Nothing exists until the code is confirmed.
	if _, err := r.UserByName(ctx, "ana"); !errors.Is(err, ErrNotFound) {
		t.Errorf("account created early: %v", err)
	}
	secret := r.NewTOTPSecret()
	if _, _, _, err := r.RegisterWithTOTP(ctx, pr, secret, "000000"); reason(err) != "wrong_code" && reason(err) != "invalid_code" {
		t.Errorf("wrong code: %v", err)
	}
	u, used, codes, err := r.RegisterWithTOTP(ctx, pr, secret, totp.Code(secret, totp.Step(c.now())))
	if err != nil || len(codes) != RecoveryCodeCount || used.ID != inv.ID || used.State != InvitationUsedUp {
		t.Fatalf("register: %+v %+v %v", u, used, err)
	}
	if _, err := r.Authenticate(ctx, "ana", "example-password"); err != nil {
		t.Errorf("password: %v", err)
	}
	if st, _ := r.MFAState(ctx, u.ID); !st.Enrolled {
		t.Errorf("not enrolled: %+v", st)
	}
	// The single-use invitation cannot be confirmed twice.
	pr.Username = "bea"
	if _, _, _, err := r.RegisterWithTOTP(ctx, pr, secret, totp.Code(secret, totp.Step(c.now()))); invitationReason(err) != InvitationUsedUp {
		t.Errorf("second registration: %v", err)
	}

	// Without passwords (code-only realms).
	_, token2, _ := r.CreateInvitation(ctx, InvitationRequest{Lifetime: time.Hour, MaxUses: 1})
	pr2, _, err := r.PrepareRegistration(ctx, Registration{Username: "cyd", Invitation: token2}, false)
	if err != nil || pr2.PasswordHash != "" {
		t.Fatalf("prepare without password: %+v %v", pr2, err)
	}
	cy, _, _, err := r.RegisterWithTOTP(ctx, pr2, secret, totp.Code(secret, totp.Step(c.now())))
	if err != nil || cy.HasPassword {
		t.Errorf("code-only registration: %+v %v", cy, err)
	}

	// The username is taken by the time the code is confirmed.
	_, token3, _ := r.CreateInvitation(ctx, InvitationRequest{Lifetime: time.Hour, MaxUses: 2})
	pr3, _, _ := r.PrepareRegistration(ctx, Registration{Username: "deeb", Invitation: token3}, false)
	r.CreateUser(ctx, "deeb", nil)
	if _, _, _, err := r.RegisterWithTOTP(ctx, pr3, secret, totp.Code(secret, totp.Step(c.now()))); !errors.Is(err, ErrUsernameTaken) {
		t.Errorf("taken meanwhile: %v", err)
	}
}

// Concurrent confirmations of the last place of an invitation: exactly one
// account is created.
func TestRegisterWithTOTPConcurrent(t *testing.T) {
	r, c := newMFARealm(t, 0)
	_, token, _ := r.CreateInvitation(ctx, InvitationRequest{Lifetime: time.Hour, MaxUses: 1})
	secret := r.NewTOTPSecret()
	code := totp.Code(secret, totp.Step(c.now()))
	var prs []PreparedRegistration
	for _, name := range []string{"user1", "user2", "user3", "user4"} {
		pr, _, err := r.PrepareRegistration(ctx, Registration{Username: name, Invitation: token}, false)
		if err != nil {
			t.Fatal(err)
		}
		prs = append(prs, pr)
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	ok := 0
	for _, pr := range prs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, _, _, err := r.RegisterWithTOTP(ctx, pr, secret, code); err == nil {
				mu.Lock()
				ok++
				mu.Unlock()
			} else if !errors.Is(err, ErrInvalidInvitation) {
				t.Errorf("unexpected: %v", err)
			}
		}()
	}
	wg.Wait()
	if ok != 1 {
		t.Errorf("%d registrations with a single-use invitation", ok)
	}
}
