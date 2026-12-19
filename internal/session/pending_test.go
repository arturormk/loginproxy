package session

import (
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/arturormk/loginproxy/internal/ids"
)

func newPending(t *testing.T, m *Manager, stage string) (Pending, string) {
	t.Helper()
	p, token, err := m.CreatePending(ctx, Pending{ID: ids.NewUUID(), Scope: "web", UserID: userA,
		Application: "app", Operation: "login", Stage: stage, Methods: []string{MethodPassword},
		Remember: true, Data: []byte("sealed")})
	if err != nil {
		t.Fatal(err)
	}
	return p, token
}

func TestPendingLifecycle(t *testing.T) {
	m, c := newManager(t)
	p, token := newPending(t, m, StageTOTP)
	if !strings.HasPrefix(token, "lpp1_") || p.Realm != "internal" || p.AttemptsLeft != PendingAttempts {
		t.Fatalf("pending %+v token %q", p, token)
	}
	got, err := m.GetPending(ctx, "web", token)
	if err != nil || got.ID != p.ID || got.Stage != StageTOTP || !got.Remember || string(got.Data) != "sealed" ||
		!slices.Equal(got.Methods, []string{"pwd"}) || got.Operation != "login" || got.Application != "app" {
		t.Fatalf("GetPending = %+v, %v", got, err)
	}
	for _, bad := range []struct{ scope, token string }{
		{"other", token}, {"web", "lpp1_x"}, {"web", strings.Replace(token, "lpp1_", "lps1_", 1)}, {"web", ""},
	} {
		if _, err := m.GetPending(ctx, bad.scope, bad.token); !errors.Is(err, ErrNoPending) {
			t.Errorf("GetPending(%q, %q) = %v", bad.scope, bad.token, err)
		}
	}

	// Attempts run out.
	for i := PendingAttempts - 1; i >= 0; i-- {
		if left, err := m.PendingFailed(ctx, p.ID); err != nil || left != i {
			t.Fatalf("PendingFailed = %d, %v; want %d", left, err, i)
		}
	}
	if _, err := m.GetPending(ctx, "web", token); !errors.Is(err, ErrNoPending) {
		t.Errorf("exhausted pending still usable: %v", err)
	}

	// And it expires.
	p, token = newPending(t, m, StageTOTP)
	c.advance(PendingLifetime)
	if _, err := m.GetPending(ctx, "web", token); !errors.Is(err, ErrNoPending) {
		t.Errorf("expired pending still usable: %v", err)
	}
	if err := m.ConsumePending(ctx, p.ID); !errors.Is(err, ErrNoPending) {
		t.Errorf("expired pending consumed: %v", err)
	}
	if _, err := m.AdvancePending(ctx, p.ID, StageTOTPEnrollment, nil, nil); !errors.Is(err, ErrNoPending) {
		t.Errorf("expired pending advanced: %v", err)
	}
	var n int
	m.db.QueryRow("SELECT count(*) FROM pending_authentications").Scan(&n)
	if n != 1 {
		t.Fatalf("%d rows before purge", n)
	}
	m.Purge(ctx, 0)
	m.db.QueryRow("SELECT count(*) FROM pending_authentications").Scan(&n)
	if n != 0 {
		t.Errorf("%d rows after purge", n)
	}
}

func TestPendingAdvanceAndConsume(t *testing.T) {
	m, c := newManager(t)
	p, token := newPending(t, m, StageTOTP)
	m.PendingFailed(ctx, p.ID)
	c.advance(PendingLifetime / 2)
	adv, err := m.AdvancePending(ctx, p.ID, StageTOTPEnrollment, []string{"pwd", "rec"}, []byte("secret"))
	if err != nil {
		t.Fatal(err)
	}
	if adv.Stage != StageTOTPEnrollment || adv.AttemptsLeft != PendingAttempts || string(adv.Data) != "secret" ||
		!adv.ExpiresAt.Equal(c.now().Add(PendingLifetime)) || !slices.Equal(adv.Methods, []string{"pwd", "rec"}) {
		t.Errorf("advanced %+v", adv)
	}
	if got, err := m.GetPending(ctx, "web", token); err != nil || got.Stage != StageTOTPEnrollment {
		t.Errorf("same token after advance: %+v, %v", got, err)
	}

	// Only one of several concurrent completions succeeds.
	var wg sync.WaitGroup
	var mu sync.Mutex
	won := 0
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if m.ConsumePending(ctx, p.ID) == nil {
				mu.Lock()
				won++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if won != 1 {
		t.Errorf("%d consumers won", won)
	}
	if _, err := m.GetPending(ctx, "web", token); !errors.Is(err, ErrNoPending) {
		t.Errorf("consumed pending still usable: %v", err)
	}
}

func TestRecoveryCodeReveal(t *testing.T) {
	m, c := newManager(t)
	s, _, _ := m.Create(ctx, "web", userA, false)
	if err := m.SaveRecoveryCodes(ctx, s.ID, []byte("codes")); err != nil {
		t.Fatal(err)
	}
	if ok, _ := m.HasRecoveryCodes(ctx, s.ID); !ok {
		t.Error("codes not waiting")
	}
	if data, err := m.TakeRecoveryCodes(ctx, s.ID); err != nil || string(data) != "codes" {
		t.Errorf("TakeRecoveryCodes = %q, %v", data, err)
	}
	if _, err := m.TakeRecoveryCodes(ctx, s.ID); !errors.Is(err, ErrNoPending) {
		t.Errorf("codes shown twice: %v", err)
	}

	m.SaveRecoveryCodes(ctx, s.ID, []byte("codes"))
	c.advance(RevealLifetime)
	if _, err := m.TakeRecoveryCodes(ctx, s.ID); !errors.Is(err, ErrNoPending) {
		t.Errorf("expired codes shown: %v", err)
	}
}

func TestSessionMethods(t *testing.T) {
	m, _ := newManager(t)
	s, token, err := m.CreateWith(ctx, "web", userA, false, []string{MethodPassword, MethodOTP})
	if err != nil || !slices.Equal(s.Methods, []string{"pwd", "otp"}) {
		t.Fatalf("CreateWith = %+v, %v", s, err)
	}
	if v, _ := m.Validate(ctx, "web", token); !slices.Equal(v.Methods, []string{"pwd", "otp"}) {
		t.Errorf("validated methods %v", v.Methods)
	}
	if s, _, _ := m.Create(ctx, "web", userA, false); !slices.Equal(s.Methods, []string{"pwd"}) {
		t.Errorf("default methods %v", s.Methods)
	}
	if _, _, err := m.CreateWith(ctx, "web", userA, false, nil); err == nil {
		t.Error("session without methods created")
	}
}

func TestRevokeUserCancelsPending(t *testing.T) {
	m, _ := newManager(t)
	p, token := newPending(t, m, StageTOTPEnrollment)
	if _, err := m.RevokeUser(ctx, p.Realm, p.UserID+"-not", "", ReasonAdmin); err != nil {
		t.Fatal(err)
	}
	if _, err := m.GetPending(ctx, "web", token); err != nil {
		t.Fatalf("another user's revocation cancelled it: %v", err)
	}
	if _, err := m.RevokeUser(ctx, p.Realm, p.UserID, "", ReasonAdmin); err != nil {
		t.Fatal(err)
	}
	if _, err := m.GetPending(ctx, "web", token); !errors.Is(err, ErrNoPending) {
		t.Errorf("pending authentication survived: %v", err)
	}
}
