package realm

import (
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/arturormk/loginproxy/internal/password"
)

func invite(t *testing.T, r *Realm, req InvitationRequest) (Invitation, string) {
	t.Helper()
	if req.Lifetime == 0 {
		req.Lifetime = 24 * time.Hour
	}
	if req.MaxUses == 0 {
		req.MaxUses = 1
	}
	inv, tok, err := r.CreateInvitation(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	return inv, tok
}

func invitationReason(err error) string {
	var ie *InvitationError
	if errors.As(err, &ie) {
		return ie.Reason
	}
	return ""
}

func TestCreateInvitation(t *testing.T) {
	r := newRealm(t)
	inv, tok := invite(t, r, InvitationRequest{Name: " team ", Application: "forum", MaxUses: 3})
	if !strings.HasPrefix(tok, InvitationPrefix) || len(tok) != len(InvitationPrefix)+43 {
		t.Errorf("token %q", tok)
	}
	if inv.Name != "team" || inv.Application != "forum" || inv.MaxUses != 3 || inv.Uses != 0 ||
		inv.State != InvitationActive || inv.Realm != "internal" || inv.CreatedByApplication != "" {
		t.Errorf("invitation %+v", inv)
	}
	// The token is not stored: the database holds only its hash.
	var n int
	if err := r.store.db.QueryRow("SELECT count(*) FROM invitations WHERE token_hash = ?", tok).Scan(&n); err != nil || n != 0 {
		t.Errorf("token stored in clear: %d, %v", n, err)
	}

	for _, req := range []InvitationRequest{
		{Lifetime: 30 * time.Second, MaxUses: 1},
		{Lifetime: 366 * 24 * time.Hour, MaxUses: 1},
		{Lifetime: time.Hour, MaxUses: 0},
		{Lifetime: time.Hour, MaxUses: MaxInvitationUses + 1},
		{Lifetime: time.Hour, MaxUses: 1, Name: "bad\nname"},
		{Lifetime: time.Hour, MaxUses: 1, Name: strings.Repeat("x", 101)},
	} {
		var re *InvitationRequestError
		if _, _, err := r.CreateInvitation(ctx, req); !errors.As(err, &re) {
			t.Errorf("%+v accepted: %v", req, err)
		}
	}
}

func TestRegister(t *testing.T) {
	r := newRealm(t)
	inv, tok := invite(t, r, InvitationRequest{MaxUses: 2})

	u, used, err := r.Register(ctx, Registration{Username: "alice", Password: "alice-password", Invitation: tok, Application: "web"})
	if err != nil {
		t.Fatal(err)
	}
	if used.ID != inv.ID || used.Uses != 1 || used.State != InvitationActive {
		t.Errorf("invitation after first use %+v", used)
	}
	if u.Kind != KindPerson || u.Status != StatusActive || !u.HasPassword {
		t.Errorf("user %+v", u)
	}
	if _, err := r.Authenticate(ctx, "alice", "alice-password"); err != nil {
		t.Errorf("registered user cannot log in: %v", err)
	}

	// Username taken (case-insensitively); the invitation is not consumed.
	if _, _, err := r.Register(ctx, Registration{Username: "ALICE", Password: "other-password", Invitation: tok}); !errors.Is(err, ErrUsernameTaken) {
		t.Errorf("duplicate username: %v", err)
	}
	// Policy failures do not consume it either.
	var pe *password.PolicyError
	if _, _, err := r.Register(ctx, Registration{Username: "bob", Password: "short", Invitation: tok}); !errors.As(err, &pe) {
		t.Errorf("short password: %v", err)
	}
	var ue *UsernameError
	if _, _, err := r.Register(ctx, Registration{Username: "b!", Password: "bob-password", Invitation: tok}); !errors.As(err, &ue) {
		t.Errorf("bad username: %v", err)
	}

	u2, used, err := r.Register(ctx, Registration{Username: "bob", Password: "bob-password", Invitation: tok})
	if err != nil {
		t.Fatal(err)
	}
	if used.Uses != 2 || used.State != InvitationUsedUp {
		t.Errorf("invitation after last use %+v", used)
	}
	if _, _, err := r.Register(ctx, Registration{Username: "carol", Password: "carol-password", Invitation: tok}); invitationReason(err) != "used_up" {
		t.Errorf("used-up invitation: %v", err)
	}

	got, err := r.Invitation(ctx, inv.ID)
	if err != nil || len(got.UserIDs) != 2 || !slices.Contains(got.UserIDs, u.ID) || !slices.Contains(got.UserIDs, u2.ID) || got.State != InvitationUsedUp {
		t.Errorf("Invitation = %+v, %v (users %s, %s)", got, err, u.ID, u2.ID)
	}
}

func TestRegisterInvitationChecks(t *testing.T) {
	r := newRealm(t)
	reg := func(tok, app string) error {
		_, _, err := r.Register(ctx, Registration{Username: "dave", Password: "dave-password", Invitation: tok, Application: app})
		return err
	}

	if err := reg("", "web"); invitationReason(err) != "malformed" || !errors.Is(err, ErrInvalidInvitation) {
		t.Errorf("empty token: %v", err)
	}
	if err := reg(InvitationPrefix+strings.Repeat("A", 43), "web"); invitationReason(err) != "unknown" {
		t.Errorf("unknown token: %v", err)
	}

	_, scoped := invite(t, r, InvitationRequest{Application: "forum"})
	if err := reg(scoped, "web"); invitationReason(err) != "wrong_application" {
		t.Errorf("other application: %v", err)
	}

	inv, revoked := invite(t, r, InvitationRequest{})
	if _, err := r.RevokeInvitation(ctx, inv.ID, "admin"); err != nil {
		t.Fatal(err)
	}
	if err := reg(revoked, "web"); invitationReason(err) != "revoked" {
		t.Errorf("revoked: %v", err)
	}

	_, expired := invite(t, r, InvitationRequest{Lifetime: time.Hour})
	later := time.Now().Add(2 * time.Hour)
	r.now = func() time.Time { return later }
	if err := reg(expired, "web"); invitationReason(err) != "expired" {
		t.Errorf("expired: %v", err)
	}
	// An invalid invitation reveals nothing else: a bad username and
	// password still produce the invitation error.
	if _, _, err := r.Register(ctx, Registration{Username: "!", Password: "x", Invitation: expired}); invitationReason(err) != "expired" {
		t.Errorf("checks before the invitation: %v", err)
	}
	if n, _, _ := r.Counts(ctx); n != 0 {
		t.Errorf("%d accounts created", n)
	}
}

func TestRegisterConcurrentSingleUse(t *testing.T) {
	r := newRealm(t)
	_, tok := invite(t, r, InvitationRequest{MaxUses: 1})
	var wg sync.WaitGroup
	results := make([]error, 8)
	for i := range results {
		wg.Go(func() {
			_, _, results[i] = r.Register(ctx, Registration{
				Username: "user" + string(rune('a'+i)), Password: "user-password", Invitation: tok,
			})
		})
	}
	wg.Wait()
	ok := 0
	for _, err := range results {
		switch {
		case err == nil:
			ok++
		case invitationReason(err) != "used_up":
			t.Errorf("unexpected error %v", err)
		}
	}
	if ok != 1 {
		t.Errorf("%d registrations succeeded with a single-use invitation", ok)
	}
	if n, _, _ := r.Counts(ctx); n != 1 {
		t.Errorf("%d accounts exist", n)
	}
}

func TestInvitationListAndRevoke(t *testing.T) {
	r := newRealm(t)
	a, _ := invite(t, r, InvitationRequest{Application: "forum", CreatedByApplication: "forum"})
	b, _ := invite(t, r, InvitationRequest{})
	if _, err := r.RevokeInvitation(ctx, b.ID, "admin"); err != nil {
		t.Fatal(err)
	}
	// Revoking twice keeps the first reason.
	if got, err := r.RevokeInvitation(ctx, b.ID, "other"); err != nil || got.RevokeReason != "admin" || got.State != InvitationRevoked {
		t.Errorf("second revoke = %+v, %v", got, err)
	}
	if _, err := r.RevokeInvitation(ctx, "not-a-uuid", "admin"); !errors.Is(err, ErrInvitationNotFound) {
		t.Errorf("bad id: %v", err)
	}

	live, _ := r.Invitations(ctx, InvitationFilter{})
	all, _ := r.Invitations(ctx, InvitationFilter{Inactive: true})
	mine, _ := r.Invitations(ctx, InvitationFilter{CreatedByApplication: "forum", Inactive: true})
	if len(live) != 1 || live[0].ID != a.ID || len(all) != 2 || len(mine) != 1 || mine[0].ID != a.ID {
		t.Errorf("live %d, all %d, mine %d", len(live), len(all), len(mine))
	}
}
