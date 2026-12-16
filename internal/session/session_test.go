package session

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var ctx = context.Background()

const (
	userA = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	userB = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
)

type clock struct{ t time.Time }

func (c *clock) now() time.Time          { return c.t }
func (c *clock) advance(d time.Duration) { c.t = c.t.Add(d) }

func newManager(t *testing.T) (*Manager, *clock) {
	t.Helper()
	m, created, err := Open(ctx, filepath.Join(t.TempDir(), "sessions.sqlite"), map[string]Policy{
		"web": {Realm: "internal", Idle: time.Hour, Absolute: 8 * time.Hour,
			RememberIdle: 7 * 24 * time.Hour, RememberAbsolute: 30 * 24 * time.Hour,
			TokenApps: []string{"api", "cli"}},
		"other":     {Realm: "internal", Idle: time.Hour, Absolute: 8 * time.Hour},
		"community": {Realm: "community", Idle: time.Hour, Absolute: 8 * time.Hour},
	}, nil)
	if err != nil || !created {
		t.Fatal(created, err)
	}
	t.Cleanup(func() { m.Close() })
	c := &clock{t: time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)}
	m.now = c.now
	return m, c
}

func TestCreateAndValidate(t *testing.T) {
	m, _ := newManager(t)
	s, token, err := m.Create(ctx, "web", userA, false)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(token, "lps1_") || len(token) != tokenLen || len(s.ID) != 36 || !s.Active {
		t.Fatalf("session %+v token %q", s, token)
	}
	if strings.Contains(token, s.ID) {
		t.Error("token derived from session ID")
	}
	got, err := m.Validate(ctx, "web", token)
	if err != nil || got.ID != s.ID || got.UserID != userA || got.Realm != "internal" {
		t.Errorf("Validate = %+v, %v", got, err)
	}

	// The token of one scope does not work in another, even in the same realm.
	if _, err := m.Validate(ctx, "other", token); !errors.Is(err, ErrNoSession) {
		t.Errorf("cross-scope: %v", err)
	}
	// Knowing the session ID is not enough.
	for _, bad := range []string{"", s.ID, token[:len(token)-1], token + "A", "lps1_" + strings.Repeat("!", 43), strings.ToUpper(token)} {
		if _, err := m.Validate(ctx, "web", bad); !errors.Is(err, ErrNoSession) {
			t.Errorf("Validate(%q) = %v", bad, err)
		}
	}
}

func TestTokensAreStoredHashed(t *testing.T) {
	m, _ := newManager(t)
	_, token, _ := m.Create(ctx, "web", userA, false)
	var n int
	m.db.QueryRow("SELECT count(*) FROM sessions WHERE token_hash = ? OR token_hash = ?", token, []byte(token)).Scan(&n)
	if n != 0 {
		t.Error("plaintext token stored")
	}
}

func TestIdleAndAbsoluteExpiry(t *testing.T) {
	m, c := newManager(t)
	_, token, _ := m.Create(ctx, "web", userA, false)

	// Activity keeps the session alive past the idle timeout...
	for range 7 {
		c.advance(50 * time.Minute)
		if _, err := m.Validate(ctx, "web", token); err != nil {
			t.Fatalf("active session expired at %v: %v", c.t, err)
		}
	}
	// ...but never past the absolute timeout.
	c.advance(80 * time.Minute) // 7×50 + 80 = 430 min > 8 h
	if _, err := m.Validate(ctx, "web", token); !errors.Is(err, ErrNoSession) {
		t.Errorf("absolute timeout not enforced: %v", err)
	}

	_, idle, _ := m.Create(ctx, "web", userA, false)
	c.advance(61 * time.Minute)
	if _, err := m.Validate(ctx, "web", idle); !errors.Is(err, ErrNoSession) {
		t.Errorf("idle timeout not enforced: %v", err)
	}
}

func TestTouchIsRateLimited(t *testing.T) {
	m, c := newManager(t)
	s, token, _ := m.Create(ctx, "web", userA, false)
	c.advance(30 * time.Second)
	got, _ := m.Validate(ctx, "web", token)
	if !got.LastSeenAt.Equal(s.LastSeenAt) {
		t.Error("last seen written within touch interval")
	}
	c.advance(31 * time.Second)
	got, _ = m.Validate(ctx, "web", token)
	if !got.LastSeenAt.Equal(c.t) {
		t.Error("last seen not written after touch interval")
	}
}

func TestRememberMe(t *testing.T) {
	m, c := newManager(t)
	s, token, _ := m.Create(ctx, "web", userA, true)
	if !s.Remember {
		t.Fatal("remember not honoured")
	}
	c.advance(5 * 24 * time.Hour) // idle 5 days < 7 days
	if _, err := m.Validate(ctx, "web", token); err != nil {
		t.Errorf("remembered session expired: %v", err)
	}
	for range 4 {
		c.advance(6 * 24 * time.Hour)
		m.Validate(ctx, "web", token)
	}
	c.advance(6 * 24 * time.Hour) // 5 + 24 + 6 = 35 days > 30
	if _, err := m.Validate(ctx, "web", token); !errors.Is(err, ErrNoSession) {
		t.Errorf("remember me outlived its absolute limit: %v", err)
	}

	// A scope without remember me downgrades the request.
	s, _, _ = m.Create(ctx, "other", userA, true)
	if s.Remember {
		t.Error("remember me granted where disabled")
	}
}

func TestStricterPolicyApplies(t *testing.T) {
	m, c := newManager(t)
	_, token, _ := m.Create(ctx, "web", userA, false)

	// Tightening the policy affects existing sessions.
	p := m.policies["web"]
	p.Absolute = time.Hour
	m.policies["web"] = p
	c.advance(59 * time.Minute)
	m.Validate(ctx, "web", token)
	c.advance(2 * time.Minute)
	if _, err := m.Validate(ctx, "web", token); !errors.Is(err, ErrNoSession) {
		t.Error("tightened absolute limit not applied")
	}

	// Relaxing it does not extend sessions created under the old one.
	_, token, _ = m.Create(ctx, "web", userA, false) // absolute 1h fixed now
	p.Absolute = 100 * time.Hour
	m.policies["web"] = p
	for range 3 {
		c.advance(25 * time.Minute)
		m.Validate(ctx, "web", token)
	}
	if _, err := m.Validate(ctx, "web", token); !errors.Is(err, ErrNoSession) {
		t.Error("relaxed policy extended an existing session")
	}

	// Removing a scope, or moving it to another realm, invalidates sessions.
	_, token, _ = m.Create(ctx, "web", userA, false)
	p.Realm = "community"
	m.policies["web"] = p
	if _, err := m.Validate(ctx, "web", token); !errors.Is(err, ErrNoSession) {
		t.Error("session survived a realm change of its scope")
	}
	delete(m.policies, "web")
	if _, err := m.Validate(ctx, "web", token); !errors.Is(err, ErrNoSession) {
		t.Error("session survived removal of its scope")
	}
}

func TestRotate(t *testing.T) {
	m, _ := newManager(t)
	s, old, _ := m.Create(ctx, "web", userA, false)
	r, fresh, err := m.Rotate(ctx, s.ID)
	if err != nil || r.ID != s.ID || fresh == old || r.RotatedAt == nil {
		t.Fatalf("Rotate = %+v, %v", r, err)
	}
	if _, err := m.Validate(ctx, "web", old); !errors.Is(err, ErrNoSession) {
		t.Error("old token still valid after rotation")
	}
	if got, err := m.Validate(ctx, "web", fresh); err != nil || got.ID != s.ID {
		t.Errorf("new token: %+v %v", got, err)
	}
	m.Revoke(ctx, s.ID, ReasonLogout)
	if _, _, err := m.Rotate(ctx, s.ID); !errors.Is(err, ErrNoSession) {
		t.Errorf("rotated a revoked session: %v", err)
	}
}

func TestRevoke(t *testing.T) {
	m, _ := newManager(t)
	a1, t1, _ := m.Create(ctx, "web", userA, false)
	a2, t2, _ := m.Create(ctx, "other", userA, false)
	_, t3, _ := m.Create(ctx, "web", userB, false)
	_, t4, _ := m.Create(ctx, "community", userA, false) // same UUID, other realm

	if err := m.Revoke(ctx, a1.ID, ReasonLogout); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Validate(ctx, "web", t1); !errors.Is(err, ErrNoSession) {
		t.Error("revoked session still valid")
	}
	if err := m.Revoke(ctx, a1.ID, ReasonAdmin); err != nil {
		t.Errorf("second revoke: %v", err)
	}
	if s, _ := m.Get(ctx, a1.ID); s.RevokeReason != ReasonLogout {
		t.Errorf("first revocation reason overwritten: %q", s.RevokeReason)
	}
	if err := m.Revoke(ctx, "00000000-0000-4000-8000-000000000000", ReasonAdmin); !errors.Is(err, ErrNoSession) {
		t.Errorf("revoke unknown: %v", err)
	}

	a5, t5, _ := m.Create(ctx, "web", userA, false)
	n, err := m.RevokeUser(ctx, "internal", userA, a5.ID, ReasonPasswordChange)
	if err != nil || n != 1 { // a2 only: a1 already revoked, a5 excepted
		t.Errorf("RevokeUser = %d, %v", n, err)
	}
	if _, err := m.Validate(ctx, "other", t2); !errors.Is(err, ErrNoSession) {
		t.Error("other session of user survived")
	}
	for _, tc := range []struct{ scope, token string }{{"web", t5}, {"web", t3}, {"community", t4}} {
		if _, err := m.Validate(ctx, tc.scope, tc.token); err != nil {
			t.Errorf("unrelated session revoked: %v", err)
		}
	}
	_ = a2

	list, _ := m.List(ctx, Filter{Realm: "internal", UserID: userA})
	if len(list) != 1 || list[0].ID != a5.ID {
		t.Errorf("active list %+v", list)
	}
	all, _ := m.List(ctx, Filter{Realm: "internal", UserID: userA, Inactive: true})
	if len(all) != 3 {
		t.Errorf("full list has %d sessions", len(all))
	}
	counts, _ := m.ActiveCounts(ctx, "internal")
	if counts[userA] != 1 || counts[userB] != 1 {
		t.Errorf("counts %v", counts)
	}
}

func TestPurge(t *testing.T) {
	m, c := newManager(t)
	old, _, _ := m.Create(ctx, "web", userA, false)
	revoked, _, _ := m.Create(ctx, "web", userA, false)
	m.Revoke(ctx, revoked.ID, ReasonLogout)
	c.advance(9 * time.Hour)
	live, _, _ := m.Create(ctx, "web", userA, false)
	c.advance(25 * time.Hour)
	n, err := m.Purge(ctx, 24*time.Hour)
	if err != nil || n != 2 {
		t.Errorf("Purge = %d, %v", n, err)
	}
	if _, err := m.Get(ctx, old.ID); !errors.Is(err, ErrNoSession) {
		t.Error("expired session not purged")
	}
	if _, err := m.Get(ctx, live.ID); err != nil {
		t.Error("recent record purged")
	}
}
