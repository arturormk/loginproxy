package session

import (
	"testing"
	"time"
)

func storedLastSeen(t *testing.T, m *Manager, id string) time.Time {
	t.Helper()
	var v int64
	if err := m.db.QueryRow("SELECT last_seen_at FROM sessions WHERE id = ?", id).Scan(&v); err != nil {
		t.Fatal(err)
	}
	return fromMS(v)
}

func TestLastSeenIsBatched(t *testing.T) {
	m, c := newManager(t)
	s, token, err := m.Create(ctx, "web", userA, false)
	if err != nil {
		t.Fatal(err)
	}
	created := s.LastSeenAt

	// Activity every 50 minutes keeps the session alive past its 1h idle
	// timeout, although nothing has been written yet.
	for i := 0; i < 3; i++ {
		c.advance(50 * time.Minute)
		if _, err := m.Validate(ctx, "web", token); err != nil {
			t.Fatalf("validation %d: %v", i, err)
		}
	}
	if got := storedLastSeen(t, m, s.ID); !got.Equal(created) {
		t.Errorf("last seen written in the request path: %v", got)
	}
	// Every read sees the pending time.
	if g, _ := m.Get(ctx, s.ID); !g.LastSeenAt.Equal(c.now()) || !g.Active {
		t.Errorf("Get: %+v", g)
	}
	if err := m.FlushTouches(ctx); err != nil {
		t.Fatal(err)
	}
	if got := storedLastSeen(t, m, s.ID); !got.Equal(c.now()) {
		t.Errorf("after flush: %v, want %v", got, c.now())
	}
	// An older pending time never overwrites a newer stored one.
	m.touch(touchSession, s.ID, created)
	m.FlushTouches(ctx)
	if got := storedLastSeen(t, m, s.ID); !got.Equal(c.now()) {
		t.Errorf("moved back to %v", got)
	}
}

func TestPurgeSeesPendingActivity(t *testing.T) {
	m, c := newManager(t)
	s, token, _ := m.Create(ctx, "web", userA, false)
	if _, _, err := m.PatchVariables(ctx, PatchRequest{Scope: "web", SessionID: s.ID, App: "forum",
		Patch: patch(t, `{"lang":"en"}`), MaxBytes: 512}); err != nil {
		t.Fatal(err)
	}
	c.advance(50 * time.Minute)
	m.Validate(ctx, "web", token)
	c.advance(50 * time.Minute) // 100 minutes after creation, 50 after last use
	if _, err := m.Purge(ctx, time.Hour); err != nil {
		t.Fatal(err)
	}
	if v, _, err := m.Variables(ctx, s.ID, "forum"); err != nil || len(v) != 1 {
		t.Errorf("variables of a live session purged: %v %v", v, err)
	}
}

func TestTokenAndKeyUseIsBatched(t *testing.T) {
	m, c := newManager(t)
	tok, secret, err := m.CreateToken(ctx, TokenRequest{Scope: "web", UserID: userA})
	if err != nil {
		t.Fatal(err)
	}
	key, keySecret, err := m.CreateAppKey(ctx, "forum", "k")
	if err != nil {
		t.Fatal(err)
	}
	c.advance(time.Hour)
	if _, err := m.ValidateToken(ctx, secret); err != nil {
		t.Fatal(err)
	}
	if _, err := m.ValidateAppKey(ctx, keySecret); err != nil {
		t.Fatal(err)
	}
	if got, _ := m.Token(ctx, tok.ID); got.LastUsedAt == nil || !got.LastUsedAt.Equal(c.now()) {
		t.Errorf("token last used %v", got.LastUsedAt)
	}
	if got, _ := m.AppKey(ctx, key.ID); got.LastUsedAt == nil || !got.LastUsedAt.Equal(c.now()) {
		t.Errorf("key last used %v", got.LastUsedAt)
	}
	if err := m.FlushTouches(ctx); err != nil {
		t.Fatal(err)
	}
	var tu, ku int64
	m.db.QueryRow("SELECT last_used_at FROM access_tokens WHERE id = ?", tok.ID).Scan(&tu)
	m.db.QueryRow("SELECT last_used_at FROM application_keys WHERE id = ?", key.ID).Scan(&ku)
	if !fromMS(tu).Equal(c.now()) || !fromMS(ku).Equal(c.now()) {
		t.Errorf("stored token %v key %v", fromMS(tu), fromMS(ku))
	}
}
