package session

import (
	"bytes"
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

func TestAccessTokenLifecycle(t *testing.T) {
	m, c := newManager(t)
	tok, secret, err := m.CreateToken(ctx, TokenRequest{Scope: "web", UserID: userA, Name: "laptop CLI", Lifetime: 24 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	if !IsAccessToken(secret) || len(secret) != len(accessTokenPrefix)+43 || !tok.Active || tok.Realm != "internal" {
		t.Fatalf("token %+v secret %q", tok, secret)
	}
	if !tok.Allows("api") || !tok.Allows("cli") || len(tok.Applications) != 0 {
		t.Error("unrestricted token should allow every token application")
	}

	got, err := m.ValidateToken(ctx, secret)
	if err != nil || got.ID != tok.ID || got.LastUsedAt == nil {
		t.Errorf("ValidateToken = %+v, %v", got, err)
	}
	// A session token is not an access token, and vice versa.
	_, sessTok, _ := m.Create(ctx, "web", userA, false)
	if _, err := m.ValidateToken(ctx, sessTok); !errors.Is(err, ErrNoToken) {
		t.Errorf("session token accepted as access token: %v", err)
	}
	if _, err := m.Validate(ctx, "web", secret); !errors.Is(err, ErrNoSession) {
		t.Errorf("access token accepted as session token: %v", err)
	}
	for _, bad := range []string{"", "lpt1_", secret + "x", strings.Replace(secret, "lpt1_", "lpt2_", 1), secret[:len(secret)-1] + "!"} {
		if _, err := m.ValidateToken(ctx, bad); !errors.Is(err, ErrNoToken) {
			t.Errorf("ValidateToken(%q): %v", bad, err)
		}
	}

	c.advance(25 * time.Hour)
	if _, err := m.ValidateToken(ctx, secret); !errors.Is(err, ErrNoToken) {
		t.Errorf("expired token: %v", err)
	}
}

func TestAccessTokenRestrictionsAndValidation(t *testing.T) {
	m, _ := newManager(t)
	tok, _, err := m.CreateToken(ctx, TokenRequest{Scope: "web", UserID: userA, Applications: []string{"cli", "cli"}})
	if err != nil || tok.ExpiresAt != nil || len(tok.Applications) != 1 || !tok.Allows("cli") || tok.Allows("api") {
		t.Errorf("restricted token %+v, %v", tok, err)
	}
	cases := []struct {
		req    TokenRequest
		reason string
	}{
		{TokenRequest{Scope: "nope", UserID: userA}, "unknown_scope"},
		{TokenRequest{Scope: "other", UserID: userA}, "application_not_allowed"},
		{TokenRequest{Scope: "web", UserID: userA, Applications: []string{"web-ui"}}, "application_not_allowed"},
		{TokenRequest{Scope: "web", UserID: userA, Name: "a\nb"}, "invalid_name"},
		{TokenRequest{Scope: "web", UserID: userA, Name: strings.Repeat("x", 101)}, "invalid_name"},
		{TokenRequest{Scope: "web", UserID: userA, Lifetime: time.Second}, "invalid_expiry"},
	}
	for _, c := range cases {
		var te *TokenError
		if _, _, err := m.CreateToken(ctx, c.req); !errors.As(err, &te) || te.Reason != c.reason {
			t.Errorf("%+v: %v, want %s", c.req, err, c.reason)
		}
	}
}

func TestAccessTokensStoredHashed(t *testing.T) {
	m, _ := newManager(t)
	_, secret, _ := m.CreateToken(ctx, TokenRequest{Scope: "web", UserID: userA})
	var path string
	m.db.QueryRow("SELECT file FROM pragma_database_list WHERE name = 'main'").Scan(&path)
	m.db.Exec("PRAGMA wal_checkpoint(TRUNCATE)")
	for _, f := range []string{path, path + "-wal"} {
		data, _ := os.ReadFile(f)
		if bytes.Contains(data, []byte(secret)) || bytes.Contains(data, []byte(secret[5:])) {
			t.Errorf("secret stored in %s", f)
		}
	}
}

func TestAccessTokenRevocationAndPurge(t *testing.T) {
	m, c := newManager(t)
	t1, s1, _ := m.CreateToken(ctx, TokenRequest{Scope: "web", UserID: userA})
	_, s2, _ := m.CreateToken(ctx, TokenRequest{Scope: "web", UserID: userA})
	_, s3, _ := m.CreateToken(ctx, TokenRequest{Scope: "web", UserID: userB})

	if err := m.RevokeToken(ctx, t1.ID, ReasonAdmin); err != nil {
		t.Fatal(err)
	}
	if err := m.RevokeToken(ctx, t1.ID, ReasonLogout); err != nil {
		t.Error("second revocation should succeed")
	}
	if got, _ := m.Token(ctx, t1.ID); got.Active || got.RevokeReason != ReasonAdmin {
		t.Errorf("revoked token %+v", got)
	}
	if err := m.RevokeToken(ctx, "00000000-0000-4000-8000-000000000000", ReasonAdmin); !errors.Is(err, ErrNoToken) {
		t.Errorf("unknown token: %v", err)
	}
	if _, err := m.ValidateToken(ctx, s1); !errors.Is(err, ErrNoToken) {
		t.Error("revoked token still valid")
	}

	// Revoking a user's tokens leaves sessions and other users alone.
	_, sess, _ := m.Create(ctx, "web", userA, false)
	if n, err := m.RevokeUserTokens(ctx, "internal", userA, ReasonUserDisabled); err != nil || n != 1 {
		t.Errorf("RevokeUserTokens = %d, %v", n, err)
	}
	if _, err := m.ValidateToken(ctx, s2); !errors.Is(err, ErrNoToken) {
		t.Error("user token survived")
	}
	if _, err := m.ValidateToken(ctx, s3); err != nil {
		t.Error("other user's token revoked")
	}
	if _, err := m.Validate(ctx, "web", sess); err != nil {
		t.Error("session revoked along with tokens")
	}
	if counts, _ := m.ActiveTokenCounts(ctx, "internal"); counts[userA] != 0 || counts[userB] != 1 {
		t.Errorf("counts %v", counts)
	}
	if all, _ := m.Tokens(ctx, Filter{Realm: "internal", Inactive: true}); len(all) != 3 {
		t.Errorf("inactive listing %d", len(all))
	}

	c.advance(8 * 24 * time.Hour)
	if _, err := m.Purge(ctx, 7*24*time.Hour); err != nil {
		t.Fatal(err)
	}
	if all, _ := m.Tokens(ctx, Filter{Inactive: true}); len(all) != 1 {
		t.Errorf("after purge %d tokens, want the live one", len(all))
	}
}

func TestAccessTokenScopeRemoved(t *testing.T) {
	m, _ := newManager(t)
	_, secret, _ := m.CreateToken(ctx, TokenRequest{Scope: "web", UserID: userA})
	m.policies = map[string]Policy{"web": {Realm: "community", Idle: time.Hour, Absolute: time.Hour}}
	if _, err := m.ValidateToken(ctx, secret); !errors.Is(err, ErrNoToken) {
		t.Errorf("token valid after its scope moved to another realm: %v", err)
	}
}

func TestKeyTokens(t *testing.T) {
	m, _ := newManager(t)
	const keyID = "0a1b2c3d-0000-4000-8000-000000000001"
	byKey, secret, err := m.CreateToken(ctx, TokenRequest{Scope: "web", UserID: userA, Lifetime: time.Hour, KeyID: keyID})
	if err != nil || byKey.KeyID != keyID || byKey.Methods() != MethodKey {
		t.Fatalf("key token %+v, %v", byKey, err)
	}
	if v, err := m.ValidateToken(ctx, secret); err != nil || v.KeyID != keyID {
		t.Fatalf("validate: %+v %v", v, err)
	}
	plain, _, _ := m.CreateToken(ctx, TokenRequest{Scope: "web", UserID: userA})
	if plain.KeyID != "" || plain.Methods() != MethodToken {
		t.Fatalf("plain token %+v", plain)
	}
	other, _, _ := m.CreateToken(ctx, TokenRequest{Scope: "web", UserID: userA, Lifetime: time.Hour, KeyID: "0a1b2c3d-0000-4000-8000-000000000002"})

	n, err := m.RevokeKeyTokens(ctx, "internal", keyID, ReasonKeyRemoved)
	if err != nil || n != 1 {
		t.Fatalf("revoked %d, %v", n, err)
	}
	for id, want := range map[string]bool{byKey.ID: false, plain.ID: true, other.ID: true} {
		if tok, _ := m.Token(ctx, id); tok.Active != want {
			t.Errorf("token %s active = %v", id, tok.Active)
		}
	}
	if tok, _ := m.Token(ctx, byKey.ID); tok.RevokeReason != ReasonKeyRemoved {
		t.Errorf("reason %q", tok.RevokeReason)
	}
}
