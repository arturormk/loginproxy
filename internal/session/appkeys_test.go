package session

import (
	"errors"
	"strings"
	"testing"
)

func TestAppKeys(t *testing.T) {
	m, _ := newManager(t)
	k, key, err := m.CreateAppKey(ctx, "forum", " primary ")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(key, AppKeyPrefix) || k.Application != "forum" || k.Name != "primary" || !k.Active {
		t.Errorf("created %+v, %q", k, key)
	}
	got, err := m.ValidateAppKey(ctx, key)
	if err != nil || got.ID != k.ID || got.LastUsedAt == nil {
		t.Errorf("ValidateAppKey = %+v, %v", got, err)
	}
	// Other secret kinds and malformed keys are not application keys.
	for _, bad := range []string{"", key[:len(key)-1], "lpt1_" + key[5:], AppKeyPrefix + strings.Repeat("A", 43)} {
		if _, err := m.ValidateAppKey(ctx, bad); !errors.Is(err, ErrNoAppKey) {
			t.Errorf("%q: %v", bad, err)
		}
	}
	if _, _, err := m.CreateAppKey(ctx, "forum", "bad\x00name"); err == nil {
		t.Error("non-printable name accepted")
	}

	k2, _, _ := m.CreateAppKey(ctx, "wiki", "")
	if err := m.RevokeAppKey(ctx, k.ID, ReasonAdmin); err != nil {
		t.Fatal(err)
	}
	if _, err := m.ValidateAppKey(ctx, key); !errors.Is(err, ErrNoAppKey) {
		t.Errorf("revoked key accepted: %v", err)
	}
	if err := m.RevokeAppKey(ctx, k.ID, ReasonAdmin); err != nil {
		t.Errorf("second revoke: %v", err)
	}
	if err := m.RevokeAppKey(ctx, "nope", ReasonAdmin); !errors.Is(err, ErrNoAppKey) {
		t.Errorf("unknown id: %v", err)
	}
	live, _ := m.AppKeys(ctx, "", false)
	all, _ := m.AppKeys(ctx, "", true)
	forum, _ := m.AppKeys(ctx, "forum", true)
	if len(live) != 1 || live[0].ID != k2.ID || len(all) != 2 || len(forum) != 1 {
		t.Errorf("live %v, all %d, forum %d", live, len(all), len(forum))
	}
}
