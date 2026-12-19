package realm

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"fmt"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func pubLine(t *testing.T, key any, comment string) string {
	t.Helper()
	s, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(s.PublicKey()))) + " " + comment
}

func edKey(t *testing.T, comment string) string {
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	return pubLine(t, k, comment)
}

func TestKeys(t *testing.T) {
	r := newRealm(t)
	svc, err := r.CreateServiceAccount(ctx, "backup")
	if err != nil {
		t.Fatal(err)
	}
	line := edKey(t, "backup@host")
	k, err := r.AddKey(ctx, svc.ID, line, "")
	if err != nil {
		t.Fatal(err)
	}
	if k.Name != "backup@host" || k.Type != ssh.KeyAlgoED25519 || !strings.HasPrefix(k.Fingerprint, "SHA256:") ||
		!strings.HasPrefix(line, k.PublicKey) || k.UserID != svc.ID {
		t.Fatalf("key %+v", k)
	}

	// One key, one account.
	other, _ := r.CreateServiceAccount(ctx, "other")
	if _, err := r.AddKey(ctx, other.ID, line, "x"); !errors.Is(err, ErrKeyTaken) {
		t.Fatalf("duplicate: %v", err)
	}
	if _, err := r.AddKey(ctx, svc.ID, line, "x"); !errors.Is(err, ErrKeyTaken) {
		t.Fatalf("duplicate on same account: %v", err)
	}

	got, err := r.KeyByFingerprint(ctx, k.Fingerprint)
	if err != nil || got.ID != k.ID {
		t.Fatalf("by fingerprint: %+v %v", got, err)
	}
	if err := r.RecordKeyUse(ctx, k.ID); err != nil {
		t.Fatal(err)
	}
	list, err := r.Keys(ctx, svc.ID)
	if err != nil || len(list) != 1 || list[0].LastUsedAt == nil {
		t.Fatalf("list: %+v %v", list, err)
	}
	counts, _ := r.KeyCounts(ctx)
	if counts[svc.ID] != 1 || counts[other.ID] != 0 {
		t.Fatalf("counts %v", counts)
	}

	// Removal by fingerprint, and only from the owning account.
	if _, err := r.RemoveKey(ctx, other.ID, k.Fingerprint); !errors.Is(err, ErrKeyNotFound) {
		t.Fatalf("remove from other account: %v", err)
	}
	if _, err := r.RemoveKey(ctx, svc.ID, k.Fingerprint); err != nil {
		t.Fatal(err)
	}
	if ok, _ := r.HasKey(ctx, k.ID, svc.ID); ok {
		t.Fatal("key still present")
	}
	// Removed keys can be registered again, to another account.
	if _, err := r.AddKey(ctx, other.ID, line, ""); err != nil {
		t.Fatal(err)
	}
}

func TestKeysRefused(t *testing.T) {
	r := newRealm(t)
	person, _ := r.CreateUser(ctx, "alice", ptr("example-password"))
	if _, err := r.AddKey(ctx, person.ID, edKey(t, ""), ""); !errors.Is(err, ErrPersonKey) {
		t.Fatalf("person: %v", err)
	}
	svc, _ := r.CreateServiceAccount(ctx, "svc")
	small, _ := rsa.GenerateKey(rand.Reader, 2048)
	var ke *KeyError
	if _, err := r.AddKey(ctx, svc.ID, pubLine(t, small, ""), ""); !errors.As(err, &ke) || ke.Reason != "unsupported_key" {
		t.Fatalf("small RSA: %v", err)
	}
	if _, err := r.AddKey(ctx, svc.ID, "ssh-ed25519 garbage", ""); !errors.As(err, &ke) || ke.Reason != "invalid_key" {
		t.Fatalf("garbage: %v", err)
	}
	if _, err := r.AddKey(ctx, svc.ID, edKey(t, ""), "bad\x00name"); !errors.As(err, &ke) || ke.Reason != "invalid_name" {
		t.Fatalf("name: %v", err)
	}
	for i := range MaxKeysPerAccount {
		if _, err := r.AddKey(ctx, svc.ID, edKey(t, fmt.Sprint(i)), ""); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := r.AddKey(ctx, svc.ID, edKey(t, ""), ""); !errors.As(err, &ke) || ke.Reason != "too_many_keys" {
		t.Fatalf("limit: %v", err)
	}
	if _, err := r.AddKey(ctx, "00000000-0000-4000-8000-000000000000", edKey(t, ""), ""); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown user: %v", err)
	}
}

func TestKeysDeletedWithAccount(t *testing.T) {
	r := newRealm(t)
	svc, _ := r.CreateServiceAccount(ctx, "svc")
	k, err := r.AddKey(ctx, svc.ID, edKey(t, ""), "")
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Delete(ctx, svc.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := r.KeyByFingerprint(ctx, k.Fingerprint); !errors.Is(err, ErrKeyNotFound) {
		t.Fatalf("key survived account: %v", err)
	}
}
