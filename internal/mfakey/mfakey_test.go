package mfakey

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func newKey(t *testing.T) *Key {
	t.Helper()
	k, err := Parse(Generate())
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestSealOpen(t *testing.T) {
	k := newKey(t)
	secret := []byte("twenty bytes secret!")
	ct := k.Seal(secret, "internal", "user-1", "totp")
	if bytes.Contains(ct, secret) {
		t.Fatal("plaintext visible in ciphertext")
	}
	pt, err := k.Open(ct, "internal", "user-1", "totp")
	if err != nil || !bytes.Equal(pt, secret) {
		t.Fatalf("Open = %q, %v", pt, err)
	}
	if bytes.Equal(ct, k.Seal(secret, "internal", "user-1", "totp")) {
		t.Error("nonce reused")
	}

	for name, ctx := range map[string][]string{
		"other user":  {"internal", "user-2", "totp"},
		"other realm": {"community", "user-1", "totp"},
		"other use":   {"internal", "user-1", "pending"},
		"ambiguous":   {"internal", "user-1totp"},
	} {
		if _, err := k.Open(ct, ctx...); !errors.Is(err, ErrDecrypt) {
			t.Errorf("%s: Open = %v", name, err)
		}
	}
	if _, err := newKey(t).Open(ct, "internal", "user-1", "totp"); !errors.Is(err, ErrDecrypt) {
		t.Errorf("other key: %v", err)
	}
	for i := range ct {
		bad := bytes.Clone(ct)
		bad[i] ^= 1
		if _, err := k.Open(bad, "internal", "user-1", "totp"); !errors.Is(err, ErrDecrypt) {
			t.Fatalf("tampered byte %d accepted", i)
		}
	}
	if _, err := k.Open(ct[:10], "internal", "user-1", "totp"); !errors.Is(err, ErrDecrypt) {
		t.Errorf("truncated: %v", err)
	}
}

func TestMAC(t *testing.T) {
	k := newKey(t)
	a := k.MAC("ABCDE12345", "internal", "user-1")
	if !bytes.Equal(a, k.MAC("ABCDE12345", "internal", "user-1")) {
		t.Error("MAC not deterministic")
	}
	if bytes.Equal(a, k.MAC("ABCDE12345", "internal", "user-2")) || bytes.Equal(a, newKey(t).MAC("ABCDE12345", "internal", "user-1")) {
		t.Error("MAC ignores context or key")
	}
}

func TestLoad(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "mfa.key")
	os.WriteFile(good, []byte(Generate()), 0o600)
	if _, err := Load(good); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"", "lpm1_", "lps1_" + strings.Repeat("A", 43), "lpm1_" + strings.Repeat("A", 42), "lpm1_" + strings.Repeat("A", 44)} {
		if _, err := Parse(bad); err == nil {
			t.Errorf("Parse(%q) accepted", bad)
		}
	}
}
