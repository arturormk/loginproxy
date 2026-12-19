package main

import (
	"context"
	"crypto/rand"
	"strings"
	"testing"

	"github.com/arturormk/loginproxy/internal/webauthn"
)

func TestPasskeyCommands(t *testing.T) {
	h := newHarness(t)
	pw := "example-password"
	u, err := h.realm.CreateUser(context.Background(), "alice", &pw)
	if err != nil {
		t.Fatal(err)
	}
	id := make([]byte, 32)
	rand.Read(id)
	pk, err := h.realm.AddPasskey(context.Background(), u.ID, "example.org",
		webauthn.Credential{ID: id, PublicKey: []byte{0xa0}, Algorithm: webauthn.AlgES256, BackupEligible: true}, "Laptop")
	if err != nil {
		t.Fatal(err)
	}

	r := h.call("", false, nil, "user", "passkey", "list", "--realm", "internal", "alice")
	if r.code != 0 || !strings.Contains(r.stdout, pk.ID) || !strings.Contains(r.stdout, "Laptop") || !strings.Contains(r.stdout, "1 passkeys") {
		t.Fatalf("list: %+v", r)
	}
	r = h.call("", false, nil, "user", "mfa", "status", "--realm", "internal", "alice")
	if r.code != 0 || !strings.Contains(r.stdout, "passkeys:") || !strings.Contains(r.stdout, pk.ID) {
		t.Fatalf("mfa status: %+v", r)
	}
	r = h.call("", false, nil, "user", "passkey", "remove", "--realm", "internal", "--id", u.ID, pk.ID)
	if r.code != 0 || !strings.Contains(r.stdout, "removed passkey "+pk.ID) {
		t.Fatalf("remove: %+v", r)
	}
	if r := h.call("", false, nil, "user", "passkey", "remove", "--realm", "internal", "alice", pk.ID); r.code != 1 || !strings.Contains(r.stderr, "no such passkey") {
		t.Errorf("remove again: %+v", r)
	}
	for _, args := range [][]string{
		{"user", "passkey"},
		{"user", "passkey", "fly", "--realm", "internal", "alice"},
		{"user", "passkey", "remove", "--realm", "internal", "alice"},
		{"user", "passkey", "list", "--realm", "internal", "alice", "extra"},
	} {
		if r := h.call("", false, nil, args...); r.code != 2 {
			t.Errorf("%v: %+v", args, r)
		}
	}
}
