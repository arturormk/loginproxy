package admin

import (
	"crypto/rand"
	"strings"
	"testing"

	"github.com/arturormk/loginproxy/internal/session"
	"github.com/arturormk/loginproxy/internal/webauthn"
)

func stubCredential() webauthn.Credential {
	id := make([]byte, 32)
	_, _ = rand.Read(id)
	return webauthn.Credential{ID: id, PublicKey: []byte{0xa0}, Algorithm: webauthn.AlgES256}
}

func TestPasskeyAdministration(t *testing.T) {
	f := start(t)
	c := f.client
	u, _ := c.CreateUser(ctx, "internal", "alice", ptr("example-password"))
	rl, _ := f.realms.Get("internal")
	pk, err := rl.AddPasskey(ctx, u.ID, "example.org", stubCredential(), "Laptop")
	if err != nil {
		t.Fatal(err)
	}
	list, err := c.Passkeys(ctx, "internal", u.ID)
	if err != nil || len(list) != 1 || list[0].ID != pk.ID || list[0].Name != "Laptop" {
		t.Fatalf("Passkeys = %+v, %v", list, err)
	}

	if _, _, err := f.sessions.Create(ctx, "web", u.ID, false); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.sessions.CreatePending(ctx, session.Pending{ID: "0b4b8c53-6a1c-4d68-9a3f-0e1f2a3b4c5d", Scope: "web",
		UserID: u.ID, Application: "api", Operation: "login", Stage: session.StageSecondFactor, Methods: []string{"pwd"}}); err != nil {
		t.Fatal(err)
	}
	rm, err := c.RemovePasskey(ctx, "internal", u.ID, pk.ID)
	if err != nil || rm.Passkey.ID != pk.ID || rm.SessionsRevoked != 1 {
		t.Fatalf("RemovePasskey = %+v, %v", rm, err)
	}
	// The last factor may go: the administrator decides.
	if list, _ := c.Passkeys(ctx, "internal", u.ID); len(list) != 0 {
		t.Errorf("after removal: %v", list)
	}
	if _, err := c.RemovePasskey(ctx, "internal", u.ID, pk.ID); apiCode(err) != "passkey_not_found" {
		t.Errorf("again: %v", err)
	}
	if !strings.Contains(f.logs.String(), "admin.user.passkey.remove") {
		t.Error("removal not audited")
	}
}
