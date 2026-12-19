package admin

import (
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"
	"time"

	"github.com/arturormk/loginproxy/internal/session"
	"golang.org/x/crypto/ssh"
)

func newPublicKey(t *testing.T, comment string) string {
	t.Helper()
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	s, _ := ssh.NewSignerFromKey(k)
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(s.PublicKey()))) + " " + comment
}

func TestSSHKeyAdministration(t *testing.T) {
	f := start(t)
	c := f.client
	svc, _ := c.CreateServiceAccount(ctx, "internal", "backup-agent")
	line := newPublicKey(t, "backup@host")

	k, err := c.AddKey(ctx, "internal", svc.ID, AddKeyRequest{PublicKey: line})
	if err != nil || k.Name != "backup@host" || !strings.HasPrefix(k.Fingerprint, "SHA256:") {
		t.Fatalf("AddKey = %+v, %v", k, err)
	}
	if _, err := c.AddKey(ctx, "internal", svc.ID, AddKeyRequest{PublicKey: line}); apiCode(err) != "key_taken" {
		t.Errorf("duplicate: %v", err)
	}
	if _, err := c.AddKey(ctx, "internal", svc.ID, AddKeyRequest{PublicKey: "nope"}); apiCode(err) != "invalid_key" {
		t.Errorf("garbage: %v", err)
	}
	person, _ := c.CreateUser(ctx, "internal", "alice", ptr("example-password"))
	if _, err := c.AddKey(ctx, "internal", person.ID, AddKeyRequest{PublicKey: newPublicKey(t, "")}); apiCode(err) != "not_service_account" {
		t.Errorf("person: %v", err)
	}
	second, err := c.AddKey(ctx, "internal", svc.ID, AddKeyRequest{PublicKey: newPublicKey(t, ""), Name: "spare"})
	if err != nil || second.Name != "spare" {
		t.Fatalf("second key %+v %v", second, err)
	}

	got, _ := c.User(ctx, "internal", svc.ID)
	if got.SSHKeys != 2 {
		t.Errorf("ssh_keys %d", got.SSHKeys)
	}
	list, err := c.Keys(ctx, "internal", svc.ID)
	if err != nil || len(list) != 2 || list[0].ID != k.ID {
		t.Fatalf("Keys = %+v, %v", list, err)
	}

	// Removing a key revokes the tokens obtained with it, and only those.
	keyTok, _, _ := f.sessions.CreateToken(ctx, session.TokenRequest{Scope: "web", UserID: svc.ID, Lifetime: time.Hour, KeyID: k.ID})
	otherTok, _, _ := f.sessions.CreateToken(ctx, session.TokenRequest{Scope: "web", UserID: svc.ID, Lifetime: time.Hour, KeyID: second.ID})
	// By fingerprint, which contains characters that need escaping.
	rm, err := c.RemoveKey(ctx, "internal", svc.ID, k.Fingerprint)
	if err != nil || rm.Key.ID != k.ID || rm.TokensRevoked != 1 {
		t.Fatalf("RemoveKey = %+v, %v", rm, err)
	}
	if tk, _ := f.sessions.Token(ctx, keyTok.ID); tk.Active || tk.RevokeReason != session.ReasonKeyRemoved {
		t.Errorf("token of removed key %+v", tk)
	}
	if tk, _ := f.sessions.Token(ctx, otherTok.ID); !tk.Active {
		t.Error("token of the other key was revoked")
	}
	if _, err := c.RemoveKey(ctx, "internal", svc.ID, k.ID); apiCode(err) != "key_not_found" {
		t.Errorf("removed twice: %v", err)
	}
	// Keys are managed through their own account only.
	if _, err := c.RemoveKey(ctx, "internal", person.ID, second.ID); apiCode(err) != "key_not_found" {
		t.Errorf("through another account: %v", err)
	}
	if rm, err := c.RemoveKey(ctx, "internal", svc.ID, second.ID); err != nil || rm.TokensRevoked != 1 {
		t.Errorf("by ID: %+v %v", rm, err)
	}

	logs := f.logs.String()
	if !strings.Contains(logs, "event=admin.key.add") || !strings.Contains(logs, "event=admin.key.remove") {
		t.Errorf("audit log:\n%s", logs)
	}
}
