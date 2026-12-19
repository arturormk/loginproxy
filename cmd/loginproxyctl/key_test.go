package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func publicKeyLine(t *testing.T, comment string) string {
	t.Helper()
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	s, _ := ssh.NewSignerFromKey(k)
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(s.PublicKey()))) + " " + comment + "\n"
}

func TestKeyCommands(t *testing.T) {
	h := newHarness(t)
	h.call("", false, nil, "user", "create", "--realm", "internal", "--service", "backup-agent")

	// From a file, by account name.
	file := filepath.Join(h.dir, "id_ed25519.pub")
	os.WriteFile(file, []byte(publicKeyLine(t, "backup@host")), 0o644)
	r := h.call("", false, nil, "key", "add", "--realm", "internal", "backup-agent", file)
	if r.code != 0 || !strings.Contains(r.stdout, "added SSH key") || !strings.Contains(r.stdout, "SHA256:") {
		t.Fatalf("add from file: %+v", r)
	}
	fp := strings.Fields(r.stdout)[4]

	// From stdin, with a name.
	r = h.call(publicKeyLine(t, ""), false, nil, "key", "add", "--realm", "internal", "--name", "spare", "backup-agent", "-")
	if r.code != 0 {
		t.Fatalf("add from stdin: %+v", r)
	}
	if r := h.call(publicKeyLine(t, ""), false, nil, "key", "add", "--realm", "internal", "backup-agent"); r.code != 0 {
		t.Fatalf("add from implicit stdin: %+v", r)
	}

	r = h.call("", false, nil, "key", "list", "--realm", "internal", "backup-agent")
	if r.code != 0 || !strings.Contains(r.stdout, "backup@host") || !strings.Contains(r.stdout, "spare") || !strings.Contains(r.stdout, "3 SSH keys") {
		t.Fatalf("list: %+v", r)
	}
	if r := h.call("", false, nil, "user", "show", "--realm", "internal", "backup-agent"); !strings.Contains(r.stdout, "SSH keys:       3") {
		t.Errorf("user show: %s", r.stdout)
	}

	r = h.call("", false, nil, "key", "remove", "--realm", "internal", "backup-agent", fp)
	if r.code != 0 || !strings.Contains(r.stdout, "revoked 0 access tokens") {
		t.Fatalf("remove: %+v", r)
	}

	// Errors.
	if r := h.call("ssh-rsa nonsense\n", false, nil, "key", "add", "--realm", "internal", "backup-agent"); r.code != 1 || !strings.Contains(r.stderr, "not an SSH public key") {
		t.Errorf("bad key: %+v", r)
	}
	if r := h.call("", false, nil, "key", "remove", "--realm", "internal", "backup-agent"); r.code != 2 {
		t.Errorf("remove without key: %+v", r)
	}
	if r := h.call("", false, nil, "key", "list", "backup-agent"); r.code != 1 || !strings.Contains(r.stderr, "--realm is required") {
		t.Errorf("no realm: %+v", r)
	}
	if r := h.call("", false, nil, "key", "frobnicate", "--realm", "internal", "backup-agent"); r.code != 2 {
		t.Errorf("unknown subcommand: %+v", r)
	}
}
