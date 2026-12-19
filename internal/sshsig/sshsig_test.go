package sshsig

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func signer(t *testing.T, key any) ssh.Signer {
	t.Helper()
	s, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestSignVerifyKeyTypes(t *testing.T) {
	_, edKey, _ := ed25519.GenerateKey(rand.Reader)
	ecKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 3072)
	msg := []byte("lpc1_challenge")
	for name, key := range map[string]any{"ed25519": edKey, "ecdsa": ecKey, "rsa3072": rsaKey} {
		t.Run(name, func(t *testing.T) {
			s := signer(t, key)
			armored, err := Sign(s, "loginproxy", msg)
			if err != nil {
				t.Fatal(err)
			}
			sig, err := Parse(armored)
			if err != nil {
				t.Fatal(err)
			}
			if Fingerprint(sig.Key) != Fingerprint(s.PublicKey()) {
				t.Fatal("parsed key differs from signer")
			}
			if err := sig.Verify("loginproxy", msg); err != nil {
				t.Fatalf("verify: %v", err)
			}
			if err := sig.Verify("loginproxy", []byte("other")); !errors.Is(err, ErrBadSignature) {
				t.Fatalf("other message: %v", err)
			}
			if err := sig.Verify("git", msg); !errors.Is(err, ErrNamespace) {
				t.Fatalf("other namespace: %v", err)
			}
		})
	}
}

func TestWrongNamespaceSignedAsOther(t *testing.T) {
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	armored, _ := Sign(signer(t, k), "git", []byte("m"))
	sig, err := Parse(armored)
	if err != nil {
		t.Fatal(err)
	}
	if err := sig.Verify("loginproxy", []byte("m")); !errors.Is(err, ErrNamespace) {
		t.Fatalf("got %v", err)
	}
	// Relabelling the namespace breaks the signature.
	sig.Namespace = "loginproxy"
	if err := sig.Verify("loginproxy", []byte("m")); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("relabelled: %v", err)
	}
}

func TestRefusesSmallRSA(t *testing.T) {
	k, _ := rsa.GenerateKey(rand.Reader, 2048)
	armored, _ := Sign(signer(t, k), "loginproxy", []byte("m"))
	if _, err := Parse(armored); !errors.Is(err, ErrUnsupportedKey) {
		t.Fatalf("got %v", err)
	}
	line := string(ssh.MarshalAuthorizedKey(signer(t, k).PublicKey()))
	if _, _, err := ParsePublicKey(line); !errors.Is(err, ErrUnsupportedKey) {
		t.Fatalf("public key: %v", err)
	}
}

func TestRefusesSHA1RSA(t *testing.T) {
	k, _ := rsa.GenerateKey(rand.Reader, 3072)
	s := signer(t, k).(ssh.AlgorithmSigner)
	d := []byte("digest")
	sig, err := s.SignWithAlgorithm(rand.Reader, SignedData("loginproxy", "sha512", d), ssh.KeyAlgoRSA)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Parse(Armor(s.PublicKey(), "loginproxy", "sha512", sig)); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("got %v", err)
	}
}

func TestMalformed(t *testing.T) {
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	good, _ := Sign(signer(t, k), "loginproxy", []byte("m"))
	for name, in := range map[string]string{
		"empty":     "",
		"no armor":  "SSHSIG",
		"bad b64":   armorBegin + "\n!!!\n" + armorEnd,
		"truncated": good[:len(good)/2] + "\n" + armorEnd,
		"trailing":  strings.Replace(good, armorEnd, "AAAA\n"+armorEnd, 1),
		"huge":      strings.Repeat("A", maxArmored+1),
	} {
		if _, err := Parse(in); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// CRLF line endings, as a form post may produce, are fine.
	if _, err := Parse(strings.ReplaceAll(good, "\n", "\r\n")); err != nil {
		t.Errorf("CRLF: %v", err)
	}
}

func TestParsePublicKey(t *testing.T) {
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer(t, k).PublicKey())))
	pk, comment, err := ParsePublicKey(line + " backup@host\n")
	if err != nil || comment != "backup@host" || pk.Type() != ssh.KeyAlgoED25519 {
		t.Fatalf("got %v %q %v", pk, comment, err)
	}
	for name, in := range map[string]string{
		"options": `command="x" ` + line,
		"two":     line + "\n" + line,
		"garbage": "not a key",
	} {
		if _, _, err := ParsePublicKey(in); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// TestOpenSSHInterop verifies signatures made by the real ssh-keygen.
func TestOpenSSHInterop(t *testing.T) {
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("ssh-keygen not installed")
	}
	dir := t.TempDir()
	for _, typ := range []string{"ed25519", "ecdsa"} {
		t.Run(typ, func(t *testing.T) {
			key := filepath.Join(dir, "id_"+typ)
			if out, err := exec.Command("ssh-keygen", "-q", "-t", typ, "-N", "", "-C", "machine", "-f", key).CombinedOutput(); err != nil {
				t.Fatalf("keygen: %v %s", err, out)
			}
			msg := "lpc1_AAAAexample"
			cmd := exec.Command("ssh-keygen", "-Y", "sign", "-n", "loginproxy", "-f", key, "-q")
			cmd.Stdin = strings.NewReader(msg)
			out, err := cmd.Output()
			if err != nil {
				t.Fatalf("sign: %v", err)
			}
			sig, err := Parse(string(out))
			if err != nil {
				t.Fatal(err)
			}
			if err := sig.Verify("loginproxy", []byte(msg)); err != nil {
				t.Fatalf("verify: %v", err)
			}
			pub, _ := os.ReadFile(key + ".pub")
			pk, comment, err := ParsePublicKey(string(pub))
			if err != nil || comment != "machine" || Fingerprint(pk) != Fingerprint(sig.Key) {
				t.Fatalf("public key: %v %q", err, comment)
			}
		})
	}
}

// FuzzParse feeds arbitrary input to the parser, which reads untrusted
// request bodies: it must never panic, and whatever it accepts must
// re-verify consistently.
func FuzzParse(f *testing.F) {
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	s, _ := ssh.NewSignerFromKey(k)
	good, _ := Sign(s, "loginproxy", []byte("m"))
	f.Add(good)
	f.Add(armorBegin + "\nU1NIU0lH\n" + armorEnd)
	f.Add("")
	f.Fuzz(func(t *testing.T, in string) {
		sig, err := Parse(in)
		if err != nil {
			return
		}
		_ = sig.Verify("loginproxy", []byte("m"))
		_ = Fingerprint(sig.Key)
	})
}
