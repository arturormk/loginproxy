// Package mfakey protects the secrets of multi-factor authentication at
// rest (ADR 0020). TOTP secrets must be read back to check codes, so they
// cannot be hashed; they are encrypted with AES-256-GCM instead. Recovery
// codes carry only about 50 bits, too few for a plain hash to resist
// offline guessing, so they are stored as HMAC-SHA-256 values. Both keys
// are derived from one master key kept in a file outside every database,
// so a copy of a database or a backup alone reveals nothing usable.
package mfakey

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"strings"
)

// prefix marks key files, like LoginProxy's other secrets, so secret
// scanners recognise a leaked key.
const prefix = "lpm1_"

// format is the first byte of every ciphertext.
const format = 1

// ErrDecrypt is returned for a ciphertext that was not produced by this key
// for the same context: tampered, moved to another row or realm, or sealed
// with another key.
var ErrDecrypt = errors.New("mfa key: cannot decrypt")

// Key holds the derived keys.
type Key struct {
	id   byte
	aead cipher.AEAD
	mac  []byte
}

// Generate returns the contents of a new key file.
func Generate() string {
	var b [32]byte
	_, _ = rand.Read(b[:])
	return prefix + base64.RawURLEncoding.EncodeToString(b[:]) + "\n"
}

// Load reads a key file.
func Load(path string) (*Key, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	k, err := Parse(string(data))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return k, nil
}

// Parse decodes the contents of a key file.
func Parse(s string) (*Key, error) {
	s = strings.TrimSpace(s)
	if !strings.HasPrefix(s, prefix) {
		return nil, errors.New("not an MFA key (expected " + prefix + "…; create one with loginproxyctl mfa keygen)")
	}
	master, err := base64.RawURLEncoding.Strict().DecodeString(s[len(prefix):])
	if err != nil || len(master) != 32 {
		return nil, errors.New("malformed MFA key")
	}
	return fromMaster(master)
}

func fromMaster(master []byte) (*Key, error) {
	derive := func(info string) []byte {
		k, err := hkdf.Key(sha256.New, master, nil, "loginproxy mfa "+info, 32)
		if err != nil {
			panic(err) // only for invalid lengths
		}
		return k
	}
	block, err := aes.NewCipher(derive("encryption"))
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Key{id: derive("key id")[0], aead: aead, mac: derive("mac")}, nil
}

// context binds a ciphertext or MAC to where it belongs. Each part is
// length-prefixed so that no two different contexts encode alike.
func context(parts []string) []byte {
	var b []byte
	for _, p := range parts {
		b = binary.BigEndian.AppendUint32(b, uint32(len(p)))
		b = append(b, p...)
	}
	return b
}

// Seal encrypts plaintext for the given context, for example the realm,
// the user UUID and the purpose. Open succeeds only with the same context.
//
// The result is: format byte, key identifier byte, 12-byte nonce, then the
// GCM ciphertext and tag. The key identifier lets a future key rotation
// tell old ciphertexts from new ones.
func (k *Key) Seal(plaintext []byte, ctx ...string) []byte {
	out := make([]byte, 2, 2+k.aead.NonceSize()+len(plaintext)+k.aead.Overhead())
	out[0], out[1] = format, k.id
	nonce := make([]byte, k.aead.NonceSize())
	_, _ = rand.Read(nonce)
	out = append(out, nonce...)
	return k.aead.Seal(out, nonce, plaintext, context(append([]string{"seal"}, ctx...)))
}

// Open decrypts a ciphertext from Seal.
func (k *Key) Open(ciphertext []byte, ctx ...string) ([]byte, error) {
	ns := k.aead.NonceSize()
	if len(ciphertext) < 2+ns+k.aead.Overhead() || ciphertext[0] != format || ciphertext[1] != k.id {
		return nil, ErrDecrypt
	}
	pt, err := k.aead.Open(nil, ciphertext[2:2+ns], ciphertext[2+ns:], context(append([]string{"seal"}, ctx...)))
	if err != nil {
		return nil, ErrDecrypt
	}
	return pt, nil
}

// MAC returns an HMAC-SHA-256 of value in the given context.
func (k *Key) MAC(value string, ctx ...string) []byte {
	m := hmac.New(sha256.New, k.mac)
	m.Write(context(append(append([]string{"mac"}, ctx...), value)))
	return m.Sum(nil)
}
