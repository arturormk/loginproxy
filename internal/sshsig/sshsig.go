// Package sshsig verifies detached SSH signatures in the SSHSIG format that
// "ssh-keygen -Y sign" produces (OpenSSH PROTOCOL.sshsig), and parses the
// public keys LoginProxy accepts for machine authentication (ADR 0021).
package sshsig

import (
	"bytes"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"strings"

	"golang.org/x/crypto/ssh"
)

// MinRSABits is the smallest RSA modulus accepted.
const MinRSABits = 3072

const (
	magic       = "SSHSIG"
	armorBegin  = "-----BEGIN SSH SIGNATURE-----"
	armorEnd    = "-----END SSH SIGNATURE-----"
	maxArmored  = 16 << 10
	sigVersion  = 1
	maxFieldLen = 8 << 10
)

// Errors. ErrUnsupportedKey and ErrBadSignature describe the key or the
// signature; ErrMalformed means the input is not an SSHSIG at all.
var (
	ErrMalformed      = errors.New("malformed SSH signature")
	ErrUnsupportedKey = errors.New("unsupported key type")
	ErrNamespace      = errors.New("wrong signature namespace")
	ErrBadSignature   = errors.New("signature does not verify")
)

// allowedTypes lists the accepted public key algorithms. Certificates are
// not among them.
var allowedTypes = map[string]bool{
	ssh.KeyAlgoED25519:    true,
	ssh.KeyAlgoECDSA256:   true,
	ssh.KeyAlgoECDSA384:   true,
	ssh.KeyAlgoECDSA521:   true,
	ssh.KeyAlgoSKED25519:  true,
	ssh.KeyAlgoSKECDSA256: true,
	ssh.KeyAlgoRSA:        true,
}

// CheckKey reports whether a public key is of an accepted type and size.
func CheckKey(k ssh.PublicKey) error {
	if !allowedTypes[k.Type()] {
		return fmt.Errorf("%w %q", ErrUnsupportedKey, k.Type())
	}
	if k.Type() == ssh.KeyAlgoRSA {
		ck, ok := k.(ssh.CryptoPublicKey)
		if !ok {
			return ErrUnsupportedKey
		}
		rk, ok := ck.CryptoPublicKey().(*rsa.PublicKey)
		if !ok || rk.N.BitLen() < MinRSABits {
			return fmt.Errorf("%w: RSA keys must have at least %d bits", ErrUnsupportedKey, MinRSABits)
		}
	}
	return nil
}

// ParsePublicKey parses one line in authorized_keys format ("ssh-ed25519
// AAAA… comment") and checks that the key is accepted. Options before the
// key type are refused.
func ParsePublicKey(line string) (ssh.PublicKey, string, error) {
	line = strings.TrimSpace(line)
	if strings.ContainsAny(line, "\n\r") {
		return nil, "", errors.New("expected exactly one public key")
	}
	k, comment, opts, rest, err := ssh.ParseAuthorizedKey([]byte(line))
	if err != nil {
		return nil, "", errors.New("not an SSH public key")
	}
	if len(opts) > 0 || len(rest) > 0 {
		return nil, "", errors.New("expected one public key without options")
	}
	if err := CheckKey(k); err != nil {
		return nil, "", err
	}
	return k, comment, nil
}

// Fingerprint returns the SHA-256 fingerprint of a key, as ssh-keygen -l
// prints it.
func Fingerprint(k ssh.PublicKey) string { return ssh.FingerprintSHA256(k) }

// Signature is a parsed SSHSIG.
type Signature struct {
	Key       ssh.PublicKey
	Namespace string
	hashAlg   string
	sig       *ssh.Signature
}

// Parse decodes an armored SSHSIG. It checks the structure and the key
// type, not the signature.
func Parse(armored string) (*Signature, error) {
	if len(armored) > maxArmored {
		return nil, ErrMalformed
	}
	s := strings.TrimSpace(strings.ReplaceAll(armored, "\r\n", "\n"))
	body, ok := strings.CutPrefix(s, armorBegin)
	if !ok {
		return nil, ErrMalformed
	}
	body, ok = strings.CutSuffix(body, armorEnd)
	if !ok {
		return nil, ErrMalformed
	}
	raw, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(body), ""))
	if err != nil {
		return nil, ErrMalformed
	}
	r := reader{b: raw}
	if string(r.fixed(len(magic))) != magic || r.uint32() != sigVersion {
		return nil, ErrMalformed
	}
	pub, ns, reserved, alg, sigBlob := r.str(), r.str(), r.str(), r.str(), r.str()
	if r.err || len(r.b) != 0 {
		return nil, ErrMalformed
	}
	_ = reserved // ignored, as OpenSSH does
	key, err := ssh.ParsePublicKey(pub)
	if err != nil {
		return nil, ErrMalformed
	}
	if err := CheckKey(key); err != nil {
		return nil, err
	}
	var sig ssh.Signature
	if err := ssh.Unmarshal(sigBlob, &sig); err != nil {
		return nil, ErrMalformed
	}
	if alg := string(alg); alg != "sha256" && alg != "sha512" {
		return nil, ErrMalformed
	}
	if key.Type() == ssh.KeyAlgoRSA && sig.Format != ssh.KeyAlgoRSASHA256 && sig.Format != ssh.KeyAlgoRSASHA512 {
		// SHA-1 RSA signatures are refused (OpenSSH refuses them too).
		return nil, ErrBadSignature
	}
	return &Signature{Key: key, Namespace: string(ns), hashAlg: string(alg), sig: &sig}, nil
}

// Verify checks that the signature covers message in namespace.
func (s *Signature) Verify(namespace string, message []byte) error {
	if s.Namespace != namespace {
		return ErrNamespace
	}
	var h hash.Hash
	switch s.hashAlg {
	case "sha256":
		h = sha256.New()
	case "sha512":
		h = sha512.New()
	}
	h.Write(message)
	if err := s.Key.Verify(SignedData(namespace, s.hashAlg, h.Sum(nil)), s.sig); err != nil {
		return ErrBadSignature
	}
	return nil
}

// SignedData is the blob the key actually signs: the magic preamble,
// namespace, reserved field, hash algorithm and message digest.
func SignedData(namespace, hashAlg string, digest []byte) []byte {
	var b bytes.Buffer
	b.WriteString(magic)
	for _, f := range [][]byte{[]byte(namespace), nil, []byte(hashAlg), digest} {
		_ = binary.Write(&b, binary.BigEndian, uint32(len(f)))
		b.Write(f)
	}
	return b.Bytes()
}

// Armor encodes a signature blob made by a key (for clients and tests).
func Armor(key ssh.PublicKey, namespace, hashAlg string, sig *ssh.Signature) string {
	var b bytes.Buffer
	b.WriteString(magic)
	_ = binary.Write(&b, binary.BigEndian, uint32(sigVersion))
	for _, f := range [][]byte{key.Marshal(), []byte(namespace), nil, []byte(hashAlg), ssh.Marshal(sig)} {
		_ = binary.Write(&b, binary.BigEndian, uint32(len(f)))
		b.Write(f)
	}
	enc := base64.StdEncoding.EncodeToString(b.Bytes())
	var out strings.Builder
	out.WriteString(armorBegin + "\n")
	for len(enc) > 70 {
		out.WriteString(enc[:70] + "\n")
		enc = enc[70:]
	}
	out.WriteString(enc + "\n" + armorEnd + "\n")
	return out.String()
}

// Sign makes an SSHSIG over message with a signer, using SHA-512 as
// ssh-keygen does.
func Sign(signer ssh.Signer, namespace string, message []byte) (string, error) {
	d := sha512.Sum512(message)
	data := SignedData(namespace, "sha512", d[:])
	var (
		sig *ssh.Signature
		err error
	)
	if as, ok := signer.(ssh.AlgorithmSigner); ok && signer.PublicKey().Type() == ssh.KeyAlgoRSA {
		sig, err = as.SignWithAlgorithm(nil, data, ssh.KeyAlgoRSASHA512)
	} else {
		sig, err = signer.Sign(nil, data)
	}
	if err != nil {
		return "", err
	}
	return Armor(signer.PublicKey(), namespace, "sha512", sig), nil
}

type reader struct {
	b   []byte
	err bool
}

func (r *reader) fixed(n int) []byte {
	if r.err || len(r.b) < n {
		r.err = true
		return nil
	}
	v := r.b[:n]
	r.b = r.b[n:]
	return v
}

func (r *reader) uint32() uint32 {
	v := r.fixed(4)
	if v == nil {
		return 0
	}
	return binary.BigEndian.Uint32(v)
}

func (r *reader) str() []byte {
	n := r.uint32()
	if n > maxFieldLen {
		r.err = true
		return nil
	}
	return r.fixed(int(n))
}
