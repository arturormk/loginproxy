// Package webauthntest is a software WebAuthn authenticator for tests
// (ADR 0022). It produces the JSON a browser's PublicKeyCredential
// serializes to, for registration and assertion ceremonies.
package webauthntest

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"math/big"
	"sort"
)

// Authenticator flags.
const (
	FlagUP = 0x01
	FlagUV = 0x04
	FlagBE = 0x08
	FlagBS = 0x10
	flagAT = 0x40
)

// Authenticator holds one credential. Its fields may be changed between
// ceremonies to produce wrong responses.
type Authenticator struct {
	Ed25519 bool
	Signer  crypto.Signer
	CredID  []byte
	Count   uint32
	// Counting makes every assertion increase Count, as security keys do;
	// synced passkeys leave it at zero.
	Counting bool
	Flags    byte
	RPID     string
	Origin   string
}

// New returns an ES256 authenticator for rpID used from origin, with user
// presence and verification, like a synced passkey.
func New(rpID, origin string) *Authenticator {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	id := make([]byte, 32)
	_, _ = rand.Read(id)
	return &Authenticator{Signer: k, CredID: id, Flags: FlagUP | FlagUV | FlagBE | FlagBS, RPID: rpID, Origin: origin}
}

// NewEd25519 is New with an EdDSA key.
func NewEd25519(rpID, origin string) *Authenticator {
	a := New(rpID, origin)
	_, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	a.Signer, a.Ed25519 = k, true
	return a
}

func enc(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func (a *Authenticator) coseKey() []byte {
	switch k := a.Signer.Public().(type) {
	case *ecdsa.PublicKey:
		b, _ := k.Bytes()
		return cbor(map[any]any{1: 2, 3: -7, -1: 1, -2: b[1:33], -3: b[33:]})
	case ed25519.PublicKey:
		return cbor(map[any]any{1: 1, 3: -8, -1: 6, -2: []byte(k)})
	}
	panic("webauthntest: unsupported key")
}

func (a *Authenticator) authData(attested bool) []byte {
	h := sha256.Sum256([]byte(a.RPID))
	b := append([]byte(nil), h[:]...)
	flags := a.Flags
	if attested {
		flags |= flagAT
	}
	b = append(b, flags)
	b = binary.BigEndian.AppendUint32(b, a.Count)
	if attested {
		b = append(b, make([]byte, 16)...)
		b = binary.BigEndian.AppendUint16(b, uint16(len(a.CredID)))
		b = append(b, a.CredID...)
		b = append(b, a.coseKey()...)
	}
	return b
}

func (a *Authenticator) clientData(typ string, challenge []byte) []byte {
	cd, _ := json.Marshal(map[string]any{"type": typ, "challenge": enc(challenge), "origin": a.Origin, "crossOrigin": false})
	return cd
}

// Register answers navigator.credentials.create for challenge.
func (a *Authenticator) Register(challenge []byte) string {
	att := cbor(map[any]any{"fmt": "none", "attStmt": map[any]any{}, "authData": a.authData(true)})
	out, _ := json.Marshal(map[string]any{
		"id": enc(a.CredID), "rawId": enc(a.CredID), "type": "public-key",
		"response": map[string]any{
			"clientDataJSON":    enc(a.clientData("webauthn.create", challenge)),
			"attestationObject": enc(att),
			"transports":        []string{"internal", "hybrid"},
		},
		"clientExtensionResults": map[string]any{},
	})
	return string(out)
}

// Assert answers navigator.credentials.get for challenge; userHandle may
// be nil.
func (a *Authenticator) Assert(challenge, userHandle []byte) string {
	if a.Counting {
		a.Count++
	}
	ad := a.authData(false)
	cd := a.clientData("webauthn.get", challenge)
	h := sha256.Sum256(cd)
	data := append(append([]byte(nil), ad...), h[:]...)
	var sig []byte
	if a.Ed25519 {
		sig, _ = a.Signer.Sign(rand.Reader, data, crypto.Hash(0))
	} else {
		d := sha256.Sum256(data)
		sig, _ = a.Signer.Sign(rand.Reader, d[:], crypto.SHA256)
	}
	resp := map[string]any{"clientDataJSON": enc(cd), "authenticatorData": enc(ad), "signature": enc(sig)}
	if userHandle != nil {
		resp["userHandle"] = enc(userHandle)
	}
	out, _ := json.Marshal(map[string]any{"id": enc(a.CredID), "rawId": enc(a.CredID), "type": "public-key",
		"response": resp, "clientExtensionResults": map[string]any{}})
	return string(out)
}

// cbor encodes the few types the responses need: maps with int or string
// keys, byte and text strings, and integers.
func cbor(v any) []byte {
	head := func(major byte, n uint64) []byte {
		switch {
		case n < 24:
			return []byte{major<<5 | byte(n)}
		case n < 1<<8:
			return []byte{major<<5 | 24, byte(n)}
		case n < 1<<16:
			return binary.BigEndian.AppendUint16([]byte{major<<5 | 25}, uint16(n))
		default:
			return binary.BigEndian.AppendUint32([]byte{major<<5 | 26}, uint32(n))
		}
	}
	switch x := v.(type) {
	case int:
		if x < 0 {
			return head(1, uint64(-1-x))
		}
		return head(0, uint64(x))
	case *big.Int:
		return cbor(int(x.Int64()))
	case []byte:
		return append(head(2, uint64(len(x))), x...)
	case string:
		return append(head(3, uint64(len(x))), x...)
	case map[any]any:
		keys := make([]any, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool { return string(cbor(keys[i])) < string(cbor(keys[j])) })
		out := head(5, uint64(len(x)))
		for _, k := range keys {
			out = append(out, cbor(k)...)
			out = append(out, cbor(x[k])...)
		}
		return out
	}
	panic("webauthntest: cannot encode")
}
