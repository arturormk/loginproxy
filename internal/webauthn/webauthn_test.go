package webauthn

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"testing"
)

var rp = RelyingParty{ID: "example.org", Origins: []string{"https://app.example.org"}}

// authenticator is a software authenticator for tests.
type authenticator struct {
	alg    int64
	signer crypto.Signer
	credID []byte
	count  uint32
	flags  byte
	rpID   string
	origin string
}

func newAuthenticator(t testing.TB, alg int64) *authenticator {
	t.Helper()
	a := &authenticator{alg: alg, credID: make([]byte, 32), flags: flagUP | flagUV | flagBE | flagBS,
		rpID: rp.ID, origin: rp.Origins[0]}
	rand.Read(a.credID)
	var err error
	switch alg {
	case AlgES256:
		a.signer, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case AlgEdDSA:
		_, a.signer, err = ed25519.GenerateKey(rand.Reader)
	case AlgRS256:
		a.signer, err = rsa.GenerateKey(rand.Reader, 2048)
	}
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func (a *authenticator) coseKey() []byte {
	switch k := a.signer.Public().(type) {
	case *ecdsa.PublicKey:
		b, _ := k.Bytes()
		return encodeCBOR(cborMap{{coseKty, ktyEC2}, {coseAlg, AlgES256}, {coseCrv, crvP256}, {coseX, b[1:33]}, {coseY, b[33:]}})
	case ed25519.PublicKey:
		return encodeCBOR(cborMap{{coseKty, ktyOKP}, {coseAlg, AlgEdDSA}, {coseCrv, crvEd25519}, {coseX, []byte(k)}})
	case *rsa.PublicKey:
		return encodeCBOR(cborMap{{coseKty, ktyRSA}, {coseAlg, AlgRS256}, {coseRSAN, k.N.Bytes()}, {coseRSAE, big.NewInt(int64(k.E)).Bytes()}})
	}
	panic("key")
}

func (a *authenticator) authData(attested bool) []byte {
	h := sha256.Sum256([]byte(a.rpID))
	b := append([]byte(nil), h[:]...)
	flags := a.flags
	if attested {
		flags |= flagAT
	}
	b = append(b, flags)
	b = binary.BigEndian.AppendUint32(b, a.count)
	if attested {
		b = append(b, make([]byte, 16)...) // AAGUID
		b = binary.BigEndian.AppendUint16(b, uint16(len(a.credID)))
		b = append(b, a.credID...)
		b = append(b, a.coseKey()...)
	}
	return b
}

func enc(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func (a *authenticator) clientData(typ string, challenge []byte) []byte {
	cd, _ := json.Marshal(map[string]any{"type": typ, "challenge": enc(challenge), "origin": a.origin, "crossOrigin": false})
	return cd
}

func (a *authenticator) register(challenge []byte) []byte {
	att := encodeCBOR(cborMap{{"fmt", "none"}, {"attStmt", cborMap{}}, {"authData", a.authData(true)}})
	out, _ := json.Marshal(map[string]any{
		"id": enc(a.credID), "rawId": enc(a.credID), "type": "public-key",
		"response": map[string]any{
			"clientDataJSON":    enc(a.clientData("webauthn.create", challenge)),
			"attestationObject": enc(att),
			"transports":        []string{"internal", "hybrid"},
		},
		"clientExtensionResults": map[string]any{},
	})
	return out
}

func (a *authenticator) sign(data []byte) []byte {
	switch a.alg {
	case AlgEdDSA:
		s, _ := a.signer.Sign(rand.Reader, data, crypto.Hash(0))
		return s
	}
	h := sha256.Sum256(data)
	s, _ := a.signer.Sign(rand.Reader, h[:], crypto.SHA256)
	return s
}

func (a *authenticator) assert(challenge, userHandle []byte) []byte {
	a.count++
	ad := a.authData(false)
	cd := a.clientData("webauthn.get", challenge)
	h := sha256.Sum256(cd)
	resp := map[string]any{
		"clientDataJSON":    enc(cd),
		"authenticatorData": enc(ad),
		"signature":         enc(a.sign(append(append([]byte(nil), ad...), h[:]...))),
	}
	if userHandle != nil {
		resp["userHandle"] = enc(userHandle)
	}
	out, _ := json.Marshal(map[string]any{"id": enc(a.credID), "rawId": enc(a.credID), "type": "public-key", "response": resp})
	return out
}

func challenge() []byte {
	c := make([]byte, 32)
	rand.Read(c)
	return c
}

func reason(err error) string {
	var e *Error
	if errors.As(err, &e) {
		return e.Reason
	}
	if err == nil {
		return ""
	}
	return err.Error()
}

func TestRegisterAndAssert(t *testing.T) {
	for _, alg := range Algorithms {
		a := newAuthenticator(t, alg)
		c := challenge()
		reg, err := ParseRegistration(a.register(c))
		if err != nil {
			t.Fatalf("alg %d: parse registration: %v", alg, err)
		}
		cred, err := rp.VerifyRegistration(reg, c, true)
		if err != nil {
			t.Fatalf("alg %d: verify registration: %v", alg, err)
		}
		if cred.Algorithm != alg || !cred.BackupEligible || !cred.UserVerified || len(cred.Transports) != 2 || string(cred.ID) != string(a.credID) {
			t.Fatalf("alg %d: credential %+v", alg, cred)
		}

		stored := StoredCredential{PublicKey: cred.PublicKey, SignCount: cred.SignCount}
		c = challenge()
		as, err := ParseAssertion(a.assert(c, []byte("user-uuid-bytes!")))
		if err != nil {
			t.Fatalf("alg %d: parse assertion: %v", alg, err)
		}
		if string(as.CredentialID()) != string(a.credID) || string(as.UserHandle()) != "user-uuid-bytes!" || string(as.Challenge()) != string(c) {
			t.Fatalf("alg %d: assertion fields", alg)
		}
		res, err := rp.VerifyAssertion(as, c, stored, true)
		if err != nil || res.SignCount != 1 || !res.UserVerified {
			t.Fatalf("alg %d: verify assertion: %+v %v", alg, res, err)
		}
	}
}

func TestRegistrationRefusals(t *testing.T) {
	cases := []struct {
		name   string
		tweak  func(a *authenticator)
		uv     bool
		chal   func(c []byte) []byte
		reason string
	}{
		{"other challenge", nil, true, func([]byte) []byte { return challenge() }, "wrong_challenge"},
		{"other origin", func(a *authenticator) { a.origin = "https://evil.example" }, true, nil, "wrong_origin"},
		{"other RP", func(a *authenticator) { a.rpID = "evil.example" }, true, nil, "wrong_rp"},
		{"not present", func(a *authenticator) { a.flags &^= flagUP }, false, nil, "not_present"},
		{"not verified", func(a *authenticator) { a.flags &^= flagUV }, true, nil, "not_verified"},
		{"backed up, not eligible", func(a *authenticator) { a.flags &^= flagBE }, false, nil, "malformed"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a := newAuthenticator(t, AlgES256)
			if tc.tweak != nil {
				tc.tweak(a)
			}
			c := challenge()
			reg, err := ParseRegistration(a.register(c))
			if err == nil {
				want := c
				if tc.chal != nil {
					want = tc.chal(c)
				}
				_, err = rp.VerifyRegistration(reg, want, tc.uv)
			}
			if reason(err) != tc.reason {
				t.Fatalf("got %v, want %s", err, tc.reason)
			}
		})
	}
	// Without required verification, an unverified registration passes.
	a := newAuthenticator(t, AlgEdDSA)
	a.flags &^= flagUV
	c := challenge()
	reg, _ := ParseRegistration(a.register(c))
	if cred, err := rp.VerifyRegistration(reg, c, false); err != nil || cred.UserVerified {
		t.Fatalf("preferred UV: %+v %v", cred, err)
	}
	// An assertion is not a registration, nor the other way round.
	as := a.assert(c, nil)
	if _, err := ParseRegistration(as); reason(err) != "malformed" {
		t.Errorf("assertion as registration: %v", err)
	}
	if _, err := ParseAssertion(a.register(c)); reason(err) != "malformed" {
		t.Errorf("registration as assertion: %v", err)
	}
}

func TestAssertionRefusals(t *testing.T) {
	a := newAuthenticator(t, AlgES256)
	c := challenge()
	reg, _ := ParseRegistration(a.register(c))
	cred, _ := rp.VerifyRegistration(reg, c, true)
	stored := StoredCredential{PublicKey: cred.PublicKey}

	other := newAuthenticator(t, AlgES256)
	otherReg, _ := ParseRegistration(other.register(c))
	otherCred, _ := rp.VerifyRegistration(otherReg, c, true)

	verify := func(resp []byte, want []byte, sc StoredCredential, uv bool) error {
		as, err := ParseAssertion(resp)
		if err != nil {
			return err
		}
		_, err = rp.VerifyAssertion(as, want, sc, uv)
		return err
	}

	c = challenge()
	if err := verify(a.assert(c, nil), c, StoredCredential{PublicKey: otherCred.PublicKey}, true); reason(err) != "bad_signature" {
		t.Errorf("other key: %v", err)
	}
	if err := verify(a.assert(c, nil), challenge(), stored, true); reason(err) != "wrong_challenge" {
		t.Errorf("challenge: %v", err)
	}
	// Counter: must grow when the authenticator keeps one.
	stored.SignCount = 10
	a.count = 4
	if err := verify(a.assert(c, nil), c, stored, true); reason(err) != "counter_regressed" {
		t.Errorf("counter: %v", err)
	}
	a.count = 10
	if err := verify(a.assert(c, nil), c, stored, true); err != nil {
		t.Errorf("counter grew: %v", err)
	}
	// Synced passkeys keep no counter: 0 and 0 are fine. (assert adds one
	// to the count, so this makes it report 0.)
	stored.SignCount = 0
	a.count = ^uint32(0)
	if err := verify(a.assert(c, nil), c, stored, true); err != nil {
		t.Errorf("zero counters: %v", err)
	}

	a.count = 100
	a.flags &^= flagUV
	if err := verify(a.assert(c, nil), c, stored, true); reason(err) != "not_verified" {
		t.Errorf("UV required: %v", err)
	}
	if err := verify(a.assert(c, nil), c, stored, false); err != nil {
		t.Errorf("UV preferred: %v", err)
	}

	// A tampered signature, authenticator data or client data fails.
	var doc map[string]any
	json.Unmarshal(a.assert(c, nil), &doc)
	resp := doc["response"].(map[string]any)
	cd, _ := base64.RawURLEncoding.DecodeString(resp["clientDataJSON"].(string))
	var cdm map[string]any
	json.Unmarshal(cd, &cdm)
	cdm["extra"] = "x"
	cd2, _ := json.Marshal(cdm)
	resp["clientDataJSON"] = enc(cd2)
	tampered, _ := json.Marshal(doc)
	if err := verify(tampered, c, stored, false); reason(err) != "bad_signature" {
		t.Errorf("tampered client data: %v", err)
	}
	// Cross-origin iframes are refused.
	cdm["crossOrigin"] = true
	delete(cdm, "extra")
	cd3, _ := json.Marshal(cdm)
	resp["clientDataJSON"] = enc(cd3)
	cross, _ := json.Marshal(doc)
	if err := verify(cross, c, stored, false); reason(err) != "cross_origin" {
		t.Errorf("cross origin: %v", err)
	}
}

func TestMalformedResponses(t *testing.T) {
	a := newAuthenticator(t, AlgES256)
	c := challenge()
	good := a.register(c)
	var doc map[string]any
	json.Unmarshal(good, &doc)
	mutate := func(f func(map[string]any)) []byte {
		var d map[string]any
		json.Unmarshal(good, &d)
		f(d)
		out, _ := json.Marshal(d)
		return out
	}
	for name, in := range map[string][]byte{
		"not json":     []byte("{"),
		"wrong type":   mutate(func(d map[string]any) { d["type"] = "password" }),
		"id mismatch":  mutate(func(d map[string]any) { d["rawId"] = enc([]byte("x")) }),
		"no response":  mutate(func(d map[string]any) { delete(d, "response") }),
		"bad base64":   mutate(func(d map[string]any) { d["response"].(map[string]any)["attestationObject"] = "!!" }),
		"cbor garbage": mutate(func(d map[string]any) { d["response"].(map[string]any)["attestationObject"] = enc([]byte{0xff}) }),
		"no attStmt": mutate(func(d map[string]any) {
			d["response"].(map[string]any)["attestationObject"] = enc(encodeCBOR(cborMap{{"fmt", "none"}, {"authData", a.authData(true)}}))
		}),
		"no attested data": mutate(func(d map[string]any) {
			d["response"].(map[string]any)["attestationObject"] = enc(encodeCBOR(cborMap{{"fmt", "none"}, {"attStmt", cborMap{}}, {"authData", a.authData(false)}}))
		}),
		"trailing auth data": mutate(func(d map[string]any) {
			d["response"].(map[string]any)["attestationObject"] = enc(encodeCBOR(cborMap{{"fmt", "none"}, {"attStmt", cborMap{}}, {"authData", append(a.authData(true), 0)}}))
		}),
	} {
		if _, err := ParseRegistration(in); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestCOSEKeys(t *testing.T) {
	small, _ := rsa.GenerateKey(rand.Reader, 1024)
	for name, key := range map[string][]byte{
		"RSA 1024":      encodeCBOR(cborMap{{coseKty, ktyRSA}, {coseAlg, AlgRS256}, {coseRSAN, small.N.Bytes()}, {coseRSAE, []byte{1, 0, 1}}}),
		"EC2 wrong alg": encodeCBOR(cborMap{{coseKty, ktyEC2}, {coseAlg, int64(-35)}, {coseCrv, crvP256}, {coseX, make([]byte, 32)}, {coseY, make([]byte, 32)}}),
		"EC2 off curve": encodeCBOR(cborMap{{coseKty, ktyEC2}, {coseAlg, AlgES256}, {coseCrv, crvP256}, {coseX, make([]byte, 32)}, {coseY, make([]byte, 32)}}),
		"OKP short":     encodeCBOR(cborMap{{coseKty, ktyOKP}, {coseAlg, AlgEdDSA}, {coseCrv, crvEd25519}, {coseX, make([]byte, 31)}}),
		"not a map":     encodeCBOR([]any{int64(1)}),
		"trailing":      append(encodeCBOR(cborMap{{coseKty, ktyOKP}, {coseAlg, AlgEdDSA}, {coseCrv, crvEd25519}, {coseX, make([]byte, 32)}}), 0),
	} {
		if _, err := parseCOSEKey(key); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestCBOR(t *testing.T) {
	v := cborMap{{int64(1), int64(-300)}, {"a", []any{[]byte{1, 2}, "x", true, false, nil}}, {int64(-7), int64(1) << 40}}
	got, err := decodeCBORAll(encodeCBOR(v))
	if err != nil {
		t.Fatal(err)
	}
	if string(encodeCBOR(got)) != string(encodeCBOR(v)) {
		t.Errorf("round trip: %#v", got)
	}
	nested := []byte{}
	for range cborMaxDepth + 2 {
		nested = append(nested, 0x81) // array of one
	}
	nested = append(nested, 0x00)
	for name, in := range map[string][]byte{
		"duplicate key": {0xa2, 0x01, 0x00, 0x01, 0x00},
		"float":         {0xf9, 0x3c, 0x00},
		"tag":           {0xc0, 0x00},
		"indefinite":    {0x9f, 0xff},
		"truncated":     {0x58, 0x05, 1, 2},
		"bad utf-8":     {0x61, 0xff},
		"too deep":      nested,
		"huge length":   {0x9b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
		"array key":     {0xa1, 0x80, 0x00},
		"trailing":      {0x00, 0x00},
	} {
		if _, err := decodeCBORAll(in); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// Non-shortest integer encodings are accepted.
	if v, err := decodeCBORAll([]byte{0x19, 0x00, 0x01}); err != nil || v != int64(1) {
		t.Errorf("long encoding: %v %v", v, err)
	}
}

func FuzzCBOR(f *testing.F) {
	f.Add(encodeCBOR(cborMap{{int64(1), int64(2)}, {"fmt", "none"}}))
	f.Add([]byte{0x9f})
	f.Fuzz(func(t *testing.T, in []byte) {
		v, err := decodeCBORAll(in)
		if err != nil {
			return
		}
		// Whatever is accepted re-encodes to something that decodes the same.
		again, err := decodeCBORAll(encodeCBOR(v))
		if err != nil || string(encodeCBOR(again)) != string(encodeCBOR(v)) {
			t.Fatalf("unstable: %x", in)
		}
	})
}

func FuzzParseResponses(f *testing.F) {
	a := newAuthenticator(f, AlgES256)
	c := challenge()
	f.Add(a.register(c))
	f.Add(a.assert(c, []byte("h")))
	f.Fuzz(func(t *testing.T, in []byte) {
		if reg, err := ParseRegistration(in); err == nil {
			rp.VerifyRegistration(reg, reg.Challenge(), false)
		}
		if as, err := ParseAssertion(in); err == nil {
			rp.VerifyAssertion(as, as.Challenge(), StoredCredential{PublicKey: a.coseKey()}, false)
		}
	})
}

// TestChromeResponses verifies responses recorded from Chrome's virtual
// authenticator (testdata/capture-chrome.mjs): real browser encoding of
// client data, attestation objects and signatures.
func TestChromeResponses(t *testing.T) {
	files, _ := filepath.Glob("testdata/chrome-*.json")
	if len(files) == 0 {
		t.Fatal("no recorded responses")
	}
	for _, file := range files {
		t.Run(filepath.Base(file), func(t *testing.T) {
			raw, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			var fx struct {
				Origin       string          `json:"origin"`
				RPID         string          `json:"rp_id"`
				UserHandle   string          `json:"user_handle"`
				RegChallenge string          `json:"registration_challenge"`
				AsChallenge  string          `json:"assertion_challenge"`
				Registration json.RawMessage `json:"registration"`
				Assertion    json.RawMessage `json:"assertion"`
			}
			if err := json.Unmarshal(raw, &fx); err != nil {
				t.Fatal(err)
			}
			party := RelyingParty{ID: fx.RPID, Origins: []string{fx.Origin}}
			regC, _ := b64(fx.RegChallenge)
			asC, _ := b64(fx.AsChallenge)
			handle, _ := b64(fx.UserHandle)

			reg, err := ParseRegistration(fx.Registration)
			if err != nil {
				t.Fatal(err)
			}
			cred, err := party.VerifyRegistration(reg, regC, true)
			if err != nil {
				t.Fatalf("registration: %v", err)
			}
			as, err := ParseAssertion(fx.Assertion)
			if err != nil {
				t.Fatal(err)
			}
			if string(as.CredentialID()) != string(cred.ID) || string(as.UserHandle()) != string(handle) {
				t.Fatal("assertion does not match the registration")
			}
			res, err := party.VerifyAssertion(as, asC, StoredCredential{PublicKey: cred.PublicKey, SignCount: cred.SignCount}, true)
			if err != nil || !res.UserVerified {
				t.Fatalf("assertion: %+v %v", res, err)
			}
			// The same response at another origin or RP ID is refused.
			if _, err := (RelyingParty{ID: fx.RPID, Origins: []string{"http://localhost:1"}}).VerifyAssertion(as, asC, StoredCredential{PublicKey: cred.PublicKey}, true); reason(err) != "wrong_origin" {
				t.Errorf("other origin: %v", err)
			}
			if _, err := (RelyingParty{ID: "example.org", Origins: []string{fx.Origin}}).VerifyAssertion(as, asC, StoredCredential{PublicKey: cred.PublicKey}, true); reason(err) != "wrong_rp" {
				t.Errorf("other RP: %v", err)
			}
		})
	}
}
