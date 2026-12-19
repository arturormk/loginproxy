// Package webauthn verifies WebAuthn (passkey) registration and
// authentication responses for LoginProxy (ADR 0022).
//
// It implements the relying party checks of WebAuthn Level 3 §7.1 and
// §7.2 that apply to LoginProxy's policy: attestation "none" (attestation
// statements are ignored), the algorithms ES256, EdDSA and RS256, origins
// and the RP ID from configuration. Challenges are the caller's: it reads
// the challenge a response carries, checks that it issued it, and passes
// the expected bytes back for verification.
package webauthn

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"slices"
	"strings"
)

// MaxCredentialIDLen is the longest credential ID accepted (WebAuthn §5.4.3).
const MaxCredentialIDLen = 1023

// Authenticator data flags (WebAuthn §6.1).
const (
	flagUP = 0x01 // user present
	flagUV = 0x04 // user verified
	flagBE = 0x08 // backup eligible
	flagBS = 0x10 // backed up
	flagAT = 0x40 // attested credential data included
	flagED = 0x80 // extension data included
)

// Error explains why a response was refused. Reason is a short code for
// audit records:
//
//	malformed, wrong_type, wrong_origin, cross_origin, wrong_rp,
//	not_present, not_verified, bad_signature, unsupported_algorithm,
//	wrong_challenge, counter_regressed
type Error struct{ Reason string }

func (e *Error) Error() string { return "webauthn: " + strings.ReplaceAll(e.Reason, "_", " ") }

func fail(reason string) error { return &Error{reason} }

// RelyingParty holds the configured identity responses are checked against.
type RelyingParty struct {
	ID      string
	Origins []string
}

type authenticatorData struct {
	raw       []byte
	rpIDHash  []byte
	flags     byte
	signCount uint32
	// attested credential data, at registration
	aaguid []byte
	credID []byte
	credPK []byte // the COSE_Key, as encoded
	key    *publicKey
}

func parseAuthenticatorData(b []byte) (*authenticatorData, error) {
	if len(b) < 37 {
		return nil, fail("malformed")
	}
	ad := &authenticatorData{raw: b, rpIDHash: b[:32], flags: b[32], signCount: binary.BigEndian.Uint32(b[33:37])}
	rest := b[37:]
	if ad.flags&flagAT != 0 {
		if len(rest) < 18 {
			return nil, fail("malformed")
		}
		ad.aaguid = rest[:16]
		n := int(binary.BigEndian.Uint16(rest[16:18]))
		rest = rest[18:]
		if n == 0 || n > MaxCredentialIDLen || len(rest) < n {
			return nil, fail("malformed")
		}
		ad.credID, rest = rest[:n], rest[n:]
		v, after, err := decodeCBOR(rest)
		if err != nil {
			return nil, fail("malformed")
		}
		ad.credPK = rest[:len(rest)-len(after)]
		rest = after
		if ad.key, err = coseKeyFrom(v); err != nil {
			return nil, fail("unsupported_algorithm")
		}
	}
	if ad.flags&flagED != 0 {
		// Extension outputs are not used, but must be well formed.
		v, after, err := decodeCBOR(rest)
		if _, isMap := v.(cborMap); err != nil || !isMap {
			return nil, fail("malformed")
		}
		rest = after
	}
	if len(rest) != 0 {
		return nil, fail("malformed")
	}
	return ad, nil
}

type clientData struct {
	Type        string `json:"type"`
	Challenge   string `json:"challenge"`
	Origin      string `json:"origin"`
	CrossOrigin bool   `json:"crossOrigin"`
}

func b64(s string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "="))
}

// response holds what both ceremonies share.
type response struct {
	id             []byte
	clientDataJSON []byte
	cd             clientData
	challenge      []byte
}

// parseCredential decodes the common part of a PublicKeyCredential in its
// JSON form (PublicKeyCredential.toJSON), and the named fields of its
// response, which must all be present and base64url.
func parseCredential(data []byte, fields ...string) (*response, map[string][]byte, error) {
	var c struct {
		ID       string                     `json:"id"`
		RawID    string                     `json:"rawId"`
		Type     string                     `json:"type"`
		Response map[string]json.RawMessage `json:"response"`
	}
	if err := json.Unmarshal(data, &c); err != nil || c.Type != "public-key" || c.ID == "" || c.ID != c.RawID {
		return nil, nil, fail("malformed")
	}
	r := &response{}
	var err error
	if r.id, err = b64(c.ID); err != nil || len(r.id) == 0 || len(r.id) > MaxCredentialIDLen {
		return nil, nil, fail("malformed")
	}
	out := map[string][]byte{}
	for _, f := range append([]string{"clientDataJSON"}, fields...) {
		var s string
		if raw, ok := c.Response[f]; !ok || json.Unmarshal(raw, &s) != nil {
			return nil, nil, fail("malformed")
		}
		if out[f], err = b64(s); err != nil {
			return nil, nil, fail("malformed")
		}
	}
	r.clientDataJSON = out["clientDataJSON"]
	if err := json.Unmarshal(r.clientDataJSON, &r.cd); err != nil {
		return nil, nil, fail("malformed")
	}
	if r.challenge, err = b64(r.cd.Challenge); err != nil || len(r.challenge) == 0 {
		return nil, nil, fail("malformed")
	}
	return r, out, nil
}

// Challenge is the challenge the response says it answers. The caller
// checks that it issued it before verifying.
func (r *response) Challenge() []byte { return r.challenge }

// CredentialID is the credential's ID.
func (r *response) CredentialID() []byte { return r.id }

func (rp RelyingParty) checkClient(r *response, typ string, challenge []byte) error {
	switch {
	case r.cd.Type != typ:
		return fail("wrong_type")
	case !bytes.Equal(r.challenge, challenge):
		return fail("wrong_challenge")
	case !slices.Contains(rp.Origins, r.cd.Origin):
		return fail("wrong_origin")
	case r.cd.CrossOrigin:
		return fail("cross_origin")
	}
	return nil
}

func (rp RelyingParty) checkAuthData(ad *authenticatorData, requireUV bool) error {
	h := sha256.Sum256([]byte(rp.ID))
	switch {
	case !bytes.Equal(ad.rpIDHash, h[:]):
		return fail("wrong_rp")
	case ad.flags&flagUP == 0:
		return fail("not_present")
	case requireUV && ad.flags&flagUV == 0:
		return fail("not_verified")
	case ad.flags&flagBS != 0 && ad.flags&flagBE == 0:
		// Backed up but not backup eligible is invalid (§6.1.3).
		return fail("malformed")
	}
	return nil
}

// Registration is a parsed registration (credential creation) response.
type Registration struct {
	response
	auth       *authenticatorData
	transports []string
}

// ParseRegistration parses a registration response in its JSON form.
// Attestation statements are not verified (attestation "none").
func ParseRegistration(data []byte) (*Registration, error) {
	r, f, err := parseCredential(data, "attestationObject")
	if err != nil {
		return nil, err
	}
	v, err := decodeCBORAll(f["attestationObject"])
	m, isMap := v.(cborMap)
	if err != nil || !isMap {
		return nil, fail("malformed")
	}
	fmtV, _ := m.get("fmt")
	authV, _ := m.get("authData")
	_, hasStmt := m.get("attStmt")
	if _, ok := fmtV.(string); !ok || !hasStmt {
		return nil, fail("malformed")
	}
	authData, ok := authV.([]byte)
	if !ok {
		return nil, fail("malformed")
	}
	ad, err := parseAuthenticatorData(authData)
	if err != nil {
		return nil, err
	}
	if ad.flags&flagAT == 0 || !bytes.Equal(ad.credID, r.id) {
		return nil, fail("malformed")
	}
	reg := &Registration{response: *r, auth: ad}
	var extra struct {
		Response struct {
			Transports []string `json:"transports"`
		} `json:"response"`
	}
	if json.Unmarshal(data, &extra) == nil && len(extra.Response.Transports) <= 8 {
		reg.transports = extra.Response.Transports
	}
	return reg, nil
}

// Credential is a verified new credential, to store.
type Credential struct {
	ID             []byte
	PublicKey      []byte // COSE_Key
	Algorithm      int64
	SignCount      uint32
	AAGUID         []byte
	BackupEligible bool
	BackedUp       bool
	UserVerified   bool
	Transports     []string
}

// VerifyRegistration checks a registration response against the expected
// challenge and returns the credential to store.
func (rp RelyingParty) VerifyRegistration(r *Registration, challenge []byte, requireUV bool) (Credential, error) {
	if err := rp.checkClient(&r.response, "webauthn.create", challenge); err != nil {
		return Credential{}, err
	}
	if err := rp.checkAuthData(r.auth, requireUV); err != nil {
		return Credential{}, err
	}
	if !slices.Contains(Algorithms, r.auth.key.alg) {
		return Credential{}, fail("unsupported_algorithm")
	}
	return Credential{
		ID:             slices.Clone(r.id),
		PublicKey:      slices.Clone(r.auth.credPK),
		Algorithm:      r.auth.key.alg,
		SignCount:      r.auth.signCount,
		AAGUID:         slices.Clone(r.auth.aaguid),
		BackupEligible: r.auth.flags&flagBE != 0,
		BackedUp:       r.auth.flags&flagBS != 0,
		UserVerified:   r.auth.flags&flagUV != 0,
		Transports:     r.transports,
	}, nil
}

// Assertion is a parsed authentication (credential request) response.
type Assertion struct {
	response
	auth       *authenticatorData
	signature  []byte
	userHandle []byte
}

// ParseAssertion parses an authentication response in its JSON form.
func ParseAssertion(data []byte) (*Assertion, error) {
	r, f, err := parseCredential(data, "authenticatorData", "signature")
	if err != nil {
		return nil, err
	}
	ad, err := parseAuthenticatorData(f["authenticatorData"])
	if err != nil {
		return nil, err
	}
	if ad.flags&flagAT != 0 {
		return nil, fail("malformed")
	}
	a := &Assertion{response: *r, auth: ad, signature: f["signature"]}
	var uh struct {
		Response struct {
			UserHandle *string `json:"userHandle"`
		} `json:"response"`
	}
	if json.Unmarshal(data, &uh) == nil && uh.Response.UserHandle != nil && *uh.Response.UserHandle != "" {
		if a.userHandle, err = b64(*uh.Response.UserHandle); err != nil || len(a.userHandle) > 64 {
			return nil, fail("malformed")
		}
	}
	return a, nil
}

// UserHandle is the user handle the authenticator returned, for
// discoverable credentials; nil if none.
func (a *Assertion) UserHandle() []byte { return a.userHandle }

// StoredCredential is what verification needs from storage.
type StoredCredential struct {
	PublicKey []byte // COSE_Key
	SignCount uint32
}

// AssertionResult describes a verified assertion.
type AssertionResult struct {
	SignCount    uint32
	UserVerified bool
	BackedUp     bool
}

// VerifyAssertion checks an authentication response against the expected
// challenge and the stored credential its ID designates.
func (rp RelyingParty) VerifyAssertion(a *Assertion, challenge []byte, cred StoredCredential, requireUV bool) (AssertionResult, error) {
	if err := rp.checkClient(&a.response, "webauthn.get", challenge); err != nil {
		return AssertionResult{}, err
	}
	if err := rp.checkAuthData(a.auth, requireUV); err != nil {
		return AssertionResult{}, err
	}
	key, err := parseCOSEKey(cred.PublicKey)
	if err != nil {
		return AssertionResult{}, fail("unsupported_algorithm")
	}
	cdHash := sha256.Sum256(a.clientDataJSON)
	signed := append(slices.Clone(a.auth.raw), cdHash[:]...)
	if !key.verify(signed, a.signature) {
		return AssertionResult{}, fail("bad_signature")
	}
	// A counter that does not grow suggests a cloned authenticator
	// (§6.1.1). Authenticators that keep no counter report 0.
	if (a.auth.signCount != 0 || cred.SignCount != 0) && a.auth.signCount <= cred.SignCount {
		return AssertionResult{}, fail("counter_regressed")
	}
	return AssertionResult{
		SignCount:    a.auth.signCount,
		UserVerified: a.auth.flags&flagUV != 0,
		BackedUp:     a.auth.flags&flagBS != 0,
	}, nil
}
