package webauthn

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"errors"
	"math/big"
)

// COSE algorithm identifiers (RFC 9053, RFC 8812) offered to
// authenticators, in order of preference.
const (
	AlgES256 int64 = -7
	AlgEdDSA int64 = -8
	AlgRS256 int64 = -257
)

// Algorithms lists the accepted algorithms in the order they are offered.
var Algorithms = []int64{AlgES256, AlgEdDSA, AlgRS256}

// COSE key parameters.
const (
	coseKty    int64 = 1
	coseAlg    int64 = 3
	coseCrv    int64 = -1 // EC2, OKP
	coseX      int64 = -2
	coseY      int64 = -3
	coseRSAN   int64 = -1
	coseRSAE   int64 = -2
	ktyOKP     int64 = 1
	ktyEC2     int64 = 2
	ktyRSA     int64 = 3
	crvP256    int64 = 1
	crvEd25519 int64 = 6
	minRSABits       = 2048
)

var errKey = errors.New("unsupported or malformed public key")

// publicKey is a parsed COSE public key.
type publicKey struct {
	alg int64
	key crypto.PublicKey
}

func intParam(m cborMap, k int64) (int64, bool) {
	v, ok := m.get(k)
	i, isInt := v.(int64)
	return i, ok && isInt
}

func bytesParam(m cborMap, k int64) ([]byte, bool) {
	v, ok := m.get(k)
	b, isBytes := v.([]byte)
	return b, ok && isBytes
}

// parseCOSEKey parses an encoded COSE_Key of one of the accepted
// algorithms.
func parseCOSEKey(data []byte) (*publicKey, error) {
	v, err := decodeCBORAll(data)
	if err != nil {
		return nil, errKey
	}
	return coseKeyFrom(v)
}

func coseKeyFrom(v any) (*publicKey, error) {
	m, ok := v.(cborMap)
	if !ok {
		return nil, errKey
	}
	kty, ok1 := intParam(m, coseKty)
	alg, ok2 := intParam(m, coseAlg)
	if !ok1 || !ok2 {
		return nil, errKey
	}
	switch {
	case kty == ktyEC2 && alg == AlgES256:
		crv, ok := intParam(m, coseCrv)
		x, okx := bytesParam(m, coseX)
		y, oky := bytesParam(m, coseY)
		if !ok || crv != crvP256 || !okx || !oky || len(x) != 32 || len(y) != 32 {
			return nil, errKey
		}
		pt := append(append([]byte{4}, x...), y...)
		k, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), pt)
		if err != nil {
			return nil, errKey
		}
		return &publicKey{alg, k}, nil
	case kty == ktyOKP && alg == AlgEdDSA:
		crv, ok := intParam(m, coseCrv)
		x, okx := bytesParam(m, coseX)
		if !ok || crv != crvEd25519 || !okx || len(x) != ed25519.PublicKeySize {
			return nil, errKey
		}
		return &publicKey{alg, ed25519.PublicKey(append([]byte(nil), x...))}, nil
	case kty == ktyRSA && alg == AlgRS256:
		n, okn := bytesParam(m, coseRSAN)
		e, oke := bytesParam(m, coseRSAE)
		if !okn || !oke || len(e) == 0 || len(e) > 4 {
			return nil, errKey
		}
		k := &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
		if k.N.BitLen() < minRSABits || k.E < 3 || k.E%2 == 0 {
			return nil, errKey
		}
		return &publicKey{alg, k}, nil
	}
	return nil, errKey
}

// verify checks a WebAuthn signature over data.
func (k *publicKey) verify(data, sig []byte) bool {
	switch k.alg {
	case AlgES256:
		h := sha256.Sum256(data)
		return ecdsa.VerifyASN1(k.key.(*ecdsa.PublicKey), h[:], sig)
	case AlgEdDSA:
		return ed25519.Verify(k.key.(ed25519.PublicKey), data, sig)
	case AlgRS256:
		h := sha256.Sum256(data)
		return rsa.VerifyPKCS1v15(k.key.(*rsa.PublicKey), crypto.SHA256, h[:], sig) == nil
	}
	return false
}
