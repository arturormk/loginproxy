// Package secret generates and verifies LoginProxy's bearer secrets:
// session tokens, access tokens, invitation tokens and application keys.
//
// A secret is a short type prefix ("lps1_", "lpt1_", ...) followed by 32
// random bytes in unpadded base64url. Only its SHA-256 is ever stored. A
// plain hash suffices because a secret carries 256 random bits: there is
// nothing to brute-force, and a copy of a database does not reveal usable
// credentials. The prefix keeps the kinds apart and lets secret scanners
// recognise leaked values.
package secret

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"strings"
)

// encodedLen is the length of 32 bytes in unpadded base64url.
const encodedLen = 43

// New returns a fresh secret with the given prefix and its hash.
func New(prefix string) (string, []byte) {
	var b [32]byte
	// crypto/rand.Read never fails on supported platforms.
	_, _ = rand.Read(b[:])
	s := prefix + base64.RawURLEncoding.EncodeToString(b[:])
	h := sha256.Sum256([]byte(s))
	return s, h[:]
}

// Hash checks that s has the shape of a secret with the given prefix and
// returns its hash. Malformed input is rejected before any lookup.
func Hash(prefix, s string) ([]byte, bool) {
	if len(s) != len(prefix)+encodedLen || !strings.HasPrefix(s, prefix) {
		return nil, false
	}
	if _, err := base64.RawURLEncoding.Strict().DecodeString(s[len(prefix):]); err != nil {
		return nil, false
	}
	h := sha256.Sum256([]byte(s))
	return h[:], true
}

// HasPrefix reports whether s starts with the prefix, without validating
// the rest. It tells LoginProxy's own credentials apart from others.
func HasPrefix(prefix, s string) bool { return strings.HasPrefix(s, prefix) }
