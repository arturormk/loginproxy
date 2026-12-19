// Package ids generates and validates the random UUIDs that identify users
// and sessions (BLUEPRINT §8-9).
package ids

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
)

// NewUUID returns a random (version 4, RFC 9562) UUID in canonical
// lower-case form, using the operating system's CSPRNG.
func NewUUID() string {
	var b [16]byte
	// crypto/rand.Read never returns an error on supported platforms; it
	// crashes the program irrecoverably instead of returning weak output.
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40 // version 4
	b[8] = (b[8] & 0x3f) | 0x80 // RFC 9562 variant
	return format(b)
}

func format(b [16]byte) string {
	var s [36]byte
	hex.Encode(s[0:8], b[0:4])
	s[8] = '-'
	hex.Encode(s[9:13], b[4:6])
	s[13] = '-'
	hex.Encode(s[14:18], b[6:8])
	s[18] = '-'
	hex.Encode(s[19:23], b[8:10])
	s[23] = '-'
	hex.Encode(s[24:36], b[10:16])
	return string(s[:])
}

// ErrInvalidUUID is returned for anything that is not a canonical UUID.
var ErrInvalidUUID = errors.New("invalid UUID")

// ParseUUID accepts only the canonical form: 36 characters, lower-case
// hexadecimal, hyphens at positions 8, 13, 18 and 23. Accepting one spelling
// only keeps identifiers unambiguous as database keys and in headers.
func ParseUUID(s string) (string, error) {
	if len(s) != 36 {
		return "", ErrInvalidUUID
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return "", ErrInvalidUUID
			}
		default:
			if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
				return "", ErrInvalidUUID
			}
		}
	}
	return s, nil
}

// UUIDBytes returns the 16 bytes of a canonical UUID, as WebAuthn user
// handles carry them (ADR 0022).
func UUIDBytes(s string) ([]byte, error) {
	if _, err := ParseUUID(s); err != nil {
		return nil, err
	}
	b := make([]byte, 0, 16)
	for _, part := range []string{s[0:8], s[9:13], s[14:18], s[19:23], s[24:36]} {
		p, err := hex.DecodeString(part)
		if err != nil {
			return nil, ErrInvalidUUID
		}
		b = append(b, p...)
	}
	return b, nil
}
