// Package totp implements time-based one-time passwords (RFC 6238) with the
// parameters every common authenticator app understands: HMAC-SHA-1, six
// digits and a 30-second period (ADR 0020). The parameters are fixed on
// purpose: some apps silently ignore others and then show wrong codes.
package totp

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"net/url"
	"strings"
	"time"
)

const (
	// SecretSize is the length of generated secrets: 160 bits, as RFC 4226
	// recommends for HMAC-SHA-1.
	SecretSize = 20
	// Digits is the length of a code.
	Digits = 6
	// Period is the length of one time step.
	Period = 30 * time.Second
	// Skew is the number of steps accepted on either side of the current
	// one, for clocks that are slightly off.
	Skew = 1
)

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// NewSecret returns a fresh random secret.
func NewSecret() []byte {
	s := make([]byte, SecretSize)
	// crypto/rand.Read never fails on supported platforms.
	_, _ = rand.Read(s)
	return s
}

// Step returns the time step that contains t.
func Step(t time.Time) int64 { return t.Unix() / int64(Period/time.Second) }

// Code returns the code of secret for the given time step.
func Code(secret []byte, step int64) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(step))
	m := hmac.New(sha1.New, secret)
	m.Write(msg[:])
	sum := m.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	v := binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff
	v %= 1_000_000
	var out [Digits]byte
	for i := Digits - 1; i >= 0; i-- {
		out[i] = byte('0' + v%10)
		v /= 10
	}
	return string(out[:])
}

// Normalize removes the spaces and dashes users type or paste into codes
// ("123 456") and checks that what is left is exactly six digits.
func Normalize(code string) (string, bool) {
	if len(code) > 16 {
		return "", false
	}
	code = strings.NewReplacer(" ", "", "-", "").Replace(code)
	if len(code) != Digits {
		return "", false
	}
	for i := 0; i < len(code); i++ {
		if code[i] < '0' || code[i] > '9' {
			return "", false
		}
	}
	return code, true
}

// Verify checks a normalised code against secret at time now. It accepts
// the steps within Skew of now that are later than lastStep, so that a
// code can never be used twice, and returns the step that matched. Every
// candidate step is computed and compared in constant time, so the timing
// does not reveal which step matched.
func Verify(secret []byte, code string, now time.Time, lastStep int64) (int64, bool) {
	cur := Step(now)
	// ConstantTimeLessOrEq works on non-negative values below 2³¹; time
	// steps stay below that for about two thousand years.
	lastStep = max(lastStep, -1)
	var matched int64
	found := 0
	for s := cur - Skew; s <= cur+Skew; s++ {
		eq := subtle.ConstantTimeCompare([]byte(Code(secret, s)), []byte(code))
		fresh := subtle.ConstantTimeLessOrEq(int(lastStep+1), int(s))
		hit := eq & fresh
		// Prefer the earliest matching step; a code is valid in only one
		// step of the window except by coincidence.
		take := hit & subtle.ConstantTimeEq(int32(found), 0)
		matched = int64(subtle.ConstantTimeSelect(take, int(s), int(matched)))
		found |= hit
	}
	return matched, found == 1
}

// EncodeSecret returns the secret in unpadded base32, as authenticator
// apps expect it.
func EncodeSecret(secret []byte) string { return b32.EncodeToString(secret) }

// FormatSecret returns the base32 secret in groups of four characters, for
// users who type it into an app instead of scanning a QR code.
func FormatSecret(secret []byte) string {
	s := EncodeSecret(secret)
	var b strings.Builder
	for i := 0; i < len(s); i += 4 {
		if i > 0 {
			b.WriteByte(' ')
		}
		b.WriteString(s[i:min(i+4, len(s))])
	}
	return b.String()
}

// URI returns the otpauth:// URI that authenticator apps scan. issuer names
// the service and account the user; both are shown in the app.
func URI(issuer, account string, secret []byte) string {
	label := url.PathEscape(issuer) + ":" + url.PathEscape(account)
	q := url.Values{}
	q.Set("secret", EncodeSecret(secret))
	q.Set("issuer", issuer)
	q.Set("algorithm", "SHA1")
	q.Set("digits", "6")
	q.Set("period", "30")
	return "otpauth://totp/" + label + "?" + q.Encode()
}
