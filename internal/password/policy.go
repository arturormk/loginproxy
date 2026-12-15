package password

import (
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

// MaxBytes is the hard limit on the size of a password after normalisation.
// It bounds hashing work and request sizes regardless of policy.
const MaxBytes = 1024

// Policy defines which new passwords are acceptable. Lengths count Unicode
// code points after NFKC normalisation.
type Policy struct {
	MinLength int
	MaxLength int
}

// DefaultPolicy is used when a realm configures nothing else.
var DefaultPolicy = Policy{MinLength: 12, MaxLength: 256}

// PolicyError explains why a password was rejected. Reason is a stable,
// machine-readable code.
type PolicyError struct {
	Reason  string
	Message string
}

func (e *PolicyError) Error() string { return e.Message }

// Normalize converts a password to the canonical form that is hashed and
// verified: valid UTF-8 in Unicode Normalization Form KC (NIST SP 800-63B
// §3.1.1.2), free of control characters, at most MaxBytes long. It applies
// to every password, including those checked at login, so that the same
// password typed on different devices yields the same bytes.
func Normalize(pw string) (string, error) {
	if !utf8.ValidString(pw) {
		return "", &PolicyError{"invalid_encoding", "password is not valid UTF-8"}
	}
	if len(pw) > 4*MaxBytes {
		// Bound the normalisation work itself.
		return "", &PolicyError{"too_long", "password is too long"}
	}
	n := norm.NFKC.String(pw)
	if len(n) > MaxBytes {
		return "", &PolicyError{"too_long", "password is too long"}
	}
	if strings.IndexFunc(n, unicode.IsControl) >= 0 {
		return "", &PolicyError{"invalid_characters", "password contains control characters"}
	}
	return n, nil
}

// Check normalises a proposed new password and verifies it against the
// policy. username, if given, must not be the password.
func (p Policy) Check(pw, username string) (string, error) {
	n, err := Normalize(pw)
	if err != nil {
		return "", err
	}
	length := utf8.RuneCountInString(n)
	if length < p.MinLength {
		return "", &PolicyError{"too_short", "password must be at least " + strconv.Itoa(p.MinLength) + " characters long"}
	}
	if p.MaxLength > 0 && length > p.MaxLength {
		return "", &PolicyError{"too_long", "password must be at most " + strconv.Itoa(p.MaxLength) + " characters long"}
	}
	if strings.TrimSpace(n) == "" {
		return "", &PolicyError{"blank", "password must not consist only of spaces"}
	}
	if username != "" && strings.EqualFold(n, username) {
		return "", &PolicyError{"same_as_username", "password must differ from the username"}
	}
	return n, nil
}
