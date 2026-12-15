package realm

import (
	"strconv"
	"strings"
)

// UsernamePolicy restricts which usernames may be registered in a realm.
//
// Usernames are authentication credentials, not identities (BLUEPRINT §3.3).
// They are limited to a conservative ASCII alphabet so that visually
// identical names (homoglyphs, invisible characters, alternative Unicode
// encodings) cannot coexist, and they are unique case-insensitively.
type UsernamePolicy struct {
	MinLength int
	MaxLength int
}

// DefaultUsernamePolicy applies when a realm configures nothing else.
var DefaultUsernamePolicy = UsernamePolicy{MinLength: 3, MaxLength: 64}

// MaxUsernameLength is the absolute upper bound for any policy; it fits an
// email-shaped username.
const MaxUsernameLength = 254

// UsernameError explains why a username was rejected. Reason is a stable,
// machine-readable code.
type UsernameError struct {
	Reason  string
	Message string
}

func (e *UsernameError) Error() string { return e.Message }

func usernameChar(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' ||
		c == '.' || c == '_' || c == '-' || c == '@' || c == '+'
}

func alnum(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}

// Check validates a proposed username and returns its uniqueness key, the
// lower-cased form. The username itself is stored exactly as given.
func (p UsernamePolicy) Check(name string) (key string, err error) {
	if len(name) < p.MinLength {
		return "", &UsernameError{"too_short", "username must be at least " + strconv.Itoa(p.MinLength) + " characters long"}
	}
	if len(name) > p.MaxLength {
		return "", &UsernameError{"too_long", "username must be at most " + strconv.Itoa(p.MaxLength) + " characters long"}
	}
	for i := 0; i < len(name); i++ {
		if !usernameChar(name[i]) {
			return "", &UsernameError{"invalid_characters", "username may contain only ASCII letters, digits and . _ - @ +"}
		}
	}
	if !alnum(name[0]) || !alnum(name[len(name)-1]) {
		return "", &UsernameError{"invalid_characters", "username must start and end with a letter or digit"}
	}
	return Key(name), nil
}

// Key returns the case-insensitive uniqueness key of a username. It is only
// meaningful for names that pass Check; lookups with other input simply
// find nothing.
func Key(name string) string { return strings.ToLower(name) }
