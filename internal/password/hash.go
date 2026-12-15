// Package password hashes and verifies passwords with Argon2id
// (RFC 9106) and applies password policies (BLUEPRINT §16).
package password

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"golang.org/x/crypto/argon2"
)

// Params are the Argon2id cost parameters.
type Params struct {
	Memory      uint32 // KiB
	Iterations  uint32
	Parallelism uint8
}

// DefaultParams is the second recommended option of RFC 9106 §4
// (64 MiB, 3 passes, 4 lanes).
var DefaultParams = Params{Memory: 64 * 1024, Iterations: 3, Parallelism: 4}

const (
	saltLen = 16
	keyLen  = 32

	// Bounds accepted when parsing stored hashes, so that a corrupted or
	// tampered record cannot request an absurd amount of work.
	maxMemory     = 4 * 1024 * 1024 // 4 GiB in KiB
	maxIterations = 64
)

// Validate reports whether p is strong enough for new hashes. It follows the OWASP Password Storage Cheat Sheet: at least 7 MiB of memory,
// and memory × iterations of at least 36 MiB (e.g. 19 MiB × 2, 12 MiB × 3).
func (p Params) Validate() error {
	switch {
	case p.Memory < 7*1024:
		return errors.New("memory must be at least 7MiB")
	case p.Memory > maxMemory:
		return errors.New("memory must not exceed 4GiB")
	case p.Iterations < 1 || p.Iterations > maxIterations:
		return fmt.Errorf("iterations must be between 1 and %d", maxIterations)
	case uint64(p.Memory)*uint64(p.Iterations) < 36*1024:
		return errors.New("memory × iterations must be at least 36MiB (for example 19MiB × 2)")
	case p.Parallelism < 1:
		return errors.New("parallelism must be at least 1")
	}
	return nil
}

// Hasher creates and verifies Argon2id password hashes. Each hash operation
// needs Params.Memory of RAM, so the number of concurrent operations is
// bounded to keep a burst of logins from exhausting memory.
type Hasher struct {
	params Params
	sem    chan struct{}
	dummy  string
}

// NewHasher returns a Hasher with the given parameters, running at most
// maxConcurrent hash operations at once. Parameters are not checked with
// Validate here, so tests can use cheap settings;
// configuration loading enforces it.
func NewHasher(p Params, maxConcurrent int) (*Hasher, error) {
	if p.Memory == 0 || p.Iterations == 0 || p.Parallelism == 0 {
		return nil, errors.New("password: invalid Argon2id parameters")
	}
	if maxConcurrent < 1 {
		return nil, errors.New("password: maxConcurrent must be at least 1")
	}
	h := &Hasher{params: p, sem: make(chan struct{}, maxConcurrent)}
	// A real hash of a random secret, verified when a user does not exist
	// so that the response time does not reveal it (BLUEPRINT §32).
	var secret [32]byte
	_, _ = rand.Read(secret[:])
	salt := make([]byte, saltLen)
	_, _ = rand.Read(salt)
	h.dummy = encode(p, salt, argon2.IDKey(secret[:], salt, p.Iterations, p.Memory, p.Parallelism, keyLen))
	return h, nil
}

// Params returns the parameters used for new hashes.
func (h *Hasher) Params() Params { return h.params }

func (h *Hasher) acquire(ctx context.Context) error {
	select {
	case h.sem <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (h *Hasher) release() { <-h.sem }

// Hash returns a PHC-format Argon2id hash of password, which should already
// have been normalised by a Policy.
func (h *Hasher) Hash(ctx context.Context, password string) (string, error) {
	salt := make([]byte, saltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	if err := h.acquire(ctx); err != nil {
		return "", err
	}
	defer h.release()
	key := argon2.IDKey([]byte(password), salt, h.params.Iterations, h.params.Memory, h.params.Parallelism, keyLen)
	return encode(h.params, salt, key), nil
}

// Verify reports whether password matches the encoded hash. needsRehash is
// true when the hash was made with parameters other than the current ones,
// so the caller can upgrade it after a successful verification.
func (h *Hasher) Verify(ctx context.Context, password, encoded string) (ok, needsRehash bool, err error) {
	p, salt, want, err := decode(encoded)
	if err != nil {
		return false, false, err
	}
	if err := h.acquire(ctx); err != nil {
		return false, false, err
	}
	defer h.release()
	got := argon2.IDKey([]byte(password), salt, p.Iterations, p.Memory, p.Parallelism, uint32(len(want)))
	if subtle.ConstantTimeCompare(got, want) != 1 {
		return false, false, nil
	}
	return true, p != h.params || len(salt) != saltLen || len(want) != keyLen, nil
}

// VerifyDummy performs the same work as a real verification and always
// fails. It is used when there is no stored hash to compare against.
func (h *Hasher) VerifyDummy(ctx context.Context, password string) error {
	_, _, err := h.Verify(ctx, password, h.dummy)
	return err
}

var b64 = base64.RawStdEncoding

func encode(p Params, salt, key []byte) string {
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, p.Memory, p.Iterations, p.Parallelism, b64.EncodeToString(salt), b64.EncodeToString(key))
}

// ErrMalformedHash is returned for stored hashes that cannot be parsed.
var ErrMalformedHash = errors.New("password: malformed hash")

// decode parses the PHC string format strictly: exactly the fields, order
// and encoding that encode produces.
func decode(s string) (Params, []byte, []byte, error) {
	parts := strings.Split(s, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" || parts[2] != "v="+strconv.Itoa(argon2.Version) {
		return Params{}, nil, nil, ErrMalformedHash
	}
	var p Params
	fields := strings.Split(parts[3], ",")
	if len(fields) != 3 {
		return Params{}, nil, nil, ErrMalformedHash
	}
	for i, prefix := range []string{"m=", "t=", "p="} {
		v, ok := strings.CutPrefix(fields[i], prefix)
		if !ok {
			return Params{}, nil, nil, ErrMalformedHash
		}
		n, err := strconv.ParseUint(v, 10, 32)
		if err != nil || strconv.FormatUint(n, 10) != v {
			return Params{}, nil, nil, ErrMalformedHash
		}
		switch i {
		case 0:
			p.Memory = uint32(n)
		case 1:
			p.Iterations = uint32(n)
		case 2:
			if n > 255 {
				return Params{}, nil, nil, ErrMalformedHash
			}
			p.Parallelism = uint8(n)
		}
	}
	if p.Memory < 8*uint32(p.Parallelism) || p.Memory > maxMemory ||
		p.Iterations < 1 || p.Iterations > maxIterations || p.Parallelism < 1 {
		return Params{}, nil, nil, ErrMalformedHash
	}
	salt, err := b64.Strict().DecodeString(parts[4])
	if err != nil || len(salt) < 8 || len(salt) > 64 {
		return Params{}, nil, nil, ErrMalformedHash
	}
	key, err := b64.Strict().DecodeString(parts[5])
	if err != nil || len(key) < 16 || len(key) > 64 {
		return Params{}, nil, nil, ErrMalformedHash
	}
	return p, salt, key, nil
}
