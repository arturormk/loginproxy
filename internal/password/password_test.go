package password

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Cheap parameters keep the tests fast; production minimums are enforced
// by configuration validation (see TestParamsValidate).
var testParams = Params{Memory: 64, Iterations: 1, Parallelism: 1}

func newTestHasher(t *testing.T, p Params, n int) *Hasher {
	t.Helper()
	h, err := NewHasher(p, n)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func TestHashAndVerify(t *testing.T) {
	ctx := context.Background()
	h := newTestHasher(t, testParams, 2)
	enc, err := h.Hash(ctx, "correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(enc, "$argon2id$v=19$m=64,t=1,p=1$") {
		t.Errorf("encoding %q", enc)
	}
	if ok, rehash, err := h.Verify(ctx, "correct horse battery staple", enc); !ok || rehash || err != nil {
		t.Errorf("Verify = %v %v %v", ok, rehash, err)
	}
	if ok, _, err := h.Verify(ctx, "correct horse battery stapl", enc); ok || err != nil {
		t.Errorf("wrong password verified: %v %v", ok, err)
	}

	enc2, _ := h.Hash(ctx, "correct horse battery staple")
	if enc == enc2 {
		t.Error("salts are not random")
	}
}

func TestNeedsRehash(t *testing.T) {
	ctx := context.Background()
	old := newTestHasher(t, testParams, 1)
	enc, _ := old.Hash(ctx, "pw")
	cur := newTestHasher(t, Params{Memory: 128, Iterations: 2, Parallelism: 1}, 1)
	ok, rehash, err := cur.Verify(ctx, "pw", enc)
	if !ok || !rehash || err != nil {
		t.Errorf("Verify with old params = %v %v %v", ok, rehash, err)
	}
}

func TestMalformedHashes(t *testing.T) {
	ctx := context.Background()
	h := newTestHasher(t, testParams, 1)
	good, _ := h.Hash(ctx, "pw")
	parts := strings.Split(good, "$")
	salt, key := parts[4], parts[5]
	for _, enc := range []string{
		"",
		"plaintext",
		"$argon2i$v=19$m=64,t=1,p=1$" + salt + "$" + key,
		"$argon2id$v=16$m=64,t=1,p=1$" + salt + "$" + key,
		"$argon2id$v=19$t=1,m=64,p=1$" + salt + "$" + key,
		"$argon2id$v=19$m=064,t=1,p=1$" + salt + "$" + key,
		"$argon2id$v=19$m=64,t=1$" + salt + "$" + key,
		"$argon2id$v=19$m=99999999,t=1,p=1$" + salt + "$" + key,
		"$argon2id$v=19$m=64,t=1000,p=1$" + salt + "$" + key,
		"$argon2id$v=19$m=64,t=1,p=0$" + salt + "$" + key,
		"$argon2id$v=19$m=64,t=1,p=1$" + salt + "==$" + key,
		"$argon2id$v=19$m=64,t=1,p=1$" + salt + "$" + key + "$",
		"$argon2id$v=19$m=64,t=1,p=1$$" + key,
		"$argon2id$v=19$m=64,t=1,p=1$" + salt + "$AAAA",
	} {
		if _, _, err := h.Verify(ctx, "pw", enc); !errors.Is(err, ErrMalformedHash) {
			t.Errorf("Verify(%q) err = %v", enc, err)
		}
	}
}

func TestConcurrencyIsBounded(t *testing.T) {
	ctx := context.Background()
	h := newTestHasher(t, Params{Memory: 1024, Iterations: 2, Parallelism: 1}, 2)
	var peak int32
	var wg sync.WaitGroup
	// Observe the semaphore directly while hashing in parallel.
	stop := make(chan struct{})
	go func() {
		for {
			select {
			case <-stop:
				return
			default:
				n := int32(len(h.sem))
				for {
					p := atomic.LoadInt32(&peak)
					if n <= p || atomic.CompareAndSwapInt32(&peak, p, n) {
						break
					}
				}
			}
		}
	}()
	for range 8 {
		wg.Go(func() {
			_, _ = h.Hash(ctx, "pw")
		})
	}
	wg.Wait()
	close(stop)
	if peak > 2 {
		t.Errorf("peak concurrency %d > 2", peak)
	}
}

func TestHashHonoursContext(t *testing.T) {
	h := newTestHasher(t, testParams, 1)
	h.sem <- struct{}{} // occupy the only slot
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, err := h.Hash(ctx, "pw"); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("err = %v", err)
	}
}

func TestVerifyDummy(t *testing.T) {
	h := newTestHasher(t, testParams, 1)
	if err := h.VerifyDummy(context.Background(), "anything"); err != nil {
		t.Error(err)
	}
}

func TestParamsValidate(t *testing.T) {
	good := []Params{DefaultParams, {19 * 1024, 2, 1}, {12 * 1024, 3, 1}, {47 * 1024, 1, 1}}
	for _, p := range good {
		if err := p.Validate(); err != nil {
			t.Errorf("%+v: %v", p, err)
		}
	}
	bad := []Params{{6 * 1024, 10, 1}, {19 * 1024, 1, 1}, {64 * 1024, 0, 1}, {64 * 1024, 3, 0}, {8 * 1024 * 1024, 1, 1}}
	for _, p := range bad {
		if err := p.Validate(); err == nil {
			t.Errorf("%+v accepted", p)
		}
	}
}

func TestNormalize(t *testing.T) {
	// U+212B ANGSTROM SIGN and U+00C5 normalise to the same NFKC form, as do
	// full-width and ASCII letters.
	a, _ := Normalize("Ångström")
	b, _ := Normalize("Ångström")
	if a != b {
		t.Errorf("%q != %q", a, b)
	}
	if n, _ := Normalize("ｐａｓｓ"); n != "pass" {
		t.Errorf("full-width not folded: %q", n)
	}
	for _, pw := range []string{"bad\x00pw", "tab\there", "line\nbreak", "\xff\xfe", strings.Repeat("x", MaxBytes+1)} {
		if _, err := Normalize(pw); err == nil {
			t.Errorf("Normalize(%q) accepted", pw)
		}
	}
	if _, err := Normalize("spaces are fine ✓"); err != nil {
		t.Error(err)
	}
}

func TestPolicyCheck(t *testing.T) {
	p := Policy{MinLength: 12, MaxLength: 20}
	cases := map[string]string{
		"short":                   "too_short",
		"ünïcödé€":                "too_short",
		"twenty-one characters":   "too_long",
		"            ":            "blank",
		"Arturo.Example":          "same_as_username",
		"a perfectly fine phrase": "too_long",
	}
	for pw, reason := range cases {
		_, err := p.Check(pw, "arturo.example")
		var pe *PolicyError
		if !errors.As(err, &pe) || pe.Reason != reason {
			t.Errorf("Check(%q) = %v, want %s", pw, err, reason)
		}
	}
	if _, err := p.Check("ünïcödé€ünïcö", "arturo"); err != nil {
		t.Errorf("13 code points rejected: %v", err)
	}
}
