package totp

import (
	"net/url"
	"strings"
	"testing"
	"time"
)

// RFC 6238 appendix B, SHA-1 key; the six-digit codes are the last six
// digits of the RFC's eight-digit values.
var rfcSecret = []byte("12345678901234567890")

func TestRFC6238Vectors(t *testing.T) {
	for _, c := range []struct {
		unix int64
		code string
	}{
		{59, "287082"},
		{1111111109, "081804"},
		{1111111111, "050471"},
		{1234567890, "005924"},
		{2000000000, "279037"},
		{20000000000, "353130"},
	} {
		if got := Code(rfcSecret, Step(time.Unix(c.unix, 0))); got != c.code {
			t.Errorf("T=%d: code %s, want %s", c.unix, got, c.code)
		}
	}
}

func TestVerifyWindowAndReplay(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	cur := Step(now)
	for _, d := range []int64{-1, 0, 1} {
		code := Code(rfcSecret, cur+d)
		step, ok := Verify(rfcSecret, code, now, 0)
		if !ok || step != cur+d {
			t.Errorf("offset %d: Verify = %d, %v", d, step, ok)
		}
		// The matched step and anything earlier is refused afterwards.
		if _, ok := Verify(rfcSecret, code, now, step); ok {
			t.Errorf("offset %d: replay accepted", d)
		}
	}
	for _, d := range []int64{-3, -2, 2, 3} {
		if _, ok := Verify(rfcSecret, Code(rfcSecret, cur+d), now, 0); ok {
			t.Errorf("offset %d accepted", d)
		}
	}
	// A later code is still accepted after an earlier one was used.
	if _, ok := Verify(rfcSecret, Code(rfcSecret, cur+1), now, cur-1); !ok {
		t.Error("later code refused")
	}
	if _, ok := Verify(rfcSecret, "000000", now, 0); ok && Code(rfcSecret, cur) != "000000" {
		t.Error("wrong code accepted")
	}
}

func TestNormalize(t *testing.T) {
	for in, want := range map[string]string{"123456": "123456", "123 456": "123456", "123-456": "123456", " 123456 ": "123456"} {
		if got, ok := Normalize(in); !ok || got != want {
			t.Errorf("Normalize(%q) = %q, %v", in, got, ok)
		}
	}
	for _, in := range []string{"", "12345", "1234567", "12345a", "１２３４５６", strings.Repeat(" ", 20) + "123456"} {
		if _, ok := Normalize(in); ok {
			t.Errorf("Normalize(%q) accepted", in)
		}
	}
}

func TestURIAndFormat(t *testing.T) {
	s := NewSecret()
	if len(s) != SecretSize {
		t.Fatalf("secret length %d", len(s))
	}
	u, err := url.Parse(URI("Example Corp", "ana@example.org", s))
	if err != nil {
		t.Fatal(err)
	}
	if u.Scheme != "otpauth" || u.Host != "totp" || u.Path != "/Example Corp:ana@example.org" {
		t.Errorf("URI %s", u)
	}
	q := u.Query()
	if q.Get("secret") != EncodeSecret(s) || q.Get("issuer") != "Example Corp" || q.Get("digits") != "6" {
		t.Errorf("query %v", q)
	}
	if f := FormatSecret(s); strings.ReplaceAll(f, " ", "") != EncodeSecret(s) || len(strings.Fields(f)) != 8 {
		t.Errorf("FormatSecret = %q", f)
	}
}
