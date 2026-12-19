package webauthntest

import (
	"bytes"
	"testing"

	"github.com/arturormk/loginproxy/internal/webauthn"
)

func TestRoundTrip(t *testing.T) {
	rp := webauthn.RelyingParty{ID: "example.org", Origins: []string{"https://example.org"}}
	for _, a := range []*Authenticator{New(rp.ID, rp.Origins[0]), NewEd25519(rp.ID, rp.Origins[0])} {
		a.Counting = true
		ch := []byte("0123456789abcdef0123456789abcdef")
		reg, err := webauthn.ParseRegistration([]byte(a.Register(ch)))
		if err != nil {
			t.Fatal(err)
		}
		cred, err := rp.VerifyRegistration(reg, ch, true)
		if err != nil {
			t.Fatal(err)
		}
		as, err := webauthn.ParseAssertion([]byte(a.Assert(ch, []byte("user"))))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(as.UserHandle(), []byte("user")) {
			t.Error("user handle")
		}
		res, err := rp.VerifyAssertion(as, ch, webauthn.StoredCredential{PublicKey: cred.PublicKey}, true)
		if err != nil || res.SignCount != 1 {
			t.Fatal(res, err)
		}
	}
}
