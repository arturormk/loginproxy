package authreq

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// FuzzCredentialRemoval checks the property LoginProxy relies on to keep
// credentials from applications: whatever body is accepted, once the
// credential fields are removed, the re-encoded body contains no field
// that matches a credential name in any case.
func FuzzCredentialRemoval(f *testing.F) {
	for _, s := range []struct{ ctype, body string }{
		{"application/json", `{"username":"a","password":"b","next":"/x"}`},
		{"application/json", `{"username":"a","pass\u0077ord":"b"}`},
		{"application/json", `{"username":"a","password":"b","Password":"c"}`},
		{"application/x-www-form-urlencoded", "username=a&password=b&remember=on"},
		{"application/x-www-form-urlencoded", "username=a&pass%77ord=b&password=c"},
		{"application/json; charset=utf-8", `{"username":"a","password":"b","nested":{"password":"c"}}`},
	} {
		f.Add(s.ctype, []byte(s.body))
	}
	creds := []string{"username", "password", "remember"}
	f.Fuzz(func(t *testing.T, ctype string, body []byte) {
		r := httptest.NewRequest(http.MethodPost, "/login", bytes.NewReader(body))
		r.Header.Set("Content-Type", ctype)
		b, err := Parse(r, creds...)
		if err != nil {
			return
		}
		b.Remove(creds...)
		out, outType := b.Encode()
		r2 := httptest.NewRequest(http.MethodPost, "/login", bytes.NewReader(out))
		r2.Header.Set("Content-Type", outType)
		b2, err := Parse(r2)
		if err != nil {
			t.Fatalf("re-encoded body does not parse: %v\n%q", err, out)
		}
		for _, fl := range b2.fields {
			for _, c := range creds {
				if strings.EqualFold(fl.key, c) {
					t.Fatalf("credential field %q survived removal: %q", fl.key, out)
				}
			}
		}
	})
}
