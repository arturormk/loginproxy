package authreq

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func req(ctype, body string) *http.Request {
	r := httptest.NewRequest("POST", "/login", strings.NewReader(body))
	if ctype != "" {
		r.Header.Set("Content-Type", ctype)
	}
	return r
}

var creds = []string{"username", "password", "remember"}

func TestJSON(t *testing.T) {
	b, err := Parse(req("application/json; charset=utf-8",
		`{"display_name":"Artúr","username":"arturo","password":"pa\"ss","remember":true,"nested":{"a":[1,2.50]}}`), creds...)
	if err != nil {
		t.Fatal(err)
	}
	if u, _ := b.String("username"); u != "arturo" {
		t.Errorf("username %q", u)
	}
	if p, _ := b.String("password"); p != `pa"ss` {
		t.Errorf("password %q", p)
	}
	if r, _ := b.Bool("remember"); !r {
		t.Error("remember")
	}
	b.Remove("username", "password", "remember")
	out, ct := b.Encode()
	// Application values are forwarded byte for byte.
	if string(out) != `{"display_name":"Artúr","nested":{"a":[1,2.50]}}` || ct != "application/json" {
		t.Errorf("encoded %s %s", out, ct)
	}
}

func TestForm(t *testing.T) {
	b, err := Parse(req("application/x-www-form-urlencoded", "username=arturo&password=p%26ss+word&remember=on&next=%2Fhome"), creds...)
	if err != nil {
		t.Fatal(err)
	}
	if p, _ := b.String("password"); p != "p&ss word" {
		t.Errorf("password %q", p)
	}
	if r, _ := b.Bool("remember"); !r {
		t.Error("remember")
	}
	b.Remove(creds...)
	if out, _ := b.Encode(); string(out) != "next=%2Fhome" {
		t.Errorf("encoded %q", out)
	}
}

func TestRejects(t *testing.T) {
	cases := []struct {
		name, ctype, body string
		status            int
	}{
		{"no content type", "", `{}`, 415},
		{"multipart", "multipart/form-data; boundary=x", "--x--", 415},
		{"text", "text/plain", "username=a", 415},
		{"latin1", "application/json; charset=iso-8859-1", `{}`, 415},
		{"array", "application/json", `[{"username":"a"}]`, 400},
		{"string", "application/json", `"username"`, 400},
		{"trailing", "application/json", `{"username":"a"} {"username":"b"}`, 400},
		{"truncated", "application/json", `{"username":"a"`, 400},
		{"duplicate", "application/json", `{"username":"a","username":"b"}`, 400},
		{"escaped duplicate", "application/json", `{"password":"a","password":"b"}`, 400},
		{"case variant", "application/json", `{"username":"a","Password":"b"}`, 400},
		{"form duplicate", "application/x-www-form-urlencoded", "username=a&username=b", 400},
		{"form case variant", "application/x-www-form-urlencoded", "USERNAME=a", 400},
		{"form bad escape", "application/x-www-form-urlencoded", "username=%zz", 400},
		{"too large", "application/json", `{"x":"` + strings.Repeat("a", MaxBody) + `"}`, 413},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := Parse(req(c.ctype, c.body), creds...)
			var e *Error
			if !errors.As(err, &e) || e.Status != c.status {
				t.Fatalf("err = %v, want status %d", err, c.status)
			}
		})
	}
}

func TestFieldTypes(t *testing.T) {
	b, err := Parse(req("application/json", `{"username":42,"password":null,"remember":"yes"}`), creds...)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.String("username"); err == nil {
		t.Error("number accepted as string")
	}
	if _, err := b.String("password"); err == nil {
		t.Error("null accepted as string")
	}
	if _, err := b.Bool("remember"); err == nil {
		t.Error("string accepted as bool")
	}
	if _, err := b.String("missing"); err == nil {
		t.Error("missing field accepted")
	}
	if v, err := b.Bool("absent"); v || err != nil {
		t.Error("absent bool should be false")
	}
}

func TestErrorsDoNotEchoValues(t *testing.T) {
	_, err := Parse(req("application/json", `{"password":"hunter2-secret","password":"x"}`), creds...)
	if err == nil || strings.Contains(err.Error(), "hunter2") {
		t.Errorf("error %v", err)
	}
}
