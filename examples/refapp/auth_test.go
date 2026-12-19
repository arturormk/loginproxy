package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestLocalPath(t *testing.T) {
	cases := map[string]string{
		"/docs?a=1#x":          "/docs?a=1",
		"/":                    "/",
		"":                     "/",
		"//evil.example":       "/",
		"/\t/evil.example":     "/",
		"/\n/evil.example":     "/",
		"/\\evil.example":      "/",
		"\\/evil.example":      "/",
		"https://evil.example": "/",
		"javascript:alert(1)":  "/",
		"/a\x7f":               "/",
		"/caf%C3%A9":           "/caf%C3%A9",
	}
	for in, want := range cases {
		if got := localPath(in); got != want {
			t.Errorf("localPath(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestLoginPendingIsNotSignedIn(t *testing.T) {
	a := &app{name: "t", auth: authPasswordTOTP}
	for stage, want := range map[string]string{
		"totp":            `name="otp"`,
		"totp_enrollment": `src="/mfa/setup"`,
		"webauthn":        "not supported",
	} {
		req := httptest.NewRequest("POST", "/login", strings.NewReader("next=%2Fprofile"))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set(headerOperation, "login")
		req.Header.Set(headerResult, "pending")
		req.Header.Set(headerPending, stage)
		rec := httptest.NewRecorder()
		a.login(rec, req)
		if rec.Code == http.StatusSeeOther || !strings.Contains(rec.Body.String(), want) {
			t.Errorf("%s: %d %s", stage, rec.Code, rec.Body.String())
		}
	}
	// After an enrollment, the recovery codes are shown before continuing.
	req := httptest.NewRequest("POST", "/login", strings.NewReader("next=%2Fprofile&step=enroll"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set(headerOperation, "login")
	req.Header.Set(headerResult, "success")
	req.Header.Set(headerRecovery, "available")
	rec := httptest.NewRecorder()
	a.login(rec, req)
	if !strings.Contains(rec.Body.String(), "format=recovery-codes") || !strings.Contains(rec.Body.String(), `href="/profile"`) {
		t.Errorf("recovery codes page: %s", rec.Body.String())
	}
}
