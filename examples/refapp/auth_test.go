package main

import "testing"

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
