package proxy

import (
	"bufio"
	"net/http"
	"net/textproto"
	"path"
	"strings"
	"testing"

	"github.com/arturormk/loginproxy/internal/protocol"
)

// FuzzRequestSanitisation checks that no header the application could
// mistake for one of LoginProxy's, nor the routing header, survives
// sanitisation, whatever its spelling.
func FuzzRequestSanitisation(f *testing.F) {
	for _, s := range []string{
		"X-Auth-User-Id: forged\r\nX_Auth_User_Id: forged\r\n",
		"x-auth-session-id: x\r\nX-LoginProxy-Session-Data: e30\r\nX-Gateway-Route: other\r\n",
		"X-Auth-User-Id : x\r\nX-Gateway_Route: y\r\n",
		"Connection: X-Auth-User-Id\r\nX-Auth-User-Id: x\r\n",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		tp := textproto.NewReader(bufio.NewReader(strings.NewReader(raw + "\r\n")))
		mh, _ := tp.ReadMIMEHeader()
		h := http.Header(mh)
		sanitizeRequestHeaders(h, protocol.DefaultRouteHeader)
		for k := range h {
			if protocol.IsReserved(k) || protocol.SameName(k, protocol.DefaultRouteHeader) {
				t.Fatalf("%q survived sanitisation", k)
			}
		}
	})
}

// FuzzPathPrefixEscape checks that a path accepted by hasDotSegment cannot
// leave an upstream path prefix, whether the upstream treats backslashes
// as separators or not.
func FuzzPathPrefixEscape(f *testing.F) {
	for _, s := range []string{"/a/b", "/../admin", "/a/..;/admin", "/a\\..\\admin", "/./x", "//..//x", "/a/.../b"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, p string) {
		if !strings.HasPrefix(p, "/") || hasDotSegment(p) {
			return
		}
		for _, q := range []string{p, strings.ReplaceAll(p, "\\", "/")} {
			// Matrix parameters (";x") are ignored by some servers.
			segs := strings.Split(q, "/")
			for i, s := range segs {
				if j := strings.IndexByte(s, ';'); j >= 0 {
					segs[i] = s[:j]
				}
			}
			if c := path.Clean("/media" + strings.Join(segs, "/")); c != "/media" && !strings.HasPrefix(c, "/media/") {
				t.Fatalf("%q escapes the prefix: %q", p, c)
			}
		}
	})
}

// FuzzCookieStripping checks that no LoginProxy session cookie, of any
// scope or spelling LoginProxy treats as its own, reaches the application.
func FuzzCookieStripping(f *testing.F) {
	for _, s := range []string{
		"__Host-lp-web=abc; theme=dark",
		"__HOST-LP-WEB=x;__Host-lp-other=y; a=b",
		" __Host-lp-web = x ;;;",
	} {
		f.Add(s)
	}
	ours := map[string]bool{"__host-lp-web": true, "__host-lp-other": true}
	f.Fuzz(func(t *testing.T, line string) {
		h := http.Header{"Cookie": {line}}
		takeCookies(h, ours, "__Host-lp-web")
		for _, l := range h["Cookie"] {
			for _, part := range strings.Split(l, ";") {
				name, _, _ := strings.Cut(part, "=")
				if ours[strings.ToLower(strings.TrimSpace(name))] {
					t.Fatalf("session cookie forwarded: %q from %q", l, line)
				}
			}
		}
	})
}
