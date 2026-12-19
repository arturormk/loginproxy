package proxy

import (
	"net/http"
	"strings"
	"time"

	"github.com/arturormk/loginproxy/internal/session"
)

// takeBearer removes a LoginProxy access token from the Authorization
// header and returns it. Other credentials (Basic, or bearer tokens the
// application issued itself) are left in place for the application. ok is
// false when an access token appears alongside other Authorization values,
// which would make the request's identity ambiguous.
func takeBearer(h http.Header) (token string, ok bool) {
	vals := h.Values("Authorization")
	for _, v := range vals {
		scheme, cred, _ := strings.Cut(strings.TrimSpace(v), " ")
		cred = strings.TrimSpace(cred)
		if !strings.EqualFold(scheme, "Bearer") || !session.IsAccessToken(cred) {
			continue
		}
		if len(vals) != 1 {
			return "", false
		}
		h.Del("Authorization")
		return cred, true
	}
	return "", true
}

// takeCookies removes every LoginProxy cookie (of any scope) from the
// request's Cookie headers, so that no application ever receives a session
// token, and returns the values found under each of names. Other cookies
// are forwarded unchanged.
func takeCookies(h http.Header, ours map[string]bool, names ...string) map[string][]string {
	lines, ok := h["Cookie"]
	if !ok {
		return nil
	}
	values := map[string][]string{}
	var kept []string
	for _, line := range lines {
		for _, part := range strings.Split(line, ";") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			k, v, _ := strings.Cut(part, "=")
			k = strings.TrimSpace(k)
			if ours[strings.ToLower(k)] {
				for _, n := range names {
					if k == n {
						values[n] = append(values[n], strings.TrimSpace(v))
					}
				}
				continue
			}
			kept = append(kept, part)
		}
	}
	if len(kept) == 0 {
		delete(h, "Cookie")
	} else {
		h["Cookie"] = []string{strings.Join(kept, "; ")}
	}
	return values
}

// dropOurSetCookies removes Set-Cookie headers that would set or clear a
// LoginProxy session cookie. Applications must never control them.
func dropOurSetCookies(h http.Header, ours map[string]bool) (dropped int) {
	lines, ok := h["Set-Cookie"]
	if !ok {
		return 0
	}
	kept := lines[:0]
	for _, line := range lines {
		name, _, _ := strings.Cut(line, "=")
		if ours[strings.ToLower(strings.TrimSpace(name))] {
			dropped++
			continue
		}
		kept = append(kept, line)
	}
	if len(kept) == 0 {
		delete(h, "Set-Cookie")
	} else {
		h["Set-Cookie"] = kept
	}
	return dropped
}

// sessionCookie builds the cookie that delivers a session token. Remember-me
// sessions get a persistent cookie lasting until the session's absolute
// expiry; others get a browser-session cookie.
func sessionCookie(name, token string, secure bool, persistUntil time.Time, now time.Time) *http.Cookie {
	c := &http.Cookie{
		Name:     name,
		Value:    token,
		Path:     "/",
		Secure:   secure,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	}
	if !persistUntil.IsZero() {
		c.MaxAge = max(1, int(persistUntil.Sub(now).Seconds()))
	}
	return c
}

// clearingCookie instructs the browser to delete a session cookie.
func clearingCookie(name string, secure bool) *http.Cookie {
	return &http.Cookie{
		Name:     name,
		Value:    "",
		Path:     "/",
		Secure:   secure,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	}
}

// pendingCookie builds the cookie that carries a pending authentication
// between the steps of a login (ADR 0020). It is strict: a pending login
// only ever continues on the application's own pages.
func pendingCookie(name, token string, secure bool, maxAge time.Duration) *http.Cookie {
	return &http.Cookie{
		Name:     name,
		Value:    token,
		Path:     "/",
		Secure:   secure,
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   max(1, int(maxAge.Seconds())),
	}
}

// clearingPendingCookie instructs the browser to delete a pending cookie.
func clearingPendingCookie(name string, secure bool) *http.Cookie {
	c := pendingCookie(name, "", secure, 0)
	c.MaxAge = -1
	return c
}
