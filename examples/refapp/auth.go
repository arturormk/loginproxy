package main

import (
	"html/template"
	"log"
	"net/http"
	"net/url"
	"strings"
	"sync"
)

// Authentication pages. LoginProxy performs the operations itself and
// forwards the request here afterwards with X-Auth-Operation and
// X-Auth-Result; the application only renders the outcome. It never sees
// usernames or passwords: LoginProxy removes them from the forwarded body.
const (
	headerOperation    = "X-Auth-Operation"
	headerResult       = "X-Auth-Result"
	headerResultReason = "X-Auth-Result-Reason"
	headerResultDetail = "X-Auth-Result-Detail"
	headerEndedSession = "X-Auth-Ended-Session-Id"
	headerEndedUser    = "X-Auth-Ended-User-Id"
	headerInvitationID = "X-Auth-Invitation-Id"
)

var authTmpl = template.Must(template.New("auth").Parse(`<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>{{.Title}} · {{.App}}</title>
<style>body{font:15px/1.5 system-ui,sans-serif;max-width:30rem;margin:2rem auto;padding:0 1rem}
label{display:block;margin:.6rem 0}input[type=text],input[type=password]{width:100%;padding:.3rem}
.error{color:#a00}.ok{color:#070}</style></head>
<body>
<h1>{{.Title}}</h1>
{{if .Error}}<p class="error">{{.Error}}</p>{{end}}
{{if .Message}}<p class="ok">{{.Message}}</p>{{end}}
{{if eq .Form "login"}}
<form method="post" action="/login">
<input type="hidden" name="next" value="{{.Next}}">
<label>Username <input type="text" name="username" autocomplete="username" required></label>
<label>Password <input type="password" name="password" autocomplete="current-password" required></label>
<label><input type="checkbox" name="remember" value="on"> Keep me signed in</label>
<button>Sign in</button>
</form>
{{else if eq .Form "password"}}
<form method="post" action="/password">
<label>Current password <input type="password" name="current_password" autocomplete="current-password" required></label>
<label>New password <input type="password" name="new_password" autocomplete="new-password" required></label>
<button>Change password</button>
</form>
<form method="post" action="/logout-all"><button>Sign out everywhere</button></form>
{{else if eq .Form "register"}}
<form method="post" action="/register">
<label>Invitation code <input type="text" name="invitation" id="invitation" autocomplete="off" required></label>
<label>Username <input type="text" name="username" autocomplete="username" required></label>
<label>Password <input type="password" name="password" autocomplete="new-password" required></label>
<label>Display name <input type="text" name="display_name"></label>
<button>Create account</button>
</form>
<script>
// Invitation links carry the code in the fragment (/register#lpi1_...),
// which browsers never send to a server, so it stays out of access logs.
if (location.hash.length > 1) {
  document.getElementById("invitation").value = decodeURIComponent(location.hash.slice(1));
  history.replaceState(null, "", location.pathname);
}
</script>
{{end}}
<p><a href="/">Home</a></p>
</body></html>
`))

type authPage struct {
	App, Title, Form, Next, Error, Message string
}

func (a *app) render(w http.ResponseWriter, status int, p authPage) {
	p.App = a.name
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_ = authTmpl.Execute(w, p)
}

// localPath accepts only same-site paths as redirect targets. Control
// characters are rejected outright because browsers silently delete tabs
// and newlines from URLs, turning "/\t/evil.example" into
// "//evil.example"; backslashes because browsers treat them as slashes.
func localPath(next string) string {
	for _, c := range next {
		if c < 0x20 || c == 0x7f || c == '\\' {
			return "/"
		}
	}
	if !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") {
		return "/"
	}
	u, err := url.Parse(next)
	if err != nil || u.Scheme != "" || u.Host != "" || u.User != nil {
		return "/"
	}
	return u.RequestURI()
}

// operation returns the result LoginProxy reported for op. ok is false when
// the request did not come through a LoginProxy authentication endpoint,
// which means the deployment is misconfigured.
func operation(w http.ResponseWriter, r *http.Request, op string) (result string, ok bool) {
	if r.Header.Get(headerOperation) != op {
		http.Error(w, "this endpoint must be configured as a LoginProxy "+op+" endpoint", http.StatusInternalServerError)
		return "", false
	}
	return r.Header.Get(headerResult), true
}

func (a *app) login(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		a.render(w, http.StatusOK, authPage{Title: "Sign in", Form: "login", Next: localPath(r.URL.Query().Get("next"))})
	case http.MethodPost:
		result, ok := operation(w, r, "login")
		if !ok {
			return
		}
		next := localPath(r.PostFormValue("next"))
		if result == "success" {
			http.Redirect(w, r, next, http.StatusSeeOther)
			return
		}
		a.render(w, http.StatusUnauthorized, authPage{Title: "Sign in", Form: "login", Next: next,
			Error: "Incorrect username or password."})
	default:
		w.Header().Set("Allow", "GET, HEAD, POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (a *app) logout(w http.ResponseWriter, r *http.Request) {
	if _, ok := operation(w, r, "logout"); !ok {
		return
	}
	if sid := r.Header.Get(headerEndedSession); sid != "" {
		// An application would discard its own state for this session here.
		log.Printf("session %s of user %s ended", sid, r.Header.Get(headerEndedUser))
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (a *app) logoutAll(w http.ResponseWriter, r *http.Request) {
	result, ok := operation(w, r, "logout_all")
	if !ok {
		return
	}
	if result != "success" {
		http.Redirect(w, r, "/login?next=%2Faccount", http.StatusSeeOther)
		return
	}
	a.render(w, http.StatusOK, authPage{Title: "Signed out", Message: "You have been signed out on every device."})
}

func (a *app) account(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get(headerUserID) == "" {
		http.Redirect(w, r, "/login?next=%2Faccount", http.StatusSeeOther)
		return
	}
	a.render(w, http.StatusOK, authPage{Title: "Account", Form: "password"})
}

var policyMessages = map[string]string{
	"too_short":          "The new password is too short.",
	"too_long":           "The new password is too long.",
	"blank":              "The new password must not consist only of spaces.",
	"same_as_username":   "The new password must differ from your username.",
	"invalid_characters": "The new password contains characters that are not allowed.",
}

func (a *app) password(w http.ResponseWriter, r *http.Request) {
	result, ok := operation(w, r, "password")
	if !ok {
		return
	}
	if result == "success" {
		a.render(w, http.StatusOK, authPage{Title: "Account", Form: "password",
			Message: "Password changed. Other sessions have been signed out."})
		return
	}
	switch r.Header.Get(headerResultReason) {
	case "unauthenticated":
		http.Redirect(w, r, "/login?next=%2Faccount", http.StatusSeeOther)
	case "password_policy":
		msg := policyMessages[r.Header.Get(headerResultDetail)]
		if msg == "" {
			msg = "The new password does not meet the password policy."
		}
		a.render(w, http.StatusUnprocessableEntity, authPage{Title: "Account", Form: "password", Error: msg})
	default:
		a.render(w, http.StatusForbidden, authPage{Title: "Account", Form: "password", Error: "The current password is incorrect."})
	}
}

var registerMessages = map[string]string{
	"invalid_invitation":   "This invitation code is not valid. It may have expired or already been used.",
	"username_unavailable": "That username is not available. Please choose another.",
	"invalid_username":     "Usernames may contain only letters, digits and . _ - @ +, and must start and end with a letter or digit.",
}

func (a *app) register(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		a.render(w, http.StatusOK, authPage{Title: "Create an account", Form: "register"})
		return
	case http.MethodPost:
	default:
		w.Header().Set("Allow", "GET, HEAD, POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	result, ok := operation(w, r, "register")
	if !ok {
		return
	}
	if result == "success" {
		// LoginProxy has created the account and signed the user in. The
		// application now creates its own profile from the fields that
		// remain in the body. Creation is idempotent: if it fails here,
		// the next request onboards the user instead (BLUEPRINT §21).
		uid := r.Header.Get(headerUserID)
		a.profiles.ensure(uid, r.PostFormValue("display_name"))
		log.Printf("user %s registered with invitation %s", uid, r.Header.Get(headerInvitationID))
		http.Redirect(w, r, "/profile", http.StatusSeeOther)
		return
	}
	reason := r.Header.Get(headerResultReason)
	msg := registerMessages[reason]
	if reason == "password_policy" {
		msg = policyMessages[r.Header.Get(headerResultDetail)]
	}
	if msg == "" {
		msg = "The account could not be created."
	}
	a.render(w, http.StatusUnprocessableEntity, authPage{Title: "Create an account", Form: "register", Error: msg})
}

// profiles is the application's own per-user data, keyed by the user UUID
// LoginProxy supplies. A real application would use its database.
type profiles struct {
	mu sync.Mutex
	m  map[string]string // user ID -> display name
}

// ensure creates a profile if none exists, and returns the display name.
// It is safe to call on every request: that is what makes onboarding
// independent of registration.
func (p *profiles) ensure(uid, displayName string) string {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.m == nil {
		p.m = map[string]string{}
	}
	if name, ok := p.m[uid]; ok {
		return name
	}
	if displayName == "" {
		displayName = "user " + uid[:8]
	}
	p.m[uid] = displayName
	return displayName
}

func (a *app) profile(w http.ResponseWriter, r *http.Request) {
	uid := r.Header.Get(headerUserID)
	if uid == "" {
		http.Redirect(w, r, "/login?next=%2Fprofile", http.StatusSeeOther)
		return
	}
	// A user who registered elsewhere in the realm, or whose profile
	// creation failed, is onboarded here on first sight.
	name := a.profiles.ensure(uid, "")
	a.render(w, http.StatusOK, authPage{Title: "Profile", Message: "Welcome, " + name + "."})
}
