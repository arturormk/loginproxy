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
	headerPending      = "X-Auth-Pending"
	headerRecovery     = "X-Auth-Recovery-Codes"
	headerMethods      = "X-Auth-Methods"
	headerFactors      = "X-Auth-Factors"
)

// Realm authentication modes (ADR 0020), set with -auth so the forms match
// the realm.
const (
	authPassword     = "password"
	authPasswordTOTP = "password+totp"
	authTOTP         = "totp"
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
<form method="post" action="/login" id="login">
<input type="hidden" name="next" value="{{.Next}}">
<label>Username <input type="text" name="username" autocomplete="{{if .Passwordless}}username webauthn{{else}}username{{end}}" required></label>
{{if .CodeOnly}}<label>Code from your authenticator app <input type="text" name="otp" inputmode="numeric" autocomplete="one-time-code" required></label>
{{else}}<label>Password <input type="password" name="password" autocomplete="current-password" required></label>{{end}}
<label><input type="checkbox" name="remember" value="on"> Keep me signed in</label>
<button>Sign in</button>
</form>
{{if .Passwordless}}<p><button type="button" id="passkey-signin">Sign in with a passkey</button></p>
<script src="{{.Passkey}}"></script>
<script>
// A passkey alone signs in (ADR 0022). LoginProxyPasskey posts it to the
// form's action with the form's other fields, such as next and remember.
(function () {
  const form = document.getElementById("login");
  const failed = (e) => { if (e.name !== "AbortError" && e.name !== "NotAllowedError") alert("Passkey sign-in failed: " + e.message); };
  document.getElementById("passkey-signin").onclick = () => LoginProxyPasskey.signIn(form).catch(failed);
  // Offer passkeys in the username field's autofill, where the browser can.
  LoginProxyPasskey.signIn(form, { conditional: true }).catch(() => {});
})();
</script>{{end}}
{{if .CodeOnly}}<details><summary>Lost your authenticator?</summary>
<form method="post" action="/login">
<input type="hidden" name="next" value="{{.Next}}">
<label>Username <input type="text" name="username" autocomplete="username" required></label>
<label>Recovery code <input type="text" name="recovery_code" autocomplete="off" required></label>
<button>Use recovery code</button>
</form></details>{{end}}
{{else if eq .Form "code"}}
{{if .HasTOTP}}<form method="post" action="/login">
<input type="hidden" name="next" value="{{.Next}}"><input type="hidden" name="step" value="code"><input type="hidden" name="factors" value="{{.Factors}}">
<label>Code from your authenticator app <input type="text" name="otp" inputmode="numeric" autocomplete="one-time-code" autofocus required></label>
<button>Continue</button>
</form>{{end}}
{{if .HasPasskey}}<form method="post" action="/login" id="passkey-step">
<input type="hidden" name="next" value="{{.Next}}"><input type="hidden" name="step" value="code"><input type="hidden" name="factors" value="{{.Factors}}">
<p><button type="button" id="passkey-continue">{{if .HasTOTP}}Use a passkey instead{{else}}Continue with your passkey{{end}}</button></p>
</form>
<script src="{{.Passkey}}"></script>
<script>
document.getElementById("passkey-continue").onclick = () =>
  LoginProxyPasskey.signIn(document.getElementById("passkey-step")).catch((e) => alert("Passkey failed: " + e.message));
</script>{{end}}
<details><summary>Lost your {{if .HasTOTP}}authenticator{{else}}passkey{{end}}?</summary>
<form method="post" action="/login">
<input type="hidden" name="next" value="{{.Next}}"><input type="hidden" name="step" value="code"><input type="hidden" name="factors" value="{{.Factors}}">
<label>Recovery code <input type="text" name="recovery_code" autocomplete="off" required></label>
<button>Use recovery code</button>
</form></details>
{{else if eq .Form "enroll"}}
<p>Scan this code with an authenticator app such as Microsoft Authenticator or
Synology Secure SignIn, then enter the code it shows.</p>
<p><img src="/mfa/setup" alt="QR code" width="220" height="220"></p>
<p><a id="otpauth" href="#" hidden>Open in your authenticator app</a>
· <a href="/mfa/setup?format=text" target="_blank" rel="noopener">Can't scan? Show the key</a></p>
<form method="post" action="{{.Action}}" id="enroll">
<input type="hidden" name="next" value="{{.Next}}"><input type="hidden" name="step" value="enroll"><input type="hidden" name="factors" value="{{.Factors}}">
<label>Code from the app <input type="text" name="otp" inputmode="numeric" autocomplete="one-time-code" autofocus required></label>
<button>Confirm</button>
</form>
{{if .HasPasskey}}<p>Or, instead of an authenticator app:
<button type="button" id="passkey-enroll">Create a passkey</button></p>
<script src="{{.Passkey}}"></script>
<script>
document.getElementById("passkey-enroll").onclick = () =>
  LoginProxyPasskey.enroll(document.getElementById("enroll")).catch((e) => alert("Passkey failed: " + e.message));
</script>{{end}}
<script>
// On a phone, the otpauth: link opens the authenticator app directly.
fetch("/mfa/setup?format=uri").then(r => r.ok ? r.text() : "").then(u => {
  if (u.startsWith("otpauth://")) { const a = document.getElementById("otpauth"); a.href = u.trim(); a.hidden = false; }
});
</script>
{{else if eq .Form "recovery"}}
<p>Save these recovery codes somewhere safe, such as a password manager. Each
works once, if you lose your authenticator. They are shown only now.</p>
<pre id="codes">Loading…</pre>
<p><a href="{{.Next}}">I have saved them — continue</a></p>
<script>
fetch("/mfa/setup?format=recovery-codes").then(r => r.ok ? r.text() : "The codes are no longer available.")
  .then(t => { document.getElementById("codes").textContent = t; });
</script>
{{else if eq .Form "invitation"}}
<p>Enter your username and the enrollment code your administrator gave you.</p>
<form method="post" action="/login">
<input type="hidden" name="next" value="/">
<label>Username <input type="text" name="username" autocomplete="username" required></label>
<label>Enrollment code <input type="text" name="invitation" id="invitation" autocomplete="off" required></label>
<button>Continue</button>
</form>
<script>
if (location.hash.length > 1) {
  document.getElementById("invitation").value = decodeURIComponent(location.hash.slice(1));
  history.replaceState(null, "", location.pathname);
}
</script>
{{else if eq .Form "password"}}
<form method="post" action="/password">
<label>Current password <input type="password" name="current_password" autocomplete="current-password" required></label>
<label>New password <input type="password" name="new_password" autocomplete="new-password" required></label>
{{if .MFA}}<label id="otp-label">Code from your authenticator app <input type="text" name="otp" inputmode="numeric" autocomplete="one-time-code" required></label>{{end}}
<button>Change password</button>
{{if and .MFA .Passkey}}<button type="button" id="password-passkey">Change password, confirming with a passkey</button>{{end}}
</form>
{{if .Passkey}}<h2>Passkeys</h2>
<ul id="passkeys"><li>Loading…</li></ul>
<form id="add-passkey"><label>Name <input type="text" name="name" placeholder="e.g. Laptop"></label>
<button>Add a passkey</button></form>
<p id="passkey-message"></p>
<script src="{{.Passkey}}"></script>
<script>
(function () {
  const P = LoginProxyPasskey, list = document.getElementById("passkeys"), msg = document.getElementById("passkey-message");
  const say = (e) => {
    if (e.reason === "reauthentication_required") {
      msg.innerHTML = 'For your security, <a href="/login?next=%2Faccount">sign in again</a> to change your passkeys.';
    } else if (e.reason === "last_factor") {
      msg.textContent = "This is your last way to confirm sign-ins; add another before removing it.";
    } else if (e.name !== "NotAllowedError") {
      msg.textContent = "Passkey error: " + (e.reason || e.message);
    }
  };
  async function refresh() {
    list.textContent = "";
    for (const p of await P.list()) {
      const li = document.createElement("li");
      li.textContent = p.name + (p.synced ? " (synced)" : "") + ", last used " + (p.last_used_at || "never") + " ";
      const rm = document.createElement("button");
      rm.textContent = "Remove";
      rm.onclick = () => P.remove(p.id).then(refresh, say);
      li.appendChild(rm);
      list.appendChild(li);
    }
    if (!list.firstChild) list.innerHTML = "<li>None yet.</li>";
  }
  document.getElementById("add-passkey").onsubmit = (ev) => {
    ev.preventDefault();
    P.add(ev.target.name.value).then(() => { msg.textContent = "Passkey added."; ev.target.reset(); return refresh(); }, say);
  };
  const pw = document.getElementById("password-passkey");
  if (pw) pw.onclick = async () => {
    const form = pw.form;
    if (!form.reportValidity || form.current_password.reportValidity() && form.new_password.reportValidity()) {
      try {
        const proof = await P.passwordProof();
        document.getElementById("otp-label").remove();
        const input = document.createElement("input");
        input.type = "hidden"; input.name = "passkey"; input.value = proof;
        form.appendChild(input);
        form.submit();
      } catch (e) { say(e); }
    }
  };
  refresh().catch(say);
})();
</script>{{end}}
<form method="post" action="/logout-all"><button>Sign out everywhere</button></form>
{{else if eq .Form "register"}}
<form method="post" action="/register">
<label>Invitation code <input type="text" name="invitation" id="invitation" autocomplete="off" required></label>
<label>Username <input type="text" name="username" autocomplete="username" required></label>
{{if not .CodeOnly}}<label>Password <input type="password" name="password" autocomplete="new-password" required></label>{{end}}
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
	// Action is where the enrollment form posts: the endpoint that
	// started the flow.
	Action        string
	MFA, CodeOnly bool
	// Passkey is the path of LoginProxy's passkey endpoint, empty without
	// passkeys (ADR 0022); Passwordless offers sign-in with a passkey alone.
	Passkey      string
	Passwordless bool
	// Factors is X-Auth-Factors of the pending step: totp, passkey or both.
	Factors string
}

// HasTOTP and HasPasskey say which factors the pending step accepts.
func (p authPage) HasTOTP() bool { return p.Factors == "" || strings.Contains(p.Factors, "totp") }
func (p authPage) HasPasskey() bool {
	return p.Passkey != "" && strings.Contains(p.Factors, "passkey")
}

func (a *app) render(w http.ResponseWriter, status int, p authPage) {
	p.App = a.name
	p.MFA, p.CodeOnly = a.auth != authPassword, a.auth == authTOTP
	p.Passkey, p.Passwordless = a.passkey, a.passkey != "" && a.passwordless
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

var loginMessages = map[string]string{
	"invalid_credentials": "Incorrect username or password.",
	"invalid_code":        "That code is not valid. Check the time on your phone and try the newest code.",
	"pending_expired":     "Your sign-in took too long. Please start again.",
	"enrollment_closed":   "Your account must have an authenticator, and the time to add one has passed. Please contact an administrator.",
	"invalid_invitation":  "This enrollment code is not valid. It may have expired or already been used.",
	"invalid_passkey":     "That passkey could not be used. Try again, or choose another way.",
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
		if a.mfaStep(w, r, result, "/login", next) {
			return
		}
		if result == "success" {
			http.Redirect(w, r, next, http.StatusSeeOther)
			return
		}
		reason := r.Header.Get(headerResultReason)
		msg := loginMessages[reason]
		if msg == "" || reason == "invalid_credentials" && a.auth == authTOTP {
			msg = "Incorrect username or code."
		}
		// A wrong code or passkey is answered on the page that asked for it.
		form, title := "login", "Sign in"
		if reason == "invalid_code" || reason == "invalid_passkey" {
			switch r.PostFormValue("step") {
			case "enroll":
				form, title = "enroll", "Set up your authenticator"
			case "code":
				form, title = "code", "Enter your code"
			}
		}
		a.render(w, http.StatusUnauthorized, authPage{Title: title, Form: form, Next: next, Action: "/login", Error: msg,
			Factors: r.PostFormValue("factors")})
	default:
		w.Header().Set("Allow", "GET, HEAD, POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// mfaStep renders the pages of multi-factor authentication (ADR 0020): the
// code or enrollment page while the login is pending, and the recovery
// codes after an enrollment. It reports whether it answered.
func (a *app) mfaStep(w http.ResponseWriter, r *http.Request, result, action, next string) bool {
	pending, factors := r.Header.Get(headerPending), r.Header.Get(headerFactors)
	switch {
	case result == "pending" && (pending == "totp" || pending == "second_factor"):
		title := "Enter your code"
		if pending == "second_factor" {
			title = "Confirm it's you"
		}
		a.render(w, http.StatusOK, authPage{Title: title, Form: "code", Next: next, Factors: factors})
		return true
	case result == "pending" && (pending == "totp_enrollment" || pending == "factor_enrollment"):
		a.render(w, http.StatusOK, authPage{Title: "Set up your authenticator", Form: "enroll", Next: next, Action: action,
			Factors: factors})
		return true
	case result == "pending":
		// A stage this application does not know: never treat it as
		// signed in.
		a.render(w, http.StatusUnauthorized, authPage{Title: "Sign in", Form: "login", Next: next,
			Error: "This sign-in step is not supported by this application."})
		return true
	case result == "success" && r.Header.Get(headerRecovery) == "available":
		a.render(w, http.StatusOK, authPage{Title: "Your recovery codes", Form: "recovery", Next: next})
		return true
	}
	return false
}

// enroll is the page for enrollment invitations: /enroll#lpi1_...
func (a *app) enroll(w http.ResponseWriter, r *http.Request) {
	a.render(w, http.StatusOK, authPage{Title: "Set up your authenticator", Form: "invitation"})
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
	case "invalid_code":
		a.render(w, http.StatusForbidden, authPage{Title: "Account", Form: "password", Error: "The code from your authenticator app is not valid."})
	case "invalid_passkey":
		a.render(w, http.StatusForbidden, authPage{Title: "Account", Form: "password", Error: "The passkey could not be used."})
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
	if result == "success" || result == "pending" {
		// In realms that use TOTP the first step ends pending, and the
		// account is created when the authenticator is confirmed, in a
		// request without the profile fields. This example then onboards
		// the user on first sight, with a default display name; an
		// application could carry the fields in the enrollment form.
		if result == "success" {
			uid := r.Header.Get(headerUserID)
			a.profiles.ensure(uid, r.PostFormValue("display_name"))
			log.Printf("user %s registered with invitation %s", uid, r.Header.Get(headerInvitationID))
		}
		if a.mfaStep(w, r, result, "/register", "/profile") {
			return
		}
		// LoginProxy has created the account and signed the user in. The
		// application has created its own profile from the fields that
		// remain in the body. Creation is idempotent: if it fails, the next
		// request onboards the user instead (BLUEPRINT §21).
		http.Redirect(w, r, "/profile", http.StatusSeeOther)
		return
	}
	reason := r.Header.Get(headerResultReason)
	msg := registerMessages[reason]
	if reason == "password_policy" {
		msg = policyMessages[r.Header.Get(headerResultDetail)]
	}
	if msg == "" {
		msg = loginMessages[reason]
	}
	if msg == "" {
		msg = "The account could not be created."
	}
	if reason == "invalid_code" || reason == "invalid_passkey" {
		a.render(w, http.StatusUnprocessableEntity, authPage{Title: "Set up your authenticator", Form: "enroll",
			Next: "/profile", Action: "/register", Error: msg, Factors: r.PostFormValue("factors")})
		return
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
