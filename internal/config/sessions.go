package config

import (
	"net/url"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// Sessions configures session storage.
type Sessions struct {
	// Database is the SQLite file holding the sessions of every scope.
	Database string `yaml:"database"`
}

// SessionScope determines where a session is recognised (BLUEPRINT §6.4).
// Applications sharing a scope share sessions (single sign-on).
type SessionScope struct {
	Realm string `yaml:"realm"`

	IdleTimeout     Duration `yaml:"idle_timeout"`     // default 2h
	AbsoluteTimeout Duration `yaml:"absolute_timeout"` // default 24h

	// RememberMe is the absolute lifetime of "remember me" sessions, which
	// use persistent cookies. Zero disables remember me: such requests get
	// an ordinary session.
	RememberMe            Duration `yaml:"remember_me"`
	RememberMeIdleTimeout Duration `yaml:"remember_me_idle_timeout"` // default min(remember_me, 7d)

	// KeyTokenLifetime is the lifetime of access tokens obtained with an
	// SSH key at a key_login endpoint (ADR 0021). Default 1h.
	KeyTokenLifetime Duration `yaml:"key_token_lifetime"`

	// Passkeys names the relying party of the scope's passkeys; required
	// when its realm enables them (ADR 0022).
	Passkeys *ScopePasskeys `yaml:"passkeys"`

	Cookie CookieConfig `yaml:"cookie"`
}

// ScopePasskeys is the WebAuthn relying party of a session scope.
type ScopePasskeys struct {
	// RPID is the domain passkeys are bound to: the host of every origin,
	// or a parent domain of it.
	RPID string `yaml:"rp_id"`
	// RPName is shown by authenticators. Default: the realm's TOTP issuer,
	// or its name.
	RPName string `yaml:"rp_name"`
	// Origins are the pages allowed to use passkeys. Default:
	// https://<rp_id>.
	Origins []string `yaml:"origins"`
}

// CookieConfig controls the session cookie of a scope.
type CookieConfig struct {
	// Name defaults to "__Host-lp-<scope>" (or "lp-<scope>" when Secure is
	// false).
	Name string `yaml:"name"`
	// Secure defaults to true. Disabling it is only for local development
	// over plain HTTP on hosts other than localhost.
	Secure *bool `yaml:"secure"`
}

// IsSecure reports whether the cookie carries the Secure attribute.
func (c CookieConfig) IsSecure() bool { return c.Secure == nil || *c.Secure }

// PendingName is the name of the cookie that carries a pending
// authentication between the steps of a login (ADR 0020).
func (c CookieConfig) PendingName() string { return c.Name + "-pending" }

// Authentication modes of an application (BLUEPRINT §12).
const (
	AuthNone     = "none"
	AuthOptional = "optional"
	AuthRequired = "required"
)

// Cross-origin protection settings of an application (ADR 0014).
const (
	CrossOriginSessions  = "sessions"
	CrossOriginEndpoints = "endpoints"
)

// Application is a logical service using LoginProxy (BLUEPRINT §6.2).
type Application struct {
	// Realm, if given, must be the realm of the session scope.
	Realm string `yaml:"realm"`
	// SessionScope enables authentication for the application.
	SessionScope string `yaml:"session_scope"`
	// Authentication is none, optional or required. Defaults to optional
	// when a session scope is set and none otherwise.
	Authentication string `yaml:"authentication"`

	// PublicPaths are reachable without authentication in required mode.
	// A path ending in "/" matches every path below it; any other path
	// matches exactly. Authentication endpoints are always public.
	PublicPaths []string `yaml:"public_paths"`

	// LoginRedirect is where unauthenticated GET and HEAD requests are
	// redirected in required mode, with the original path in "next". If
	// empty, LoginProxy answers 401.
	LoginRedirect string `yaml:"login_redirect"`

	// TrustedOrigins may submit authentication requests cross-origin, in
	// addition to the request's own host. Example: "https://app.example.org".
	// With cross-origin protection "sessions", they may also send
	// session-authenticated requests.
	TrustedOrigins []string `yaml:"trusted_origins"`

	// CrossOriginProtection is "sessions" (the default): browser requests
	// with an unsafe method that a session cookie authenticates must be
	// same-origin, like requests to authentication endpoints; or
	// "endpoints": only authentication endpoints are checked (ADR 0014).
	CrossOriginProtection string `yaml:"cross_origin_protection"`

	Endpoints Endpoints `yaml:"endpoints"`

	// AccessTokens makes the application accept LoginProxy access tokens
	// (Authorization: Bearer lpt1_...) issued for its session scope.
	AccessTokens bool `yaml:"access_tokens"`

	// Capabilities the application may use through the application API
	// (BLUEPRINT §28). Nothing is granted by default.
	Capabilities []string `yaml:"capabilities"`

	// SessionVariables gives the application a small namespace of
	// variables in each browser session (ADR 0013).
	SessionVariables SessionVariables `yaml:"session_variables"`

	// Derived during validation.
	Endpoint  map[string]string `yaml:"-"` // "POST /path" -> operation
	RealmName string            `yaml:"-"` // realm of the session scope
}

// SessionVariables configures an application's session variables.
type SessionVariables struct {
	Enabled bool `yaml:"enabled"`
	// MaxBytes bounds the compact JSON of the namespace. Default 4096,
	// between 256 and 8192.
	MaxBytes int `yaml:"max_bytes"`
}

// Session variable size limits (mirrored in package session).
const (
	DefaultSessionVariableBytes = 4096
	MinSessionVariableBytes     = 256
	MaxSessionVariableBytes     = 8192
)

// HasCapability reports whether the application was granted a capability.
func (a *Application) HasCapability(c string) bool { return slices.Contains(a.Capabilities, c) }

// Application API capabilities.
const (
	CapInvitationCreate = "invitation.create"
	CapInvitationList   = "invitation.list"
	CapInvitationRevoke = "invitation.revoke"
	CapSessionStatus    = "session.status"
	CapSessionVariables = "session.variables"
)

var capabilities = []string{CapInvitationCreate, CapInvitationList, CapInvitationRevoke, CapSessionStatus, CapSessionVariables}

// Endpoints locates the authentication operations in the application's URL
// space, as "POST /path".
type Endpoints struct {
	Login     string `yaml:"login"`
	Logout    string `yaml:"logout"`
	LogoutAll string `yaml:"logout_all"`
	Password  string `yaml:"password"`
	Register  string `yaml:"register"`
	// MFASetup is "GET /path": LoginProxy answers it itself with the QR
	// code, the secret or the recovery codes of a TOTP enrollment
	// (ADR 0020). Only in realms that use TOTP.
	MFASetup string `yaml:"mfa_setup"`
	// Passkey is "POST /path": LoginProxy answers it itself, serving the
	// browser helper script to GET and WebAuthn options and passkey
	// management to POST (ADR 0022). Only in realms with passkeys.
	Passkey string `yaml:"passkey"`
	// KeyLogin is "POST /path": LoginProxy answers it itself, issuing a
	// challenge to GET and exchanging a challenge signed with a service
	// account's SSH key for an access token on POST (ADR 0021). Only in
	// applications that accept access tokens.
	KeyLogin string `yaml:"key_login"`
}

// Operation names.
const (
	OpLogin     = "login"
	OpLogout    = "logout"
	OpLogoutAll = "logout_all"
	OpPassword  = "password"
	OpRegister  = "register"
	OpMFASetup  = "mfa_setup"
	OpKeyLogin  = "key_login"
	OpPasskey   = "passkey"
)

// LoginRateLimit configures brute-force protection for authentication
// operations. Failures are counted per client address and per account
// name; once a counter reaches its threshold, further attempts are refused
// for a lockout period that doubles with each additional failure.
type LoginRateLimit struct {
	PerIP      int      `yaml:"per_ip"`      // default 20
	PerAccount int      `yaml:"per_account"` // default 10
	Lockout    Duration `yaml:"lockout"`     // default 1m
	MaxLockout Duration `yaml:"max_lockout"` // default 15m
	// Window is how long failures are remembered without new ones.
	Window Duration `yaml:"window"` // default 15m
}

// Session scope limits. Browsers cap cookie lifetimes at 400 days.
const (
	DefaultSessionIdle     = Duration(2 * time.Hour)
	DefaultAbsoluteTimeout = Duration(24 * time.Hour)
	MaxSessionLifetime     = Duration(400 * 24 * time.Hour)
	MinIdleTimeout         = Duration(time.Minute)
	defaultRememberIdleCap = Duration(7 * 24 * time.Hour)

	DefaultKeyTokenLifetime = Duration(time.Hour)
	MaxKeyTokenLifetime     = Duration(30 * 24 * time.Hour)
)

func (c *Config) validateSessions(p *problems) {
	if len(c.SessionScopes) > 0 {
		switch db := c.Sessions.Database; {
		case db == "":
			p.add("sessions.database: required when session scopes are configured")
		case !filepath.IsAbs(db) || filepath.Clean(db) != db:
			p.add("sessions.database: must be an absolute, clean path")
		case strings.ContainsAny(db, "?#"):
			p.add("sessions.database: must not contain '?' or '#'")
		}
	}

	cookieNames := map[string]string{}
	for _, name := range sortedKeys(c.SessionScopes) {
		where := "session_scopes." + name
		if !nameRE.MatchString(name) {
			p.add("%s: invalid scope name (use lower-case letters, digits, '.', '_' and '-')", where)
		}
		s := c.SessionScopes[name]
		if s == nil {
			p.add("%s: realm is required", where)
			continue
		}
		if s.Realm == "" {
			p.add("%s.realm: required", where)
		} else if _, ok := c.Realms[s.Realm]; !ok {
			p.add("%s.realm: unknown realm %q", where, s.Realm)
		}

		if s.IdleTimeout == 0 {
			s.IdleTimeout = DefaultSessionIdle
		}
		if s.AbsoluteTimeout == 0 {
			s.AbsoluteTimeout = DefaultAbsoluteTimeout
		}
		if s.IdleTimeout < MinIdleTimeout || s.IdleTimeout > s.AbsoluteTimeout {
			p.add("%s.idle_timeout: must be at least 1m and at most absolute_timeout", where)
		}
		if s.AbsoluteTimeout > MaxSessionLifetime {
			p.add("%s.absolute_timeout: must be at most 400d", where)
		}
		if s.RememberMe > 0 {
			if s.RememberMe > MaxSessionLifetime {
				p.add("%s.remember_me: must be at most 400d", where)
			}
			if s.RememberMeIdleTimeout == 0 {
				s.RememberMeIdleTimeout = min(s.RememberMe, defaultRememberIdleCap)
			}
			if s.RememberMeIdleTimeout < MinIdleTimeout || s.RememberMeIdleTimeout > s.RememberMe {
				p.add("%s.remember_me_idle_timeout: must be at least 1m and at most remember_me", where)
			}
		} else if s.RememberMeIdleTimeout != 0 {
			p.add("%s.remember_me_idle_timeout: set without remember_me", where)
		}
		if s.KeyTokenLifetime == 0 {
			s.KeyTokenLifetime = DefaultKeyTokenLifetime
		}
		if s.KeyTokenLifetime < Duration(time.Minute) || s.KeyTokenLifetime > MaxKeyTokenLifetime {
			p.add("%s.key_token_lifetime: must be at least 1m and at most 30d", where)
		}
		if rc := c.Realms[s.Realm]; rc != nil {
			switch {
			case rc.Passkeys.Enabled && s.Passkeys == nil:
				p.add("%s.passkeys.rp_id: required because realm %q enables passkeys", where, s.Realm)
			case !rc.Passkeys.Enabled && s.Passkeys != nil:
				p.add("%s.passkeys: realm %q does not enable passkeys", where, s.Realm)
			case s.Passkeys != nil:
				s.Passkeys.validate(where+".passkeys", s.Realm, rc, p)
			}
		}

		ck := &s.Cookie
		if ck.Name == "" {
			if ck.IsSecure() {
				ck.Name = "__Host-lp-" + name
			} else {
				ck.Name = "lp-" + name
			}
		}
		switch {
		case !tokenRE.MatchString(ck.Name) || strings.ContainsAny(ck.Name, "\"'`"):
			p.add("%s.cookie.name: %q is not a valid cookie name", where, ck.Name)
		case strings.HasPrefix(strings.ToLower(ck.Name), "__host-") && !ck.IsSecure():
			p.add("%s.cookie.name: __Host- cookies require secure: true", where)
		case strings.HasPrefix(strings.ToLower(ck.Name), "__secure-") && !ck.IsSecure():
			p.add("%s.cookie.name: __Secure- cookies require secure: true", where)
		}
		// Each scope also has a cookie for pending authentications; no name
		// may serve two purposes.
		for _, n := range []string{ck.Name, ck.PendingName()} {
			if other, dup := cookieNames[strings.ToLower(n)]; dup {
				p.add("%s.cookie.name: %q is also used by session scope %q", where, n, other)
			}
			cookieNames[strings.ToLower(n)] = name
		}
	}
}

func (a *Application) validate(name string, c *Config, p *problems) {
	where := "applications." + name
	if a.Authentication == "" {
		if a.SessionScope != "" {
			a.Authentication = AuthOptional
		} else {
			a.Authentication = AuthNone
		}
	}
	switch a.Authentication {
	case AuthNone:
		if a.SessionScope != "" {
			p.add("%s.authentication: \"none\" cannot be combined with a session scope", where)
		}
		if a.Endpoints != (Endpoints{}) || len(a.PublicPaths) > 0 || a.LoginRedirect != "" || len(a.TrustedOrigins) > 0 ||
			a.CrossOriginProtection != "" || a.Realm != "" || a.AccessTokens || len(a.Capabilities) > 0 || a.SessionVariables != (SessionVariables{}) {
			p.add("%s: authentication settings require a session_scope", where)
		}
		return
	case AuthOptional, AuthRequired:
		if a.SessionScope == "" {
			p.add("%s.session_scope: required for %s authentication", where, a.Authentication)
			return
		}
	default:
		p.add("%s.authentication: must be none, optional or required", where)
		return
	}

	scope, ok := c.SessionScopes[a.SessionScope]
	if !ok {
		p.add("%s.session_scope: unknown session scope %q", where, a.SessionScope)
	} else if scope != nil {
		if a.Realm != "" && a.Realm != scope.Realm {
			p.add("%s.realm: %q differs from the realm of session scope %q (%q)", where, a.Realm, a.SessionScope, scope.Realm)
		}
		a.RealmName = scope.Realm
	}

	if a.Authentication == AuthOptional && (len(a.PublicPaths) > 0 || a.LoginRedirect != "") {
		p.add("%s: public_paths and login_redirect only apply to required authentication", where)
	}
	for _, pp := range a.PublicPaths {
		if !validPath(strings.TrimSuffix(pp, "/")+"/") || strings.ContainsAny(pp, "?#") {
			p.add("%s.public_paths: %q must be an absolute, clean path", where, pp)
		}
	}
	if a.LoginRedirect != "" {
		u, err := url.Parse(a.LoginRedirect)
		if err != nil || u.Scheme != "" || u.Host != "" || u.Fragment != "" ||
			!strings.HasPrefix(u.Path, "/") || strings.HasPrefix(a.LoginRedirect, "//") || strings.Contains(a.LoginRedirect, "\\") {
			p.add("%s.login_redirect: must be a path on the same host, such as /login", where)
		}
	}
	switch a.CrossOriginProtection {
	case "":
		a.CrossOriginProtection = CrossOriginSessions
	case CrossOriginSessions, CrossOriginEndpoints:
	default:
		p.add("%s.cross_origin_protection: %q must be %q or %q", where, a.CrossOriginProtection,
			CrossOriginSessions, CrossOriginEndpoints)
	}
	for _, o := range a.TrustedOrigins {
		u, err := url.Parse(o)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" ||
			(u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
			p.add("%s.trusted_origins: %q must be an origin such as https://app.example.org", where, o)
		}
	}

	a.Endpoint = map[string]string{}
	for _, e := range []struct{ op, spec string }{
		{OpLogin, a.Endpoints.Login},
		{OpLogout, a.Endpoints.Logout},
		{OpLogoutAll, a.Endpoints.LogoutAll},
		{OpPassword, a.Endpoints.Password},
		{OpRegister, a.Endpoints.Register},
		{OpMFASetup, a.Endpoints.MFASetup},
		{OpKeyLogin, a.Endpoints.KeyLogin},
		{OpPasskey, a.Endpoints.Passkey},
	} {
		if e.spec == "" {
			continue
		}
		want := "POST"
		if e.op == OpMFASetup {
			want = "GET"
		}
		method, pth, ok := strings.Cut(e.spec, " ")
		if !ok || method != want || !validPath(pth) || strings.ContainsAny(pth, "?#") {
			p.add("%s.endpoints.%s: must be \"%s /path\"", where, e.op, want)
			continue
		}
		key := method + " " + pth
		if other, dup := a.Endpoint[key]; dup {
			p.add("%s.endpoints.%s: same endpoint as %s", where, e.op, other)
			continue
		}
		a.Endpoint[key] = e.op
		if e.op == OpKeyLogin || e.op == OpPasskey {
			// The same path answers GET: challenges, or the script.
			get := "GET " + pth
			if other, dup := a.Endpoint[get]; dup {
				p.add("%s.endpoints.%s: same path as %s", where, e.op, other)
				continue
			}
			a.Endpoint[get] = e.op
		}
	}
	if a.Endpoints.KeyLogin != "" && !a.AccessTokens {
		p.add("%s.endpoints.key_login: requires access_tokens: true", where)
	}

	rc := c.Realms[a.RealmName]
	if a.Endpoints.Passkey != "" && rc != nil && !rc.Passkeys.Enabled {
		p.add("%s.endpoints.passkey: realm %q does not enable passkeys", where, a.RealmName)
	}
	if a.Endpoints.Register != "" && rc != nil && rc.Registration != RegistrationInvitation {
		p.add("%s.endpoints.register: realm %q does not allow registration (set realms.%s.registration: invitation)",
			where, a.RealmName, a.RealmName)
	}
	if rc != nil && rc.Authentication == AuthTOTP && a.Endpoints.Password != "" {
		p.add("%s.endpoints.password: realm %q logs in with codes alone; its accounts have no password", where, a.RealmName)
	}
	if a.Endpoints.MFASetup != "" && rc != nil && !rc.UsesTOTP() {
		p.add("%s.endpoints.mfa_setup: realm %q does not use TOTP", where, a.RealmName)
	}

	seen := map[string]bool{}
	for _, cp := range a.Capabilities {
		switch {
		case seen[cp]:
			p.add("%s.capabilities: %q listed twice", where, cp)
		case !slices.Contains(capabilities, cp):
			p.add("%s.capabilities: unknown capability %q (known: %s)", where, cp, strings.Join(capabilities, ", "))
		}
		seen[cp] = true
	}
	if len(a.Capabilities) > 0 && c.ApplicationAPI.Socket == "" {
		p.add("%s.capabilities: granted, but application_api.socket is not configured", where)
	}
	if a.HasCapability(CapInvitationCreate) && a.Endpoints.Register == "" {
		// Invitations created by an application are only valid at its own
		// registration endpoint.
		p.add("%s.capabilities: invitation.create requires endpoints.register", where)
	}

	sv := &a.SessionVariables
	switch {
	case !sv.Enabled && sv.MaxBytes != 0:
		p.add("%s.session_variables.max_bytes: set without enabled: true", where)
	case sv.Enabled && sv.MaxBytes == 0:
		sv.MaxBytes = DefaultSessionVariableBytes
	}
	if sv.Enabled && (sv.MaxBytes < MinSessionVariableBytes || sv.MaxBytes > MaxSessionVariableBytes) {
		p.add("%s.session_variables.max_bytes: must be between %d and %d", where, MinSessionVariableBytes, MaxSessionVariableBytes)
	}
	if a.HasCapability(CapSessionVariables) && !sv.Enabled {
		p.add("%s.capabilities: session.variables requires session_variables.enabled", where)
	}
}

func validPath(p string) bool {
	if !strings.HasPrefix(p, "/") {
		return false
	}
	clean := path.Clean(p)
	if strings.HasSuffix(p, "/") && p != "/" {
		clean += "/"
	}
	return clean == p
}

func (l *LoginRateLimit) validate(p *problems) {
	if l.PerIP == 0 {
		l.PerIP = 20
	}
	if l.PerAccount == 0 {
		l.PerAccount = 10
	}
	if l.Lockout == 0 {
		l.Lockout = Duration(time.Minute)
	}
	if l.MaxLockout == 0 {
		l.MaxLockout = Duration(15 * time.Minute)
	}
	if l.Window == 0 {
		l.Window = Duration(15 * time.Minute)
	}
	if l.PerIP < 1 || l.PerAccount < 1 {
		p.add("login_rate_limit: per_ip and per_account must be at least 1")
	}
	if l.Lockout < Duration(time.Second) || l.MaxLockout < l.Lockout || l.MaxLockout > Duration(24*time.Hour) {
		p.add("login_rate_limit: lockout must be at least 1s and at most max_lockout (at most 24h)")
	}
}

// MaxRPNameLength bounds passkeys.rp_name, which authenticators show.
const MaxRPNameLength = 64

func (pk *ScopePasskeys) validate(where, realmName string, rc *Realm, p *problems) {
	id := pk.RPID
	if id == "" || id != strings.ToLower(id) || !validDomain(id) {
		p.add("%s.rp_id: %q must be a lower-case domain name such as example.org", where, id)
		return
	}
	if pk.RPName == "" {
		pk.RPName = realmName
		if rc.TOTP != nil && rc.TOTP.Issuer != "" {
			pk.RPName = rc.TOTP.Issuer
		}
	}
	if len(pk.RPName) > MaxRPNameLength || strings.IndexFunc(pk.RPName, func(c rune) bool { return c < 0x20 || c == 0x7f }) >= 0 {
		p.add("%s.rp_name: at most %d bytes, without control characters", where, MaxRPNameLength)
	}
	if len(pk.Origins) == 0 {
		pk.Origins = []string{"https://" + id}
	}
	for _, o := range pk.Origins {
		u, err := url.Parse(o)
		if err != nil || u.Host == "" || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" || u.User != nil ||
			o != u.Scheme+"://"+u.Host {
			p.add("%s.origins: %q must be an origin such as https://app.example.org", where, o)
			continue
		}
		host := u.Hostname()
		switch {
		case u.Scheme == "http" && host == "localhost":
			// Browsers treat http://localhost as secure, for development.
		case u.Scheme != "https":
			p.add("%s.origins: %q must use https (http only for localhost)", where, o)
		}
		if host != id && !strings.HasSuffix(host, "."+id) {
			p.add("%s.origins: the host of %q is not %s or a subdomain of it", where, o, id)
		}
	}
}

// validDomain reports whether s is a DNS name of letters, digits and
// hyphens, or "localhost".
func validDomain(s string) bool {
	if len(s) > 253 {
		return false
	}
	for _, label := range strings.Split(s, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}
