package config

import (
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/arturormk/loginproxy/internal/password"
)

const validYAML = `
server:
  listen: "127.0.0.1:9000"
  trusted_ingress: ["127.0.0.1", "::1", "10.1.0.0/16"]

applications:
  vaultdb: {}
  sideband:

routes:
  vaultdb-api:
    application: vaultdb
    upstream: "http://127.0.0.1:8081"
  vaultdb-media:
    application: vaultdb
    upstream: "http://127.0.0.1:8082/media/"
    response_header_timeout: 30s
  sideband:
    application: sideband
    upstream: "unix:/run/sideband/http.sock"
`

func TestParseValid(t *testing.T) {
	cfg, err := Parse([]byte(validYAML))
	if err != nil {
		t.Fatal(err)
	}
	s := cfg.Server
	if s.ListenNetwork != "tcp" || s.ListenAddress != "127.0.0.1:9000" {
		t.Errorf("listen = %s %s", s.ListenNetwork, s.ListenAddress)
	}
	if s.RouteHeader != "X-Gateway-Route" {
		t.Errorf("route header default = %q", s.RouteHeader)
	}
	if s.ReadHeaderTimeout != DefaultReadHeaderTimeout || s.MaxHeaderBytes != DefaultMaxHeaderBytes {
		t.Error("server defaults not applied")
	}
	if len(s.IngressPrefixes) != 3 {
		t.Errorf("ingress prefixes = %v", s.IngressPrefixes)
	}
	if cfg.Applications["sideband"] == nil {
		t.Error("null application should become an empty application")
	}

	media := cfg.Routes["vaultdb-media"]
	if media.Target.URL.Path != "/media" {
		t.Errorf("trailing slash not trimmed: %q", media.Target.URL.Path)
	}
	if media.ResponseHeaderTimeout.D() != 30*time.Second {
		t.Errorf("response_header_timeout = %v", media.ResponseHeaderTimeout)
	}
	if media.DialTimeout != DefaultDialTimeout {
		t.Error("dial timeout default not applied")
	}
	sb := cfg.Routes["sideband"].Target
	if sb.Network != "unix" || sb.SocketPath != "/run/sideband/http.sock" {
		t.Errorf("unix upstream = %+v", sb)
	}
}

func TestParseUnixListener(t *testing.T) {
	cfg, err := Parse([]byte(`
server:
  listen: "unix:/run/loginproxy/proxy.sock"
applications: {a: {}}
routes: {a: {application: a, upstream: "http://127.0.0.1:1"}}
`))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.ListenNetwork != "unix" || cfg.Server.SocketFileMode != 0660 {
		t.Errorf("unix listener = %+v", cfg.Server)
	}
}

func TestParseRejects(t *testing.T) {
	base := func(server, routes string) string {
		if server == "" {
			server = `{listen: "127.0.0.1:9000", trusted_ingress: ["127.0.0.1"]}`
		}
		if routes == "" {
			routes = `{a: {application: a, upstream: "http://127.0.0.1:8081"}}`
		}
		return "server: " + server + "\napplications: {a: {}}\nroutes: " + routes + "\n"
	}
	cases := []struct {
		name, yaml, want string
	}{
		{"empty", "", "empty"},
		{"unknown top-level key", base("", "") + "invitations: {}\n", "field invitations not found"},
		{"misspelt server key", base(`{listen: "127.0.0.1:9000", trusted_ingres: ["127.0.0.1"]}`, ""), "trusted_ingres"},
		{"two documents", base("", "") + "---\nserver: {}\n", "single YAML document"},
		{"no listen", base(`{trusted_ingress: ["127.0.0.1"]}`, ""), "server.listen: required"},
		{"no host", base(`{listen: ":9000", trusted_ingress: ["127.0.0.1"]}`, ""), "explicit host"},
		{"no trusted ingress", base(`{listen: "127.0.0.1:9000"}`, ""), "at least one trusted address"},
		{"trust everyone v4", base(`{listen: "127.0.0.1:9000", trusted_ingress: ["0.0.0.0/0"]}`, ""), "every address"},
		{"trust everyone v6", base(`{listen: "127.0.0.1:9000", trusted_ingress: ["::/0"]}`, ""), "every address"},
		{"bad ingress", base(`{listen: "127.0.0.1:9000", trusted_ingress: ["localhost"]}`, ""), "invalid address"},
		{"ingress on unix", base(`{listen: "unix:/run/lp.sock", trusted_ingress: ["127.0.0.1"]}`, ""), "not used with a Unix socket"},
		{"relative socket", base(`{listen: "unix:run/lp.sock"}`, ""), "absolute"},
		{"world socket", base(`{listen: "unix:/run/lp.sock", socket_mode: "0666"}`, ""), "other users"},
		{"socket mode on tcp", base(`{listen: "127.0.0.1:9000", trusted_ingress: ["127.0.0.1"], socket_mode: "0660"}`, ""), "only used with a Unix"},
		{"reserved route header", base(`{listen: "127.0.0.1:9000", trusted_ingress: ["127.0.0.1"], route_header: "X-Auth-Route"}`, ""), "reserved"},
		{"host as route header", base(`{listen: "127.0.0.1:9000", trusted_ingress: ["127.0.0.1"], route_header: "host"}`, ""), "cannot be used"},
		{"numeric duration", base(`{listen: "127.0.0.1:9000", trusted_ingress: ["127.0.0.1"], idle_timeout: 30}`, ""), "duration must be a string"},
		{"unknown application", base("", `{a: {application: nope, upstream: "http://127.0.0.1:1"}}`), "unknown application"},
		{"bad route id", base("", `{"A B": {application: a, upstream: "http://127.0.0.1:1"}}`), "invalid route identifier"},
		{"ftp upstream", base("", `{a: {application: a, upstream: "ftp://127.0.0.1:21"}}`), "scheme"},
		{"upstream creds", base("", `{a: {application: a, upstream: "http://u:p@127.0.0.1:1"}}`), "credentials"},
		{"upstream query", base("", `{a: {application: a, upstream: "http://127.0.0.1:1/?x=1"}}`), "query"},
		{"upstream no port", base("", `{a: {application: a, upstream: "http://127.0.0.1"}}`), "explicit port"},
		{"upstream dotdot", base("", `{a: {application: a, upstream: "http://127.0.0.1:1/a/../b"}}`), "clean"},
		{"no routes", "server: {listen: \"127.0.0.1:9000\", trusted_ingress: [\"127.0.0.1\"]}\napplications: {a: {}}\n", "at least one route"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := Parse([]byte(c.yaml))
			if err == nil {
				t.Fatalf("expected error containing %q", c.want)
			}
			if !strings.Contains(err.Error(), c.want) {
				t.Fatalf("error %q does not contain %q", err, c.want)
			}
		})
	}
}

func TestParseDuration(t *testing.T) {
	good := map[string]time.Duration{
		"30s":   30 * time.Second,
		"2h":    2 * time.Hour,
		"1h30m": 90 * time.Minute,
		"14d":   14 * 24 * time.Hour,
		"0d":    0,
	}
	for in, want := range good {
		got, err := ParseDuration(in)
		if err != nil || got.D() != want {
			t.Errorf("ParseDuration(%q) = %v, %v; want %v", in, got, err, want)
		}
	}
	for _, in := range []string{"", "d", "1.5d", "-1d", "-5s", "3 days", "99999999999999d"} {
		if _, err := ParseDuration(in); err == nil {
			t.Errorf("ParseDuration(%q) succeeded", in)
		}
	}
}

func TestAccountsSections(t *testing.T) {
	cfg, err := Parse([]byte(`
server: {listen: "127.0.0.1:9000", trusted_ingress: ["127.0.0.1"]}
logging: {level: debug, format: json}
administration: {socket: /run/loginproxy/admin.sock}
password_hashing: {memory: 19MiB, iterations: 2, parallelism: 1, max_concurrent: 3}
realms:
  internal:
    database: /var/lib/loginproxy/realms/internal.sqlite
  community:
    database: /var/lib/loginproxy/realms/community.sqlite
    username: {min_length: 5, max_length: 254}
    password: {min_length: 15}
applications: {a: {}}
routes: {a: {application: a, upstream: "http://127.0.0.1:1"}}
`))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Logging.SlogLevel != slog.LevelDebug || cfg.Logging.Format != "json" {
		t.Errorf("logging %+v", cfg.Logging)
	}
	if cfg.Administration.SocketFileMode != 0o600 {
		t.Errorf("admin socket mode %v", cfg.Administration.SocketFileMode)
	}
	if p := cfg.PasswordHashing.Params; p.Memory != 19*1024 || p.Iterations != 2 || p.Parallelism != 1 {
		t.Errorf("params %+v", p)
	}
	in := cfg.Realms["internal"]
	if in.Username != (LengthPolicy{3, 64}) || in.Password != (LengthPolicy{12, 256}) {
		t.Errorf("realm defaults %+v", in)
	}
	co := cfg.Realms["community"]
	if co.Username != (LengthPolicy{5, 254}) || co.Password != (LengthPolicy{15, 256}) {
		t.Errorf("realm policy %+v", co)
	}

	// Defaults when the sections are absent.
	cfg, err = Parse([]byte(`
server: {listen: "127.0.0.1:9000", trusted_ingress: ["127.0.0.1"]}
applications: {a: {}}
routes: {a: {application: a, upstream: "http://127.0.0.1:1"}}
`))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.PasswordHashing.Params != password.DefaultParams || cfg.PasswordHashing.MaxConcurrent < 1 {
		t.Errorf("hashing defaults %+v", cfg.PasswordHashing)
	}
}

func TestAccountsSectionsReject(t *testing.T) {
	head := "server: {listen: \"unix:/run/lp/proxy.sock\"}\napplications: {a: {}}\nroutes: {a: {application: a, upstream: \"http://127.0.0.1:1\"}}\n"
	cases := []struct{ name, yaml, want string }{
		{"bad level", "logging: {level: loud}", "logging.level"},
		{"bad format", "logging: {format: xml}", "logging.format"},
		{"relative admin socket", "administration: {socket: admin.sock}", "administration.socket"},
		{"world admin socket", "administration: {socket: /run/a.sock, socket_mode: \"0606\"}", "other users"},
		{"mode without socket", "administration: {socket_mode: \"0600\"}", "without administration.socket"},
		{"admin socket = listen", "administration: {socket: /run/lp/proxy.sock}", "same path"},
		{"weak hashing", "password_hashing: {memory: 8MiB, iterations: 1}", "memory × iterations"},
		{"tiny memory", "password_hashing: {memory: 1MiB, iterations: 50}", "at least 7MiB"},
		{"odd memory", "password_hashing: {memory: 1000}", "whole number of KiB"},
		{"bad size", "password_hashing: {memory: 64MB}", "invalid size"},
		{"realm without db", "realms: {r: {}}", "database: required"},
		{"null realm", "realms: {r: }", "database is required"},
		{"relative db", "realms: {r: {database: r.sqlite}}", "absolute"},
		{"db with query", "realms: {r: {database: \"/x/r.sqlite?mode=ro\"}}", "'?'"},
		{"shared db", "realms: {r: {database: /x/r.sqlite}, s: {database: /x/r.sqlite}}", "must not share"},
		{"bad realm name", "realms: {R: {database: /x/r.sqlite}}", "invalid realm name"},
		{"short passwords", "realms: {r: {database: /x/r.sqlite, password: {min_length: 6}}}", "realms.r.password"},
		{"inverted usernames", "realms: {r: {database: /x/r.sqlite, username: {min_length: 10, max_length: 5}}}", "realms.r.username"},
		{"unknown realm key", "realms: {r: {database: /x/r.sqlite, approval_queue: true}}", "field approval_queue not found"},
		{"open registration", "realms: {r: {database: /x/r.sqlite, registration: open}}", "not supported yet"},
		{"bad registration", "realms: {r: {database: /x/r.sqlite, registration: anyone}}", "must be admin or invitation"},
		{"bad authentication", "realms: {r: {database: /x/r.sqlite, authentication: sms}}", "must be password, password+totp or totp"},
		{"totp block in password realm", "realms: {r: {database: /x/r.sqlite, totp: {issuer: X}}}", "only used with"},
		{"relative app api socket", "application_api: {socket: app.sock}", "application_api.socket"},
		{"world app api socket", "application_api: {socket: /run/app.sock, socket_mode: \"0666\"}", "other users"},
		{"app api socket = admin", "administration: {socket: /run/x.sock}\napplication_api: {socket: /run/x.sock}", "same path"},
		{"app api without sessions", "application_api: {socket: /run/app.sock}", "requires session scopes"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := Parse([]byte(head + c.yaml + "\n"))
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("error %v, want %q", err, c.want)
			}
		})
	}
}

func TestParseSize(t *testing.T) {
	good := map[string]Size{"1024": 1024, "64KiB": 64 << 10, "64MiB": 64 << 20, "1GiB": 1 << 30, "19 MiB": 19 << 20}
	for in, want := range good {
		if got, err := ParseSize(in); err != nil || got != want {
			t.Errorf("ParseSize(%q) = %d, %v", in, got, err)
		}
	}
	for _, in := range []string{"", "MiB", "-1MiB", "1.5MiB", "64MB", "64mib", "99999999999GiB"} {
		if _, err := ParseSize(in); err == nil {
			t.Errorf("ParseSize(%q) accepted", in)
		}
	}
}

const sessionsBase = `
server: {listen: "127.0.0.1:9000", trusted_ingress: ["127.0.0.1"]}
realms:
  internal: {database: /var/lib/lp/internal.sqlite}
  community: {database: /var/lib/lp/community.sqlite}
sessions: {database: /var/lib/lp/sessions.sqlite}
`

func TestSessionsConfig(t *testing.T) {
	cfg, err := Parse([]byte(sessionsBase + `
session_scopes:
  internal:
    realm: internal
    remember_me: 30d
  dev:
    realm: community
    idle_timeout: 10m
    absolute_timeout: 1h
    cookie: {secure: false}
applications:
  vaultdb:
    session_scope: internal
    endpoints:
      login: "POST /api/login"
      logout: "POST /api/logout"
      logout_all: "POST /api/logout-all"
      password: "POST /api/password"
  sideband:
    realm: internal
    session_scope: internal
    authentication: required
    public_paths: ["/static/", "/favicon.ico"]
    login_redirect: "/login?from=lp"
    trusted_origins: ["https://other.example.org"]
    endpoints: {login: "POST /login"}
  plain: {}
routes:
  vaultdb: {application: vaultdb, upstream: "http://127.0.0.1:1"}
  sideband: {application: sideband, upstream: "http://127.0.0.1:2"}
  plain: {application: plain, upstream: "http://127.0.0.1:3"}
`))
	if err != nil {
		t.Fatal(err)
	}
	in := cfg.SessionScopes["internal"]
	if in.IdleTimeout != DefaultSessionIdle || in.AbsoluteTimeout != DefaultAbsoluteTimeout ||
		in.RememberMeIdleTimeout.D() != 7*24*time.Hour || in.Cookie.Name != "__Host-lp-internal" || !in.Cookie.IsSecure() {
		t.Errorf("internal scope %+v", in)
	}
	if dev := cfg.SessionScopes["dev"]; dev.Cookie.Name != "lp-dev" || dev.Cookie.IsSecure() {
		t.Errorf("dev cookie %+v", dev.Cookie)
	}
	v := cfg.Applications["vaultdb"]
	if v.Authentication != AuthOptional || len(v.Endpoint) != 4 || v.Endpoint["POST /api/logout-all"] != OpLogoutAll {
		t.Errorf("vaultdb %+v", v)
	}
	if v.CrossOriginProtection != CrossOriginSessions {
		t.Errorf("cross_origin_protection default %q", v.CrossOriginProtection)
	}
	if cfg.Applications["plain"].Authentication != AuthNone {
		t.Error("app without scope should have no authentication")
	}
	if cfg.Realms["internal"].Registration != RegistrationAdmin || v.RealmName != "internal" {
		t.Errorf("registration %q, realm name %q", cfg.Realms["internal"].Registration, v.RealmName)
	}
	if l := cfg.LoginRateLimit; l.PerIP != 20 || l.PerAccount != 10 || l.MaxLockout.D() != 15*time.Minute {
		t.Errorf("rate limit defaults %+v", l)
	}
}

func TestSessionsConfigRejects(t *testing.T) {
	routes := "routes: {a: {application: a, upstream: \"http://127.0.0.1:1\"}}\n"
	scope := "session_scopes: {s: {realm: internal}}\n"
	cases := []struct{ name, yaml, want string }{
		{"no sessions db", strings.Replace(sessionsBase, "sessions: {database: /var/lib/lp/sessions.sqlite}", "", 1) + scope + "applications: {a: {}}\n", "sessions.database: required"},
		{"sessions db = realm db", strings.Replace(sessionsBase, "lp/sessions.sqlite", "lp/internal.sqlite", 1) + scope + "applications: {a: {}}\n", "same path"},
		{"unknown realm", sessionsBase + "session_scopes: {s: {realm: nope}}\napplications: {a: {}}\n", "unknown realm"},
		{"idle > absolute", sessionsBase + "session_scopes: {s: {realm: internal, idle_timeout: 2d}}\napplications: {a: {}}\n", "idle_timeout"},
		{"too long", sessionsBase + "session_scopes: {s: {realm: internal, absolute_timeout: 500d}}\napplications: {a: {}}\n", "400d"},
		{"remember idle alone", sessionsBase + "session_scopes: {s: {realm: internal, remember_me_idle_timeout: 1d}}\napplications: {a: {}}\n", "without remember_me"},
		{"insecure __Host", sessionsBase + "session_scopes: {s: {realm: internal, cookie: {name: __Host-x, secure: false}}}\napplications: {a: {}}\n", "require secure"},
		{"bad cookie name", sessionsBase + "session_scopes: {s: {realm: internal, cookie: {name: \"a b\"}}}\napplications: {a: {}}\n", "not a valid cookie name"},
		{"duplicate cookie", sessionsBase + "session_scopes: {s: {realm: internal, cookie: {name: sid}}, t: {realm: internal, cookie: {name: SID}}}\napplications: {a: {}}\n", "also used by"},
		{"unknown scope", sessionsBase + scope + "applications: {a: {session_scope: nope}}\n", "unknown session scope"},
		{"realm mismatch", sessionsBase + scope + "applications: {a: {realm: community, session_scope: s}}\n", "differs from the realm"},
		{"required without scope", sessionsBase + "applications: {a: {authentication: required}}\n", "session_scope: required"},
		{"endpoints without scope", sessionsBase + "applications: {a: {endpoints: {login: \"POST /login\"}}}\n", "require a session_scope"},
		{"bad mode", sessionsBase + scope + "applications: {a: {session_scope: s, authentication: maybe}}\n", "none, optional or required"},
		{"GET endpoint", sessionsBase + scope + "applications: {a: {session_scope: s, endpoints: {login: \"GET /login\"}}}\n", "POST /path"},
		{"dup endpoint", sessionsBase + scope + "applications: {a: {session_scope: s, endpoints: {login: \"POST /x\", logout: \"POST /x\"}}}\n", "same endpoint"},
		{"endpoint dotdot", sessionsBase + scope + "applications: {a: {session_scope: s, endpoints: {login: \"POST /a/../x\"}}}\n", "POST /path"},
		{"public in optional", sessionsBase + scope + "applications: {a: {session_scope: s, public_paths: [/x]}}\n", "only apply to required"},
		{"absolute redirect", sessionsBase + scope + "applications: {a: {session_scope: s, authentication: required, login_redirect: \"https://evil.example/\"}}\n", "same host"},
		{"protocol-relative redirect", sessionsBase + scope + "applications: {a: {session_scope: s, authentication: required, login_redirect: \"//evil.example/\"}}\n", "same host"},
		{"bad origin", sessionsBase + scope + "applications: {a: {session_scope: s, trusted_origins: [\"https://x.example/path\"]}}\n", "must be an origin"},
		{"bad cross-origin protection", sessionsBase + scope + "applications: {a: {session_scope: s, cross_origin_protection: none}}\n", "must be \"sessions\" or \"endpoints\""},
		{"cross-origin protection without scope", sessionsBase + "applications: {a: {cross_origin_protection: endpoints}}\n", "require a session_scope"},
		{"tokens without scope", sessionsBase + "applications: {a: {access_tokens: true}}\n", "require a session_scope"},
		{"register in admin realm", sessionsBase + scope + "applications: {a: {session_scope: s, endpoints: {register: \"POST /register\"}}}\n", "does not allow registration"},
		{"capabilities without scope", sessionsBase + "application_api: {socket: /run/app.sock}\napplications: {a: {capabilities: [invitation.list]}}\n", "require a session_scope"},
		{"capabilities without api", sessionsBase + scope + "applications: {a: {session_scope: s, capabilities: [invitation.list]}}\n", "application_api.socket is not configured"},
		{"unknown capability", sessionsBase + scope + "application_api: {socket: /run/app.sock}\napplications: {a: {session_scope: s, capabilities: [user.delete]}}\n", "unknown capability"},
		{"variables capability without variables", sessionsBase + scope + "application_api: {socket: /run/app.sock}\napplications: {a: {session_scope: s, capabilities: [session.variables]}}\n", "requires session_variables.enabled"},
		{"variables without scope", sessionsBase + "applications: {a: {session_variables: {enabled: true}}}\n", "require a session_scope"},
		{"variables too large", sessionsBase + scope + "applications: {a: {session_scope: s, session_variables: {enabled: true, max_bytes: 9000}}}\n", "between 256 and 8192"},
		{"variables size while disabled", sessionsBase + scope + "applications: {a: {session_scope: s, session_variables: {max_bytes: 1024}}}\n", "without enabled"},
		{"duplicate capability", sessionsBase + scope + "application_api: {socket: /run/app.sock}\napplications: {a: {session_scope: s, capabilities: [invitation.list, invitation.list]}}\n", "listed twice"},
		{"create without register", sessionsBase + scope + "application_api: {socket: /run/app.sock}\napplications: {a: {session_scope: s, capabilities: [invitation.create]}}\n", "requires endpoints.register"},
		{"bad rate limit", sessionsBase + "login_rate_limit: {lockout: 1h, max_lockout: 1m}\napplications: {a: {}}\n", "lockout"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := Parse([]byte(c.yaml + routes))
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("error %v, want %q", err, c.want)
			}
		})
	}
}

func TestRegistrationConfig(t *testing.T) {
	cfg, err := Parse([]byte(strings.Replace(sessionsBase, "community: {database: /var/lib/lp/community.sqlite}",
		"community: {database: /var/lib/lp/community.sqlite, registration: invitation}", 1) + `
application_api: {socket: /run/loginproxy/app.sock}
session_scopes: {forum: {realm: community}}
applications:
  forum:
    session_scope: forum
    endpoints: {register: "POST /api/register", login: "POST /api/login"}
    capabilities: [invitation.create, invitation.list, invitation.revoke]
routes:
  forum: {application: forum, upstream: "http://127.0.0.1:1"}
`))
	if err != nil {
		t.Fatal(err)
	}
	f := cfg.Applications["forum"]
	if f.Endpoint["POST /api/register"] != OpRegister || !f.HasCapability(CapInvitationRevoke) || f.RealmName != "community" {
		t.Errorf("forum %+v", f)
	}
	if a := cfg.ApplicationAPI; a.SocketFileMode != 0o660 {
		t.Errorf("application API %+v", a)
	}
}

func TestSessionVariablesConfig(t *testing.T) {
	cfg, err := Parse([]byte(sessionsBase + `
application_api: {socket: /run/loginproxy/app.sock}
session_scopes: {s: {realm: internal}}
applications:
  a:
    session_scope: s
    session_variables: {enabled: true}
    capabilities: [session.status, session.variables]
  b: {session_scope: s, session_variables: {enabled: true, max_bytes: 512}}
routes:
  a: {application: a, upstream: "http://127.0.0.1:1"}
  b: {application: b, upstream: "http://127.0.0.1:1"}
`))
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.Applications["a"].SessionVariables.MaxBytes; got != DefaultSessionVariableBytes {
		t.Errorf("default max_bytes %d", got)
	}
	if got := cfg.Applications["b"].SessionVariables.MaxBytes; got != 512 {
		t.Errorf("max_bytes %d", got)
	}
}

func TestTOTPConfig(t *testing.T) {
	head := "server: {listen: \"unix:/run/lp/proxy.sock\"}\napplications: {a: {}}\nroutes: {a: {application: a, upstream: \"http://127.0.0.1:1\"}}\n"

	cfg, err := Parse([]byte(head + `
mfa: {key_file: /etc/lp/mfa.key}
realms:
  plain: {database: /x/plain.sqlite}
  internal: {database: /x/internal.sqlite, authentication: password+totp, totp: {issuer: "Example Corp", enrollment_window: 14d}}
  kiosk: {database: /x/kiosk.sqlite, authentication: totp}
`))
	if err != nil {
		t.Fatal(err)
	}
	if r := cfg.Realms["plain"]; r.Authentication != AuthPassword || r.UsesTOTP() || r.TOTP != nil {
		t.Errorf("plain realm %+v", r)
	}
	if r := cfg.Realms["internal"]; !r.UsesTOTP() || r.TOTP.Issuer != "Example Corp" || r.TOTP.EnrollmentWindow.D() != 14*24*time.Hour {
		t.Errorf("internal realm %+v %+v", r, r.TOTP)
	}
	if r := cfg.Realms["kiosk"]; r.Authentication != AuthTOTP || r.TOTP.Issuer != "kiosk" || r.TOTP.EnrollmentWindow != 0 {
		t.Errorf("kiosk realm %+v %+v", r, r.TOTP)
	}

	for _, c := range []struct{ name, yaml, want string }{
		{"no key", "realms: {r: {database: /x/r.sqlite, authentication: totp}}", "mfa.key_file: required"},
		{"relative key", "mfa: {key_file: mfa.key}\nrealms: {r: {database: /x/r.sqlite, authentication: totp}}", "absolute"},
		{"colon issuer", "mfa: {key_file: /k}\nrealms: {r: {database: /x/r.sqlite, authentication: totp, totp: {issuer: \"a:b\"}}}", "':'"},
		{"long issuer", "mfa: {key_file: /k}\nrealms: {r: {database: /x/r.sqlite, authentication: totp, totp: {issuer: " + strings.Repeat("x", 65) + "}}}", "at most 64"},
		{"spaced issuer", "mfa: {key_file: /k}\nrealms: {r: {database: /x/r.sqlite, authentication: totp, totp: {issuer: \" x\"}}}", "leading or trailing"},
		{"short window", "mfa: {key_file: /k}\nrealms: {r: {database: /x/r.sqlite, authentication: totp, totp: {enrollment_window: 5m}}}", "between 1h and 365d"},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, err := Parse([]byte(head + c.yaml + "\n"))
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("error %v, want %q", err, c.want)
			}
		})
	}
}

func TestMFAEndpointsConfig(t *testing.T) {
	base := `
server: {listen: "127.0.0.1:9000", trusted_ingress: ["127.0.0.1"]}
mfa: {key_file: /etc/lp/mfa.key}
realms:
  internal: {database: /var/lib/lp/internal.sqlite, authentication: password+totp, registration: invitation}
  plain: {database: /var/lib/lp/plain.sqlite}
sessions: {database: /var/lib/lp/sessions.sqlite}
session_scopes: {s: {realm: internal}, p: {realm: plain}}
routes: {a: {application: a, upstream: "http://127.0.0.1:1"}}
`
	cfg, err := Parse([]byte(base + `applications: {a: {session_scope: s, endpoints: {login: "POST /login", mfa_setup: "GET /mfa/setup"}}}`))
	if err != nil {
		t.Fatal(err)
	}
	a := cfg.Applications["a"]
	if a.Endpoint["GET /mfa/setup"] != OpMFASetup || a.Endpoint["POST /login"] != OpLogin {
		t.Errorf("endpoints %v", a.Endpoint)
	}
	if got := cfg.SessionScopes["s"].Cookie.PendingName(); got != "__Host-lp-s-pending" {
		t.Errorf("pending cookie %q", got)
	}
	if w := strings.Join(cfg.Warnings(), "\n"); strings.Contains(w, "mfa_setup") {
		t.Errorf("unexpected warning: %s", w)
	}

	// Registration in a TOTP realm is accepted.
	if _, err := Parse([]byte(base + `applications: {a: {session_scope: s, endpoints: {register: "POST /join", mfa_setup: "GET /mfa/setup"}}}`)); err != nil {
		t.Errorf("registration in a TOTP realm: %v", err)
	}

	cfg, err = Parse([]byte(base + `applications: {a: {session_scope: s, endpoints: {login: "POST /login"}}}`))
	if err != nil {
		t.Fatal(err)
	}
	if w := strings.Join(cfg.Warnings(), "\n"); !strings.Contains(w, "applications.a.endpoints.mfa_setup: not set") {
		t.Errorf("warnings: %s", w)
	}

	for _, c := range []struct{ name, yaml, want string }{
		{"setup as POST", `applications: {a: {session_scope: s, endpoints: {mfa_setup: "POST /mfa"}}}`, `must be "GET /path"`},
		{"setup in password realm", `applications: {a: {session_scope: p, endpoints: {mfa_setup: "GET /mfa"}}}`, `realm "plain" does not use TOTP`},
		{"setup collides", `applications: {a: {session_scope: s, endpoints: {login: "POST /x", mfa_setup: "GET /x"}}}`, ""},
		{"pending cookie collides", "session_scopes: {t: {realm: internal, cookie: {name: __Host-lp-s-pending}}}\napplications: {a: {}}", "also used by session scope"},
		{"password in code-only realm", "realms: {k: {database: /x/k.sqlite, authentication: totp}}\napplications: {a: {}}", "its accounts have no password"},
	} {
		t.Run(c.name, func(t *testing.T) {
			doc := base + c.yaml
			if strings.HasPrefix(c.yaml, "session_scopes:") {
				doc = strings.Replace(base, "session_scopes: {s: {realm: internal}, p: {realm: plain}}", "session_scopes: {s: {realm: internal}, p: {realm: plain}, t: {realm: internal, cookie: {name: __Host-lp-s-pending}}}", 1) + "applications: {a: {}}"
			}
			if strings.HasPrefix(c.yaml, "realms:") {
				doc = strings.Replace(base, "  plain: {database: /var/lib/lp/plain.sqlite}", "  plain: {database: /var/lib/lp/plain.sqlite}\n  k: {database: /x/k.sqlite, authentication: totp}", 1) +
					"session_scopes: {k: {realm: k}}\n" + `applications: {a: {session_scope: k, endpoints: {password: "POST /pw"}}}`
				doc = strings.Replace(doc, "session_scopes: {s: {realm: internal}, p: {realm: plain}}\n", "", 1)
			}
			_, err := Parse([]byte(doc))
			if c.want == "" {
				// Different methods on one path are different endpoints.
				if err != nil {
					t.Fatalf("unexpected error %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("error %v, want %q", err, c.want)
			}
		})
	}
}

func TestKeyLoginConfig(t *testing.T) {
	base := `
server: {listen: "127.0.0.1:9000", trusted_ingress: ["127.0.0.1"]}
realms: {internal: {database: /var/lib/lp/internal.sqlite}}
sessions: {database: /var/lib/lp/sessions.sqlite}
routes: {a: {application: a, upstream: "http://127.0.0.1:1"}}
`
	cfg, err := Parse([]byte(base + `session_scopes: {s: {realm: internal}}
applications: {a: {session_scope: s, access_tokens: true, endpoints: {key_login: "POST /.auth/key"}}}`))
	if err != nil {
		t.Fatal(err)
	}
	a := cfg.Applications["a"]
	if a.Endpoint["POST /.auth/key"] != OpKeyLogin || a.Endpoint["GET /.auth/key"] != OpKeyLogin {
		t.Errorf("endpoints %v", a.Endpoint)
	}
	if got := cfg.SessionScopes["s"].KeyTokenLifetime; got != DefaultKeyTokenLifetime {
		t.Errorf("default lifetime %v", got)
	}

	for _, c := range []struct{ name, yaml, want string }{
		{"without access tokens", `session_scopes: {s: {realm: internal}}
applications: {a: {session_scope: s, endpoints: {key_login: "POST /k"}}}`, "requires access_tokens: true"},
		{"as GET", `session_scopes: {s: {realm: internal}}
applications: {a: {session_scope: s, access_tokens: true, endpoints: {key_login: "GET /k"}}}`, `must be "POST /path"`},
		{"challenge path taken", `session_scopes: {s: {realm: internal}}
applications: {a: {session_scope: s, access_tokens: true, endpoints: {key_login: "POST /k", mfa_setup: "GET /k"}}}`, "same path as"},
		{"lifetime too long", `session_scopes: {s: {realm: internal, key_token_lifetime: 31d}}
applications: {a: {session_scope: s}}`, "key_token_lifetime"},
		{"lifetime too short", `session_scopes: {s: {realm: internal, key_token_lifetime: 30s}}
applications: {a: {session_scope: s}}`, "key_token_lifetime"},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, err := Parse([]byte(base + c.yaml))
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("error %v, want %q", err, c.want)
			}
		})
	}
}

func TestPasskeyConfig(t *testing.T) {
	base := `
server: {listen: "127.0.0.1:9000", trusted_ingress: ["127.0.0.1"]}
mfa: {key_file: /etc/lp/mfa.key}
sessions: {database: /var/lib/lp/sessions.sqlite}
routes: {a: {application: a, upstream: "http://127.0.0.1:1"}}
`
	good := base + `realms: {internal: {database: /x/i.sqlite, authentication: password+totp, totp: {issuer: Example}, passkeys: {enabled: true}}}
session_scopes: {s: {realm: internal, passkeys: {rp_id: example.org, origins: ["https://app.example.org"]}}}
applications: {a: {session_scope: s, endpoints: {login: "POST /login", passkey: "POST /.auth/passkey"}}}`
	cfg, err := Parse([]byte(good))
	if err != nil {
		t.Fatal(err)
	}
	pk := cfg.SessionScopes["s"].Passkeys
	if pk.RPName != "Example" || len(pk.Origins) != 1 {
		t.Errorf("passkeys %+v", pk)
	}
	a := cfg.Applications["a"]
	if a.Endpoint["POST /.auth/passkey"] != OpPasskey || a.Endpoint["GET /.auth/passkey"] != OpPasskey {
		t.Errorf("endpoints %v", a.Endpoint)
	}
	// Default origin; localhost over http for development.
	cfg, err = Parse([]byte(base + `realms: {r: {database: /x/r.sqlite, passkeys: {enabled: true, passwordless: true}}}
session_scopes: {s: {realm: r, passkeys: {rp_id: localhost, origins: ["http://localhost:8080"]}}, t: {realm: r, passkeys: {rp_id: example.org}}}
applications: {a: {session_scope: s}}`))
	if err != nil {
		t.Fatal(err)
	}
	if o := cfg.SessionScopes["t"].Passkeys.Origins; len(o) != 1 || o[0] != "https://example.org" || cfg.SessionScopes["t"].Passkeys.RPName != "r" {
		t.Errorf("defaults %+v", cfg.SessionScopes["t"].Passkeys)
	}

	for _, c := range []struct{ name, yaml, want string }{
		{"password realm without passwordless", `realms: {r: {database: /x/r.sqlite, passkeys: {enabled: true}}}
session_scopes: {s: {realm: r, passkeys: {rp_id: example.org}}}
applications: {a: {session_scope: s}}`, "set passwordless: true"},
		{"passwordless without enabled", `realms: {r: {database: /x/r.sqlite, passkeys: {passwordless: true}}}
session_scopes: {s: {realm: r}}
applications: {a: {session_scope: s}}`, "requires enabled: true"},
		{"missing rp", `realms: {r: {database: /x/r.sqlite, passkeys: {enabled: true, passwordless: true}}}
session_scopes: {s: {realm: r}}
applications: {a: {session_scope: s}}`, "rp_id: required"},
		{"rp without passkeys", `realms: {r: {database: /x/r.sqlite}}
session_scopes: {s: {realm: r, passkeys: {rp_id: example.org}}}
applications: {a: {session_scope: s}}`, "does not enable passkeys"},
		{"origin outside rp", `realms: {r: {database: /x/r.sqlite, passkeys: {enabled: true, passwordless: true}}}
session_scopes: {s: {realm: r, passkeys: {rp_id: example.org, origins: ["https://example.com"]}}}
applications: {a: {session_scope: s}}`, "not example.org or a subdomain"},
		{"lookalike suffix", `realms: {r: {database: /x/r.sqlite, passkeys: {enabled: true, passwordless: true}}}
session_scopes: {s: {realm: r, passkeys: {rp_id: example.org, origins: ["https://evilexample.org"]}}}
applications: {a: {session_scope: s}}`, "not example.org or a subdomain"},
		{"plain http", `realms: {r: {database: /x/r.sqlite, passkeys: {enabled: true, passwordless: true}}}
session_scopes: {s: {realm: r, passkeys: {rp_id: example.org, origins: ["http://app.example.org"]}}}
applications: {a: {session_scope: s}}`, "must use https"},
		{"origin with path", `realms: {r: {database: /x/r.sqlite, passkeys: {enabled: true, passwordless: true}}}
session_scopes: {s: {realm: r, passkeys: {rp_id: example.org, origins: ["https://example.org/app"]}}}
applications: {a: {session_scope: s}}`, "must be an origin"},
		{"bad rp id", `realms: {r: {database: /x/r.sqlite, passkeys: {enabled: true, passwordless: true}}}
session_scopes: {s: {realm: r, passkeys: {rp_id: "https://example.org"}}}
applications: {a: {session_scope: s}}`, "lower-case domain"},
		{"endpoint without passkeys", `realms: {r: {database: /x/r.sqlite}}
session_scopes: {s: {realm: r}}
applications: {a: {session_scope: s, endpoints: {passkey: "POST /pk"}}}`, "does not enable passkeys"},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, err := Parse([]byte(base + c.yaml))
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("error %v, want %q", err, c.want)
			}
		})
	}
}
