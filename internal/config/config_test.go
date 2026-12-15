package config

import (
	"log/slog"
	"strings"
	"testing"
	"time"

	"loginproxy/internal/password"
)

const validYAML = `
server:
  listen: "127.0.0.1:9000"
  trusted_ingress: ["127.0.0.1", "::1", "10.1.0.0/16"]

applications:
  vaultdb: {}
  sideboard:

routes:
  vaultdb-api:
    application: vaultdb
    upstream: "http://127.0.0.1:8081"
  vaultdb-media:
    application: vaultdb
    upstream: "http://127.0.0.1:8082/media/"
    response_header_timeout: 30s
  sideboard:
    application: sideboard
    upstream: "unix:/run/sideboard/http.sock"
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
	if cfg.Applications["sideboard"] == nil {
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
	sb := cfg.Routes["sideboard"].Target
	if sb.Network != "unix" || sb.SocketPath != "/run/sideboard/http.sock" {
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
		{"unknown top-level key", base("", "") + "session_scopes: {}\n", "field session_scopes not found"},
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
		{"unknown realm key", "realms: {r: {database: /x/r.sqlite, registration: {mode: open}}}", "field registration not found"},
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
