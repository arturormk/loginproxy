package config

import (
	"strings"
	"testing"
	"time"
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
		{"unknown top-level key", base("", "") + "realms: {}\n", "field realms not found"},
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
