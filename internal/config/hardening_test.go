package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestOperationsSettings(t *testing.T) {
	cfg, err := Parse([]byte(`
server: {listen: "127.0.0.1:9000", trusted_ingress: ["127.0.0.1"]}
audit: {file: /var/log/loginproxy/audit.log, client_address: truncated}
metrics: {listen: "unix:/run/loginproxy/metrics.sock"}
realms: {team: {database: /var/lib/loginproxy/realms/team.sqlite}}
sessions: {database: /var/lib/loginproxy/sessions.sqlite}
session_scopes: {web: {realm: team}}
applications: {app: {session_scope: web}}
routes: {app: {application: app, upstream: "http://127.0.0.1:8081"}}
`))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Audit.ClientAddress != "truncated" || cfg.Metrics.ListenNetwork != "unix" || cfg.Metrics.SocketFileMode != 0o660 {
		t.Errorf("audit %+v metrics %+v", cfg.Audit, cfg.Metrics)
	}
	if cfg.Backups.Directory != "/var/lib/loginproxy/backups" {
		t.Errorf("default backup directory %q", cfg.Backups.Directory)
	}
	if w := cfg.Warnings(); len(w) != 0 {
		t.Errorf("warnings for a sound configuration: %v", w)
	}

	for _, tc := range []struct{ name, yaml, want string }{
		{"relative audit file", "audit: {file: audit.log}", "audit.file"},
		{"client policy", "audit: {client_address: hashed}", "audit.client_address"},
		{"metrics without host", `metrics: {listen: ":9100"}`, "metrics.listen"},
		{"metrics socket mode", `metrics: {listen: "unix:/run/m.sock", socket_mode: "0666"}`, "metrics.socket_mode"},
		{"metrics socket mode on tcp", `metrics: {listen: "127.0.0.1:9100", socket_mode: "0660"}`, "metrics.socket_mode"},
		{"relative backups", "backups: {directory: backups}", "backups.directory"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse([]byte(validYAML + tc.yaml))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("got %v, want a problem with %s", err, tc.want)
			}
		})
	}
}

func TestWarnings(t *testing.T) {
	cfg, err := Parse([]byte(`
server: {listen: "127.0.0.1:9000", trusted_ingress: ["127.0.0.1", "10.0.0.0/8"]}
metrics: {listen: "0.0.0.0:9100"}
realms:
  team: {database: /tmp/t.sqlite, registration: invitation}
  club: {database: /tmp/c.sqlite, registration: invitation}
sessions: {database: /tmp/s.sqlite}
session_scopes:
  web: {realm: team, cookie: {secure: false}}
  unused: {realm: team}
  club: {realm: club}
applications:
  app: {session_scope: web, cross_origin_protection: endpoints}
  join: {session_scope: club, endpoints: {register: "POST /join"}}
routes:
  app: {application: app, upstream: "http://10.1.2.3:8081"}
  local: {application: app, upstream: "http://localhost:8081"}
`))
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Join(cfg.Warnings(), "\n")
	for _, want := range []string{
		"session_scopes.web.cookie.secure",
		"applications.app.cross_origin_protection",
		"session_scopes.unused: no application",
		"realms.team.registration",
		"routes.app.upstream: identity headers travel unencrypted to 10.1.2.3:8081",
		"server.trusted_ingress: 10.0.0.0/8",
		"metrics.listen",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing warning %q in:\n%s", want, got)
		}
	}
	if strings.Contains(got, "realms.club") {
		t.Errorf("warned about a realm with a register endpoint:\n%s", got)
	}
	if strings.Contains(got, "routes.local") {
		t.Errorf("warned about a loopback upstream:\n%s", got)
	}
}

func TestCheckFiles(t *testing.T) {
	dir := t.TempDir()
	os.Chmod(dir, 0o755)
	state := filepath.Join(dir, "state")
	os.Mkdir(state, 0o700)
	cfgPath := filepath.Join(dir, "loginproxy.yaml")
	doc := fmt.Sprintf(`
server: {listen: "unix:%[1]s/run/proxy.sock"}
realms: {team: {database: %[1]s/state/team.sqlite}}
sessions: {database: %[1]s/state/sessions.sqlite}
session_scopes: {web: {realm: team}}
applications: {app: {session_scope: web}}
routes: {app: {application: app, upstream: "http://127.0.0.1:8081"}}
`, dir)
	os.WriteFile(cfgPath, []byte(doc), 0o640)
	cfg, err := Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	errs, warns := cfg.CheckFiles(cfgPath)
	if len(errs) != 0 {
		t.Errorf("errors for sound permissions: %v", errs)
	}
	// The test runs as the file's owner, which is worth a warning.
	if len(warns) != 1 || !strings.Contains(warns[0], "owned by the service's own user") {
		t.Errorf("warnings: %v", warns)
	}

	os.WriteFile(filepath.Join(state, "team.sqlite"), nil, 0o644)
	os.Chmod(cfgPath, 0o660)
	_, warns = cfg.CheckFiles(cfgPath)
	if w := strings.Join(warns, "\n"); !strings.Contains(w, "writable by its group") || !strings.Contains(w, "team.sqlite: the realm database is accessible") {
		t.Errorf("warnings: %v", warns)
	}

	os.Chmod(cfgPath, 0o646)
	os.Chmod(state, 0o777)
	errs, _ = cfg.CheckFiles(cfgPath)
	if e := strings.Join(errs, "\n"); !strings.Contains(e, "writable by every user (mode 0646)") ||
		!strings.Contains(e, state+": the database directory itself is writable by every user") {
		t.Errorf("errors: %v", errs)
	}

	// A sticky world-writable ancestor, like /tmp, is fine.
	os.Chmod(state, 0o700)
	os.Chmod(cfgPath, 0o640)
	os.Chmod(dir, os.ModeSticky|0o777)
	if errs, _ = cfg.CheckFiles(cfgPath); len(errs) != 0 {
		t.Errorf("sticky directory refused: %v", errs)
	}
	os.Chmod(dir, 0o777)
	if errs, _ = cfg.CheckFiles(cfgPath); len(errs) == 0 || !strings.Contains(errs[0], "configuration directory itself") {
		t.Errorf("world-writable parent accepted: %v", errs)
	}
	os.Chmod(dir, 0o755)
}

func TestCheckMFAKeyFile(t *testing.T) {
	dir := t.TempDir()
	os.Chmod(dir, 0o700)
	key := filepath.Join(dir, "mfa.key")
	os.WriteFile(key, []byte("k"), 0o600)
	cfg := &Config{MFA: MFA{KeyFile: key}}
	cfgPath := filepath.Join(dir, "missing.yaml")
	if errs, warns := cfg.CheckFiles(cfgPath); len(errs) != 0 || len(warns) != 0 {
		t.Errorf("sound key file: %v %v", errs, warns)
	}
	os.Chmod(key, 0o640)
	if _, warns := cfg.CheckFiles(cfgPath); !strings.Contains(strings.Join(warns, "\n"), "MFA key is accessible to its group") {
		t.Errorf("warnings: %v", warns)
	}
	os.Chmod(key, 0o604)
	if errs, _ := cfg.CheckFiles(cfgPath); !strings.Contains(strings.Join(errs, "\n"), "MFA key is readable by every user") {
		t.Errorf("errors: %v", errs)
	}
}
