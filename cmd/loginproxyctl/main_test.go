package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/arturormk/loginproxy/internal/admin"
	"github.com/arturormk/loginproxy/internal/config"
	"github.com/arturormk/loginproxy/internal/mfakey"
	"github.com/arturormk/loginproxy/internal/password"
	"github.com/arturormk/loginproxy/internal/realm"
	"github.com/arturormk/loginproxy/internal/session"
	"github.com/arturormk/loginproxy/internal/unixsock"
)

type harness struct {
	t        *testing.T
	dir      string
	socket   string
	realm    *realm.Realm
	sessions *session.Manager
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	dir := t.TempDir()
	hasher, _ := password.NewHasher(password.Params{Memory: 64, Iterations: 1, Parallelism: 1}, 2)
	st, _, err := realm.OpenStore(context.Background(), "internal", filepath.Join(dir, "internal.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	key, err := mfakey.Parse(mfakey.Generate())
	if err != nil {
		t.Fatal(err)
	}
	rl := realm.New("internal", st, realm.Options{
		Usernames: realm.DefaultUsernamePolicy,
		Passwords: password.Policy{MinLength: 8, MaxLength: 64},
		Hasher:    hasher,
		MFA:       &realm.MFAOptions{Key: key, Issuer: "Example"},
		Passkeys:  realm.PasskeyOptions{Enabled: true},
	})
	mgr := realm.NewManager(rl)
	t.Cleanup(func() { mgr.Close() })
	socket := filepath.Join(dir, "admin.sock")
	ln, err := unixsock.Listen(socket, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	sm, _, err := session.Open(context.Background(), filepath.Join(dir, "sessions.sqlite"), map[string]session.Policy{
		"web": {Realm: "internal", Idle: time.Hour, Absolute: 24 * time.Hour, TokenApps: []string{"api"}},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sm.Close() })
	apps := map[string]*config.Application{
		"web": {RealmName: "internal", SessionScope: "web", Authentication: config.AuthOptional,
			Endpoints: config.Endpoints{Register: "POST /register"}, Capabilities: []string{config.CapInvitationCreate}},
	}
	srv := &http.Server{Handler: admin.NewServer(mgr, sm, nil).SetApplications(apps).
		SetBackupDirectory(filepath.Join(dir, "backups"))}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	return &harness{t: t, dir: dir, socket: socket, realm: rl, sessions: sm}
}

type result struct {
	code           int
	stdout, stderr string
}

// call runs loginproxyctl with the given arguments. secrets are returned in
// order by the fake terminal; stdin, if not nil, replaces it.
func (h *harness) call(stdin string, terminal bool, secrets []string, args ...string) result {
	var out, errb bytes.Buffer
	e := &env{
		stdin:  strings.NewReader(stdin),
		stdout: &out,
		stderr: &errb,
		getenv: func(k string) string {
			if k == "LOGINPROXY_ADMIN_SOCKET" {
				return h.socket
			}
			return ""
		},
		terminal: func() bool { return terminal },
		readSecret: func(string) (string, error) {
			if len(secrets) == 0 {
				h.t.Fatal("unexpected password prompt")
			}
			s := secrets[0]
			secrets = secrets[1:]
			return s, nil
		},
	}
	code := run(context.Background(), args, e)
	return result{code, out.String(), errb.String()}
}

func TestUserCommands(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()

	r := h.call("", true, []string{"interactive-pw", "interactive-pw"}, "user", "create", "--realm", "internal", "arturo")
	if r.code != 0 || !strings.Contains(r.stdout, "created user arturo") {
		t.Fatalf("create: %+v", r)
	}
	if _, err := h.realm.Authenticate(ctx, "arturo", "interactive-pw"); err != nil {
		t.Errorf("interactive password not set: %v", err)
	}

	// Flags after positional arguments; password from stdin.
	r = h.call("stdin-password\n", false, nil, "user", "create", "bot", "--realm", "internal", "--password-stdin")
	if r.code != 0 {
		t.Fatalf("create from stdin: %+v", r)
	}
	if _, err := h.realm.Authenticate(ctx, "bot", "stdin-password"); err != nil {
		t.Errorf("stdin password not set: %v", err)
	}

	r = h.call("", false, nil, "user", "create", "--realm", "internal", "--no-password", "svc")
	if r.code != 0 {
		t.Fatalf("create without password: %+v", r)
	}

	r = h.call("", false, nil, "user", "list", "--realm", "internal")
	if r.code != 0 || !strings.Contains(r.stdout, "3 users in realm internal") || !strings.Contains(r.stdout, "none") {
		t.Errorf("list: %+v", r)
	}

	r = h.call("", false, nil, "user", "show", "--realm", "internal", "--json", "ARTURO")
	var u realm.User
	if r.code != 0 || json.Unmarshal([]byte(r.stdout), &u) != nil || u.Username != "arturo" {
		t.Fatalf("show --json: %+v", r)
	}

	r = h.call("", false, nil, "user", "rename", "--realm", "internal", "--id", u.ID, "arturo2")
	if r.code != 0 || !strings.Contains(r.stdout, "renamed arturo to arturo2") {
		t.Errorf("rename by id: %+v", r)
	}
	r = h.call("", false, nil, "user", "disable", "--realm", "internal", "arturo2")
	if r.code != 0 || !strings.Contains(r.stdout, "is now disabled") {
		t.Errorf("disable: %+v", r)
	}
	r = h.call("", false, nil, "user", "enable", "--realm", "internal", "arturo2")
	if r.code != 0 || !strings.Contains(r.stdout, "is now active") {
		t.Errorf("enable: %+v", r)
	}
	r = h.call("new-password-1\n", false, nil, "user", "passwd", "--realm", "internal", "arturo2", "--password-stdin")
	if r.code != 0 {
		t.Errorf("passwd: %+v", r)
	}
	if _, err := h.realm.Authenticate(ctx, "arturo2", "new-password-1"); err != nil {
		t.Errorf("new password: %v", err)
	}

	r = h.call("", false, nil, "realm", "list")
	if r.code != 0 || !strings.Contains(r.stdout, "internal  3      3") {
		t.Errorf("realm list: %+v", r)
	}
	r = h.call("", false, nil, "status", "--json")
	if r.code != 0 || !strings.Contains(r.stdout, `"internal"`) {
		t.Errorf("status: %+v", r)
	}

	// Deletion requires confirmation.
	r = h.call("", false, nil, "user", "delete", "--realm", "internal", "svc")
	if r.code != 1 || !strings.Contains(r.stderr, "--yes") {
		t.Errorf("delete without confirmation: %+v", r)
	}
	r = h.call("wrong\n", true, nil, "user", "delete", "--realm", "internal", "svc")
	if r.code != 1 || !strings.Contains(r.stderr, "not confirmed") {
		t.Errorf("delete with wrong confirmation: %+v", r)
	}
	r = h.call("svc\n", true, nil, "user", "delete", "--realm", "internal", "svc")
	if r.code != 0 || !strings.Contains(r.stdout, "deleted svc") {
		t.Errorf("delete confirmed: %+v", r)
	}
	r = h.call("", false, nil, "user", "delete", "--realm", "internal", "bot", "--yes")
	if r.code != 0 {
		t.Errorf("delete --yes: %+v", r)
	}
}

func TestUserCommandErrors(t *testing.T) {
	h := newHarness(t)
	cases := []struct {
		name     string
		stdin    string
		terminal bool
		secrets  []string
		args     []string
		code     int
		stderr   string
	}{
		{"no realm", "", false, nil, []string{"user", "list"}, 1, "--realm is required"},
		{"unknown realm", "", false, nil, []string{"user", "list", "--realm", "x"}, 1, "no such realm"},
		{"missing user", "", false, nil, []string{"user", "show", "--realm", "internal", "ghost"}, 1, "no such user"},
		{"no target", "", false, nil, []string{"user", "show", "--realm", "internal"}, 2, "usage"},
		{"not a terminal", "", false, nil, []string{"user", "create", "--realm", "internal", "abc"}, 1, "--password-stdin"},
		{"mismatch", "", true, []string{"one-password", "two-password"}, []string{"user", "create", "--realm", "internal", "abc"}, 1, "do not match"},
		{"weak", "short\n", false, nil, []string{"user", "create", "--realm", "internal", "abc", "--password-stdin"}, 1, "at least 8"},
		{"two lines", "a-password\nanother\n", false, nil, []string{"user", "create", "--realm", "internal", "abc", "--password-stdin"}, 1, "exactly one"},
		{"conflicting flags", "", false, nil, []string{"user", "create", "--realm", "internal", "abc", "--no-password", "--password-stdin"}, 2, "usage"},
		{"password as flag", "", false, nil, []string{"user", "create", "--realm", "internal", "abc", "--password", "x"}, 1, "flag provided but not defined"},
		{"bad username", "", false, nil, []string{"user", "create", "--realm", "internal", "a b", "--no-password"}, 1, "may contain only"},
		{"unknown command", "", false, nil, []string{"frobnicate"}, 2, "usage"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := h.call(c.stdin, c.terminal, c.secrets, c.args...)
			if r.code != c.code || !strings.Contains(r.stderr, c.stderr) {
				t.Errorf("got %d %q, want %d containing %q", r.code, r.stderr, c.code, c.stderr)
			}
		})
	}
}

func TestServerUnreachable(t *testing.T) {
	var out, errb bytes.Buffer
	e := &env{stdin: strings.NewReader(""), stdout: &out, stderr: &errb,
		getenv: func(string) string { return "" }, terminal: func() bool { return false }}
	code := run(context.Background(), []string{"status", "--socket", filepath.Join(t.TempDir(), "none.sock")}, e)
	if code != 1 || !strings.Contains(errb.String(), "cannot reach") {
		t.Errorf("%d %q", code, errb.String())
	}
}

func TestConfigCheck(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "good.yaml")
	os.WriteFile(good, []byte(`
server: {listen: "127.0.0.1:9000", trusted_ingress: ["127.0.0.1"]}
administration: {socket: /run/loginproxy/admin.sock}
realms: {internal: {database: /var/lib/loginproxy/realms/internal.sqlite}}
applications: {a: {}}
routes: {a: {application: a, upstream: "http://127.0.0.1:8081"}}
`), 0o600)
	bad := filepath.Join(dir, "bad.yaml")
	os.WriteFile(bad, []byte("server: {listen: \"127.0.0.1:9000\"}\napplications: {a: {}}\nroutes: {}\n"), 0o600)

	var out, errb bytes.Buffer
	e := &env{stdout: &out, stderr: &errb}
	if code := run(context.Background(), []string{"config", "check", "--config", good}, e); code != 0 {
		t.Fatalf("good config: %d %s", code, errb.String())
	}
	if !strings.Contains(out.String(), "realm internal") {
		t.Errorf("output %q", out.String())
	}
	out.Reset()
	if code := run(context.Background(), []string{"config", "check", "--json", "--config", bad}, e); code != 1 {
		t.Errorf("bad config exit %d", code)
	}
	var res struct {
		Valid    bool     `json:"valid"`
		Problems []string `json:"problems"`
	}
	if err := json.Unmarshal(out.Bytes(), &res); err != nil || res.Valid || len(res.Problems) != 2 {
		t.Errorf("json output %q", out.String())
	}
}

func TestSessionCommands(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	pw := "example-password"
	u, _ := h.realm.CreateUser(ctx, "arturo", &pw)
	s1, _, _ := h.sessions.Create(ctx, "web", u.ID, false)
	h.sessions.Create(ctx, "web", u.ID, true)

	r := h.call("", false, nil, "session", "list", "--realm", "internal", "arturo")
	if r.code != 0 || !strings.Contains(r.stdout, s1.ID) || !strings.Contains(r.stdout, "2 sessions") {
		t.Fatalf("list: %+v", r)
	}
	if r := h.call("", false, nil, "user", "show", "--realm", "internal", "arturo"); !strings.Contains(r.stdout, "2 active") {
		t.Errorf("user show: %s", r.stdout)
	}
	if r := h.call("", false, nil, "session", "list", "arturo"); r.code == 0 {
		t.Error("account selector without --realm accepted")
	}
	if r := h.call("", false, nil, "session", "show", s1.ID); r.code != 0 || !strings.Contains(r.stdout, "active") {
		t.Errorf("show: %+v", r)
	}
	if r := h.call("", false, nil, "session", "revoke", s1.ID); r.code != 0 {
		t.Errorf("revoke: %+v", r)
	}
	if r := h.call("", false, nil, "session", "show", s1.ID); !strings.Contains(r.stdout, "revoked (admin)") {
		t.Errorf("after revoke: %s", r.stdout)
	}
	if r := h.call("", false, nil, "session", "revoke", "00000000-0000-4000-8000-000000000000"); r.code != 1 || !strings.Contains(r.stderr, "no such session") {
		t.Errorf("unknown: %+v", r)
	}
	r = h.call("", false, nil, "session", "revoke-all", "--realm", "internal", "--id", u.ID, "--json")
	var out struct{ Revoked int }
	if r.code != 0 || json.Unmarshal([]byte(r.stdout), &out) != nil || out.Revoked != 1 {
		t.Errorf("revoke-all: %+v", r)
	}
	if r := h.call("", false, nil, "session", "list", "--all", "--json"); !strings.Contains(r.stdout, `"revoke_reason": "admin"`) {
		t.Errorf("list --all: %s", r.stdout)
	}
}

func TestServiceAccountAndTokenCommands(t *testing.T) {
	h := newHarness(t)
	r := h.call("", false, nil, "user", "create", "--realm", "internal", "--service", "backup-agent")
	if r.code != 0 || !strings.Contains(r.stdout, "created service account backup-agent") {
		t.Fatalf("create service: %+v", r)
	}
	if r := h.call("", false, nil, "user", "create", "--realm", "internal", "--service", "--no-password", "x"); r.code != 2 {
		t.Errorf("--service with --no-password: %+v", r)
	}
	if r := h.call("pw-pw-pw-pw\n", false, nil, "user", "passwd", "--realm", "internal", "--password-stdin", "backup-agent"); r.code != 1 || !strings.Contains(r.stderr, "service accounts have no password") {
		t.Errorf("passwd on service: %+v", r)
	}

	r = h.call("", false, nil, "token", "create", "--realm", "internal", "--scope", "web", "--name", "nightly", "--expires", "30d", "--app", "api", "backup-agent")
	secret := strings.TrimSpace(r.stdout)
	if r.code != 0 || !strings.HasPrefix(secret, "lpt1_") || strings.Count(r.stdout, "\n") != 1 || !strings.Contains(r.stderr, "cannot be shown again") {
		t.Fatalf("token create: %+v", r)
	}
	if _, err := h.sessions.ValidateToken(context.Background(), secret); err != nil {
		t.Errorf("issued secret does not validate: %v", err)
	}
	if r := h.call("", false, nil, "token", "create", "--realm", "internal", "--scope", "web", "--expires", "soon", "backup-agent"); r.code != 1 || !strings.Contains(r.stderr, "expires_in") {
		t.Errorf("bad expiry: %+v", r)
	}
	if r := h.call("", false, nil, "token", "create", "--realm", "internal", "backup-agent"); r.code != 1 || !strings.Contains(r.stderr, "--scope is required") {
		t.Errorf("missing scope: %+v", r)
	}

	r = h.call("", false, nil, "token", "list", "--realm", "internal", "backup-agent")
	if r.code != 0 || !strings.Contains(r.stdout, "nightly") || !strings.Contains(r.stdout, "1 access tokens") || strings.Contains(r.stdout, secret[5:]) {
		t.Fatalf("token list: %+v", r)
	}
	id := strings.Fields(strings.Split(r.stdout, "\n")[1])[0]
	if r := h.call("", false, nil, "token", "show", id); r.code != 0 || !strings.Contains(r.stdout, "applications:  api") {
		t.Errorf("token show: %+v", r)
	}
	if r := h.call("", false, nil, "user", "list", "--realm", "internal"); !strings.Contains(r.stdout, "service") {
		t.Errorf("user list: %s", r.stdout)
	}
	if r := h.call("", false, nil, "token", "revoke", id); r.code != 0 {
		t.Errorf("revoke: %+v", r)
	}
	if r := h.call("", false, nil, "token", "show", id, "--json"); !strings.Contains(r.stdout, `"revoke_reason": "admin"`) {
		t.Errorf("after revoke: %s", r.stdout)
	}
	h.call("", false, nil, "token", "create", "--realm", "internal", "--scope", "web", "--expires", "never", "backup-agent")
	r = h.call("", false, nil, "token", "revoke-all", "--realm", "internal", "backup-agent")
	if r.code != 0 || !strings.Contains(r.stdout, "revoked 1 access tokens") {
		t.Errorf("revoke-all: %+v", r)
	}
}

func TestInvitationAndAppKeyCommands(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()

	r := h.call("", false, nil, "invitation", "create", "--realm", "internal", "--app", "web", "--uses", "2", "--expires", "3d", "--name", "pilot")
	if r.code != 0 {
		t.Fatalf("create: %+v", r)
	}
	token := strings.TrimSpace(r.stdout)
	if !strings.HasPrefix(token, realm.InvitationPrefix) || strings.Count(r.stdout, "\n") != 1 || !strings.Contains(r.stderr, "cannot be shown again") {
		t.Errorf("stdout should hold only the token: %+v", r)
	}
	u, inv, err := h.realm.Register(ctx, realm.Registration{Username: "invitee", Password: "invitee-password", Invitation: token, Application: "web"})
	if err != nil {
		t.Fatal(err)
	}

	r = h.call("", false, nil, "invitation", "list", "--realm", "internal")
	if r.code != 0 || !strings.Contains(r.stdout, inv.ID) || !strings.Contains(r.stdout, "1/2") || !strings.Contains(r.stdout, "administrator") {
		t.Errorf("list: %+v", r)
	}
	r = h.call("", false, nil, "invitation", "show", "--realm", "internal", inv.ID)
	if r.code != 0 || !strings.Contains(r.stdout, u.ID) || !strings.Contains(r.stdout, "pilot") {
		t.Errorf("show: %+v", r)
	}
	r = h.call("", false, nil, "invitation", "revoke", "--realm", "internal", inv.ID, "--json")
	var revoked realm.Invitation
	if r.code != 0 || json.Unmarshal([]byte(r.stdout), &revoked) != nil || revoked.State != realm.InvitationRevoked {
		t.Errorf("revoke: %+v", r)
	}
	if r = h.call("", false, nil, "invitation", "list", "--realm", "internal"); !strings.Contains(r.stdout, "0 invitations") {
		t.Errorf("revoked invitation listed: %s", r.stdout)
	}
	if r = h.call("", false, nil, "invitation", "create", "--realm", "internal", "--app", "nope"); r.code != 1 || !strings.Contains(r.stderr, "no registration endpoint") {
		t.Errorf("unknown app: %+v", r)
	}
	if r = h.call("", false, nil, "invitation", "list"); r.code != 1 || !strings.Contains(r.stderr, "--realm") {
		t.Errorf("missing realm: %+v", r)
	}

	r = h.call("", false, nil, "app", "list")
	if r.code != 0 || !strings.Contains(r.stdout, "invitation.create") {
		t.Errorf("app list: %+v", r)
	}
	r = h.call("", false, nil, "app", "key", "create", "web", "--name", "prod")
	key := strings.TrimSpace(r.stdout)
	if r.code != 0 || !strings.HasPrefix(key, "lpk1_") {
		t.Fatalf("key create: %+v", r)
	}
	k, err := h.sessions.ValidateAppKey(ctx, key)
	if err != nil || k.Application != "web" || k.Name != "prod" {
		t.Fatalf("issued key %+v, %v", k, err)
	}
	if r = h.call("", false, nil, "app", "key", "list", "web"); !strings.Contains(r.stdout, k.ID) || !strings.Contains(r.stdout, "1 application keys") {
		t.Errorf("key list: %+v", r)
	}
	if r = h.call("", false, nil, "app", "key", "revoke", k.ID); r.code != 0 {
		t.Errorf("key revoke: %+v", r)
	}
	if _, err := h.sessions.ValidateAppKey(ctx, key); err == nil {
		t.Error("revoked key still valid")
	}
	if r = h.call("", false, nil, "app", "key"); r.code != 2 {
		t.Errorf("usage: %+v", r)
	}
}

func TestBackupCommands(t *testing.T) {
	h := newHarness(t)
	if r := h.call("pw-123456\n", false, nil, "user", "create", "--realm", "internal", "--password-stdin", "alice"); r.code != 0 {
		t.Fatalf("create user: %+v", r)
	}
	var paths []string
	for i := 0; i < 3; i++ {
		r := h.call("", false, nil, "backup", "create", "--keep", "2")
		if r.code != 0 {
			t.Fatalf("backup create: %+v", r)
		}
		paths = append(paths, strings.TrimSpace(r.stdout))
		time.Sleep(2 * time.Millisecond) // distinct names
	}
	if !strings.HasPrefix(paths[0], filepath.Join(h.dir, "backups")+"/") {
		t.Errorf("path %q", paths[0])
	}
	r := h.call("", false, nil, "backup", "list", "--json")
	var list admin.BackupList
	if r.code != 0 || json.Unmarshal([]byte(r.stdout), &list) != nil || len(list.Backups) != 2 || list.Backups[0].Path != paths[2] {
		t.Fatalf("list: %+v %+v", r, list)
	}
	r = h.call("", false, nil, "backup", "verify", paths[2])
	if r.code != 0 || !strings.Contains(r.stdout, fmt.Sprintf("realms/internal.sqlite  realm     %[1]d/%[1]d     ok", len(realm.Spec().Migrations))) {
		t.Errorf("verify: %+v", r)
	}
	os.WriteFile(filepath.Join(paths[2], "sessions.sqlite"), []byte("not a database"), 0o600)
	r = h.call("", false, nil, "backup", "verify", paths[2])
	if r.code != 1 || !strings.Contains(r.stdout, "checksum") {
		t.Errorf("verify damaged: %+v", r)
	}
	if r := h.call("", false, nil, "backup", "verify", paths[0]); r.code != 1 {
		t.Errorf("verify pruned backup: %+v", r)
	}
}

func TestMFAKeygen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mfa.key")
	var out, errb bytes.Buffer
	e := &env{stdout: &out, stderr: &errb}
	if code := run(context.Background(), []string{"mfa", "keygen", path}, e); code != 0 {
		t.Fatalf("keygen: %d %s", code, errb.String())
	}
	fi, err := os.Stat(path)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("key file %v %v", fi, err)
	}
	data, _ := os.ReadFile(path)
	if _, err := mfakey.Parse(string(data)); err != nil {
		t.Errorf("generated key: %v", err)
	}
	if out.Len() != 0 || strings.Contains(errb.String(), strings.TrimSpace(string(data))) {
		t.Error("key printed")
	}
	errb.Reset()
	if code := run(context.Background(), []string{"mfa", "keygen", path}, e); code != 1 || !strings.Contains(errb.String(), "never replaced") {
		t.Errorf("overwrite: %d %s", code, errb.String())
	}
	if again, _ := os.ReadFile(path); string(again) != string(data) {
		t.Error("key overwritten")
	}
	if code := run(context.Background(), []string{"mfa", "keygen"}, e); code != 2 {
		t.Errorf("missing argument: %d", code)
	}
}

func TestUserMFA(t *testing.T) {
	h := newHarness(t)
	if r := h.call("", true, []string{"example-password", "example-password"}, "user", "create", "--realm", "internal", "ana"); r.code != 0 {
		t.Fatalf("create: %+v", r)
	}
	r := h.call("", false, nil, "user", "mfa", "status", "--realm", "internal", "ana")
	if r.code != 0 || !strings.Contains(r.stdout, "authenticator:  none") || !strings.Contains(r.stdout, "next login with the password") {
		t.Errorf("status: %+v", r)
	}

	// An invitation's token alone goes to stdout.
	r = h.call("", false, nil, "user", "mfa", "invite", "--realm", "internal", "ana", "--expires", "2d")
	token := strings.TrimSpace(r.stdout)
	if r.code != 0 || !strings.HasPrefix(token, realm.InvitationPrefix) || strings.Contains(token, "\n") || !strings.Contains(r.stderr, "cannot be shown again") {
		t.Fatalf("invite: %+v", r)
	}
	u, _ := h.realm.UserByName(context.Background(), "ana")
	if _, _, err := h.realm.CheckEnrollmentInvitation(context.Background(), "ana", token); err != nil {
		t.Errorf("token does not work: %v", err)
	}

	r = h.call("", false, nil, "user", "mfa", "reset", "--realm", "internal", "--id", u.ID, "--invitation")
	if r.code != 0 || !strings.HasPrefix(strings.TrimSpace(r.stdout), realm.InvitationPrefix) || !strings.Contains(r.stderr, "session(s) were ended") {
		t.Errorf("reset: %+v", r)
	}
	r = h.call("", false, nil, "user", "mfa", "reset", "--realm", "internal", "ana")
	if r.code != 0 || r.stdout != "" || !strings.Contains(r.stderr, "next login with its password") {
		t.Errorf("reset without invitation: %+v", r)
	}

	r = h.call("", false, nil, "user", "mfa", "open", "--realm", "internal", "ana", "--within", "3d")
	if r.code != 0 || !strings.Contains(r.stdout, "can enroll an authenticator until") {
		t.Errorf("open: %+v", r)
	}
	r = h.call("", false, nil, "user", "mfa", "open", "--realm", "internal", "--all", "--json")
	if r.code != 0 || !strings.Contains(r.stdout, `"accounts": 1`) {
		t.Errorf("open all: %+v", r)
	}
	r = h.call("", false, nil, "user", "mfa", "unlock", "--realm", "internal", "ana")
	if r.code != 0 || !strings.Contains(r.stdout, "cleared the failed-code lockout") {
		t.Errorf("unlock: %+v", r)
	}

	for _, args := range [][]string{
		{"user", "mfa"},
		{"user", "mfa", "frobnicate", "--realm", "internal", "ana"},
		{"user", "mfa", "status", "--realm", "internal"},
		{"user", "mfa", "open", "--realm", "internal", "--all", "ana"},
	} {
		if r := h.call("", false, nil, args...); r.code != 2 {
			t.Errorf("%v: %+v", args, r)
		}
	}
	if r := h.call("", false, nil, "user", "mfa", "status", "--realm", "internal", "nobody"); r.code != 1 || !strings.Contains(r.stderr, "no such user") {
		t.Errorf("unknown user: %+v", r)
	}
}
