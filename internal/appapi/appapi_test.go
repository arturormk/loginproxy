package appapi

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/arturormk/loginproxy/internal/audit"
	"github.com/arturormk/loginproxy/internal/config"
	"github.com/arturormk/loginproxy/internal/password"
	"github.com/arturormk/loginproxy/internal/realm"
	"github.com/arturormk/loginproxy/internal/session"
)

var ctx = context.Background()

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }
func (s *syncBuf) String() string              { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

type fixture struct {
	t        *testing.T
	url      string
	sessions *session.Manager
	realm    *realm.Realm
	apps     map[string]*config.Application
	logs     *syncBuf
}

func start(t *testing.T) *fixture {
	t.Helper()
	dir := t.TempDir()
	logs := &syncBuf{}
	logger := slog.New(slog.NewTextHandler(logs, nil))
	hasher, _ := password.NewHasher(password.Params{Memory: 64, Iterations: 1, Parallelism: 1}, 2)
	st, _, err := realm.OpenStore(ctx, "community", filepath.Join(dir, "community.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	rl := realm.New("community", st, realm.Options{Usernames: realm.DefaultUsernamePolicy,
		Passwords: password.Policy{MinLength: 8, MaxLength: 64}, Hasher: hasher, Logger: logger})
	sm, _, err := session.Open(ctx, filepath.Join(dir, "sessions.sqlite"), map[string]session.Policy{
		"community": {Realm: "community", Idle: time.Hour, Absolute: 8 * time.Hour},
		"other":     {Realm: "community", Idle: time.Hour, Absolute: 8 * time.Hour},
	}, logger)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sm.Close(); rl.Close() })
	reg := config.Endpoints{Register: "POST /register"}
	apps := map[string]*config.Application{
		"forum": {RealmName: "community", Endpoints: reg,
			Capabilities: []string{config.CapInvitationCreate, config.CapInvitationList, config.CapInvitationRevoke}},
		"wiki":   {RealmName: "community", Endpoints: reg, Capabilities: []string{config.CapInvitationCreate}},
		"reader": {RealmName: "community", Capabilities: []string{config.CapInvitationList}},
		"bare":   {RealmName: "community"},
		"prefs": {RealmName: "community", SessionScope: "community",
			SessionVariables: config.SessionVariables{Enabled: true, MaxBytes: 256},
			Capabilities:     []string{config.CapSessionStatus, config.CapSessionVariables}},
		"elsewhere": {RealmName: "community", SessionScope: "other",
			SessionVariables: config.SessionVariables{Enabled: true, MaxBytes: 256},
			Capabilities:     []string{config.CapSessionStatus, config.CapSessionVariables}},
	}
	srv := httptest.NewServer(NewServer(realm.NewManager(rl), sm, apps, logger).SetAudit(audit.New(logs, false, audit.ClientFull)))
	t.Cleanup(srv.Close)
	return &fixture{t: t, url: srv.URL, sessions: sm, realm: rl, apps: apps, logs: logs}
}

func (f *fixture) key(app string) string {
	f.t.Helper()
	_, k, err := f.sessions.CreateAppKey(ctx, app, "")
	if err != nil {
		f.t.Fatal(err)
	}
	return k
}

type resp struct {
	status int
	header http.Header
	body   map[string]any
	raw    string
}

func (f *fixture) do(key, method, path, body string) resp {
	f.t.Helper()
	req, _ := http.NewRequest(method, f.url+path, strings.NewReader(body))
	if key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		f.t.Fatal(err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	r := resp{status: res.StatusCode, header: res.Header, raw: string(raw)}
	json.Unmarshal(raw, &r.body)
	return r
}

func errCode(r resp) string {
	e, _ := r.body["error"].(map[string]any)
	c, _ := e["code"].(string)
	return c
}

func TestAuthentication(t *testing.T) {
	f := start(t)
	key := f.key("forum")

	if r := f.do("", "GET", "/v1/application", ""); r.status != 401 || !strings.Contains(r.header.Get("WWW-Authenticate"), "Bearer") {
		t.Errorf("no key: %d %v", r.status, r.header)
	}
	for _, bad := range []string{"lpk1_" + strings.Repeat("A", 43), "lpt1_" + key[5:], "garbage"} {
		if r := f.do(bad, "GET", "/v1/application", ""); r.status != 401 {
			t.Errorf("%q: %d", bad, r.status)
		}
	}
	r := f.do(key, "GET", "/v1/application", "")
	if r.status != 200 || r.body["application"] != "forum" || r.body["realm"] != "community" {
		t.Errorf("whoami: %d %s", r.status, r.raw)
	}
	if strings.Contains(f.logs.String(), key) {
		t.Error("key logged")
	}

	// A key for an application without capabilities, or one removed from
	// the configuration, opens nothing.
	if r := f.do(f.key("bare"), "GET", "/v1/application", ""); r.status != 401 {
		t.Errorf("application without capabilities: %d", r.status)
	}
	if r := f.do(f.key("removed"), "GET", "/v1/application", ""); r.status != 401 {
		t.Errorf("unconfigured application: %d", r.status)
	}
	// Revoked keys stop working at once.
	k, _ := f.sessions.AppKeys(ctx, "forum", false)
	f.sessions.RevokeAppKey(ctx, k[0].ID, session.ReasonAdmin)
	if r := f.do(key, "GET", "/v1/application", ""); r.status != 401 {
		t.Errorf("revoked key: %d", r.status)
	}
}

func TestInvitations(t *testing.T) {
	f := start(t)
	forum, wiki, reader := f.key("forum"), f.key("wiki"), f.key("reader")

	r := f.do(forum, "POST", "/v1/invitations", `{"name":"for a new member","expires_in":"3d","max_uses":2}`)
	if r.status != 201 {
		t.Fatalf("create: %d %s", r.status, r.raw)
	}
	token, _ := r.body["token"].(string)
	inv, _ := r.body["invitation"].(map[string]any)
	id, _ := inv["id"].(string)
	if !strings.HasPrefix(token, realm.InvitationPrefix) || inv["application"] != "forum" || inv["created_by_application"] != "forum" {
		t.Fatalf("created %s", r.raw)
	}
	if strings.Contains(f.logs.String(), token) {
		t.Error("invitation token logged")
	}
	// The invitation works only at forum's own endpoint.
	if _, _, err := f.realm.Register(ctx, realm.Registration{Username: "xavier", Password: "x1-password", Invitation: token, Application: "wiki"}); err == nil {
		t.Error("forum invitation accepted by wiki")
	}
	u, _, err := f.realm.Register(ctx, realm.Registration{Username: "xavier", Password: "x1-password", Invitation: token, Application: "forum"})
	if err != nil {
		t.Fatal(err)
	}

	// Limits.
	for _, body := range []string{`{"expires_in":"31d"}`, `{"max_uses":101}`, `{"max_uses":-1}`, `{"expires_in":"0s"}`, `{"unknown":1}`} {
		if r := f.do(forum, "POST", "/v1/invitations", body); r.status != 422 && r.status != 400 {
			t.Errorf("%s: %d", body, r.status)
		}
	}
	// Capabilities.
	if r := f.do(wiki, "GET", "/v1/invitations", ""); r.status != 403 || errCode(r) != "capability_required" {
		t.Errorf("list without capability: %d %s", r.status, r.raw)
	}
	if r := f.do(reader, "POST", "/v1/invitations", `{}`); r.status != 403 {
		t.Errorf("create without capability: %d", r.status)
	}

	// Each application sees only its own invitations.
	wr := f.do(wiki, "POST", "/v1/invitations", `{}`)
	wikiID := wr.body["invitation"].(map[string]any)["id"].(string)
	admin, _, _ := f.realm.CreateInvitation(ctx, realm.InvitationRequest{Lifetime: time.Hour, MaxUses: 1})
	r = f.do(forum, "GET", "/v1/invitations", "")
	list, _ := r.body["invitations"].([]any)
	if r.status != 200 || len(list) != 1 {
		t.Errorf("forum list: %s", r.raw)
	}
	for _, other := range []string{wikiID, admin.ID} {
		if r := f.do(forum, "GET", "/v1/invitations/"+other, ""); r.status != 404 {
			t.Errorf("foreign invitation visible: %d", r.status)
		}
		if r := f.do(forum, "DELETE", "/v1/invitations/"+other, ""); r.status != 404 {
			t.Errorf("foreign invitation revocable: %d", r.status)
		}
	}
	r = f.do(forum, "GET", "/v1/invitations/"+id, "")
	if users, _ := r.body["user_ids"].([]any); r.status != 200 || len(users) != 1 || users[0] != u.ID || r.body["uses"] != float64(1) {
		t.Errorf("show: %s", r.raw)
	}
	r = f.do(forum, "DELETE", "/v1/invitations/"+id, "")
	if r.status != 200 || r.body["state"] != "revoked" || r.body["revoke_reason"] != "application" {
		t.Errorf("revoke: %d %s", r.status, r.raw)
	}
	if r := f.do(forum, "GET", "/v1/invitations", ""); len(r.body["invitations"].([]any)) != 0 {
		t.Errorf("revoked invitation listed as live: %s", r.raw)
	}
	if r := f.do(forum, "GET", "/v1/invitations?inactive=true", ""); len(r.body["invitations"].([]any)) != 1 {
		t.Errorf("inactive listing: %s", r.raw)
	}
	if !strings.Contains(f.logs.String(), "event=appapi.invitation.revoke outcome=success application=forum") {
		t.Errorf("revocation not audited:\n%s", f.logs.String())
	}
}
