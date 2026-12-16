package admin

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"loginproxy/internal/password"
	"loginproxy/internal/realm"
	"loginproxy/internal/session"
	"loginproxy/internal/unixsock"
)

var ctx = context.Background()

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

type fixture struct {
	client   *Client
	sessions *session.Manager
	socket   string
	logs     *syncBuffer
}

func start(t *testing.T) *fixture {
	t.Helper()
	dir := t.TempDir()
	logs := &syncBuffer{}
	logger := slog.New(slog.NewTextHandler(logs, nil))
	hasher, err := password.NewHasher(password.Params{Memory: 64, Iterations: 1, Parallelism: 1}, 4)
	if err != nil {
		t.Fatal(err)
	}
	var realms []*realm.Realm
	for _, name := range []string{"internal", "community"} {
		st, _, err := realm.OpenStore(ctx, name, filepath.Join(dir, name+".sqlite"))
		if err != nil {
			t.Fatal(err)
		}
		realms = append(realms, realm.New(name, st, realm.Options{
			Usernames: realm.DefaultUsernamePolicy,
			Passwords: password.Policy{MinLength: 8, MaxLength: 64},
			Hasher:    hasher,
			Logger:    logger,
		}))
	}
	mgr := realm.NewManager(realms...)
	t.Cleanup(func() { mgr.Close() })

	socket := filepath.Join(dir, "admin.sock")
	ln, err := unixsock.Listen(socket, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	sm, _, err := session.Open(ctx, filepath.Join(dir, "sessions.sqlite"), map[string]session.Policy{
		"web":   {Realm: "internal", Idle: time.Hour, Absolute: 24 * time.Hour},
		"forum": {Realm: "community", Idle: time.Hour, Absolute: 24 * time.Hour},
	}, logger)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sm.Close() })
	srv := &http.Server{Handler: NewServer(mgr, sm, logger), ConnContext: unixsock.ConnContext}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	return &fixture{client: NewClient(socket), sessions: sm, socket: socket, logs: logs}
}

func apiCode(err error) string {
	var ae *APIError
	if errors.As(err, &ae) {
		return ae.Code
	}
	return ""
}

func ptr(s string) *string { return &s }

func TestUserLifecycle(t *testing.T) {
	f := start(t)
	c := f.client

	st, err := c.Status(ctx)
	if err != nil || strings.Join(st.Realms, ",") != "community,internal" {
		t.Fatalf("Status = %+v, %v", st, err)
	}

	u, err := c.CreateUser(ctx, "internal", "arturo", ptr("s3cret-passw0rd"))
	if err != nil || !u.HasPassword || u.Status != realm.StatusActive {
		t.Fatalf("CreateUser = %+v, %v", u, err)
	}
	if _, err := c.CreateUser(ctx, "internal", "Arturo", nil); apiCode(err) != "username_taken" {
		t.Errorf("duplicate: %v", err)
	}
	// The same username is independent in another realm.
	other, err := c.CreateUser(ctx, "community", "arturo", nil)
	if err != nil || other.ID == u.ID {
		t.Errorf("other realm: %+v, %v", other, err)
	}

	found, err := c.UserByName(ctx, "internal", "ARTURO")
	if err != nil || found.ID != u.ID {
		t.Errorf("UserByName = %+v, %v", found, err)
	}
	if _, err := c.UserByName(ctx, "internal", "nobody"); apiCode(err) != "user_not_found" {
		t.Errorf("missing user: %v", err)
	}

	renamed, err := c.Rename(ctx, "internal", u.ID, "arturo2")
	if err != nil || renamed.Username != "arturo2" || renamed.ID != u.ID {
		t.Errorf("Rename = %+v, %v", renamed, err)
	}
	disabled, err := c.SetStatus(ctx, "internal", u.ID, realm.StatusDisabled)
	if err != nil || disabled.Status != realm.StatusDisabled {
		t.Errorf("SetStatus = %+v, %v", disabled, err)
	}
	if _, err := c.SetPassword(ctx, "internal", u.ID, "an0ther-passw0rd"); err != nil {
		t.Errorf("SetPassword: %v", err)
	}

	realms, err := c.Realms(ctx)
	if err != nil || len(realms) != 2 || realms[1] != (RealmInfo{"internal", 1, 0}) {
		t.Errorf("Realms = %+v, %v", realms, err)
	}

	if err := c.DeleteUser(ctx, "internal", u.ID); err != nil {
		t.Errorf("DeleteUser: %v", err)
	}
	if _, err := c.User(ctx, "internal", u.ID); apiCode(err) != "user_not_found" {
		t.Errorf("deleted user: %v", err)
	}
	if users, _ := c.Users(ctx, "internal"); len(users) != 0 {
		t.Errorf("users after delete: %+v", users)
	}
}

func TestErrors(t *testing.T) {
	f := start(t)
	c := f.client
	u, _ := c.CreateUser(ctx, "internal", "arturo", nil)

	var ae *APIError
	_, err := c.CreateUser(ctx, "internal", "bad name", nil)
	if !errors.As(err, &ae) || ae.Status != 422 || ae.Code != "invalid_username" || ae.Reason != "invalid_characters" {
		t.Errorf("invalid username: %+v", err)
	}
	_, err = c.SetPassword(ctx, "internal", u.ID, "short")
	if !errors.As(err, &ae) || ae.Code != "password_policy" || ae.Reason != "too_short" {
		t.Errorf("weak password: %+v", err)
	}
	if _, err := c.Users(ctx, "nope"); apiCode(err) != "realm_not_found" {
		t.Errorf("unknown realm: %v", err)
	}
	if _, err := c.User(ctx, "internal", "not-a-uuid"); apiCode(err) != "user_not_found" {
		t.Errorf("bad id: %v", err)
	}
	if _, err := c.SetStatus(ctx, "internal", u.ID, "pending"); apiCode(err) != "invalid_status" {
		t.Errorf("bad status: %v", err)
	}

	// Raw requests for decoding rules.
	raw := func(method, path, ctype, body string) int {
		req, _ := http.NewRequest(method, "http://x"+path, strings.NewReader(body))
		if ctype != "" {
			req.Header.Set("Content-Type", ctype)
		}
		res, err := c.http.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, res.Body)
		res.Body.Close()
		return res.StatusCode
	}
	users := "/v1/realms/internal/users"
	cases := []struct {
		name, method, path, ctype, body string
		want                            int
	}{
		{"no content type", "POST", users, "", `{"username":"abc"}`, 415},
		{"form encoding", "POST", users, "application/x-www-form-urlencoded", "username=abc", 415},
		{"unknown field", "POST", users, "application/json", `{"username":"abc","admin":true}`, 400},
		{"trailing data", "POST", users, "application/json", `{"username":"abc"}{"username":"def"}`, 400},
		{"wrong type", "POST", users, "application/json", `{"username":42}`, 400},
		{"huge body", "POST", users, "application/json", `{"username":"` + strings.Repeat("a", maxBody) + `"}`, 413},
		{"both patch fields", "PATCH", users + "/" + u.ID, "application/json", `{"username":"x1x","status":"active"}`, 400},
		{"empty patch", "PATCH", users + "/" + u.ID, "application/json", `{}`, 400},
		{"wrong method", "PUT", users, "application/json", `{}`, 405},
	}
	for _, tc := range cases {
		if got := raw(tc.method, tc.path, tc.ctype, tc.body); got != tc.want {
			t.Errorf("%s: status %d, want %d", tc.name, got, tc.want)
		}
	}
}

func TestPasswordsNeverLogged(t *testing.T) {
	f := start(t)
	c := f.client
	const secret = "Very-Secret-Passw0rd"
	u, err := c.CreateUser(ctx, "internal", "arturo", ptr(secret))
	if err != nil {
		t.Fatal(err)
	}
	c.SetPassword(ctx, "internal", u.ID, secret+"2")
	c.SetPassword(ctx, "internal", u.ID, "x") // rejected by policy
	// A malformed body containing the secret.
	req, _ := http.NewRequest("POST", "http://x/v1/realms/internal/users", strings.NewReader(`{"username":"a","password":"`+secret+`"`))
	req.Header.Set("Content-Type", "application/json")
	if res, err := c.http.Do(req); err == nil {
		body, _ := io.ReadAll(res.Body)
		res.Body.Close()
		if strings.Contains(string(body), secret) {
			t.Error("password echoed in error response")
		}
	}

	logs := f.logs.String()
	if strings.Contains(logs, secret) {
		t.Errorf("password found in logs:\n%s", logs)
	}
	if strings.Contains(logs, "arturo") {
		t.Errorf("username found in logs:\n%s", logs)
	}
	if !strings.Contains(logs, "op=user.create") || !strings.Contains(logs, "peer_uid=") {
		t.Errorf("audit entries missing:\n%s", logs)
	}
	if !strings.Contains(logs, "op=user.password") || !strings.Contains(logs, "error_code=password_policy") {
		t.Errorf("failed operation not audited:\n%s", logs)
	}
}

func TestConnectError(t *testing.T) {
	c := NewClient(filepath.Join(t.TempDir(), "missing.sock"))
	_, err := c.Status(ctx)
	var ce *ConnectError
	if !errors.As(err, &ce) {
		t.Errorf("err = %T %v", err, err)
	}
}

func TestSessionAdministration(t *testing.T) {
	f := start(t)
	c := f.client
	u, _ := c.CreateUser(ctx, "internal", "arturo", ptr("s3cret-passw0rd"))
	v, _ := c.CreateUser(ctx, "internal", "other", ptr("s3cret-passw0rd"))
	s1, _, _ := f.sessions.Create(ctx, "web", u.ID, false)
	s2, _, _ := f.sessions.Create(ctx, "web", u.ID, false)
	f.sessions.Create(ctx, "web", v.ID, false)

	got, err := c.User(ctx, "internal", u.ID)
	if err != nil || got.ActiveSessions != 2 {
		t.Errorf("User = %+v, %v", got, err)
	}
	list, err := c.Sessions(ctx, "internal", u.ID, false)
	if err != nil || len(list) != 2 {
		t.Fatalf("Sessions = %d, %v", len(list), err)
	}
	if all, _ := c.Sessions(ctx, "", "", false); len(all) != 3 {
		t.Errorf("all sessions: %d", len(all))
	}
	if _, err := c.Sessions(ctx, "nope", "", false); apiCode(err) != "realm_not_found" {
		t.Errorf("unknown realm: %v", err)
	}

	if err := c.RevokeSession(ctx, s1.ID); err != nil {
		t.Fatal(err)
	}
	if s, _ := c.Session(ctx, s1.ID); s.Active || s.RevokeReason != "admin" {
		t.Errorf("revoked session %+v", s)
	}
	if err := c.RevokeSession(ctx, "00000000-0000-4000-8000-000000000000"); apiCode(err) != "session_not_found" {
		t.Errorf("unknown session: %v", err)
	}
	if _, err := c.Session(ctx, "../users"); apiCode(err) != "session_not_found" {
		t.Errorf("bad id: %v", err)
	}
	if n, err := c.RevokeUserSessions(ctx, "internal", u.ID); err != nil || n != 1 {
		t.Errorf("RevokeUserSessions = %d, %v", n, err)
	}
	if s, _ := c.Session(ctx, s2.ID); s.Active {
		t.Error("session survived revoke-all")
	}
	if inactive, _ := c.Sessions(ctx, "internal", u.ID, true); len(inactive) != 2 {
		t.Errorf("inactive listing: %d", len(inactive))
	}
	if !strings.Contains(f.logs.String(), "op=session.revoke") || !strings.Contains(f.logs.String(), "sessions_revoked=1") {
		t.Errorf("audit log:\n%s", f.logs.String())
	}
}

func TestAccountChangesRevokeSessions(t *testing.T) {
	f := start(t)
	c := f.client
	active := func(id string) int {
		l, _ := f.sessions.List(ctx, session.Filter{Realm: "internal", UserID: id})
		return len(l)
	}
	u, _ := c.CreateUser(ctx, "internal", "arturo", ptr("s3cret-passw0rd"))

	f.sessions.Create(ctx, "web", u.ID, false)
	if _, err := c.Rename(ctx, "internal", u.ID, "arturo2"); err != nil || active(u.ID) != 1 {
		t.Errorf("rename revoked sessions: %v", err)
	}
	if _, err := c.SetPassword(ctx, "internal", u.ID, "another-passw0rd"); err != nil || active(u.ID) != 0 {
		t.Errorf("password reset left sessions: %v", err)
	}

	f.sessions.Create(ctx, "web", u.ID, false)
	if _, err := c.SetStatus(ctx, "internal", u.ID, realm.StatusDisabled); err != nil || active(u.ID) != 0 {
		t.Errorf("disable left sessions: %v", err)
	}
	c.SetStatus(ctx, "internal", u.ID, realm.StatusActive)

	f.sessions.Create(ctx, "web", u.ID, false)
	if err := c.DeleteUser(ctx, "internal", u.ID); err != nil || active(u.ID) != 0 {
		t.Errorf("delete left sessions: %v", err)
	}
}
