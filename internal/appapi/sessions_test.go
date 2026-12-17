package appapi

import (
	"strings"
	"testing"

	"github.com/arturormk/loginproxy/internal/session"
)

const someUser = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"

func TestSessionStatus(t *testing.T) {
	f := start(t)
	key := f.key("prefs")
	s, token, err := f.sessions.Create(ctx, "community", someUser, false)
	if err != nil {
		t.Fatal(err)
	}
	r := f.do(key, "GET", "/v1/sessions/"+s.ID, "")
	if r.status != 200 || r.body["user_id"] != someUser || r.body["active"] != true || strings.Contains(r.raw, token) {
		t.Fatalf("status: %d %s", r.status, r.raw)
	}
	if err := f.sessions.Revoke(ctx, s.ID, session.ReasonLogout); err != nil {
		t.Fatal(err)
	}
	r = f.do(key, "GET", "/v1/sessions/"+s.ID, "")
	if r.status != 200 || r.body["active"] != false || r.body["revoke_reason"] != "logout" {
		t.Errorf("ended session: %d %s", r.status, r.raw)
	}
	// Other scopes, unknown and malformed IDs all look the same.
	other, _, _ := f.sessions.Create(ctx, "other", someUser, false)
	for _, id := range []string{other.ID, "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", "nope"} {
		if r := f.do(key, "GET", "/v1/sessions/"+id, ""); r.status != 404 || errCode(r) != "session_not_found" {
			t.Errorf("%s: %d %s", id, r.status, r.raw)
		}
	}
	if r := f.do(f.key("forum"), "GET", "/v1/sessions/"+s.ID, ""); r.status != 403 || errCode(r) != "capability_required" {
		t.Errorf("without capability: %d %s", r.status, r.raw)
	}
}

func TestSessionVariablesAPI(t *testing.T) {
	f := start(t)
	key := f.key("prefs")
	s, _, _ := f.sessions.Create(ctx, "community", someUser, false)
	path := "/v1/sessions/" + s.ID + "/variables"

	if r := f.do(key, "GET", path, ""); r.status != 200 || r.raw == "" || r.body["version"] != 0.0 {
		t.Fatalf("empty: %d %s", r.status, r.raw)
	}
	r := f.do(key, "PATCH", path, `{"patch":{"lang":"es","n":2}}`)
	if r.status != 200 || r.body["version"] != 1.0 {
		t.Fatalf("patch: %d %s", r.status, r.raw)
	}
	r = f.do(key, "PATCH", path, `{"patch":{"n":null},"if_version":1}`)
	if vars, _ := r.body["variables"].(map[string]any); r.status != 200 || len(vars) != 1 || vars["lang"] != "es" {
		t.Fatalf("conditional patch: %d %s", r.status, r.raw)
	}
	if r := f.do(key, "PATCH", path, `{"patch":{"n":1},"if_version":1}`); r.status != 409 || errCode(r) != "version_conflict" {
		t.Errorf("stale: %d %s", r.status, r.raw)
	}
	for body, reason := range map[string]string{
		`{"patch":{"a":[1]}}`:     "invalid_value",
		`{"patch":{"a b":1}}`:     "invalid_key",
		`{"patch":{"a":1,"a":2}}`: "malformed",
		`{"patch":"x"}`:           "malformed",
		`{}`:                      "malformed",
		`{"patch":{"a":"` + strings.Repeat("x", 300) + `"}}`:       "too_large",
		`{"patch":{"a":"` + strings.Repeat("x", 240) + `","b":1}}`: "", // fits the patch limit, but not the namespace
	} {
		r := f.do(key, "PATCH", path, body)
		e, _ := r.body["error"].(map[string]any)
		if r.status != 422 || (reason != "" && e["reason"] != reason) {
			t.Errorf("%.40s: %d %s", body, r.status, r.raw)
		}
	}
	if strings.Contains(f.logs.String(), `"es"`) || strings.Contains(f.logs.String(), "=es") {
		t.Error("variable value logged")
	}

	// Another application's namespace of the same session is separate,
	// and a session of another scope is invisible.
	if v, _, _ := f.sessions.Variables(ctx, s.ID, "elsewhere"); len(v) != 0 {
		t.Error("namespaces are not separate")
	}
	if r := f.do(f.key("elsewhere"), "GET", path, ""); r.status != 404 {
		t.Errorf("other scope: %d", r.status)
	}
	// Ended sessions have no variables.
	f.sessions.Revoke(ctx, s.ID, session.ReasonLogout)
	for _, m := range []string{"GET", "PATCH"} {
		if r := f.do(key, m, path, `{"patch":{"a":1}}`); r.status != 404 {
			t.Errorf("%s after logout: %d %s", m, r.status, r.raw)
		}
	}
}
