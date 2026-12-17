package session

import (
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestParsePatch(t *testing.T) {
	p, err := ParsePatch([]byte(`{"lang":"es","n":1.50,"on":true,"gone":null,"u":"\u00e9"}`), 4096)
	if err != nil {
		t.Fatal(err)
	}
	if got := string(p.Encode()); got != `{"gone":null,"lang":"es","n":1.50,"on":true,"u":"é"}` {
		t.Errorf("encoded %s", got)
	}
	bad := []struct{ in, reason string }{
		{`[]`, "malformed"},
		{`"x"`, "malformed"},
		{`{"a":1`, "malformed"},
		{`{"a":1}{}`, "malformed"},
		{`{"a":1} x`, "malformed"},
		{`{"a":1,"a":2}`, "malformed"},
		{"{\"a\":\"\xff\"}", "malformed"},
		{`{"a":{"b":1}}`, "invalid_value"},
		{`{"a":[1]}`, "invalid_value"},
		{`{"":1}`, "invalid_key"},
		{`{"a b":1}`, "invalid_key"},
		{`{"` + strings.Repeat("k", 65) + `":1}`, "invalid_key"},
		{`{"a":"` + strings.Repeat("x", 600) + `"}`, "too_large"},
	}
	for _, c := range bad {
		_, err := ParsePatch([]byte(c.in), 256)
		var ve *VarsError
		if !errors.As(err, &ve) || ve.Reason != c.reason {
			t.Errorf("%.40q: err %v, want %s", c.in, err, c.reason)
		}
	}
}

func patch(t *testing.T, s string) Vars {
	t.Helper()
	p, err := ParsePatch([]byte(s), 4096)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestPatchVariables(t *testing.T) {
	m, c := newManager(t)
	s, _, _ := m.Create(ctx, "web", userA, false)
	req := func(app, p string, ifv *int64) PatchRequest {
		return PatchRequest{Scope: "web", SessionID: s.ID, App: app, Patch: patch(t, p), IfVersion: ifv, MaxBytes: 64}
	}

	v, ver, err := m.Variables(ctx, s.ID, "forum")
	if err != nil || len(v) != 0 || ver != 0 || string(v.Encode()) != "{}" {
		t.Fatalf("empty namespace %v %d %v", v, ver, err)
	}
	v, ver, err = m.PatchVariables(ctx, req("forum", `{"lang":"es","x":1}`, nil))
	if err != nil || ver != 1 || string(v.Encode()) != `{"lang":"es","x":1}` {
		t.Fatalf("patch 1: %s %d %v", v.Encode(), ver, err)
	}
	// Merge: unmentioned keys are kept, null deletes.
	v, ver, err = m.PatchVariables(ctx, req("forum", `{"lang":"fr","x":null}`, nil))
	if err != nil || ver != 2 || string(v.Encode()) != `{"lang":"fr"}` {
		t.Fatalf("patch 2: %s %d %v", v.Encode(), ver, err)
	}
	// No change, no new version.
	if _, ver, err = m.PatchVariables(ctx, req("forum", `{"lang":"fr","nope":null}`, nil)); err != nil || ver != 2 {
		t.Errorf("no-op patch: version %d, %v", ver, err)
	}
	// Precondition.
	old := int64(1)
	if _, _, err := m.PatchVariables(ctx, req("forum", `{"lang":"de"}`, &old)); !errors.Is(err, ErrVersionConflict) {
		t.Errorf("stale precondition: %v", err)
	}
	cur := int64(2)
	if _, ver, err = m.PatchVariables(ctx, req("forum", `{"lang":"de"}`, &cur)); err != nil || ver != 3 {
		t.Errorf("current precondition: %d %v", ver, err)
	}
	// Size limit is on the result; the whole patch is refused.
	_, _, err = m.PatchVariables(ctx, req("forum", `{"a":"`+strings.Repeat("x", 40)+`","b":1}`, nil))
	var ve *VarsError
	if !errors.As(err, &ve) || ve.Reason != "too_large" {
		t.Errorf("oversized: %v", err)
	}
	if v, _, _ := m.Variables(ctx, s.ID, "forum"); string(v.Encode()) != `{"lang":"de"}` {
		t.Errorf("after refused patch: %s", v.Encode())
	}
	// Namespaces are separate.
	if v, ver, _ := m.Variables(ctx, s.ID, "wiki"); len(v) != 0 || ver != 0 {
		t.Errorf("wiki sees %s", v.Encode())
	}
	// Wrong scope or ended session: no session.
	r := req("forum", `{"k":1}`, nil)
	r.Scope = "other"
	if _, _, err := m.PatchVariables(ctx, r); !errors.Is(err, ErrNoSession) {
		t.Errorf("other scope: %v", err)
	}
	c.advance(2 * time.Hour) // idle timeout is 1h
	if _, _, err := m.PatchVariables(ctx, req("forum", `{"k":1}`, nil)); !errors.Is(err, ErrNoSession) {
		t.Errorf("expired session: %v", err)
	}
	// The purger removes variables of ended sessions at once.
	if _, err := m.Purge(ctx, 30*24*time.Hour); err != nil {
		t.Fatal(err)
	}
	if v, _, _ := m.Variables(ctx, s.ID, "forum"); len(v) != 0 {
		t.Errorf("variables of an expired session survived the purge: %s", v.Encode())
	}
	if _, err := m.Get(ctx, s.ID); err != nil {
		t.Errorf("session record should be retained: %v", err)
	}
}

func TestVariablesEndWithSession(t *testing.T) {
	m, _ := newManager(t)
	a, _, _ := m.Create(ctx, "web", userA, false)
	b, _, _ := m.Create(ctx, "web", userB, false)
	a2, _, _ := m.Create(ctx, "web", userA, false)
	for _, s := range []Session{a, b, a2} {
		if _, _, err := m.PatchVariables(ctx, PatchRequest{Scope: "web", SessionID: s.ID, App: "forum",
			Patch: patch(t, `{"k":1}`), MaxBytes: 64}); err != nil {
			t.Fatal(err)
		}
	}
	if err := m.Revoke(ctx, b.ID, ReasonLogout); err != nil {
		t.Fatal(err)
	}
	if _, err := m.RevokeUser(ctx, "internal", userA, a2.ID, ReasonPasswordChange); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		s    Session
		want int
	}{{a, 0}, {b, 0}, {a2, 1}} {
		if v, _, _ := m.Variables(ctx, c.s.ID, "forum"); len(v) != c.want {
			t.Errorf("session %s: %d variables, want %d", c.s.ID, len(v), c.want)
		}
	}
	// Rotation keeps the session, and its variables.
	if _, _, err := m.Rotate(ctx, a2.ID); err != nil {
		t.Fatal(err)
	}
	if v, _, _ := m.Variables(ctx, a2.ID, "forum"); len(v) != 1 {
		t.Error("variables lost on rotation")
	}
}

// Concurrent patches of different keys must all persist.
func TestConcurrentPatches(t *testing.T) {
	m, _ := newManager(t)
	s, _, _ := m.Create(ctx, "web", userA, false)
	const n = 20
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := range n {
		wg.Go(func() {
			_, _, err := m.PatchVariables(ctx, PatchRequest{Scope: "web", SessionID: s.ID, App: "forum",
				Patch: Vars{"k" + string(rune('a'+i)): []byte("true")}, MaxBytes: 4096})
			errs <- err
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	v, ver, _ := m.Variables(ctx, s.ID, "forum")
	if len(v) != n || ver != n {
		t.Errorf("%d variables at version %d, want %d", len(v), ver, n)
	}
}
