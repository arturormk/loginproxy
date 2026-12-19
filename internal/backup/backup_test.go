package backup

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/arturormk/loginproxy/internal/password"
	"github.com/arturormk/loginproxy/internal/realm"
	"github.com/arturormk/loginproxy/internal/session"
)

func sources(t *testing.T, dir string) ([]Source, *realm.Realm) {
	t.Helper()
	ctx := context.Background()
	st, _, err := realm.OpenStore(ctx, "team", filepath.Join(dir, "realms", "team.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	h, _ := password.NewHasher(password.Params{Memory: 64, Iterations: 1, Parallelism: 1}, 1)
	rl := realm.New("team", st, realm.Options{Hasher: h,
		Usernames: realm.UsernamePolicy{MinLength: 3, MaxLength: 64}, Passwords: password.Policy{MinLength: 8, MaxLength: 64}})
	t.Cleanup(func() { rl.Close() })
	sm, _, err := session.Open(ctx, filepath.Join(dir, "sessions.sqlite"), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sm.Close() })
	return []Source{
		{Kind: KindSessions, Backup: sm.Backup},
		{Kind: KindRealm, Name: "team", Backup: rl.Backup},
	}, rl
}

func TestCreateListVerifyPrune(t *testing.T) {
	ctx := context.Background()
	state := t.TempDir()
	srcs, rl := sources(t, state)
	pw := "correct horse"
	if _, err := rl.CreateUser(ctx, "alice", &pw); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(state, "backups")
	t0 := time.Date(2026, 12, 17, 16, 15, 0, 123e6, time.UTC)
	path, m, err := Create(ctx, dir, srcs, "test", t0)
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Base(path) != "20261217T161500.123Z" || len(m.Databases) != 2 {
		t.Fatalf("%s %+v", path, m)
	}
	for _, p := range []string{dir, path} {
		if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o700 {
			t.Errorf("%s mode %v", p, fi.Mode())
		}
	}
	for _, f := range []string{"sessions.sqlite", "realms/team.sqlite", ManifestFile} {
		fi, err := os.Stat(filepath.Join(path, f))
		if err != nil || fi.Mode().Perm() != 0o600 {
			t.Errorf("%s: %v %v", f, err, fi)
		}
	}
	if _, checks, err := Verify(ctx, path); err != nil || len(checks) != 2 || checks[1].SchemaVersion != len(realm.Spec().Migrations) {
		t.Errorf("verify: %v %+v", err, checks)
	}

	// The copy is a working realm with the account.
	st, _, err := realm.OpenStore(ctx, "team", filepath.Join(path, "realms", "team.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	cp := realm.New("team", st, realm.Options{})
	if _, err := cp.UserByName(ctx, "alice"); err != nil {
		t.Errorf("account missing from the backup: %v", err)
	}
	cp.Close()

	for i := 1; i <= 3; i++ {
		if _, _, err := Create(ctx, dir, srcs, "test", t0.Add(time.Duration(i)*time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	os.MkdirAll(filepath.Join(dir, "unrelated"), 0o700)
	os.MkdirAll(filepath.Join(dir, "20200101T000000.000Z"), 0o700) // no manifest
	list, err := List(dir)
	if err != nil || len(list) != 4 || list[0].Name != "20261217T191500.123Z" {
		t.Fatalf("list: %v %+v", err, list)
	}
	removed, err := Prune(dir, 2)
	if err != nil || len(removed) != 2 || removed[1] != "20261217T161500.123Z" {
		t.Errorf("prune: %v %v", err, removed)
	}
	for _, keep := range []string{"unrelated", "20200101T000000.000Z"} {
		if _, err := os.Stat(filepath.Join(dir, keep)); err != nil {
			t.Errorf("pruned %s", keep)
		}
	}
	if _, err := Prune(dir, 0); err == nil {
		t.Error("pruned everything")
	}
}

func TestVerifyDetectsDamage(t *testing.T) {
	ctx := context.Background()
	state := t.TempDir()
	srcs, _ := sources(t, state)
	path, _, err := Create(ctx, filepath.Join(state, "backups"), srcs, "test", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	f, _ := os.OpenFile(filepath.Join(path, "sessions.sqlite"), os.O_WRONLY|os.O_APPEND, 0)
	f.Write([]byte("x"))
	f.Close()
	_, checks, err := Verify(ctx, path)
	if err == nil || !strings.Contains(checks[0].Problem, "checksum") || checks[1].Problem != "" {
		t.Errorf("%v %+v", err, checks)
	}

	// A manifest pointing outside the backup is refused.
	m, _ := readManifest(path)
	m.Databases[1].File = "../../realms/team.sqlite"
	data, _ := json.Marshal(m)
	os.WriteFile(filepath.Join(path, ManifestFile), data, 0o600)
	_, checks, _ = Verify(ctx, path)
	if checks[1].Problem != "invalid file name in manifest" {
		t.Errorf("escaping path: %+v", checks[1])
	}
}

func TestFailedBackupLeavesNothing(t *testing.T) {
	ctx := context.Background()
	state := t.TempDir()
	srcs, _ := sources(t, state)
	srcs = append(srcs, Source{Kind: KindRealm, Name: "broken", Backup: func(context.Context, string) error {
		return os.ErrPermission
	}})
	dir := filepath.Join(state, "backups")
	if _, _, err := Create(ctx, dir, srcs, "test", time.Now()); err == nil {
		t.Fatal("no error")
	}
	ents, _ := os.ReadDir(dir)
	if len(ents) != 0 {
		t.Errorf("left %v", ents)
	}
}
