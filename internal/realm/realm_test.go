package realm

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/arturormk/loginproxy/internal/password"
	"github.com/arturormk/loginproxy/internal/sqlitedb"
)

var ctx = context.Background()

func testHasher(t *testing.T) *password.Hasher {
	t.Helper()
	h, err := password.NewHasher(password.Params{Memory: 64, Iterations: 1, Parallelism: 1}, 4)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func openRealm(t *testing.T, name, path string) *Realm {
	t.Helper()
	s, _, err := OpenStore(ctx, name, path)
	if err != nil {
		t.Fatal(err)
	}
	r := New(name, s, Options{
		Usernames: DefaultUsernamePolicy,
		Passwords: password.Policy{MinLength: 8, MaxLength: 64},
		Hasher:    testHasher(t),
	})
	t.Cleanup(func() { r.Close() })
	return r
}

func newRealm(t *testing.T) *Realm {
	return openRealm(t, "internal", filepath.Join(t.TempDir(), "realms", "internal.sqlite"))
}

func ptr(s string) *string { return &s }

func TestCreateAndLookup(t *testing.T) {
	r := newRealm(t)
	u, err := r.CreateUser(ctx, "Arturo", ptr("example-password"))
	if err != nil {
		t.Fatal(err)
	}
	if u.Status != StatusActive || !u.HasPassword || u.PasswordChangedAt == nil || len(u.ID) != 36 {
		t.Errorf("created user %+v", u)
	}

	byName, err := r.UserByName(ctx, "ARTURO")
	if err != nil || byName.ID != u.ID || byName.Username != "Arturo" {
		t.Errorf("UserByName = %+v, %v", byName, err)
	}
	byID, err := r.User(ctx, u.ID)
	if err != nil || byID.Username != "Arturo" {
		t.Errorf("User = %+v, %v", byID, err)
	}
	if _, err := r.User(ctx, "not-a-uuid"); !errors.Is(err, ErrNotFound) {
		t.Errorf("malformed ID: %v", err)
	}

	if _, err := r.CreateUser(ctx, "arturo", ptr("another-password")); !errors.Is(err, ErrUsernameTaken) {
		t.Errorf("case-insensitive duplicate: %v", err)
	}

	noPw, err := r.CreateUser(ctx, "service-bot", nil)
	if err != nil || noPw.HasPassword || noPw.PasswordChangedAt != nil {
		t.Errorf("passwordless user %+v, %v", noPw, err)
	}

	users, err := r.Users(ctx)
	if err != nil || len(users) != 2 || users[0].Username != "Arturo" {
		t.Errorf("Users = %+v, %v", users, err)
	}
	total, active, err := r.Counts(ctx)
	if total != 2 || active != 2 || err != nil {
		t.Errorf("Counts = %d %d %v", total, active, err)
	}
}

func TestCreateValidation(t *testing.T) {
	r := newRealm(t)
	var ue *UsernameError
	for _, name := range []string{"ab", "-arturo", "arturo.", "art uro", "ärturo", "a\x00b", string(make([]byte, 65))} {
		if _, err := r.CreateUser(ctx, name, nil); !errors.As(err, &ue) {
			t.Errorf("username %q: %v", name, err)
		}
	}
	for _, name := range []string{"abc", "arturo@example.org", "first.last+tag", "user_1-2"} {
		if _, err := r.CreateUser(ctx, name, nil); err != nil {
			t.Errorf("username %q: %v", name, err)
		}
	}
	var pe *password.PolicyError
	if _, err := r.CreateUser(ctx, "weakling", ptr("short")); !errors.As(err, &pe) || pe.Reason != "too_short" {
		t.Errorf("weak password: %v", err)
	}
	if _, err := r.CreateUser(ctx, "samename", ptr("SameName")); !errors.As(err, &pe) || pe.Reason != "same_as_username" {
		t.Errorf("password = username: %v", err)
	}
	if _, err := r.UserByName(ctx, "weakling"); !errors.Is(err, ErrNotFound) {
		t.Error("user created despite invalid password")
	}
}

func TestRenameKeepsIdentity(t *testing.T) {
	r := newRealm(t)
	u, _ := r.CreateUser(ctx, "arturo", ptr("example-password"))
	other, _ := r.CreateUser(ctx, "other", nil)

	renamed, err := r.Rename(ctx, u.ID, "Arturo.New")
	if err != nil || renamed.ID != u.ID || renamed.Username != "Arturo.New" {
		t.Fatalf("Rename = %+v, %v", renamed, err)
	}
	if _, err := r.Authenticate(ctx, "arturo.new", "example-password"); err != nil {
		t.Errorf("login after rename: %v", err)
	}
	if _, err := r.Authenticate(ctx, "arturo", "example-password"); !errors.Is(err, ErrInvalidCredentials) {
		t.Errorf("old name still authenticates: %v", err)
	}
	if _, err := r.Rename(ctx, other.ID, "ARTURO.NEW"); !errors.Is(err, ErrUsernameTaken) {
		t.Errorf("rename onto taken name: %v", err)
	}
	// Changing only the case of one's own name is allowed.
	if _, err := r.Rename(ctx, u.ID, "arturo.new"); err != nil {
		t.Errorf("case-only rename: %v", err)
	}
	if _, err := r.Rename(ctx, "00000000-0000-4000-8000-000000000000", "ghost"); !errors.Is(err, ErrNotFound) {
		t.Errorf("rename missing user: %v", err)
	}
}

func TestPasswordChangeKeepsIdentity(t *testing.T) {
	r := newRealm(t)
	u, _ := r.CreateUser(ctx, "arturo", ptr("old-password"))
	changed, err := r.SetPassword(ctx, u.ID, "new-password")
	if err != nil || changed.ID != u.ID {
		t.Fatalf("SetPassword = %+v, %v", changed, err)
	}
	if _, err := r.Authenticate(ctx, "arturo", "old-password"); !errors.Is(err, ErrInvalidCredentials) {
		t.Error("old password still works")
	}
	if _, err := r.Authenticate(ctx, "arturo", "new-password"); err != nil {
		t.Errorf("new password: %v", err)
	}
}

func TestAuthenticate(t *testing.T) {
	r := newRealm(t)
	u, _ := r.CreateUser(ctx, "arturo", ptr("example-password"))
	nopw, _ := r.CreateUser(ctx, "nopassword", nil)

	got, err := r.Authenticate(ctx, "ARTURO", "example-password")
	if err != nil || got.ID != u.ID || got.LastLoginAt == nil {
		t.Fatalf("Authenticate = %+v, %v", got, err)
	}
	if stored, _ := r.User(ctx, u.ID); stored.LastLoginAt == nil {
		t.Error("last login not recorded")
	}

	reason := func(username, pw string) string {
		_, err := r.Authenticate(ctx, username, pw)
		if !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("Authenticate(%q) err = %v", username, err)
		}
		var ae *AuthError
		errors.As(err, &ae)
		return ae.Reason
	}
	if got := reason("arturo", "wrong-password"); got != "wrong_password" {
		t.Errorf("reason %s", got)
	}
	if got := reason("nobody", "example-password"); got != "unknown_user" {
		t.Errorf("reason %s", got)
	}
	if got := reason("nopassword", ""); got != "no_password" {
		t.Errorf("reason %s", got)
	}
	if got := reason("arturo", "bad\x00"); got != "invalid_password" {
		t.Errorf("reason %s", got)
	}

	if _, err := r.SetStatus(ctx, u.ID, StatusDisabled); err != nil {
		t.Fatal(err)
	}
	if got := reason("arturo", "example-password"); got != "disabled" {
		t.Errorf("reason %s", got)
	}
	// A wrong password on a disabled account must not reveal the status.
	if got := reason("arturo", "wrong-password"); got != "wrong_password" {
		t.Errorf("reason %s", got)
	}
	if _, err := r.SetStatus(ctx, u.ID, StatusActive); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Authenticate(ctx, "arturo", "example-password"); err != nil {
		t.Errorf("re-enabled account: %v", err)
	}
	if _, err := r.SetStatus(ctx, nopw.ID, "pending"); err == nil {
		t.Error("invalid status accepted")
	}
}

func TestPasswordNormalisedConsistently(t *testing.T) {
	r := newRealm(t)
	// Precomposed at creation, decomposed at login.
	if _, err := r.CreateUser(ctx, "unicode", ptr("contraseña-segura")); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Authenticate(ctx, "unicode", "contraseña-segura"); err != nil {
		t.Errorf("decomposed form rejected: %v", err)
	}
}

func TestHashUpgradedOnLogin(t *testing.T) {
	path := filepath.Join(t.TempDir(), "r.sqlite")
	r := openRealm(t, "r", path)
	u, _ := r.CreateUser(ctx, "arturo", ptr("example-password"))
	before := storedHash(t, r, u.ID)

	stronger, _ := password.NewHasher(password.Params{Memory: 128, Iterations: 2, Parallelism: 1}, 1)
	r.hasher = stronger
	if _, err := r.Authenticate(ctx, "arturo", "example-password"); err != nil {
		t.Fatal(err)
	}
	after := storedHash(t, r, u.ID)
	if after == before || after[:28] != "$argon2id$v=19$m=128,t=2,p=1" {
		t.Errorf("hash not upgraded: %s", after)
	}
	if _, err := r.Authenticate(ctx, "arturo", "example-password"); err != nil {
		t.Errorf("login after upgrade: %v", err)
	}
}

func storedHash(t *testing.T, r *Realm, id string) string {
	rec, err := r.store.byID(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	return rec.passwordHash
}

func TestDeleteRetiresUUID(t *testing.T) {
	r := newRealm(t)
	u, _ := r.CreateUser(ctx, "arturo", ptr("example-password"))
	if err := r.Delete(ctx, u.ID); err != nil {
		t.Fatal(err)
	}
	if err := r.Delete(ctx, u.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("second delete: %v", err)
	}
	if _, err := r.Authenticate(ctx, "arturo", "example-password"); !errors.Is(err, ErrInvalidCredentials) {
		t.Error("deleted user authenticates")
	}

	// Re-creating the username yields a new identity, even if the
	// generator were to produce the old UUID again.
	ids := []string{u.ID, "11111111-1111-4111-8111-111111111111"}
	r.newID = func() string { id := ids[0]; ids = ids[1:]; return id }
	again, err := r.CreateUser(ctx, "arturo", ptr("example-password"))
	if err != nil {
		t.Fatal(err)
	}
	if again.ID == u.ID {
		t.Error("retired UUID was reassigned")
	}
}

func TestLiveUUIDCollisionRetried(t *testing.T) {
	r := newRealm(t)
	u, _ := r.CreateUser(ctx, "first", nil)
	ids := []string{u.ID, "22222222-2222-4222-8222-222222222222"}
	r.newID = func() string { id := ids[0]; ids = ids[1:]; return id }
	second, err := r.CreateUser(ctx, "second", nil)
	if err != nil || second.ID == u.ID {
		t.Errorf("collision not handled: %+v %v", second, err)
	}
}

func TestRealmIsolation(t *testing.T) {
	dir := t.TempDir()
	a := openRealm(t, "a", filepath.Join(dir, "a.sqlite"))
	b := openRealm(t, "b", filepath.Join(dir, "b.sqlite"))
	ua, _ := a.CreateUser(ctx, "arturo", ptr("same-password"))
	ub, err := b.CreateUser(ctx, "arturo", ptr("same-password"))
	if err != nil {
		t.Fatal(err)
	}
	if ua.ID == ub.ID {
		t.Error("same username in two realms got the same UUID")
	}
	if _, err := b.User(ctx, ua.ID); !errors.Is(err, ErrNotFound) {
		t.Error("realm b sees realm a's user")
	}
	if err := b.Delete(ctx, ua.ID); !errors.Is(err, ErrNotFound) {
		t.Error("realm b deleted realm a's user")
	}
}

func TestDatabaseOwnership(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "internal.sqlite")
	s, created, err := OpenStore(ctx, "internal", path)
	if err != nil || !created {
		t.Fatal(created, err)
	}
	s.Close()

	fi, _ := os.Stat(path)
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("database mode %v", fi.Mode().Perm())
	}
	s, created, err = OpenStore(ctx, "internal", path)
	if err != nil || created {
		t.Fatalf("reopen: %v %v", created, err)
	}
	s.Close()

	if _, _, err := OpenStore(ctx, "community", path); err == nil {
		t.Error("database opened as another realm")
	}

	// A foreign SQLite database is refused.
	foreign := filepath.Join(dir, "foreign.sqlite")
	db, _ := sql.Open("sqlite", foreign)
	db.Exec("CREATE TABLE notes (x TEXT)")
	db.Close()
	if _, _, err := OpenStore(ctx, "internal", foreign); err == nil {
		t.Error("foreign database adopted")
	}

	// A file that is not SQLite at all is refused.
	junk := filepath.Join(dir, "junk.sqlite")
	os.WriteFile(junk, []byte("this is not a database, just some text that is long enough"), 0o600)
	if _, _, err := OpenStore(ctx, "internal", junk); err == nil {
		t.Error("junk file adopted")
	}

	// A directory is refused.
	if _, _, err := OpenStore(ctx, "internal", dir); err == nil {
		t.Error("directory adopted")
	}
}

func TestNewDirectoryIsPrivate(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "realms")
	s, _, err := OpenStore(ctx, "x", filepath.Join(dir, "x.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
	fi, _ := os.Stat(dir)
	if fi.Mode().Perm()&0o077 != 0 {
		t.Errorf("directory mode %v", fi.Mode().Perm())
	}
}

func TestConcurrentCreatesOfSameName(t *testing.T) {
	r := newRealm(t)
	var wg sync.WaitGroup
	results := make(chan error, 10)
	for range 10 {
		wg.Go(func() {
			_, err := r.CreateUser(ctx, "racer", nil)
			results <- err
		})
	}
	wg.Wait()
	close(results)
	ok := 0
	for err := range results {
		switch {
		case err == nil:
			ok++
		case errors.Is(err, ErrUsernameTaken):
		default:
			t.Errorf("unexpected error: %v", err)
		}
	}
	if ok != 1 {
		t.Errorf("%d concurrent creations succeeded", ok)
	}
}

func TestVerifyPassword(t *testing.T) {
	r := newRealm(t)
	u, _ := r.CreateUser(ctx, "arturo", ptr("example-password"))
	got, err := r.VerifyPassword(ctx, u.ID, "example-password")
	if err != nil || got.ID != u.ID || got.LastLoginAt != nil {
		t.Errorf("VerifyPassword = %+v, %v", got, err)
	}
	if _, err := r.VerifyPassword(ctx, u.ID, "wrong-password"); !errors.Is(err, ErrInvalidCredentials) {
		t.Errorf("wrong password: %v", err)
	}
	if _, err := r.VerifyPassword(ctx, "not-a-uuid", "example-password"); !errors.Is(err, ErrInvalidCredentials) {
		t.Errorf("bad id: %v", err)
	}
	r.SetStatus(ctx, u.ID, StatusDisabled)
	if _, err := r.VerifyPassword(ctx, u.ID, "example-password"); !errors.Is(err, ErrInvalidCredentials) {
		t.Errorf("disabled: %v", err)
	}
}

func TestServiceAccounts(t *testing.T) {
	r := newRealm(t)
	svc, err := r.CreateServiceAccount(ctx, "backup-agent")
	if err != nil || svc.Kind != KindService || svc.HasPassword {
		t.Fatalf("CreateServiceAccount = %+v, %v", svc, err)
	}
	if u, _ := r.CreateUser(ctx, "arturo", ptr("example-password")); u.Kind != KindPerson {
		t.Errorf("person kind = %q", u.Kind)
	}
	if _, err := r.SetPassword(ctx, svc.ID, "example-password"); !errors.Is(err, ErrServiceAccount) {
		t.Errorf("SetPassword on service account: %v", err)
	}
	var ae *AuthError
	if _, err := r.Authenticate(ctx, "backup-agent", "anything-at-all"); !errors.As(err, &ae) || ae.Reason != "service_account" {
		t.Errorf("Authenticate service account: %v", err)
	}
	if got, _ := r.User(ctx, svc.ID); got.Kind != KindService {
		t.Errorf("stored kind = %q", got.Kind)
	}
}

func TestMigrationFromVersion1(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old.sqlite")
	v1 := realmSpec
	v1.Migrations = migrations[:1]
	db, _, err := sqlitedb.Open(ctx, path, v1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO realm_meta (key, value) VALUES ('realm', 'internal');
		INSERT INTO users (id, username, username_key, status, created_at, updated_at)
		VALUES ('7c1f6f1e-8a43-4a51-9d6c-0d7a3f0c2b11', 'old', 'old', 'active', 0, 0)`); err != nil {
		t.Fatal(err)
	}
	db.Close()

	st, _, err := OpenStore(ctx, "internal", path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	rec, err := st.byID(ctx, "7c1f6f1e-8a43-4a51-9d6c-0d7a3f0c2b11")
	if err != nil || rec.Kind != KindPerson {
		t.Errorf("migrated account = %+v, %v", rec, err)
	}
}
