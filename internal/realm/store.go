package realm

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	sqlite "modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"
)

// applicationID marks a SQLite file as a LoginProxy realm database
// ("LPRM"), so that a configuration mistake cannot make LoginProxy adopt an
// unrelated database or a different kind of LoginProxy database.
const applicationID = 0x4C50524D

// migrations are applied in order; PRAGMA user_version records how many
// have been applied. Never edit a released migration: append a new one.
var migrations = []string{
	// 1: accounts.
	`
	CREATE TABLE realm_meta (
		key   TEXT PRIMARY KEY,
		value TEXT NOT NULL
	) STRICT;

	CREATE TABLE users (
		id                  TEXT PRIMARY KEY,
		username            TEXT NOT NULL,
		username_key        TEXT NOT NULL UNIQUE,
		password_hash       TEXT,
		status              TEXT NOT NULL CHECK (status IN ('active', 'disabled')),
		created_at          INTEGER NOT NULL,
		updated_at          INTEGER NOT NULL,
		password_changed_at INTEGER,
		last_login_at       INTEGER
	) STRICT;

	-- UUIDs of deleted accounts, kept so that they are never reassigned
	-- (BLUEPRINT §8) and so that applications can later learn that an
	-- identity no longer exists.
	CREATE TABLE deleted_users (
		id         TEXT PRIMARY KEY,
		deleted_at INTEGER NOT NULL
	) STRICT;
	`,
}

// Store is the SQLite persistence of one realm.
type Store struct {
	db   *sql.DB
	path string
}

// ErrNotFound is returned when an account does not exist.
var ErrNotFound = errors.New("user not found")

// ErrUsernameTaken is returned when a username (case-insensitively) is
// already in use in the realm.
var ErrUsernameTaken = errors.New("username already in use")

// errIDTaken signals a UUID collision with a live or deleted account.
var errIDTaken = errors.New("user ID already allocated")

// OpenStore opens or creates the realm database at path. A new database is
// created with mode 0600 in a directory created with mode 0700. An existing
// database must belong to the named realm.
func OpenStore(ctx context.Context, realmName, path string) (s *Store, created bool, err error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, false, err
	}
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	switch {
	case err == nil:
		created = true
		f.Close()
	case errors.Is(err, os.ErrExist):
		fi, err := os.Stat(path)
		if err != nil {
			return nil, false, err
		}
		if !fi.Mode().IsRegular() {
			return nil, false, fmt.Errorf("%s is not a regular file", path)
		}
	default:
		return nil, false, err
	}

	q := url.Values{}
	q.Add("_pragma", "busy_timeout(5000)")
	q.Add("_pragma", "foreign_keys(1)")
	q.Add("_pragma", "journal_mode(WAL)")
	q.Add("_pragma", "synchronous(FULL)")
	// Write transactions take the write lock up front, so concurrent
	// writers wait (busy_timeout) instead of failing on lock upgrade.
	q.Set("_txlock", "immediate")
	db, err := sql.Open("sqlite", path+"?"+q.Encode())
	if err != nil {
		return nil, false, err
	}
	s = &Store{db: db, path: path}
	if err := s.init(ctx, realmName); err != nil {
		db.Close()
		return nil, false, fmt.Errorf("%s: %w", path, err)
	}
	return s, created, nil
}

func (s *Store) init(ctx context.Context, realmName string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var appID, version int
	if err := tx.QueryRowContext(ctx, "PRAGMA application_id").Scan(&appID); err != nil {
		return err
	}
	if err := tx.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil {
		return err
	}
	switch {
	case appID == 0 && version == 0:
		var n int
		if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM sqlite_schema").Scan(&n); err != nil {
			return err
		}
		if n != 0 {
			return errors.New("not a LoginProxy realm database (it already contains other tables)")
		}
		if _, err := tx.ExecContext(ctx, fmt.Sprintf("PRAGMA application_id = %d", applicationID)); err != nil {
			return err
		}
	case appID != applicationID:
		return errors.New("not a LoginProxy realm database")
	case version > len(migrations):
		return fmt.Errorf("database schema version %d is newer than this LoginProxy supports (%d)", version, len(migrations))
	}

	for v := version; v < len(migrations); v++ {
		if _, err := tx.ExecContext(ctx, migrations[v]); err != nil {
			return fmt.Errorf("migration %d: %w", v+1, err)
		}
		if _, err := tx.ExecContext(ctx, fmt.Sprintf("PRAGMA user_version = %d", v+1)); err != nil {
			return err
		}
	}

	var owner string
	err = tx.QueryRowContext(ctx, "SELECT value FROM realm_meta WHERE key = 'realm'").Scan(&owner)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		if _, err := tx.ExecContext(ctx,
			"INSERT INTO realm_meta (key, value) VALUES ('realm', ?), ('created_at', ?)",
			realmName, time.Now().UTC().Format(time.RFC3339)); err != nil {
			return err
		}
	case err != nil:
		return err
	case owner != realmName:
		return fmt.Errorf("database belongs to realm %q, not %q", owner, realmName)
	}
	return tx.Commit()
}

// Close closes the database.
func (s *Store) Close() error { return s.db.Close() }

// record is a full account row, including the password hash, which never
// leaves this package.
type record struct {
	User
	passwordHash string
}

const userColumns = `id, username, status, created_at, updated_at, password_changed_at, last_login_at, password_hash`

type scanner interface{ Scan(...any) error }

func scanRecord(row scanner) (*record, error) {
	var (
		r                    record
		created, updated     int64
		pwChanged, lastLogin sql.NullInt64
		hash                 sql.NullString
	)
	err := row.Scan(&r.ID, &r.Username, &r.Status, &created, &updated, &pwChanged, &lastLogin, &hash)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	r.CreatedAt = fromMillis(created)
	r.UpdatedAt = fromMillis(updated)
	r.PasswordChangedAt = nullTime(pwChanged)
	r.LastLoginAt = nullTime(lastLogin)
	r.HasPassword = hash.Valid
	r.passwordHash = hash.String
	return &r, nil
}

func toMillis(t time.Time) int64    { return t.UnixMilli() }
func fromMillis(ms int64) time.Time { return time.UnixMilli(ms).UTC() }
func nullTime(v sql.NullInt64) *time.Time {
	if !v.Valid {
		return nil
	}
	t := fromMillis(v.Int64)
	return &t
}

func nullString(s string) sql.NullString { return sql.NullString{String: s, Valid: s != ""} }

func isUniqueViolation(err error, column string) bool {
	var se *sqlite.Error
	if !errors.As(err, &se) {
		return false
	}
	if se.Code() != sqlite3.SQLITE_CONSTRAINT_UNIQUE && se.Code() != sqlite3.SQLITE_CONSTRAINT_PRIMARYKEY {
		return false
	}
	// The message names the constraint, e.g.
	// "UNIQUE constraint failed: users.username_key".
	return strings.Contains(se.Error(), column)
}

func (s *Store) insert(ctx context.Context, r *record, key string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var n int
	if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM deleted_users WHERE id = ?", r.ID).Scan(&n); err != nil {
		return err
	}
	if n > 0 {
		return errIDTaken
	}
	_, err = tx.ExecContext(ctx, `
		INSERT INTO users (id, username, username_key, password_hash, status, created_at, updated_at, password_changed_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		r.ID, r.Username, key, nullString(r.passwordHash), r.Status,
		toMillis(r.CreatedAt), toMillis(r.UpdatedAt), timeOrNull(r.PasswordChangedAt))
	switch {
	case isUniqueViolation(err, "users.username_key"):
		return ErrUsernameTaken
	case isUniqueViolation(err, "users.id"):
		return errIDTaken
	case err != nil:
		return err
	}
	return tx.Commit()
}

func timeOrNull(t *time.Time) sql.NullInt64 {
	if t == nil {
		return sql.NullInt64{}
	}
	return sql.NullInt64{Int64: toMillis(*t), Valid: true}
}

func (s *Store) byID(ctx context.Context, id string) (*record, error) {
	return scanRecord(s.db.QueryRowContext(ctx, "SELECT "+userColumns+" FROM users WHERE id = ?", id))
}

func (s *Store) byKey(ctx context.Context, key string) (*record, error) {
	return scanRecord(s.db.QueryRowContext(ctx, "SELECT "+userColumns+" FROM users WHERE username_key = ?", key))
}

func (s *Store) list(ctx context.Context) ([]User, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT "+userColumns+" FROM users ORDER BY username_key")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	users := []User{}
	for rows.Next() {
		r, err := scanRecord(rows)
		if err != nil {
			return nil, err
		}
		users = append(users, r.User)
	}
	return users, rows.Err()
}

// update runs a single-row UPDATE and maps "no rows" to ErrNotFound.
func (s *Store) update(ctx context.Context, query string, args ...any) error {
	res, err := s.db.ExecContext(ctx, query, args...)
	if isUniqueViolation(err, "users.username_key") {
		return ErrUsernameTaken
	}
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) setUsername(ctx context.Context, id, username, key string, now time.Time) error {
	return s.update(ctx, "UPDATE users SET username = ?, username_key = ?, updated_at = ? WHERE id = ?",
		username, key, toMillis(now), id)
}

func (s *Store) setPasswordHash(ctx context.Context, id, hash string, now time.Time) error {
	return s.update(ctx, "UPDATE users SET password_hash = ?, password_changed_at = ?, updated_at = ? WHERE id = ?",
		hash, toMillis(now), toMillis(now), id)
}

// replacePasswordHash upgrades a hash in place (new parameters, same
// password) only if it has not changed since it was verified.
func (s *Store) replacePasswordHash(ctx context.Context, id, oldHash, newHash string) error {
	return s.update(ctx, "UPDATE users SET password_hash = ? WHERE id = ? AND password_hash = ?", newHash, id, oldHash)
}

func (s *Store) setStatus(ctx context.Context, id string, status Status, now time.Time) error {
	return s.update(ctx, "UPDATE users SET status = ?, updated_at = ? WHERE id = ?", status, toMillis(now), id)
}

func (s *Store) setLastLogin(ctx context.Context, id string, now time.Time) error {
	return s.update(ctx, "UPDATE users SET last_login_at = ? WHERE id = ?", toMillis(now), id)
}

func (s *Store) remove(ctx context.Context, id string, now time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, "DELETE FROM users WHERE id = ?", id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	if _, err := tx.ExecContext(ctx, "INSERT INTO deleted_users (id, deleted_at) VALUES (?, ?)", id, toMillis(now)); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) counts(ctx context.Context) (total, active int, err error) {
	err = s.db.QueryRowContext(ctx,
		"SELECT count(*), coalesce(sum(status = 'active'), 0) FROM users").Scan(&total, &active)
	return total, active, err
}
