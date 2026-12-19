package realm

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/arturormk/loginproxy/internal/sqlitedb"
)

// realmSpec identifies realm databases ("LPRM"), so that a configuration
// mistake cannot make LoginProxy adopt an unrelated database or a different
// kind of LoginProxy database.
var realmSpec = sqlitedb.Spec{ApplicationID: 0x4C50524D, Kind: "realm", Migrations: migrations}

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
	// 2: service accounts (Milestone 4).
	`
	ALTER TABLE users ADD COLUMN kind TEXT NOT NULL DEFAULT 'person' CHECK (kind IN ('person', 'service'));
	`,
	// 3: registration invitations (Milestone 5). They live in the realm
	// database so that checking an invitation, creating the account and
	// consuming the invitation are one transaction (BLUEPRINT §22, §29).
	`
	CREATE TABLE invitations (
		id             TEXT PRIMARY KEY,
		token_hash     BLOB NOT NULL UNIQUE,
		name           TEXT NOT NULL,
		application    TEXT,              -- NULL: any registration endpoint of the realm
		created_by_app TEXT,              -- NULL: created by an administrator
		created_at     INTEGER NOT NULL,
		expires_at     INTEGER NOT NULL,
		max_uses       INTEGER NOT NULL CHECK (max_uses >= 1),
		uses           INTEGER NOT NULL DEFAULT 0 CHECK (uses >= 0 AND uses <= max_uses),
		revoked_at     INTEGER,
		revoke_reason  TEXT
	) STRICT;
	CREATE INDEX invitations_creator ON invitations (created_by_app);

	-- Which account each use of an invitation created. Kept after the
	-- account is deleted, like deleted_users.
	CREATE TABLE invitation_uses (
		invitation_id TEXT NOT NULL REFERENCES invitations (id),
		user_id       TEXT NOT NULL,
		used_at       INTEGER NOT NULL,
		PRIMARY KEY (invitation_id, user_id)
	) STRICT;
	`,
	// 4: multi-factor authentication (ADR 0020).
	`
	-- When enrollment closes for an account without a factor; NULL leaves
	-- it open. Cleared on enrollment.
	ALTER TABLE users ADD COLUMN mfa_enroll_by INTEGER;

	-- Enrollment invitations are bound to an existing account.
	ALTER TABLE invitations ADD COLUMN user_id TEXT;

	-- The TOTP secret, encrypted (internal/mfakey), and the last accepted
	-- time step, so that no code is accepted twice.
	CREATE TABLE mfa_totp (
		user_id     TEXT PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
		secret      BLOB NOT NULL,
		last_step   INTEGER NOT NULL,
		enrolled_at INTEGER NOT NULL
	) STRICT;

	-- Single-use recovery codes, as HMACs (internal/mfakey).
	CREATE TABLE mfa_recovery_codes (
		user_id    TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
		code_mac   BLOB NOT NULL,
		created_at INTEGER NOT NULL,
		used_at    INTEGER,
		PRIMARY KEY (user_id, code_mac)
	) STRICT;

	-- Consecutive failed codes and the resulting lockout. The subject is
	-- "u:" and a user UUID, or "n:" and a username key that matches no
	-- account, so that unknown usernames behave exactly like real ones.
	CREATE TABLE mfa_failures (
		subject      TEXT PRIMARY KEY,
		failures     INTEGER NOT NULL CHECK (failures > 0),
		locked_until INTEGER,
		updated_at   INTEGER NOT NULL
	) STRICT;
	CREATE INDEX mfa_failures_updated ON mfa_failures (updated_at);
	`,
	// 5: SSH keys of service accounts (ADR 0021).
	`
	CREATE TABLE ssh_keys (
		id           TEXT PRIMARY KEY,
		user_id      TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
		fingerprint  TEXT NOT NULL UNIQUE,  -- SHA256:..., one account per key
		public_key   BLOB NOT NULL,         -- SSH wire format
		name         TEXT NOT NULL,
		created_at   INTEGER NOT NULL,
		last_used_at INTEGER
	) STRICT;
	CREATE INDEX ssh_keys_user ON ssh_keys (user_id);
	`,
	// 6: passkeys (ADR 0022).
	`
	CREATE TABLE passkeys (
		id              TEXT PRIMARY KEY,
		credential_id   BLOB NOT NULL UNIQUE,
		user_id         TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
		rp_id           TEXT NOT NULL,
		public_key      BLOB NOT NULL,        -- COSE_Key
		algorithm       INTEGER NOT NULL,
		sign_count      INTEGER NOT NULL,
		aaguid          BLOB,                 -- authenticator model, unverified
		backup_eligible INTEGER NOT NULL CHECK (backup_eligible IN (0, 1)),
		transports      TEXT NOT NULL,        -- comma-separated hints for the browser
		name            TEXT NOT NULL,
		created_at      INTEGER NOT NULL,
		last_used_at    INTEGER
	) STRICT;
	CREATE INDEX passkeys_user ON passkeys (user_id);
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

// OpenStore opens or creates the realm database at path. An existing
// database must belong to the named realm.
func OpenStore(ctx context.Context, realmName, path string) (s *Store, created bool, err error) {
	db, created, err := sqlitedb.Open(ctx, path, realmSpec)
	if err != nil {
		return nil, false, err
	}
	s = &Store{db: db, path: path}
	if err := s.claim(ctx, realmName); err != nil {
		db.Close()
		return nil, false, fmt.Errorf("%s: %w", path, err)
	}
	return s, created, nil
}

// claim records the realm name in a new database, or checks it in an
// existing one.
func (s *Store) claim(ctx context.Context, realmName string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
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
	mfaEnrollBy  *time.Time // only written, by insertTx
}

const userColumns = `id, username, kind, status, created_at, updated_at, password_changed_at, last_login_at, password_hash`

type scanner interface{ Scan(...any) error }

func scanRecord(row scanner) (*record, error) {
	var (
		r                    record
		created, updated     int64
		pwChanged, lastLogin sql.NullInt64
		hash                 sql.NullString
	)
	err := row.Scan(&r.ID, &r.Username, &r.Kind, &r.Status, &created, &updated, &pwChanged, &lastLogin, &hash)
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

func (s *Store) insert(ctx context.Context, r *record, key string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := insertTx(ctx, tx, r, key); err != nil {
		return err
	}
	return tx.Commit()
}

// insertTx adds an account inside a transaction, refusing retired UUIDs.
func insertTx(ctx context.Context, tx *sql.Tx, r *record, key string) error {
	var n int
	if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM deleted_users WHERE id = ?", r.ID).Scan(&n); err != nil {
		return err
	}
	if n > 0 {
		return errIDTaken
	}
	_, err := tx.ExecContext(ctx, `
		INSERT INTO users (id, username, username_key, kind, password_hash, status, created_at, updated_at, password_changed_at, mfa_enroll_by)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		r.ID, r.Username, key, r.Kind, nullString(r.passwordHash), r.Status,
		toMillis(r.CreatedAt), toMillis(r.UpdatedAt), timeOrNull(r.PasswordChangedAt), timeOrNull(r.mfaEnrollBy))
	switch {
	case sqlitedb.IsUniqueViolation(err, "users.username_key"):
		return ErrUsernameTaken
	case sqlitedb.IsUniqueViolation(err, "users.id"):
		return errIDTaken
	}
	return err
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
	if sqlitedb.IsUniqueViolation(err, "users.username_key") {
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
	if _, err := tx.ExecContext(ctx, `UPDATE invitations SET revoked_at = ?, revoke_reason = 'user_deleted'
		WHERE user_id = ? AND revoked_at IS NULL`, toMillis(now), id); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM mfa_failures WHERE subject = ?", userSubject(id)); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) counts(ctx context.Context) (total, active int, err error) {
	err = s.db.QueryRowContext(ctx,
		"SELECT count(*), coalesce(sum(status = 'active'), 0) FROM users").Scan(&total, &active)
	return total, active, err
}

// Spec describes realm databases, for backups and inspection.
func Spec() sqlitedb.Spec { return realmSpec }

// Ping reads the database header, to check that the database is usable.
func (r *Realm) Ping(ctx context.Context) error { return sqlitedb.Ping(ctx, r.store.db) }

// Backup writes a consistent copy of the realm database to dest, which
// must not exist.
func (r *Realm) Backup(ctx context.Context, dest string) error {
	return sqlitedb.Backup(ctx, r.store.db, dest)
}
