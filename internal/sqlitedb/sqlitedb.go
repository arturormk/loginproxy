// Package sqlitedb opens LoginProxy's SQLite databases with uniform safety
// properties: private files, an application ID identifying the kind of
// database, durable settings and append-only migrations.
package sqlitedb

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

// MaxConns bounds the connections to each database. Readers beyond it
// wait for a connection; SQLite allows one writer at a time anyway.
const MaxConns = 16

// Spec describes a kind of database.
type Spec struct {
	// ApplicationID is stored in PRAGMA application_id and checked on open.
	ApplicationID int32
	// Kind names the database in error messages, e.g. "realm".
	Kind string
	// Migrations are applied in order; PRAGMA user_version counts how many
	// have run. Never edit a released migration: append a new one.
	Migrations []string
}

// Open opens or creates the database at path. A new file is created with
// mode 0600 in a directory created with mode 0700. All pending migrations
// run in one transaction.
func Open(ctx context.Context, path string, spec Spec) (db *sql.DB, created bool, err error) {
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
	db, err = sql.Open("sqlite", path+"?"+q.Encode())
	if err != nil {
		return nil, false, err
	}
	// database/sql keeps two idle connections by default. Under concurrent
	// requests every other query then opened a new SQLite connection,
	// which reparses the schema: half the CPU of session validation
	// (docs/PERFORMANCE.md). Keep a bounded pool open instead.
	db.SetMaxOpenConns(MaxConns)
	db.SetMaxIdleConns(MaxConns)
	db.SetConnMaxIdleTime(10 * time.Minute)
	if err := migrate(ctx, db, spec); err != nil {
		db.Close()
		return nil, false, fmt.Errorf("%s: %w", path, err)
	}
	return db, created, nil
}

func migrate(ctx context.Context, db *sql.DB, spec Spec) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var appID int32
	var version int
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
			return fmt.Errorf("not a LoginProxy %s database (it already contains other tables)", spec.Kind)
		}
		if _, err := tx.ExecContext(ctx, fmt.Sprintf("PRAGMA application_id = %d", spec.ApplicationID)); err != nil {
			return err
		}
	case appID != spec.ApplicationID:
		return fmt.Errorf("not a LoginProxy %s database", spec.Kind)
	case version > len(spec.Migrations):
		return fmt.Errorf("database schema version %d is newer than this LoginProxy supports (%d)", version, len(spec.Migrations))
	}

	for v := version; v < len(spec.Migrations); v++ {
		if _, err := tx.ExecContext(ctx, spec.Migrations[v]); err != nil {
			return fmt.Errorf("migration %d: %w", v+1, err)
		}
		if _, err := tx.ExecContext(ctx, fmt.Sprintf("PRAGMA user_version = %d", v+1)); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// IsUniqueViolation reports whether err is a UNIQUE or PRIMARY KEY
// constraint failure on the given "table.column".
func IsUniqueViolation(err error, column string) bool {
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
