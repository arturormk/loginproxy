package sqlitedb

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
)

// Ping reads the schema version from the database header, which fails if
// the file cannot be read.
func Ping(ctx context.Context, db *sql.DB) error {
	var v int
	return db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&v)
}

// Backup writes a transactionally consistent copy of db to dest with
// VACUUM INTO, while the database stays in use. dest must not exist; it is
// created with mode 0600. On failure dest is removed.
func Backup(ctx context.Context, db *sql.DB, dest string) error {
	f, err := os.OpenFile(dest, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	f.Close()
	if _, err := db.ExecContext(ctx, "VACUUM INTO ?", dest); err != nil {
		os.Remove(dest)
		return err
	}
	// VACUUM INTO writes through its own file handle, which may have
	// honoured a looser umask; the copy holds secrets' verifiers.
	return os.Chmod(dest, 0o600)
}

// Info describes a database file found by Inspect.
type Info struct {
	Kind string `json:"kind"`
	// SchemaVersion is the number of migrations applied to the file;
	// Supported is the number this build knows.
	SchemaVersion int  `json:"schema_version"`
	Supported     int  `json:"supported_version"`
	Integrity     bool `json:"integrity"`
	// Problem explains a failed integrity check.
	Problem string `json:"problem,omitempty"`
}

// Inspect opens a database file read-only and reports its kind, schema
// version and integrity. It fails if the file is not a LoginProxy database
// of the kind spec describes. Use it on backups and on databases of a
// stopped service.
func Inspect(ctx context.Context, path string, spec Spec) (Info, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return Info{}, err
	}
	if !fi.Mode().IsRegular() {
		return Info{}, fmt.Errorf("%s is not a regular file", path)
	}
	q := url.Values{}
	q.Set("mode", "ro")
	q.Add("_pragma", "query_only(1)")
	db, err := sql.Open("sqlite", (&url.URL{Scheme: "file", Opaque: url.PathEscape(path), RawQuery: q.Encode()}).String())
	if err != nil {
		return Info{}, err
	}
	defer db.Close()
	info := Info{Kind: spec.Kind, Supported: len(spec.Migrations)}
	var appID int32
	if err := db.QueryRowContext(ctx, "PRAGMA application_id").Scan(&appID); err != nil {
		return Info{}, fmt.Errorf("%s: %w", path, err)
	}
	if appID != spec.ApplicationID {
		return Info{}, fmt.Errorf("%s: not a LoginProxy %s database", path, spec.Kind)
	}
	if err := db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&info.SchemaVersion); err != nil {
		return Info{}, fmt.Errorf("%s: %w", path, err)
	}
	rows, err := db.QueryContext(ctx, "PRAGMA integrity_check")
	if err != nil {
		return Info{}, fmt.Errorf("%s: %w", path, err)
	}
	defer rows.Close()
	var problems []string
	for rows.Next() {
		var line string
		if err := rows.Scan(&line); err != nil {
			return Info{}, err
		}
		if line != "ok" {
			problems = append(problems, line)
		}
	}
	if err := rows.Err(); err != nil {
		return Info{}, fmt.Errorf("%s: %w", path, err)
	}
	info.Integrity = len(problems) == 0
	if !info.Integrity {
		info.Problem = errors.Join(errorsOf(problems)...).Error()
	}
	return info, nil
}

func errorsOf(lines []string) []error {
	out := make([]error, 0, len(lines))
	for _, l := range lines {
		out = append(out, errors.New(l))
	}
	return out
}
