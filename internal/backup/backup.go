// Package backup makes, lists, prunes and verifies consistent copies of
// LoginProxy's databases (ADR 0017).
//
// A backup is a directory named after its UTC creation time, such as
// 20261217T161500.123Z, holding sessions.sqlite, realms/<realm>.sqlite and
// manifest.json, which records each file's kind, schema version, size and
// SHA-256. It is assembled under a hidden name and renamed into place, so a
// directory with a backup name is always complete.
package backup

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/arturormk/loginproxy/internal/realm"
	"github.com/arturormk/loginproxy/internal/session"
	"github.com/arturormk/loginproxy/internal/sqlitedb"
)

// Database kinds, as recorded in the manifest.
const (
	KindRealm    = "realm"
	KindSessions = "sessions"
)

// ManifestFile is the name of the manifest in a backup directory.
const ManifestFile = "manifest.json"

const nameLayout = "20060102T150405.000Z"

// Source is a database to back up.
type Source struct {
	Kind string // KindRealm or KindSessions
	// Name is the realm name; empty for the sessions database.
	Name   string
	Backup func(ctx context.Context, dest string) error
}

// File is the location of a source within a backup.
func (s Source) File() string {
	if s.Kind == KindRealm {
		return filepath.Join("realms", s.Name+".sqlite")
	}
	return "sessions.sqlite"
}

// Manifest describes a backup.
type Manifest struct {
	Format            int       `json:"format"` // 1
	CreatedAt         time.Time `json:"created_at"`
	LoginProxyVersion string    `json:"loginproxy_version"`
	Databases         []Entry   `json:"databases"`
}

// Entry describes one database file of a backup.
type Entry struct {
	Kind          string `json:"kind"`
	Name          string `json:"name,omitempty"`
	File          string `json:"file"`
	SchemaVersion int    `json:"schema_version"`
	Size          int64  `json:"size"`
	SHA256        string `json:"sha256"`
}

// Spec returns the database description of a kind.
func Spec(kind string) (sqlitedb.Spec, bool) {
	switch kind {
	case KindRealm:
		return realm.Spec(), true
	case KindSessions:
		return session.Spec(), true
	}
	return sqlitedb.Spec{}, false
}

// Create backs up every source into a new directory under dir and returns
// its path and manifest. Each copy is checked for integrity before the
// backup is published.
func Create(ctx context.Context, dir string, sources []Source, version string, now time.Time) (string, Manifest, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", Manifest{}, err
	}
	now = now.UTC()
	name := now.Format(nameLayout)
	final := filepath.Join(dir, name)
	if _, err := os.Lstat(final); err == nil {
		return "", Manifest{}, fmt.Errorf("backup %s already exists", name)
	}
	tmp, err := os.MkdirTemp(dir, "."+name+".partial-")
	if err != nil {
		return "", Manifest{}, err
	}
	ok := false
	defer func() {
		if !ok {
			os.RemoveAll(tmp)
		}
	}()
	if err := os.Chmod(tmp, 0o700); err != nil {
		return "", Manifest{}, err
	}

	m := Manifest{Format: 1, CreatedAt: now, LoginProxyVersion: version}
	for _, src := range sources {
		spec, known := Spec(src.Kind)
		if !known {
			return "", Manifest{}, fmt.Errorf("unknown database kind %q", src.Kind)
		}
		rel := src.File()
		dest := filepath.Join(tmp, rel)
		if err := os.MkdirAll(filepath.Dir(dest), 0o700); err != nil {
			return "", Manifest{}, err
		}
		if err := src.Backup(ctx, dest); err != nil {
			return "", Manifest{}, fmt.Errorf("%s: %w", rel, err)
		}
		info, err := sqlitedb.Inspect(ctx, dest, spec)
		if err != nil {
			return "", Manifest{}, err
		}
		if !info.Integrity {
			return "", Manifest{}, fmt.Errorf("%s: copy failed its integrity check: %s", rel, info.Problem)
		}
		size, sum, err := digest(dest)
		if err != nil {
			return "", Manifest{}, err
		}
		m.Databases = append(m.Databases, Entry{Kind: src.Kind, Name: src.Name, File: filepath.ToSlash(rel),
			SchemaVersion: info.SchemaVersion, Size: size, SHA256: sum})
	}
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return "", Manifest{}, err
	}
	if err := writeFileSync(filepath.Join(tmp, ManifestFile), append(data, '\n')); err != nil {
		return "", Manifest{}, err
	}
	if err := os.Rename(tmp, final); err != nil {
		return "", Manifest{}, err
	}
	ok = true
	syncDir(dir)
	return final, m, nil
}

func writeFileSync(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func syncDir(dir string) {
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		d.Close()
	}
}

func digest(path string) (int64, string, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, "", err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return 0, "", err
	}
	return n, hex.EncodeToString(h.Sum(nil)), nil
}

// Summary is a backup found in the backup directory.
type Summary struct {
	Name      string    `json:"name"`
	Path      string    `json:"path"`
	CreatedAt time.Time `json:"created_at"`
	Databases int       `json:"databases"`
	Size      int64     `json:"size"`
}

// List returns the backups in dir, newest first. Directories without a
// readable manifest are skipped.
func List(dir string) ([]Summary, error) {
	ents, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return []Summary{}, nil
	}
	if err != nil {
		return nil, err
	}
	out := []Summary{}
	for _, e := range ents {
		if !e.IsDir() {
			continue
		}
		if _, err := time.Parse(nameLayout, e.Name()); err != nil {
			continue
		}
		path := filepath.Join(dir, e.Name())
		m, err := readManifest(path)
		if err != nil {
			continue
		}
		s := Summary{Name: e.Name(), Path: path, CreatedAt: m.CreatedAt, Databases: len(m.Databases)}
		for _, d := range m.Databases {
			s.Size += d.Size
		}
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name > out[j].Name })
	return out, nil
}

// Prune deletes all but the newest keep backups in dir and returns the
// names it deleted. Only directories List recognises are touched.
func Prune(dir string, keep int) ([]string, error) {
	if keep < 1 {
		return nil, errors.New("at least one backup must be kept")
	}
	list, err := List(dir)
	if err != nil {
		return nil, err
	}
	var removed []string
	for i := keep; i < len(list); i++ {
		if err := os.RemoveAll(list[i].Path); err != nil {
			return removed, err
		}
		removed = append(removed, list[i].Name)
	}
	return removed, nil
}

func readManifest(dir string) (Manifest, error) {
	data, err := os.ReadFile(filepath.Join(dir, ManifestFile))
	if err != nil {
		return Manifest{}, err
	}
	var m Manifest
	if err := json.Unmarshal(data, &m); err != nil {
		return Manifest{}, fmt.Errorf("%s: %w", ManifestFile, err)
	}
	if m.Format != 1 {
		return Manifest{}, fmt.Errorf("%s: unsupported format %d", ManifestFile, m.Format)
	}
	return m, nil
}

// Check is the verification result of one database of a backup.
type Check struct {
	Entry
	// Supported is the schema version this build knows. A backup with a
	// newer schema needs a newer LoginProxy.
	Supported int    `json:"supported_version"`
	Problem   string `json:"problem,omitempty"`
}

// Verify checks a backup directory: every file in the manifest exists with
// its recorded size and checksum, is a LoginProxy database of the recorded
// kind and schema version, passes SQLite's integrity check, and is no newer
// than this build supports. It returns one Check per database, and an
// error if the backup cannot be restored with this build.
func Verify(ctx context.Context, dir string) (Manifest, []Check, error) {
	m, err := readManifest(dir)
	if err != nil {
		return Manifest{}, nil, err
	}
	var checks []Check
	failed := 0
	for _, e := range m.Databases {
		c := Check{Entry: e}
		c.Problem = verifyEntry(ctx, dir, e, &c.Supported)
		if c.Problem != "" {
			failed++
		}
		checks = append(checks, c)
	}
	if failed > 0 {
		return m, checks, fmt.Errorf("%d of %d databases failed verification", failed, len(checks))
	}
	return m, checks, nil
}

func verifyEntry(ctx context.Context, dir string, e Entry, supported *int) string {
	spec, ok := Spec(e.Kind)
	if !ok {
		return "unknown database kind " + e.Kind
	}
	*supported = len(spec.Migrations)
	rel := filepath.FromSlash(e.File)
	if !filepath.IsLocal(rel) || strings.HasSuffix(rel, ManifestFile) {
		return "invalid file name in manifest"
	}
	path := filepath.Join(dir, rel)
	size, sum, err := digest(path)
	switch {
	case err != nil:
		return err.Error()
	case size != e.Size || sum != e.SHA256:
		return "size or checksum differs from the manifest"
	}
	info, err := sqlitedb.Inspect(ctx, path, spec)
	switch {
	case err != nil:
		return err.Error()
	case !info.Integrity:
		return "integrity check failed: " + info.Problem
	case info.SchemaVersion != e.SchemaVersion:
		return "schema version differs from the manifest"
	case info.SchemaVersion > info.Supported:
		return fmt.Sprintf("schema version %d is newer than this LoginProxy supports (%d)", info.SchemaVersion, info.Supported)
	}
	return ""
}
