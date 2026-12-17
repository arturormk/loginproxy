package sqlitedb

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var testSpec = Spec{ApplicationID: 0x54455354, Kind: "test", Migrations: []string{
	"CREATE TABLE t (v TEXT) STRICT;",
	"ALTER TABLE t ADD COLUMN n INTEGER;",
}}

func TestBackupAndInspect(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	db, created, err := Open(ctx, filepath.Join(dir, "live.sqlite"), testSpec)
	if err != nil || !created {
		t.Fatal(created, err)
	}
	defer db.Close()
	if _, err := db.Exec("INSERT INTO t (v, n) VALUES ('a', 1), ('b', 2)"); err != nil {
		t.Fatal(err)
	}
	if err := Ping(ctx, db); err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(dir, "copy.sqlite")
	if err := Backup(ctx, db, dest); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(dest); fi.Mode().Perm() != 0o600 {
		t.Errorf("backup mode %v", fi.Mode())
	}
	if err := Backup(ctx, db, dest); err == nil {
		t.Error("overwrote an existing backup")
	}
	info, err := Inspect(ctx, dest, testSpec)
	if err != nil {
		t.Fatal(err)
	}
	if info.SchemaVersion != 2 || info.Supported != 2 || !info.Integrity || info.Kind != "test" {
		t.Errorf("info %+v", info)
	}
	// The copy has the data and opens as a live database.
	cp, _, err := Open(ctx, dest, testSpec)
	if err != nil {
		t.Fatal(err)
	}
	var n int
	cp.QueryRow("SELECT sum(n) FROM t").Scan(&n)
	cp.Close()
	if n != 3 {
		t.Errorf("sum %d", n)
	}

	other := testSpec
	other.ApplicationID = 1
	if _, err := Inspect(ctx, dest, other); err == nil || !strings.Contains(err.Error(), "not a LoginProxy") {
		t.Errorf("wrong kind accepted: %v", err)
	}
	// An older build sees a newer schema.
	older := testSpec
	older.Migrations = older.Migrations[:1]
	if info, _ := Inspect(ctx, dest, older); info.SchemaVersion <= info.Supported {
		t.Errorf("newer schema not reported: %+v", info)
	}
	if _, _, err := Open(ctx, dest, older); err == nil || !strings.Contains(err.Error(), "newer") {
		t.Errorf("older build opened a newer schema: %v", err)
	}
}

func TestInspectCorrupt(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	path := filepath.Join(dir, "db.sqlite")
	db, _, err := Open(ctx, path, testSpec)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 2000) INSERT INTO t (v) SELECT printf('%0100d', i) FROM n"); err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(dir, "copy.sqlite")
	if err := Backup(ctx, db, dest); err != nil {
		t.Fatal(err)
	}
	db.Close()
	data, _ := os.ReadFile(dest)
	// Damage a page in the middle of the table.
	for i := len(data) / 2; i < len(data)/2+512; i++ {
		data[i] = 0xff
	}
	os.WriteFile(dest, data, 0o600)
	info, err := Inspect(ctx, dest, testSpec)
	if err == nil && info.Integrity {
		t.Errorf("corruption not detected: %+v", info)
	}
}
