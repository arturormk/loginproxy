# ADR 0017 — Database backups, restoration and migrations

- Status: accepted
- Date: 2026-12-17

## Context

BLUEPRINT §29 requires documented database formats, migrations, backups
and restoration, with backups protected like the originals. Milestone 7's
deployment guide told operators to run `sqlite3 FILE ".backup DEST"`.
That needs the `sqlite3` tool, which LoginProxy itself does not (it uses
a pure-Go SQLite), must be run as the service user against every realm
database separately, and produces copies nobody checks.

Schema migrations (ADR 0005, `internal/sqlitedb`) already run
automatically at start-up, in one transaction per database, and a build
refuses a database whose schema is newer than it knows. What was missing
was a way to verify a backup before relying on it, and a procedure.

## Decision

### Backups are made by the running server

`loginproxyctl backup create` asks the server, through the administrative
API, to copy every database with `VACUUM INTO`:

- The copy is transactionally consistent while LoginProxy keeps serving.
  Pending last-use times (ADR 0018) are written first.
- It is made by the service user, inside the service's sandbox, into
  `backups.directory` (default: `backups/` next to the sessions database,
  so `/var/lib/loginproxy/backups`), with directories 0700 and files
  0600.
- Each copy passes SQLite's `integrity_check` before the backup is
  published.
- A backup is a directory named after its UTC time
  (`20261217T161500.123Z`) with `sessions.sqlite`,
  `realms/<realm>.sqlite` and `manifest.json`. The manifest records each
  file's kind, realm, schema version, size and SHA-256, and the
  LoginProxy version. The directory is assembled under a hidden name and
  renamed, so a backup that exists is complete.
- `--keep N` deletes all but the newest N backups afterwards. Only
  directories with a backup name and a manifest are ever deleted.

`loginproxyctl backup list` lists them. Copying backups off the machine
is the operator's job; they contain password hashes and token verifiers.

### Backups are verified offline

`loginproxyctl backup verify DIR` reads the files directly, with no server
running: each file exists with the size and checksum in the manifest, is
a LoginProxy database of the recorded kind, passes `integrity_check`, has
the recorded schema version, and is not newer than this build supports.

### Restoration is a documented procedure, not a command

Restoring replaces live account data and is rare. docs/OPERATIONS.md
gives the steps: verify, stop the service, move the current databases
aside (with their `-wal` and `-shm` files), copy the backup's files into
place with mode 0600 and the service's owner, start. A restore command
would have to stop the service it is talking to; a procedure is clearer.

### Migrations

Unchanged in mechanism, now documented: each database records its kind
(`PRAGMA application_id`) and schema version (`PRAGMA user_version`); at
start-up LoginProxy applies the missing migrations in one transaction per
database; migrations are append-only and never edited once released; a
newer schema stops an older build. A downgrade is a restore of a backup
made before the upgrade. The upgrade procedure therefore starts with
`backup create`.

## Consequences

- A cron job or systemd timer running `loginproxyctl backup create
  --keep 14` is the whole backup set-up on the server.
- Backups made while sessions change are consistent per database, not
  across databases: a backup's sessions database may name a user created
  just after its realm database was copied. Sessions of unknown users are
  refused at validation, so this is harmless.
- Restoring a realm restores accounts deleted since the backup, with their
  UUIDs (unchanged from Milestone 7's warning).
