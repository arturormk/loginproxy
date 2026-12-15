# ADR 0005 — Realm storage and user identity

- Status: accepted
- Date: 2026-12-16

## Context

BLUEPRINT §6.3, §8 and §29 require the following:

- Realms are isolated account populations.
- Each account has a permanent UUID that is never reassigned.
- Usernames are unique within a realm.
- SQLite is the initial storage.

## Decision

### One SQLite database per realm

- Each realm has its own file (`realms.<name>.database`), opened with
  `modernc.org/sqlite`. It is pure Go, so builds stay `CGO_ENABLED=0`.
- Connection settings: WAL journal, `synchronous=FULL` (account changes are
  rare and must be durable), `foreign_keys=ON`, `busy_timeout=5000`, and
  `BEGIN IMMEDIATE` for write transactions, so concurrent writers queue
  instead of failing on lock upgrade.
- **File safety:**
  - A missing database is created with mode 0600, in a directory created
    with mode 0700. SQLite gives its `-wal` and `-shm` files the same mode.
  - Start-up logs a warning if an existing database is accessible to group
    or others.
  - Creating a new database is logged at warning level, so a mistyped path
    is noticed.
- **Ownership:**
  - Every database is stamped with `PRAGMA application_id = 0x4C50524D`
    ("LPRM") and records its realm name in `realm_meta`.
  - LoginProxy refuses databases with another application ID, a non-empty
    database without its ID, and its own databases recorded under another
    realm name. A configuration mistake therefore cannot merge or swap
    realms.
  - Two realms may not share a database path, and no database may share a
    path with a socket.
- **Migrations** are an append-only list. `PRAGMA user_version` records how
  many have run. All pending migrations run in one transaction at start-up.
  A database newer than the binary is refused.

### Schema (migration 1)

- `users`:
  - `id` (UUID, primary key)
  - `username` (as entered) and `username_key` (lower-case, `UNIQUE`)
  - `password_hash` (PHC string, `NULL` = no password)
  - `status` (`active` | `disabled`)
  - creation, update, password-change and last-login timestamps (Unix
    milliseconds)
- `deleted_users`: the UUID and deletion time of every deleted account.
- All tables are `STRICT`.

### User identity

- UUIDs are version 4, 122 random bits from `crypto/rand`, in canonical
  lower-case form. Only that exact form is accepted as input.
- Creation runs in one transaction that checks `deleted_users` and the
  primary key, retrying with a new UUID on collision. A UUID is therefore
  never reassigned, even in the astronomically unlikely event of a repeat.
  Uniqueness across realms rests on the 122-bit randomness; realms live in
  separate files and are deliberately not cross-checked.
- Rename, password change, disable and enable never touch the UUID.
- Deletion removes the row and records the UUID in `deleted_users`, in the
  same transaction.

### Usernames

- Usernames are 3–64 characters by default (configurable within 1–254). They
  may contain ASCII letters, digits and `. _ - @ +`, and must start and end
  with a letter or digit. This admits email-shaped names without implying
  they are emails (§3.3).
- ASCII-only rules out homoglyphs and invisible characters, and no Unicode
  normalisation is needed to compare names.
- Uniqueness is case-insensitive; the original spelling is kept for display.

## Consequences

- Renaming a realm requires an explicit migration step (not yet provided).
  Simply editing the configuration is refused, which is the intent.
- Session data (Milestone 3) goes in a separate database. Only the account
  facts of a realm live in the realm database.
- Unicode usernames are not supported. If ever needed, they require a
  separate decision about confusable characters.
