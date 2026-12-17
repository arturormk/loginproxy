package session

import (
	"context"

	"github.com/arturormk/loginproxy/internal/sqlitedb"
)

// Spec describes the sessions database, for backups and inspection.
func Spec() sqlitedb.Spec { return spec }

// Ping reads the database header, to check that the database is usable.
func (m *Manager) Ping(ctx context.Context) error { return sqlitedb.Ping(ctx, m.db) }

// Backup writes a consistent copy of the database to dest, which must not
// exist.
func (m *Manager) Backup(ctx context.Context, dest string) error {
	if err := m.FlushTouches(ctx); err != nil {
		return err
	}
	return sqlitedb.Backup(ctx, m.db, dest)
}

// ScopeCounts are the live sessions and access tokens of a session scope.
type ScopeCounts struct {
	Sessions, Tokens int
}

// Counts returns the live sessions and access tokens of every scope that
// has any. Sessions count as live until their idle or absolute expiry as
// fixed at creation; a tightened scope policy is not taken into account.
func (m *Manager) Counts(ctx context.Context) (map[string]ScopeCounts, error) {
	now := ms(m.now())
	out := map[string]ScopeCounts{}
	rows, err := m.db.QueryContext(ctx, `
		SELECT scope, count(*) FROM sessions
		WHERE revoked_at IS NULL AND expires_at > ? AND last_seen_at + idle_timeout > ?
		GROUP BY scope`, now, now)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var scope string
		var n int
		if err := rows.Scan(&scope, &n); err != nil {
			rows.Close()
			return nil, err
		}
		c := out[scope]
		c.Sessions = n
		out[scope] = c
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows, err = m.db.QueryContext(ctx, `
		SELECT scope, count(*) FROM access_tokens
		WHERE revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?)
		GROUP BY scope`, now)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var scope string
		var n int
		if err := rows.Scan(&scope, &n); err != nil {
			return nil, err
		}
		c := out[scope]
		c.Tokens = n
		out[scope] = c
	}
	return out, rows.Err()
}
