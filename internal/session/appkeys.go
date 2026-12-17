package session

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"

	"github.com/arturormk/loginproxy/internal/ids"
	"github.com/arturormk/loginproxy/internal/secret"
)

// Application keys authenticate applications to the internal application
// API (BLUEPRINT §28). They are service credentials, unrelated to any user:
// a key identifies an application, and the application's capabilities come
// from the configuration. Only their SHA-256 is stored.

// AppKeyPrefix starts every application key: "lpk1_" and 43 base64url
// characters (32 random bytes).
const AppKeyPrefix = "lpk1_"

// ErrNoAppKey means the key does not designate a live application key.
var ErrNoAppKey = errors.New("no such application key")

// AppKey is an application key record. It never contains the secret.
type AppKey struct {
	ID           string     `json:"id"`
	Application  string     `json:"application"`
	Name         string     `json:"name"`
	CreatedAt    time.Time  `json:"created_at"`
	LastUsedAt   *time.Time `json:"last_used_at,omitempty"`
	RevokedAt    *time.Time `json:"revoked_at,omitempty"`
	RevokeReason string     `json:"revoke_reason,omitempty"`
	Active       bool       `json:"active"`
}

// CreateAppKey issues a key for an application. The caller must have
// checked that the application exists. The secret is returned once.
func (m *Manager) CreateAppKey(ctx context.Context, app, name string) (AppKey, string, error) {
	name = strings.TrimSpace(name)
	if len(name) > maxTokenName || strings.IndexFunc(name, func(r rune) bool { return !unicode.IsPrint(r) }) >= 0 {
		return AppKey{}, "", &TokenError{"invalid_name", fmt.Sprintf("key names are at most %d printable characters", maxTokenName)}
	}
	key, hash := secret.New(AppKeyPrefix)
	id := ids.NewUUID()
	if _, err := m.db.ExecContext(ctx,
		"INSERT INTO application_keys (id, key_hash, application, name, created_at) VALUES (?, ?, ?, ?, ?)",
		id, hash, app, name, ms(m.now())); err != nil {
		return AppKey{}, "", err
	}
	m.log.Info("application key created", "key_id", id, "application", app)
	k, err := m.AppKey(ctx, id)
	return k, key, err
}

const appKeyColumns = `id, application, name, created_at, last_used_at, revoked_at, revoke_reason`

func (m *Manager) scanAppKey(row interface{ Scan(...any) error }) (AppKey, error) {
	var (
		k             AppKey
		created       int64
		used, revoked sql.NullInt64
		reason        sql.NullString
	)
	err := row.Scan(&k.ID, &k.Application, &k.Name, &created, &used, &revoked, &reason)
	if errors.Is(err, sql.ErrNoRows) {
		return AppKey{}, ErrNoAppKey
	}
	if err != nil {
		return AppKey{}, err
	}
	k.CreatedAt = fromMS(created)
	k.LastUsedAt, k.RevokedAt = nullMS(used), nullMS(revoked)
	if p, ok := m.pending(touchKey, k.ID); ok && (k.LastUsedAt == nil || p.After(*k.LastUsedAt)) {
		k.LastUsedAt = &p
	}
	k.RevokeReason = reason.String
	k.Active = k.RevokedAt == nil
	return k, nil
}

// AppKey returns a key by ID, live or not.
func (m *Manager) AppKey(ctx context.Context, id string) (AppKey, error) {
	if _, err := ids.ParseUUID(id); err != nil {
		return AppKey{}, ErrNoAppKey
	}
	return m.scanAppKey(m.db.QueryRowContext(ctx, "SELECT "+appKeyColumns+" FROM application_keys WHERE id = ?", id))
}

// ValidateAppKey returns the live key a secret designates and records its
// use.
func (m *Manager) ValidateAppKey(ctx context.Context, key string) (AppKey, error) {
	hash, ok := secret.Hash(AppKeyPrefix, key)
	if !ok {
		return AppKey{}, ErrNoAppKey
	}
	k, err := m.scanAppKey(m.db.QueryRowContext(ctx, "SELECT "+appKeyColumns+" FROM application_keys WHERE key_hash = ?", hash))
	if err != nil {
		return AppKey{}, err
	}
	if !k.Active {
		return AppKey{}, ErrNoAppKey
	}
	now := m.now()
	if k.LastUsedAt == nil || now.Sub(*k.LastUsedAt) >= m.touchEvery {
		m.touch(touchKey, k.ID, now)
		k.LastUsedAt = &now
	}
	return k, nil
}

// RevokeAppKey ends a key. Revoking it again is not an error.
func (m *Manager) RevokeAppKey(ctx context.Context, id, reason string) error {
	if _, err := ids.ParseUUID(id); err != nil {
		return ErrNoAppKey
	}
	res, err := m.db.ExecContext(ctx,
		"UPDATE application_keys SET revoked_at = coalesce(revoked_at, ?), revoke_reason = coalesce(revoke_reason, ?) WHERE id = ?",
		ms(m.now()), reason, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNoAppKey
	}
	m.log.Info("application key revoked", "key_id", id, "reason", reason)
	return nil
}

// AppKeys lists keys, newest first. An empty app matches every
// application; inactive includes revoked keys.
func (m *Manager) AppKeys(ctx context.Context, app string, inactive bool) ([]AppKey, error) {
	q := "SELECT " + appKeyColumns + " FROM application_keys WHERE 1 = 1"
	var args []any
	if app != "" {
		q += " AND application = ?"
		args = append(args, app)
	}
	if !inactive {
		q += " AND revoked_at IS NULL"
	}
	rows, err := m.db.QueryContext(ctx, q+" ORDER BY created_at DESC, id", args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AppKey{}
	for rows.Next() {
		k, err := m.scanAppKey(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, rows.Err()
}
