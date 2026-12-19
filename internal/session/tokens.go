package session

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/arturormk/loginproxy/internal/ids"
	"github.com/arturormk/loginproxy/internal/secret"
)

// Access tokens are opaque, long-lived bearer credentials for programmatic
// clients and service accounts (BLUEPRINT §18). Like sessions, they are
// bound to one session scope and stored only as hashes. A token's UUID is
// the stable session reference applications receive for every request made
// with it.

// accessTokenPrefix starts every access token: "lpt1_" and 43 base64url
// characters (32 random bytes).
const accessTokenPrefix = "lpt1_"

// IsAccessToken reports whether a bearer credential has the shape of a
// LoginProxy access token. Anything else belongs to the application.
func IsAccessToken(s string) bool { return strings.HasPrefix(s, accessTokenPrefix) }

// ErrNoToken means the access token does not designate a live token. It is
// the only outcome that may be treated as "invalid credential"; other
// errors are infrastructure failures.
var ErrNoToken = errors.New("no such access token")

// TokenError explains why a token could not be created.
type TokenError struct {
	Reason  string // unknown_scope, application_not_allowed, invalid_name, invalid_expiry
	Message string
}

func (e *TokenError) Error() string { return e.Message }

// AccessToken is an access token record. It never contains the secret.
type AccessToken struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Scope  string `json:"scope"`
	Realm  string `json:"realm"`
	UserID string `json:"user_id"`
	// Applications restricts the token; empty means every application of
	// the scope that accepts access tokens.
	Applications []string   `json:"applications"`
	CreatedAt    time.Time  `json:"created_at"`
	ExpiresAt    *time.Time `json:"expires_at,omitempty"` // nil: never
	LastUsedAt   *time.Time `json:"last_used_at,omitempty"`
	RevokedAt    *time.Time `json:"revoked_at,omitempty"`
	RevokeReason string     `json:"revoke_reason,omitempty"`
	// KeyID is the SSH key the token was obtained with (ADR 0021); empty
	// for tokens an administrator issued.
	KeyID  string `json:"key_id,omitempty"`
	Active bool   `json:"active"`
}

// Methods is how requests made with the token were authenticated, for
// X-Auth-Methods: "key" for tokens obtained with an SSH key, "token"
// otherwise.
func (t AccessToken) Methods() string {
	if t.KeyID != "" {
		return MethodKey
	}
	return MethodToken
}

// Authentication methods of access tokens.
const (
	MethodToken = "token"
	MethodKey   = "key"
)

// Allows reports whether the token may be used with an application.
func (t AccessToken) Allows(app string) bool {
	return len(t.Applications) == 0 || slices.Contains(t.Applications, app)
}

// TokenRequest describes a token to create.
type TokenRequest struct {
	Scope        string
	UserID       string
	Name         string
	Lifetime     time.Duration // zero: never expires
	Applications []string
	KeyID        string // the SSH key that obtained the token, if any
}

// Token lifetime and name limits.
const (
	MinTokenLifetime = time.Minute
	maxTokenName     = 100
)

// CreateToken issues an access token. The caller must have checked that
// the account exists and is active in the scope's realm. The secret is
// returned once and cannot be recovered.
func (m *Manager) CreateToken(ctx context.Context, req TokenRequest) (AccessToken, string, error) {
	pol, ok := m.policies[req.Scope]
	if !ok {
		return AccessToken{}, "", &TokenError{"unknown_scope", fmt.Sprintf("unknown session scope %q", req.Scope)}
	}
	if len(pol.TokenApps) == 0 {
		return AccessToken{}, "", &TokenError{"application_not_allowed",
			fmt.Sprintf("no application of session scope %q accepts access tokens", req.Scope)}
	}
	apps := slices.Clone(req.Applications)
	slices.Sort(apps)
	apps = slices.Compact(apps)
	for _, a := range apps {
		if !slices.Contains(pol.TokenApps, a) {
			return AccessToken{}, "", &TokenError{"application_not_allowed",
				fmt.Sprintf("application %q is not in session scope %q or does not accept access tokens", a, req.Scope)}
		}
	}
	name := strings.TrimSpace(req.Name)
	if len(name) > maxTokenName || strings.IndexFunc(name, func(r rune) bool { return !unicode.IsPrint(r) }) >= 0 {
		return AccessToken{}, "", &TokenError{"invalid_name", fmt.Sprintf("token names are at most %d printable characters", maxTokenName)}
	}
	if req.Lifetime < 0 || (req.Lifetime > 0 && req.Lifetime < MinTokenLifetime) {
		return AccessToken{}, "", &TokenError{"invalid_expiry", "token lifetime must be at least one minute"}
	}

	now := m.now()
	var exp sql.NullInt64
	if req.Lifetime > 0 {
		exp = sql.NullInt64{Int64: ms(now.Add(req.Lifetime)), Valid: true}
	}
	tok, hash := secret.New(accessTokenPrefix)
	id := ids.NewUUID()
	_, err := m.db.ExecContext(ctx, `
		INSERT INTO access_tokens (id, token_hash, name, scope, realm, user_id, applications, created_at, expires_at, key_id)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		id, hash, name, req.Scope, pol.Realm, req.UserID, strings.Join(apps, ","), ms(now), exp,
		sql.NullString{String: req.KeyID, Valid: req.KeyID != ""})
	if err != nil {
		return AccessToken{}, "", err
	}
	m.log.Info("access token created", "token_id", id, "realm", pol.Realm, "user_id", req.UserID, "scope", req.Scope)
	t, err := m.getToken(ctx, "id = ?", id)
	return t, tok, err
}

const tokenColumns = `id, name, scope, realm, user_id, applications, created_at, expires_at, last_used_at, revoked_at, revoke_reason, key_id`

func (m *Manager) scanToken(row interface{ Scan(...any) error }) (AccessToken, error) {
	var (
		t                  AccessToken
		apps               string
		created            int64
		exp, used, revoked sql.NullInt64
		reason, keyID      sql.NullString
	)
	err := row.Scan(&t.ID, &t.Name, &t.Scope, &t.Realm, &t.UserID, &apps, &created, &exp, &used, &revoked, &reason, &keyID)
	if errors.Is(err, sql.ErrNoRows) {
		return AccessToken{}, ErrNoToken
	}
	if err != nil {
		return AccessToken{}, err
	}
	t.Applications = []string{}
	if apps != "" {
		t.Applications = strings.Split(apps, ",")
	}
	t.CreatedAt = fromMS(created)
	t.ExpiresAt, t.LastUsedAt, t.RevokedAt = nullMS(exp), nullMS(used), nullMS(revoked)
	if p, ok := m.pending(touchToken, t.ID); ok && (t.LastUsedAt == nil || p.After(*t.LastUsedAt)) {
		t.LastUsedAt = &p
	}
	t.RevokeReason, t.KeyID = reason.String, keyID.String
	pol, ok := m.policies[t.Scope]
	t.Active = ok && pol.Realm == t.Realm && t.RevokedAt == nil &&
		(t.ExpiresAt == nil || m.now().Before(*t.ExpiresAt))
	return t, nil
}

func nullMS(v sql.NullInt64) *time.Time {
	if !v.Valid {
		return nil
	}
	t := fromMS(v.Int64)
	return &t
}

func (m *Manager) getToken(ctx context.Context, where string, args ...any) (AccessToken, error) {
	return m.scanToken(m.db.QueryRowContext(ctx, "SELECT "+tokenColumns+" FROM access_tokens WHERE "+where, args...))
}

// Token returns an access token by ID, live or not.
func (m *Manager) Token(ctx context.Context, id string) (AccessToken, error) {
	if _, err := ids.ParseUUID(id); err != nil {
		return AccessToken{}, ErrNoToken
	}
	return m.getToken(ctx, "id = ?", id)
}

// ValidateToken returns the live access token a secret designates and
// records its use. Scope and application restrictions are the caller's to
// check.
func (m *Manager) ValidateToken(ctx context.Context, token string) (AccessToken, error) {
	hash, ok := secret.Hash(accessTokenPrefix, token)
	if !ok {
		return AccessToken{}, ErrNoToken
	}
	t, err := m.getToken(ctx, "token_hash = ?", hash)
	if err != nil {
		return AccessToken{}, err
	}
	if !t.Active {
		return AccessToken{}, ErrNoToken
	}
	now := m.now()
	if t.LastUsedAt == nil || now.Sub(*t.LastUsedAt) >= m.touchEvery {
		m.touch(touchToken, t.ID, now)
		t.LastUsedAt = &now
	}
	return t, nil
}

// RevokeToken ends one access token. Revoking a revoked token is not an
// error.
func (m *Manager) RevokeToken(ctx context.Context, id, reason string) error {
	if _, err := ids.ParseUUID(id); err != nil {
		return ErrNoToken
	}
	res, err := m.db.ExecContext(ctx,
		"UPDATE access_tokens SET revoked_at = coalesce(revoked_at, ?), revoke_reason = coalesce(revoke_reason, ?) WHERE id = ?",
		ms(m.now()), reason, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNoToken
	}
	m.log.Info("access token revoked", "token_id", id, "reason", reason)
	return nil
}

// RevokeUserTokens ends every live access token of a user in a realm.
func (m *Manager) RevokeUserTokens(ctx context.Context, realm, userID, reason string) (int, error) {
	now := ms(m.now())
	res, err := m.db.ExecContext(ctx, `
		UPDATE access_tokens SET revoked_at = ?, revoke_reason = ?
		WHERE realm = ? AND user_id = ? AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?)`,
		now, reason, realm, userID, now)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	if n > 0 {
		m.log.Info("user access tokens revoked", "realm", realm, "user_id", userID, "count", n, "reason", reason)
	}
	return int(n), nil
}

// RevokeKeyTokens ends every live access token obtained with an SSH key.
func (m *Manager) RevokeKeyTokens(ctx context.Context, realm, keyID, reason string) (int, error) {
	now := ms(m.now())
	res, err := m.db.ExecContext(ctx, `
		UPDATE access_tokens SET revoked_at = ?, revoke_reason = ?
		WHERE realm = ? AND key_id = ? AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?)`,
		now, reason, realm, keyID, now)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	if n > 0 {
		m.log.Info("access tokens of SSH key revoked", "realm", realm, "key_id", keyID, "count", n, "reason", reason)
	}
	return int(n), nil
}

// Tokens lists matching access tokens, newest first.
func (m *Manager) Tokens(ctx context.Context, f Filter) ([]AccessToken, error) {
	q := "SELECT " + tokenColumns + " FROM access_tokens WHERE 1 = 1"
	var args []any
	if f.Realm != "" {
		q += " AND realm = ?"
		args = append(args, f.Realm)
	}
	if f.UserID != "" {
		q += " AND user_id = ?"
		args = append(args, f.UserID)
	}
	q += " ORDER BY created_at DESC"
	rows, err := m.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AccessToken{}
	for rows.Next() {
		t, err := m.scanToken(rows)
		if err != nil {
			return nil, err
		}
		if t.Active || f.Inactive {
			out = append(out, t)
		}
	}
	return out, rows.Err()
}

// ActiveTokenCounts returns the number of live access tokens per user in a
// realm.
func (m *Manager) ActiveTokenCounts(ctx context.Context, realm string) (map[string]int, error) {
	list, err := m.Tokens(ctx, Filter{Realm: realm})
	if err != nil {
		return nil, err
	}
	counts := map[string]int{}
	for _, t := range list {
		counts[t.UserID]++
	}
	return counts, nil
}
