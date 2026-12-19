// Package session manages authenticated sessions (BLUEPRINT §9, §17).
//
// A session has a public UUID, which applications see, and a secret token,
// which only the client holds. The database stores a SHA-256 hash of the
// token, never the token itself.
package session

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/arturormk/loginproxy/internal/config"
	"github.com/arturormk/loginproxy/internal/ids"
	"github.com/arturormk/loginproxy/internal/secret"
	"github.com/arturormk/loginproxy/internal/sqlitedb"
)

var spec = sqlitedb.Spec{
	ApplicationID: 0x4C505353, // "LPSS"
	Kind:          "sessions",
	Migrations: []string{
		// 1: sessions.
		`
		CREATE TABLE sessions (
			id            TEXT PRIMARY KEY,
			token_hash    BLOB NOT NULL UNIQUE,
			scope         TEXT NOT NULL,
			realm         TEXT NOT NULL,
			user_id       TEXT NOT NULL,
			remember      INTEGER NOT NULL CHECK (remember IN (0, 1)),
			created_at    INTEGER NOT NULL,
			last_seen_at  INTEGER NOT NULL,
			idle_timeout  INTEGER NOT NULL,  -- milliseconds, fixed at creation
			expires_at    INTEGER NOT NULL,  -- absolute expiry, fixed at creation
			rotated_at    INTEGER,
			revoked_at    INTEGER,
			revoke_reason TEXT
		) STRICT;
		CREATE INDEX sessions_user ON sessions (realm, user_id);
		CREATE INDEX sessions_expiry ON sessions (expires_at);
		`,
		// 2: access tokens (Milestone 4).
		`
		CREATE TABLE access_tokens (
			id            TEXT PRIMARY KEY,
			token_hash    BLOB NOT NULL UNIQUE,
			name          TEXT NOT NULL,
			scope         TEXT NOT NULL,
			realm         TEXT NOT NULL,
			user_id       TEXT NOT NULL,
			applications  TEXT NOT NULL,     -- comma-separated; empty: every token application of the scope
			created_at    INTEGER NOT NULL,
			expires_at    INTEGER,           -- NULL: never
			last_used_at  INTEGER,
			revoked_at    INTEGER,
			revoke_reason TEXT
		) STRICT;
		CREATE INDEX access_tokens_user ON access_tokens (realm, user_id);
		`,
		// 3: application API keys (Milestone 5).
		`
		CREATE TABLE application_keys (
			id            TEXT PRIMARY KEY,
			key_hash      BLOB NOT NULL UNIQUE,
			application   TEXT NOT NULL,
			name          TEXT NOT NULL,
			created_at    INTEGER NOT NULL,
			last_used_at  INTEGER,
			revoked_at    INTEGER,
			revoke_reason TEXT
		) STRICT;
		CREATE INDEX application_keys_app ON application_keys (application);
		`,
		// 4: session variables (Milestone 6).
		`
		CREATE TABLE session_variables (
			session_id  TEXT NOT NULL REFERENCES sessions (id) ON DELETE CASCADE,
			application TEXT NOT NULL,
			data        TEXT NOT NULL,     -- compact JSON object
			version     INTEGER NOT NULL,
			updated_at  INTEGER NOT NULL,
			PRIMARY KEY (session_id, application)
		) STRICT, WITHOUT ROWID;
		`,
		// 5: multi-factor authentication (ADR 0020). Sessions record how
		// they were authenticated; existing ones were by password.
		`
		ALTER TABLE sessions ADD COLUMN methods TEXT NOT NULL DEFAULT 'pwd';

		-- A login or registration between its steps: the user has passed
		-- the first factor and must still give a code, or enroll. It is
		-- not an identity. Only the hash of its token is stored.
		CREATE TABLE pending_authentications (
			id            TEXT PRIMARY KEY,
			token_hash    BLOB NOT NULL UNIQUE,
			scope         TEXT NOT NULL,
			realm         TEXT NOT NULL,
			user_id       TEXT NOT NULL,
			application   TEXT NOT NULL,
			operation     TEXT NOT NULL,
			stage         TEXT NOT NULL,
			methods       TEXT NOT NULL,
			remember      INTEGER NOT NULL CHECK (remember IN (0, 1)),
			attempts_left INTEGER NOT NULL,
			data          BLOB,              -- sealed by the realm's MFA key
			created_at    INTEGER NOT NULL,
			expires_at    INTEGER NOT NULL
		) STRICT;
		CREATE INDEX pending_authentications_expiry ON pending_authentications (expires_at);

		-- Recovery codes issued at enrollment, sealed, shown once to the
		-- session the enrollment started.
		CREATE TABLE recovery_code_reveals (
			session_id TEXT PRIMARY KEY REFERENCES sessions (id) ON DELETE CASCADE,
			data       BLOB NOT NULL,
			expires_at INTEGER NOT NULL
		) STRICT;
		`,
		// 6: access tokens obtained with an SSH key (ADR 0021) record the
		// key, so that removing it revokes them.
		`
		ALTER TABLE access_tokens ADD COLUMN key_id TEXT;
		CREATE INDEX access_tokens_key ON access_tokens (key_id) WHERE key_id IS NOT NULL;
		`,
	},
}

// Policy holds the lifetime rules of a session scope.
type Policy struct {
	Realm            string
	Idle             time.Duration
	Absolute         time.Duration
	RememberIdle     time.Duration // zero: remember me disabled
	RememberAbsolute time.Duration
	// TokenApps lists the applications of the scope that accept access
	// tokens.
	TokenApps []string
}

func (p Policy) limits(remember bool) (idle, absolute time.Duration) {
	if remember && p.RememberAbsolute > 0 {
		return p.RememberIdle, p.RememberAbsolute
	}
	return p.Idle, p.Absolute
}

// Session is a session record. It never contains the token.
type Session struct {
	ID         string    `json:"id"`
	Scope      string    `json:"scope"`
	Realm      string    `json:"realm"`
	UserID     string    `json:"user_id"`
	Remember   bool      `json:"remember"`
	CreatedAt  time.Time `json:"created_at"`
	LastSeenAt time.Time `json:"last_seen_at"`
	ExpiresAt  time.Time `json:"expires_at"` // effective expiry, idle or absolute
	// AbsoluteExpiresAt is the latest the session can last with activity.
	AbsoluteExpiresAt time.Time  `json:"absolute_expires_at"`
	RotatedAt         *time.Time `json:"rotated_at,omitempty"`
	RevokedAt         *time.Time `json:"revoked_at,omitempty"`
	RevokeReason      string     `json:"revoke_reason,omitempty"`
	Active            bool       `json:"active"`
	// Methods lists how the session was authenticated, in the terms of
	// RFC 8176 where it has them: pwd, otp, rec (a recovery code).
	Methods []string `json:"methods"`

	idle     time.Duration
	absolute time.Time
}

// Revocation reasons.
const (
	ReasonLogout         = "logout"
	ReasonLogoutAll      = "logout_all"
	ReasonRelogin        = "relogin"
	ReasonPasswordChange = "password_change"
	ReasonPasswordReset  = "password_reset"
	ReasonUserDisabled   = "user_disabled"
	ReasonUserDeleted    = "user_deleted"
	ReasonAdmin          = "admin"
	ReasonMFAReset       = "mfa_reset"
	ReasonMFAReplaced    = "mfa_replaced"
	ReasonKeyRemoved     = "key_removed"
	ReasonPasskeyRemoved = "passkey_removed"
)

// ErrNoSession means the token or ID does not designate a live session:
// it is unknown, malformed, expired, revoked, or belongs to another scope.
// It is the only outcome that may be treated as "not authenticated";
// every other error is an infrastructure failure.
var ErrNoSession = errors.New("no such session")

// Manager creates, validates and revokes sessions.
type Manager struct {
	db       *sql.DB
	policies map[string]Policy
	log      *slog.Logger

	// touchEvery limits last-seen updates to one per session per
	// interval; touch.go batches their writes.
	touchEvery time.Duration
	t          *touches
	now        func() time.Time
}

// Open opens or creates the sessions database.
func Open(ctx context.Context, path string, policies map[string]Policy, logger *slog.Logger) (*Manager, bool, error) {
	db, created, err := sqlitedb.Open(ctx, path, spec)
	if err != nil {
		return nil, false, err
	}
	if logger == nil {
		logger = slog.Default()
	}
	m := &Manager{
		db:         db,
		policies:   policies,
		log:        logger.With("component", "sessions"),
		touchEvery: time.Minute,
		t:          newTouches(),
		now:        func() time.Time { return time.Now().UTC() },
	}
	go m.runFlusher(defaultFlushEvery)
	return m, created, nil
}

// Close writes pending last-use times and closes the database. Closing
// again does nothing.
func (m *Manager) Close() error {
	m.t.closeOnce.Do(func() {
		close(m.t.stop)
		<-m.t.done
		if err := m.FlushTouches(context.Background()); err != nil {
			m.log.Error("writing last-use times failed at close", "err", err)
		}
	})
	return m.db.Close()
}

// Policy returns the policy of a scope.
func (m *Manager) Policy(scope string) (Policy, bool) {
	p, ok := m.policies[scope]
	return p, ok
}

// Tokens are "lps1_" followed by 32 random bytes in unpadded base64url.
const (
	tokenPrefix = "lps1_"
	tokenLen    = len(tokenPrefix) + 43
)

func newToken() (string, []byte) { return secret.New(tokenPrefix) }

// hashToken validates a session token's shape and returns its hash.
func hashToken(t string) ([]byte, bool) { return secret.Hash(tokenPrefix, t) }

// Create starts a new session for a user authenticated by password and
// returns it with its token. remember is honoured only if the scope
// permits it.
func (m *Manager) Create(ctx context.Context, scope, userID string, remember bool) (Session, string, error) {
	return m.CreateWith(ctx, scope, userID, remember, []string{MethodPassword})
}

// Authentication methods recorded on sessions (ADR 0020).
const (
	MethodPassword     = "pwd"
	MethodOTP          = "otp"
	MethodRecoveryCode = "rec"
	// MethodPasskey is proof of possession of a passkey (RFC 8176 "pop").
	MethodPasskey = "pop"
)

// CreateWith is Create for a session authenticated by the given methods.
func (m *Manager) CreateWith(ctx context.Context, scope, userID string, remember bool, methods []string) (Session, string, error) {
	if len(methods) == 0 {
		return Session{}, "", errors.New("a session needs at least one authentication method")
	}
	pol, ok := m.policies[scope]
	if !ok {
		return Session{}, "", fmt.Errorf("unknown session scope %q", scope)
	}
	remember = remember && pol.RememberAbsolute > 0
	idle, absolute := pol.limits(remember)
	now := m.now()
	token, hash := newToken()
	id := ids.NewUUID()
	_, err := m.db.ExecContext(ctx, `
		INSERT INTO sessions (id, token_hash, scope, realm, user_id, remember, created_at, last_seen_at, idle_timeout, expires_at, methods)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		id, hash, scope, pol.Realm, userID, remember, ms(now), ms(now), idle.Milliseconds(), ms(now.Add(absolute)),
		strings.Join(methods, ","))
	if err != nil {
		return Session{}, "", err
	}
	s, err := m.get(ctx, "id = ?", id)
	return s, token, err
}

const columns = `id, scope, realm, user_id, remember, created_at, last_seen_at, idle_timeout, expires_at, rotated_at, revoked_at, revoke_reason, methods`

func (m *Manager) scan(row interface{ Scan(...any) error }) (Session, error) {
	var (
		s                        Session
		created, seen, idle, exp int64
		rotated, revoked         sql.NullInt64
		reason                   sql.NullString
		methods                  string
	)
	err := row.Scan(&s.ID, &s.Scope, &s.Realm, &s.UserID, &s.Remember, &created, &seen, &idle, &exp, &rotated, &revoked, &reason, &methods)
	if errors.Is(err, sql.ErrNoRows) {
		return Session{}, ErrNoSession
	}
	if err != nil {
		return Session{}, err
	}
	s.CreatedAt, s.LastSeenAt = fromMS(created), fromMS(seen)
	s.idle, s.absolute = time.Duration(idle)*time.Millisecond, fromMS(exp)
	if rotated.Valid {
		t := fromMS(rotated.Int64)
		s.RotatedAt = &t
	}
	if revoked.Valid {
		t := fromMS(revoked.Int64)
		s.RevokedAt = &t
	}
	s.RevokeReason = reason.String
	s.Methods = splitMethods(methods)
	if p, ok := m.pending(touchSession, s.ID); ok && p.After(s.LastSeenAt) {
		s.LastSeenAt = p
	}
	m.evaluate(&s)
	return s, nil
}

// evaluate computes the effective expiry and activity of a session. The
// limits fixed at creation and the scope's current limits both apply; the
// stricter wins (BLUEPRINT §17), so tightening a policy takes effect on
// existing sessions, while relaxing it does not extend them.
func (m *Manager) evaluate(s *Session) {
	idle, absolute := s.idle, s.absolute
	pol, ok := m.policies[s.Scope]
	if ok && pol.Realm == s.Realm {
		ci, ca := pol.limits(s.Remember)
		idle = min(idle, ci)
		if t := s.CreatedAt.Add(ca); t.Before(absolute) {
			absolute = t
		}
	}
	exp := s.LastSeenAt.Add(idle)
	if absolute.Before(exp) {
		exp = absolute
	}
	s.ExpiresAt = exp
	s.AbsoluteExpiresAt = absolute
	s.Active = ok && pol.Realm == s.Realm && s.RevokedAt == nil && m.now().Before(exp)
}

func (m *Manager) get(ctx context.Context, where string, args ...any) (Session, error) {
	return m.scan(m.db.QueryRowContext(ctx, "SELECT "+columns+" FROM sessions WHERE "+where, args...))
}

// Get returns a session by ID, live or not.
func (m *Manager) Get(ctx context.Context, id string) (Session, error) {
	if _, err := ids.ParseUUID(id); err != nil {
		return Session{}, ErrNoSession
	}
	return m.get(ctx, "id = ?", id)
}

// Validate returns the live session of scope that token designates, and
// records the access.
func (m *Manager) Validate(ctx context.Context, scope, token string) (Session, error) {
	hash, ok := hashToken(token)
	if !ok {
		return Session{}, ErrNoSession
	}
	s, err := m.get(ctx, "token_hash = ?", hash)
	if err != nil {
		return Session{}, err
	}
	if s.Scope != scope || !s.Active {
		return Session{}, ErrNoSession
	}
	now := m.now()
	if now.Sub(s.LastSeenAt) >= m.touchEvery {
		m.touch(touchSession, s.ID, now)
		s.LastSeenAt = now
		m.evaluate(&s)
	}
	return s, nil
}

// Rotate replaces the token of a live session, keeping its ID. The old
// token stops working immediately.
func (m *Manager) Rotate(ctx context.Context, id string) (Session, string, error) {
	token, hash := newToken()
	now := m.now()
	res, err := m.db.ExecContext(ctx,
		"UPDATE sessions SET token_hash = ?, rotated_at = ?, last_seen_at = ? WHERE id = ? AND revoked_at IS NULL",
		hash, ms(now), ms(now), id)
	if err != nil {
		return Session{}, "", err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return Session{}, "", ErrNoSession
	}
	s, err := m.get(ctx, "id = ?", id)
	if err == nil && !s.Active {
		err = ErrNoSession
	}
	return s, token, err
}

// Revoke ends one session. Revoking an already revoked session is not an
// error.
func (m *Manager) Revoke(ctx context.Context, id, reason string) error {
	if _, err := ids.ParseUUID(id); err != nil {
		return ErrNoSession
	}
	res, err := m.db.ExecContext(ctx,
		"UPDATE sessions SET revoked_at = coalesce(revoked_at, ?), revoke_reason = coalesce(revoke_reason, ?) WHERE id = ?",
		ms(m.now()), reason, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNoSession
	}
	m.dropVariables(ctx, "id = ?", id)
	m.log.Info("session revoked", "session_id", id, "reason", reason)
	return nil
}

// RevokeUser ends every session of a user in a realm, except exceptID if
// it is not empty, and returns how many were revoked. It also cancels the
// user's pending authentications (ADR 0020): whatever made the sessions
// end, such as a leaked password or a reset factor, applies to logins
// still in progress.
func (m *Manager) RevokeUser(ctx context.Context, realm, userID, exceptID, reason string) (int, error) {
	if _, err := m.db.ExecContext(ctx,
		"DELETE FROM pending_authentications WHERE realm = ? AND user_id = ?", realm, userID); err != nil {
		return 0, err
	}
	res, err := m.db.ExecContext(ctx,
		"UPDATE sessions SET revoked_at = ?, revoke_reason = ? WHERE realm = ? AND user_id = ? AND id != ? AND revoked_at IS NULL AND expires_at > ?",
		ms(m.now()), reason, realm, userID, exceptID, ms(m.now()))
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	if n > 0 {
		m.dropVariables(ctx, "realm = ? AND user_id = ?", realm, userID)
		m.log.Info("user sessions revoked", "realm", realm, "user_id", userID, "count", n, "reason", reason)
	}
	return int(n), nil
}

// Filter selects sessions to list.
type Filter struct {
	Realm    string
	UserID   string
	Inactive bool // include expired and revoked sessions still stored
}

// List returns matching sessions, newest first.
func (m *Manager) List(ctx context.Context, f Filter) ([]Session, error) {
	q := "SELECT " + columns + " FROM sessions WHERE 1 = 1"
	var args []any
	if f.Realm != "" {
		q += " AND realm = ?"
		args = append(args, f.Realm)
	}
	if f.UserID != "" {
		q += " AND user_id = ?"
		args = append(args, f.UserID)
	}
	if !f.Inactive {
		q += " AND revoked_at IS NULL AND expires_at > ?"
		args = append(args, ms(m.now()))
	}
	q += " ORDER BY created_at DESC"
	rows, err := m.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Session{}
	for rows.Next() {
		s, err := m.scan(rows)
		if err != nil {
			return nil, err
		}
		if s.Active || f.Inactive {
			out = append(out, s)
		}
	}
	return out, rows.Err()
}

// ActiveCounts returns the number of live sessions per user in a realm.
func (m *Manager) ActiveCounts(ctx context.Context, realm string) (map[string]int, error) {
	list, err := m.List(ctx, Filter{Realm: realm})
	if err != nil {
		return nil, err
	}
	counts := map[string]int{}
	for _, s := range list {
		counts[s.UserID]++
	}
	return counts, nil
}

// Purge deletes records of sessions and access tokens that ended (expired or were revoked)
// more than retain ago, and returns how many were deleted. Expiry here is
// the absolute expiry; idle-expired sessions are purged once that passes
// too, which keeps the query simple and indexable.
//
// Session variables are not retained: those of every ended session,
// including idle-expired ones, are deleted at once (not counted).
func (m *Manager) Purge(ctx context.Context, retain time.Duration) (int, error) {
	// Idle expiry is judged from the stored last-seen times.
	if err := m.FlushTouches(ctx); err != nil {
		return 0, err
	}
	if _, err := m.dropEndedVariables(ctx); err != nil {
		return 0, err
	}
	cutoff := ms(m.now().Add(-retain))
	res, err := m.db.ExecContext(ctx,
		"DELETE FROM sessions WHERE expires_at < ? OR revoked_at < ?", cutoff, cutoff)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	res, err = m.db.ExecContext(ctx,
		"DELETE FROM access_tokens WHERE expires_at < ? OR revoked_at < ?", cutoff, cutoff)
	if err != nil {
		return int(n), err
	}
	t, _ := res.RowsAffected()
	if err := m.purgePending(ctx); err != nil {
		return int(n + t), err
	}
	return int(n + t), nil
}

// RunPurger purges old session records every interval until ctx ends.
func (m *Manager) RunPurger(ctx context.Context, interval, retain time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			n, err := m.Purge(ctx, retain)
			switch {
			case err != nil && ctx.Err() == nil:
				m.log.Error("purging sessions failed", "err", err)
			case n > 0:
				m.log.Info("purged ended sessions and access tokens", "count", n)
			}
		}
	}
}

func ms(t time.Time) int64     { return t.UnixMilli() }
func fromMS(v int64) time.Time { return time.UnixMilli(v).UTC() }

// PoliciesFromConfig derives the session policies of every configured scope.
func PoliciesFromConfig(cfg *config.Config) map[string]Policy {
	out := make(map[string]Policy, len(cfg.SessionScopes))
	for name, sc := range cfg.SessionScopes {
		pol := Policy{
			Realm:            sc.Realm,
			Idle:             sc.IdleTimeout.D(),
			Absolute:         sc.AbsoluteTimeout.D(),
			RememberIdle:     sc.RememberMeIdleTimeout.D(),
			RememberAbsolute: sc.RememberMe.D(),
		}
		for _, app := range slices.Sorted(maps.Keys(cfg.Applications)) {
			if a := cfg.Applications[app]; a.SessionScope == name && a.AccessTokens {
				pol.TokenApps = append(pol.TokenApps, app)
			}
		}
		out[name] = pol
	}
	return out
}
