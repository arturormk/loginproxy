package session

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"

	"github.com/arturormk/loginproxy/internal/ids"
	"github.com/arturormk/loginproxy/internal/secret"
)

// Pending authentications (ADR 0020) hold a login or registration between
// its steps: the user has passed the first factor and must still give a
// code, or enroll an authenticator. They are not identities, expire
// quickly, allow a few attempts, and are used once.

// Stages of a pending authentication.
const (
	StageTOTP           = "totp"
	StageTOTPEnrollment = "totp_enrollment"
	// StageSecondFactor is the second step of a login by an account that
	// has passkeys: a TOTP code or a passkey (ADR 0022).
	StageSecondFactor = "second_factor"
	// StageFactorEnrollment is an enrollment in a realm with passkeys: an
	// authenticator app or a passkey.
	StageFactorEnrollment = "factor_enrollment"
)

// IsSecondStep reports whether stage waits for a second factor.
func IsSecondStep(stage string) bool { return stage == StageTOTP || stage == StageSecondFactor }

// IsEnrollment reports whether stage waits for a factor to be enrolled.
func IsEnrollment(stage string) bool {
	return stage == StageTOTPEnrollment || stage == StageFactorEnrollment
}

// Limits of a pending authentication.
const (
	PendingLifetime = 5 * time.Minute
	PendingAttempts = 5
	// RevealLifetime is how long recovery codes stay available, once, to
	// the session an enrollment started.
	RevealLifetime = 10 * time.Minute
)

const pendingPrefix = "lpp1_"

// ErrNoPending means the token does not designate a usable pending
// authentication: unknown, malformed, expired, used up or of another scope.
var ErrNoPending = errors.New("no such pending authentication")

// Pending is a pending authentication. It never contains its token.
type Pending struct {
	ID          string
	Scope       string
	Realm       string
	UserID      string
	Application string
	// Operation is the endpoint that started it, and the only one that
	// may complete it.
	Operation    string
	Stage        string
	Methods      []string // passed so far
	Remember     bool
	AttemptsLeft int
	// Data is sealed by the realm, for example a secret being enrolled.
	Data      []byte
	CreatedAt time.Time
	ExpiresAt time.Time
}

const pendingColumns = `id, scope, realm, user_id, application, operation, stage, methods, remember,
	attempts_left, data, created_at, expires_at`

func scanPending(row *sql.Row) (Pending, error) {
	var (
		p                Pending
		methods          string
		created, expires int64
	)
	err := row.Scan(&p.ID, &p.Scope, &p.Realm, &p.UserID, &p.Application, &p.Operation, &p.Stage, &methods,
		&p.Remember, &p.AttemptsLeft, &p.Data, &created, &expires)
	if errors.Is(err, sql.ErrNoRows) {
		return Pending{}, ErrNoPending
	}
	if err != nil {
		return Pending{}, err
	}
	p.Methods = splitMethods(methods)
	p.CreatedAt, p.ExpiresAt = fromMS(created), fromMS(expires)
	return p, nil
}

// CreatePending stores a new pending authentication and returns its
// token. The caller sets ID, so that it can seal Data to it beforehand;
// lifetime and attempts are set here.
func (m *Manager) CreatePending(ctx context.Context, p Pending) (Pending, string, error) {
	if _, err := ids.ParseUUID(p.ID); err != nil {
		return Pending{}, "", errors.New("pending authentication needs a UUID")
	}
	pol, ok := m.policies[p.Scope]
	if !ok {
		return Pending{}, "", errors.New("unknown session scope " + p.Scope)
	}
	now := m.now()
	p.Realm = pol.Realm
	p.AttemptsLeft = PendingAttempts
	p.CreatedAt, p.ExpiresAt = now, now.Add(PendingLifetime)
	token, hash := secret.New(pendingPrefix)
	_, err := m.db.ExecContext(ctx, `
		INSERT INTO pending_authentications (id, token_hash, scope, realm, user_id, application, operation,
			stage, methods, remember, attempts_left, data, created_at, expires_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		p.ID, hash, p.Scope, p.Realm, p.UserID, p.Application, p.Operation, p.Stage,
		strings.Join(p.Methods, ","), p.Remember, p.AttemptsLeft, p.Data, ms(now), ms(p.ExpiresAt))
	if err != nil {
		return Pending{}, "", err
	}
	return p, token, nil
}

// GetPending returns the usable pending authentication of scope that token
// designates.
func (m *Manager) GetPending(ctx context.Context, scope, token string) (Pending, error) {
	hash, ok := secret.Hash(pendingPrefix, token)
	if !ok {
		return Pending{}, ErrNoPending
	}
	p, err := scanPending(m.db.QueryRowContext(ctx, "SELECT "+pendingColumns+" FROM pending_authentications WHERE token_hash = ?", hash))
	if err != nil {
		return Pending{}, err
	}
	pol, ok := m.policies[p.Scope]
	if p.Scope != scope || !ok || pol.Realm != p.Realm || p.AttemptsLeft <= 0 || !m.now().Before(p.ExpiresAt) {
		return Pending{}, ErrNoPending
	}
	return p, nil
}

// PendingFailed records a failed attempt and returns how many are left.
// At zero the pending authentication is deleted.
func (m *Manager) PendingFailed(ctx context.Context, id string) (int, error) {
	var left int
	err := m.db.QueryRowContext(ctx,
		"UPDATE pending_authentications SET attempts_left = attempts_left - 1 WHERE id = ? AND attempts_left > 0 RETURNING attempts_left",
		id).Scan(&left)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	if left == 0 {
		return 0, m.DeletePending(ctx, id)
	}
	return left, nil
}

// AdvancePending moves a pending authentication to another stage, for
// example from a code to enrollment after a recovery code, with fresh
// attempts, data and lifetime. The token stays the same.
func (m *Manager) AdvancePending(ctx context.Context, id, stage string, methods []string, data []byte) (Pending, error) {
	now := m.now()
	res, err := m.db.ExecContext(ctx, `
		UPDATE pending_authentications SET stage = ?, methods = ?, data = ?, attempts_left = ?, expires_at = ?
		WHERE id = ? AND attempts_left > 0 AND expires_at > ?`,
		stage, strings.Join(methods, ","), data, PendingAttempts, ms(now.Add(PendingLifetime)), id, ms(now))
	if err != nil {
		return Pending{}, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return Pending{}, ErrNoPending
	}
	return scanPending(m.db.QueryRowContext(ctx, "SELECT "+pendingColumns+" FROM pending_authentications WHERE id = ?", id))
}

// ConsumePending deletes a pending authentication as it completes. Only
// one caller can consume it: the others get ErrNoPending.
func (m *Manager) ConsumePending(ctx context.Context, id string) error {
	res, err := m.db.ExecContext(ctx,
		"DELETE FROM pending_authentications WHERE id = ? AND attempts_left > 0 AND expires_at > ?", id, ms(m.now()))
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNoPending
	}
	return nil
}

// DeletePending deletes a pending authentication, if it exists.
func (m *Manager) DeletePending(ctx context.Context, id string) error {
	_, err := m.db.ExecContext(ctx, "DELETE FROM pending_authentications WHERE id = ?", id)
	return err
}

// SaveRecoveryCodes keeps sealed recovery codes for the session an
// enrollment started, to be shown once.
func (m *Manager) SaveRecoveryCodes(ctx context.Context, sessionID string, sealed []byte) error {
	_, err := m.db.ExecContext(ctx, `
		INSERT INTO recovery_code_reveals (session_id, data, expires_at) VALUES (?, ?, ?)
		ON CONFLICT (session_id) DO UPDATE SET data = excluded.data, expires_at = excluded.expires_at`,
		sessionID, sealed, ms(m.now().Add(RevealLifetime)))
	return err
}

// TakeRecoveryCodes returns and deletes the sealed recovery codes kept for
// a session. ErrNoPending means there are none, or no longer.
func (m *Manager) TakeRecoveryCodes(ctx context.Context, sessionID string) ([]byte, error) {
	var data []byte
	err := m.db.QueryRowContext(ctx,
		"DELETE FROM recovery_code_reveals WHERE session_id = ? AND expires_at > ? RETURNING data",
		sessionID, ms(m.now())).Scan(&data)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNoPending
	}
	return data, err
}

// HasRecoveryCodes reports whether recovery codes are waiting for a
// session.
func (m *Manager) HasRecoveryCodes(ctx context.Context, sessionID string) (bool, error) {
	var n int
	err := m.db.QueryRowContext(ctx,
		"SELECT count(*) FROM recovery_code_reveals WHERE session_id = ? AND expires_at > ?",
		sessionID, ms(m.now())).Scan(&n)
	return n > 0, err
}

// purgePending deletes expired pending authentications and reveals.
func (m *Manager) purgePending(ctx context.Context) error {
	now := ms(m.now())
	if _, err := m.db.ExecContext(ctx,
		"DELETE FROM pending_authentications WHERE expires_at <= ? OR attempts_left <= 0", now); err != nil {
		return err
	}
	_, err := m.db.ExecContext(ctx, "DELETE FROM recovery_code_reveals WHERE expires_at <= ?", now)
	return err
}

// splitMethods parses a stored list of methods; "" is the empty list.
func splitMethods(s string) []string {
	if s == "" {
		return []string{}
	}
	return strings.Split(s, ",")
}
