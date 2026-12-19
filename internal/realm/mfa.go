package realm

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/arturormk/loginproxy/internal/ids"
	"github.com/arturormk/loginproxy/internal/totp"
)

// Multi-factor authentication with TOTP codes and recovery codes
// (ADR 0020). Secrets are encrypted and recovery codes authenticated with
// the MFA key; neither is ever returned to callers except at enrollment.

// ErrMFAUnavailable is returned when a TOTP operation is used in a realm
// configured without MFA.
var ErrMFAUnavailable = errors.New("multi-factor authentication is not configured for this realm")

// LockedError is returned while an account, or an unknown username, is
// locked out after too many consecutive failed codes. Callers answer 429
// with Retry-After. It does not match ErrInvalidCredentials.
type LockedError struct {
	Until  time.Time
	UserID string // empty for usernames that match no account
}

func (e *LockedError) Error() string {
	return "too many failed codes; locked until " + e.Until.Format(time.RFC3339)
}

// Lockout policy for failed codes. From the lockThreshold-th consecutive
// failure on, each failure locks the subject for a time that starts at
// firstLockout and doubles up to maxLockout. A success resets it. At the
// cap an attacker gets one guess a day: with three valid codes in 10⁶,
// about one success in 900 years.
const (
	lockThreshold = 5
	firstLockout  = time.Minute
	maxLockout    = 24 * time.Hour
	// Failure records of unknown usernames are purged this long after
	// their last change, so they cannot accumulate.
	failureRetention = 2 * maxLockout
)

// RecoveryCodeCount is how many recovery codes an enrollment issues.
const RecoveryCodeCount = 10

// MFAState describes an account's second factor, for administrators and
// for deciding what a login needs.
type MFAState struct {
	// Enrolled means the account has a factor: a TOTP secret or a passkey.
	Enrolled          bool       `json:"enrolled"`
	TOTP              bool       `json:"totp"`
	Passkeys          int        `json:"passkey_count"`
	EnrolledAt        *time.Time `json:"enrolled_at,omitempty"` // of the TOTP secret
	RecoveryCodesLeft int        `json:"recovery_codes_left"`
	// EnrollBy is when enrollment closes for an account without a factor;
	// nil leaves it open.
	EnrollBy    *time.Time `json:"enroll_by,omitempty"`
	Failures    int        `json:"failures"`
	LockedUntil *time.Time `json:"locked_until,omitempty"`
}

// EnrollmentOpen reports whether an account without a factor may enroll
// at time now, through its password, without an enrollment invitation.
func (s MFAState) EnrollmentOpen(now time.Time) bool {
	return !s.Enrolled && (s.EnrollBy == nil || now.Before(*s.EnrollBy))
}

// UsesMFA reports whether the realm is configured with TOTP.
func (r *Realm) UsesMFA() bool { return r.mfa != nil }

// CodeOnly reports whether a username and a code alone log in.
func (r *Realm) CodeOnly() bool { return r.mfa != nil && r.mfa.CodeOnly }

func (r *Realm) enrollmentDeadline(now time.Time) *time.Time {
	if r.mfa == nil || r.mfa.EnrollmentWindow <= 0 {
		return nil
	}
	t := now.Add(r.mfa.EnrollmentWindow)
	return &t
}

func userSubject(id string) string  { return "u:" + id }
func nameSubject(key string) string { return "n:" + key }

// secretContext binds an encrypted TOTP secret to its realm and account.
func (r *Realm) secretContext(userID string) []string { return []string{r.name, userID, "totp"} }

// NewTOTPSecret returns a fresh secret for an enrollment attempt.
func (r *Realm) NewTOTPSecret() []byte { return totp.NewSecret() }

// TOTPURI returns the otpauth:// URI that enrolls secret for username.
func (r *Realm) TOTPURI(username string, secret []byte) string {
	issuer := r.name
	if r.mfa != nil && r.mfa.Issuer != "" {
		issuer = r.mfa.Issuer
	}
	return totp.URI(issuer, username, secret)
}

// SealPending encrypts data kept outside the realm database during a
// pending authentication, such as a secret not yet confirmed. It is bound
// to the realm and to id, the pending authentication's UUID.
func (r *Realm) SealPending(data []byte, id string) ([]byte, error) {
	if r.mfa == nil {
		return nil, ErrMFAUnavailable
	}
	return r.mfa.Key.Seal(data, r.name, id, "pending"), nil
}

// OpenPending decrypts data sealed by SealPending.
func (r *Realm) OpenPending(data []byte, id string) ([]byte, error) {
	if r.mfa == nil {
		return nil, ErrMFAUnavailable
	}
	return r.mfa.Key.Open(data, r.name, id, "pending")
}

// MFAState returns the account's factor state.
func (r *Realm) MFAState(ctx context.Context, id string) (MFAState, error) {
	if _, err := ids.ParseUUID(id); err != nil {
		return MFAState{}, ErrNotFound
	}
	var (
		st                   MFAState
		enrollBy, enrolledAt sql.NullInt64
		failures             sql.NullInt64
		locked               sql.NullInt64
	)
	err := r.store.db.QueryRowContext(ctx, `
		SELECT u.mfa_enroll_by, t.enrolled_at,
		       (SELECT count(*) FROM mfa_recovery_codes c WHERE c.user_id = u.id AND c.used_at IS NULL),
		       (SELECT count(*) FROM passkeys p WHERE p.user_id = u.id),
		       f.failures, f.locked_until
		FROM users u
		LEFT JOIN mfa_totp t ON t.user_id = u.id
		LEFT JOIN mfa_failures f ON f.subject = 'u:' || u.id
		WHERE u.id = ?`, id).Scan(&enrollBy, &enrolledAt, &st.RecoveryCodesLeft, &st.Passkeys, &failures, &locked)
	if errors.Is(err, sql.ErrNoRows) {
		return MFAState{}, ErrNotFound
	}
	if err != nil {
		return MFAState{}, err
	}
	st.TOTP = enrolledAt.Valid
	st.Enrolled = st.TOTP || st.Passkeys > 0
	st.EnrolledAt = nullTime(enrolledAt)
	if !st.Enrolled {
		st.EnrollBy = nullTime(enrollBy)
	}
	st.Failures = int(failures.Int64)
	if l := nullTime(locked); l != nil && l.After(r.now()) {
		st.LockedUntil = l
	}
	return st, nil
}

// VerifyTOTP checks a code for the account with the given UUID, as the
// second step of a login or before a password change. Failures are
// *AuthError (wrong_code, replay, invalid_code, no_factor, disabled) or
// *LockedError.
func (r *Realm) VerifyTOTP(ctx context.Context, id, code string) error {
	if r.mfa == nil {
		return ErrMFAUnavailable
	}
	if _, err := ids.ParseUUID(id); err != nil {
		return &AuthError{Reason: "unknown_user"}
	}
	c, ok := totp.Normalize(code)
	if !ok {
		return &AuthError{Reason: "invalid_code", UserID: id}
	}
	return r.attempt(ctx, userSubject(id), id, func(tx *sql.Tx) (string, error) {
		return r.checkTOTP(ctx, tx, id, c)
	})
}

// UseRecoveryCode consumes one of the account's recovery codes. Failures
// count against the same limit as TOTP codes. The caller must then lead
// the user to enroll a new authenticator.
func (r *Realm) UseRecoveryCode(ctx context.Context, id, code string) error {
	if r.mfa == nil {
		return ErrMFAUnavailable
	}
	if _, err := ids.ParseUUID(id); err != nil {
		return &AuthError{Reason: "unknown_user"}
	}
	c, ok := normalizeRecoveryCode(code)
	if !ok {
		return &AuthError{Reason: "invalid_code", UserID: id}
	}
	return r.attempt(ctx, userSubject(id), id, func(tx *sql.Tx) (string, error) {
		return r.checkRecoveryCode(ctx, tx, id, c)
	})
}

// AuthenticateTOTP logs in with a username and a code alone, in realms
// whose authentication is "totp". It has the same guarantees as
// Authenticate: every failure is an *AuthError matching
// ErrInvalidCredentials or a *LockedError, and unknown usernames take the
// same path as accounts, including the database write that counts the
// failure and the lockout that follows, so that neither the answer nor its
// timing reveals which usernames exist.
func (r *Realm) AuthenticateTOTP(ctx context.Context, username, code string) (User, error) {
	return r.authenticateFactor(ctx, username, code, totp.Normalize, r.checkTOTP)
}

// AuthenticateRecoveryCode logs in with a username and a recovery code, in
// realms whose authentication is "totp". The code is consumed; the caller
// must lead the user to enroll a new authenticator.
func (r *Realm) AuthenticateRecoveryCode(ctx context.Context, username, code string) (User, error) {
	return r.authenticateFactor(ctx, username, code, normalizeRecoveryCode, r.checkRecoveryCode)
}

func (r *Realm) authenticateFactor(ctx context.Context, username, code string,
	normalize func(string) (string, bool),
	check func(context.Context, *sql.Tx, string, string) (string, error),
) (User, error) {
	if r.mfa == nil {
		return User{}, ErrMFAUnavailable
	}
	c, ok := normalize(code)
	if !ok {
		// Rejected on its own merits, before any lookup.
		return User{}, &AuthError{Reason: "invalid_code"}
	}
	key := Key(username)
	rec, err := r.store.byKey(ctx, key)
	if errors.Is(err, ErrNotFound) {
		err = r.attempt(ctx, nameSubject(key), "", func(*sql.Tx) (string, error) {
			totp.Verify(r.dummyTOTP, c, r.now(), -1)
			return "unknown_user", nil
		})
		return User{}, err
	}
	if err != nil {
		return User{}, err
	}
	err = r.attempt(ctx, userSubject(rec.ID), rec.ID, func(tx *sql.Tx) (string, error) {
		if rec.Kind == KindService {
			totp.Verify(r.dummyTOTP, c, r.now(), -1)
			return "service_account", nil
		}
		return check(ctx, tx, rec.ID, c)
	})
	if err != nil {
		return User{}, err
	}
	now := r.now()
	if err := r.store.setLastLogin(ctx, rec.ID, now); err != nil {
		return User{}, err
	}
	rec.LastLoginAt = &now
	return rec.User, nil
}

// attempt runs check in a write transaction guarded by the subject's
// lockout. check returns "" when the code is right, or the failure reason.
// Status is checked after the code, so that it is never observable without
// a valid code.
func (r *Realm) attempt(ctx context.Context, subject, userID string, check func(*sql.Tx) (string, error)) error {
	now := r.now()
	tx, err := r.store.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var failures int64
	var locked sql.NullInt64
	err = tx.QueryRowContext(ctx, "SELECT failures, locked_until FROM mfa_failures WHERE subject = ?", subject).
		Scan(&failures, &locked)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if l := nullTime(locked); l != nil && now.Before(*l) {
		return &LockedError{Until: *l, UserID: userID}
	}

	reason, err := check(tx)
	if err != nil {
		return err
	}
	if reason == "" && userID != "" {
		var status Status
		if err := tx.QueryRowContext(ctx, "SELECT status FROM users WHERE id = ?", userID).Scan(&status); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return &AuthError{Reason: "unknown_user", UserID: userID}
			}
			return err
		}
		if status != StatusActive {
			// The code was right, so this is not a guess: no failure is
			// counted, as for passwords.
			if err := tx.Commit(); err != nil {
				return err
			}
			return &AuthError{Reason: "disabled", UserID: userID}
		}
	}
	if reason == "" {
		if _, err := tx.ExecContext(ctx, "DELETE FROM mfa_failures WHERE subject = ?", subject); err != nil {
			return err
		}
		return tx.Commit()
	}

	failures++
	var lockUntil sql.NullInt64
	if failures >= lockThreshold {
		d := maxLockout
		if shift := failures - lockThreshold; shift < 20 {
			d = min(firstLockout<<shift, maxLockout)
		}
		lockUntil = sql.NullInt64{Int64: toMillis(now.Add(d)), Valid: true}
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO mfa_failures (subject, failures, locked_until, updated_at) VALUES (?, ?, ?, ?)
		ON CONFLICT (subject) DO UPDATE SET failures = excluded.failures,
			locked_until = excluded.locked_until, updated_at = excluded.updated_at`,
		subject, failures, lockUntil, toMillis(now)); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM mfa_failures WHERE subject LIKE 'n:%' AND updated_at < ?",
		toMillis(now.Add(-failureRetention))); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	return &AuthError{Reason: reason, UserID: userID}
}

func (r *Realm) checkTOTP(ctx context.Context, tx *sql.Tx, id, code string) (string, error) {
	var sealed []byte
	var last int64
	err := tx.QueryRowContext(ctx, "SELECT secret, last_step FROM mfa_totp WHERE user_id = ?", id).Scan(&sealed, &last)
	if errors.Is(err, sql.ErrNoRows) {
		totp.Verify(r.dummyTOTP, code, r.now(), -1)
		return "no_factor", nil
	}
	if err != nil {
		return "", err
	}
	secret, err := r.mfa.Key.Open(sealed, r.secretContext(id)...)
	if err != nil {
		return "", fmt.Errorf("TOTP secret of %s: %w", id, err)
	}
	step, ok := totp.Verify(secret, code, r.now(), last)
	if !ok {
		if _, ok := totp.Verify(secret, code, r.now(), -1); ok {
			return "replay", nil
		}
		return "wrong_code", nil
	}
	if _, err := tx.ExecContext(ctx, "UPDATE mfa_totp SET last_step = ? WHERE user_id = ?", step, id); err != nil {
		return "", err
	}
	return "", nil
}

func (r *Realm) checkRecoveryCode(ctx context.Context, tx *sql.Tx, id, code string) (string, error) {
	res, err := tx.ExecContext(ctx,
		"UPDATE mfa_recovery_codes SET used_at = ? WHERE user_id = ? AND code_mac = ? AND used_at IS NULL",
		toMillis(r.now()), id, r.recoveryMAC(id, code))
	if err != nil {
		return "", err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return "wrong_recovery_code", nil
	}
	r.log.Info("recovery code used", "user_id", id)
	return "", nil
}

// CheckEnrollmentCode reports whether code is valid for secret, which is
// being enrolled, without storing anything: an *AuthError (invalid_code or
// wrong_code) if not. It lets the caller claim the enrollment attempt
// before EnrollTOTP stores it.
func (r *Realm) CheckEnrollmentCode(secret []byte, code string) error {
	_, err := r.enrollmentStep(secret, code)
	return err
}

// enrollmentStep returns the time step at which code is valid for secret.
func (r *Realm) enrollmentStep(secret []byte, code string) (int64, error) {
	c, ok := totp.Normalize(code)
	if !ok {
		return 0, &AuthError{Reason: "invalid_code"}
	}
	step, ok := totp.Verify(secret, c, r.now(), -1)
	if !ok {
		return 0, &AuthError{Reason: "wrong_code"}
	}
	return step, nil
}

// EnrollTOTP confirms an enrollment: code must be valid for secret, which
// the user's app was given. The secret then replaces any previous one, the
// account's recovery codes are replaced by new ones, which are returned,
// and its lockout and enrollment deadline are cleared. A wrong code is an
// *AuthError with reason wrong_code and changes nothing; the caller limits
// the attempts.
func (r *Realm) EnrollTOTP(ctx context.Context, id string, secret []byte, code string, mode EnrollMode) ([]string, error) {
	if r.mfa == nil {
		return nil, ErrMFAUnavailable
	}
	if _, err := ids.ParseUUID(id); err != nil {
		return nil, ErrNotFound
	}
	step, err := r.enrollmentStep(secret, code)
	if err != nil {
		err.(*AuthError).UserID = id
		return nil, err
	}

	tx, err := r.store.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	codes, err := r.enrollTx(ctx, tx, id, mode, r.storeTOTP(secret, step))
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	r.log.Info("totp enrolled", "user_id", id, "replaced", mode == EnrollReplace)
	return codes, nil
}

// EnrollMode says whether an enrollment may replace an existing factor.
type EnrollMode int

const (
	// EnrollFirst stores a factor only for an account that has none and
	// whose enrollment deadline has not passed. An enrollment that began
	// with a password alone uses it: the account's state is checked again
	// when the code is confirmed, so an enrollment started while the account
	// had no factor cannot replace one enrolled in the meantime.
	EnrollFirst EnrollMode = iota
	// EnrollReplace stores the factor whatever the account has: after a
	// recovery code, or with an administrator's enrollment invitation.
	EnrollReplace
)

// factorStore writes a confirmed factor inside an enrollment transaction.
type factorStore func(ctx context.Context, tx *sql.Tx, id string, now int64) error

// storeTOTP stores a TOTP secret confirmed at step.
func (r *Realm) storeTOTP(secret []byte, step int64) factorStore {
	return func(ctx context.Context, tx *sql.Tx, id string, now int64) error {
		_, err := tx.ExecContext(ctx, `
		INSERT INTO mfa_totp (user_id, secret, last_step, enrolled_at) VALUES (?, ?, ?, ?)
		ON CONFLICT (user_id) DO UPDATE SET secret = excluded.secret,
			last_step = excluded.last_step, enrolled_at = excluded.enrolled_at`,
			id, r.mfa.Key.Seal(secret, r.secretContext(id)...), step, now)
		return err
	}
}

// enrollTx stores a confirmed factor inside a transaction, with new
// recovery codes. With EnrollFirst it fails with AuthError reason
// "already_enrolled" or "enrollment_closed". With EnrollReplace every
// factor the account had, TOTP secret and passkeys, is removed first
// (ADR 0022): after a lost device, whatever it held is not trusted.
func (r *Realm) enrollTx(ctx context.Context, tx *sql.Tx, id string, mode EnrollMode, store factorStore) ([]string, error) {
	var kind Kind
	var status Status
	var enrollBy sql.NullInt64
	var enrolled bool
	err := tx.QueryRowContext(ctx, `SELECT kind, status, mfa_enroll_by, `+hasFactorSQL+` FROM users WHERE id = ?`, id).
		Scan(&kind, &status, &enrollBy, &enrolled)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if kind == KindService {
		return nil, ErrServiceAccount
	}
	if status != StatusActive {
		return nil, &AuthError{Reason: "disabled", UserID: id}
	}
	if mode == EnrollFirst {
		if enrolled {
			return nil, &AuthError{Reason: "already_enrolled", UserID: id}
		}
		if enrollBy.Valid && !r.now().Before(fromMillis(enrollBy.Int64)) {
			return nil, &AuthError{Reason: "enrollment_closed", UserID: id}
		}
	}
	now := toMillis(r.now())
	if mode == EnrollReplace {
		for _, q := range []string{"DELETE FROM mfa_totp WHERE user_id = ?", "DELETE FROM passkeys WHERE user_id = ?"} {
			if _, err := tx.ExecContext(ctx, q, id); err != nil {
				return nil, err
			}
		}
	}
	if err := store(ctx, tx, id, now); err != nil {
		return nil, err
	}
	codes, err := r.replaceRecoveryCodes(ctx, tx, id, now)
	if err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM mfa_failures WHERE subject = ?", userSubject(id)); err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, "UPDATE users SET mfa_enroll_by = NULL, updated_at = ? WHERE id = ?", now, id); err != nil {
		return nil, err
	}
	return codes, nil
}

func (r *Realm) replaceRecoveryCodes(ctx context.Context, tx *sql.Tx, id string, now int64) ([]string, error) {
	if _, err := tx.ExecContext(ctx, "DELETE FROM mfa_recovery_codes WHERE user_id = ?", id); err != nil {
		return nil, err
	}
	codes := make([]string, RecoveryCodeCount)
	for i := range codes {
		c := newRecoveryCode()
		if _, err := tx.ExecContext(ctx,
			"INSERT INTO mfa_recovery_codes (user_id, code_mac, created_at) VALUES (?, ?, ?)",
			id, r.recoveryMAC(id, c), now); err != nil {
			return nil, err
		}
		codes[i] = c[:5] + "-" + c[5:]
	}
	return codes, nil
}

// ResetMFA removes the account's factor, recovery codes and lockout, and
// reopens enrollment: with the realm's enrollment window as the deadline,
// if one is configured. The caller ends the account's sessions.
func (r *Realm) ResetMFA(ctx context.Context, id string) error {
	if _, err := ids.ParseUUID(id); err != nil {
		return ErrNotFound
	}
	tx, err := r.store.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	now := r.now()
	res, err := tx.ExecContext(ctx, "UPDATE users SET mfa_enroll_by = ?, updated_at = ? WHERE id = ?",
		timeOrNull(r.enrollmentDeadline(now)), toMillis(now), id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	for _, q := range []string{
		"DELETE FROM mfa_totp WHERE user_id = ?",
		"DELETE FROM passkeys WHERE user_id = ?",
		"DELETE FROM mfa_recovery_codes WHERE user_id = ?",
	} {
		if _, err := tx.ExecContext(ctx, q, id); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM mfa_failures WHERE subject = ?", userSubject(id)); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	r.log.Info("mfa reset", "user_id", id)
	return nil
}

// OpenEnrollment sets when enrollment closes for an account without a
// factor; nil leaves it open with no deadline.
func (r *Realm) OpenEnrollment(ctx context.Context, id string, until *time.Time) error {
	if _, err := ids.ParseUUID(id); err != nil {
		return ErrNotFound
	}
	return r.store.update(ctx, "UPDATE users SET mfa_enroll_by = ?, updated_at = ? WHERE id = ?",
		timeOrNull(until), toMillis(r.now()), id)
}

// OpenEnrollmentAll does what OpenEnrollment does for every person account
// that has no factor, and returns how many it changed.
func (r *Realm) OpenEnrollmentAll(ctx context.Context, until *time.Time) (int, error) {
	res, err := r.store.db.ExecContext(ctx, `
		UPDATE users SET mfa_enroll_by = ?, updated_at = ?
		WHERE kind = 'person' AND NOT `+hasFactorSQL,
		timeOrNull(until), toMillis(r.now()))
	if err != nil {
		return 0, err
	}
	n, err := res.RowsAffected()
	return int(n), err
}

// UnlockMFA clears the account's failed-code count and lockout.
func (r *Realm) UnlockMFA(ctx context.Context, id string) error {
	if _, err := r.User(ctx, id); err != nil {
		return err
	}
	_, err := r.store.db.ExecContext(ctx, "DELETE FROM mfa_failures WHERE subject = ?", userSubject(id))
	return err
}

// Recovery codes are ten characters of Crockford's base32, about 50 bits,
// shown as two groups of five. Reading them back forgives case, spaces,
// dashes and the letters most easily confused with digits.
const recoveryAlphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

func newRecoveryCode() string {
	var b [10]byte
	_, _ = rand.Read(b[:])
	for i := range b {
		b[i] = recoveryAlphabet[b[i]&31]
	}
	return string(b[:])
}

func normalizeRecoveryCode(code string) (string, bool) {
	if len(code) > 32 {
		return "", false
	}
	var b strings.Builder
	for _, c := range strings.ToUpper(code) {
		switch c {
		case ' ', '-':
			continue
		case 'O':
			c = '0'
		case 'I', 'L':
			c = '1'
		}
		if !strings.ContainsRune(recoveryAlphabet, c) {
			return "", false
		}
		b.WriteRune(c)
	}
	if b.Len() != 10 {
		return "", false
	}
	return b.String(), true
}

func (r *Realm) recoveryMAC(id, code string) []byte {
	return r.mfa.Key.MAC(code, r.name, id, "recovery")
}
