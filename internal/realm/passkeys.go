package realm

import (
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"

	"github.com/arturormk/loginproxy/internal/ids"
	"github.com/arturormk/loginproxy/internal/sqlitedb"
	"github.com/arturormk/loginproxy/internal/webauthn"
)

// Passkeys (ADR 0022). Public keys are not secret and are stored as they
// are. A passkey is a factor in the sense of ADR 0020, beside a TOTP
// secret: enrolling either satisfies a realm that requires one, and
// replacing factors after a recovery removes both.

// PasskeyOptions is a realm's passkey policy.
type PasskeyOptions struct {
	Enabled      bool
	Passwordless bool
}

// MaxPasskeysPerAccount bounds the passkeys of one account.
const MaxPasskeysPerAccount = 20

const maxPasskeyName = 100

// hasFactorSQL is true for a users row whose account has a factor.
const hasFactorSQL = `(EXISTS (SELECT 1 FROM mfa_totp WHERE user_id = users.id) OR
	EXISTS (SELECT 1 FROM passkeys WHERE user_id = users.id))`

// Passkey errors.
var (
	ErrPasskeyNotFound = errors.New("no such passkey")
	// ErrPasskeyTaken means the credential is registered already.
	ErrPasskeyTaken = errors.New("passkey already registered")
	// ErrLastFactor means removing the passkey would leave an account of a
	// realm that requires a factor without one.
	ErrLastFactor = errors.New("the account's last factor cannot be removed")
	// ErrPasskeysDisabled means the realm does not enable passkeys.
	ErrPasskeysDisabled = errors.New("passkeys are not enabled in this realm")
)

// PasskeyError explains why a passkey was not stored.
type PasskeyError struct {
	Reason  string // invalid_name, too_many_passkeys
	Message string
}

func (e *PasskeyError) Error() string { return e.Message }

// Passkey describes a registered passkey. It never carries key material.
type Passkey struct {
	ID         string     `json:"id"`
	UserID     string     `json:"user_id"`
	RPID       string     `json:"rp_id"`
	Name       string     `json:"name"`
	Algorithm  int64      `json:"algorithm"`
	Synced     bool       `json:"synced"` // backup eligible: a synced passkey
	AAGUID     string     `json:"aaguid,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
}

// PasskeyDescriptor identifies a credential to the browser, for
// allowCredentials and excludeCredentials.
type PasskeyDescriptor struct {
	CredentialID []byte
	Transports   []string
}

// PasskeysEnabled reports whether users may register passkeys.
func (r *Realm) PasskeysEnabled() bool { return r.passkeys.Enabled }

// Passwordless reports whether a passkey alone signs in.
func (r *Realm) Passwordless() bool { return r.passkeys.Enabled && r.passkeys.Passwordless }

const passkeyColumns = `id, user_id, rp_id, name, algorithm, backup_eligible, aaguid, created_at, last_used_at`

func scanPasskey(row scanner) (Passkey, error) {
	var (
		p       Passkey
		aaguid  []byte
		created int64
		used    sql.NullInt64
	)
	err := row.Scan(&p.ID, &p.UserID, &p.RPID, &p.Name, &p.Algorithm, &p.Synced, &aaguid, &created, &used)
	if errors.Is(err, sql.ErrNoRows) {
		return Passkey{}, ErrPasskeyNotFound
	}
	if err != nil {
		return Passkey{}, err
	}
	if len(aaguid) == 16 && strings.Trim(string(aaguid), "\x00") != "" {
		p.AAGUID = hex.EncodeToString(aaguid)
	}
	p.CreatedAt, p.LastUsedAt = fromMillis(created), nullTime(used)
	return p, nil
}

func (r *Realm) getPasskey(ctx context.Context, q interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}, where string, args ...any) (Passkey, error) {
	return scanPasskey(q.QueryRowContext(ctx, "SELECT "+passkeyColumns+" FROM passkeys WHERE "+where, args...))
}

// Passkeys lists an account's passkeys, oldest first.
func (r *Realm) Passkeys(ctx context.Context, userID string) ([]Passkey, error) {
	if _, err := r.User(ctx, userID); err != nil {
		return nil, err
	}
	rows, err := r.store.db.QueryContext(ctx, "SELECT "+passkeyColumns+" FROM passkeys WHERE user_id = ? ORDER BY created_at, id", userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Passkey{}
	for rows.Next() {
		p, err := scanPasskey(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// PasskeyDescriptors returns the credentials of an account for an RP ID.
func (r *Realm) PasskeyDescriptors(ctx context.Context, userID, rpID string) ([]PasskeyDescriptor, error) {
	rows, err := r.store.db.QueryContext(ctx,
		"SELECT credential_id, transports FROM passkeys WHERE user_id = ? AND rp_id = ? ORDER BY created_at", userID, rpID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []PasskeyDescriptor{}
	for rows.Next() {
		var d PasskeyDescriptor
		var tr string
		if err := rows.Scan(&d.CredentialID, &tr); err != nil {
			return nil, err
		}
		if tr != "" {
			d.Transports = strings.Split(tr, ",")
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func checkPasskeyName(name string) (string, error) {
	name = strings.TrimSpace(name)
	if len(name) > maxPasskeyName || strings.IndexFunc(name, func(c rune) bool { return !unicode.IsPrint(c) }) >= 0 {
		return "", &PasskeyError{"invalid_name", fmt.Sprintf("passkey names are at most %d printable characters", maxPasskeyName)}
	}
	if name == "" {
		name = "Passkey"
	}
	return name, nil
}

// transports keeps the transport hints that look like the ones WebAuthn
// defines; they are only ever echoed back to the browser.
func transports(list []string) string {
	var out []string
	for _, t := range list {
		if len(out) < 8 && t != "" && len(t) <= 20 && strings.Trim(t, "abcdefghijklmnopqrstuvwxyz-") == "" {
			out = append(out, t)
		}
	}
	return strings.Join(out, ",")
}

// storePasskey inserts a verified credential inside a transaction.
func (r *Realm) storePasskey(rpID string, cred webauthn.Credential, name string, newID *string) factorStore {
	return func(ctx context.Context, tx *sql.Tx, userID string, now int64) error {
		var n int
		if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM passkeys WHERE user_id = ?", userID).Scan(&n); err != nil {
			return err
		}
		if n >= MaxPasskeysPerAccount {
			return &PasskeyError{"too_many_passkeys", fmt.Sprintf("an account may have at most %d passkeys", MaxPasskeysPerAccount)}
		}
		id := r.newID()
		_, err := tx.ExecContext(ctx, `INSERT INTO passkeys (id, credential_id, user_id, rp_id, public_key, algorithm,
			sign_count, aaguid, backup_eligible, transports, name, created_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			id, cred.ID, userID, rpID, cred.PublicKey, cred.Algorithm, int64(cred.SignCount), cred.AAGUID,
			cred.BackupEligible, transports(cred.Transports), name, now)
		if sqlitedb.IsUniqueViolation(err, "passkeys.credential_id") {
			return ErrPasskeyTaken
		}
		if err == nil && newID != nil {
			*newID = id
		}
		return err
	}
}

// personTx checks, inside a transaction, that an account may hold
// passkeys: an active person.
func personTx(ctx context.Context, tx *sql.Tx, userID string) error {
	var kind Kind
	var status Status
	err := tx.QueryRowContext(ctx, "SELECT kind, status FROM users WHERE id = ?", userID).Scan(&kind, &status)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return ErrNotFound
	case err != nil:
		return err
	case kind != KindPerson:
		return ErrServiceAccount
	case status != StatusActive:
		return &AuthError{Reason: "disabled", UserID: userID}
	}
	return nil
}

// AddPasskey stores an additional passkey for an account, from a signed-in
// session. It does not change recovery codes.
func (r *Realm) AddPasskey(ctx context.Context, userID, rpID string, cred webauthn.Credential, name string) (Passkey, error) {
	if !r.passkeys.Enabled {
		return Passkey{}, ErrPasskeysDisabled
	}
	if _, err := ids.ParseUUID(userID); err != nil {
		return Passkey{}, ErrNotFound
	}
	name, err := checkPasskeyName(name)
	if err != nil {
		return Passkey{}, err
	}
	tx, err := r.store.db.BeginTx(ctx, nil)
	if err != nil {
		return Passkey{}, err
	}
	defer tx.Rollback()
	if err := personTx(ctx, tx, userID); err != nil {
		return Passkey{}, err
	}
	var id string
	if err := r.storePasskey(rpID, cred, name, &id)(ctx, tx, userID, toMillis(r.now())); err != nil {
		return Passkey{}, err
	}
	if err := tx.Commit(); err != nil {
		return Passkey{}, err
	}
	r.log.Info("passkey added", "user_id", userID, "passkey_id", id)
	return r.getPasskey(ctx, r.store.db, "id = ?", id)
}

// EnrollPasskey stores a passkey as the account's factor at an
// enrollment, as EnrollTOTP does for a TOTP secret, and returns new
// recovery codes.
func (r *Realm) EnrollPasskey(ctx context.Context, userID, rpID string, cred webauthn.Credential, name string, mode EnrollMode) ([]string, error) {
	if r.mfa == nil {
		return nil, ErrMFAUnavailable
	}
	if !r.passkeys.Enabled {
		return nil, ErrPasskeysDisabled
	}
	if _, err := ids.ParseUUID(userID); err != nil {
		return nil, ErrNotFound
	}
	name, err := checkPasskeyName(name)
	if err != nil {
		return nil, err
	}
	tx, err := r.store.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	codes, err := r.enrollTx(ctx, tx, userID, mode, r.storePasskey(rpID, cred, name, nil))
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	r.log.Info("passkey enrolled", "user_id", userID, "replaced", mode == EnrollReplace)
	return codes, nil
}

// EnrollPasskeyWithInvitation is EnrollWithInvitation for a passkey.
func (r *Realm) EnrollPasskeyWithInvitation(ctx context.Context, userID, invitationID, rpID string, cred webauthn.Credential, name string) ([]string, error) {
	if r.mfa == nil {
		return nil, ErrMFAUnavailable
	}
	name, err := checkPasskeyName(name)
	if err != nil {
		return nil, err
	}
	return r.enrollWithInvitation(ctx, userID, invitationID, r.storePasskey(rpID, cred, name, nil))
}

// RegisterWithPasskey is RegisterWithTOTP for a passkey: the account of a
// prepared registration is created with the passkey as its factor.
func (r *Realm) RegisterWithPasskey(ctx context.Context, pr PreparedRegistration, rpID string, cred webauthn.Credential, name string) (User, Invitation, []string, error) {
	if r.mfa == nil {
		return User{}, Invitation{}, nil, ErrMFAUnavailable
	}
	name, err := checkPasskeyName(name)
	if err != nil {
		return User{}, Invitation{}, nil, err
	}
	return r.registerWithFactor(ctx, pr, r.storePasskey(rpID, cred, name, nil))
}

// AuthenticatePasskey checks an assertion of the credential credID for the
// RP ID. verify does the cryptographic check against the stored
// credential, and that the response's user handle names its owner; a
// *webauthn.Error it returns is a failed attempt. With userID set (the second step of a login, or before a
// password change), the credential must be that account's, and failures
// count against its lockout as wrong codes do. With userID empty (a
// passwordless login), failures are not counted per account: a passkey
// cannot be guessed, and counting would let anyone who learned a
// credential ID lock its owner out.
//
// Failures are *AuthError: unknown_passkey, wrong_user, disabled,
// service_account, or the verifier's reason; or *LockedError.
func (r *Realm) AuthenticatePasskey(ctx context.Context, rpID string, credID []byte, userID string,
	verify func(owner string, cred webauthn.StoredCredential) (webauthn.AssertionResult, error)) (User, Passkey, error) {
	if !r.passkeys.Enabled {
		return User{}, Passkey{}, ErrPasskeysDisabled
	}
	var (
		pk     Passkey
		owner  string
		result webauthn.AssertionResult
	)
	check := func(tx *sql.Tx) (string, error) {
		var key []byte
		var count int64
		err := tx.QueryRowContext(ctx, "SELECT id, user_id, public_key, sign_count FROM passkeys WHERE credential_id = ? AND rp_id = ?",
			credID, rpID).Scan(&pk.ID, &owner, &key, &count)
		if errors.Is(err, sql.ErrNoRows) {
			return "unknown_passkey", nil
		}
		if err != nil {
			return "", err
		}
		if userID != "" && owner != userID {
			return "wrong_user", nil
		}
		result, err = verify(owner, webauthn.StoredCredential{PublicKey: key, SignCount: uint32(count)})
		var we *webauthn.Error
		if errors.As(err, &we) {
			return we.Reason, nil
		}
		if err != nil {
			return "", err
		}
		_, err = tx.ExecContext(ctx, "UPDATE passkeys SET sign_count = ?, last_used_at = ? WHERE id = ?",
			int64(result.SignCount), toMillis(r.now()), pk.ID)
		return "", err
	}

	if userID != "" {
		if err := r.attempt(ctx, userSubject(userID), userID, check); err != nil {
			return User{}, Passkey{}, err
		}
	} else {
		tx, err := r.store.db.BeginTx(ctx, nil)
		if err != nil {
			return User{}, Passkey{}, err
		}
		defer tx.Rollback()
		reason, err := check(tx)
		if err != nil {
			return User{}, Passkey{}, err
		}
		if reason != "" {
			ae := &AuthError{Reason: reason}
			if owner != "" {
				ae.UserID = owner
			}
			return User{}, Passkey{}, ae
		}
		if err := personTx(ctx, tx, owner); err != nil {
			var ae *AuthError
			switch {
			case errors.As(err, &ae):
				return User{}, Passkey{}, ae
			case errors.Is(err, ErrServiceAccount):
				return User{}, Passkey{}, &AuthError{Reason: "service_account", UserID: owner}
			case errors.Is(err, ErrNotFound):
				return User{}, Passkey{}, &AuthError{Reason: "unknown_user", UserID: owner}
			}
			return User{}, Passkey{}, err
		}
		if err := tx.Commit(); err != nil {
			return User{}, Passkey{}, err
		}
	}
	u, err := r.User(ctx, owner)
	if err != nil {
		return User{}, Passkey{}, err
	}
	pk, err = r.getPasskey(ctx, r.store.db, "id = ?", pk.ID)
	return u, pk, err
}

// RemovePasskey deletes one of an account's passkeys. keepFactor refuses
// to remove the account's last factor (ErrLastFactor), for self-service
// removal in realms that require one.
func (r *Realm) RemovePasskey(ctx context.Context, userID, id string, keepFactor bool) (Passkey, error) {
	if _, err := ids.ParseUUID(id); err != nil {
		return Passkey{}, ErrPasskeyNotFound
	}
	tx, err := r.store.db.BeginTx(ctx, nil)
	if err != nil {
		return Passkey{}, err
	}
	defer tx.Rollback()
	pk, err := r.getPasskey(ctx, tx, "id = ? AND user_id = ?", id, userID)
	if err != nil {
		return Passkey{}, err
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM passkeys WHERE id = ?", id); err != nil {
		return Passkey{}, err
	}
	if keepFactor {
		var has bool
		if err := tx.QueryRowContext(ctx, "SELECT "+hasFactorSQL+" FROM users WHERE id = ?", userID).Scan(&has); err != nil {
			return Passkey{}, err
		}
		if !has {
			return Passkey{}, ErrLastFactor
		}
	}
	if err := tx.Commit(); err != nil {
		return Passkey{}, err
	}
	r.log.Info("passkey removed", "user_id", userID, "passkey_id", id)
	return pk, nil
}

// RenamePasskey changes a passkey's name.
func (r *Realm) RenamePasskey(ctx context.Context, userID, id, name string) (Passkey, error) {
	if _, err := ids.ParseUUID(id); err != nil {
		return Passkey{}, ErrPasskeyNotFound
	}
	name, err := checkPasskeyName(name)
	if err != nil {
		return Passkey{}, err
	}
	res, err := r.store.db.ExecContext(ctx, "UPDATE passkeys SET name = ? WHERE id = ? AND user_id = ?", name, id, userID)
	if err != nil {
		return Passkey{}, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return Passkey{}, ErrPasskeyNotFound
	}
	return r.getPasskey(ctx, r.store.db, "id = ?", id)
}
