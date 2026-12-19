// Package realm manages authentication realms: independent populations of
// accounts, each stored in its own SQLite database (BLUEPRINT §6.3, §29).
package realm

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"time"

	"github.com/arturormk/loginproxy/internal/ids"
	"github.com/arturormk/loginproxy/internal/mfakey"
	"github.com/arturormk/loginproxy/internal/password"
	"github.com/arturormk/loginproxy/internal/totp"
)

// Status is an account's activation state.
type Status string

const (
	StatusActive   Status = "active"
	StatusDisabled Status = "disabled"
)

// ParseStatus validates a status name.
func ParseStatus(s string) (Status, error) {
	switch Status(s) {
	case StatusActive, StatusDisabled:
		return Status(s), nil
	}
	return "", fmt.Errorf("invalid status %q", s)
}

// Kind distinguishes accounts of people from service accounts.
type Kind string

const (
	// KindPerson accounts log in with a password and may hold access tokens.
	KindPerson Kind = "person"
	// KindService accounts never have a password; they authenticate only
	// with access tokens (BLUEPRINT §18).
	KindService Kind = "service"
)

// ErrServiceAccount is returned when a password operation is attempted on a
// service account.
var ErrServiceAccount = errors.New("service accounts have no password")

// User is an authentication account as seen by administrators. It never
// carries the password hash.
type User struct {
	ID                string     `json:"id"`
	Username          string     `json:"username"`
	Kind              Kind       `json:"kind"`
	Status            Status     `json:"status"`
	HasPassword       bool       `json:"has_password"`
	CreatedAt         time.Time  `json:"created_at"`
	UpdatedAt         time.Time  `json:"updated_at"`
	PasswordChangedAt *time.Time `json:"password_changed_at,omitempty"`
	LastLoginAt       *time.Time `json:"last_login_at,omitempty"`
}

// ErrInvalidCredentials is the only authentication failure callers outside
// this package may act on; the precise reason is available through
// AuthError for audit logging and must never reach the client.
var ErrInvalidCredentials = errors.New("invalid credentials")

// AuthError records why an authentication attempt failed.
type AuthError struct {
	// Reason is one of: unknown_user, no_password, service_account,
	// wrong_password, disabled, invalid_password; for codes (ADR 0020):
	// invalid_code, wrong_code, replay, no_factor, wrong_recovery_code.
	Reason string
	// UserID is set when the attempted account exists.
	UserID string
}

func (e *AuthError) Error() string        { return "invalid credentials (" + e.Reason + ")" }
func (e *AuthError) Is(target error) bool { return target == ErrInvalidCredentials }

// Options configure a Realm.
type Options struct {
	Usernames UsernamePolicy
	Passwords password.Policy
	Hasher    *password.Hasher
	Logger    *slog.Logger
	// MFA configures multi-factor authentication; nil when the realm uses
	// passwords alone.
	MFA *MFAOptions
	// Passkeys is the realm's passkey policy (ADR 0022).
	Passkeys PasskeyOptions
}

// MFAOptions configure a realm's TOTP factor (ADR 0020).
type MFAOptions struct {
	Key *mfakey.Key
	// Issuer is the service name shown in authenticator apps.
	Issuer string
	// EnrollmentWindow, if positive, is how long a new or reset account
	// may take to enroll.
	EnrollmentWindow time.Duration
	// CodeOnly is set in realms whose authentication is "totp": a username
	// and a code log in, and passwords are not used.
	CodeOnly bool
}

// Realm provides the account operations of one realm.
type Realm struct {
	name      string
	store     *Store
	usernames UsernamePolicy
	passwords password.Policy
	hasher    *password.Hasher
	log       *slog.Logger
	mfa       *MFAOptions
	passkeys  PasskeyOptions
	dummyTOTP []byte

	now   func() time.Time
	newID func() string
}

// New wraps an open store.
func New(name string, store *Store, o Options) *Realm {
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	return &Realm{
		name:      name,
		store:     store,
		usernames: o.Usernames,
		passwords: o.Passwords,
		hasher:    o.Hasher,
		log:       o.Logger.With("realm", name),
		mfa:       o.MFA,
		passkeys:  o.Passkeys,
		dummyTOTP: totp.NewSecret(),
		now:       func() time.Time { return time.Now().UTC() },
		newID:     ids.NewUUID,
	}
}

// Name returns the realm's configured name.
func (r *Realm) Name() string { return r.name }

// Close closes the realm's database.
func (r *Realm) Close() error { return r.store.Close() }

// CreateUser creates an active account. A nil password creates an account
// that cannot authenticate until a password is set.
func (r *Realm) CreateUser(ctx context.Context, username string, pw *string) (User, error) {
	return r.create(ctx, username, KindPerson, pw)
}

// CreateServiceAccount creates an active service account. It can never
// have a password and authenticates only with access tokens.
func (r *Realm) CreateServiceAccount(ctx context.Context, username string) (User, error) {
	return r.create(ctx, username, KindService, nil)
}

func (r *Realm) create(ctx context.Context, username string, kind Kind, pw *string) (User, error) {
	key, err := r.usernames.Check(username)
	if err != nil {
		return User{}, err
	}
	now := r.now()
	rec := &record{User: User{
		Username:  username,
		Kind:      kind,
		Status:    StatusActive,
		CreatedAt: now,
		UpdatedAt: now,
	}}
	if kind == KindPerson {
		rec.mfaEnrollBy = r.enrollmentDeadline(now)
	}
	if pw != nil {
		n, err := r.passwords.Check(*pw, username)
		if err != nil {
			return User{}, err
		}
		if rec.passwordHash, err = r.hasher.Hash(ctx, n); err != nil {
			return User{}, err
		}
		rec.HasPassword = true
		rec.PasswordChangedAt = &now
	}

	// A collision of 122 random bits is not expected to ever happen, but a
	// UUID must never be reassigned, so it is checked and retried anyway.
	for range 3 {
		rec.ID = r.newID()
		err = r.store.insert(ctx, rec, key)
		if !errors.Is(err, errIDTaken) {
			break
		}
		r.log.Error("generated user ID collided with an existing or deleted account; retrying")
	}
	if err != nil {
		return User{}, err
	}
	r.log.Info("user created", "user_id", rec.ID, "kind", rec.Kind, "has_password", rec.HasPassword)
	return rec.User, nil
}

// User returns the account with the given UUID.
func (r *Realm) User(ctx context.Context, id string) (User, error) {
	if _, err := ids.ParseUUID(id); err != nil {
		return User{}, ErrNotFound
	}
	rec, err := r.store.byID(ctx, id)
	if err != nil {
		return User{}, err
	}
	return rec.User, nil
}

// UserByName returns the account with the given username, compared
// case-insensitively.
func (r *Realm) UserByName(ctx context.Context, username string) (User, error) {
	rec, err := r.store.byKey(ctx, Key(username))
	if err != nil {
		return User{}, err
	}
	return rec.User, nil
}

// Users lists every account, ordered by username.
func (r *Realm) Users(ctx context.Context) ([]User, error) { return r.store.list(ctx) }

// Counts returns the number of accounts and of active accounts.
func (r *Realm) Counts(ctx context.Context) (total, active int, err error) {
	return r.store.counts(ctx)
}

// Rename changes an account's username. The UUID is unaffected.
func (r *Realm) Rename(ctx context.Context, id, username string) (User, error) {
	key, err := r.usernames.Check(username)
	if err != nil {
		return User{}, err
	}
	if _, err := ids.ParseUUID(id); err != nil {
		return User{}, ErrNotFound
	}
	if err := r.store.setUsername(ctx, id, username, key, r.now()); err != nil {
		return User{}, err
	}
	r.log.Info("user renamed", "user_id", id)
	return r.User(ctx, id)
}

// SetPassword sets a new password, subject to the realm's policy. Callers
// verify the old password first for self-service changes and revoke
// sessions as appropriate.
func (r *Realm) SetPassword(ctx context.Context, id, pw string) (User, error) {
	u, err := r.User(ctx, id)
	if err != nil {
		return User{}, err
	}
	if u.Kind == KindService {
		return User{}, ErrServiceAccount
	}
	n, err := r.passwords.Check(pw, u.Username)
	if err != nil {
		return User{}, err
	}
	hash, err := r.hasher.Hash(ctx, n)
	if err != nil {
		return User{}, err
	}
	if err := r.store.setPasswordHash(ctx, id, hash, r.now()); err != nil {
		return User{}, err
	}
	r.log.Info("password set", "user_id", id)
	return r.User(ctx, id)
}

// SetStatus enables or disables an account.
func (r *Realm) SetStatus(ctx context.Context, id string, status Status) (User, error) {
	if _, err := ParseStatus(string(status)); err != nil {
		return User{}, err
	}
	if _, err := ids.ParseUUID(id); err != nil {
		return User{}, ErrNotFound
	}
	if err := r.store.setStatus(ctx, id, status, r.now()); err != nil {
		return User{}, err
	}
	r.log.Info("user status changed", "user_id", id, "status", status)
	return r.User(ctx, id)
}

// Delete removes an account permanently. Its UUID is retired, never reused.
func (r *Realm) Delete(ctx context.Context, id string) error {
	if _, err := ids.ParseUUID(id); err != nil {
		return ErrNotFound
	}
	if err := r.store.remove(ctx, id, r.now()); err != nil {
		return err
	}
	r.log.Info("user deleted", "user_id", id)
	return nil
}

// Authenticate verifies a username and password and records the login.
// Every failure is reported as an *AuthError matching
// ErrInvalidCredentials, and every path through the function performs one
// password hash verification, so neither the result nor its timing reveals
// whether the account exists, is disabled or has a password (BLUEPRINT
// §32). Infrastructure errors are returned as themselves and must not be
// treated as a failed login.
func (r *Realm) Authenticate(ctx context.Context, username, pw string) (User, error) {
	return r.verify(ctx, func() (*record, error) { return r.store.byKey(ctx, Key(username)) }, pw, true)
}

// CheckPassword is Authenticate without recording a login, for the first
// step of a login that still needs a second factor (ADR 0020). The caller
// records the login with RecordLogin once it completes.
func (r *Realm) CheckPassword(ctx context.Context, username, pw string) (User, error) {
	return r.verify(ctx, func() (*record, error) { return r.store.byKey(ctx, Key(username)) }, pw, false)
}

// RecordLogin records a completed login.
func (r *Realm) RecordLogin(ctx context.Context, id string) error {
	return r.store.setLastLogin(ctx, id, r.now())
}

// VerifyPassword checks the current password of the account with the given
// UUID, with the same guarantees as Authenticate, without recording a login.
// It is used before self-service password changes.
func (r *Realm) VerifyPassword(ctx context.Context, id, pw string) (User, error) {
	return r.verify(ctx, func() (*record, error) {
		if _, err := ids.ParseUUID(id); err != nil {
			return nil, ErrNotFound
		}
		return r.store.byID(ctx, id)
	}, pw, false)
}

func (r *Realm) verify(ctx context.Context, lookup func() (*record, error), pw string, recordLogin bool) (User, error) {
	n, err := password.Normalize(pw)
	if err != nil {
		// Rejected on its own merits, before any lookup.
		return User{}, &AuthError{Reason: "invalid_password"}
	}

	rec, err := lookup()
	if errors.Is(err, ErrNotFound) {
		if err := r.hasher.VerifyDummy(ctx, n); err != nil {
			return User{}, err
		}
		return User{}, &AuthError{Reason: "unknown_user"}
	}
	if err != nil {
		return User{}, err
	}
	if !rec.HasPassword || rec.Kind == KindService {
		if err := r.hasher.VerifyDummy(ctx, n); err != nil {
			return User{}, err
		}
		reason := "no_password"
		if rec.Kind == KindService {
			reason = "service_account"
		}
		return User{}, &AuthError{Reason: reason, UserID: rec.ID}
	}

	ok, rehash, err := r.hasher.Verify(ctx, n, rec.passwordHash)
	if err != nil {
		return User{}, fmt.Errorf("verifying password of %s: %w", rec.ID, err)
	}
	if !ok {
		return User{}, &AuthError{Reason: "wrong_password", UserID: rec.ID}
	}
	// Status is checked only after the password, so that the reason for a
	// refusal is never observable without knowing the password.
	if rec.Status != StatusActive {
		return User{}, &AuthError{Reason: "disabled", UserID: rec.ID}
	}

	if rehash {
		if hash, err := r.hasher.Hash(ctx, n); err == nil {
			if err := r.store.replacePasswordHash(ctx, rec.ID, rec.passwordHash, hash); err == nil {
				r.log.Info("password hash upgraded", "user_id", rec.ID)
			}
		}
	}
	if recordLogin {
		now := r.now()
		if err := r.store.setLastLogin(ctx, rec.ID, now); err != nil {
			return User{}, err
		}
		rec.LastLoginAt = &now
	}
	return rec.User, nil
}

// Manager holds every configured realm.
type Manager struct {
	realms map[string]*Realm
}

// NewManager returns a Manager for the given realms.
func NewManager(realms ...*Realm) *Manager {
	m := &Manager{realms: make(map[string]*Realm, len(realms))}
	for _, r := range realms {
		m.realms[r.name] = r
	}
	return m
}

// Get returns the named realm.
func (m *Manager) Get(name string) (*Realm, bool) {
	r, ok := m.realms[name]
	return r, ok
}

// Names returns the realm names in sorted order.
func (m *Manager) Names() []string {
	names := make([]string, 0, len(m.realms))
	for n := range m.realms {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

// Close closes every realm database.
func (m *Manager) Close() error {
	var errs []error
	for _, r := range m.realms {
		errs = append(errs, r.Close())
	}
	return errors.Join(errs...)
}
