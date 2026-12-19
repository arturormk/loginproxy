package realm

import (
	"context"
	"errors"
	"time"

	"github.com/arturormk/loginproxy/internal/ids"
	"github.com/arturormk/loginproxy/internal/secret"
)

// Enrollment invitations and registration with an authenticator
// (ADR 0020). An enrollment invitation lets one existing account enroll an
// authenticator once, without its password: the way in for accounts of
// realms that use codes alone, and after a lost phone without recovery
// codes. Only administrators create them.

// DefaultEnrollmentInvitationLifetime is used when none is given.
const DefaultEnrollmentInvitationLifetime = 7 * 24 * time.Hour

// CreateEnrollmentInvitation issues a single-use invitation for the
// account to enroll an authenticator, and returns it with its token, which
// cannot be recovered later.
func (r *Realm) CreateEnrollmentInvitation(ctx context.Context, userID string, lifetime time.Duration) (Invitation, string, error) {
	if r.mfa == nil {
		return Invitation{}, "", ErrMFAUnavailable
	}
	if lifetime < MinInvitationLifetime || lifetime > MaxInvitationLifetime {
		return Invitation{}, "", &InvitationRequestError{"invalid_expiry", "invitation lifetime must be between one minute and 365 days"}
	}
	u, err := r.User(ctx, userID)
	if err != nil {
		return Invitation{}, "", err
	}
	if u.Kind == KindService {
		return Invitation{}, "", ErrServiceAccount
	}
	now := r.now()
	token, hash := secret.New(InvitationPrefix)
	id := ids.NewUUID()
	if _, err := r.store.db.ExecContext(ctx, `
		INSERT INTO invitations (id, token_hash, name, created_at, expires_at, max_uses, user_id)
		VALUES (?, ?, 'enrollment', ?, ?, 1, ?)`,
		id, hash, toMillis(now), toMillis(now.Add(lifetime)), u.ID); err != nil {
		return Invitation{}, "", err
	}
	r.log.Info("enrollment invitation created", "invitation_id", id, "user_id", u.ID, "expires_in", lifetime)
	inv, err := r.Invitation(ctx, id)
	return inv, token, err
}

// enrollmentProblem returns why an invitation cannot enroll the account,
// or "".
func enrollmentProblem(inv Invitation, u User) string {
	switch {
	case inv.State != InvitationActive:
		return inv.State
	case inv.EnrollmentFor == "":
		return "not_enrollment"
	case inv.EnrollmentFor != u.ID:
		return "wrong_user"
	case u.Kind == KindService:
		return "service_account"
	case u.Status != StatusActive:
		return "disabled"
	}
	return ""
}

// CheckEnrollmentInvitation checks that token is an enrollment invitation
// for the account named username, and returns both. Every problem is an
// *InvitationError matching ErrInvalidInvitation. Nothing is consumed:
// that happens when the enrollment is confirmed.
func (r *Realm) CheckEnrollmentInvitation(ctx context.Context, username, token string) (User, Invitation, error) {
	if r.mfa == nil {
		return User{}, Invitation{}, ErrMFAUnavailable
	}
	inv, err := r.invitationByToken(ctx, r.store.db, token)
	if err != nil {
		return User{}, Invitation{}, err
	}
	rec, err := r.store.byKey(ctx, Key(username))
	if errors.Is(err, ErrNotFound) {
		return User{}, Invitation{}, &InvitationError{Reason: "wrong_user", InvitationID: inv.ID}
	}
	if err != nil {
		return User{}, Invitation{}, err
	}
	if why := enrollmentProblem(inv, rec.User); why != "" {
		return User{}, Invitation{}, &InvitationError{Reason: why, InvitationID: inv.ID}
	}
	return rec.User, inv, nil
}

// EnrollWithInvitation confirms an enrollment started with an enrollment
// invitation: like EnrollTOTP, and the invitation, checked again, is
// consumed in the same transaction.
func (r *Realm) EnrollWithInvitation(ctx context.Context, userID, invitationID string, secret []byte, code string) ([]string, error) {
	if r.mfa == nil {
		return nil, ErrMFAUnavailable
	}
	step, err := r.enrollmentStep(secret, code)
	if err != nil {
		return nil, err
	}
	return r.enrollWithInvitation(ctx, userID, invitationID, r.storeTOTP(secret, step))
}

// enrollWithInvitation stores a confirmed factor and consumes the
// enrollment invitation, in one transaction.
func (r *Realm) enrollWithInvitation(ctx context.Context, userID, invitationID string, store factorStore) ([]string, error) {
	tx, err := r.store.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	inv, err := r.scanInvitation(tx.QueryRowContext(ctx, "SELECT "+invitationColumns+" FROM invitations WHERE id = ?", invitationID))
	if errors.Is(err, ErrInvitationNotFound) {
		return nil, &InvitationError{Reason: "unknown"}
	}
	if err != nil {
		return nil, err
	}
	rec, err := scanRecord(tx.QueryRowContext(ctx, "SELECT "+userColumns+" FROM users WHERE id = ?", userID))
	if err != nil {
		return nil, err
	}
	if why := enrollmentProblem(inv, rec.User); why != "" {
		return nil, &InvitationError{Reason: why, InvitationID: inv.ID}
	}
	codes, err := r.enrollTx(ctx, tx, userID, EnrollReplace, store)
	if err != nil {
		return nil, err
	}
	if err := useInvitationTx(ctx, tx, inv.ID, userID, r.now()); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	r.log.Info("factor enrolled with an invitation", "user_id", userID, "invitation_id", inv.ID)
	return codes, nil
}

// RegisterWithTOTP completes a prepared registration in a realm that uses
// TOTP: code must be valid for secret. In one transaction the invitation
// is checked again, the account is created, the authenticator is stored and
// the invitation is consumed. It returns the account, the invitation and
// the new recovery codes.
func (r *Realm) RegisterWithTOTP(ctx context.Context, pr PreparedRegistration, secret []byte, code string) (User, Invitation, []string, error) {
	if r.mfa == nil {
		return User{}, Invitation{}, nil, ErrMFAUnavailable
	}
	step, err := r.enrollmentStep(secret, code)
	if err != nil {
		return User{}, Invitation{}, nil, err
	}
	return r.registerWithFactor(ctx, pr, r.storeTOTP(secret, step))
}

// registerWithFactor creates the account of a prepared registration with
// its first factor, in one transaction.
func (r *Realm) registerWithFactor(ctx context.Context, pr PreparedRegistration, store factorStore) (User, Invitation, []string, error) {
	tx, err := r.store.db.BeginTx(ctx, nil)
	if err != nil {
		return User{}, Invitation{}, nil, err
	}
	defer tx.Rollback()
	rec, inv, err := r.registerTx(ctx, tx, pr)
	if err != nil {
		return User{}, Invitation{}, nil, err
	}
	codes, err := r.enrollTx(ctx, tx, rec.ID, EnrollFirst, store)
	if err != nil {
		return User{}, Invitation{}, nil, err
	}
	if err := tx.Commit(); err != nil {
		return User{}, Invitation{}, nil, err
	}
	r.log.Info("user registered with a factor", "user_id", rec.ID, "invitation_id", inv.ID, "application", pr.Application)
	return rec.User, inv, codes, nil
}
