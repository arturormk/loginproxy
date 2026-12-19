package realm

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

// Registration invitations (BLUEPRINT §20, §22). An invitation authorises
// a limited number of registrations in one realm, optionally only through
// one application's registration endpoint. Its token is a credential: it is
// returned once when created, and only its SHA-256 is stored.

// InvitationPrefix starts every invitation token: "lpi1_" and 43 base64url
// characters (32 random bytes).
const InvitationPrefix = "lpi1_"

// Invitation limits.
const (
	MinInvitationLifetime = time.Minute
	MaxInvitationLifetime = 365 * 24 * time.Hour
	MaxInvitationUses     = 1000
	maxInvitationName     = 100
)

// Invitation states.
const (
	InvitationActive  = "active"
	InvitationExpired = "expired"
	InvitationUsedUp  = "used_up"
	InvitationRevoked = "revoked"
)

// Invitation is an invitation record. It never contains the token.
type Invitation struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Realm string `json:"realm"`
	// Application restricts registration to that application's endpoint;
	// empty means any registration endpoint of the realm.
	Application string `json:"application,omitempty"`
	// CreatedByApplication names the application that created the
	// invitation through the application API; empty means an
	// administrator.
	CreatedByApplication string     `json:"created_by_application,omitempty"`
	CreatedAt            time.Time  `json:"created_at"`
	ExpiresAt            time.Time  `json:"expires_at"`
	MaxUses              int        `json:"max_uses"`
	Uses                 int        `json:"uses"`
	RevokedAt            *time.Time `json:"revoked_at,omitempty"`
	RevokeReason         string     `json:"revoke_reason,omitempty"`
	State                string     `json:"state"`
	// UserIDs lists the accounts registered with the invitation, oldest
	// first. Filled in by single-invitation lookups only.
	UserIDs []string `json:"user_ids,omitempty"`
	// EnrollmentFor is set on enrollment invitations (ADR 0020): the
	// account that may enroll an authenticator with it. Such invitations
	// never register accounts.
	EnrollmentFor string `json:"enrollment_for,omitempty"`
}

// Active reports whether the invitation can still be used.
func (i Invitation) Active() bool { return i.State == InvitationActive }

// InvitationRequest describes an invitation to create.
type InvitationRequest struct {
	Name                 string
	Application          string
	CreatedByApplication string
	Lifetime             time.Duration
	MaxUses              int
}

// InvitationRequestError explains why an invitation could not be created.
type InvitationRequestError struct {
	Reason  string // invalid_name, invalid_expiry, invalid_uses
	Message string
}

func (e *InvitationRequestError) Error() string { return e.Message }

// ErrInvitationNotFound is returned when an invitation ID is unknown.
var ErrInvitationNotFound = errors.New("invitation not found")

// ErrInvalidInvitation is the only invitation failure a registering client
// may learn about; the precise reason is in InvitationError, for the audit
// log.
var ErrInvalidInvitation = errors.New("invalid invitation")

// InvitationError records why an invitation was not accepted.
type InvitationError struct {
	// Reason is one of: malformed, unknown, expired, used_up, revoked,
	// wrong_application; not_registration (an enrollment invitation used
	// to register); for enrollment: not_enrollment, wrong_user, disabled,
	// service_account.
	Reason string
	// InvitationID is set when the token designates an invitation.
	InvitationID string
}

func (e *InvitationError) Error() string        { return "invalid invitation (" + e.Reason + ")" }
func (e *InvitationError) Is(target error) bool { return target == ErrInvalidInvitation }

// CreateInvitation issues an invitation and returns it with its token,
// which cannot be recovered later.
func (r *Realm) CreateInvitation(ctx context.Context, req InvitationRequest) (Invitation, string, error) {
	name := strings.TrimSpace(req.Name)
	if len(name) > maxInvitationName || strings.IndexFunc(name, func(c rune) bool { return !unicode.IsPrint(c) }) >= 0 {
		return Invitation{}, "", &InvitationRequestError{"invalid_name",
			fmt.Sprintf("invitation names are at most %d printable characters", maxInvitationName)}
	}
	if req.Lifetime < MinInvitationLifetime || req.Lifetime > MaxInvitationLifetime {
		return Invitation{}, "", &InvitationRequestError{"invalid_expiry", "invitation lifetime must be between one minute and 365 days"}
	}
	if req.MaxUses < 1 || req.MaxUses > MaxInvitationUses {
		return Invitation{}, "", &InvitationRequestError{"invalid_uses",
			fmt.Sprintf("an invitation allows between 1 and %d registrations", MaxInvitationUses)}
	}
	now := r.now()
	token, hash := secret.New(InvitationPrefix)
	id := ids.NewUUID()
	_, err := r.store.db.ExecContext(ctx, `
		INSERT INTO invitations (id, token_hash, name, application, created_by_app, created_at, expires_at, max_uses)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		id, hash, name, nullString(req.Application), nullString(req.CreatedByApplication),
		toMillis(now), toMillis(now.Add(req.Lifetime)), req.MaxUses)
	if err != nil {
		return Invitation{}, "", err
	}
	attrs := []any{"invitation_id", id, "max_uses", req.MaxUses, "expires_in", req.Lifetime}
	if req.Application != "" {
		attrs = append(attrs, "application", req.Application)
	}
	if req.CreatedByApplication != "" {
		attrs = append(attrs, "created_by_application", req.CreatedByApplication)
	}
	r.log.Info("invitation created", attrs...)
	inv, err := r.Invitation(ctx, id)
	return inv, token, err
}

const invitationColumns = `id, name, application, created_by_app, created_at, expires_at, max_uses, uses, revoked_at, revoke_reason, user_id`

func (r *Realm) scanInvitation(row scanner) (Invitation, error) {
	var (
		inv                Invitation
		app, creator, why  sql.NullString
		created, exp       int64
		revoked            sql.NullInt64
		maxUses, usesSoFar int
		enrollFor          sql.NullString
	)
	err := row.Scan(&inv.ID, &inv.Name, &app, &creator, &created, &exp, &maxUses, &usesSoFar, &revoked, &why, &enrollFor)
	if errors.Is(err, sql.ErrNoRows) {
		return Invitation{}, ErrInvitationNotFound
	}
	if err != nil {
		return Invitation{}, err
	}
	inv.Realm = r.name
	inv.Application, inv.CreatedByApplication = app.String, creator.String
	inv.CreatedAt, inv.ExpiresAt = fromMillis(created), fromMillis(exp)
	inv.MaxUses, inv.Uses = maxUses, usesSoFar
	inv.RevokedAt, inv.RevokeReason = nullTime(revoked), why.String
	inv.EnrollmentFor = enrollFor.String
	switch {
	case inv.RevokedAt != nil:
		inv.State = InvitationRevoked
	case inv.Uses >= inv.MaxUses:
		inv.State = InvitationUsedUp
	case !r.now().Before(inv.ExpiresAt):
		inv.State = InvitationExpired
	default:
		inv.State = InvitationActive
	}
	return inv, nil
}

// Invitation returns an invitation by ID, with the accounts registered
// with it.
func (r *Realm) Invitation(ctx context.Context, id string) (Invitation, error) {
	if _, err := ids.ParseUUID(id); err != nil {
		return Invitation{}, ErrInvitationNotFound
	}
	inv, err := r.scanInvitation(r.store.db.QueryRowContext(ctx,
		"SELECT "+invitationColumns+" FROM invitations WHERE id = ?", id))
	if err != nil {
		return Invitation{}, err
	}
	rows, err := r.store.db.QueryContext(ctx,
		"SELECT user_id FROM invitation_uses WHERE invitation_id = ? ORDER BY used_at, user_id", id)
	if err != nil {
		return Invitation{}, err
	}
	defer rows.Close()
	for rows.Next() {
		var uid string
		if err := rows.Scan(&uid); err != nil {
			return Invitation{}, err
		}
		inv.UserIDs = append(inv.UserIDs, uid)
	}
	return inv, rows.Err()
}

// InvitationFilter selects invitations. Empty fields match everything.
type InvitationFilter struct {
	Application          string
	CreatedByApplication string
	// Inactive includes expired, used-up and revoked invitations.
	Inactive bool
}

// Invitations lists matching invitations, newest first.
func (r *Realm) Invitations(ctx context.Context, f InvitationFilter) ([]Invitation, error) {
	q := "SELECT " + invitationColumns + " FROM invitations WHERE 1 = 1"
	var args []any
	if f.Application != "" {
		q += " AND application = ?"
		args = append(args, f.Application)
	}
	if f.CreatedByApplication != "" {
		q += " AND created_by_app = ?"
		args = append(args, f.CreatedByApplication)
	}
	q += " ORDER BY created_at DESC, id"
	rows, err := r.store.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Invitation{}
	for rows.Next() {
		inv, err := r.scanInvitation(rows)
		if err != nil {
			return nil, err
		}
		if inv.Active() || f.Inactive {
			out = append(out, inv)
		}
	}
	return out, rows.Err()
}

// RevokeInvitation ends an invitation. Revoking it again is not an error.
func (r *Realm) RevokeInvitation(ctx context.Context, id, reason string) (Invitation, error) {
	if _, err := ids.ParseUUID(id); err != nil {
		return Invitation{}, ErrInvitationNotFound
	}
	res, err := r.store.db.ExecContext(ctx,
		"UPDATE invitations SET revoked_at = coalesce(revoked_at, ?), revoke_reason = coalesce(revoke_reason, ?) WHERE id = ?",
		toMillis(r.now()), reason, id)
	if err != nil {
		return Invitation{}, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return Invitation{}, ErrInvitationNotFound
	}
	r.log.Info("invitation revoked", "invitation_id", id, "reason", reason)
	return r.Invitation(ctx, id)
}

// Registration is a self-service account creation request.
type Registration struct {
	Username   string
	Password   string
	Invitation string
	// Application is the application whose endpoint received the request.
	Application string
}

// invitationProblem returns why an invitation cannot be used now through
// the given application, or "" if it can.
func invitationProblem(inv Invitation, app string) string {
	switch {
	case inv.State != InvitationActive:
		return inv.State
	case inv.EnrollmentFor != "":
		return "not_registration"
	case inv.Application != "" && inv.Application != app:
		return "wrong_application"
	}
	return ""
}

func (r *Realm) invitationByToken(ctx context.Context, q interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}, token string) (Invitation, error) {
	hash, ok := secret.Hash(InvitationPrefix, token)
	if !ok {
		return Invitation{}, &InvitationError{Reason: "malformed"}
	}
	inv, err := r.scanInvitation(q.QueryRowContext(ctx,
		"SELECT "+invitationColumns+" FROM invitations WHERE token_hash = ?", hash))
	if errors.Is(err, ErrInvitationNotFound) {
		return Invitation{}, &InvitationError{Reason: "unknown"}
	}
	return inv, err
}

// Register creates a person account with a password, consuming one use of
// an invitation. Checking the invitation, creating the account and
// consuming the invitation happen in one transaction, so an invitation can
// never be used more often than it allows.
//
// The invitation is checked first: a client without a valid invitation
// learns nothing about usernames or policies. Errors are *InvitationError
// (matching ErrInvalidInvitation), ErrUsernameTaken, *UsernameError,
// *password.PolicyError, or infrastructure failures.
func (r *Realm) Register(ctx context.Context, reg Registration) (User, Invitation, error) {
	pr, _, err := r.PrepareRegistration(ctx, reg, true)
	if err != nil {
		return User{}, Invitation{}, err
	}
	tx, err := r.store.db.BeginTx(ctx, nil)
	if err != nil {
		return User{}, Invitation{}, err
	}
	defer tx.Rollback()
	rec, inv, err := r.registerTx(ctx, tx, pr)
	if err != nil {
		return User{}, Invitation{}, err
	}
	if err := tx.Commit(); err != nil {
		return User{}, Invitation{}, err
	}
	r.log.Info("user registered", "user_id", rec.ID, "invitation_id", inv.ID, "application", reg.Application)
	return rec.User, inv, nil
}

// PreparedRegistration is a registration that passed every check but has
// not created its account yet: in realms that use TOTP, the account is
// created only when the user confirms an authenticator (ADR 0020). It holds
// no plaintext password.
type PreparedRegistration struct {
	// UserID is the account's UUID, chosen when the registration is
	// prepared so that a passkey can be bound to it before the account
	// exists (ADR 0022).
	UserID       string `json:"user_id,omitempty"`
	Username     string `json:"username"`
	PasswordHash string `json:"password_hash,omitempty"`
	InvitationID string `json:"invitation_id"`
	Application  string `json:"application"`
}

// PrepareRegistration runs the checks of Register without creating the
// account. withPassword says whether the realm's accounts have passwords;
// without, reg.Password must be empty.
func (r *Realm) PrepareRegistration(ctx context.Context, reg Registration, withPassword bool) (PreparedRegistration, Invitation, error) {
	inv, err := r.invitationByToken(ctx, r.store.db, reg.Invitation)
	if err != nil {
		return PreparedRegistration{}, Invitation{}, err
	}
	if why := invitationProblem(inv, reg.Application); why != "" {
		return PreparedRegistration{}, Invitation{}, &InvitationError{Reason: why, InvitationID: inv.ID}
	}
	key, err := r.usernames.Check(reg.Username)
	if err != nil {
		return PreparedRegistration{}, Invitation{}, err
	}
	var n string
	if withPassword {
		if n, err = r.passwords.Check(reg.Password, reg.Username); err != nil {
			return PreparedRegistration{}, Invitation{}, err
		}
	}
	// Cheap check before the expensive hash; the transaction that creates
	// the account is what guarantees uniqueness.
	switch _, err := r.store.byKey(ctx, key); {
	case err == nil:
		return PreparedRegistration{}, Invitation{}, ErrUsernameTaken
	case !errors.Is(err, ErrNotFound):
		return PreparedRegistration{}, Invitation{}, err
	}
	pr := PreparedRegistration{UserID: r.newID(), Username: reg.Username, InvitationID: inv.ID, Application: reg.Application}
	if withPassword {
		if pr.PasswordHash, err = r.hasher.Hash(ctx, n); err != nil {
			return PreparedRegistration{}, Invitation{}, err
		}
	}
	return pr, inv, nil
}

// registerTx creates the account of a prepared registration and consumes
// its invitation, re-checking the invitation under the write lock: another
// registration may have used the last place, or an administrator revoked
// it.
func (r *Realm) registerTx(ctx context.Context, tx *sql.Tx, pr PreparedRegistration) (*record, Invitation, error) {
	key, err := r.usernames.Check(pr.Username)
	if err != nil {
		return nil, Invitation{}, err
	}
	inv, err := r.scanInvitation(tx.QueryRowContext(ctx,
		"SELECT "+invitationColumns+" FROM invitations WHERE id = ?", pr.InvitationID))
	if errors.Is(err, ErrInvitationNotFound) {
		return nil, Invitation{}, &InvitationError{Reason: "unknown"}
	}
	if err != nil {
		return nil, Invitation{}, err
	}
	if why := invitationProblem(inv, pr.Application); why != "" {
		return nil, Invitation{}, &InvitationError{Reason: why, InvitationID: inv.ID}
	}

	now := r.now()
	rec := &record{User: User{
		Username: pr.Username, Kind: KindPerson, Status: StatusActive,
		CreatedAt: now, UpdatedAt: now,
	}, passwordHash: pr.PasswordHash, mfaEnrollBy: r.enrollmentDeadline(now)}
	if pr.PasswordHash != "" {
		rec.HasPassword, rec.PasswordChangedAt = true, &now
	}
	for range 3 {
		rec.ID = pr.UserID
		if rec.ID == "" {
			rec.ID = r.newID()
		}
		err = insertTx(ctx, tx, rec, key)
		if !errors.Is(err, errIDTaken) || pr.UserID != "" {
			break
		}
		r.log.Error("generated user ID collided with an existing or deleted account; retrying")
	}
	if err != nil {
		return nil, Invitation{}, err
	}
	if err := useInvitationTx(ctx, tx, inv.ID, rec.ID, now); err != nil {
		return nil, Invitation{}, err
	}
	inv.Uses++
	if inv.Uses >= inv.MaxUses {
		inv.State = InvitationUsedUp
	}
	return rec, inv, nil
}

func useInvitationTx(ctx context.Context, tx *sql.Tx, invID, userID string, now time.Time) error {
	if _, err := tx.ExecContext(ctx, "UPDATE invitations SET uses = uses + 1 WHERE id = ?", invID); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx,
		"INSERT INTO invitation_uses (invitation_id, user_id, used_at) VALUES (?, ?, ?)",
		invID, userID, toMillis(now))
	return err
}
