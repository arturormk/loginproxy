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
	"github.com/arturormk/loginproxy/internal/sqlitedb"
	"github.com/arturormk/loginproxy/internal/sshsig"
	"golang.org/x/crypto/ssh"
)

// SSH keys let service accounts authenticate with a signed challenge
// instead of a stored secret (ADR 0021). They are account credentials,
// like passwords: deleted with the account, kept while it is disabled.

// MaxKeysPerAccount bounds the keys of one account.
const MaxKeysPerAccount = 20

const maxKeyName = 100

// Key errors.
var (
	ErrKeyNotFound = errors.New("no such SSH key")
	// ErrKeyTaken means the key is registered already, to this or another
	// account of the realm.
	ErrKeyTaken = errors.New("SSH key already registered in this realm")
	// ErrPersonKey means keys were requested for a person's account.
	ErrPersonKey = errors.New("only service accounts may have SSH keys")
)

// KeyError explains why a key was not accepted.
type KeyError struct {
	Reason  string // invalid_key, unsupported_key, invalid_name, too_many_keys
	Message string
}

func (e *KeyError) Error() string { return e.Message }

// SSHKey is a registered SSH public key.
type SSHKey struct {
	ID          string     `json:"id"`
	UserID      string     `json:"user_id"`
	Fingerprint string     `json:"fingerprint"`
	Type        string     `json:"type"`
	PublicKey   string     `json:"public_key"` // authorized_keys format, without comment
	Name        string     `json:"name"`
	CreatedAt   time.Time  `json:"created_at"`
	LastUsedAt  *time.Time `json:"last_used_at,omitempty"`
}

const keyColumns = `id, user_id, fingerprint, public_key, name, created_at, last_used_at`

func scanKey(row scanner) (SSHKey, error) {
	var (
		k       SSHKey
		blob    []byte
		created int64
		used    sql.NullInt64
	)
	err := row.Scan(&k.ID, &k.UserID, &k.Fingerprint, &blob, &k.Name, &created, &used)
	if errors.Is(err, sql.ErrNoRows) {
		return SSHKey{}, ErrKeyNotFound
	}
	if err != nil {
		return SSHKey{}, err
	}
	pk, err := ssh.ParsePublicKey(blob)
	if err != nil {
		return SSHKey{}, fmt.Errorf("stored SSH key %s: %w", k.ID, err)
	}
	k.Type = pk.Type()
	k.PublicKey = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pk)))
	k.CreatedAt, k.LastUsedAt = fromMillis(created), nullTime(used)
	return k, nil
}

// AddKey registers a public key, given in authorized_keys format, for a
// service account. An empty name takes the key's comment.
func (r *Realm) AddKey(ctx context.Context, userID, publicKey, name string) (SSHKey, error) {
	u, err := r.User(ctx, userID)
	if err != nil {
		return SSHKey{}, err
	}
	if u.Kind != KindService {
		return SSHKey{}, ErrPersonKey
	}
	pk, comment, err := sshsig.ParsePublicKey(publicKey)
	switch {
	case errors.Is(err, sshsig.ErrUnsupportedKey):
		return SSHKey{}, &KeyError{"unsupported_key", err.Error()}
	case err != nil:
		return SSHKey{}, &KeyError{"invalid_key", err.Error()}
	}
	if name = strings.TrimSpace(name); name == "" {
		name = strings.TrimSpace(comment)
	}
	if len(name) > maxKeyName || strings.IndexFunc(name, func(c rune) bool { return !unicode.IsPrint(c) }) >= 0 {
		return SSHKey{}, &KeyError{"invalid_name", fmt.Sprintf("key names are at most %d printable characters", maxKeyName)}
	}

	tx, err := r.store.db.BeginTx(ctx, nil)
	if err != nil {
		return SSHKey{}, err
	}
	defer tx.Rollback()
	var n int
	if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM ssh_keys WHERE user_id = ?", u.ID).Scan(&n); err != nil {
		return SSHKey{}, err
	}
	if n >= MaxKeysPerAccount {
		return SSHKey{}, &KeyError{"too_many_keys", fmt.Sprintf("an account may have at most %d SSH keys", MaxKeysPerAccount)}
	}
	id := r.newID()
	_, err = tx.ExecContext(ctx, `INSERT INTO ssh_keys (id, user_id, fingerprint, public_key, name, created_at)
		VALUES (?, ?, ?, ?, ?, ?)`, id, u.ID, sshsig.Fingerprint(pk), pk.Marshal(), name, toMillis(r.now()))
	if sqlitedb.IsUniqueViolation(err, "ssh_keys.fingerprint") {
		return SSHKey{}, ErrKeyTaken
	}
	if err != nil {
		return SSHKey{}, err
	}
	if err := tx.Commit(); err != nil {
		return SSHKey{}, err
	}
	r.log.Info("SSH key added", "user_id", u.ID, "key_id", id, "fingerprint", sshsig.Fingerprint(pk))
	return r.getKey(ctx, "id = ?", id)
}

func (r *Realm) getKey(ctx context.Context, where string, args ...any) (SSHKey, error) {
	return scanKey(r.store.db.QueryRowContext(ctx, "SELECT "+keyColumns+" FROM ssh_keys WHERE "+where, args...))
}

// Keys lists an account's keys, oldest first.
func (r *Realm) Keys(ctx context.Context, userID string) ([]SSHKey, error) {
	if _, err := r.User(ctx, userID); err != nil {
		return nil, err
	}
	rows, err := r.store.db.QueryContext(ctx, "SELECT "+keyColumns+" FROM ssh_keys WHERE user_id = ? ORDER BY created_at, id", userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []SSHKey{}
	for rows.Next() {
		k, err := scanKey(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

// KeyCounts returns the number of keys of each account that has any.
func (r *Realm) KeyCounts(ctx context.Context) (map[string]int, error) {
	rows, err := r.store.db.QueryContext(ctx, "SELECT user_id, count(*) FROM ssh_keys GROUP BY user_id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var (
			id string
			n  int
		)
		if err := rows.Scan(&id, &n); err != nil {
			return nil, err
		}
		out[id] = n
	}
	return out, rows.Err()
}

// RemoveKey deletes one of an account's keys, named by ID or fingerprint,
// and returns it. The caller revokes the tokens issued with it.
func (r *Realm) RemoveKey(ctx context.Context, userID, ref string) (SSHKey, error) {
	var (
		k   SSHKey
		err error
	)
	if strings.HasPrefix(ref, "SHA256:") {
		k, err = r.getKey(ctx, "fingerprint = ? AND user_id = ?", ref, userID)
	} else if _, perr := ids.ParseUUID(ref); perr == nil {
		k, err = r.getKey(ctx, "id = ? AND user_id = ?", ref, userID)
	} else {
		err = ErrKeyNotFound
	}
	if err != nil {
		return SSHKey{}, err
	}
	res, err := r.store.db.ExecContext(ctx, "DELETE FROM ssh_keys WHERE id = ?", k.ID)
	if err != nil {
		return SSHKey{}, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return SSHKey{}, ErrKeyNotFound
	}
	r.log.Info("SSH key removed", "user_id", userID, "key_id", k.ID, "fingerprint", k.Fingerprint)
	return k, nil
}

// KeyByFingerprint returns the key registered with a fingerprint.
func (r *Realm) KeyByFingerprint(ctx context.Context, fingerprint string) (SSHKey, error) {
	return r.getKey(ctx, "fingerprint = ?", fingerprint)
}

// HasKey reports whether a key is still registered to an account.
func (r *Realm) HasKey(ctx context.Context, keyID, userID string) (bool, error) {
	var n int
	err := r.store.db.QueryRowContext(ctx, "SELECT count(*) FROM ssh_keys WHERE id = ? AND user_id = ?", keyID, userID).Scan(&n)
	return n > 0, err
}

// RecordKeyUse sets a key's last use.
func (r *Realm) RecordKeyUse(ctx context.Context, keyID string) error {
	_, err := r.store.db.ExecContext(ctx, "UPDATE ssh_keys SET last_used_at = ? WHERE id = ?", toMillis(r.now()), keyID)
	return err
}
