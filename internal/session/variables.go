package session

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"regexp"
	"slices"
	"unicode/utf8"
)

// Session variables (BLUEPRINT §23-24, ADR 0013) are a small JSON object
// per session and application: flat, with string, number or boolean
// values. Applications change them with merge patches (RFC 7386, one
// level deep), and every change increments a version.

// Vars is a namespace of session variables, or a patch. Every value is
// the canonical JSON encoding of a scalar; in a patch, "null" deletes.
type Vars map[string]json.RawMessage

// Encode returns the compact JSON of the namespace, keys sorted.
func (v Vars) Encode() []byte {
	if v == nil {
		return []byte("{}")
	}
	b, _ := json.Marshal(map[string]json.RawMessage(v))
	return b
}

// Keys returns the names in v, sorted.
func (v Vars) Keys() []string { return slices.Sorted(maps.Keys(v)) }

// Size limits of a namespace's encoded JSON.
const (
	DefaultVarsBytes = 4096
	MinVarsBytes     = 256
	MaxVarsBytes     = 8192
)

var varKeyRE = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)

// VarsError explains why a patch was refused. Reason is malformed,
// invalid_key, invalid_value or too_large.
type VarsError struct {
	Reason  string
	Message string
}

func (e *VarsError) Error() string { return e.Message }

// ErrVersionConflict means a patch's version precondition did not hold.
var ErrVersionConflict = errors.New("session variables have changed")

func malformed(msg string) error { return &VarsError{"malformed", msg} }

// ParsePatch parses a merge patch strictly: one JSON object of scalar or
// null values, no duplicate keys, valid UTF-8, nothing after the object.
// maxBytes is the limit of the namespace it will apply to; a patch
// cannot usefully be much larger.
func ParsePatch(data []byte, maxBytes int) (Vars, error) {
	if len(data) > 2*maxBytes {
		return nil, &VarsError{"too_large", fmt.Sprintf("the patch is larger than %d bytes", 2*maxBytes)}
	}
	if !utf8.Valid(data) {
		return nil, malformed("the patch is not valid UTF-8")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return nil, malformed("the patch must be a JSON object")
	}
	out := Vars{}
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return nil, malformed("the patch is not valid JSON")
		}
		key := t.(string) // object keys are always strings
		if !varKeyRE.MatchString(key) {
			return nil, &VarsError{"invalid_key", "variable names are 1 to 64 characters among A-Z a-z 0-9 _ . -"}
		}
		if _, dup := out[key]; dup {
			return nil, malformed(fmt.Sprintf("variable %q appears twice", key))
		}
		t, err = dec.Token()
		if err != nil {
			return nil, malformed("the patch is not valid JSON")
		}
		var raw []byte
		switch v := t.(type) {
		case nil:
			raw = []byte("null")
		case bool, string:
			raw, _ = json.Marshal(v)
		case json.Number:
			raw = []byte(v.String())
		default: // '[' or '{'
			return nil, &VarsError{"invalid_value", fmt.Sprintf("variable %q: values must be strings, numbers, booleans or null", key)}
		}
		out[key] = raw
	}
	if t, err := dec.Token(); err != nil || t != json.Delim('}') {
		return nil, malformed("the patch is not valid JSON")
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, malformed("unexpected data after the patch")
	}
	return out, nil
}

// Variables returns an application's namespace of a session and its
// version (0 if nothing was ever stored). It does not check that the
// session is live: callers have validated it.
func (m *Manager) Variables(ctx context.Context, sessionID, app string) (Vars, int64, error) {
	return readVars(ctx, m.db, sessionID, app)
}

type querier interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

func readVars(ctx context.Context, q querier, sessionID, app string) (Vars, int64, error) {
	var (
		data    string
		version int64
	)
	err := q.QueryRowContext(ctx,
		"SELECT data, version FROM session_variables WHERE session_id = ? AND application = ?", sessionID, app).
		Scan(&data, &version)
	if errors.Is(err, sql.ErrNoRows) {
		return Vars{}, 0, nil
	}
	if err != nil {
		return nil, 0, err
	}
	v := Vars{}
	if err := json.Unmarshal([]byte(data), &v); err != nil {
		return nil, 0, fmt.Errorf("stored session variables are corrupt: %w", err)
	}
	return v, version, nil
}

// PatchRequest is a change to an application's namespace.
type PatchRequest struct {
	Scope     string // the session must belong to this scope
	SessionID string
	App       string
	Patch     Vars
	IfVersion *int64 // if set, the current version must equal it
	MaxBytes  int
}

// PatchVariables applies a merge patch atomically and returns the new
// namespace and version. It fails with ErrNoSession if the session is
// not live in the scope, ErrVersionConflict if the precondition does not
// hold, and *VarsError if the result would exceed the limit.
func (m *Manager) PatchVariables(ctx context.Context, req PatchRequest) (Vars, int64, error) {
	tx, err := m.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, 0, err
	}
	defer tx.Rollback()

	s, err := m.scan(tx.QueryRowContext(ctx, "SELECT "+columns+" FROM sessions WHERE id = ?", req.SessionID))
	if err != nil {
		return nil, 0, err
	}
	if !s.Active || s.Scope != req.Scope {
		return nil, 0, ErrNoSession
	}
	cur, version, err := readVars(ctx, tx, req.SessionID, req.App)
	if err != nil {
		return nil, 0, err
	}
	if req.IfVersion != nil && *req.IfVersion != version {
		return nil, 0, ErrVersionConflict
	}
	next := maps.Clone(cur)
	for k, v := range req.Patch {
		if string(v) == "null" {
			delete(next, k)
		} else {
			next[k] = v
		}
	}
	data := next.Encode()
	if bytes.Equal(data, cur.Encode()) {
		return cur, version, nil
	}
	if len(data) > req.MaxBytes {
		return nil, 0, &VarsError{"too_large", fmt.Sprintf("session variables would take %d bytes; the limit is %d", len(data), req.MaxBytes)}
	}
	version++
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO session_variables (session_id, application, data, version, updated_at) VALUES (?, ?, ?, ?, ?)
		ON CONFLICT (session_id, application) DO UPDATE SET data = excluded.data, version = excluded.version, updated_at = excluded.updated_at`,
		req.SessionID, req.App, string(data), version, ms(m.now())); err != nil {
		return nil, 0, err
	}
	if err := tx.Commit(); err != nil {
		return nil, 0, err
	}
	return next, version, nil
}

// dropEndedVariables deletes the variables of every session that was
// revoked or has expired. Variables end with their session (§23); the
// session record itself is kept longer, for auditing.
func (m *Manager) dropEndedVariables(ctx context.Context) (int, error) {
	now := ms(m.now())
	res, err := m.db.ExecContext(ctx, `
		DELETE FROM session_variables WHERE session_id IN (
			SELECT id FROM sessions
			WHERE revoked_at IS NOT NULL OR expires_at <= ? OR last_seen_at + idle_timeout <= ?)`, now, now)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return int(n), nil
}

// dropVariables removes the variables of sessions that were just revoked,
// selected by where (a condition on sessions). A failure is only logged:
// the sessions are already unusable, and the purger retries.
func (m *Manager) dropVariables(ctx context.Context, where string, args ...any) {
	_, err := m.db.ExecContext(ctx, `
		DELETE FROM session_variables WHERE session_id IN (
			SELECT id FROM sessions WHERE revoked_at IS NOT NULL AND `+where+`)`, args...)
	if err != nil {
		m.log.Error("could not delete variables of revoked sessions", "err", err)
	}
}
