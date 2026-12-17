// Package audit records security events (BLUEPRINT §33) as structured log
// records with a fixed vocabulary, separate from the operational log.
//
// Every record has "msg":"audit", an "event" name from docs/OPERATIONS.md
// and an "outcome": success, failure (the request was understood and the
// answer is no), refused (LoginProxy would not process it) or error (an
// infrastructure failure). Records correlate through non-secret
// identifiers: user, session, token, invitation and key UUIDs, and the
// request ID set by NGINX.
//
// Records never contain passwords, tokens, cookies, keys, invitation
// secrets, usernames or request bodies. Client addresses are recorded
// according to the configured policy.
package audit

import (
	"context"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"sync"

	"github.com/arturormk/loginproxy/internal/metrics"
)

// Outcomes.
const (
	Success = "success"
	Failure = "failure"
	Refused = "refused"
	Error   = "error"
)

// Client address policies.
const (
	ClientFull      = "full"
	ClientTruncated = "truncated"
	ClientNone      = "none"
)

// Logger writes audit records. A nil *Logger discards them.
type Logger struct {
	log    *slog.Logger
	client string
	count  *metrics.Counter
}

// CountInto counts every record in loginproxy_audit_events_total of reg,
// by event and outcome.
func (l *Logger) CountInto(reg *metrics.Registry) *Logger {
	l.count = reg.NewCounter("loginproxy_audit_events_total",
		"Audit events recorded, by event and outcome.", "event", "outcome")
	return l
}

// New returns a Logger writing JSON or text records to w. Audit records
// are written whatever the operational log level is.
func New(w io.Writer, json bool, clientPolicy string) *Logger {
	opts := &slog.HandlerOptions{Level: slog.LevelInfo}
	var h slog.Handler
	if json {
		h = slog.NewJSONHandler(w, opts)
	} else {
		h = slog.NewTextHandler(w, opts)
	}
	if clientPolicy == "" {
		clientPolicy = ClientFull
	}
	return &Logger{log: slog.New(h), client: clientPolicy}
}

// Log writes one record. The level follows the outcome: info for success,
// warn for failure and refused, error for error.
func (l *Logger) Log(ctx context.Context, event, outcome string, attrs ...any) {
	if l == nil {
		return
	}
	level := slog.LevelWarn
	switch outcome {
	case Success:
		level = slog.LevelInfo
	case Error:
		level = slog.LevelError
	}
	l.count.Inc(event, outcome)
	l.log.Log(ctx, level, "audit", append([]any{"event", event, "outcome", outcome}, attrs...)...)
}

// Client returns the attributes recording a client address under the
// configured policy: the full address, its network (IPv4 /24, IPv6 /48),
// or nothing.
func (l *Logger) Client(addr netip.Addr, ok bool) []any {
	if l == nil || !ok || !addr.IsValid() {
		return nil
	}
	switch l.client {
	case ClientNone:
		return nil
	case ClientTruncated:
		bits := 48
		if addr.Is4() {
			bits = 24
		}
		pfx, _ := addr.Prefix(bits)
		return []any{"client", pfx.String()}
	}
	return []any{"client", addr.String()}
}

// File is an append-only audit file that can be reopened after rotation.
type File struct {
	path string
	mu   sync.Mutex
	f    *os.File
}

// OpenFile opens or creates path (mode 0600) for appending.
func OpenFile(path string) (*File, error) {
	f, err := openAppend(path)
	if err != nil {
		return nil, err
	}
	return &File{path: path, f: f}, nil
}

func openAppend(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
}

// Write writes one record. Each record is a single write, so concurrent
// records never interleave.
func (a *File) Write(p []byte) (int, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.f.Write(p)
}

// Reopen closes the file and opens its path again, for log rotation. If
// the path cannot be opened, writing continues to the old file.
func (a *File) Reopen() error {
	f, err := openAppend(a.path)
	if err != nil {
		return err
	}
	a.mu.Lock()
	old := a.f
	a.f = f
	a.mu.Unlock()
	return old.Close()
}

// Close closes the file.
func (a *File) Close() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.f.Close()
}
