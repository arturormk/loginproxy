package session

import (
	"context"
	"sync"
	"time"
)

// Last-use times of sessions, access tokens and application keys are
// recorded in memory and written in one transaction every flushEvery
// (BLUEPRINT §29). Writing each one in its own transaction cost a
// synchronous commit per active credential per minute, and concurrent
// commits serialise: measured in docs/PERFORMANCE.md, this capped
// LoginProxy at about 25 such writes per second. Every read applies the
// pending times, so expiry is exact. A crash loses at most flushEvery of
// last-use times, which can only make a session expire that much early.
// Revocations are never deferred.

type touchKind int

const (
	touchSession touchKind = iota
	touchToken
	touchKey
	touchKinds
)

var touchUpdates = [touchKinds]string{
	touchSession: "UPDATE sessions SET last_seen_at = max(last_seen_at, ?) WHERE id = ? AND revoked_at IS NULL",
	touchToken:   "UPDATE access_tokens SET last_used_at = max(coalesce(last_used_at, 0), ?) WHERE id = ? AND revoked_at IS NULL",
	touchKey:     "UPDATE application_keys SET last_used_at = max(coalesce(last_used_at, 0), ?) WHERE id = ? AND revoked_at IS NULL",
}

// defaultFlushEvery is how often pending last-use times are written.
const defaultFlushEvery = 10 * time.Second

type touches struct {
	mu      sync.Mutex
	pending [touchKinds]map[string]int64 // id -> milliseconds

	stop      chan struct{}
	done      chan struct{}
	closeOnce sync.Once
}

func newTouches() *touches {
	t := &touches{stop: make(chan struct{}), done: make(chan struct{})}
	for i := range t.pending {
		t.pending[i] = map[string]int64{}
	}
	return t
}

// touch records a use at time at, keeping the latest.
func (m *Manager) touch(kind touchKind, id string, at time.Time) {
	v := ms(at)
	m.t.mu.Lock()
	if v > m.t.pending[kind][id] {
		m.t.pending[kind][id] = v
	}
	m.t.mu.Unlock()
}

// pending returns a recorded use not yet written.
func (m *Manager) pending(kind touchKind, id string) (time.Time, bool) {
	m.t.mu.Lock()
	v, ok := m.t.pending[kind][id]
	m.t.mu.Unlock()
	return fromMS(v), ok
}

// FlushTouches writes every pending last-use time in one transaction. On
// failure the times stay pending and the next flush retries them.
func (m *Manager) FlushTouches(ctx context.Context) error {
	m.t.mu.Lock()
	batch := m.t.pending
	n := 0
	for i := range m.t.pending {
		n += len(batch[i])
		m.t.pending[i] = map[string]int64{}
	}
	m.t.mu.Unlock()
	if n == 0 {
		return nil
	}
	err := m.writeTouches(ctx, batch)
	if err != nil {
		// Put them back, keeping any newer use recorded meanwhile.
		m.t.mu.Lock()
		for k := range batch {
			for id, v := range batch[k] {
				if v > m.t.pending[k][id] {
					m.t.pending[k][id] = v
				}
			}
		}
		m.t.mu.Unlock()
	}
	return err
}

func (m *Manager) writeTouches(ctx context.Context, batch [touchKinds]map[string]int64) error {
	tx, err := m.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for k := range batch {
		if len(batch[k]) == 0 {
			continue
		}
		stmt, err := tx.PrepareContext(ctx, touchUpdates[k])
		if err != nil {
			return err
		}
		for id, v := range batch[k] {
			if _, err := stmt.ExecContext(ctx, v, id); err != nil {
				stmt.Close()
				return err
			}
		}
		stmt.Close()
	}
	return tx.Commit()
}

// runFlusher flushes every interval until Close.
func (m *Manager) runFlusher(interval time.Duration) {
	defer close(m.t.done)
	tick := time.NewTicker(interval)
	defer tick.Stop()
	for {
		select {
		case <-m.t.stop:
			return
		case <-tick.C:
			if err := m.FlushTouches(context.Background()); err != nil {
				m.log.Error("writing last-use times failed; will retry", "err", err)
			}
		}
	}
}
