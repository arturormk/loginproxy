// Package ratelimit implements failure-based lockouts for authentication
// operations (BLUEPRINT §32): after a number of failures for a key, further
// attempts are refused for a lockout period that doubles with every
// additional failure, up to a maximum. State is kept in memory.
package ratelimit

import (
	"sync"
	"time"
)

// Config tunes a Limiter.
type Config struct {
	Threshold  int           // failures before the first lockout
	Lockout    time.Duration // first lockout
	MaxLockout time.Duration // cap on doubling
	Window     time.Duration // failures are forgotten after this quiet period
	MaxEntries int           // memory bound; default 100000
}

type entry struct {
	failures int
	last     time.Time
	until    time.Time
}

// Limiter tracks failures per key.
type Limiter struct {
	cfg     Config
	mu      sync.Mutex
	entries map[string]*entry
	now     func() time.Time
}

// New returns a Limiter.
func New(cfg Config) *Limiter {
	if cfg.MaxEntries == 0 {
		cfg.MaxEntries = 100000
	}
	return &Limiter{cfg: cfg, entries: make(map[string]*entry), now: time.Now}
}

// Blocked returns how long key remains locked out, or zero.
func (l *Limiter) Blocked(key string) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	e, ok := l.entries[key]
	if !ok {
		return 0
	}
	if d := e.until.Sub(l.now()); d > 0 {
		return d
	}
	return 0
}

// Fail records a failure for key and returns the resulting lockout, if any.
func (l *Limiter) Fail(key string) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	e, ok := l.entries[key]
	if !ok {
		if len(l.entries) >= l.cfg.MaxEntries {
			l.sweepLocked(now)
			if len(l.entries) >= l.cfg.MaxEntries {
				l.evictLocked()
			}
		}
		e = &entry{}
		l.entries[key] = e
	}
	if now.Sub(e.last) > l.cfg.Window && !now.Before(e.until) {
		e.failures = 0
	}
	e.failures++
	e.last = now
	if e.failures >= l.cfg.Threshold {
		lock := l.cfg.Lockout
		for i := l.cfg.Threshold; i < e.failures && lock < l.cfg.MaxLockout; i++ {
			lock *= 2
		}
		lock = min(lock, l.cfg.MaxLockout)
		e.until = now.Add(lock)
		return lock
	}
	return 0
}

// Reset forgets key, e.g. after a successful login.
func (l *Limiter) Reset(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.entries, key)
}

// Sweep drops entries that no longer affect anything.
func (l *Limiter) Sweep() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.sweepLocked(l.now())
}

func (l *Limiter) sweepLocked(now time.Time) {
	for k, e := range l.entries {
		if now.Sub(e.last) > l.cfg.Window && !now.Before(e.until) {
			delete(l.entries, k)
		}
	}
}

// evictLocked removes one arbitrary entry that is not currently locked
// out, or any entry if all are. It bounds memory when many keys are
// sprayed; locked-out keys are preferred for keeping.
func (l *Limiter) evictLocked() {
	now := l.now()
	var victim string
	for k, e := range l.entries {
		victim = k
		if !now.Before(e.until) {
			break
		}
	}
	delete(l.entries, victim)
}

// Len returns the number of tracked keys.
func (l *Limiter) Len() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.entries)
}
