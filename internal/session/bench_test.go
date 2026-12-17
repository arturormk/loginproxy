package session

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/arturormk/loginproxy/internal/ids"
)

// BenchmarkValidate measures concurrent session validation against a
// database of 10,000 sessions. "read" is the common case: the last-seen
// time is updated at most once a minute per session. "touch" updates it on
// every access, the worst case; the updates are batched (touch.go).
func BenchmarkValidate(b *testing.B) {
	m, _, err := Open(ctx, filepath.Join(b.TempDir(), "sessions.sqlite"), map[string]Policy{
		"web": {Realm: "internal", Idle: time.Hour, Absolute: 8 * time.Hour},
	}, nil)
	if err != nil {
		b.Fatal(err)
	}
	defer m.Close()
	tokens := make([]string, 10000)
	for i := range tokens {
		_, tokens[i], err = m.Create(ctx, "web", ids.NewUUID(), false)
		if err != nil {
			b.Fatal(err)
		}
	}
	for _, c := range []struct {
		name  string
		touch time.Duration
	}{{"read", time.Minute}, {"touch", 0}} {
		b.Run(c.name, func(b *testing.B) {
			m.touchEvery = c.touch
			b.SetParallelism(8)
			b.RunParallel(func(pb *testing.PB) {
				i := 0
				for pb.Next() {
					if _, err := m.Validate(ctx, "web", tokens[i%len(tokens)]); err != nil {
						b.Error(err)
						return
					}
					i += 7919
				}
			})
		})
	}
}

// BenchmarkFlushTouches measures writing 10,000 pending last-seen times,
// one flush's worth for 10,000 sessions active within a minute.
func BenchmarkFlushTouches(b *testing.B) {
	m, _, err := Open(ctx, filepath.Join(b.TempDir(), "sessions.sqlite"), map[string]Policy{
		"web": {Realm: "internal", Idle: time.Hour, Absolute: 8 * time.Hour},
	}, nil)
	if err != nil {
		b.Fatal(err)
	}
	defer m.Close()
	var sessions []Session
	for range 10000 {
		s, _, err := m.Create(ctx, "web", ids.NewUUID(), false)
		if err != nil {
			b.Fatal(err)
		}
		sessions = append(sessions, s)
	}
	at := time.Now()
	for b.Loop() {
		b.StopTimer()
		at = at.Add(time.Second)
		for _, s := range sessions {
			m.touch(touchSession, s.ID, at)
		}
		b.StartTimer()
		if err := m.FlushTouches(ctx); err != nil {
			b.Fatal(err)
		}
	}
}
