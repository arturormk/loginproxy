package ratelimit

import (
	"strconv"
	"testing"
	"time"
)

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

func newLimiter(c *clock) *Limiter {
	l := New(Config{Threshold: 3, Lockout: time.Minute, MaxLockout: 8 * time.Minute, Window: 15 * time.Minute, MaxEntries: 10})
	l.now = c.now
	return l
}

func TestLockoutDoubles(t *testing.T) {
	c := &clock{t: time.Unix(0, 0)}
	l := newLimiter(c)
	if l.Fail("k") != 0 || l.Fail("k") != 0 {
		t.Fatal("locked out before threshold")
	}
	if l.Blocked("k") != 0 {
		t.Fatal("blocked before threshold")
	}
	want := []time.Duration{time.Minute, 2 * time.Minute, 4 * time.Minute, 8 * time.Minute, 8 * time.Minute}
	for i, w := range want {
		if got := l.Fail("k"); got != w {
			t.Errorf("failure %d: lockout %v, want %v", i+3, got, w)
		}
	}
	if l.Blocked("k") != 8*time.Minute {
		t.Errorf("Blocked = %v", l.Blocked("k"))
	}
	c.t = c.t.Add(8 * time.Minute)
	if l.Blocked("k") != 0 {
		t.Error("still blocked after lockout")
	}
	if l.Blocked("other") != 0 {
		t.Error("unrelated key blocked")
	}
}

func TestWindowForgetsFailures(t *testing.T) {
	c := &clock{t: time.Unix(0, 0)}
	l := newLimiter(c)
	l.Fail("k")
	l.Fail("k")
	c.t = c.t.Add(16 * time.Minute)
	if l.Fail("k") != 0 {
		t.Error("old failures counted after the window")
	}
}

func TestReset(t *testing.T) {
	c := &clock{t: time.Unix(0, 0)}
	l := newLimiter(c)
	for range 3 {
		l.Fail("k")
	}
	l.Reset("k")
	if l.Blocked("k") != 0 || l.Fail("k") != 0 {
		t.Error("reset did not clear the key")
	}
}

func TestMemoryBound(t *testing.T) {
	c := &clock{t: time.Unix(0, 0)}
	l := newLimiter(c)
	for range 3 {
		l.Fail("attacked")
	}
	for i := range 100 {
		l.Fail("spray" + strconv.Itoa(i))
	}
	if l.Len() > 10 {
		t.Errorf("%d entries exceed the bound", l.Len())
	}
	if l.Blocked("attacked") == 0 {
		t.Error("locked-out key evicted by spraying")
	}
}
