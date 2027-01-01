// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package stalltest keeps a test's real-time bound true on a machine that
// stalls. A CI machine whose host is busy stops for seconds while its
// clocks go on: a test that asserts "within 5 s" then counts seconds in
// which neither it nor the code under test ran, and a good commit goes red.
//
// What this package bounds, it counts only in the time this process ran. The
// processes a test starts stop with it, so the count holds for them too.
// A bound counted so still fails when the code under test is slow: only
// time in which nothing ran is left out. It is a real clock all the same:
// where the code allows, use a testing/synctest bubble, which has none.
// scripts/stall.sh makes a machine stall on purpose.
package stalltest

import (
	"context"
	"net/http"
	"sync"
	"testing"
	"time"
)

const (
	step  = 20 * time.Millisecond
	slack = 100 * time.Millisecond // a step later than this is a machine that did not run, not a busy one
)

// LongHandshake gives http.DefaultTransport, and the clients cloned from it,
// 2 minutes for a TLS handshake, not 10 s: a stall in one was "the relay did
// not answer in time". For a test binary's init, where no test is about that
// limit.
func LongHandshake() {
	if t, ok := http.DefaultTransport.(*http.Transport); ok {
		t.TLSHandshakeTimeout = 2 * time.Minute
	}
}

// Clock counts the time this process ran since it started. It looks at the
// time every step, on a timer and no goroutine, so it holds in a bubble.
type Clock struct {
	mu      sync.Mutex
	last    time.Time // the last look
	ran     time.Duration
	stalled time.Duration
	limit   time.Duration // ran at which done closes and the looks end; 0: none
	end     func()        // runs once, at limit
	timer   *time.Timer
	stopped bool
}

func start(limit time.Duration, end func()) *Clock {
	c := &Clock{last: time.Now(), limit: limit, end: end}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.timer = time.AfterFunc(c.next(), c.tick)
	return c
}

// next is the time to the next look.
func (c *Clock) next() time.Duration {
	if c.limit > 0 {
		return min(step, c.limit-c.ran)
	}
	return step
}

func (c *Clock) tick() {
	c.mu.Lock()
	c.look(time.Now())
	over := c.limit > 0 && c.ran >= c.limit
	if !over && !c.stopped {
		c.timer.Reset(c.next())
	}
	over = over && !c.stopped
	c.mu.Unlock()
	if over {
		c.end()
	}
}

func (c *Clock) stop() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.stopped = true
	c.timer.Stop()
}

// look counts the time since the last look: as run, or, past step + slack,
// one step as run and the rest as stalled.
func (c *Clock) look(now time.Time) {
	gap := now.Sub(c.last)
	c.last = now
	if gap > step+slack {
		c.stalled += gap - step
		gap = step
	}
	c.ran += gap
}

// Start starts a clock that runs until the test ends: for a bound on how
// long something took, Ran in the place of time.Since.
func Start(tb testing.TB) *Clock {
	c := start(0, nil)
	tb.Cleanup(c.stop)
	return c
}

// Ran is how long the process ran since Start, stalls left out.
func (c *Clock) Ran() time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.look(time.Now()) // the caller may wake from a stall before the timer does
	return c.ran
}

// Stalled is how long it did not run since Start.
func (c *Clock) Stalled() time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.look(time.Now())
	return c.stalled
}

// Left is what is left of a bound of d since Start, never nothing: for the
// second and later waits under one bound.
func (c *Clock) Left(d time.Duration) time.Duration { return max(d-c.Ran(), 1) }

// Try runs try, and again as long as it fails while the process stalled:
// for a try that a short time limit in the code under test ends when the
// machine stalls in it. A try that fails with no stall in it is the
// answer, so a fault is one on any machine; so is the tenth, or the one
// that ends after tryFor. tb may be nil.
func Try(tb testing.TB, try func() error) error {
	return tryOn(tb, func() *Clock { return start(0, nil) }, try)
}

// tryFor is how long the tries run before no further one starts: a fault
// that shows only after a minute's wait is red in minutes on a machine that
// never stops stalling, not at the package's time limit.
const tryFor = 2 * time.Minute

func tryOn(tb testing.TB, clock func() *Clock, try func() error) error {
	var ran time.Duration
	for i := 1; ; i++ {
		c := clock()
		err := try()
		c.stop()
		ran += c.Ran()
		if err == nil || c.Stalled() == 0 || i == 10 || ran >= tryFor {
			return err
		}
		if tb == nil {
			continue
		}
		tb.Logf("try %d failed, but the machine stalled %v in it: %v", i, c.Stalled(), err)
	}
}

// After is time.After counted in time the process ran: for the select case
// that fails a test whose event did not come within d.
func After(d time.Duration) <-chan struct{} {
	done := make(chan struct{})
	start(max(d, 1), func() { close(done) })
	return done
}

// WithTimeout is context.WithTimeout counted so: it is cancelled once the
// process ran for d. Its Deadline, which the code under test may send on,
// is ten times as far.
func WithTimeout(ctx context.Context, d time.Duration) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithTimeout(ctx, 10*d)
	c := start(max(d, 1), cancel)
	return ctx, func() { c.stop(); cancel() }
}

// conns holds the clock of each connection's deadline until it passes or
// the next one replaces it.
var conns sync.Map // map[any]*Clock

func deadline(conn any, set func(time.Time) error, d time.Duration) error {
	if old, ok := conns.LoadAndDelete(conn); ok {
		old.(*Clock).stop()
	}
	if d < 0 {
		return set(time.Now().Add(d))
	}
	if err := set(time.Time{}); err != nil || d == 0 {
		return err
	}
	var c *Clock
	ready := make(chan struct{})
	c = start(d, func() {
		<-ready
		if conns.CompareAndDelete(conn, c) {
			_ = set(time.Now())
		}
	})
	conns.Store(conn, c)
	close(ready)
	return nil
}

// SetDeadline is conn.SetDeadline(time.Now().Add(d)) counted so; d 0 takes
// it off, d below 0 has passed. A connection has one such deadline, for
// reads, writes or both.
func SetDeadline(conn interface{ SetDeadline(time.Time) error }, d time.Duration) error {
	return deadline(conn, conn.SetDeadline, d)
}

// SetReadDeadline is SetDeadline for reads.
func SetReadDeadline(conn interface{ SetReadDeadline(time.Time) error }, d time.Duration) error {
	return deadline(conn, conn.SetReadDeadline, d)
}

// Deadline is a bound a loop polls until.
type Deadline struct{ passed <-chan struct{} }

// NewDeadline is a deadline that passes once the process ran for d.
func NewDeadline(d time.Duration) Deadline { return Deadline{After(d)} }

// Passed says whether it passed.
func (d Deadline) Passed() bool {
	select {
	case <-d.passed:
		return true
	default:
		return false
	}
}
