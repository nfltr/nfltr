// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package stalltest

import (
	"context"
	"errors"
	"net"
	"os"
	"testing"
	"testing/synctest"
	"time"
)

// TestClockLeavesAStallOut: a late look is a stall, a slightly late one is
// time that ran.
func TestClockLeavesAStallOut(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name         string
		looks        []time.Duration
		ran, stalled time.Duration
	}{
		{"steady", []time.Duration{step, 2 * step, 3 * step}, 3 * step, 0},
		{"busy", []time.Duration{step, 2*step + slack}, 2*step + slack, 0},
		{"stalled", []time.Duration{step, step + 3*time.Second, 2*step + 3*time.Second}, 3 * step, 3*time.Second - step},
	} {
		t0 := time.Now()
		got := &Clock{last: t0}
		for _, d := range c.looks {
			got.look(t0.Add(d))
		}
		if got.ran != c.ran || got.stalled != c.stalled {
			t.Errorf("%s: ran %v stalled %v, want %v and %v", c.name, got.ran, got.stalled, c.ran, c.stalled)
		}
	}
}

// TestBoundsAreExactWithoutAStall: a bound passes at its time, neither
// before nor after, so slow code under test fails as with time.After.
func TestBoundsAreExactWithoutAStall(t *testing.T) {
	t.Parallel()
	for _, d := range []time.Duration{time.Millisecond, 250 * time.Millisecond, 3*time.Second + time.Microsecond} {
		synctest.Test(t, func(t *testing.T) {
			c, limit, start := Start(t), NewDeadline(d), time.Now()
			before, stop := context.WithTimeout(t.Context(), d-time.Nanosecond)
			defer stop()
			<-before.Done()
			if synctest.Wait(); limit.Passed() {
				t.Fatalf("the %v deadline passed early", d)
			}
			<-After(d - time.Since(start))
			if synctest.Wait(); !limit.Passed() || time.Since(start) != d || c.Ran() != d || c.Stalled() != 0 {
				t.Fatalf("at %v of %v: passed %v, ran %v, stalled %v", time.Since(start), d, limit.Passed(), c.Ran(), c.Stalled())
			}
		})
	}
}

// TestAStallMovesTheBound: the time a process did not run is not counted
// against the bound; the rest of the bound still is.
func TestAStallMovesTheBound(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		done := make(chan struct{})
		c := &Clock{last: start.Add(-10 * time.Second), limit: time.Second, end: func() { close(done) }} // 10 s without a look
		c.mu.Lock()
		c.timer = time.AfterFunc(step, c.tick)
		c.mu.Unlock()
		<-done
		if took := time.Since(start); took != time.Second {
			t.Fatalf("passed %v after the stall, want the whole 1 s bound", took)
		}
		if c.Stalled() != 10*time.Second {
			t.Fatalf("stalled %v, want 10s", c.Stalled())
		}
	})
}

// TestConnAndContextBounds: a read and a context end at their bound; the
// next deadline replaces the one before, and 0 takes it off.
func TestConnAndContextBounds(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		ctx, cancel := WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		a, b := net.Pipe()
		defer func() { _, _ = a.Close(), b.Close() }()
		read := func() error { _, err := a.Read(make([]byte, 1)); return err }
		for _, d := range []time.Duration{time.Second, 2 * time.Second} { // the first is not left to cut the second
			at := time.Now()
			if err := SetReadDeadline(a, time.Millisecond); err != nil {
				t.Fatal(err)
			}
			if err := SetReadDeadline(a, d); err != nil {
				t.Fatal(err)
			}
			if err := read(); !errors.Is(err, os.ErrDeadlineExceeded) || time.Since(at) != d {
				t.Fatalf("read ended after %v with %v, want its %v deadline", time.Since(at), err, d)
			}
		}
		if err := SetReadDeadline(a, -1); err != nil {
			t.Fatal(err)
		}
		if err := read(); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("a read past its deadline: %v", err)
		}
		if err := SetDeadline(a, time.Second); err != nil {
			t.Fatal(err)
		}
		if err := SetDeadline(a, 0); err != nil {
			t.Fatal(err)
		}
		time.AfterFunc(time.Minute, func() { _, _ = b.Write([]byte("x")) })
		if err := read(); err != nil {
			t.Fatalf("a read with its deadline taken off: %v", err)
		}
		if at := time.Since(start); ctx.Err() == nil || at != time.Minute+3*time.Second {
			t.Fatalf("at %v the 5 s context is %v", at, ctx.Err())
		}
	})
}

// TestTryRepeatsOnlyAStalledTry: a try that fails with no stall in it is
// not repeated, one that fails in a stall is, ten times at most and for
// tryFor at most.
func TestTryRepeatsOnlyAStalledTry(t *testing.T) {
	t.Parallel()
	fault := errors.New("fault")
	for _, c := range []struct {
		name          string
		stalls, fails int // the first tries that stall, that fail
		takes         time.Duration
		tries         int
		want          error
	}{
		{"works", 0, 0, 0, 1, nil},
		{"fails", 0, 99, 0, 1, fault},
		{"works after a stall", 2, 2, 0, 3, nil},
		{"fails after a stall", 2, 99, 0, 3, fault},
		{"always stalls", 99, 99, 0, 10, fault},
		{"always stalls, a minute each", 99, 99, time.Minute + step, 2, fault},
	} {
		synctest.Test(t, func(t *testing.T) {
			tries := 0
			clock := func() *Clock {
				c0 := start(0, nil)
				if tries < c.stalls {
					c0.mu.Lock()
					c0.last = c0.last.Add(-3 * time.Second)
					c0.mu.Unlock()
				}
				return c0
			}
			err := tryOn(t, clock, func() error {
				time.Sleep(c.takes)
				if tries++; tries <= c.fails {
					return fault
				}
				return nil
			})
			if err != c.want || tries != c.tries {
				t.Fatalf("%s: %d tries and %v, want %d and %v", c.name, tries, err, c.tries, c.want)
			}
		})
	}
}
