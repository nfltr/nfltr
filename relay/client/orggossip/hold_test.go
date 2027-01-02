// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orggossip

import (
	"errors"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// held is one Hold in a bubble whose machine slept slept in all: the wall
// clock is that much ahead of the timers.
type held struct {
	mu      sync.Mutex // the fields but ended
	slept   time.Duration
	changed chan struct{}
	until   time.Time
	refuse  bool
	ended   chan bool // expired
}

func hold(t *testing.T, until time.Time) *held {
	h := &held{changed: make(chan struct{}), until: until, ended: make(chan bool, 1)}
	first := h.changed
	go Hold(until, first, func() <-chan struct{} {
		h.mu.Lock()
		defer h.mu.Unlock()
		return h.changed
	}, func(time.Time) (time.Time, error) {
		h.mu.Lock()
		defer h.mu.Unlock()
		if h.refuse {
			return time.Time{}, errors.New("no")
		}
		return h.until, nil
	}, func(expired bool) { h.ended <- expired }, t.Context().Done(), func() time.Time {
		h.mu.Lock()
		defer h.mu.Unlock()
		return time.Now().Add(h.slept)
	})
	synctest.Wait()
	return h
}

// set changes h under its lock.
func (h *held) set(f func()) {
	h.mu.Lock()
	defer h.mu.Unlock()
	f()
}

func (h *held) change() {
	var c chan struct{}
	h.set(func() { c, h.changed = h.changed, make(chan struct{}) })
	close(c)
	synctest.Wait()
}

func (h *held) over() (expired, ok bool) {
	synctest.Wait()
	select {
	case expired = <-h.ended:
		return expired, true
	default:
		return false, false
	}
}

// A held session ends at its admission's end by the wall clock: exactly
// there on a machine that stayed awake, and within napMost of waking on one
// that slept past it. A change moves the end, or ends the session.
func TestHoldEndsByTheWallClock(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		h := hold(t, time.Now().Add(8*time.Hour))
		time.Sleep(8*time.Hour - time.Millisecond)
		if _, ok := h.over(); ok {
			t.Fatal("cut before its end")
		}
		time.Sleep(time.Millisecond)
		if expired, ok := h.over(); !ok || !expired {
			t.Fatalf("at its end: cut %v, expired %v", ok, expired)
		}

		h = hold(t, time.Now().Add(8*time.Hour))
		time.Sleep(time.Hour)
		h.set(func() { h.slept = 10 * time.Hour })
		time.Sleep(napMost)
		if expired, ok := h.over(); !ok || !expired {
			t.Fatalf("%s after a sleep past its end: cut %v, expired %v", napMost, ok, expired)
		}

		h = hold(t, time.Now().Add(time.Hour))
		h.set(func() { h.until = time.Now().Add(3 * time.Hour) })
		h.change()
		time.Sleep(2 * time.Hour)
		if _, ok := h.over(); ok {
			t.Fatal("cut at the end a change moved")
		}
		h.set(func() { h.refuse = true })
		h.change()
		if expired, ok := h.over(); !ok || expired {
			t.Fatalf("a refused change: cut %v, expired %v", ok, expired)
		}
	})
}
