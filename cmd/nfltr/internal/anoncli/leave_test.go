// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anoncli

import (
	"context"
	"net"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// heldSession is an nf1 session whose Reset takes as long as hold (the
// peer's acknowledgement of it) and counts its calls.
type heldSession struct {
	net.Conn
	hold   func()
	mu     sync.Mutex
	resets int
	done   bool
}

func (h *heldSession) Reset() error {
	h.mu.Lock()
	h.resets++
	h.mu.Unlock()
	h.hold()
	h.mu.Lock()
	h.done = true
	h.mu.Unlock()
	return h.Conn.Close()
}

type closerFunc func() error

func (f closerFunc) Close() error { return f() }

// TestReceiveLeaveResetsItsSessionsFirst: a receive that leaves resets
// every session it opened, each once (one already being reset is waited
// for), and closes its dialer only once each reset returned; a session
// that opens after it left is reset and refused.
func TestReceiveLeaveResetsItsSessionsFirst(t *testing.T) {
	t.Parallel()
	for _, hold := range []struct{ sessions, opened time.Duration }{
		{2 * time.Second, time.Second}, // the sessions' resets end last
		{time.Second, 2 * time.Second}, // the open's
	} {
		synctest.Test(t, func(t *testing.T) {
			var r receiveSessions
			var held []*heldSession
			for range 3 {
				a, b := net.Pipe()
				defer b.Close()
				h := &heldSession{Conn: a, hold: func() { time.Sleep(hold.sessions) }}
				held = append(held, h)
				if !r.begin() || !r.add(&watchedSession{Conn: a, c: h}) {
					t.Fatal("a session of a receive that has not left was refused")
				}
			}
			go func() { _ = r.all[0].Reset() }() // the transfer's own reset of one, under way as the receive leaves
			// and an open under way, its session up half a second after the
			// receive left: reset then, before the dialer closes
			oa, ob := net.Pipe()
			defer ob.Close()
			opened := &heldSession{Conn: oa, hold: func() { time.Sleep(hold.opened) }}
			held = append(held, opened)
			if !r.begin() {
				t.Fatal("an open of a receive that has not left was refused")
			}
			go func() {
				time.Sleep(500 * time.Millisecond)
				if r.add(&watchedSession{Conn: oa, c: opened}) {
					t.Error("a session that opened after the receive left was taken")
				}
			}()
			synctest.Wait()
			start := time.Now()
			r.leave(closerFunc(func() error {
				for i, h := range held {
					h.mu.Lock()
					if !h.done || h.resets != 1 {
						t.Errorf("the dialer closes with session %d reset %d times, done %v: want each once and done", i, h.resets, h.done)
					}
					h.mu.Unlock()
				}
				return nil
			}))
			if d, want := time.Since(start), max(hold.sessions, 500*time.Millisecond+hold.opened); d != want {
				t.Errorf("leave took %v, want the resets side by side and the open's after it opened (%v)", d, want)
			}
			if r.begin() {
				t.Error("an open began after the receive left")
			}
			a, b := net.Pipe()
			defer b.Close()
			late := &heldSession{Conn: a, hold: func() {}}
			r.opening.Add(1) // an open that began before the receive left and ended after its dialer closed
			if r.add(&watchedSession{Conn: a, c: late}) || !late.done {
				t.Errorf("a session opened after the receive left: taken, or not reset (%v)", late.done)
			}
		})
	}
}

// slowClose is a session's watched conn whose Close takes took (the
// peer's acknowledgement of its clean end).
type slowClose struct {
	net.Conn
	took time.Duration
}

func (c slowClose) Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), c.took) // the bubble's clock
	defer cancel()
	<-ctx.Done()
	return c.Conn.Close()
}

// TestReceiveLeaveWaitsForACleanEndUnderWay: a session whose clean end
// went on in the background as the receive kept its files is not reset by
// the receive's leave (the end carries its last bytes), and the dialer
// closes only once that end is over.
func TestReceiveLeaveWaitsForACleanEndUnderWay(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		ends := &receiveEnd{kept: make(chan struct{})}
		r := receiveSessions{end: ends}
		a, b := net.Pipe()
		defer b.Close()
		h := &heldSession{Conn: a, hold: func() {}}
		s := &watchedSession{Conn: slowClose{a, 3 * time.Second}, c: h, end: ends}
		if !r.begin() || !r.add(s) {
			t.Fatal("a session of a receive that has not left was refused")
		}
		closed := make(chan error, 1)
		go func() { closed <- s.Close() }()
		synctest.Wait()
		close(ends.kept) // the receive kept its files: the end goes on in the background
		if err := <-closed; err != nil {
			t.Fatalf("the session's end once the receive kept its files: %v", err)
		}
		start := time.Now()
		r.leave(closerFunc(func() error {
			if d := time.Since(start); d != 3*time.Second {
				t.Errorf("the dialer closes %v after the leave, want once the clean end under way was over (3s)", d)
			}
			return nil
		}))
		h.mu.Lock()
		defer h.mu.Unlock()
		if h.resets != 0 {
			t.Errorf("a session whose clean end was under way was reset %d times, want none", h.resets)
		}
	})
}
