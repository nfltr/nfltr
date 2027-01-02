// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package share

import (
	"errors"
	"io"
	"net"
	"testing"
	"testing/synctest"
	"time"
)

// TestWatchPeerEndsAtTheBound: both sides silent, the peer's equal bound
// closes the session before this side's timer runs; the read still ends
// with ErrNoProgress, not a clean EOF. A peer that closes before this
// side's bound is its plain end.
func TestWatchPeerEndsAtTheBound(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		after time.Duration
		want  error
	}{{EndBound, ErrNoProgress}, {EndBound / 2, io.EOF}} {
		synctest.Test(t, func(t *testing.T) {
			a, b := net.Pipe()
			defer a.Close() //nolint:errcheck
			w := Watch(a).(*watched)
			w.t.Stop() // the peer's timer runs first
			go func() { time.Sleep(c.after); _ = b.Close() }()
			if _, err := w.Read(make([]byte, 1)); !errors.Is(err, c.want) {
				t.Errorf("the peer closed after %v of silence: %v, want %v", c.after, err, c.want)
			}
		})
	}
}

// TestWorkRestartsTheBound: a session of a transfer whose device is at
// work on what it holds (Pulse.Work, each 5 s for 3 minutes) outlasts its
// end bound with not a byte moved; it ends, with ErrNoProgress, EndBound
// after the last Work, not later. Without the work it ends EndBound after
// it was opened.
func TestWorkRestartsTheBound(t *testing.T) {
	t.Parallel()
	for _, work := range []time.Duration{0, 3 * time.Minute} {
		synctest.Test(t, func(t *testing.T) {
			a, b := net.Pipe()
			defer b.Close() //nolint:errcheck
			p := NewPulse(func(Stall) {})
			w := WatchPulse(a, p)
			t0 := time.Now()
			worked := make(chan time.Time, 1) // the last Work
			go func() {
				last := t0
				for time.Since(t0) < work {
					time.Sleep(5 * time.Second)
					p.Work()
					last = time.Now()
				}
				worked <- last
			}()
			_, err := w.Read(make([]byte, 1))
			last := <-worked
			if !errors.Is(err, ErrNoProgress) {
				t.Fatalf("a silent session after %v of work: %v, want ErrNoProgress", work, err)
			}
			if got := time.Since(last); got != EndBound || time.Since(t0) != work+EndBound {
				t.Errorf("the session ended %v after the last work, %v after it opened; want %v and %v", got, time.Since(t0), EndBound, work+EndBound)
			}
		})
	}
}

// TestHandedFailedWriteIsNoProgress: a write that failed is no progress,
// whatever it counts (the bytes it put in the session's window reached
// nobody); a whole write is all progress.
func TestHandedFailedWriteIsNoProgress(t *testing.T) {
	t.Parallel()
	if got := handed(quantum, io.ErrClosedPipe); got != 0 {
		t.Errorf("handed(%d, failed) = %d, want 0", quantum, got)
	}
	if got := handed(quantum, nil); got != quantum {
		t.Errorf("handed(%d, nil) = %d, want %d", quantum, got, quantum)
	}
}
