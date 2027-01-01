// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package share

import (
	"context"
	"errors"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relay/client/nf1"
)

// TestOpensKeepOneFirstSession: one session of a receive at a time is its
// first, the rest are extra; once it ended the next open is the first.
func TestOpensKeepOneFirstSession(t *testing.T) {
	t.Parallel()
	var o Opens
	open := func() (extra bool, ended func()) {
		t.Helper()
		ended, err := o.Open(t.Context(), func(_ context.Context, x bool) error { extra = x; return nil })
		if err != nil {
			t.Fatal(err)
		}
		return extra, ended
	}
	x1, ended := open()
	x2, extraEnded := open()
	extraEnded()
	x3, _ := open()
	ended()
	x4, _ := open()
	ended() // once: the fourth stays the first
	x5, _ := open()
	if x1 || !x2 || !x3 || x4 || !x5 {
		t.Errorf("extra %v %v %v %v %v, want false true true false true", x1, x2, x3, x4, x5)
	}
	// An open that fails gives the place back.
	var p Opens
	broke := errors.New("broke")
	if _, err := p.Open(t.Context(), func(context.Context, bool) error { return broke }); !errors.Is(err, broke) {
		t.Fatalf("%v, want the dial's own error at once", err)
	}
	if _, err := p.Open(t.Context(), func(_ context.Context, x bool) error {
		if x {
			t.Error("extra after the first open failed")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// TestOpensWaitOutTheAddressLimit: a relay that refuses connections for
// their address's limit fails no open: seven refused at once wait, one of
// them asking at a time, and each opens once there is room. The one that
// asks is the receive's first when the session that was has ended.
func TestOpensWaitOutTheAddressLimit(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		var o Opens
		var mu sync.Mutex
		room, asked, firsts := 1, 0, 0
		dial := func(_ context.Context, extra bool) error {
			mu.Lock()
			defer mu.Unlock()
			asked++
			if room == 0 {
				return nf1.ErrTooMany
			}
			room--
			if !extra {
				firsts++
			}
			return nil
		}
		ended, err := o.Open(t.Context(), dial)
		if err != nil {
			t.Fatal(err)
		}
		opened := make(chan error, 7)
		for range 7 {
			go func() { _, err := o.Open(t.Context(), dial); opened <- err }()
		}
		synctest.Wait()
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()
		<-ctx.Done()
		synctest.Wait()
		mu.Lock()
		if again := asked - 8; len(opened) != 0 || again < 25 || again > 65 { // one asks every 1 to 2 s; seven would ask 200 times or more
			t.Errorf("in a minute with no room %d opens ended and the relay was asked again %d times, want 0 and 25 to 65", len(opened), again)
		}
		room = 7
		mu.Unlock()
		ended()
		for range 7 {
			if err := <-opened; err != nil {
				t.Errorf("an open failed for the address's limit: %v", err)
			}
		}
		if firsts != 2 {
			t.Errorf("%d first sessions, want 2: the one that ended and the one after it", firsts)
		}
	})
}

// TestOpensGiveUp: an open the relay goes on refusing ends with that
// refusal after openWait, and at once when its ctx ends.
func TestOpensGiveUp(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		var o Opens
		full := func(context.Context, bool) error { return nf1.ErrTooMany }
		start := time.Now()
		if _, err := o.Open(t.Context(), full); !errors.Is(err, nf1.ErrTooMany) || time.Since(start) != openWait {
			t.Errorf("%v after %v, want the refusal after %v", err, time.Since(start), openWait)
		}
		start = time.Now()
		ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
		defer cancel()
		if _, err := o.Open(ctx, full); !errors.Is(err, nf1.ErrTooMany) || time.Since(start) != 100*time.Millisecond {
			t.Errorf("%v after %v, want the refusal as ctx ends", err, time.Since(start))
		}
		// Neither left the line or the first place taken.
		if _, err := o.Open(t.Context(), func(_ context.Context, x bool) error {
			if x {
				return errors.New("extra")
			}
			return nil
		}); err != nil || len(o.line) != 0 {
			t.Errorf("after them: %v, line %d", err, len(o.line))
		}
	})
}
