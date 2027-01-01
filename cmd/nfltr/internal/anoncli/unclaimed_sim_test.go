// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anoncli

import (
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relaycore/core/anonshare"
)

// TestNF1ShareUnclaimedEnds: a share at a relay that nobody claimed ends by
// the sender's own clock ten minutes after it was made, and its code gets
// nothing after that.
func TestNF1ShareUnclaimedEnds(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		l := newNF1Lab(t)
		start := time.Now()
		s := l.send(t, tree(t))
		if err := <-s.done; !errors.Is(err, anonshare.ErrExpired) {
			t.Fatalf("run: %v, want ErrExpired", err)
		}
		if d := time.Since(start); d < anonshare.Unclaimed-time.Second || d > anonshare.Unclaimed+5*time.Second {
			t.Fatalf("over after %v, want %v", d, anonshare.Unclaimed)
		}
		tg, err := ParseTarget("", s.o.Code)
		if err != nil {
			t.Fatal(err)
		}
		if in, err := Claim(l.ctx, tg); err == nil {
			in.Decline(l.ctx)
			t.Fatal("the code still works")
		}
	})
}
