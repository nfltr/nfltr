// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package quicfirst

import (
	"sync"
	"testing"
	"time"
)

// TestAgainIsBounded: the dials beside a TCP leg on a network that never
// lets QUIC through: 12 within two minutes, then one a minute, 40 in all.
func TestAgainIsBounded(t *testing.T) {
	t.Parallel()
	var a Again
	var n, soon int
	var at time.Duration
	for {
		wait, ok := a.Wait()
		if !ok {
			break
		}
		if at += wait; at <= 2*time.Minute {
			soon++
		}
		if n++; n > 1000 {
			t.Fatal("no end to the dials")
		}
		at += AgainBound
		a.Failed()
	}
	if n != 40 || soon != 12 || at != 12*10*time.Second+28*65*time.Second {
		t.Errorf("%d dials, %d within two minutes, the last over after %v; want 40, 12 and 32m20s", n, soon, at)
	}
}

// TestPassedForgetsAFailure: a dial that came up ends the network's memory
// of one that failed, and no other network's.
func TestPassedForgetsAFailure(t *testing.T) {
	t.Parallel()
	var m sync.Map
	Failed(&m, "a", time.Now())
	Failed(&m, "b", time.Now())
	Passed(&m, "a")
	if FailedRecently(&m, "a") || !FailedRecently(&m, "b") {
		t.Errorf("after QUIC passed on a: a failed %v, b failed %v; want only b", FailedRecently(&m, "a"), FailedRecently(&m, "b"))
	}
}
