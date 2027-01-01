// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package leakcheck

import (
	"strings"
	"testing"
	"time"

	"github.com/nfltr/nfltr/internal/platform/stalltest"
)

func TestLeakedReportsOnlyGoroutinesBlockedOnUnreachableState(t *testing.T) {
	held := make(chan struct{})
	go waitOn(held) // blocked, but the test still holds the channel
	go leakForever()

	deadline := stalltest.NewDeadline(10 * time.Second)
	for {
		leaked, err := Leaked()
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(leaked, "leakcheck.waitOn") {
			t.Fatalf("goroutine blocked on a reachable channel reported as leaked:\n%s", leaked)
		}
		if strings.Contains(leaked, "leakcheck.leakForever") {
			break
		}
		if deadline.Passed() {
			t.Fatalf("leakForever goroutine not reported; profile:\n%s", leaked)
		}
		time.Sleep(time.Millisecond) // until the new goroutine has blocked
	}
	close(held)
}

func waitOn(ch chan struct{}) { <-ch }

func leakForever() { <-make(chan struct{}) }
