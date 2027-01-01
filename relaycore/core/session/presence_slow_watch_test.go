// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package session

import (
	"testing"
	"testing/synctest"
	"time"
)

// A watcher's own work holds no lock of the feed: what it may see is asked
// of the shared store (OwnerForAgent), and every agent that connects or
// leaves publishes under that lock. Watchers that never come back for their
// answer hold no more than the history.
func TestPresenceWatchHoldsNoPublisher(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		var f presenceFeed
		old := f.Cursor()
		asked := 0
		slowStore := func(id string) bool {
			asked++
			if !f.Mu.TryLock() {
				t.Error("the feed is locked while a watcher asks what it may see")
				return true
			}
			f.Mu.Unlock()
			return id == "a.mine"
		}
		f.up("a.other", nil, nil, nil)
		f.up("a.mine", nil, nil, nil)
		if r := f.Watch(t.Context(), old, time.Second, slowStore); asked != 2 || len(r.GetEvents()) != 1 {
			t.Fatalf("asked %d times, got %v; want both asked and a.mine alone", asked, r.GetEvents())
		}
		start := time.Now()
		for range 10 * presenceHistory {
			f.Watch(t.Context(), old, time.Second, nil) // its answer is never read
			f.up("a.mine", nil, nil, nil)
		}
		if d := time.Since(start); d != 0 || len(f.recent) != presenceHistory || cap(f.recent) > 2*presenceHistory {
			t.Fatalf("publishing took %v and keeps %d events (room for %d), want none and %d", d, len(f.recent), cap(f.recent), presenceHistory)
		}
	})
}
