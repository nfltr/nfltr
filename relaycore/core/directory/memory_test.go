// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package directory

import (
	"context"
	"testing"
	"testing/synctest"
	"time"
)

// Keys nobody reads again (an agent's session counter) do not pile up: a
// write sweeps expired keys once a minute. And the directory runs no
// goroutine of its own: one would outlive this test's bubble, which fails
// it. (A count of the process's goroutines also saw those the parallel
// tests beside it start.)
func TestMemoryCacheSweepsUnreadKeys(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		m := NewMemoryCache()
		ctx := context.Background()
		for _, k := range []string{"a", "b", "c"} {
			_, _ = m.Incr(ctx, k, 1, time.Second)
		}
		time.Sleep(2 * memorySweepEvery)
		_, _ = m.Set(ctx, "live", Value{PodIP: "x"}, time.Hour)
		if len(m.kv) != 1 {
			t.Fatalf("after a sweep %d keys, want 1", len(m.kv))
		}
	})
}
