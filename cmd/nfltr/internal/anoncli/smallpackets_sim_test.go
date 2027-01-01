// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anoncli

import (
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	qsimnet "github.com/nfltr/quic-go/testutils/simnet"
)

// TestShareGoesOnWhenThePathLosesLargePackets: in the middle of a direct
// share the path stops carrying the sender's packets over some size,
// silently, and carries every other one, so neither end goes silent. Such a
// share stood still for 9 s here, until the relay route was judged faster,
// and for good where that comparison did not come. While packets of 1200 bytes pass, it goes on
// with those on the direct path; when no data passes at all it goes on over
// the relay. Every byte arrives once (phoneShare).
func TestShareGoesOnWhenThePathLosesLargePackets(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name   string
		most   int  // the largest packet the path still carries
		direct bool // the share stays on it
		gap    time.Duration
	}{
		{"1200 bytes pass", 1210, true, 2 * time.Second},
		{"no data passes", 600, false, 6 * time.Second},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				path := directAt(0, 10*time.Millisecond, 4<<20, 0)
				l := newPathLab(t, path, legsAt(4<<20), wanSender, wanReceiver)
				var slog, rlog pathLog
				var mu sync.Mutex
				var last time.Time
				var gap time.Duration
				rlog.seen = func(direct bool, _ string) {
					if !direct {
						return
					}
					time.AfterFunc(time.Second, func() {
						path.SetDrop(func(p qsimnet.Packet) bool {
							return strings.HasPrefix(p.From.String(), wanSender.String()+":") && len(p.Data) > c.most
						})
					})
				}
				phoneShare(t, l.nf1Lab, 32<<20, &slog, &rlog, func(int64) {
					mu.Lock()
					defer mu.Unlock()
					if !last.IsZero() {
						gap = max(gap, time.Since(last))
					}
					last = time.Now()
				})
				synctest.Wait()
				got := rlog.list()
				t.Logf("receiver's paths %v, longest time without a byte %v", got, gap)
				if !slices.Contains(got, ReasonDirectInternet) {
					t.Fatalf("receiver's paths %v: the share never went direct", got)
				}
				if stayed := got[len(got)-1] == ReasonDirectInternet; stayed != c.direct {
					t.Errorf("receiver's paths %v, want the share on the direct path at the end: %v", got, c.direct)
				}
				if gap > c.gap {
					t.Errorf("no byte for %v, want at most %v", gap, c.gap)
				}
			})
		})
	}
}
