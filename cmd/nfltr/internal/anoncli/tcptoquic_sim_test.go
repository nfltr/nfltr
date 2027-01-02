// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anoncli

import (
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/anoncli/sharelab"
)

// TestShareLeavesTCPWhenUDPPasses: a relayed share whose sender or receiver
// (or both) had no UDP as it started runs on TCP there, at an eighth of the
// line for each connection. Once UDP passes the share is on QUIC again
// within 15 s, on that side's leg, and is there to its end: the file whole,
// neither side saying anything of its network. So does a relay-only share,
// whose sessions are of the other framing, and a chained one.
func TestShareLeavesTCPWhenUDPPasses(t *testing.T) {
	t.Parallel()
	const size, passes = 48 << 20, 2 << 20
	for _, tc := range []struct {
		name      string
		path      sharelab.Path
		relayOnly bool
		sides     []int
	}{
		{"sender", sharelab.Relay, false, []int{sharelab.Sender}},
		{"receiver", sharelab.Relay, false, []int{sharelab.Receiver}},
		{"both", sharelab.Relay, false, []int{sharelab.Sender, sharelab.Receiver}},
		{"both, relay only", sharelab.Relay, true, []int{sharelab.Sender, sharelab.Receiver}},
		{"both, chained", sharelab.Chained, false, []int{sharelab.Sender, sharelab.Receiver}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				var lab *sharelab.Lab
				var at15 [2]int64
				var at [2]int64
				quic := func() [2]int64 { return [2]int64{lab.SentQUIC(), lab.GotQUIC()} }
				q := runSplitFrom(t, 1, tc.path, 0, [2]int64{1 << 20, 1 << 20}, size, passes, tc.relayOnly, func(l *sharelab.Lab) {
					lab = l
					for _, s := range tc.sides {
						l.BlockUDP(s)
					}
				}, func(l *sharelab.Lab) {
					at = quic()
					for _, s := range tc.sides {
						l.PassUDP(s)
					}
					time.AfterFunc(15*time.Second, func() { at15 = quic() })
				})
				if q.rerr != nil || q.serr != nil {
					t.Fatalf("accept %v, run %v", q.rerr, q.serr)
				}
				end := quic()
				for _, s := range tc.sides {
					if at[s] > 1<<20 {
						t.Errorf("side %d had %d bytes over QUIC while its UDP was blocked", s, at[s])
					}
					if at15[s] < at[s]+1<<20 {
						t.Errorf("side %d (0: the sender): %d bytes over QUIC 15 s after its UDP passed, want 1 MiB or more: it stayed on TCP", s, at15[s]-at[s])
					}
					if end[s]-at[s] < size/2 {
						t.Errorf("side %d (0: the sender): %d of %d bytes over QUIC in all, want half or more", s, end[s]-at[s], size)
					}
				}
				for side, l := range q.said {
					if l.String() != "" {
						t.Errorf("side %d (0: the sender) said %q of its network", side, l)
					}
				}
			})
		})
	}
}

// TestBlockedUDPSeesFewTries: a relay-only share whose sides have no UDP for
// good looks for QUIC again a bounded number of times, each a few datagrams,
// and is received whole.
func TestBlockedUDPSeesFewTries(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		const size = 48 << 20
		var lab *sharelab.Lab
		var at int64
		q := runSplitFrom(t, 1, sharelab.Relay, 0, [2]int64{1 << 20, 1 << 20}, size, 2<<20, true, func(l *sharelab.Lab) {
			lab = l
			l.BlockUDP(sharelab.Sender)
			l.BlockUDP(sharelab.Receiver)
		}, func(l *sharelab.Lab) { at = l.Barred() })
		if q.rerr != nil || q.serr != nil {
			t.Fatalf("accept %v, run %v", q.rerr, q.serr)
		}
		n, took := lab.Barred()-at, q.lastByte-q.actAt
		t.Logf("%v from 2 MiB to the last byte, %d datagrams tried meanwhile", took, n)
		if tries := 2 * int64(took/(10*time.Second)+2); n == 0 || n > 14*tries {
			t.Errorf("%d datagrams in %v with UDP blocked, want some and at most 14 for each of %d dials", n, took, tries)
		}
	})
}
