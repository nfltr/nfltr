// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anoncli

import (
	"fmt"
	"testing"
	"testing/synctest"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/anoncli/sharelab"
)

// TestSenderLosesUDPMidTransfer: a share whose sender's bytes ride QUIC on
// the relay's share port, one relay and chained, on a line that loses
// nothing or 1 % of its packets: 2 MiB in, the sender's network starts to
// drop UDP. The share completes over TCP, whole, and neither side says that
// its network died: the relay has the rest over TCP long before the 15 s
// after which it would. Where UDP was blocked from the start the sender's
// bytes ride TCP alone (spec/SharePort.tla Cut, W_DiedOnQUIC, W_Fallback).
func TestSenderLosesUDPMidTransfer(t *testing.T) {
	t.Parallel()
	const size, cut = 24 << 20, 2 << 20
	for _, p := range []sharelab.Path{sharelab.Relay, sharelab.Chained} {
		for _, loss := range []float64{0, 0.01} {
			t.Run(fmt.Sprintf("%s/loss-%g", p, loss*100), func(t *testing.T) {
				t.Parallel()
				synctest.Test(t, func(t *testing.T) {
					var before int64
					var lab *sharelab.Lab
					q := runSplit(t, 1, p, loss, [2]int64{4 << 20, 4 << 20}, size, cut, func(l *sharelab.Lab) {
						lab, before = l, l.SentQUIC()
						l.BlockUDP(sharelab.Sender)
					})
					if q.rerr != nil || q.serr != nil {
						t.Fatalf("accept %v, run %v", q.rerr, q.serr)
					}
					if before < cut {
						t.Errorf("the sender had sent %d bytes over QUIC at the cut, want %d or more: its bytes did not ride it", before, cut)
					}
					if after := lab.SentQUIC(); after >= size {
						t.Errorf("the sender sent %d bytes over QUIC: the cut came too late to test anything", after)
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
}
