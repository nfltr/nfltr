// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anonshare

import (
	"context"
	"testing"
)

// relayedCounts is what OnRelayed told: shares that relayed, their bytes,
// and those still relaying.
type relayedCounts struct{ shares, bytes, relaying int64 }

// TestOnRelayedCountsShares: a share's relayed nf1 legs (BoundShare.Take,
// every stream of the share together) count it once when they reach
// RelayedFrom, with all their bytes; a share that went direct (its legs
// carried signalling only) counts neither; the share's end ends its
// relaying.
func TestOnRelayedCountsShares(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name   string
		takes  []int // the legs' Takes, streams interleaved
		shares int64
		bytes  int64
	}{
		{"relayed over two streams", []int{4 << 10, 600 << 10, 600 << 10, 900 << 10}, 1, 4<<10 + 2100<<10},
		{"direct: signalling only", []int{4 << 10, 2 << 10, 8 << 10}, 0, 0},
		{"exactly RelayedFrom", []int{RelayedFrom / 2, RelayedFrom / 2}, 1, RelayedFrom},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			r, _ := bindRelay(newClock())
			var got relayedCounts
			r.OnRelayed = func(kind Kind, n int64, first, ended bool) { // r.mu held
				if kind != KindShare {
					t.Errorf("kind %q, want the share's", kind)
				}
				got.bytes += n
				if first {
					got.shares++
					got.relaying++
				}
				if ended {
					got.relaying--
				}
			}
			s, rv := paired(t, r)
			rid, proof := minted(t, bindHost)
			if err := s.Send(context.Background(), bindFrame(t, rid, proof)); err != nil {
				t.Fatal(err)
			}
			bs, ok := r.Bound(rid)
			if !ok {
				t.Fatal("not bound")
			}
			for _, n := range c.takes {
				if _, err := bs.Take(n); err != nil {
					t.Fatal(err)
				}
			}
			r.mu.Lock()
			during := got
			r.mu.Unlock()
			if during.shares != c.shares || during.bytes != c.bytes || during.relaying != c.shares {
				t.Fatalf("during the share: %+v, want %d shares, %d bytes, %d relaying", during, c.shares, c.bytes, c.shares)
			}
			if err := s.Send(context.Background(), Frame{FrameClose, []byte(ReasonDone)}); err != nil {
				t.Fatal(err)
			}
			if _, err := rv.Recv(context.Background()); err != nil {
				t.Fatal(err)
			}
			r.mu.Lock()
			after := got
			r.mu.Unlock()
			if after.shares != c.shares || after.bytes != c.bytes || after.relaying != 0 {
				t.Fatalf("after the share: %+v, want %d shares, %d bytes, none relaying", after, c.shares, c.bytes)
			}
		})
	}
}
