// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anonshare

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
)

// TestReplacedCarrierTakesNothing: an end's new carrier claims it before the
// relay has stopped the one before. What waits for the end then, or comes in
// that moment, is the new carrier's to write: the party has left the old one,
// so a frame written there is lost. The claimer's first message that waited
// for a paused sender was, as the pause held it back only while the old
// carrier was the current one, and the two never paired.
func TestReplacedCarrierTakesNothing(t *testing.T) {
	t.Parallel()
	for _, paused := range []bool{true, false} {
		name := "a frame that comes just then"
		if paused {
			name = "a frame that waited for the paused end"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				r := NewRendezvous(DefaultLimits, nil)
				o, err := r.Open(KindShare, ipA, 0)
				if err != nil {
					t.Fatal(err)
				}
				s := r.End(o.Token)
				// takes is what the end's carrier on hands its party until ctx ends.
				takes := func(ctx context.Context, on *carrierHold) chan Frame {
					got := make(chan Frame, 1)
					go func() {
						defer close(got)
						for told := (peerTold{on: on}); ; {
							f, err := s.take(ctx, nil, &told)
							if err == nil {
								got <- f
							} else if !errors.Is(err, errPeerNotice) {
								return
							}
						}
					}()
					return got
				}
				ctx, stop := context.WithCancel(t.Context())
				old := &carrierHold{stop: stop}
				if _, lost := s.claim(old, false); lost {
					t.Fatal("the first carrier did not take the end")
				}
				first := takes(ctx, old)
				if paused {
					if err := s.Send(ctx, Frame{Kind: FramePark}); err != nil {
						t.Fatal(err)
					}
				}
				rv, _, err := r.ClaimChannel(o.Channel, At{}, ipB)
				if err != nil {
					t.Fatal(err)
				}
				say := func() {
					if err := rv.Send(ctx, Frame{Kind: FramePAKE, Body: []byte("hello")}); err != nil {
						t.Fatal(err)
					}
				}
				if paused {
					say()
				}
				synctest.Wait()
				next := &carrierHold{stop: func() {}}
				if was, lost := s.claim(next, false); was != old || lost {
					t.Fatal("the new carrier did not replace the old one")
				}
				if !paused {
					say()
				}
				detach := rv.Attach() // the claimer's carriers wake the sender's, the old one too
				synctest.Wait()
				old.stop()
				if f, ok := <-first; ok {
					t.Fatalf("the replaced carrier took %q %q", f.Kind, f.Body)
				}
				ctx, stop = context.WithCancel(t.Context())
				f := <-takes(ctx, next)
				if f.Kind != FramePAKE || string(f.Body) != "hello" {
					t.Errorf("the new carrier was handed %q %q, want the claimer's first message", f.Kind, f.Body)
				}
				stop()
				detach()
				synctest.Wait()
			})
		})
	}
}
