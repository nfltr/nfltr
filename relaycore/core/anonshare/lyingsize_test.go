// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anonshare

import (
	"context"
	"errors"
	"testing"
)

// TestRelayCountsWhateverWasDeclared: a client that declares nothing, or
// little, and then has the relay carry its files gets no more than one that
// says the truth: the share ends at its cap, for both sides, and every byte
// counts toward its network's day, so the next share gets the day's rest.
func TestRelayCountsWhateverWasDeclared(t *testing.T) {
	t.Parallel()
	const cap, day, leg = 1 << 20, 3 << 19, 32 << 10
	for name, declared := range map[string]int64{"nothing": 0, "a little": 1000, "the cap": cap} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r, unbound := bindRelay(newClock())
			r.lim.Cap, r.lim.DayBytes = cap, day
			// carried is what the relay carries of a share that never stops.
			carried := func() (n int64) {
				o, err := r.Open(KindShare, ipA, declared)
				if errors.Is(err, ErrBudget) {
					return 0
				}
				if err != nil {
					t.Fatal(err)
				}
				rv, _, err := r.ClaimChannel(o.Channel, At{}, ipB)
				if err != nil {
					t.Fatal(err)
				}
				s := o.Mailbox.(*RelayEnd)
				confirm(t, s, rv)
				rid, proof := minted(t, bindHost)
				if err := s.Send(context.Background(), bindFrame(t, rid, proof)); err != nil {
					t.Fatal(err)
				}
				bs, ok := r.Bound(rid)
				if !ok {
					t.Fatal("not bound")
				}
				for {
					if _, err = bs.Take(leg); err != nil {
						break
					}
					n += leg
				}
				_, rerr := rv.Recv(context.Background())
				if !errors.Is(err, ErrBudget) || !errors.Is(rerr, ErrBudget) || unbinds(r, unbound, rid) != 1 {
					t.Fatalf("it ended with %v, the receiver with %v, unbound %d times; want ErrBudget and once", err, rerr, unbinds(r, unbound, rid))
				}
				return n
			}
			first, second := carried(), carried()
			if first > cap+cap/100 || first < cap-leg {
				t.Errorf("the relay carried %d of a share of at most %d", first, cap)
			}
			if first+second > day {
				t.Errorf("the relay carried %d for one network, whose day is %d", first+second, day)
			}
		})
	}
}
