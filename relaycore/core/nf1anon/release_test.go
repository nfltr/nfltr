// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package nf1anon

import (
	"net"
	"testing"
)

// Every registration, leg and frame count is given back, whatever way it
// was refused or ended: nothing is counted once all are gone, and every
// place is free again.
func TestEveryPlaceIsGivenBack(t *testing.T) {
	t.Parallel()
	l := newParkLab(t, ParkedSettings{})
	r, ip := l.r, net.ParseIP("192.0.2.1")
	for range 5 {
		a, b, c := l.mint(), l.mint(), l.mint()
		register := func(c *computer, reg string, first, stays bool) func() {
			_, release, err := r.Register(c.decl, []string{reg}, ip, first, stays)
			if err != nil {
				return nil
			}
			return release
		}
		if register(a, "junk", true, false) != nil || register(a, b.reg, true, false) != nil || register(a, a.reg, false, false) != nil {
			t.Fatal("a registration without its proof, or joined to none, was taken")
		}
		first, second := register(a, a.reg, true, false), register(b, b.reg, true, false)
		if first == nil || second == nil {
			t.Fatal("a place was not given back")
		}
		if register(c, c.reg, true, false) != nil {
			t.Fatal("a third registration of a source of two")
		}
		first()
		first()                                  // twice: counted once
		again := register(b, b.reg, true, false) // b's agent reconnects before its old connection is gone
		if again == nil {
			t.Fatal("a takeover was refused")
		}
		second()
		f := r.Frames(b.id)
		if f.Hold(SourceFrameBytes) != nil || f.Hold(1) == nil {
			t.Fatal("the frame budget is not whole")
		}
		f.Release(SourceFrameBytes)
		forget := r.OnBar(b.id, func() {})
		leg := r.Leg(b.id, ip)
		leg.End()
		leg.End()
		forget()
		again()

		l.must(l.park(a, "192.0.2.1"))
		old := a.release
		l.must(l.park(a, "192.0.2.1"))
		old()
		a.release()
		a.release()
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for k, f := range r.parked.sources {
		if f.open != 0 {
			t.Errorf("%d addresses that stay still counted to %v", f.open, k)
		}
	}
	if n := r.parked.open + len(r.src) + len(r.frames) + len(r.legs) + len(r.holder) + len(r.ends); n != 0 {
		t.Errorf("still counted: %d addresses that stay, %d registrations, %d frame sources, %d legs, %d holders, %d ends", r.parked.open, len(r.src), len(r.frames), len(r.legs), len(r.holder), len(r.ends))
	}
}
