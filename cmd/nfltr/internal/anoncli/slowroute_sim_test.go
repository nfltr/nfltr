// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anoncli

import (
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/anoncli/sharelab"
)

// routeCase is one leg of a relayed share, over the transport it is on.
type routeCase struct {
	side int
	udp  bool
}

func eachRoute(t *testing.T, f func(t *testing.T, c routeCase)) {
	for name, c := range map[string]routeCase{
		"sender, QUIC": {sharelab.Sender, true}, "sender, TCP": {sharelab.Sender, false},
		"receiver, QUIC": {sharelab.Receiver, true}, "receiver, TCP": {sharelab.Receiver, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) { f(t, c) })
		})
	}
}

// run relays size bytes over lines of 2 MB/s where each connection of c's
// side draws a route for its life: one made before the file's first MiB was
// in, and 8 s (the first try is later), loses early of its packets, any other
// one late. It returns how long the file took from its first MiB on, and how
// many connections that side made in that time.
func (c routeCase) run(t *testing.T, size int64, early, late float64) (took time.Duration, conns int) {
	t.Helper()
	began := time.Now()
	var drawn func() int
	var under atomic.Int64 // the connections made by then, and one
	q := runSplitFrom(t, 1, sharelab.Relay, 0, [2]int64{2 << 20, 2 << 20}, size, 1<<20, true, func(l *sharelab.Lab) {
		drawn = l.Routes(c.side, func(int) float64 {
			if under.Load() > 0 && time.Since(began) > 8*time.Second {
				return late
			}
			return early
		})
		if !c.udp {
			l.BlockUDP(sharelab.Sender)
			l.BlockUDP(sharelab.Receiver)
		}
	}, func(*sharelab.Lab) { under.Store(int64(drawn()) + 1) })
	if q.rerr != nil || q.serr != nil {
		t.Fatalf("accept %v, run %v", q.rerr, q.serr)
	}
	return q.lastByte - q.actAt, drawn() - int(under.Load()) + 1
}

const badRoute = 0.3 // loses enough for any transport to crawl

// TestRelayedShareLeavesABadRoute: every connection a relayed share opened
// with drew a route that loses 30 %, and one made later would not. The share
// finds that out and goes on over new ones: on a line that carries its file
// in 50 s, it took 6 (QUIC) to 16 minutes (TCP) on the routes it drew.
func TestRelayedShareLeavesABadRoute(t *testing.T) {
	t.Parallel()
	eachRoute(t, func(t *testing.T, c routeCase) {
		took, conns := c.run(t, 100<<20, badRoute, 0)
		t.Logf("%v, %d connections", took, conns)
		if took > 3*time.Minute || conns > 70 {
			t.Errorf("took %v and %d connections, want 3 minutes and 70 at most", took, conns)
		}
	})
}

// TestBadRoutesEverywhere: every route is bad, so no new connection is
// faster: the share tries a few times, ever more rarely, and arrives on the
// connections it has.
func TestBadRoutesEverywhere(t *testing.T) {
	t.Parallel()
	eachRoute(t, func(t *testing.T, c routeCase) {
		took, conns := c.run(t, 48<<20, badRoute, badRoute)
		t.Logf("%v, %d connections", took, conns)
		if took > 11*time.Minute {
			t.Errorf("took %v: slower than on the connections it had", took)
		}
		if most := 7; c.udp && c.side == sharelab.Sender && conns > most { // its tries: 4 in a row, more where a crawl swings threefold by itself
			t.Errorf("%d connections, want %d at most", conns, most)
		}
	})
}

// TestGoodRouteIsKept: a share at the rate of its line makes no connection
// beside those it has.
func TestGoodRouteIsKept(t *testing.T) {
	t.Parallel()
	eachRoute(t, func(t *testing.T, c routeCase) {
		took, conns := c.run(t, 40<<20, 0, 0)
		t.Logf("%v, %d connections", took, conns)
		if most := map[routeCase]int{{sharelab.Receiver, true}: 4, {sharelab.Sender, false}: 4, {sharelab.Receiver, false}: 4}[c]; conns > most { // its sets' own, as without a try
			t.Errorf("%d connections, want %d at most", conns, most)
		}
	})
}

// TestBadRouteUsesOnePass: a relayed share with a pass, at a relay that
// charges it by the byte, leaves the bad routes of both its sides: one pass
// is used up, as on one good route.
func TestBadRouteUsesOnePass(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		d, c, sp := passLab(t, 24<<20)
		d.CutDirect()
		began := time.Now()
		var conns [2]func() int
		for side := range conns {
			conns[side] = d.Routes(side, func(int) float64 {
				if time.Since(began) < 15*time.Second {
					return badRoute
				}
				return 0
			})
		}
		in, done := d.start(t, d.send)
		_, rerr := in.Accept(d.recv, d.dir, nil)
		d.arrived(t, rerr, <-done)
		if asked := sp.asked(); c.taken != 1 || c.used != 1 || c.back != 0 || len(asked) != 1 {
			t.Errorf("taken %d, used up %d, back %d, asked for %d; want one pass, once", c.taken, c.used, c.back, len(asked))
		}
		t.Logf("%v, %d and %d connections", time.Since(began), conns[sharelab.Sender](), conns[sharelab.Receiver]())
	})
}
