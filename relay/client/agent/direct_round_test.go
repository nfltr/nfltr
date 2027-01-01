// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/quic-go"
)

// dropConn is the agent's socket behind a NAT whose filter is closed while
// drop is set: the client's QUIC packets (long or short header, first bit
// set) never reach it; its own probes still leave.
type dropConn struct {
	c    net.PacketConn
	drop atomic.Bool
}

func (c *dropConn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		n, a, err := c.c.ReadFrom(p)
		if err != nil || n == 0 || p[0]&0x80 == 0 || !c.drop.Load() {
			return n, a, err
		}
	}
}
func (c *dropConn) WriteTo(p []byte, a net.Addr) (int, error) { return c.c.WriteTo(p, a) }
func (c *dropConn) LocalAddr() net.Addr                       { return c.c.LocalAddr() }
func (c *dropConn) SetDeadline(t time.Time) error             { return c.c.SetDeadline(t) }
func (c *dropConn) SetReadDeadline(t time.Time) error         { return c.c.SetReadDeadline(t) }
func (c *dropConn) SetWriteDeadline(t time.Time) error        { return c.c.SetWriteDeadline(t) }
func (c *dropConn) Close() error                              { return c.c.Close() }

// dropRig is a rig whose agent serves its direct paths on a dropConn, the
// client's attempts bounded by bound and recorded.
func dropRig(t *testing.T, bound time.Duration, opts ...rigOption) (*directRig, *dropConn, func() []punchAttempt) {
	t.Helper()
	r := newDirectRig(t, DirectOn, opts...)
	r.d.punchBound = bound
	r.lag = time.Millisecond // an exchange's round trip, which the attempts' timing is checked against
	var pc net.PacketConn
	if r.host != nil {
		pc = r.host.listen(t)
	} else {
		uc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		pc = uc
	}
	dc := &dropConn{c: pc}
	table := r.l.targets.services
	old := table.direct
	ep := &DirectEndpoint{pc: dc, tr: &quic.Transport{Conn: dc}, loopback: true}
	d, err := newDirectServerOn(ep, old.org, old.services, old.modes, old.logger)
	if err != nil {
		t.Fatal(err)
	}
	table.direct = d
	t.Cleanup(func() { closeTestDirect(d) })
	var mu sync.Mutex
	var got []punchAttempt
	r.d.attempted = func(a punchAttempt) {
		mu.Lock()
		got = append(got, a)
		mu.Unlock()
	}
	return r, dc, func() []punchAttempt {
		mu.Lock()
		defer mu.Unlock()
		return append([]punchAttempt(nil), got...)
	}
}

// checkTimed: every attempt that dialled waited half its exchange's round
// trip after its sync, and dialled no sooner (spec/PunchRound.tla
// InitialAfterProbe).
func checkTimed(t *testing.T, as []punchAttempt) {
	t.Helper()
	for _, a := range as {
		if a.rtt <= 0 || a.wait != a.rtt/2 || a.sinceSync < a.wait {
			t.Errorf("attempt %d: rtt %s, wait %s, dialled %s after the sync; want a wait of rtt/2 and no dial before it", a.n, a.rtt, a.wait, a.sinceSync)
		}
	}
}

// TestDirectPunchRetriesAfterNoAnswer: an attempt no candidate answered
// (the agent's NAT dropped every Initial) is followed at once by another,
// with its own exchange; the second goes direct and says so (Attempts 2).
func TestDirectPunchRetriesAfterNoAnswer(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		settleAtEnd(t)
		r, dc, attempts := dropRig(t, 500*time.Millisecond, rigMem)
		dc.drop.Store(true)
		r.d.attempted = func(next func(punchAttempt)) func(punchAttempt) {
			return func(a punchAttempt) {
				next(a)
				if a.n == 1 {
					dc.drop.Store(false) // the NAT opens: the second attempt passes
				}
			}
		}(r.d.attempted)
		_, tc, events := r.session(t)
		echo(t, tc, 1<<20, func() {
			if e := waitPath(t, events, PathDirect); e.Attempts != 2 {
				t.Errorf("direct after %d attempts, want 2", e.Attempts)
			}
		})
		as := attempts()
		if len(as) != 2 || as[0].reason != ReasonNoAnswer || as[1].reason != "" {
			t.Fatalf("attempts %+v, want no_answer then a win", as)
		}
		checkTimed(t, as)
		if st := r.d.Stats(); st.Punches[ReasonNoAnswer] != 1 || st.Punches["ok"] != 1 {
			t.Fatalf("punches %v, want one no_answer, one ok", st.Punches)
		}
	})
}

// TestDirectPunchRoundEndsRelayedAfterThreeAttempts: a pair no punch passes
// is tried three times, then the round ends relayed (Attempts 3), the
// session carrying its bytes relayed all along.
func TestDirectPunchRoundEndsRelayedAfterThreeAttempts(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		settleAtEnd(t)
		r, dc, attempts := dropRig(t, 300*time.Millisecond, rigMem)
		dc.drop.Store(true)
		_, tc, events := r.session(t)
		echo(t, tc, 1<<20, func() {
			if e := waitPath(t, events, PathRelayed); e.Reason != ReasonNoAnswer || e.Attempts != punchAttempts {
				t.Errorf("path event %+v, want relayed, no_answer after %d attempts", e, punchAttempts)
			}
		})
		as := attempts()
		if len(as) != punchAttempts {
			t.Fatalf("%d attempts, want %d", len(as), punchAttempts)
		}
		for i, a := range as {
			if a.n != i+1 || a.reason != ReasonNoAnswer {
				t.Errorf("attempt %d: %+v, want no_answer", i+1, a)
			}
		}
		checkTimed(t, as)
		if st := r.d.Stats(); st.Punches[ReasonNoAnswer] != punchAttempts {
			t.Fatalf("punches %v, want %d no_answer", st.Punches, punchAttempts)
		}
	})
}

// TestDirectPunchRoundStopsWhenTheSessionEnds: a session closed while its
// round runs (a short transfer toward a pair no punch passes) starts no
// further attempt and reports no path for it, also before its Done (its
// Close still waits for the agent to take the end, here held back on the
// relayed stream; a clean end's Done comes with the agent's last frames):
// the attempt the end cut is not the relay withholding the exchange (NAT
// lab, a 64 MiB session closed at 11 s reported relayed/withheld after 3).
func TestDirectPunchRoundStopsWhenTheSessionEnds(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		settleAtEnd(t)
		r, dc, attempts := dropRig(t, 300*time.Millisecond, rigMem)
		dc.drop.Store(true)
		hold := make(chan struct{}) // closed: the session's relayed stream writes again
		var held atomic.Bool
		r.wrap = func(c net.Conn) net.Conn { return heldWrites{Conn: c, held: &held, hold: hold} }
		cut, closed := make(chan struct{}), make(chan struct{})
		r.d.attempted = func(next func(punchAttempt)) func(punchAttempt) {
			var once sync.Once // a later round, had one started, begins at n 1 again
			return func(a punchAttempt) {
				next(a)
				if a.n == 1 { // the session is closed before the round decides
					once.Do(func() { close(cut) })
					<-closed
				}
			}
		}(r.d.attempted)
		ds, tc, events := r.session(t)
		<-cut
		held.Store(true)
		done := make(chan struct{})
		go func() { defer close(done); _ = tc.Close() }() // waits for the agent, which the held stream keeps from the end
		synctest.Wait()
		select {
		case <-ds.Done():
			t.Fatal("the session is done with its end still held back: nothing was tested")
		default:
		}
		close(closed)
		pause(3 * r.d.punchBound) // a second attempt, had one started, ends within this
		if as := attempts(); len(as) != 1 {
			t.Fatalf("%d attempts, want 1: the round stops once its session was closed", len(as))
		}
		select {
		case e := <-events:
			t.Fatalf("path event %+v after the session was closed", e)
		default:
		}
		close(hold)
		<-done
	})
}

// heldWrites is a session's relayed stream whose writes wait, once held is
// set, until hold is closed.
type heldWrites struct {
	net.Conn
	held *atomic.Bool
	hold chan struct{}
}

func (c heldWrites) Write(p []byte) (int, error) {
	if c.held.Load() {
		<-c.hold
	}
	return c.Conn.Write(p)
}

// TestDirectClientCloseEndsItsPunch: a client closed while its punch still
// waits for an answer (its session ended, its program is done) ends the
// punch now, not at the punch's bound: Close leaves nothing of it running.
func TestDirectClientCloseEndsItsPunch(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		settleAtEnd(t)
		r, dc, attempts := dropRig(t, 5*time.Second, rigMem)
		dc.drop.Store(true)
		_, tc, _ := r.session(t)
		pause(time.Second) // past the exchange: the punch dials, nothing answers
		if as := attempts(); len(as) != 0 {
			t.Fatalf("attempts %+v ended before the client closed, want one still dialling", as)
		}
		_ = tc.Close()
		_ = r.d.Close()
		pause(10 * time.Millisecond) // the exchange's TLS end, over the rig's lag
		if as := attempts(); len(as) != 1 || as[0].reason != ReasonNoAnswer || as[0].rtt <= 0 {
			t.Fatalf("attempts %+v once the client closed, want its one punch ended", as)
		}
	})
}

// TestDirectSessionPunchesNoMoreOnceItsClientClosed: a session that
// outlives its client's Close (a dialer closed when its transfer ended,
// the session's Done a detach bound away) punches no more at its backoff
// and reports no path: a closed client has no exchange to run, and its
// failure read as the relay withholding it (a share's receiver named a
// peer with no address relay-only, 16 s after the share ended).
func TestDirectSessionPunchesNoMoreOnceItsClientClosed(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		settleAtEnd(t)
		r, dc, attempts := dropRig(t, 300*time.Millisecond, rigMem)
		dc.drop.Store(true)
		_, tc, events := r.session(t)
		defer tc.Close()                                       //nolint:errcheck
		pause(time.Duration(punchAttempts+1) * r.d.punchBound) // the first round: no candidate answers
		if e := <-events; e.Path != PathRelayed || e.Reason != ReasonNoAnswer {
			t.Fatalf("the first round's event %+v, want relayed/%s", e, ReasonNoAnswer)
		}
		before := len(attempts())
		_ = r.d.Close()
		pause(directBackoff[0] + time.Second) // past the pair's backoff: the session is still open
		if as := attempts(); len(as) != before {
			t.Fatalf("attempts %+v after the client closed, want the %d before it", as[before:], before)
		}
		select {
		case e := <-events:
			t.Fatalf("path event %+v after the client closed", e)
		default:
		}
	})
}

// TestDirectComesUpAfterFailedRounds: a round nobody answered is not the
// last: the pair is tried again 20 s, then 1 min, then every 10 min after
// it, and the session that ran relayed meanwhile moves to its direct path
// at the first try that is answered (a permission given or a firewall
// opened later).
func TestDirectComesUpAfterFailedRounds(t *testing.T) {
	t.Parallel()
	for failed, wait := range directBackoff {
		t.Run(fmt.Sprintf("%d failed", failed+1), func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				settleAtEnd(t)
				r, drop, _ := dropRig(t, 5*time.Second, rigMem)
				drop.drop.Store(true)
				_, tc, events := r.session(t)
				go func() { _, _ = tc.Write([]byte("x")) }()
				for i := range failed + 1 {
					if e := nextPath(t, events, 11*time.Minute); e.Path != PathRelayed || e.Reason != ReasonNoAnswer {
						t.Fatalf("round %d: %+v", i+1, e)
					}
				}
				drop.drop.Store(false)
				start := time.Now()
				e := nextPath(t, events, 11*time.Minute)
				if took := time.Since(start); e.Path != PathDirect || took < wait || took > wait+time.Second {
					t.Fatalf("after %d failed rounds: %+v after %v, want direct %v later", failed+1, e, took, wait)
				}
			})
		})
	}
}

// TestHopelessPairs: a round gives up after its first attempt only where no
// punch passes: two hard NATs at different public addresses, IPv6 not at
// both, no public IPv4 address an end knows itself. Anything else, and
// anything not known, is tried again.
func TestHopelessPairs(t *testing.T) {
	t.Parallel()
	easy, hard := false, true
	as := func(ss ...string) (out []netip.AddrPort) {
		for _, s := range ss {
			out = append(out, netip.MustParseAddrPort(s))
		}
		return out
	}
	const (
		lan, lan2 = "192.168.1.2:1000", "192.168.1.3:1000"
		pub, pub2 = "198.51.100.1:2000", "198.51.100.2:2000"
		v6, v62   = "[2001:db8:1::2]:1000", "[2001:db8:2::2]:1000"
	)
	for _, c := range []struct {
		name              string
		edm, peer         *bool
		mine, own         []netip.AddrPort
		theirs, theirsOwn []netip.AddrPort
		want              bool
	}{
		{"two hard ends", &hard, &hard, as(lan, pub), as(lan), as(lan2, pub2), as(lan2), true},
		{"IPv6 here only", &hard, &hard, as(lan, v6, pub), as(lan, v6), as(lan2, pub2), as(lan2), true},
		{"IPv6 there only", &hard, &hard, as(lan, pub), as(lan), as(lan2, v62, pub2), as(lan2, v62), true},
		{"behind a carrier's NAT with a mapping", &hard, &hard, as(lan, "100.64.1.1:5", pub), as(lan, "100.64.1.1:5"), as(lan2, pub2), as(lan2), true},
		{"IPv6 at both", &hard, &hard, as(lan, v6, pub), as(lan, v6), as(lan2, v62, pub2), as(lan2, v62), false},
		{"easy here", &easy, &hard, as(lan, pub), as(lan), as(lan2, pub2), as(lan2), false},
		{"easy there", &hard, &easy, as(lan, pub), as(lan), as(lan2, pub2), as(lan2), false},
		{"unknown here", nil, &hard, as(lan, pub), as(lan), as(lan2, pub2), as(lan2), false},
		{"unknown there", &hard, nil, as(lan, pub), as(lan), as(lan2, pub2), as(lan2), false},
		{"one public address", &hard, &hard, as(lan, pub), as(lan), as(lan2, "198.51.100.1:3000"), as(lan2), false},
		{"no public address known there", &hard, &hard, as(lan, pub), as(lan), as(lan2), as(lan2), false},
		{"a mapped port here", &hard, &hard, as(lan, "198.51.100.1:7", pub), as(lan, "198.51.100.1:7"), as(lan2, pub2), as(lan2), false},
		{"a public interface there", &hard, &hard, as(lan, pub), as(lan), as(pub2), as(pub2), false},
	} {
		if got := hopeless(c.edm, c.peer, c.mine, c.own, c.theirs, c.theirsOwn); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}
