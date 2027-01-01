// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"context"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/link/peerlink/quiclink"
	"github.com/nfltr/quic-go"
)

// lossySends is a socket whose sends are lost while off.
type lossySends struct {
	net.PacketConn
	left atomic.Int64 // sends before it goes off; negative: never
}

func (s *lossySends) WriteTo(b []byte, a net.Addr) (int, error) {
	if n := s.left.Load(); n == 0 {
		return len(b), nil
	} else if n > 0 {
		s.left.Add(-1)
	}
	return s.PacketConn.WriteTo(b, a)
}

// guessRig is a hard agent's half of a spray (directServer.birthday), its
// auxiliary sockets on ports guessBase, guessBase+1..., and the easy
// client's endpoint, all in memory.
type guessRig struct {
	*directRig
	sends *lossySends // the client's socket
	agent *directServer
	ctl   net.Conn // the exchange, the agent's end
	tag   []byte
	tr    birthdayTrace // the client's half of the trace
}

const (
	guessBase = 30000
	guessSets = 4 // auxiliary sockets
)

func newGuessRig(t *testing.T, tag string) *guessRig {
	t.Helper()
	settleAtEnd(t)
	r := &guessRig{directRig: newDirectRig(t, DirectOn, rigMem), tag: []byte(tag)}
	r.sends = &lossySends{PacketConn: r.sock(t)}
	r.sends.left.Store(-1)
	cfg := r.d.cfg
	cfg.pc = r.sends
	d, err := NewDirectClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		d.stopPunch() // and the watches
		_ = d.node.Drain(ctx)
		_ = d.ep.Close()
	})
	d.ep.loopback = true
	r.d, r.agent = d, r.l.targets.services.direct
	ep := r.agent.ep
	ep.edm.Store(edmHard)
	ep.bk.k, ep.bk.auxBase = guessSets, guessBase
	ep.bk.listen = func(port int) (net.PacketConn, error) {
		s, err := r.host.listenPort(port)
		if err != nil {
			return nil, err
		}
		return s, nil
	}
	near, far := net.Pipe()
	t.Cleanup(func() { _ = near.Close(); _ = far.Close() })
	go func() { _, _ = io.Copy(io.Discard, far) }()
	r.ctl = near
	return r
}

// spray starts the agent's half; stop is the exchange's end there.
func (r *guessRig) spray(t *testing.T) (stop func()) {
	port := r.d.ep.pc.LocalAddr().(*net.UDPAddr).Port
	stop = sync.OnceFunc(r.agent.birthday(r.ctl, sprayAgentHard, netip.AddrPortFrom(guessPort(0).Addr(), uint16(port)).String(), r.tag)) // #nosec G115 -- a port
	t.Cleanup(stop)
	r.tr = traceBirthday(r.tag, sprayAgentHard, guessPort(0).Addr())
	t.Cleanup(r.tr.end)
	pause(50 * time.Millisecond) // a guess comes a round trip later: the sockets are read by then
	return stop
}

func guessPort(i int) netip.AddrPort {
	return netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(guessBase+i)) // #nosec G115 -- a port
}

// hit has the client's spray reach the agent's first two auxiliary sockets,
// in one tick.
func (r *guessRig) hit() {
	i := -1
	r.d.ep.bk.guess = func() uint16 { i++; return guessPort(i).Port() }
	r.d.ep.spray(context.Background(), guessPort(0).Addr(), r.tag, 2, 2, birthdayTick, r.tr)
	pause(50 * time.Millisecond)
}

// dial is the client's connection to the i'th, up at the client.
func (r *guessRig) dial(t *testing.T, i int) *quic.Conn {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	q, err := quiclink.Punch(ctx, r.d.ep.tr, []netip.AddrPort{guessPort(i)}, r.d.punchTLS(&directPair{machine: "web"}), r.d.node.QUICConfig())
	if err != nil {
		t.Fatal(err)
	}
	return q
}

// open is which of the agent's auxiliary sockets are open.
func (r *guessRig) open() (is []int) {
	r.host.mu.Lock()
	defer r.host.mu.Unlock()
	for i := range guessSets {
		if r.host.socks[guessBase+i] != nil {
			is = append(is, i)
		}
	}
	return is
}

// TestGuessesTheClientsChoiceIsKept: two guesses hit, and the agent's end of
// the one the client drops is up first. The agent keeps the one the client
// kept, whatever the order, and every other socket closes (Birthday.tla
// KeepsTheSame, AuxClosed; mutant first-served). An agent that kept the
// first of its own closed the client's connection, and the pair stayed
// relayed for 12 minutes.
func TestGuessesTheClientsChoiceIsKept(t *testing.T) {
	t.Parallel()
	for kept, tag := range []string{"kept-first-of-2.", "2nd-kept-of-two."} {
		synctest.Test(t, func(t *testing.T) {
			r := newGuessRig(t, tag)
			stop := r.spray(t)
			r.hit()
			var qs [2]*quic.Conn
			for i := range qs {
				qs[i] = r.dial(t, i)
				pause(50 * time.Millisecond) // up at the agent too
			}
			_ = qs[1-kept].CloseWithError(quiclink.CodeDone, "another candidate won")
			r.tr.win(guessBase + kept)
			pause(time.Second)
			stop()
			pause(auxLinger + time.Second)
			if err := context.Cause(qs[kept].Context()); err != nil {
				t.Errorf("the client kept connection %d of two: it ended: %v", kept, err)
			}
			if is := r.open(); len(is) != 1 || is[0] != kept {
				t.Errorf("the client kept connection %d: the agent's open sockets are %v", kept, is)
			}
			_ = qs[kept].CloseWithError(quiclink.CodeDone, "done")
			pause(2 * time.Second)
			if is := r.open(); len(is) != 0 {
				t.Errorf("open after the connection ended: %v", is)
			}
		})
	}
}

// TestGuessWonAsItsLastFlightIsLost: the client's connection is up, and the
// exchange over, before the agent has the handshake's last flight: the
// agent's socket waits for it (Birthday.tla KeepsTheSame; mutant
// close-unserved). Sockets no guess reached close at the exchange's end, and
// one that was reached but never dialled auxLinger later. An agent that did not
// wait lost one win in eight between real programs.
func TestGuessWonAsItsLastFlightIsLost(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		r := newGuessRig(t, "last-flight-lost")
		stop := r.spray(t)
		r.hit()
		r.sends.left.Store(2) // the client's first flight (two datagrams: ML-KEM's key), no more
		q := r.dial(t, 0)
		r.tr.win(guessBase)
		stop()
		if is := r.open(); len(is) != 2 {
			t.Errorf("open at the exchange's end: %v, want the two a guess reached", is)
		}
		pause(500 * time.Millisecond)
		r.sends.left.Store(-1)
		pause(auxLinger + time.Second)
		if err := context.Cause(q.Context()); err != nil {
			t.Errorf("the connection ended: %v", err)
		}
		if is := r.open(); len(is) != 1 || is[0] != 0 {
			t.Errorf("open at the end: %v, want the connection's only", is)
		}
		_ = q.CloseWithError(quiclink.CodeDone, "done")
	})
}
