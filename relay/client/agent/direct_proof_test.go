// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/link/peerlink/quiclink"
	"github.com/nfltr/quic-go"
)

// wayConn is a socket that hears nothing (deaf) or sends nothing (mute)
// while the test says so: a path that carries one way, or none.
type wayConn struct {
	net.PacketConn
	deaf, mute atomic.Bool
}

func (c *wayConn) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		n, a, err := c.PacketConn.ReadFrom(b)
		if err != nil || !c.deaf.Load() {
			return n, a, err
		}
	}
}

func (c *wayConn) WriteTo(b []byte, a net.Addr) (int, error) {
	if c.mute.Load() {
		return len(b), nil
	}
	return c.PacketConn.WriteTo(b, a)
}

// wayRig is a wordRig whose sender's socket is a wayConn, with one session
// on its direct path: the pair's connection is up. What it hears is late.
func wayRig(t *testing.T, late time.Duration) (*wordRig, *wayConn, net.Conn) {
	var wc *wayConn
	r, _ := newWordRig(t, func(h *memHost) net.PacketConn {
		wc = &wayConn{PacketConn: h.listen(t)}
		if late == 0 {
			return wc
		}
		return &farConn{PacketConn: wc, late: late, in: make(chan farPacket, 4096)}
	})
	r.d.punchBound = 5 * time.Second
	_, tc, events := r.session(t)
	untilPath(t, events, PathDirect, 10*time.Second)
	sayHi(t, tc)
	return r, wc, tc
}

// TestDirectCarriesNeedsBothWays: the peer hears nothing and goes on sending,
// so packets arrive all through the wait: they are no answer. Once it hears
// again the same connection carries.
func TestDirectCarriesNeedsBothWays(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		h := newMemHost()
		pc := h.listen(t)
		wc := &wayConn{PacketConn: pc}
		at, dt := &quic.Transport{Conn: wc}, &quic.Transport{Conn: h.listen(t)}
		defer at.Close() //nolint:errcheck
		defer dt.Close() //nolint:errcheck
		cfg, alpn := &quic.Config{EnableDatagrams: true}, []string{quiclink.ALPNEndAck}
		ln, err := at.Listen(&tls.Config{MinVersion: tls.VersionTLS13, NextProtos: alpn,
			Certificates: []tls.Certificate{newTestOrg(t).machine(t, "peer", nil, time.Hour, false)}}, cfg)
		if err != nil {
			t.Fatal(err)
		}
		q, err := dt.Dial(t.Context(), &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: pc.port},
			&tls.Config{MinVersion: tls.VersionTLS13, InsecureSkipVerify: true, NextProtos: alpn}, cfg) // #nosec G402 -- a test's own pair
		if err != nil {
			t.Fatal(err)
		}
		peer, err := ln.Accept(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		pause(time.Second) // the handshake's last packets
		wc.deaf.Store(true)
		stop, sent := make(chan struct{}), make(chan struct{})
		go func() {
			defer close(sent)
			for {
				select {
				case <-stop:
					return
				case <-time.After(10 * time.Millisecond):
					_ = peer.SendDatagram([]byte("on"))
				}
			}
		}()
		was := q.ConnectionStats().PacketsReceived
		if carries(q) {
			t.Error("a path that carries nothing to the peer carries")
		}
		if n := q.ConnectionStats().PacketsReceived - was; n < 10 {
			t.Errorf("%d packets arrived in the wait, want 10 at least", n)
		}
		close(stop)
		<-sent
		wc.deaf.Store(false)
		if !carries(q) {
			t.Error("a path that carries both ways does not carry")
		}
	})
}

// TestDirectMoveNeedsAnAnswer: the pair's direct connection looks alive and
// is not: its packets arrive one way only, or the machine at that address
// started again and knows nothing of it. A session that opens then stays on
// the relay without a stall, and is direct once the path carries again.
func TestDirectMoveNeedsAnAnswer(t *testing.T) {
	t.Parallel()
	for _, k := range []struct {
		name       string
		deaf, mute bool
		late       time.Duration // the last acknowledgement is on its way as the session opens
	}{{"theirs only", true, false, 0}, {"ours only", false, true, 0}, {"restarted", true, true, 0}, {"one on its way", true, false, 200 * time.Millisecond}} {
		t.Run(k.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				settleAtEnd(t)
				r, wc, first := wayRig(t, k.late)
				if k.late > 0 {
					_, _ = first.Write([]byte("hi"))
					pause(k.late / 2)
				}
				wc.deaf.Store(k.deaf)
				wc.mute.Store(k.mute)
				_, tc, events := r.session(t)
				var worst time.Duration
				for start := time.Now(); time.Since(start) < 15*time.Second; pause(20 * time.Millisecond) {
					at := time.Now()
					sayHi(t, tc)
					worst = max(worst, time.Since(at))
				}
				t.Logf("the longest echo took %v", worst)
				if worst > 500*time.Millisecond {
					t.Errorf("an echo took %v: the session moved onto a path that carries nothing", worst)
				}
				wc.deaf.Store(false)
				wc.mute.Store(false)
				for e := range events { // on this machine a path may count as punched
					if e.Path != PathRelayed {
						break
					}
				}
				sayHi(t, tc)
			})
		})
	}
}

// TestDirectUnprovedMovesBackOff: the pair's connection acknowledges, but
// the agent there does not hold the session (it serves the relay under a new
// table): each move is refused and stalls the session for a round trip or
// two, so a refused move waits as a failed round does, and never ends a
// session that the relay carries.
func TestDirectUnprovedMovesBackOff(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		settleAtEnd(t)
		r, _, _ := wayRig(t, 0)
		synctest.Wait()                              // the watch opened
		serveDirectOn(t, r.nf1Rig, r.host.listen(t)) // new sessions are its
		_, tc, events := r.session(t)
		refused := 0
		for end := time.After(3 * time.Minute); ; {
			select {
			case e := <-events:
				if e.Reason == ReasonRefusedToken {
					refused++
				}
				continue
			case <-end:
			}
			break
		}
		t.Logf("%d refused moves in 3 min", refused)
		if refused == 0 || refused > 4 {
			t.Errorf("%d refused moves in 3 min, want 1 to 4", refused)
		}
		sayHi(t, tc)
	})
}

// farConn is a socket whose packets arrive late.
type farConn struct {
	net.PacketConn
	late time.Duration
	once sync.Once
	in   chan farPacket
}

type farPacket struct {
	b   []byte
	a   net.Addr
	err error
	at  time.Time
}

func (c *farConn) ReadFrom(b []byte) (int, net.Addr, error) {
	c.once.Do(func() {
		go func() {
			for {
				b := make([]byte, 2048)
				n, a, err := c.PacketConn.ReadFrom(b)
				c.in <- farPacket{b[:n], a, err, time.Now().Add(c.late)}
				if err != nil {
					return
				}
			}
		}()
	})
	p := <-c.in
	if p.err == nil {
		pause(time.Until(p.at))
	}
	return copy(b, p.b), p.a, p.err
}

// TestDirectFarPathLosesNothing: on a path with a round trip of 2 to 3 s (a
// satellite's, a full queue's) a session stays, or goes back to the relay,
// and every byte arrives once and in order.
func TestDirectFarPathLosesNothing(t *testing.T) {
	t.Parallel()
	for _, rtt := range []time.Duration{2 * time.Second, 3 * time.Second} {
		t.Run(rtt.String(), func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				settleAtEnd(t)
				r, _ := newWordRig(t, func(h *memHost) net.PacketConn {
					return &farConn{PacketConn: h.listen(t), late: rtt, in: make(chan farPacket, 4096)}
				})
				out, in := bytes.Repeat([]byte("abcdefg"), 9000), make([]byte, 7*9000)
				for range 2 { // the second on the kept connection
					_, tc, events := r.session(t)
					direct := false
					for start := time.Now(); time.Since(start) < 2*time.Minute; pause(100 * time.Millisecond) {
						binary.BigEndian.PutUint64(out, uint64(start.UnixNano()+int64(time.Since(start))))
						go func() { _, _ = tc.Write(out) }()
						if _, err := io.ReadFull(tc, in); err != nil || !bytes.Equal(in, out) {
							t.Fatalf("after %v: the echo differs, or %v", time.Since(start), err)
						}
						for range len(events) {
							direct = (<-events).Path != PathRelayed || direct
						}
					}
					if !direct {
						t.Error("the far path carried nothing")
					}
				}
			})
		})
	}
}
