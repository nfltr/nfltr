// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anoncli

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relaycore/core/anonshare"
)

// movingSide is a device whose network changes: the connections it made to
// the share relay before carry nothing from then on, and nothing says so.
type movingSide struct {
	dial   func(ctx context.Context, network, addr string) (net.Conn, error)
	left   atomic.Int32 // the networks it left
	dialed atomic.Int32 // its connections to the share relay
	away   atomic.Bool  // it has no network
	hang   bool         // away, a dial hangs: the network is there and goes nowhere
	forgot atomic.Int32 // its connections to here are unknown to its router: a reset answers the next packet
	mu     sync.Mutex
	hear   []func() // Watch's
}

// movedConn is a connection made on a network: once its device left that,
// what is written goes nowhere and nothing is read, and the relay learns
// nothing of its end either, until a minute after.
type movedConn struct {
	net.Conn
	on   int32
	nr   int32 // the side's nr-th
	side *movingSide
}

func (c *movedConn) gone() bool      { return c.side.left.Load() != c.on }
func (c *movedConn) forgotten() bool { return c.nr <= c.side.forgot.Load() }

func (c *movedConn) Write(b []byte) (int, error) {
	switch {
	case c.gone():
		return len(b), nil
	case c.forgotten():
		_ = c.Conn.Close() // the relay's end too: this test has no use for one that stays
		return 0, syscall.ECONNRESET
	}
	return c.Conn.Write(b)
}

func (c *movedConn) Read(b []byte) (int, error) {
	for {
		n, err := c.Conn.Read(b)
		if err != nil || !c.gone() && !c.forgotten() {
			return n, err
		}
	}
}

func (c *movedConn) Close() error {
	if !c.gone() {
		return c.Conn.Close()
	}
	time.AfterFunc(time.Minute, func() { _ = c.Conn.Close() })
	return c.Conn.SetDeadline(time.Now())
}

// RemoteAddr is an address, as a socket's is (Source).
func (c *movedConn) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(203, 0, 113, 1), Port: 443}
}

// moving gives e's connections to the share relay to a movingSide, whose
// changes e hears of when told.
func moving(e *env, s *phoneSide, told bool) *movingSide {
	m := &movingSide{dial: s.dial}
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		if m.away.Load() {
			if m.hang {
				bubbleSleep(30 * time.Second) // http's dial outlives the request that asked for it
			}
			return nil, &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ENETUNREACH}
		}
		on := m.left.Load()
		c, err := m.dial(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		return &movedConn{c, on, m.dialed.Add(1), m}, nil
	}
	e.trust.Store(&relayTrust{http: &http.Client{Transport: &http.Transport{DialContext: dial, DialTLSContext: dial, DisableKeepAlives: true}}})
	e.carrierDial, e.relayScheme = nil, "http://" // the client's own dial, which goes on where a cut connection stopped; no UDP
	if told {
		e.net = m
	}
	return m
}

func (m *movingSide) Source(netip.AddrPort) (netip.Addr, bool) {
	return netip.AddrFrom4([4]byte{192, 0, 2, byte(m.left.Load())}), m.hang || !m.away.Load()
}

func (m *movingSide) Watch(_ context.Context, changed func()) {
	m.mu.Lock()
	m.hear = append(m.hear, changed)
	m.mu.Unlock()
}

// change tells the device's software that its network changed.
func (m *movingSide) change() {
	m.mu.Lock()
	hear := m.hear
	m.mu.Unlock()
	for _, f := range hear {
		f()
	}
}

// move takes the device to another network, with none in between for away.
func (m *movingSide) move(away time.Duration) {
	m.left.Add(1)
	m.away.Store(away > 0)
	m.change()
	if away > 0 {
		time.AfterFunc(away, func() {
			m.left.Add(1)
			m.away.Store(false)
			m.change()
		})
	}
}

// TestNetworkChangeBeforeTheAccept: a device changes its network between the
// code and the first byte (a phone leaves the Wi-Fi). The transfer goes on
// within 2 s of the acceptance, or of the network being back; it took about
// 41 s, the silence after which a connection counts as dead. A change that
// leaves the connection its address (a second network joined) opens no other,
// and finds one that the router forgot. A device that is told nothing gets
// there with its next ping, 15 s, where something answers that with a reset,
// else within that silence.
func TestNetworkChangeBeforeTheAccept(t *testing.T) {
	t.Parallel()
	const (
		beforeClaim = iota
		beforeAccept
		afterAccept
	)
	for _, c := range []struct {
		name             string
		sender, receiver bool
		when             int
		away             time.Duration
		untold, joined   bool
		hang, forgot     bool
		least, most      time.Duration // the claim, or the acceptance to the whole file
	}{
		{name: "sender, before the code is entered", sender: true, when: beforeClaim, most: 2 * time.Second},
		{name: "sender", sender: true, when: beforeAccept, most: 2 * time.Second},
		{name: "receiver", receiver: true, when: beforeAccept, most: 2 * time.Second},
		{name: "both", sender: true, receiver: true, when: beforeAccept, most: 2 * time.Second},
		{name: "sender, just after the acceptance", sender: true, when: afterAccept, most: 2 * time.Second},
		{name: "receiver, just after the acceptance", receiver: true, when: afterAccept, most: 2 * time.Second},
		{name: "sender, 20 s with no network", sender: true, when: beforeAccept, away: 20 * time.Second, most: 2 * time.Second},
		{name: "receiver, 20 s with no network", receiver: true, when: beforeAccept, away: 20 * time.Second, most: 2 * time.Second},
		{name: "sender, 20 s on a network that goes nowhere", sender: true, when: beforeAccept, away: 20 * time.Second, hang: true, most: 2 * time.Second},
		{name: "sender, its router restarted", sender: true, when: beforeAccept, joined: true, forgot: true, most: 2 * time.Second},
		{name: "sender, its router restarted, told nothing", sender: true, when: beforeAccept, forgot: true, untold: true, least: time.Second, most: 15 * time.Second},
		{name: "a second network", sender: true, receiver: true, when: beforeAccept, joined: true, most: 2 * time.Second},
		{name: "sender, told nothing", sender: true, when: beforeAccept, untold: true, least: 30 * time.Second, most: 47 * time.Second},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				var s, r *movingSide
				w := openPauseWait(t, anonshare.DialUpgrade, 1000, func(sd, rd *phoneSide, re *env) {
					tenv(t).relay.RV.Drain = true // as the share relays: a cut connection's words go again on the next
					s, r = moving(tenv(t).env, sd, !c.untold), moving(re, rd, !c.untold)
					s.hang, r.hang = c.hang, c.hang
				})
				go func() { _, err := w.o.Run(w.sctx, nil, nil); w.s.end <- err }()
				change := func() {
					for m, on := range map[*movingSide]bool{s: c.sender, r: c.receiver} {
						if on && c.forgot {
							m.forgot.Store(m.dialed.Load())
						}
						switch {
						case on && c.joined:
							m.change()
						case on && !c.forgot:
							m.move(c.away)
						}
					}
				}
				bubbleSleep(10 * time.Second)
				t0 := time.Now()
				if c.when == beforeClaim {
					change()
				}
				if err := w.claim(); err != nil {
					t.Fatal(err)
				}
				if c.when != beforeClaim {
					bubbleSleep(5 * time.Second)
					n := s.dialed.Load() + r.dialed.Load()
					if c.when == beforeAccept {
						change()
						bubbleSleep(c.away + 3*time.Second)
					} else {
						time.AfterFunc(500*time.Microsecond, change)
					}
					if d := s.dialed.Load() + r.dialed.Load() - n; c.joined && !c.forgot && d != 0 {
						t.Errorf("the change opened %d connections with the old ones good", d)
					}
					t0 = time.Now()
				}
				w.accept()
				serr := <-w.s.end
				took := time.Since(t0)
				w.s.end <- serr
				if took < c.least || took > c.most {
					t.Errorf("the transfer was whole after %v, want %v to %v", took, c.least, c.most)
				}
				w.whole()
			})
		})
	}
}
