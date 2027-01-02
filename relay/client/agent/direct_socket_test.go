// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"errors"
	"net"
	"os"
	"sync"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/quic-go"
)

// mortalConn is a socket that dies: every read fails from then on, with an
// error that is not a temporary one, and nothing it sends arrives.
type mortalConn struct {
	*memSock
	once sync.Once
	dead chan struct{}
}

func newMortalConn(s *memSock) *mortalConn { return &mortalConn{memSock: s, dead: make(chan struct{})} }

func (c *mortalConn) die() { c.once.Do(func() { close(c.dead); _ = c.memSock.Close() }) }

func (c *mortalConn) ReadFrom(b []byte) (int, net.Addr, error) {
	n, a, err := c.memSock.ReadFrom(b)
	select {
	case <-c.dead:
		return 0, nil, &net.OpError{Op: "read", Net: "udp", Err: os.NewSyscallError("recvmsg", syscall.ENOTCONN)}
	default:
		return n, a, err
	}
}

// sockets are an endpoint's sockets on h, each a mortal one; those of
// stillborn die as they are made.
type sockets struct {
	mu        sync.Mutex
	made      []*mortalConn
	at        []time.Time
	stillborn bool
}

func (s *sockets) on(t *testing.T, h *memHost) func(int) (net.PacketConn, error) {
	return func(port int) (net.PacketConn, error) {
		s.mu.Lock()
		defer s.mu.Unlock()
		if port == 0 {
			return nil, errors.New("the test's endpoint asks for its port")
		}
		pc, err := h.listenPort(port)
		if err != nil {
			return nil, err
		}
		t.Cleanup(func() { _ = pc.Close() })
		c := newMortalConn(pc)
		s.made, s.at = append(s.made, c), append(s.at, time.Now())
		if s.stillborn {
			c.die()
		}
		return c, nil
	}
}

func (s *sockets) times() []time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]time.Time(nil), s.at...)
}

// TestDirectSocketThatDiedIsMadeAgain: the UDP socket of one end dies under
// a session on its direct path, the client's or the agent's: the session goes
// on over the relay at once, and direct again within seconds, on a new socket
// on the same port. A second session finds the direct path too.
func TestDirectSocketThatDiedIsMadeAgain(t *testing.T) {
	t.Parallel()
	for _, end := range []string{"client", "agent"} {
		t.Run(end, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				settleAtEnd(t)
				r := newDirectRig(t, DirectOn, rigMem)
				first := newMortalConn(r.host.listen(t))
				var s sockets
				if end == "client" {
					cfg := r.d.cfg
					cfg.pc = first
					d, err := NewDirectClient(cfg)
					if err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() { _ = d.Close() })
					d.ep.loopback, d.ep.again.open = true, s.on(t, r.host)
					r.d = d
				} else {
					table := r.l.targets.services
					old := table.direct
					ep := &DirectEndpoint{pc: first, tr: &quic.Transport{Conn: first}, loopback: true}
					ep.again.open = s.on(t, r.host)
					d, err := newDirectServerOn(ep, old.org, old.services, old.modes, old.logger)
					if err != nil {
						t.Fatal(err)
					}
					table.direct = d
					t.Cleanup(func() { closeTestDirect(d) })
				}
				_, tc, events := r.session(t)
				sayHi(t, tc)
				untilPath(t, events, PathDirect, 10*time.Second)
				pause(time.Minute)
				start := time.Now()
				first.die()
				untilPath(t, events, PathRelayed, 6*time.Second)
				sayHi(t, tc)
				untilPath(t, events, PathDirect, 30*time.Second)
				t.Logf("direct again after %v", time.Since(start))
				sayHi(t, tc)
				if n := len(s.times()); n != 1 {
					t.Errorf("%d sockets made, want 1", n)
				}
				_, tc2, events2 := r.session(t)
				sayHi(t, tc2)
				untilPath(t, events2, PathDirect, 10*time.Second)
			})
		})
	}
}

// TestDirectSocketThatKeepsDyingBacksOff: each new socket dies at once:
// the next waits twice as long as the one before it, a minute at most, and
// none is made once the endpoint closed, which waits for none.
func TestDirectSocketThatKeepsDyingBacksOff(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		settleAtEnd(t)
		h := newMemHost()
		first := newMortalConn(h.listen(t))
		e, err := newDirectEndpoint(first)
		if err != nil {
			t.Fatal(err)
		}
		s := sockets{stillborn: true}
		e.again.open = s.on(t, h)
		e.keepSocket(nil)
		pause(time.Second)
		start := time.Now()
		first.die()
		pause(5 * time.Minute)
		at := s.times()
		want := []time.Duration{0, 1, 3, 7, 15, 31, 63, 123, 183, 243}
		if len(at) != len(want) {
			t.Fatalf("%d sockets in 5 minutes, want %d", len(at), len(want))
		}
		for i := range at {
			if got := at[i].Sub(start); got != want[i]*time.Second {
				t.Errorf("socket %d made after %v, want %v", i+1, got, want[i]*time.Second)
			}
		}
		closing := time.Now()
		_ = e.Close()
		if took := time.Since(closing); took > 0 {
			t.Errorf("Close took %v", took)
		}
		pause(5 * time.Minute)
		if n := len(s.times()); n != len(at) {
			t.Errorf("%d sockets made after the endpoint closed", n-len(at))
		}
	})
}
