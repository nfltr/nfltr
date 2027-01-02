// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package nfnet

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/link/pathswitch"
	"github.com/nfltr/link/simnet"
	"github.com/nfltr/nfltr/relay/client/agent"
	"github.com/nfltr/nfltr/relay/client/capaddr"
	"github.com/nfltr/nfltr/relay/client/internal/relaydial"
	"github.com/nfltr/nfltr/relay/client/nf1"
	"github.com/nfltr/nfltr/relay/proto/pb"
	"github.com/nfltr/nfltr/relay/proto/wire/dataplane"
)

// everyConnRelay is a relay stand-in that serves each data connection:
// session has every session it accepted; open counts the connections that
// have not ended, dialed all.
func everyConnRelay(t *testing.T, session func(*pb.TCPData, *dataplane.Session)) (cfg Config, dialed, open *atomic.Int32) {
	t.Helper()
	return everyOpenRelay(t, func(o *pb.TCPData, s *dataplane.Session) {
		if s.Accept() != nil { // its client dropped it first
			_ = s.Close()
			return
		}
		session(o, s)
	})
}

// everyOpenRelay is everyConnRelay that answers no open: opened does.
func everyOpenRelay(t *testing.T, opened func(*pb.TCPData, *dataplane.Session)) (cfg Config, dialed, open *atomic.Int32) {
	t.Helper()
	ln := newPipeListener()
	dialed, open = new(atomic.Int32), new(atomic.Int32)
	done := make(chan struct{})
	t.Cleanup(func() { _ = ln.Close(); <-done })
	go func() {
		defer close(done)
		for {
			nc, err := ln.Accept()
			if err != nil {
				return
			}
			dialed.Add(1)
			open.Add(1)
			go func() {
				defer open.Add(-1)
				defer nc.Close() //nolint:errcheck
				if _, err := http.ReadRequest(bufio.NewReader(nc)); err != nil {
					return
				}
				mux, err := dataplane.Accept(context.Background(), nc, dataWindow, "allow")
				if err != nil {
					return
				}
				_ = mux.Serve(opened)
			}()
		}
	}()
	return Config{Plaintext: true, DialRelay: func(ctx context.Context, _ string) (net.Conn, error) { return ln.DialContext(ctx) }}, dialed, open
}

// leftBehind fails the test for anything the dial to a session that never
// ran left at its Dialer or its relay: a data connection, a socket for
// direct paths (so no candidate either: they are gathered at one), a
// control session that keeps the next dial from opening its own. A
// goroutine left behind keeps the bubble from ending.
func leftBehind(t *testing.T, d *Dialer, dialed, open *atomic.Int32) {
	t.Helper()
	if n := dialed.Load(); n != 2 {
		t.Errorf("%d data connections, want the session's and its control session's", n)
	}
	if n := open.Load(); n != 0 {
		t.Errorf("%d data connections are left at the relay", n)
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.nf1Muxs)+len(d.direct)+len(d.nf1Early) != 0 {
		t.Errorf("left at the dialer: %d data connections, %d direct sockets, %d control sessions", len(d.nf1Muxs), len(d.direct), len(d.nf1Early))
	}
}

// TestNF1RefusedDialLeavesNothing: a session this end refuses (the
// address is of another kind) ends the control session opened beside it:
// nothing of it is left.
func TestNF1RefusedDialLeavesNothing(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		l, _, err := nf1.Mint("relay.example:443")
		if err != nil {
			t.Fatal(err)
		}
		if l, err = l.WithDirect(); err != nil {
			t.Fatal(err)
		}
		if l, err = l.WithDatagram(); err != nil {
			t.Fatal(err)
		}
		control := make(chan struct{})
		cfg, dialed, open := everyConnRelay(t, func(o *pb.TCPData, s *dataplane.Session) {
			if o.GetNf1Control() { // held: only the dial's end ends it
				close(control)
				<-s.Done()
				_ = s.Close()
				return
			}
			select {
			case <-control: // the session is refused with its control session open
			case <-s.Done():
			}
			if c, err := l.Accept(context.Background(), s); err == nil {
				_ = c.Close()
			}
			_ = s.Close()
		})
		d := dialer(t, cfg)
		c, err := dial(t, d, Target{Kind: AddressTarget, Address: l.Address()}, DialOptions{Direct: DirectOn})
		if !errors.Is(err, nf1.ErrKind) {
			if c != nil {
				_ = c.Close()
			}
			t.Fatalf("dial: %v, want nf1.ErrKind", err)
		}
		bubbleWait(muxDrain + time.Second)
		synctest.Wait()
		leftBehind(t, d, dialed, open)
	})
}

// TestNF1FailedDialLeavesNothing: a dial that ends with no answer (its
// context's end) ends the control session too, whose own open was not
// answered either.
func TestNF1FailedDialLeavesNothing(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		l, _, err := nf1.Mint("relay.example:443")
		if err != nil {
			t.Fatal(err)
		}
		cfg, dialed, open := everyConnRelay(t, func(_ *pb.TCPData, s *dataplane.Session) {
			<-s.Done()
			_ = s.Close()
		})
		d := dialer(t, cfg)
		if c, err := dial(t, d, Target{Kind: AddressTarget, Address: l.Address()}, DialOptions{Direct: DirectOn}); err == nil {
			_ = c.Close()
			t.Fatal("a session nobody answered is up")
		}
		bubbleWait(muxDrain + time.Second)
		synctest.Wait()
		leftBehind(t, d, dialed, open)
	})
}

// TestNF1EarlyControlOncePerRelayedAddress: a session to an address that
// takes no direct path runs relayed, its control session ended, and the
// next dial to the address opens none: relayed sessions cost the relay one
// connection each.
func TestNF1EarlyControlOncePerRelayedAddress(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		l, _, err := nf1.Mint("relay.example:443")
		if err != nil {
			t.Fatal(err)
		}
		control := make(chan struct{})
		came := sync.OnceFunc(func() { close(control) })
		cfg, dialed, open := everyConnRelay(t, func(o *pb.TCPData, s *dataplane.Session) {
			defer s.Close() //nolint:errcheck
			if o.GetNf1Control() {
				came()
			} else {
				select {
				case <-control: // the first dial's came beside it
				case <-s.Done():
				}
				c, err := l.Accept(context.Background(), s)
				if err != nil {
					t.Error(err)
					return
				}
				_, _ = c.Read(make([]byte, 1)) // until the dialer ends it
				_ = c.Close()
			}
		})
		d := dialer(t, cfg)
		for i, want := range []int32{2, 3} { // the first dial's control session, then none
			c, err := dial(t, d, Target{Kind: AddressTarget, Address: l.Address()}, DialOptions{Direct: DirectOn})
			if err != nil {
				t.Fatal(err)
			}
			_ = c.Close()
			bubbleWait(muxDrain + time.Second)
			synctest.Wait()
			if n := dialed.Load(); n != want {
				t.Errorf("%d data connections after dial %d, want %d", n, i+1, want)
			}
			if n := open.Load(); n != 0 {
				t.Errorf("%d data connections are left at the relay", n)
			}
		}
	})
}

// countedLife is a Dialer's life that counts what is registered on it: each
// context.AfterFunc and each context made from it that has not ended. Its
// Value hides the context underneath, which would take them uncounted.
type countedLife struct {
	context.Context
	n *atomic.Int32
}

func (countedLife) Value(any) any { return nil }

func (l countedLife) AfterFunc(f func()) func() bool {
	l.n.Add(1)
	stop := context.AfterFunc(l.Context, func() { l.n.Add(-1); f() })
	return func() bool {
		ok := stop()
		if ok {
			l.n.Add(-1)
		}
		return ok
	}
}

// TestNF1EarlyControlLeavesNothingRegistered: a Dialer lives as long as a
// forward or a mount, which dials an address that is offline again and
// again, and each such dial opens a control session. What it registered
// at the Dialer ends with it: with its refused dial (Drop), or, once a
// session took it, with that session's exchange, here at its bound, or as
// the Dialer closes with both open.
func TestNF1EarlyControlLeavesNothingRegistered(t *testing.T) {
	t.Parallel()
	mint := func(t *testing.T) *nf1.Listener {
		l, _, err := nf1.Mint("relay.example:443")
		if err != nil {
			t.Fatal(err)
		}
		if l, err = l.WithDirect(); err != nil {
			t.Fatal(err)
		}
		return l
	}
	counted := func(t *testing.T, cfg Config) (*Dialer, *atomic.Int32) {
		d := dialer(t, cfg)
		n := new(atomic.Int32)
		d.life = countedLife{d.life, n}
		return d, n
	}
	t.Run("refused dials", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			const dials = 20
			cfg, dialed, open := everyConnRelay(t, func(_ *pb.TCPData, s *dataplane.Session) { _ = s.Close() })
			d, registered := counted(t, cfg)
			target := Target{Kind: AddressTarget, Address: mint(t).Address()}
			for range dials {
				if c, err := dial(t, d, target, DialOptions{Direct: DirectOn}); err == nil {
					_ = c.Close()
					t.Fatal("a session the relay ended is up")
				}
			}
			bubbleWait(muxDrain + time.Second)
			synctest.Wait()
			if n := dialed.Load(); n <= dials {
				t.Fatalf("%d data connections for %d dials: no control session was opened", n, dials)
			}
			if n := open.Load(); n != 0 {
				t.Errorf("%d data connections are left at the relay", n)
			}
			if n := registered.Load(); n != 0 {
				t.Errorf("%d registrations are left at the Dialer after %d refused dials", n, dials)
			}
		})
	})
	took := func(t *testing.T, closed bool) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			l := mint(t)
			var controls atomic.Int32
			cfg, _, open := everyConnRelay(t, func(o *pb.TCPData, s *dataplane.Session) {
				defer s.Close()        //nolint:errcheck
				if o.GetNf1Control() { // never answered: the session's exchange on it runs to its bound
					controls.Add(1)
					<-s.Done()
					return
				}
				if err := l.WriteAnswer(s); err != nil {
					t.Error(err)
					return
				}
				tc, _, err := l.AdmitKind(context.Background(), s)
				if err != nil {
					t.Error(err)
					return
				}
				if _, err := tc.Write(make([]byte, 16)); err != nil { // the process holding the session: names none
					t.Error(err)
					return
				}
				c := pathswitch.Server(tlsStream{tc}, agent.PathRelayed, pathswitch.Config{Detach: time.Second}) // a cut one is not taken again
				_, _ = io.Copy(io.Discard, c)                                                                    // until the dialer ends it
				_ = c.Close()
				<-c.Done() // its end acknowledged
			})
			d, registered := counted(t, cfg)
			udp := simnet.NewDatagrams(1, simnet.DatagramFaults{})
			ctx := relaydial.WithUDP(t.Context(), func() net.PacketConn { return udp.Listen("198.51.100.2:40001") })
			c, err := d.DialTarget(ctx, Target{Kind: AddressTarget, Address: l.Address()}, DialOptions{Direct: DirectOn})
			if err != nil {
				t.Fatal(err)
			}
			synctest.Wait()
			if controls.Load() == 0 || registered.Load() == 0 {
				t.Fatalf("%d control sessions, %d registrations while the session asks on one, want both", controls.Load(), registered.Load())
			}
			if closed {
				_ = d.Close() // ends both, whatever the session's close says after it
				_ = c.Close()
			} else if err := c.Close(); err != nil {
				t.Errorf("the session's close: %v", err)
			}
			bubbleWait(time.Minute) // past the exchange's bound, and the session's own tries to come back
			synctest.Wait()
			if n := open.Load(); n != 0 {
				t.Errorf("%d data connections are left at the relay", n)
			}
			if n := registered.Load(); n != 0 {
				t.Errorf("%d registrations are left at the Dialer after its session closed", n)
			}
		})
	}
	t.Run("a session took it", func(t *testing.T) { took(t, false) })
	t.Run("the Dialer closes", func(t *testing.T) { took(t, true) })
}

// tlsStream is a session's TLS as a path of pathswitch.
type tlsStream struct{ *tls.Conn }

func (s tlsStream) Reset() error { return s.NetConn().Close() }

// TestNF1EarlyForgetsAddresses: a Dialer that dials ever new addresses keeps
// those of the last hour.
func TestNF1EarlyForgetsAddresses(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		d := &Dialer{nf1Early: map[[capaddr.RIDSize]byte]time.Time{}}
		for i := range 600 {
			rid := [capaddr.RIDSize]byte{byte(i), byte(i >> 8)}
			if !d.nf1EarlyTake(rid) || d.nf1EarlyTake(rid) {
				t.Fatal("an address's first session is not taken once")
			}
			bubbleWait(time.Minute)
		}
		if n := len(d.nf1Early); n > 61 {
			t.Errorf("%d addresses kept after 10 h of one a minute", n)
		}
	})
}
