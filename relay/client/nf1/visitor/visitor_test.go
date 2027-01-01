// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build !js

package visitor_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relay/client/agent/agenttest"
	"github.com/nfltr/nfltr/relay/client/nf1"
	"github.com/nfltr/nfltr/relay/client/nf1/visitor"
	"github.com/nfltr/nfltr/relay/client/nf1/visitor/visitortest"
	"github.com/nfltr/nfltr/relay/client/p2p"
)

// The page's direct path (spec/BrowserPeer.tla) against client/p2p's
// BrowserDirect (the agent's side), both on pion's in-memory network in a
// synctest bubble: here the page's connection is pion's (visitortest), in a
// browser the browser's own. The relay is an in-memory pipe that writes
// the rid's session to the agent as client/agent's dispatch does: the
// answer, then by the first byte a stream (TLS) or a control session (the
// mark).

// testAgent serves one address: its streams echo, counted by path.
type testAgent struct {
	l            *nf1.Listener
	b            p2p.BrowserDirect
	net          *visitortest.Lab
	relayed, dcs atomic.Int32
	controls     atomic.Int32
	wg           sync.WaitGroup
	ctx          context.Context
	cancel       context.CancelFunc
	serve        func(tc net.Conn) // a data channel's stream (nil: echo)
}

func newAgent(t *testing.T, n *visitortest.Lab, browser bool) *testAgent {
	t.Helper()
	l, _, err := nf1.Mint("relay.example")
	if err != nil {
		t.Fatal(err)
	}
	if browser {
		if l, err = l.WithBrowser(); err != nil {
			t.Fatal(err)
		}
	}
	a := &testAgent{l: l, net: n}
	a.ctx, a.cancel = context.WithCancel(agenttest.WithBrowserNet(context.Background(), n.Agent))
	t.Cleanup(func() {
		a.cancel()
		a.wg.Wait()
	})
	return a
}

func echo(tc net.Conn) {
	_, _ = io.Copy(tc, tc)
	_ = tc.Close()
}

// ws is the page's WebSocket to the relay: one end of a pipe, the other
// served as client/agent's dispatch serves a relayed session.
func (a *testAgent) ws(context.Context) (net.Conn, error) {
	page, relay := net.Pipe()
	a.wg.Go(func() {
		stop := context.AfterFunc(a.ctx, func() { _ = relay.Close() })
		defer stop()
		want := a.l.Address().RID
		rid := make([]byte, len(want))
		if _, err := io.ReadFull(relay, rid); err != nil || !bytes.Equal(rid, want[:]) {
			_ = relay.Close()
			return
		}
		if a.l.WriteAnswer(relay) != nil {
			_ = relay.Close()
			return
		}
		var first [1]byte
		if _, err := io.ReadFull(relay, first[:]); err != nil {
			_ = relay.Close()
			return
		}
		if first[0] == visitor.Mark && a.l.TakesBrowser() {
			a.controls.Add(1)
			a.b.ServeBrowser(a.ctx, relay, a.l, func(_ context.Context, tc net.Conn) {
				a.dcs.Add(1)
				if a.serve != nil {
					a.serve(tc)
					return
				}
				echo(tc)
			})
			return
		}
		tc, err := a.l.Admit(a.ctx, &prefixed{Conn: relay, b: first[:]})
		if err != nil {
			_ = relay.Close()
			return
		}
		a.relayed.Add(1)
		echo(tc)
	})
	return page, nil
}

type prefixed struct {
	net.Conn
	b []byte
}

func (p *prefixed) Read(b []byte) (int, error) {
	if len(p.b) > 0 {
		n := copy(b, p.b)
		p.b = p.b[n:]
		return n, nil
	}
	return p.Conn.Read(b)
}

// start is the page's direct path to a, its connection pion's on the
// lab's page host.
func (a *testAgent) start(t *testing.T, wait time.Duration) *visitor.Direct {
	t.Helper()
	d := visitor.Start(visitor.Config{Addr: a.l.Address(), Wait: wait, WS: a.ws, NewPeer: visitortest.NewPeer(a.net.Page)})
	t.Cleanup(func() { _ = d.Close() })
	return d
}

// roundTrip sends size bytes on c and checks the echo's hash.
func roundTrip(t *testing.T, c net.Conn, size int) {
	t.Helper()
	data := bytes.Repeat([]byte("nf1-browser."), size/12+1)[:size]
	go func() { _, _ = c.Write(data) }()
	got, err := io.ReadAll(io.LimitReader(c, int64(size)))
	if err != nil {
		t.Fatalf("echo: %v", err)
	}
	if sha256.Sum256(got) != sha256.Sum256(data) {
		t.Fatalf("echo: %d bytes back of %d, or not the same", len(got), size)
	}
	_ = c.Close()
}

// Every stream goes on a data channel of the one connection, none through
// the relay; the path is up and not given up.
func TestDirectStreamsOnDataChannels(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		n := visitortest.NewLab(t, 0)
		a := newAgent(t, n, true)
		d := a.start(t, 0)
		for i := range 3 {
			c, err := d.Open(t.Context(), nil)
			if err != nil {
				t.Fatalf("stream %d: %v", i, err)
			}
			if _, ok := c.(interface{ Reset() error }); !ok {
				t.Fatal("a direct stream has no Reset")
			}
			roundTrip(t, c, 64<<10)
		}
		if a.relayed.Load() != 0 || a.dcs.Load() != 3 || a.controls.Load() != 1 {
			t.Fatalf("agent served relayed %d, data channels %d, control sessions %d; want 0, 3, 1", a.relayed.Load(), a.dcs.Load(), a.controls.Load())
		}
		if !d.Up() || d.Err() != nil {
			t.Fatalf("up %v, err %v; want an up path", d.Up(), d.Err())
		}
	})
}

// UDP blocked between the two: Open waits for the path, which is given up
// at Wait (ErrNoDirect, never up); the next Open fails at once.
func TestDirectGivenUpWhenUDPBlocked(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		n := visitortest.NewLab(t, 0)
		n.SetUDP(func() bool { return false })
		a := newAgent(t, n, true)
		d := a.start(t, 0)
		start := time.Now()
		if _, err := d.Open(t.Context(), nil); !errors.Is(err, visitor.ErrNoDirect) {
			t.Fatalf("Open: %v; want visitor.ErrNoDirect", err)
		}
		if took := time.Since(start); took < visitor.DefaultWait || took > visitor.DefaultWait+time.Second {
			t.Fatalf("given up after %v; want Wait (%v)", took, visitor.DefaultWait)
		}
		start = time.Now()
		if _, err := d.Open(t.Context(), nil); !errors.Is(err, visitor.ErrNoDirect) || time.Since(start) > 0 {
			t.Fatalf("second Open: %v after %v; want visitor.ErrNoDirect at once", err, time.Since(start))
		}
		select {
		case <-d.Done():
		default:
			t.Fatal("Done is not closed")
		}
		if d.Up() || a.dcs.Load() != 0 {
			t.Fatalf("up %v, data channels %d; want a path that never formed", d.Up(), a.dcs.Load())
		}
	})
}

// An agent that gathers no candidate (its UDP blocked) answers with none:
// the path is given up at the answer, not at the bound.
func TestDirectGivenUpAtAnAnswerWithNoCandidate(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		n := visitortest.NewLab(t, 0)
		a := newAgent(t, n, true)
		a.b.IPFilter = func(net.IP) bool { return false }
		d := a.start(t, 0)
		start := time.Now()
		if _, err := d.Open(t.Context(), nil); !errors.Is(err, visitor.ErrNoDirect) {
			t.Fatalf("Open: %v; want visitor.ErrNoDirect", err)
		}
		if took := time.Since(start); took >= visitor.DefaultWait {
			t.Fatalf("given up after %v; want at the answer, before Wait (%v)", took, visitor.DefaultWait)
		}
		if d.Up() {
			t.Fatal("up with no candidate to reach")
		}
	})
}

// A path slower than a short bound (each packet 300 ms late: ICE, DTLS
// and SCTP take seconds) is given up at the bound; with the default
// bound it forms and carries a stream.
func TestDirectSlowPath(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		wait time.Duration
		up   bool
	}{{"short-bound", time.Second, false}, {"default-bound", 0, true}} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				n := visitortest.NewLab(t, 300*time.Millisecond)
				a := newAgent(t, n, true)
				d := a.start(t, tc.wait)
				c, err := d.Open(t.Context(), nil)
				if !tc.up {
					if !errors.Is(err, visitor.ErrNoDirect) || d.Up() {
						t.Fatalf("Open: %v, up %v; want visitor.ErrNoDirect, never up", err, d.Up())
					}
					return
				}
				if err != nil {
					t.Fatalf("Open: %v", err)
				}
				roundTrip(t, c, 64<<10)
			})
		})
	}
}

// Under loss (every tenth UDP packet dropped) the direct stream carries
// 1 MiB intact: SCTP retransmits.
func TestDirectUnderLoss(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		n := visitortest.NewLab(t, 0)
		var k atomic.Int64
		n.SetUDP(func() bool { return k.Add(1)%10 != 0 })
		a := newAgent(t, n, true)
		d := a.start(t, 0)
		c, err := d.Open(t.Context(), nil)
		if err != nil {
			t.Fatalf("Open under 10%% loss: %v", err)
		}
		roundTrip(t, c, 1<<20)
	})
}

// An agent whose answer does not say b1 (no browser direct path): given
// up at the control session's answer, no connection made at the agent.
func TestDirectNeedsTheBrowserHint(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		n := visitortest.NewLab(t, 0)
		a := newAgent(t, n, false)
		d := a.start(t, 0)
		start := time.Now()
		if _, err := d.Open(t.Context(), nil); !errors.Is(err, visitor.ErrNoDirect) || time.Since(start) > time.Second {
			t.Fatalf("Open: %v after %v; want visitor.ErrNoDirect at once", err, time.Since(start))
		}
		if a.controls.Load() != 0 || a.dcs.Load() != 0 {
			t.Fatalf("control sessions %d, data channels %d; want none", a.controls.Load(), a.dcs.Load())
		}
	})
}

// A stream the agent ends mid-way fails at the page (never re-sent); the
// path stays, and the next stream opens on it. The path's own end (Close)
// ends an open stream and is Done.
func TestDirectStreamEndsAndPathEnds(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		n := visitortest.NewLab(t, 0)
		a := newAgent(t, n, true)
		var cut atomic.Bool
		a.serve = func(tc net.Conn) {
			if cut.CompareAndSwap(false, true) {
				_, _ = tc.Write([]byte("part"))
				_ = tc.Close()
				return
			}
			echo(tc)
		}
		d := a.start(t, 0)
		c, err := d.Open(t.Context(), nil)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := io.ReadAll(c); string(got) != "part" || err != nil {
			t.Fatalf("the cut stream read %q, %v; want part, then its end", got, err)
		}
		_ = c.Close()
		c, err = d.Open(t.Context(), nil)
		if err != nil {
			t.Fatalf("the next stream: %v", err)
		}
		if _, err := c.Write([]byte("x")); err != nil {
			t.Fatal(err)
		}
		_ = d.Close()
		_ = c.SetReadDeadline(time.Now().Add(30 * time.Second))
		if _, err := io.ReadAll(c); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("a stream of a closed path read to %v; want its end with the path", err)
		}
		<-d.Done()
		if !errors.Is(d.Err(), visitor.ErrNoDirect) || !d.Up() {
			t.Fatalf("err %v, up %v; want visitor.ErrNoDirect after an up path", d.Err(), d.Up())
		}
		if _, err := d.Open(t.Context(), nil); !errors.Is(err, visitor.ErrNoDirect) {
			t.Fatalf("Open after Close: %v", err)
		}
	})
}

// The page's copy of the agent's wire matches client/p2p's.
func TestWireIsTheAgents(t *testing.T) {
	t.Parallel()
	if visitor.DCLabel != p2p.BrowserDCLabel || visitor.MaxSignal != p2p.BrowserMaxSignal || visitor.MaxMessage != p2p.BrowserMaxMessage {
		t.Fatalf("label %q, signal %d, message %d; client/p2p's %q, %d, %d", visitor.DCLabel, visitor.MaxSignal, visitor.MaxMessage, p2p.BrowserDCLabel, p2p.BrowserMaxSignal, p2p.BrowserMaxMessage)
	}
}
