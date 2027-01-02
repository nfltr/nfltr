// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"bytes"
	"context"
	"errors"
	"github.com/nfltr/nfltr/relay/client/internal/relaydial"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relay/client/nf1"
)

// countConn counts what its session's client wrote and whether it closed
// it; its Close takes hold first.
type countConn struct {
	net.Conn
	wrote  atomic.Int64
	closed atomic.Bool
	hold   time.Duration
}

func (c *countConn) Write(p []byte) (int, error) {
	c.wrote.Add(int64(len(p)))
	return c.Conn.Write(p)
}

func (c *countConn) Close() error {
	if !c.closed.Swap(true) && c.hold > 0 {
		pause(c.hold)
	}
	return c.Conn.Close()
}

// counted is r.open whose control exchanges are counted: opens, the last
// one (a watch, direct_word.go, is none).
type counted struct {
	r     *nf1Rig
	hold  time.Duration
	opens atomic.Int32
	last  atomic.Pointer[countConn]
}

func (o *counted) open(ctx context.Context) (net.Conn, error) {
	c, err := o.r.open(ctx)
	if err != nil {
		return nil, err
	}
	if !relaydial.NF1Control(ctx) {
		return c, nil
	}
	o.opens.Add(1)
	cc := &countConn{Conn: c, hold: o.hold}
	o.last.Store(cc)
	return cc, nil
}

// TestNF1EarlyControlAsksOnlyForTheSession: the control session opened
// beside a session carries its handshake and nothing more, however long
// the session takes: no request, no candidate. Once the session is up its
// punch asks on it, and opens none of its own (spec/PunchRound.tla
// AsksForASession, W_EarlyWon).
func TestNF1EarlyControlAsksOnlyForTheSession(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		settleAtEnd(t)
		r := newNF1Rig(t, DirectOn, rigMem)
		early, later := &counted{r: r}, &counted{r: r}
		e := StartNF1Early(t.Context(), NF1Route{Addr: r.lis.Address(), Open: early.open})
		<-e.done
		if e.err != nil {
			t.Fatal(e.err)
		}
		synctest.Wait()
		shaken := early.last.Load().wrote.Load()
		pause(5 * time.Second)
		if n := early.last.Load().wrote.Load(); n != shaken {
			t.Fatalf("%d bytes went on the control session before the session was up", n-shaken)
		}
		ds, tc := r.handshake(t)
		events := make(chan PathEvent, 16)
		if err := ds.RunNF1(tc.ConnectionState(), NF1Route{Addr: r.lis.Address(), Open: later.open, Early: e}, DirectOn, pathSink(events)); err != nil {
			t.Fatal(err)
		}
		waitPath(t, events, PathDirect)
		if n := later.opens.Load(); n != 0 {
			t.Errorf("the punch opened %d control sessions beside the early one", n)
		}
		synctest.Wait()
		if !early.last.Load().closed.Load() {
			t.Error("the control session is open after its punch won")
		}
		if e.ctx.Err() == nil {
			t.Error("the control session's context, and what it registered where it came from, outlives the punch that took it")
		}
		echo(t, tc, 64<<10, func() {})
	})
}

// TestNF1EarlyControlFailureIsNotThePaths: an early control session the
// relay refused, or one that died before the session was up, costs the
// session its head start only: the same attempt asks on a control session
// of its own and goes direct (spec/PunchRound.tla EarlyNeverFinal).
func TestNF1EarlyControlFailureIsNotThePaths(t *testing.T) {
	t.Parallel()
	for _, refused := range []bool{true, false} {
		name := "died"
		if refused {
			name = "refused"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				settleAtEnd(t)
				r := newNF1Rig(t, DirectOn, rigMem)
				early, later := &counted{r: r}, &counted{r: r}
				open := early.open
				if refused {
					open = func(context.Context) (net.Conn, error) { return nil, errors.New("too many connections") }
				}
				e := StartNF1Early(t.Context(), NF1Route{Addr: r.lis.Address(), Open: open})
				<-e.done
				if !refused {
					_ = early.last.Load().Conn.Close()
				}
				ds, tc := r.handshake(t)
				events := make(chan PathEvent, 16)
				if err := ds.RunNF1(tc.ConnectionState(), NF1Route{Addr: r.lis.Address(), Open: later.open, Early: e}, DirectOn, pathSink(events)); err != nil {
					t.Fatal(err)
				}
				if ev := waitPath(t, events, PathDirect); ev.Attempts != 1 {
					t.Errorf("direct after %d attempts, want 1", ev.Attempts)
				}
				if n := later.opens.Load(); n != 1 {
					t.Errorf("%d control sessions of the punch's own, want 1", n)
				}
				echo(t, tc, 64<<10, func() {})
			})
		})
	}
}

// TestNF1EarlyControlEnds: an early control session no punch takes ends:
// at its Drop, before its handshake is done or after; and by itself at the
// exchange's bound, when its session's pair needed no punch.
func TestNF1EarlyControlEnds(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		settleAtEnd(t)
		r := newNF1Rig(t, DirectOn, rigMem)
		o := &counted{r: r}
		route := NF1Route{Addr: r.lis.Address(), Open: o.open}
		e := StartNF1Early(t.Context(), route)
		<-e.done
		e.Drop()
		synctest.Wait()
		if !o.last.Load().closed.Load() {
			t.Error("a dropped control session is open")
		}
		stuck := make(chan struct{})
		e = StartNF1Early(t.Context(), NF1Route{Addr: r.lis.Address(), Open: func(ctx context.Context) (net.Conn, error) {
			defer close(stuck)
			<-ctx.Done()
			return nil, ctx.Err()
		}})
		synctest.Wait()
		e.Drop()
		<-stuck
		<-e.done
		if e.err == nil {
			t.Error("a control session dropped as it opened is up")
		}
		e = StartNF1Early(t.Context(), route)
		<-e.done
		pause(directControlBound)
		synctest.Wait()
		if !o.last.Load().closed.Load() {
			t.Error("an untaken control session outlived its bound")
		}
	})
}

// TestNF1MoveWaitsForNoClose: the session moves as its punch wins, however
// long the control session's close takes (its data connection drains for
// up to 5 s at a relay that does not answer): spec/PunchRound.tla
// MovesAtWin.
func TestNF1MoveWaitsForNoClose(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		settleAtEnd(t)
		r := newNF1Rig(t, DirectOn, rigMem)
		o := &counted{r: r, hold: 5 * time.Second}
		var won atomic.Int64
		r.d.attempted = func(a punchAttempt) {
			if a.reason == "" {
				won.Store(time.Now().UnixNano())
			}
		}
		start := time.Now()
		ds, tc := r.handshake(t)
		events := make(chan PathEvent, 16)
		if err := ds.RunNF1(tc.ConnectionState(), NF1Route{Addr: r.lis.Address(), Open: o.open}, DirectOn, pathSink(events)); err != nil {
			t.Fatal(err)
		}
		waitPath(t, events, PathDirect)
		if d := time.Since(start); d > time.Second {
			t.Errorf("direct %v after the session began (its punch won at %v): it waited for the control session's close", d, time.Unix(0, won.Load()).Sub(start))
		}
	})
}

// TestNF1ControlNeedsADirectAnswer: a control session's mark and
// ClientHello go before the listener's answer, and its proof only behind
// one that takes direct paths.
func TestNF1ControlNeedsADirectAnswer(t *testing.T) {
	t.Parallel()
	for _, direct := range []bool{true, false} {
		l, _, err := nf1.Mint("relay.example:443")
		if err == nil && direct {
			l, err = l.WithDirect()
		}
		if err != nil {
			t.Fatal(err)
		}
		c, s := net.Pipe()
		admitted := make(chan bool, 1)
		go func() {
			defer s.Close()                             //nolint:errcheck
			first, ps, err := peekFirst(s, time.Minute) // before the answer
			if err != nil || first != nf1MarkControl {
				t.Errorf("the control session starts with %q (%v)", first, err)
			}
			_ = ps // the mark consumed
			hello := make([]byte, 4096)
			n, err := s.Read(hello)
			if err != nil || hello[0] != tlsRecordHandshake {
				t.Errorf("behind the mark %q (%v), want a ClientHello before the answer", hello[:n], err)
			}
			_ = l.WriteAnswer(s) // a client that refuses it closes: Admit fails
			_, err = l.Admit(context.Background(), &readFirst{Conn: s, r: io.MultiReader(bytes.NewReader(hello[:n]), s)})
			admitted <- err == nil
		}()
		tc, err := nf1Control(t.Context(), &NF1Route{Addr: l.Address(), Open: func(context.Context) (net.Conn, error) { return c, nil }})
		if (err == nil) != direct {
			t.Errorf("direct %v: %v", direct, err)
		}
		if err == nil {
			go func() { _ = tc.Close() }()
		}
		_ = c.Close()
		if got := <-admitted; got != direct {
			t.Errorf("direct %v: the listener admitted a proof: %v", direct, got)
		}
	}
}

// readFirst is a conn read through r.
type readFirst struct {
	net.Conn
	r io.Reader
}

func (c *readFirst) Read(p []byte) (int, error) { return c.r.Read(p) }
