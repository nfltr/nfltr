// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package xfer

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// A receive that is given no session opens its first one itself, as it
// opens every other: a relay that is away when it starts, or a session cut
// before its manifest came whole, is tried again, paced, until Outage or
// the budget is over, and the files are the sender's (spec Reopen.tla
// Patient; its mutant first-once). One try ended the transfer before its
// first byte.
func TestFirstSessionIsOpenedAgain(t *testing.T) {
	t.Parallel()
	const outage = 30 * time.Second
	for name, c := range map[string]struct {
		k    int
		away time.Duration // the relay is away at the start
		hang time.Duration // an open's while it is away
		cuts int           // then the first sessions cut inside their manifest
	}{
		"relay away":             {4, outage, 0, 0},
		"relay away, dials hang": {1, outage, 7 * time.Second, 0},
		"cut once":               {1, 0, 0, 1},
		"away, then cut":         {4, outage, 0, 3},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				src := tree(t, 40*maxData)
				s, err := NewSource([]string{src})
				must(t, err)
				dst := t.TempDir()
				f := newFlaky(t, s, 2)
				f.hang = c.hang
				wrap := f.x.wrap
				f.x.wrap = func(n int, conn net.Conn) io.ReadWriter {
					if n <= c.cuts {
						return &cutter{Conn: conn, left: 10}
					}
					return wrap(n, conn)
				}
				f.cut(c.away)
				opened := 0
				t0 := time.Now()
				a, err := ReceiveFrom(t.Context(), nil, Receiving{Dir: dst, Open: f.open, Outage: 2 * time.Minute, run: 2, tail: 1 << 40,
					Opened: func(Session) (int, bool) { opened++; return c.k, false }})
				took := time.Since(t0)
				f.x.wg.Wait()
				if err != nil || !a.OK {
					t.Fatalf("receive %+v, %v after %v (%d opens refused): want the start tried again", a, err, took, len(f.opens))
				}
				if digest(t, src) != digest(t, dst+"/data") {
					t.Fatal("differs from the source")
				}
				if opened != c.cuts+1 {
					t.Errorf("Opened ran %d times, want one for each of the %d first sessions", opened, c.cuts+1)
				}
				if late := took - c.away; late < 0 || late > time.Duration(1+c.cuts)*reopenMax+c.hang {
					t.Errorf("took %v: want it done soon after the relay's return at %v", took, c.away)
				}
				if n, most := len(f.opens), 6+int(outage/(reopenMax/2)); n > most || c.away > 0 && n < 2 {
					t.Errorf("%d opens while the relay was away, want 2 to %d", n, most)
				}
			})
		})
	}
}

// The first session's tries are bounded as a running receive's: Outage for
// a relay that never answers, however its dials fail, the budget for a
// peer that cuts every session; and an answer ends the receive at once,
// with its own words: a refused open, the sender's refusal, a peer that
// speaks something else. The caller's cancel ends it whatever it waits for.
func TestFirstSessionIsNotTriedForEver(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		open  func(ctx context.Context, x *striped) (Session, error)
		k     int
		stop  time.Duration // the caller's cancel
		want  error         // nil: an OutageError
		after time.Duration // when it ends, exactly (0: with the budget's waits)
		opens int           // 0: any number
		later int64         // what a session after the first carries (0: 10 bytes)
	}{
		"dials refused": {open: func(context.Context, *striped) (Session, error) { return nil, errRelayDown }, after: time.Minute},
		"dials hang": {open: func(ctx context.Context, _ *striped) (Session, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		}, after: time.Minute, opens: 1},
		"every session cut":                   {open: func(ctx context.Context, x *striped) (Session, error) { return x.open(ctx) }, k: 4, want: io.ErrUnexpectedEOF, opens: 4},
		"cut before the offer, then after it": {open: func(ctx context.Context, x *striped) (Session, error) { return x.open(ctx) }, k: 1, later: maxData / 2, want: io.ErrUnexpectedEOF, opens: 2},
		"refused open":                        {open: func(context.Context, *striped) (Session, error) { return nil, ErrRefused }, want: ErrRefused, opens: 1},
		"sender refuses": {open: func(ctx context.Context, x *striped) (Session, error) {
			a, b := net.Pipe()
			go func() { _ = Refuse(b, "no"); _ = b.Close() }()
			return one{a}, nil
		}, want: ErrRefused, opens: 1},
		"another protocol": {open: func(ctx context.Context, x *striped) (Session, error) {
			a, b := net.Pipe()
			go func() { c := newConn(b); _ = c.write(frameGo, nil); _ = c.flush(); _ = b.Close() }()
			return one{a}, nil
		}, want: ErrProtocol, opens: 1},
		"stopped in a wait": {open: func(context.Context, *striped) (Session, error) { return nil, errRelayDown }, stop: 10 * time.Second, want: context.Canceled, after: 10 * time.Second},
		"stopped in a session": {open: func(ctx context.Context, x *striped) (Session, error) {
			a, _ := net.Pipe()
			return one{a}, nil
		}, stop: 10 * time.Second, want: context.Canceled, after: 10 * time.Second, opens: 1},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				s, err := NewSource([]string{tree(t, 40*maxData)})
				must(t, err)
				x := &striped{t: t, s: s, wrap: func(n int, conn net.Conn) io.ReadWriter {
					if n > 1 && c.later > 0 {
						return &cutter{Conn: conn, left: c.later}
					}
					return &cutter{Conn: conn, left: 10}
				}}
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				if c.stop > 0 {
					time.AfterFunc(c.stop, cancel)
				}
				opens := 0
				t0 := time.Now()
				a, err := ReceiveFrom(ctx, nil, Receiving{Dir: t.TempDir(), K: c.k, Outage: time.Minute,
					Open: func(ctx context.Context) (Session, error) {
						if opens++; opens > 1000 { // a receive that never gives up ends here
							return nil, ErrRefused
						}
						return c.open(ctx, x)
					}})
				took := time.Since(t0)
				x.wg.Wait()
				var out *OutageError
				switch {
				case err == nil || a.OK:
					t.Fatalf("receive %+v, %v: want an error", a, err)
				case c.want == nil && !errors.As(err, &out), c.want != nil && (!errors.Is(err, c.want) || errors.As(err, &out)):
					t.Errorf("receive: %v, want %v (nil: an OutageError)", err, c.want)
				}
				if c.after > 0 && took != c.after || c.after == 0 && took > time.Duration(c.opens-1)*reopenMax {
					t.Errorf("ended after %v, want %v", took, c.after)
				}
				if c.opens > 0 && opens != c.opens {
					t.Errorf("%d opens, want %d", opens, c.opens)
				}
			})
		})
	}
}

// A pause during the start is no part of Outage, and the session it cut no
// failure: the open waits it out, and the transfer goes on after it.
func TestFirstSessionWaitsOutAPause(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		src := tree(t, 40*maxData)
		s, err := NewSource([]string{src})
		must(t, err)
		dst := t.TempDir()
		const pause = 5 * time.Minute // longer than Outage
		x := &striped{t: t, s: s}
		var mu sync.Mutex
		var from time.Time // each session of the first two is cut by a pause that starts then
		paused := func() (bool, time.Duration) {
			mu.Lock()
			defer mu.Unlock()
			switch d := time.Since(from); {
			case from.IsZero():
				return false, 0
			case d < pause:
				return true, d
			}
			return false, pause
		}
		cut := 0
		x.wrap = func(n int, c net.Conn) io.ReadWriter {
			if n > 2 {
				return c
			}
			cut++
			mu.Lock()
			from = time.Now()
			mu.Unlock()
			return &cutter{Conn: c, left: 10}
		}
		open := func(ctx context.Context) (Session, error) {
			if cut == 2 { // the second pause: the opens wait
				select {
				case <-ctx.Done():
					return nil, ctx.Err()
				case <-time.After(time.Until(from.Add(pause))):
				}
			}
			return x.open(ctx)
		}
		a, err := ReceiveFrom(t.Context(), nil, Receiving{Dir: dst, K: 1, Open: open, Outage: time.Minute, Paused: paused})
		x.wg.Wait()
		if err != nil || !a.OK || cut != 2 {
			t.Fatalf("receive %+v, %v after %d cuts: want the pause waited out", a, err, cut)
		}
		if digest(t, src) != digest(t, dst+"/data") {
			t.Fatal("differs from the source")
		}
	})
}
