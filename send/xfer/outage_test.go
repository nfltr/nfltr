// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package xfer

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

var errRelayDown = errors.New("dial relay: connection refused")

// flaky is the relay between a striped receive and its sender: cut takes
// it down for a while, every session through it with it.
type flaky struct {
	x     *striped
	hang  time.Duration // how long an open takes to fail while it is down
	mu    sync.Mutex
	conns []net.Conn
	until time.Time // down until then
	opens []time.Time
}

func newFlaky(t *testing.T, s *Source, run int64) *flaky {
	f := &flaky{}
	f.x = &striped{t: t, s: s, run: run, tail: 1 << 40, wrap: func(_ int, c net.Conn) io.ReadWriter {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.conns = append(f.conns, c)
		return c
	}}
	return f
}

func (f *flaky) cut(d time.Duration) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.until = time.Now().Add(d)
	for _, c := range f.conns {
		_ = c.Close()
	}
	f.conns = nil
}

// open is the receive's Opener, each call's time kept while it is down.
func (f *flaky) open(ctx context.Context) (Session, error) {
	f.mu.Lock()
	down := time.Now().Before(f.until)
	if down {
		f.opens = append(f.opens, time.Now())
	}
	f.mu.Unlock()
	if !down {
		return f.x.open(ctx)
	}
	if f.hang > 0 {
		c, cancel := context.WithTimeout(ctx, f.hang)
		defer cancel()
		<-c.Done()
	}
	return nil, errRelayDown
}

// receive receives into dir over f, which goes down for d once at least
// after bytes are written.
func (f *flaky) receive(t *testing.T, dir string, k int, after int64, d, outage time.Duration) (Answer, error) {
	t.Helper()
	first, _ := f.open(t.Context())
	var once sync.Once
	a, err := ReceiveFrom(t.Context(), first, Receiving{Dir: dir, K: k, Open: f.open, Outage: outage, run: f.x.run, tail: f.x.tail,
		Progress: func(n int64) {
			if n >= after {
				once.Do(func() { f.cut(d) })
			}
		}})
	f.x.wg.Wait()
	return a, err
}

// A relay that goes away mid-transfer, every session with it, and comes
// back 30 s later does not end the receive: it goes on opening, paced, and
// the transfer commits every byte. K quick refusals ended it (spec
// Reopen.tla Patient, Paced; mutants count-opens, no-backoff, uncapped).
func TestOutageOfTheRelayIsOutlasted(t *testing.T) {
	t.Parallel()
	const outage = 30 * time.Second
	for name, c := range map[string]struct {
		k    int
		run  int64
		hang time.Duration
	}{
		"one piece":             {4, 0, 0},
		"striped":               {4, 2, 0},
		"striped, dials hang":   {4, 2, 7 * time.Second},
		"one session at a time": {1, 2, 0},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				src := tree(t, 40*maxData)
				s, err := NewSource([]string{src})
				must(t, err)
				dst := t.TempDir()
				f := newFlaky(t, s, c.run)
				f.hang = c.hang
				t0 := time.Now()
				a, err := f.receive(t, dst, c.k, 10*maxData, outage, 2*time.Minute)
				took := time.Since(t0)
				if err != nil || !a.OK {
					t.Fatalf("receive %+v, %v after %v (%d opens refused): want it to outlast the outage", a, err, took, len(f.opens))
				}
				if digest(t, src) != digest(t, dst+"/data") {
					t.Fatal("differs from the source")
				}
				if late := took - outage; late < 0 || late > reopenMax+c.hang {
					t.Fatalf("took %v: want it done within %v of the relay's return", took, reopenMax+c.hang)
				}
				// Paced: at most the first K at once, then one at a time.
				if n, most := len(f.opens), c.k+5+int(outage/(reopenMax/2)); n == 0 || n > most {
					t.Fatalf("%d opens in the outage, want 1 to %d", n, most)
				}
			})
		})
	}
}

// A pause the caller holds the receive in (Paused: its sessions end, its
// Open waits) is neither an outage nor a failure, however long it lasts; an
// outage right after it still gets its whole time.
func TestPauseIsNoOutage(t *testing.T) {
	t.Parallel()
	for _, k := range []int{1, 4} {
		for after, ok := range map[time.Duration]bool{0: true, 50 * time.Second: true, 24 * time.Hour: false} {
			t.Run(fmt.Sprintf("K %d, then down for %v", k, after), func(t *testing.T) {
				t.Parallel()
				synctest.Test(t, func(t *testing.T) {
					const pause, outage = 9 * time.Minute, time.Minute
					src := tree(t, 40*maxData)
					s, err := NewSource([]string{src})
					must(t, err)
					dst := t.TempDir()
					f := newFlaky(t, s, 2)
					first, _ := f.open(t.Context())
					var mu sync.Mutex
					var began time.Time
					held := func() (bool, time.Duration) {
						mu.Lock()
						defer mu.Unlock()
						if began.IsZero() {
							return false, 0
						}
						d := time.Since(began)
						return d < pause, min(d, pause)
					}
					a, err := ReceiveFrom(t.Context(), first, Receiving{Dir: dst, K: k, Outage: outage, Paused: held, run: f.x.run, tail: f.x.tail,
						Open: func(ctx context.Context) (Session, error) {
							for on, _ := held(); on; on, _ = held() {
								time.Sleep(10 * time.Millisecond)
							}
							return f.open(ctx)
						},
						Progress: func(n int64) {
							mu.Lock()
							first := n >= 10*maxData && began.IsZero()
							if first {
								began = time.Now()
							}
							mu.Unlock()
							if first {
								f.cut(pause + after)
							}
						}})
					f.x.wg.Wait()
					if took := time.Since(began); a.OK != ok || ok && err != nil || !ok && (!errors.As(err, new(*OutageError)) || took < pause+outage || took > pause+outage+2*pausedLook) {
						t.Fatalf("receive %+v, %v, %v after the pause began; want it whole: %v", a, err, took, ok)
					}
					if ok && digest(t, src) != digest(t, dst+"/data") {
						t.Fatal("differs from the source")
					}
				})
			})
		}
	}
}

// A relay that never comes back ends the receive after Outage, whether its
// dials fail at once or hang, with an error that says what to do; the
// stage is kept, and the same transfer started again resumes from it (spec
// Reopen.tla Bounded, Ends; mutant unbounded-retry).
func TestOutageWithoutEndEndsTheReceive(t *testing.T) {
	t.Parallel()
	for name, hang := range map[string]time.Duration{"refused": 0, "dials hang": time.Hour} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				src := tree(t, 40*maxData)
				s, err := NewSource([]string{src})
				must(t, err)
				dst := t.TempDir()
				f := newFlaky(t, s, 2)
				f.hang = hang
				t0 := time.Now()
				a, err := f.receive(t, dst, 4, 10*maxData, 24*time.Hour, time.Minute)
				if took := time.Since(t0); took != time.Minute {
					t.Fatalf("ended after %v (%v): want Outage, a minute", took, err)
				}
				var out *OutageError
				if a.OK || !errors.As(err, &out) || !errors.Is(err, errRelayDown) && hang == 0 {
					t.Fatalf("receive %+v, %v: want an OutageError of the last open's", a, err)
				}
				if !strings.Contains(err.Error(), "start the same transfer again to resume") {
					t.Fatalf("%q does not say what to do next", err)
				}
				var held int64
				y := &striped{t: t, s: s}
				first, _ := y.open(t.Context())
				a, err = ReceiveFrom(t.Context(), first, Receiving{Dir: dst, K: 4, Open: y.open, Start: func(_, h int64) { held = h }})
				y.wg.Wait()
				if err != nil || !a.OK || held < 10*maxData {
					t.Fatalf("resumed receive %+v, %v, %d held: want the stage's chunks kept", a, err, held)
				}
				if digest(t, src) != digest(t, dst+"/data") {
					t.Fatal("differs from the source")
				}
			})
		})
	}
}

// Sessions cut together are one failure of the K a receive allows, also
// with no Outage set: a relay that resets every session at once and
// answers the next open does not end the receive (spec Reopen.tla Patient;
// mutant cut-counts-each).
func TestOutageThatCutsEverySessionIsOneFailure(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		src := filepath.Join(tree(t, 40*maxData), "big.bin")
		s, err := NewSource([]string{src})
		must(t, err)
		dst := t.TempDir()
		// each session of the first four is held after its manifest, so all
		// four are open with no chunk written when they are cut
		go_ := make(chan struct{})
		x := &striped{t: t, s: s, run: 2, tail: 1 << 40}
		var conns []net.Conn
		x.wrap = func(n int, c net.Conn) io.ReadWriter {
			if n > 4 {
				return c
			}
			conns = append(conns, c)
			return &gated{Conn: c, free: maxData / 2, open: go_}
		}
		var mu sync.Mutex // x.wrap runs in the opens' goroutines
		open := func(ctx context.Context) (Session, error) {
			mu.Lock()
			defer mu.Unlock()
			return x.open(ctx)
		}
		go func() {
			synctest.Wait() // four sessions wait for their first chunk
			mu.Lock()
			defer mu.Unlock()
			for _, c := range conns {
				_ = c.Close()
			}
			close(go_)
		}()
		first, _ := open(t.Context())
		a, err := ReceiveFrom(t.Context(), first, Receiving{Dir: dst, K: 4, Open: open, run: x.run, tail: x.tail})
		x.wg.Wait()
		if len(conns) != 4 {
			t.Fatalf("%d sessions open at the cut, want 4", len(conns))
		}
		if err != nil || !a.OK {
			t.Fatalf("receive %+v, %v: want the sessions opened again", a, err)
		}
		if digest(t, src) != digest(t, dst+"/big.bin") {
			t.Fatal("differs from the source")
		}
	})
}

// Opens that fail between them do not hide sessions that opened and
// failed: a peer that fails every session it answers ends the receive
// after K of them, and an open it refuses (ErrRefused) counts as one, not
// as an outage.
func TestOutageDoesNotHideAFailingPeer(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		src := filepath.Join(tree(t, 20*maxData), "big.bin")
		s, err := NewSource([]string{src})
		must(t, err)
		x := &striped{t: t, s: s, wrap: func(_ int, c net.Conn) io.ReadWriter {
			return &cutter{Conn: c, left: maxData / 2} // inside its first chunk
		}}
		opens := 0 // one piece: the calls never overlap
		open := func(ctx context.Context) (Session, error) {
			switch opens++; {
			case opens%2 == 1:
				return nil, errRelayDown
			case opens == 4:
				return nil, ErrRefused
			}
			return x.open(ctx)
		}
		first, _ := x.open(t.Context())
		a, err := ReceiveFrom(t.Context(), first, Receiving{Dir: t.TempDir(), K: 4, Open: open, Outage: time.Hour})
		x.wg.Wait()
		if err == nil || a.OK || errors.As(err, new(*OutageError)) {
			t.Fatalf("receive %+v, %v: want the peer's failure", a, err)
		}
		if len(x.sent) != 3 || opens != 6 {
			t.Fatalf("%d sessions, %d opens: want 3 cut and 1 refused, an open refused by the relay before each", len(x.sent), opens)
		}
	})
}

// The same with an open refused while each session is up, before that
// session is cut: a relay that flaps still spends the budget (spec
// Reopen.tla Ends; mutant open-hides-cut: the receive never ended).
func TestOutageThatFlapsEndsTheReceive(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		s, err := NewSource([]string{filepath.Join(tree(t, 40*maxData), "big.bin")})
		must(t, err)
		var up net.Conn // the session that is open: one at a time
		held := make(chan struct{})
		x := &striped{t: t, s: s, wrap: func(_ int, c net.Conn) io.ReadWriter {
			up = c
			return &gated{Conn: c, free: maxData / 2, open: held} // its manifest, no chunk
		}}
		opens := 0 // one at a time
		open := func(ctx context.Context) (Session, error) {
			switch opens++; {
			case opens > 20:
				return nil, ErrRefused
			case opens%2 == 0:
				return x.open(ctx)
			}
			go func(c net.Conn) {
				synctest.Wait() // the receive knows this open failed
				_ = c.Close()
			}(up)
			return nil, errRelayDown
		}
		first, _ := x.open(t.Context())
		a, err := ReceiveFrom(t.Context(), first, Receiving{Dir: t.TempDir(), K: 2, Open: open, Outage: time.Hour, run: 2})
		close(held)
		x.wg.Wait()
		if err == nil || a.OK || errors.As(err, new(*OutageError)) {
			t.Fatalf("receive %+v, %v: want the sessions' failure", a, err)
		}
		if len(x.sent) != 2 {
			t.Fatalf("%d sessions, %d opens: want the receive to end after K (2) were cut", len(x.sent), opens)
		}
	})
}

// Without an Outage each failed Open counts: K opens that wait together
// for a peer that left (nfltr serve --recv's) end the receive after one
// such wait, not K.
func TestOutageUnsetCountsEachOpen(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		s, err := NewSource([]string{tree(t, 40*maxData)})
		must(t, err)
		f := newFlaky(t, s, 2)
		f.hang = 30 * time.Second
		t0 := time.Now()
		a, err := f.receive(t, t.TempDir(), 4, 10*maxData, 24*time.Hour, 0)
		if err == nil || a.OK || errors.As(err, new(*OutageError)) {
			t.Fatalf("receive %+v, %v: want it to fail", a, err)
		}
		if took := time.Since(t0); took > f.hang+reopenMax {
			t.Fatalf("ended after %v: want one open's wait", took)
		}
	})
}
