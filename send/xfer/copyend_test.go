// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package xfer

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// What the caller keeps about a transfer is kept before the sender reads the
// answer (Receiving.Committed; spec CopyEnd.tla List), once, with the names
// of this offer: on the receive's last session, and on the one that commits
// a stage held whole.
func TestCommittedRunsBeforeTheAnswer(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		s, err := NewSource([]string{tree(t, 5*maxData)})
		must(t, err)
		const enough = 1 << 40
		run := func(dst string, cut int64) (sent int64, a Answer) {
			var names []string
			var calls atomic.Int32
			var w *cutter
			x := &striped{t: t, s: s, wrap: func(_ int, c net.Conn) io.ReadWriter { w = &cutter{Conn: c, left: cut}; return w }}
			x.ended = func(_ int, a Answer) {
				if a.OK && calls.Load() != 1 {
					t.Errorf("the sender read the commit's answer after %d calls of Committed, want 1", calls.Load())
				}
			}
			first, _ := x.open(t.Context())
			a, _ = ReceiveFrom(t.Context(), first, Receiving{Dir: dst, K: 1, Committed: func(a *Answer, n []string) {
				synctest.Wait() // a sender that has its answer already has ended
				calls.Add(1)
				if names = n; !a.OK || a.Files != 2 {
					t.Errorf("Committed got %+v", a)
				}
				if _, err := os.Stat(filepath.Join(dst, "data", "big.bin")); err != nil {
					t.Errorf("Committed ran before the file was there: %v", err)
				}
			}})
			x.wg.Wait()
			if a.OK != (calls.Load() == 1) || a.OK && !slices.Equal(names, []string{"data"}) {
				t.Fatalf("answer %+v, Committed ran %d times with %q", a, calls.Load(), names)
			}
			return cut - w.left, a
		}
		all, a := run(t.TempDir(), enough)
		if !a.OK {
			t.Fatalf("receive: %+v", a)
		}
		dst := t.TempDir()
		if _, a := run(dst, all-5); a.OK { // cut before the done frame: the stage is whole
			t.Fatalf("the cut receive: %+v", a)
		}
		if _, a := run(dst, enough); !a.OK {
			t.Fatalf("the whole stage's receive: %+v", a)
		}
	})
}

// A receive its owner stops with a word (a Refusal, the cause of its ctx)
// tells it on every session, at once, while the senders still send; what
// arrived stays for the next receive (spec CopyEnd.tla Off).
func TestRefusalIsToldOnEverySession(t *testing.T) {
	t.Parallel()
	src := tree(t, 64*maxData)
	s, err := NewSource([]string{src})
	must(t, err)
	dst := t.TempDir()
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancelCause(t.Context())
		var told atomic.Int32
		x := &striped{t: t, s: s, run: 2, wrap: func(_ int, c net.Conn) io.ReadWriter { return slow{c, 20 * time.Millisecond} },
			ended: func(_ int, a Answer) {
				if a.Message == "switched off" {
					told.Add(1)
				}
			}}
		first, _ := x.open(ctx)
		var at time.Time
		a, err := ReceiveFrom(ctx, first, Receiving{Dir: dst, K: 2, Open: x.open, run: 2, Progress: func(n int64) {
			if n >= 20*maxData && at.IsZero() {
				at = time.Now()
				cancel(&Refusal{Message: "switched off"})
			}
		}})
		took := time.Since(at)
		x.wg.Wait()
		if a.OK || a.Message != "switched off" || !errors.Is(err, ErrRefused) || !errors.As(err, new(*Refusal)) {
			t.Fatalf("receive %+v, %v: want the refusal", a, err)
		}
		if told.Load() != 2 || took > time.Second {
			t.Fatalf("%d of 2 senders read the refusal, the receive ended %v after it", told.Load(), took)
		}
	})
	y := &striped{t: t, s: s}
	if a, err := y.receive(t.Context(), dst, 1); err != nil || !a.OK {
		t.Fatalf("the next receive: %+v, %v", a, err)
	}
	if n := y.total(); n > 44*maxData+5 || digest(t, src) != digest(t, dst+"/data") {
		t.Fatalf("the next receive was sent %d bytes: want only what had not arrived, and the source's tree", n)
	}
}

// hush passes left bytes, then its writes wait until the session ends: a
// connection that is gone and this end cannot know.
type hush struct {
	net.Conn
	left int
	gone chan struct{}
}

func (h *hush) Write(p []byte) (int, error) {
	if h.left -= len(p); h.left < 0 {
		<-h.gone
		return 0, io.ErrClosedPipe
	}
	return h.Conn.Write(p)
}

// waiting runs a receive of K 1 whose sender dials: its first session is
// wrapped by wrap, and at 1 s another one waits. It returns the receive's end,
// when it came, and how many sessions the receive took.
func waiting(t *testing.T, s *Source, still bool, wrap func(net.Conn) io.ReadWriter) (a Answer, took time.Duration, sessions int) {
	x := &striped{t: t, s: s, wrap: func(n int, c net.Conn) io.ReadWriter {
		if n == 1 {
			return wrap(c)
		}
		return c
	}}
	next, waits := make(chan Session, 1), make(chan func() bool, 1)
	var taken atomic.Bool
	go func() {
		ctx, cancel := context.WithTimeout(t.Context(), time.Second) // the bubble's clock
		<-ctx.Done()
		cancel()
		c, _ := x.open(t.Context())
		next <- c
		waits <- func() bool { return still && !taken.Load() }
	}()
	first, _ := x.open(t.Context())
	n, began := 1, time.Now()
	a, err := ReceiveFrom(t.Context(), first, Receiving{Dir: t.TempDir(), K: 1, run: 2, Waiting: waits, Open: func(ctx context.Context) (Session, error) {
		select {
		case c := <-next:
			n++
			taken.Store(true)
			return c, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}})
	if err != nil {
		t.Errorf("receive: %v", err)
	}
	took = time.Since(began)
	if !taken.Load() { // its sender still waits for a want
		_ = (<-next).Close()
	}
	x.wg.Wait()
	return a, took, n
}

// A session that waits takes the place of one that went silent, after
// lostAfter and not the half minute its transport holds it (Receiving.Waiting).
func TestWaitingSessionReplacesASilentOne(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		s, err := NewSource([]string{tree(t, 16*maxData)})
		must(t, err)
		gone := make(chan struct{})
		time.AfterFunc(30*time.Second, func() { close(gone) })
		a, took, n := waiting(t, s, true, func(c net.Conn) io.ReadWriter { return &hush{Conn: c, left: 6 * maxData, gone: gone} })
		if !a.OK || n != 2 || took > lostAfter+time.Second {
			t.Fatalf("%+v after %v on %d sessions: want the commit on the second within %v", a, took, n, lostAfter+time.Second)
		}
	})
}

// A session whose bytes still come keeps its place, however slow, and a
// silent one does once nobody waits any more.
func TestWaitingSessionLeavesALiveOneAlone(t *testing.T) {
	t.Parallel()
	for name, still := range map[string]bool{"slow": true, "nobody waits": false} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				s, err := NewSource([]string{tree(t, 8*maxData)})
				must(t, err)
				pause := lostAfter - time.Second
				if !still {
					pause = lostAfter + time.Second
				}
				a, took, n := waiting(t, s, still, func(c net.Conn) io.ReadWriter { return slow{c, pause} })
				if !a.OK || n != 1 || took < 8*pause {
					t.Fatalf("%+v after %v on %d sessions: want the slow session's own commit", a, took, n)
				}
			})
		})
	}
}

// Serving.Asked marks when a cut leaves the sender not knowing: not before
// all it was asked for has gone, always before the word that says so.
func TestAskedRunsOnceEverythingHasGone(t *testing.T) {
	t.Parallel()
	s, err := NewSource([]string{tree(t, 5*maxData)})
	must(t, err)
	serve := func(left int64) (asked int, sent int64, a Answer) {
		p, q := net.Pipe()
		got := make(chan struct{})
		go func() {
			defer close(got)
			_, _ = ReceiveFrom(t.Context(), one{q}, Receiving{Dir: t.TempDir(), K: 1})
		}()
		w := &cutter{Conn: p, left: left}
		a, _, _ = s.ServeWith(w, Serving{Asked: func() { asked++ }})
		_ = p.Close()
		<-got
		return asked, left - w.left, a
	}
	asked, all, a := serve(1 << 40)
	if !a.OK || asked != 1 {
		t.Fatalf("a whole transfer: %+v, Asked ran %d times", a, asked)
	}
	if asked, _, a := serve(all - 5); a.OK || asked != 1 {
		t.Fatalf("cut at the done frame: %+v, Asked ran %d times, want 1", a, asked)
	}
	if asked, _, a := serve(all - maxData); a.OK || asked != 0 {
		t.Fatalf("cut before the last bytes: %+v, Asked ran %d times, want none", a, asked)
	}
}
