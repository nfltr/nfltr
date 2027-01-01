// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package xfer

import (
	"context"
	"io"
	"net"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
)

// A receive whose every session is cut after a few chunks goes on with a
// new session after each cut, as long as each moved the transfer on, and
// commits. It ended after as many cuts as it had sessions at once: the
// failures a receive allows never came back, so a share of a small file
// failed on a cut stripe (a share's fallback from a dead direct path to a
// relay losing 20 %: anoncli TestSimSendPaths fallback/loss-20).
func TestStripedReceiveGoesOnAfterCutsThatMoved(t *testing.T) {
	t.Parallel()
	src := tree(t, 20*maxData)
	s, err := NewSource([]string{src})
	must(t, err)
	dst := t.TempDir()
	x := &striped{t: t, s: s, wrap: func(n int, c net.Conn) io.ReadWriter {
		return &cutter{Conn: c, left: 4 * maxData} // each session cut inside its fourth chunk or so
	}}
	a, err := x.receive(t.Context(), dst, 4)
	if err != nil || !a.OK {
		t.Fatalf("receive %+v, %v (sessions %v)", a, err, x.sent)
	}
	if len(x.sent) < 5 {
		t.Fatalf("sessions %v: want one after each cut", x.sent)
	}
	if digest(t, src) != digest(t, dst+"/data") {
		t.Fatal("differs from the source")
	}
}

// Sessions that are cut before they move the transfer on still end the
// receive after K of them in a row: a peer that fails every session is
// not tried for ever. One session here gets the offer's 5-byte file in,
// which starts the budget again once: at most K failed sessions before
// that write and K after it, and beside each a second session may open
// that finds nothing left for it (the exact count: xfertest
// TestOnePieceTransferEndsAfterKFailuresInARow).
func TestStripedReceiveEndsAfterCutsThatDidNotMove(t *testing.T) {
	t.Parallel()
	src := tree(t, 20*maxData)
	s, err := NewSource([]string{src})
	must(t, err)
	x := &striped{t: t, s: s, wrap: func(n int, c net.Conn) io.ReadWriter {
		return &cutter{Conn: c, left: maxData / 2} // inside its first chunk
	}}
	if a, err := x.receive(t.Context(), t.TempDir(), 4); err == nil || a.OK {
		t.Fatalf("receive %+v, %v: want it to fail", a, err)
	}
	if len(x.sent) > 1+2*2*4 {
		t.Fatalf("sessions %v: want the receive to end within its budget", x.sent)
	}
}

// gated holds a session's sender after its first free bytes until open
// is closed.
type gated struct {
	net.Conn
	free int
	open <-chan struct{}
}

func (g *gated) Write(p []byte) (int, error) {
	if g.free -= len(p); g.free < 0 {
		<-g.open
	}
	return g.Conn.Write(p)
}

// Failures that chunks were written between do not add up: with two
// sessions at once, the first writing on while two reopens break part way
// (inside the manifest) one after the other, a chunk written between
// them, the receive opens a session again and commits. It ended: only a
// failing session's own chunks started the budget again, and a broken
// open has none (spec Stripe.tla Patient, mutant no-reset). The order is
// forced: the first session's chunks are held until the second reopen is
// asked for (the receiver counted the first broken open by then), and
// that reopen waits for a chunk written before it breaks too.
func TestStripedReceiveGoesOnAfterBrokenOpensWithChunksBetween(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		src := tree(t, 40*maxData)
		s, err := NewSource([]string{src})
		must(t, err)
		dst := t.TempDir()
		var (
			opens        atomic.Int32
			once, once2  sync.Once
			asked, wrote = make(chan struct{}), make(chan struct{}) // the second reopen was asked for; a chunk was written
		)
		x := &striped{t: t, s: s, wrap: func(n int, c net.Conn) io.ReadWriter {
			switch n {
			case 1:
				return &gated{Conn: c, free: maxData / 2, open: asked} // its manifest, no chunk
			case 2, 3:
				return &cutter{Conn: c, left: 10} // inside its manifest
			}
			return c
		}}
		open := func(ctx context.Context) (Session, error) {
			if opens.Add(1) == 2 {
				once2.Do(func() { close(asked) })
				select { // not before a chunk is written since the first broken open
				case <-wrote:
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			}
			return x.open(ctx)
		}
		first, _ := x.open(t.Context())
		a, err := ReceiveFrom(t.Context(), first, Receiving{Dir: dst, K: 2, Open: open, run: 2, Progress: func(int64) {
			once.Do(func() { close(wrote) })
		}})
		once2.Do(func() { close(asked) }) // a receive that asked for none still lets the first sender end
		x.wg.Wait()
		if err != nil || !a.OK {
			t.Fatalf("receive %+v, %v (sessions %v): want a session opened after the broken opens", a, err, x.sent)
		}
		if x.total() != 40*maxData+5 {
			t.Fatalf("sessions sent %v: want the bytes sent once", x.sent)
		}
		if digest(t, src) != digest(t, dst+"/data") {
			t.Fatal("differs from the source")
		}
	})
}

// A receive of one piece (one session at once) whose session is cut after
// a few chunks opens another, which sends the rest, and commits (the
// resume's accounting: xfertest TestOnePieceTransferResumesAfterAReset).
func TestStripedReceiveOfOnePieceReopensACutSession(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		src := filepath.Join(tree(t, 20*maxData), "big.bin")
		s, err := NewSource([]string{src})
		must(t, err)
		dst := t.TempDir()
		x := &striped{t: t, s: s, wrap: func(n int, c net.Conn) io.ReadWriter {
			if n == 1 {
				return &cutter{Conn: c, left: 4 * maxData}
			}
			return c
		}}
		a, err := x.receive(t.Context(), dst, 4)
		if err != nil || !a.OK {
			t.Fatalf("receive %+v, %v (sessions %v): want the cut session reopened", a, err, x.sent)
		}
		if len(x.sent) != 2 || x.total() != 20*maxData {
			t.Fatalf("sessions %v: want two, the bytes sent once", x.sent)
		}
		if digest(t, src) != digest(t, dst+"/big.bin") {
			t.Fatal("differs from the source")
		}
	})
}
