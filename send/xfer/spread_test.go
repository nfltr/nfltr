// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package xfer

import (
	"context"
	"io"
	"net"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// wait waits d on the bubble's clock.
func wait(d time.Duration) {
	ctx, cancel := context.WithTimeout(context.Background(), d)
	defer cancel()
	<-ctx.Done()
}

// paced is a session's connection bounded by its own losses: ramp before
// its first chunk moves (a TCP connection's start), then rate bytes a
// second.
type paced struct {
	net.Conn
	rate int
	ramp time.Duration
	once *sync.Once
}

func (p paced) Write(b []byte) (int, error) {
	if len(b) >= maxData { // a chunk, not the manifest or a frame's header
		p.once.Do(func() { wait(p.ramp) })
	}
	wait(time.Duration(len(b)) * time.Second / time.Duration(p.rate))
	return p.Conn.Write(b)
}

// spreadResult is one receive over paced sessions.
type spreadResult struct {
	x    *striped
	took time.Duration
}

const (
	lossyRate = 130_000 // what one TCP connection carries at 150 ms and 1 % loss (measured)
	openTook  = 2 * time.Second
)

// spreadOver receives n chunks over 8 paced sessions at once; pace says the
// nth session's rate and ramp.
func spreadOver(t *testing.T, n int, spread bool, pace func(n int) (rate int, ramp time.Duration)) spreadResult {
	t.Helper()
	src := tree(t, n*maxData)
	s, err := NewSource([]string{src})
	must(t, err)
	dst := t.TempDir()
	x := &striped{t: t, s: s, wrap: func(n int, c net.Conn) io.ReadWriter {
		rate, ramp := pace(n)
		return paced{Conn: c, rate: rate, ramp: ramp, once: new(sync.Once)}
	}}
	first, _ := x.open(t.Context())
	start := time.Now()
	a, err := ReceiveFrom(t.Context(), first, Receiving{Dir: dst, K: 8, Spread: spread, Open: func(ctx context.Context) (Session, error) {
		wait(openTook)
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return x.open(ctx)
	}})
	took := time.Since(start)
	x.wg.Wait()
	if err != nil || !a.OK {
		t.Fatalf("receive %+v, %v", a, err)
	}
	if digest(t, src) != digest(t, dst+"/data") {
		t.Fatal("differs from the source")
	}
	t.Logf("%d chunks in %v, %.2f MB/s; sessions sent %v", n, took, float64(n*maxData)/1e6/took.Seconds(), x.sent)
	return spreadResult{x, took}
}

// even is every session at the lossy path's rate, no ramp.
func even(int) (int, time.Duration) { return lossyRate, 0 }

// A share under one piece (64 MiB) spreads over all its sessions where each
// connection's own losses bound it: 20 MB over 8 connections of 0.13 MB/s
// moves at 0.8 MB/s or more, every chunk sent once. Without Spread it has
// one session, whatever K is: 0.13.
func TestSpreadReceiveMovesAtTheSumOfItsSessions(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		const n = 77 // 20 MB
		r := spreadOver(t, n, true, even)
		if mbs := float64(n*maxData) / 1e6 / r.took.Seconds(); mbs < 0.8 {
			t.Errorf("%.2f MB/s over 8 sessions of 0.13, want 0.8 or more", mbs)
		}
		if got := r.x.total(); got != n*maxData+5 {
			t.Errorf("%d bytes sent, want each once: %d", got, n*maxData+5)
		}
		alone := spreadOver(t, 16, false, even)
		if alone.x.sent[0] != 16*maxData { // the tree's other file, of 5 bytes, is a piece of its own
			t.Errorf("without Spread: sessions sent %v, want the file, one piece, on the first", alone.x.sent)
		}
	})
}

// A session whose connection crawls does not hold the end up: the idle
// sessions take its rest once it is overdue (spec Stripe.tla Close). Alone
// it would need 10 chunks x 20 s.
func TestSpreadReceiveClosesAnOverdueSession(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		r := spreadOver(t, 77, true, func(n int) (int, time.Duration) {
			if n == 3 {
				return lossyRate / 10, 0
			}
			return lossyRate, 0
		})
		if r.took > 45*time.Second {
			t.Errorf("took %v with one crawling session, want 45 s at most", r.took)
		}
	})
}

// A session that is only starting is not closed. The first session is done
// while the others, 2 s after they opened, have 3 chunks of 20 in (their
// connections' start is round trips): each sends its whole set, every chunk
// once. Its start read as its pace, one was cut there and a transfer
// without loss took 1.4 times as long.
func TestSpreadReceiveKeepsAStartingSession(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		const n = 160
		r := spreadOver(t, n, true, func(n int) (int, time.Duration) {
			if n == 1 {
				return 2_400_000, 0
			}
			return 3_000_000, openTook - 100*time.Millisecond
		})
		if got := r.x.total(); got != n*maxData+5 {
			t.Errorf("%d bytes sent, want each once: %d (a starting session was cut)", got, n*maxData+5)
		}
		if len(r.x.sent) != 8 {
			t.Errorf("sessions sent %v, want 8 sessions, none cut and replaced", r.x.sent)
		}
	})
}

// spreadRun: single chunks up to 1 GiB, and at most spreadRuns+1 pieces of
// at most stripeRun past it, so a want stays small.
func TestSpreadRun(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ n, want int64 }{{0, 1}, {1, 1}, {4096, 1}, {8192, 2}, {40960, 10}, {1 << 30, stripeRun}} {
		if got := spreadRun(c.n); got != c.want {
			t.Errorf("spreadRun(%d) = %d, want %d", c.n, got, c.want)
		}
	}
}
