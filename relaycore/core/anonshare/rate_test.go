// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anonshare

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// rateRelay is a relay in a synctest bubble that carries rate bytes a
// second for its shares, and n shares bound on it.
func rateRelay(t *testing.T, rate int64, n int) (*Rendezvous, []BoundShare, []*RelayEnd) {
	t.Helper()
	lim := testLimits
	lim.Rate, lim.Sessions, lim.Channels, lim.Cap, lim.DayBytes = rate, 999, 999, 1<<40, 1<<40
	r := NewRendezvous(lim, nil)
	r.NF1Hosts = []string{bindHost}
	var shares []BoundShare
	var ends []*RelayEnd
	for range n {
		s, _ := paired(t, r)
		rid, proof := minted(t, bindHost)
		if err := s.Send(context.Background(), bindFrame(t, rid, proof)); err != nil {
			t.Fatal(err)
		}
		bs, ok := r.Bound(rid)
		if !ok {
			t.Fatal("not bound")
		}
		shares, ends = append(shares, bs), append(ends, s)
	}
	return r, shares, ends
}

// load is a share's legs in TestShareRate: how many streams move bytes as
// fast as they may, from and to when (seconds).
type load struct{ streams, from, to int }

// movedBy is what each share of loads moved at rate, each stream as a
// relayed leg does it: Take, the wait, then the bytes.
func movedBy(t *testing.T, rate int64, loads []load) []int64 {
	const chunk = 64 << 10
	moved := make([]atomic.Int64, len(loads))
	synctest.Test(t, func(t *testing.T) {
		_, shares, _ := rateRelay(t, rate, len(loads))
		start := time.Now()
		var wg sync.WaitGroup
		for i, l := range loads {
			for range l.streams {
				wg.Go(func() {
					time.Sleep(time.Duration(l.from) * time.Second)
					for {
						wait, err := shares[i].Take(chunk)
						if err != nil {
							t.Error(err)
							return
						}
						time.Sleep(wait)
						if time.Since(start) >= time.Duration(l.to)*time.Second {
							return
						}
						moved[i].Add(chunk)
						time.Sleep(time.Millisecond) // the chunk's write: 64 MB/s a stream, over any part
					}
				})
			}
		}
		wg.Wait()
	})
	got := make([]int64, len(loads))
	for i := range moved {
		got[i] = moved[i].Load()
	}
	return got
}

// between fails unless got is lo to hi percent of want.
func between(t *testing.T, what string, got, want, lo, hi int64) {
	t.Helper()
	if got*100 < want*lo || got*100 > want*hi {
		t.Errorf("%s moved %d bytes, want %d to %d%% of %d", what, got, lo, hi, want)
	}
}

// TestShareRate: with Limits.Rate a share alone carries that, however many
// streams it opens; of many, each carries an equal part, a greedy one with
// more streams too, and all together never more than the rate; one left
// when the others stop gets the whole rate.
func TestShareRate(t *testing.T) {
	t.Parallel()
	const rate, secs = 20_000_000, 20
	many := func(n int, l load) []load {
		all := make([]load, n)
		for i := range all {
			all[i] = l
		}
		return all
	}
	t.Run("alone", func(t *testing.T) {
		t.Parallel()
		between(t, "a share alone", movedBy(t, rate, []load{{8, 0, secs}})[0], rate*secs, 90, 101)
	})
	t.Run("200, one greedy", func(t *testing.T) {
		t.Parallel()
		loads := many(200, load{1, 0, secs})
		loads[0].streams = 16
		moved := movedBy(t, rate, loads)
		var all int64
		for _, n := range moved {
			all += n
		}
		between(t, "all shares", all, rate*secs, 80, 101)
		between(t, "the greedy share", moved[0], rate*secs/200, 70, 120)
		between(t, "another share", moved[1], rate*secs/200, 70, 120)
	})
	t.Run("the rest stop", func(t *testing.T) {
		t.Parallel()
		loads := append(many(100, load{1, 0, secs}), load{1, secs + 3, 2*secs + 3})
		between(t, "the share left alone", movedBy(t, rate, loads)[100], rate*secs, 90, 101)
	})
	t.Run("no rate", func(t *testing.T) {
		t.Parallel()
		if got := movedBy(t, 0, []load{{1, 0, 1}})[0]; got < 60_000_000 {
			t.Errorf("a share with no rate set moved %d bytes in a second at 64 MB/s", got)
		}
	})
}

// TestShareRateHoldsWords: a share's WORD frames count at its part too (a
// client that moves its bytes as control frames gains nothing), its CLOSE
// never waits, and one held ends with its context.
func TestShareRateHoldsWords(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		r, _, ends := rateRelay(t, MaxFrame, 1) // a full WORD a second
		s := ends[0]
		peer := r.bind(s.b, 1)
		start := time.Now()
		for range 5 {
			if err := s.Send(context.Background(), rec()); err != nil {
				t.Fatal(err)
			}
			if _, err := peer.Recv(context.Background()); err != nil {
				t.Fatal(err)
			}
		}
		if d := time.Since(start); d < 4*time.Second || d > 6*time.Second {
			t.Errorf("5 WORDs of a second each went in %v", d)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer cancel()
		if err := s.Send(ctx, rec()); err != context.DeadlineExceeded {
			t.Errorf("a held WORD past its context: %v", err)
		}
		at := time.Now()
		if err := s.Send(context.Background(), Frame{FrameClose, []byte(ReasonDone)}); err != nil || time.Since(at) != 0 {
			t.Errorf("CLOSE took %v: %v", time.Since(at), err)
		}
	})
}
