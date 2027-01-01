// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anonshare

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

type closeCounted struct {
	net.Conn
	n      int32
	closed *atomic.Int32
}

func (c closeCounted) Close() error { c.closed.Add(1); return nil }

// TestHedgedDial: an open's or a claim's connection that is stuck gets
// another beside it; the first one up is used, every other is ended or
// closed, and a dial that fails alone fails at once. A carrier's dial is
// left as it is.
func TestHedgedDial(t *testing.T) {
	t.Parallel()
	refused := errors.New("refused")
	const stuck = time.Hour // until its context ends
	for _, c := range []struct {
		name    string
		carrier bool
		after   []time.Duration // when each dial is up
		fail    []error
		late    bool // a dial comes up although its context ended
		want    int32
		err     error
		took    time.Duration
		dials   int32
		closed  int32
	}{
		{name: "up at once", after: []time.Duration{0}, want: 1, dials: 1},
		{name: "slow, not stuck", after: []time.Duration{1900 * time.Millisecond}, want: 1, took: 1900 * time.Millisecond, dials: 1},
		{name: "the first is stuck", after: []time.Duration{stuck, 100 * time.Millisecond}, want: 2, took: hedgeAfter + 100*time.Millisecond, dials: 2},
		{name: "two are stuck", after: []time.Duration{stuck, stuck, 0}, want: 3, took: 2 * hedgeAfter, dials: 3},
		{name: "a far relay's first still wins", after: []time.Duration{3 * time.Second, 3 * time.Second}, want: 1, took: 3 * time.Second, dials: 2},
		{name: "the loser came up too", after: []time.Duration{3 * time.Second, 3 * time.Second}, late: true, want: 1, took: 3 * time.Second, dials: 2, closed: 1},
		{name: "refused", after: []time.Duration{0}, fail: []error{refused}, err: refused, dials: 1},
		{name: "the second is refused, the first comes", after: []time.Duration{3 * time.Second, 0}, fail: []error{nil, refused}, want: 1, took: 3 * time.Second, dials: 2},
		{name: "a carrier's", carrier: true, after: []time.Duration{5 * time.Second}, want: 1, took: 5 * time.Second, dials: 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				var dials, closed atomic.Int32
				dial := hedged(func(ctx context.Context, _, _ string) (net.Conn, error) {
					n := dials.Add(1)
					i := int(n) - 1
					if c.late {
						ctx = context.WithoutCancel(ctx)
					}
					w := time.NewTimer(c.after[i])
					defer w.Stop()
					select {
					case <-ctx.Done():
						return nil, ctx.Err()
					case <-w.C:
					}
					if i < len(c.fail) && c.fail[i] != nil {
						return nil, c.fail[i]
					}
					return closeCounted{n: n, closed: &closed}, nil
				})
				ctx := t.Context()
				if !c.carrier {
					ctx = context.WithValue(ctx, oneShotKey{}, true)
				}
				start := time.Now()
				conn, err := dial(ctx, "tcp", "r1.sim:443")
				took := time.Since(start)
				<-time.After(3 * time.Second) // a late loser is up, and closed
				synctest.Wait()
				if !errors.Is(err, c.err) || took != c.took || dials.Load() != c.dials || closed.Load() != c.closed {
					t.Fatalf("err %v after %v, %d dials, %d closed; want %v after %v, %d dials, %d closed", err, took, dials.Load(), closed.Load(), c.err, c.took, c.dials, c.closed)
				}
				if err == nil && conn.(closeCounted).n != c.want {
					t.Errorf("connection %d is used, want %d", conn.(closeCounted).n, c.want)
				}
			})
		})
	}
}
