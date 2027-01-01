// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package connect

import (
	"bytes"
	"context"
	"io"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/link"
	"github.com/nfltr/link/peerlink"
)

// heldLeg is a client and an agent joined at the relay through a leg whose
// every chunk waits hold: their ends, the leg's budget and the join's end.
func heldLeg(t *testing.T, hold time.Duration) (c, a *link.Session, b *budget, joined chan struct{}) {
	t.Helper()
	rm, aAcc, stopA := memLink(t, link.Config{})
	cm, rAcc, stopC := memLink(t, link.Config{})
	t.Cleanup(stopA)
	t.Cleanup(stopC)
	open := func(m *link.Mux, acc <-chan *link.Session) (near, far *link.Session) {
		near, err := m.Open(context.Background(), []byte("s"))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := near.Write(nil); err != nil {
			t.Fatal(err)
		}
		return near, <-acc
	}
	c, rc := open(cm, rAcc)
	ra, a := open(rm, aAcc)
	if err := a.Accept(); err != nil {
		t.Fatal(err)
	}
	if err := ra.Answered(context.Background()); err != nil {
		t.Fatal(err)
	}
	b = &budget{in: rc, out: ra, count: func(n int) (int, time.Duration) { return n, hold }, end: func() {}, cutErr: errAccountRequired}
	b.over, b.stop = context.WithCancel(context.Background())
	joined = make(chan struct{})
	go func() { _ = peerlink.Join(rc, b.wrap()); close(joined) }()
	if err := c.Answered(context.Background()); err != nil {
		t.Fatal(err)
	}
	return c, a, b, joined
}

// TestHeldLegCarriesEveryByte: a leg slowed by the shares' rate carries
// all its bytes, in order, then the end, no faster than its waits.
func TestHeldLegCarriesEveryByte(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		const hold = 100 * time.Millisecond
		c, a, _, joined := heldLeg(t, hold)
		data := bytes.Repeat([]byte("0123456789abcdef"), 1<<16) // 1 MiB: 16 chunks at least
		start := time.Now()
		go func() { _, _ = a.Write(data); _ = a.Close() }()
		got, err := io.ReadAll(c)
		if err != nil || !bytes.Equal(got, data) {
			t.Fatalf("read %d of %d bytes: %v", len(got), len(data), err)
		}
		if d := time.Since(start); d < 16*hold {
			t.Errorf("16 chunks held %v each came in %v", hold, d)
		}
		_ = c.Close()
		<-joined
	})
}

// TestHeldLegIsCutAtOnce: a leg cut while it waits (its share ended) ends
// at once, not after the wait.
func TestHeldLegIsCutAtOnce(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		c, a, b, joined := heldLeg(t, time.Hour)
		go func() { _, _ = a.Write(make([]byte, 1<<16)) }()
		synctest.Wait() // the leg read a chunk and waits
		start := time.Now()
		b.cut()
		if _, err := io.ReadAll(c); err == nil {
			t.Error("a cut leg read a clean end")
		}
		_, _ = c.Close(), a.Close()
		<-joined
		if d := time.Since(start); d > time.Minute {
			t.Errorf("the cut leg ended after %v", d)
		}
	})
}
