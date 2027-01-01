// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package connect

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/link"
	"github.com/nfltr/link/peerlink"
	"github.com/nfltr/nfltr/relaycore/core/nf1anon"
)

// memLink is a link connection over an in-memory pipe: the dialing end's
// mux and the sessions the other end is opened.
func memLink(t *testing.T, cfg link.Config) (*link.Mux, <-chan *link.Session, func()) {
	t.Helper()
	x, y := net.Pipe()
	acc := make(chan *link.Session, 1)
	go func() {
		lcfg := cfg
		lcfg.Auth = link.NoAuth
		c, _, err := link.Server(context.Background(), y, lcfg)
		if err != nil {
			_ = y.Close()
			return
		}
		_ = link.NewMux(c).Serve(func(_ []byte, s *link.Session) { acc <- s })
	}()
	c, err := link.Client(context.Background(), x, cfg)
	if err != nil {
		t.Fatal(err)
	}
	m := link.NewMux(c)
	go func() { _ = m.Serve(nil) }()
	return m, acc, func() { _ = x.Close(); _ = y.Close() }
}

// TestBudgetedLegPassesAResetToAStuckReader: a client that never reads
// learns of the agent's reset through the relay's joint when the onward
// leg is budgeted (an anonymous address's), as it does on an unbudgeted
// one: the agent writes more than the client's window and resets; the
// client's session fails at once, and it still reads every byte, then the
// reset. Without Unwrap the joint took the budgeted leg for a plain conn
// and passed the reset only after its copy of the remaining bytes, which
// waited for the client's window for ever (link peerlink.Join's Unwrap
// rule, its TestRelayedResetReachesAStuckReader).
func TestBudgetedLegPassesAResetToAStuckReader(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		rm, aAcc, stopA := memLink(t, link.Config{})                                                  // relay -> agent
		cm, rAcc, stopC := memLink(t, link.Config{Window: link.MinWindow, WindowMax: link.MinWindow}) // client -> relay
		defer stopC()
		defer stopA()
		c, err := cm.Open(context.Background(), []byte("c"))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.Write(nil); err != nil {
			t.Fatal(err)
		}
		rc := <-rAcc
		ra, err := rm.Open(context.Background(), []byte("a"))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ra.Write(nil); err != nil {
			t.Fatal(err)
		}
		a := <-aAcc
		if err := a.Accept(); err != nil {
			t.Fatal(err)
		}
		if err := ra.Answered(context.Background()); err != nil {
			t.Fatal(err)
		}
		leg := nf1anon.New(nf1anon.Settings{Enabled: true, LegBytes: 1 << 30, LegTime: time.Hour, BucketBytes: 1 << 30}, nil).Leg("nf1:00", nil)
		joined := make(chan struct{})
		go func() { _ = peerlink.Join(rc, budgeted(rc, ra, leg)); close(joined) }()
		defer func() { _ = a.Close(); _ = c.Close(); <-joined }()
		if err := c.Answered(context.Background()); err != nil {
			t.Fatal(err)
		}
		// The joint answers the client before it starts its two directions:
		// a reset that reached it in between would go on only after the
		// bytes (a reset before a join began is not this test's).
		synctest.Wait()
		data := bytes.Repeat([]byte("stuck"), (link.MinWindow+link.MinWindow/2)/5)
		go func() {
			_, _ = a.Write(data)
			_ = a.Reset()
		}()
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		select {
		case <-c.Done():
		case <-ctx.Done():
			t.Fatal("the client, which never reads, never learned of the reset (its session still runs)")
		}
		if !errors.Is(c.Err(), link.ErrReset) {
			t.Fatalf("the client's Err %v: want the reset", c.Err())
		}
		got, err := io.ReadAll(c)
		if !bytes.Equal(got, data) || !errors.Is(err, link.ErrReset) {
			t.Fatalf("the client read %d of %d bytes, then %v: want every byte, then the reset", len(got), len(data), err)
		}
	})
}
