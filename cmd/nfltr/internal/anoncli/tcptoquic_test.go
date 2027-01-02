// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package anoncli

import (
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// legStub is an accepted session on a leg of its own; what it is asked to
// write it takes.
type legStub struct {
	net.Conn
	tcp  atomic.Bool
	left atomic.Int32
}

func (c *legStub) OnTCPLeg() bool              { return c.tcp.Load() }
func (c *legStub) LeaveLeg() error             { c.left.Add(1); return nil }
func (c *legStub) Write(b []byte) (int, error) { return len(b), nil }
func (c *legStub) Read(b []byte) (int, error)  { return 1, nil }

// TestSenderMovesOneSessionThenTheOthers: a sender ends a session on TCP at
// a write, before a byte of it goes; the others only once a new session over
// QUIC carried data both ways, and one on QUIC never.
func TestSenderMovesOneSessionThenTheOthers(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		var m legMoves
		stubs := make([]*legStub, 5)
		cs := make([]net.Conn, len(stubs))
		for i := range stubs {
			stubs[i] = &legStub{}
			cs[i] = m.movable(stubs[i])
			stubs[i].tcp.Store(i < 4)
		}
		b := make([]byte, 3*movePiece)
		ask := func(is ...int) { // the receiver's want, once it has this side's manifest
			for _, i := range is {
				_, _ = cs[i].Read(b)
			}
		}
		write := func(i int, moves bool) {
			t.Helper()
			n, err := cs[i].Write(b)
			if moved := errors.Is(err, errLeftLeg); moved != moves || moved != (n == 0) || moved != (stubs[i].left.Load() == 1) {
				t.Errorf("write on session %d: %d, %v, left %d times; want it moved: %v", i, n, err, stubs[i].left.Load(), moves)
			}
		}
		ask(0) // the transfer's id: nothing was sent yet
		write(0, false)
		write(0, false) // the receive's first session: ended now, it would end the receive
		for i := range 4 {
			_, _ = cs[i].Write(nil)
		}
		ask(0, 1, 2, 3)
		write(0, true)
		write(1, false)
		ask(1, 4) // on TCP, and the new session's id: neither says that the new leg carries
		write(1, false)
		write(4, false)
		ask(4)
		write(1, true)
		write(2, true)
		write(4, false)
		time.Sleep(moveWait) // the word is old: one goes first again
		write(3, true)
	})
}

// TestPauseIsNoFailedMove: a pause ends the session that was to show that
// QUIC carries: the next move is a first one again, at once, and however many
// pauses there are, none counts as a leg that carries nothing.
func TestPauseIsNoFailedMove(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		var m legMoves
		for i := range 3 * movesLost {
			if !m.begin() {
				t.Fatalf("no move after %d pauses", i)
			}
			if m.begin() {
				t.Fatal("a second session moved before the first one's place was taken")
			}
			time.Sleep(time.Second)
			m.forget()
		}
	})
}

// TestSenderStopsMovesThatCarryNothing: a new leg whose sessions say nothing
// costs the share one session each 15 s, and movesLost of them.
func TestSenderStopsMovesThatCarryNothing(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		var m legMoves
		moved := 0
		for range 600 {
			if m.begin() {
				moved++
			}
			time.Sleep(time.Second)
		}
		if moved != movesLost {
			t.Errorf("%d sessions moved in 10 minutes to a leg that carries nothing, want %d", moved, movesLost)
		}
	})
}
