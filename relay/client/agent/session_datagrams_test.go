// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"errors"
	"testing"
	"testing/synctest"

	"github.com/nfltr/nfltr/relay/client/dgram"
)

// A client sends a datagram only once the agent at the far end of its direct
// stream proved itself (spec/proverif/cap_address.pv 21); the agent attached
// the stream on the client's token, so it sends from then on.
func TestSessionDatagramsOnlyToAProvedAgent(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		settleAtEnd(t)
		u := newDGUnit(t)
		client, agent := datagramsOf(u.sd, true), datagramsOf(u.sd, false)
		if err := client.Send([]byte("x")); !errors.Is(err, dgram.ErrNotDirect) || client.Now() {
			t.Errorf("before the agent's token: %v, Now %v; want dgram.ErrNotDirect", err, client.Now())
		}
		if !agent.Now() {
			t.Error("the agent's do not go on the stream it attached")
		}
		u.sd.bound(u.c.Current())
		if !client.Now() {
			t.Error("the client's do not go after the agent's token")
		}
	})
}

// A datagram's bytes count where the stream's do (DirectStats).
func TestSessionDatagramsCount(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		settleAtEnd(t)
		u := newDGUnit(t)
		var n pathBytes
		s := pathStream{Conn: u.streams[0], sent: &n.sent, recv: &n.recv}
		if err := s.SendDatagram(make([]byte, 100)); err != nil || n.sent.Load() != 100 {
			t.Errorf("sent 100 bytes: %v, counted %d", err, n.sent.Load())
		}
	})
}

// While the stream waits, its datagrams get no more than it does; with nothing
// of it waiting they have the path.
func TestTurns(t *testing.T) {
	t.Parallel()
	tu := new(turns)
	s := pathStream{turns: tu}
	flood := func() (bytes int) {
		for bytes < 1<<20 && s.datagramTurn(1000) {
			bytes += 1000
		}
		return bytes
	}
	if got := flood(); got < 1<<20 {
		t.Errorf("with no stream bytes waiting: %d", got)
	}
	var stream, datagrams int
	n, err := tu.write(make([]byte, 100<<10), func(p []byte) (int, error) {
		stream += len(p)
		datagrams += flood()
		return len(p), nil
	})
	if n != 100<<10 || stream != n || err != nil {
		t.Errorf("the write: %d, %d, %v", n, stream, err)
	}
	if datagrams > stream+turnBytes || datagrams < stream/2 {
		t.Errorf("%d bytes of datagrams beside %d of the stream", datagrams, stream)
	}
}
