// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"log/slog"
	"strconv"
	"testing"

	"github.com/nfltr/nfltr/relay/client/internal/bytequeue"
	"github.com/nfltr/nfltr/relay/proto/pb"
)

// TestRelayCannotLeaveAbortedSessionsInTheTunnel: the relay's abort of a
// session (TCPData close+abort: "the client's connection was cut") marks
// the session's queue lost, for the writer of a raw session's target to
// reset it. A session the agent serves in process (organisation TLS, a
// capability address, an HTTP session, an E2EE share: a sessionConn) has
// no such writer, so nothing ever takes the mark away: the tunnel keeps
// the queue, and every byte the relay had sent the session that its
// handler did not read, until the stream ends. The relay decides how many
// sessions it opens and aborts on one stream and when the stream ends.
func TestRelayCannotLeaveAbortedSessionsInTheTunnel(t *testing.T) {
	t.Parallel()
	const (
		sessions = 1000
		unread   = 64 << 10 // what the relay sent each session before its abort (the agent's window is tcpDataWindow, 16 MiB)
	)
	st := &fakeRelayStream{in: make(chan *pb.TCPData), stop: make(chan struct{}), closed: map[string]bool{}}
	tun := &tcpTunnel{
		stream:   st,
		logger:   slog.New(slog.DiscardHandler),
		sendCh:   make(chan *pb.TCPData, tcpSendQueueFrames),
		stop:     make(chan struct{}),
		sendDone: make(chan struct{}),
		sessions: make(map[string]*bytequeue.Queue),
		aborts:   make(map[string]func(reset bool)),
		peerHalf: make(map[*bytequeue.Queue]bool),
		lost:     make(map[*bytequeue.Queue]bool),
		halfSent: make(map[*bytequeue.Queue]*halfEnd),
		growth:   &tcpStreamGrowth{},
	}
	go tun.runSender()
	defer close(tun.stop)

	for i := range sessions {
		id := "s" + strconv.Itoa(i)
		q := tun.openSession(id)           // the relay's open frame
		conn := newSessionConn(tun, id, q) // what serves it in process
		q.Push(make([]byte, unread))       // the relay's data frames:
		q.Push(make([]byte, unread))       // one the handler reads, one it does not
		tun.closeFrame(id, q, false, true) // the relay's close+abort
		_, _ = conn.Read(make([]byte, 1))  // the handler reads on, sees the session is over
		_ = conn.Close()                   // and ends it
	}
	tun.mu.Lock()
	live := len(tun.sessions)
	var kept []*bytequeue.Queue
	for q := range tun.lost {
		kept = append(kept, q)
	}
	tun.mu.Unlock()
	var bytes int
	for _, q := range kept {
		for range 4 { // bounded: at most the two frames pushed
			bufs, ok, ended := q.TryPopBatch(nil, 1<<30)
			for _, b := range bufs {
				bytes += len(b)
			}
			if !ok || ended {
				break
			}
		}
	}
	if len(kept) != 0 {
		t.Errorf("the relay opened and aborted %d sessions, each then ended by its handler (%d still listed open): the tunnel still holds %d of their queues with %d KiB the relay sent and nobody will read, until the stream ends; want none", sessions, live, len(kept), bytes>>10)
	}
}
