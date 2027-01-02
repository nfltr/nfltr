// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/nfltr/nfltr/send/share"
)

// A transfer names a network that stopped answering (send/share Pulse):
// when no session of it, on any path, read a byte or had one taken for
// share.StallAfter, a line says so with what to check; the transfer goes
// on as before (its sessions end by their own bounds and are opened
// again), and the next progress says it is back.

// stallAfter is share.StallAfter in words.
var stallAfter = fmt.Sprintf("%d s", int(share.StallAfter/time.Second))

// netLines is a Pulse that prints the stall and the resume to w; who
// names the other side ("the sender", "the receiver").
func netLines(w io.Writer, who string) *share.Pulse {
	return share.NewPulse(func(s share.Stall) { // no relay to hear here: a stall is not told apart
		if s != share.Moving && who == theInbox { // its machine may wait for the place it saves to
			fmt.Fprintf(w, "nothing was acknowledged for %s: the connection is gone, or the inbox's machine is waiting for its own storage; check this machine's network. The transfer goes on by itself, and says so if the inbox cannot save the files (Ctrl-C stops it)\n", stallAfter)
			return
		}
		if s != share.Moving {
			fmt.Fprintf(w, "no connection: nothing was acknowledged for %s; check this machine's network, then %s's: the transfer resumes by itself once packets pass again (Ctrl-C stops it)\n", stallAfter, who)
			return
		}
		fmt.Fprintln(w, back[who == theInbox])
	})
}

// theInbox is who takes a send into an inbox.
const theInbox = "the inbox"

// back says that bytes move again, to a sender into an inbox too, whose
// connection may have been there all the time.
var back = map[bool]string{false: "the connection is back; the transfer goes on", true: "the inbox answers again; the transfer goes on"}

// deadNetwork words a receive that gave up (err) while its network was
// stalled.
func deadNetwork(err error) error {
	return fmt.Errorf("no connection: nothing was acknowledged from the stall until the last try (%w); check this machine's network, then the sender's", err)
}

// serving runs a sender's Pulse while it serves at least one session.
type serving struct {
	mu sync.Mutex
	n  int
	p  *share.Pulse
}

func (s *serving) enter() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.n++; s.n == 1 {
		s.p.Start()
	}
}

func (s *serving) leave() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.n--; s.n == 0 {
		s.p.Stop()
	}
}
