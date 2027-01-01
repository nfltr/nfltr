// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package session

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/nfltr/nfltr/relay/client/handoff"
	"github.com/nfltr/nfltr/relay/proto/pb"
	"google.golang.org/protobuf/proto"
)

var (
	// errAnswersUnread ends the stream of an agent that left answersMax
	// (or answersBytes) of the relay's answers to its calls unread.
	errAnswersUnread = errors.New("the agent reads none of the relay's answers to its calls")
	// errAgentReadsNothing ends the stream of an agent that took nothing of
	// one frame for the heartbeat threshold.
	errAgentReadsNothing = errors.New("the agent took nothing of a frame for the heartbeat threshold")
)

// openCalls is what one stream's agent-to-agent calls hold: how many are
// open (openCallsMax) and the bytes of their request frames the relay has
// not sent on (callsBytes). The stream's receive loop is the only one that
// opens and holds; each call's route gives back.
type openCalls struct {
	mu    sync.Mutex
	open  int
	bytes int
	freed chan struct{} // some bytes were given back (made on the first wait)
}

// begin counts one more call, or refuses it over openCallsMax.
func (c *openCalls) begin() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.open >= openCallsMax {
		return false
	}
	c.open++
	return true
}

// hold counts n bytes to s before they are handed to its route. Over
// callsBytes it waits for a route to send some, for stall at most
// (handoff.ErrStalled), as for a route that takes nothing; a frame larger
// than the bound passes alone. A call that ended holds nothing
// (handoff.ErrEnded).
func (c *openCalls) hold(s *a2aSession, n int, stall time.Duration) error {
	var timeout <-chan time.Time
	for {
		c.mu.Lock()
		switch {
		case s.over:
			c.mu.Unlock()
			return handoff.ErrEnded
		case c.bytes == 0 || c.bytes+n <= callsBytes:
			c.bytes += n
			s.held += n
			c.mu.Unlock()
			return nil
		}
		if c.freed == nil {
			c.freed = make(chan struct{}, 1)
		}
		freed := c.freed
		c.mu.Unlock()
		if timeout == nil {
			t := time.NewTimer(stall)
			defer t.Stop()
			timeout = t.C
		}
		select {
		case <-freed:
		case <-s.done:
			return handoff.ErrEnded
		case <-timeout:
			return handoff.ErrStalled
		}
	}
}

// release gives back n of s's bytes.
func (c *openCalls) release(s *a2aSession, n int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.releaseLocked(s, n)
}

func (c *openCalls) releaseLocked(s *a2aSession, n int) {
	n = min(n, s.held)
	s.held -= n
	c.bytes -= n
	if n > 0 && c.freed != nil {
		select {
		case c.freed <- struct{}{}:
		default:
		}
	}
}

// end gives back all s holds and its place.
func (c *openCalls) end(s *a2aSession) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if s.over {
		return
	}
	s.over = true
	c.open--
	c.releaseLocked(s, s.held)
}

// end is the route's end: a call no stream opened (a test's) holds nothing.
func (s *a2aSession) end() {
	if s.source != nil {
		s.source.calls.end(s)
	}
}

// sent gives back a request frame's n bytes once the route sent it.
func (s *a2aSession) sent(n int) {
	if s.source != nil {
		s.source.calls.release(s, n)
	}
}

// answers are the relay's own frames to one agent that no call waits to
// write: refusals and cancels. One caller at a time writes them (put's
// lead), so an agent that reads nothing keeps one goroutine and at most
// answersMax frames of answersBytes; past either the stream ends
// (stuck, asked with each frame the agent sends).
type answers struct {
	mu      sync.Mutex
	q       []*pb.TunnelFrame
	bytes   int
	writing bool
	over    bool
	freed   chan struct{} // some were written (made on the first wait)
}

// room waits, for stall at most, until half the answers' bound is free: the
// receive loop asks before it takes a call, so an agent that sends calls
// faster than it reads answers is slowed to its own reading, and the calls
// already open always find room (openCallsMax is the other half). One that
// reads none for stall loses its stream (errAnswersUnread).
func (a *answers) room(ctx context.Context, stall time.Duration) error {
	var timeout <-chan time.Time
	for {
		a.mu.Lock()
		if a.over {
			a.mu.Unlock()
			return errAnswersUnread
		}
		if len(a.q) < answersMax/2 && a.bytes < answersBytes/2 {
			a.mu.Unlock()
			return nil
		}
		if a.freed == nil {
			a.freed = make(chan struct{}, 1)
		}
		freed := a.freed
		a.mu.Unlock()
		if timeout == nil {
			t := time.NewTimer(stall)
			defer t.Stop()
			timeout = t.C
		}
		select {
		case <-freed:
		case <-ctx.Done():
			return nil // the session is ending: nothing more to protect
		case <-timeout:
			return errAnswersUnread
		}
	}
}

// put queues f; lead: nobody writes, the caller must (drain).
func (a *answers) put(f *pb.TunnelFrame) (lead bool) {
	n := proto.Size(f)
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.over {
		return false
	}
	if len(a.q) > 0 && (len(a.q) >= answersMax || a.bytes+n > answersBytes) {
		a.over, a.q, a.bytes = true, nil, 0
		return false
	}
	a.q = append(a.q, f)
	a.bytes += n
	lead = !a.writing
	a.writing = true
	return lead
}

// drain writes what is queued until nothing is, or a write fails (the
// stream ended: what is left goes with it).
func (a *answers) drain(send func(*pb.TunnelFrame) error) error {
	for {
		a.mu.Lock()
		if len(a.q) == 0 {
			a.q, a.writing = nil, false
			a.mu.Unlock()
			return nil
		}
		f := a.q[0]
		a.q[0] = nil
		a.q = a.q[1:]
		a.bytes -= proto.Size(f)
		if a.freed != nil && len(a.q) < answersMax/2 && a.bytes < answersBytes/2 {
			select {
			case a.freed <- struct{}{}:
			default:
			}
		}
		a.mu.Unlock()
		if err := send(f); err != nil {
			a.mu.Lock()
			a.q, a.bytes, a.writing = nil, 0, false
			a.mu.Unlock()
			return err
		}
	}
}

func (a *answers) unread() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.over
}

// stuck is why the stream of an agent that reads nothing ends, asked with
// each frame it sends (one that sends none misses its heartbeat): its
// answers are past their bound, or one frame has been in Send for limit,
// the time after which the agent's own client gives a silent relay up.
func (a *Stream[S, R]) stuck(limit time.Duration) error {
	if a.answers.unread() {
		return errAnswersUnread
	}
	if since := a.sendingSince.Load(); limit > 0 && since != 0 && time.Since(time.Unix(0, since)) > limit {
		return errAgentReadsNothing
	}
	return nil
}
