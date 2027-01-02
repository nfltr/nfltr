// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package rpcclient

import (
	"sync"

	"github.com/nfltr/nfltr/relay/proto/pb"
	"google.golang.org/protobuf/proto"
)

// What callers may make an agent hold by calling it. Every served call is
// admitted by servedCalls.open, and its request frames charged there from the
// receive loop until the handler reads them or returns. A call or frame over
// a limit is refused with ResourceExhausted; nothing waits.
const (
	// maxServedCallsOfSource and maxServedCalls are the calls served at once
	// for one calling agent and for all: the relay's own agent serves every
	// agent of a relay, with calls that end at once.
	maxServedCallsOfSource = 1024
	maxServedCalls         = 4096
	// maxServedBytesOfSource and maxServedBytes are the request frames those
	// calls have not read yet: one call's whole window of the largest
	// messages a relay sends always fits.
	maxServedBytesOfSource = (RequestWindow + 1) * maxRequestFrame
	maxServedBytes         = 2 * maxServedBytesOfSource
	maxRequestFrame        = 8 << 20
)

// callLoad is what one source, or all of them, holds.
type callLoad struct {
	calls int
	bytes int64
}

// servedCalls counts the calls an agent serves (the zero value: none).
type servedCalls struct {
	mu       sync.Mutex
	all      callLoad
	bySource map[string]*callLoad
}

// servedCall is one admitted call's charge, until end.
type servedCall struct {
	of     *servedCalls
	source string
	bytes  int64 // unread; of.mu
	ended  bool  // of.mu
}

// open admits a call of source, or returns nil.
func (s *servedCalls) open(source string) *servedCall {
	s.mu.Lock()
	defer s.mu.Unlock()
	src := s.bySource[source]
	if s.all.calls >= maxServedCalls || src != nil && src.calls >= maxServedCallsOfSource {
		return nil
	}
	if src == nil {
		if s.bySource == nil {
			s.bySource = make(map[string]*callLoad)
		}
		src = &callLoad{}
		s.bySource[source] = src
	}
	s.all.calls++
	src.calls++
	return &servedCall{of: s, source: source}
}

func frameBytes(f *pb.TunnelFrame) int64 { return int64(proto.Size(f)) }

// take charges an unread request frame to the call: false over a limit.
func (c *servedCall) take(f *pb.TunnelFrame) bool {
	n := frameBytes(f)
	c.of.mu.Lock()
	defer c.of.mu.Unlock()
	if c.ended {
		return true // charged to nobody: the call's buffer goes with it
	}
	src := c.of.bySource[c.source]
	if c.of.all.bytes+n > maxServedBytes || src.bytes+n > maxServedBytesOfSource {
		return false
	}
	c.add(src, n)
	return true
}

// read gives back a frame's charge: the handler has it.
func (c *servedCall) read(f *pb.TunnelFrame) {
	n := frameBytes(f)
	c.of.mu.Lock()
	defer c.of.mu.Unlock()
	if !c.ended {
		c.add(c.of.bySource[c.source], -n)
	}
}

func (c *servedCall) add(src *callLoad, n int64) {
	c.bytes += n
	src.bytes += n
	c.of.all.bytes += n
}

// end gives back all the call holds, once.
func (c *servedCall) end() {
	c.of.mu.Lock()
	defer c.of.mu.Unlock()
	if c.ended {
		return
	}
	src := c.of.bySource[c.source]
	c.add(src, -c.bytes)
	c.ended = true
	c.of.all.calls--
	if src.calls--; src.calls == 0 {
		delete(c.of.bySource, c.source)
	}
}
