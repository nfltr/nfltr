// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package nfnet

import (
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relay/client/agent"
	"github.com/nfltr/nfltr/relay/proto/wire/agentservices"
)

// closingAgent's Close blocks until release: an agent still stopping.
type closingAgent struct {
	agent.Agent
	in, release chan struct{}
}

func (a closingAgent) Close() { close(a.in); <-a.release }

// TestCloseWaitsForTheFirstClose (nfltr-send --once): a
// second Close returns only once the first one finished. It returned at
// once, so a program whose deferred Close ran while another goroutine's
// Close was still resetting sessions and stopping the agent exited before
// its peers heard of the end, and a receiver waited out its 30 s close
// bound for an acknowledgement from a process that was gone.
func TestCloseWaitsForTheFirstClose(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		q := agent.NewSessionQueue(1)
		table, err := agent.NewServiceTable([]agent.Service{{Name: "s", Kind: agentservices.TCP, Queue: q}})
		if err != nil {
			t.Fatal(err)
		}
		a := closingAgent{in: make(chan struct{}), release: make(chan struct{})}
		ended := make(chan struct{})
		close(ended)
		l := &Listener{a: a, q: q, table: table, cancel: func() {}, conns: map[*Conn]struct{}{}, ended: ended}
		first, second := make(chan struct{}), make(chan struct{})
		go func() { _ = l.Close(); close(first) }()
		<-a.in
		go func() { _ = l.Close(); close(second) }()
		synctest.Wait() // the second Close returned, or is blocked for good
		select {
		case <-second:
			t.Fatal("a second Close returned while the first was still stopping the agent")
		default:
		}
		close(a.release)
		<-first
		<-second
	})
}

// draining is a session whose Conn's Close takes a while to end what the
// Conn owns (an nf1 session's data connection drains, muxDrain).
type draining struct{ session }

func (draining) Close() error { return nil }
func (draining) Reset() error { return nil }

// TestResetWaitsForACloseUnderWay: a Reset while Close still drains returns
// once that ended, and what the Conn owns ends once. The wait is one a
// synctest bubble's clock runs past: a share whose silent session was
// closing (its bound passed) as the receive reset it stopped the clock its
// own drain waited on, and the simulation hung.
func TestResetWaitsForACloseUnderWay(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		ends := 0
		c := &Conn{s: draining{}, closers: []func(bool){func(bool) {
			ends++
			<-time.After(muxDrain)
		}}}
		start := time.Now()
		go func() { _ = c.Close() }()
		synctest.Wait() // Close is in its drain
		_ = c.Reset()
		if d := time.Since(start); d != muxDrain || ends != 1 {
			t.Fatalf("Reset returned after %v and %d ends, want at the drain's end (%v) and 1", d, ends, muxDrain)
		}
	})
}
