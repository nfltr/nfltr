// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package rpcclient

import (
	"runtime"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relay/proto/pb"
)

// A served call's credit lives from its stream to its end (end), with no
// context callback per call (context.AfterFunc cost
// allocations on every served call): a stream and its end allocate at
// most what the stream, its context and its credit need. And end forgets
// the credit: a Send waiting for it returns.
func TestServedCallCreditEndsWithTheCall(t *testing.T) {
	//serial: testing.AllocsPerRun refuses a parallel test
	a := NewAgent("agent-a", newMockStream(t.Context()))
	defer a.Close() //nolint:errcheck
	msg := &pb.TunnelFrame{TransactionId: "txn", Routing: &pb.RoutingInfo{AgentId: "agent-b"}}

	if allocs := testing.AllocsPerRun(100, func() { a.newServerStream(msg, nil).end() }); allocs > 8 {
		t.Fatalf("a served call's stream and end allocate %.0f times, want <= 8", allocs)
	}

	ss := a.admitCall(msg, nil)
	for range ResponseWindow {
		if !a.serveCredit.Acquire(ss.txnID, 1) {
			t.Fatal("Acquire within the window failed")
		}
	}
	done := make(chan bool)
	go func() { done <- a.serveCredit.Acquire(ss.txnID, 1) }()
	ss.end()
	if <-done {
		t.Fatal("a Send waiting for credit took some after the call ended")
	}
}

// Several goroutines may Send on one served call (a remote-exec handler's
// stdout and stderr). Two of them waiting for credit, one grant of two
// sends both: a grant reaches every waiting sender, not only the one
// link.Credit's wake token woke (spec/CallCreditSenders.tla
// NoStrandedWaiter: TestConcurrentServerStreamSend stalled
// at 427 of 500 frames with credit there).
func TestConcurrentSendersShareAGrant(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		a := NewAgent("agent-a", newMockStream(t.Context()))
		defer a.Close() //nolint:errcheck
		ss := a.admitCall(&pb.TunnelFrame{TransactionId: "txn", Routing: &pb.RoutingInfo{AgentId: "agent-b"}}, nil)
		defer ss.end()
		for range ResponseWindow {
			if !a.serveCredit.Acquire(ss.txnID, 1) {
				t.Fatal("Acquire within the window failed")
			}
		}
		done := make(chan error, 2)
		for range 2 {
			go func() { done <- ss.Send([]byte("x")) }()
		}
		waitSendersParked(t, 2)
		if err := a.serveCredit.Grant(ss.txnID, 2); err != nil { // handleWindow's
			t.Fatal(err)
		}
		bound := after(5 * time.Second) // only against a hang
		for i := range 2 {
			select {
			case err := <-done:
				if err != nil {
					t.Fatalf("Send %d: %v", i, err)
				}
			case <-bound:
				t.Fatalf("%d of 2 Sends returned; the other waits with the grant's credit there", i)
			}
		}
	})
}

// waitSendersParked waits until the caller's synctest bubble is idle and
// checks that n of its goroutines in serverStream.Send are blocked waiting
// for the call's credit (in link.Credit.acquire's select).
func waitSendersParked(t *testing.T, n int) {
	t.Helper()
	synctest.Wait()
	parked := 0
	for _, g := range bubbleStacks() {
		if strings.Contains(g, "(*serverStream).Send") && strings.Contains(g, "[select") &&
			strings.Contains(g, "(*Credit).acquire") {
			parked++
		}
	}
	if parked < n {
		t.Fatalf("%d of %d senders waiting for credit", parked, n)
	}
}

// bubbleStacks is the stacks of the goroutines of the caller's synctest
// bubble, so that a parallel test's goroutines are not counted.
func bubbleStacks() []string {
	buf := make([]byte, 1<<10)
	self, _, _ := strings.Cut(string(buf[:runtime.Stack(buf, false)]), "\n")
	i := strings.Index(self, "synctest bubble ")
	if i < 0 {
		panic("bubbleStacks outside a synctest bubble")
	}
	bubble := strings.TrimRight(self[i:], "]:") // "synctest bubble N"
	buf = make([]byte, 4<<20)
	var in []string
	for _, g := range strings.Split(string(buf[:runtime.Stack(buf, true)]), "\n\n") {
		header, _, _ := strings.Cut(g, "\n")
		if strings.Contains(header, bubble+"]") || strings.Contains(header, bubble+",") {
			in = append(in, g)
		}
	}
	return in
}
