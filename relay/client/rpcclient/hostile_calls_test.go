// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package rpcclient

import (
	"fmt"
	"io"
	"log"
	"runtime"
	"testing"
	"testing/synctest"

	"github.com/nfltr/nfltr/relay/proto/pb"
)

// A peer (another agent through the relay, or the relay) that starts calls
// and never ends them holds a bounded number of calls open at the agent.
// Per-call credit bounds the frames of one call (RequestWindow), but
// nothing bounds the calls served at once on a connection: each first
// frame with a new transaction id starts a handler goroutine, a context
// and a 17-slot buffer that last until the peer ends the call, which it
// never does.
func TestHostileServedCallsAtOnceAreBounded(t *testing.T) {
	//serial: it silences the process's log (one line per call at Close)
	w := log.Writer()
	log.SetOutput(io.Discard)
	defer log.SetOutput(w)
	const calls = 20000
	const bound = 1024 // far past what one honest peer runs at once
	synctest.Test(t, func(t *testing.T) {
		ms := newMockStream(t.Context())
		go func() { // the relay reads everything the agent sends
			for {
				select {
				case <-ms.sendCh:
				case <-t.Context().Done():
					return
				}
			}
		}()
		a := NewAgent("agent-b", ms)
		a.Handle(func(s ServerStream) error { // an ordinary handler: reads its request to the end
			for {
				if _, err := s.Recv(); err != nil {
					return nil
				}
			}
		})
		synctest.Wait()
		var before runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		g0 := runtime.NumGoroutine()
		sent := 0
		for i := range calls {
			f := &pb.TunnelFrame{TransactionId: fmt.Sprintf("t%d", i), MessageType: "a2a-request", Payload: []byte("x"),
				Routing: &pb.RoutingInfo{AgentId: "agent-a"}}
			sent += len(f.TransactionId) + len(f.MessageType) + len(f.Payload) + len("agent-a") + 8
			ms.recvCh <- f
		}
		synctest.Wait() // every handler waits for a frame that never comes
		served := 0
		a.incoming.Range(func(_, _ any) bool { served++; return true })
		var after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&after)
		grew := runtime.NumGoroutine() - g0
		t.Logf("peer sent about %d bytes in %d frames; agent serves %d calls at once, %d more goroutines, heap grew %d bytes",
			sent, calls, served, grew, int64(after.HeapAlloc)-int64(before.HeapAlloc))
		_ = a.Close()
		if served > bound {
			t.Fatalf("the agent serves %d never-ending calls at once (%d goroutines, %d bytes of heap) for about %d bytes from its peer; want at most %d",
				served, grew, int64(after.HeapAlloc)-int64(before.HeapAlloc), sent, bound)
		}
	})
}
