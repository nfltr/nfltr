// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build linux || darwin

package session

import (
	"io"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/link"
	"github.com/nfltr/nfltr/relay/proto/pb"
	"github.com/nfltr/nfltr/relay/proto/wire/dataplane"
)

// TestInProcCloseAfterBothHalvesHoldsSessionForAck: an in-process conn
// closed after both half closes, its own not yet acked, is forgotten
// only once the agent acked it (spec/AgentLink.tla Finish: Held, finding
// 2's hold), as a visitor's session is (handleLocalConn waits for the ack).
// Forgotten at Close, the trace's Finish came before the ack (TestTCPTunnelHalfClose's
// in-process traces rejected).
func TestInProcCloseAfterBothHalvesHoldsSessionForAck(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		a := endDoneStream()
		sess := newTCPSession()
		a.addSession("s", sess)
		a.openCredit("s", sess)
		removed := make(chan struct{})
		c := &inProcConn{agentStream: a, sessionID: "s", sess: sess, cleanupFn: func() { a.removeSession("s"); sess.markClosed(); close(removed) }}
		a.Dispatch(&pb.TCPData{SessionId: "s", Close: true, Half: true}) // the agent's half close first
		_ = c.CloseWrite()
		_ = c.Close()
		synctest.Wait()
		select {
		case <-removed:
			t.Fatal("the session was forgotten at Close, before the agent acked its half close")
		default:
		}
		a.recvAck(dataplane.EndAckFrame("s")) // the receive loop takes the ack (recvFrame)
		<-removed                             // a bubble deadlock fails the test if the ack does not end it
	})
}

// TestInProcClosedClientEndsTheAgentsClose: a client gone before it took
// the agent's end leaves no delivery report to come, so the relay closes
// the session toward the agent once its own half close is acked, and the
// agent's app returns from Close at once (it waited 10 min). A delivered
// end is reported, with no close after it.
func TestInProcClosedClientEndsTheAgentsClose(t *testing.T) {
	t.Parallel()
	for _, delivered := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			a := endDoneStream()
			cl, in, out := joinedInProc(t, a)
			_ = in.Close() // the client's half close
			nextFrame(t, a, "half close", isHalf)
			a.recvAck(dataplane.EndAckFrame("s"))
			a.recvDone(dataplane.EndDoneFrame("s"))
			a.Dispatch(&pb.TCPData{SessionId: "s", Close: true, Half: true}) // the agent's app closed
			_, _ = io.ReadAll(out)
			<-cl.syncing
			if delivered {
				cl.synced <- nil
			} else {
				cl.synced <- link.ErrReset // the client is gone
			}
			var done, closed int
			for synctest.Wait(); len(a.SendCh) > 0; synctest.Wait() {
				switch f := <-a.SendCh; {
				case isDone(f):
					done++
				case f.GetClose():
					closed++
					if f.GetHalf() || f.GetAbort() {
						t.Fatalf("the relay sent %v; want a plain close: the client's bytes still reach the target", f)
					}
				}
			}
			if want := map[bool][2]int{true: {1, 0}, false: {0, 1}}[delivered]; [2]int{done, closed} != want {
				t.Fatalf("delivered %v: %d reports and %d closes, want %v", delivered, done, closed, want)
			}
		})
	}
}

// TestTCPTunnelVisitorAbortSendsOneAbort: a visitor's end not known
// delivered aborts the session toward the agent once, though the pump's
// read of the reset visitor fails too: one end per session
// (spec/AgentLink.tla Abort and VisitorAbort need wfin # "whole").
func TestTCPTunnelVisitorAbortSendsOneAbort(t *testing.T) {
	t.Parallel()
	a := endDoneStream()
	_, sid := visitorSession(t, a, true)
	for off := 0; off < len(stuckTail); off += 16 << 10 {
		a.Dispatch(&pb.TCPData{SessionId: sid, Data: stuckTail[off : off+16<<10]})
	}
	a.Dispatch(&pb.TCPData{SessionId: sid, Close: true, Half: true})
	isAbort := func(f *pb.TCPData) bool { return f.GetSessionId() == sid && f.GetClose() && !f.GetHalf() }
	nextFrame(t, a, "abort", isAbort)
	// The pump's read fails at once on the reset conn: a second abort
	// would follow within the bound (a pass under load can miss it, a
	// failure is never spurious).
	quiet := time.After(500 * time.Millisecond) //realclock: kernel behaviour: the visitor's real socket holds the FIN unacked (small window), the reset follows on it
	for {
		select {
		case f := <-a.SendCh:
			if isAbort(f) {
				t.Fatal("a second abort of the session")
			}
		case <-quiet:
			return
		}
	}
}
