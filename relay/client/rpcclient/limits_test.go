// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package rpcclient

import (
	"fmt"
	"testing"
	"testing/synctest"

	"github.com/nfltr/nfltr/relay/proto/pb"
	"google.golang.org/grpc/codes"
)

func requestFrom(source, txn string, payload []byte) *pb.TunnelFrame {
	return &pb.TunnelFrame{TransactionId: txn, MessageType: "a2a-request", Payload: payload, Routing: &pb.RoutingInfo{AgentId: source}}
}

// A source at its limit of calls is refused with ResourceExhausted while
// another's call is served; a call that ends makes room; and nothing stays
// charged once all ended. An E2EE call's start passes the same admission.
func TestServedCallsLimitIsPerSourceAndGivenBack(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		ms := newMockStream(t.Context())
		ms.recvCh = make(chan *pb.TunnelFrame)
		answers := make(chan *pb.TunnelFrame, 2*maxServedCalls)
		go func() {
			for {
				select {
				case f := <-ms.sendCh:
					answers <- f
				case <-t.Context().Done():
					return
				}
			}
		}()
		a := NewAgent("agent-b", ms)
		defer a.Close() //nolint:errcheck
		a.Handle(func(s ServerStream) error {
			<-s.Context().Done()
			return nil
		})
		refused := func() (n int) {
			synctest.Wait()
			for {
				select {
				case f := <-answers:
					if f.GetMessageType() == "error" && codes.Code(f.GetStatusCode()) == codes.ResourceExhausted && f.GetEom() { // #nosec G115 -- a status code
						n++
					}
				default:
					return n
				}
			}
		}
		for i := range maxServedCallsOfSource {
			ms.recvCh <- requestFrom("agent-a", fmt.Sprintf("a%d", i), []byte("x"))
		}
		if n := refused(); n != 0 {
			t.Fatalf("%d calls refused under the limit", n)
		}
		ms.recvCh <- requestFrom("agent-a", "past", []byte("x"))
		if n := refused(); n != 1 {
			t.Fatalf("%d refusals for a call past the limit, want 1", n)
		}
		if _, ok := a.incoming.Load("past"); ok {
			t.Fatal("the refused call has an entry")
		}
		if ev := a.startE2EECall(requestFrom("agent-a", "sealed", nil), nil, a2aE2EEAckMessageType, nil); ev != "Refuse" || refused() != 1 {
			t.Fatalf("an E2EE call past the limit: %q", ev)
		}
		ms.recvCh <- requestFrom("agent-c", "other", []byte("x"))
		synctest.Wait()
		if _, ok := a.incoming.Load("other"); !ok {
			t.Fatal("another source's call is not served")
		}
		ms.recvCh <- &pb.TunnelFrame{TransactionId: "a0", MessageType: "cancel"}
		synctest.Wait()
		ms.recvCh <- requestFrom("agent-a", "again", []byte("x"))
		if n := refused(); n != 0 {
			t.Fatal("no room after a call ended")
		}
		a.incoming.Range(func(txn, _ any) bool {
			ms.recvCh <- &pb.TunnelFrame{TransactionId: txn.(string), MessageType: "cancel"}
			return true
		})
		synctest.Wait()
		if a.served.all != (callLoad{}) || len(a.served.bySource) != 0 {
			t.Fatalf("still charged after every call ended: %+v, %d sources", a.served.all, len(a.served.bySource))
		}
	})
}

// A call whose handler is slow keeps its whole window of the largest
// messages; the same source's next call with one more is refused, another
// source's is not; reading gives the room back.
func TestServedCallsUnreadBytes(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		ms := newMockStream(t.Context())
		ms.recvCh = make(chan *pb.TunnelFrame)
		go func() {
			for {
				select {
				case <-ms.sendCh:
				case <-t.Context().Done():
					return
				}
			}
		}()
		a := NewAgent("agent-b", ms)
		defer a.Close() //nolint:errcheck
		read := make(chan struct{})
		a.Handle(func(s ServerStream) error {
			for {
				select {
				case <-read:
				case <-s.Context().Done():
					return nil
				}
				if _, err := s.Recv(); err != nil {
					return nil
				}
			}
		})
		live := func(txn string) bool {
			synctest.Wait()
			_, ok := a.incoming.Load(txn)
			return ok
		}
		largest := make([]byte, maxRequestFrame-1024) // one buffer: the frames share it
		for i := range RequestWindow {
			f := requestFrom("agent-a", "slow", largest)
			f.Continuation = i > 0
			ms.recvCh <- f
		}
		if !live("slow") {
			t.Fatal("a call with a full window of the largest messages was refused")
		}
		ms.recvCh <- requestFrom("agent-a", "fits", largest)
		ms.recvCh <- requestFrom("agent-a", "over", largest)
		if !live("fits") || live("over") {
			t.Fatalf("at the source's limit: fits=%v over=%v", live("fits"), live("over"))
		}
		ms.recvCh <- requestFrom("agent-c", "other", largest)
		if !live("other") {
			t.Fatal("another source's call was refused")
		}
		close(read) // every handler reads on
		synctest.Wait()
		if a.served.all.bytes != 0 {
			t.Fatalf("%d bytes still charged after every frame was read", a.served.all.bytes)
		}
		ms.recvCh <- requestFrom("agent-a", "after", largest)
		if !live("after") {
			t.Fatal("no room after the frames were read")
		}
	})
}
