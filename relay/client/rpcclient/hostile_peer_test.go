// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package rpcclient

import (
	"context"
	"fmt"
	"io"
	"log"
	"testing"
	"testing/synctest"

	"github.com/nfltr/nfltr/relay/proto/pb"
)

// peerFrameTypes are the message types FuzzAgentPeer's peer sends: every
// one the agent knows, one of a version it does not, and an app's own.
var peerFrameTypes = []string{"", "a2a-request", "a2a-response", "a2a-status", "error", "cancel", WindowMessageType,
	a2aE2EEInitMessageType, a2aE2EEAckMessageType, a2aE2EEResumeMessageType, a2aE2EEResumedMessageType, a2aE2EEUnknownMessageType,
	a2aE2EEWarmMessageType, AgentDrainAckMessageType, AgentDrainMessageType, "a2a-e2ee-v9-next", "p2p.v1"}

// peerFrames reads b as frames: a type, a transaction (a few ids met
// again and again, ours the agent's own call), flags, a status code and a
// payload of up to 255 bytes.
func peerFrames(b []byte, ours string) []*pb.TunnelFrame {
	var fs []*pb.TunnelFrame
	for len(b) >= 5 {
		f := &pb.TunnelFrame{MessageType: peerFrameTypes[int(b[0])%len(peerFrameTypes)], Routing: &pb.RoutingInfo{AgentId: "agent-a"},
			Eom: b[2]&1 != 0, Continuation: b[2]&2 != 0, StatusCode: int32(b[3] % 20)}
		switch id := b[1] % 6; id {
		case 0:
			f.TransactionId = ours
		case 5:
			f.TransactionId = ""
		default:
			f.TransactionId = fmt.Sprintf("peer-%d", id)
		}
		if b[2]&4 != 0 {
			f.StatusDetail = "detail"
		}
		if b[2]&8 != 0 {
			f.Routing.InitialMetadata = map[string]string{"k": "v"}
		}
		n := min(int(b[4]), len(b)-5)
		f.Payload = b[5 : 5+n]
		b = b[5+n:]
		fs = append(fs, f)
	}
	return fs
}

// FuzzAgentPeer runs an agent that serves calls and makes one against a
// peer (the relay, or another agent through it) that sends any frames, on
// a plain agent and on a keyed one: nothing panics, the agent's own call
// returns once the connection ends, and Close leaves no goroutine (the
// bubble fails on one).
func FuzzAgentPeer(f *testing.F) {
	w := log.Writer() // a refusal logs a line: millions under the fuzzer
	log.SetOutput(io.Discard)
	f.Cleanup(func() { log.SetOutput(w) })
	f.Add([]byte{1, 1, 0, 0, 1, 'x', 1, 1, 1, 0, 0, 2, 0, 1, 0, 2, 'o', 'k', 3, 0, 1, 0, 0}, false)
	f.Add([]byte{7, 1, 0, 0, 3, 1, 2, 3, 8, 0, 0, 0, 2, 9, 9, 9, 2, 0, 5, 1, 9, 2, 0, 0, 0, 0, 10, 0, 0, 0, 0, 11, 0, 0, 0, 0}, true)
	f.Add([]byte{6, 1, 0, 0, 1, 200, 6, 0, 0, 0, 2, 0x80, 2, 5, 1, 0, 0, 0, 15, 1, 0, 0, 0, 4, 0, 4, 7, 0, 13, 2, 0, 0, 0}, false)
	f.Add([]byte{1, 2, 0, 0, 0, 1, 2, 0, 0, 0, 1, 2, 2, 0, 0, 6, 2, 0, 0, 1, 1, 1, 2, 1, 0, 0}, true)
	f.Fuzz(func(t *testing.T, in []byte, keyed bool) {
		if len(in) > 4<<10 {
			return
		}
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			ms := newMockStream(ctx)
			a := NewAgent("agent-b", ms)
			if keyed {
				if err := a.EnableA2AE2EE(testKeyring); err != nil {
					t.Fatal(err)
				}
			}
			a.Handle(func(s ServerStream) error { // echo, to the request's end
				for {
					b, err := s.Recv()
					if err != nil {
						return nil
					}
					if s.Send(b) != nil {
						return nil
					}
				}
			})
			// The agent's own call: its first frame names its transaction.
			cs, err := a.NewStream(ctx, "agent-a")
			if err != nil {
				t.Fatal(err)
			}
			callDone := make(chan struct{})
			go func() {
				defer close(callDone)
				if cs.Send([]byte("ping")) != nil {
					return
				}
				for {
					if _, err := cs.Recv(); err != nil {
						return
					}
				}
			}()
			var ours string
			for ours == "" {
				ours = (<-ms.sendCh).GetTransactionId()
			}
			go func() { // the peer takes everything the agent sends
				for {
					select {
					case <-ms.sendCh:
					case <-ctx.Done():
						return
					}
				}
			}()
			for _, fr := range peerFrames(in, ours) {
				ms.recvCh <- fr
				synctest.Wait()
			}
			close(ms.recvCh) // the connection ends
			synctest.Wait()
			select {
			case <-callDone:
			default:
				t.Fatal("the agent's own call still waits after the connection ended")
			}
			select {
			case <-a.Done():
			default:
				t.Fatal("the agent's receive loop still runs after the connection ended")
			}
			_ = a.Close()
		})
	})
}
