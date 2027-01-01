// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package session

import (
	"testing"
	"testing/synctest"

	"github.com/nfltr/nfltr/relay/proto/pb"
	"github.com/nfltr/nfltr/relay/proto/wire/dataplane"
	"github.com/nfltr/nfltr/relaycore/core/session/sessiontest/fake"
	"google.golang.org/protobuf/proto"
)

// FuzzTCPAgentFrames: any frames an agent can send on its ConnectTCP
// stream that carries two sessions (data past the credit, closes in any
// order and repeated, acks and reports of ends nobody sent, window
// updates of any size, control frames). The receive loop must not panic
// or block, and must leave no goroutine behind once the stream ends.
func FuzzTCPAgentFrames(f *testing.F) {
	frames := func(fs ...*pb.TCPData) []byte {
		var out []byte
		for _, m := range fs {
			b, err := proto.Marshal(m)
			if err != nil {
				f.Fatal(err)
			}
			out = append(out, byte(len(b)>>8), byte(len(b)))
			out = append(out, b...)
		}
		return out
	}
	f.Add(frames(&pb.TCPData{SessionId: "a", Data: []byte("hello")}, &pb.TCPData{SessionId: "a", Close: true, Half: true}, &pb.TCPData{SessionId: "a", Close: true}))
	f.Add(frames(&pb.TCPData{SessionId: "a", Close: true, Abort: true, AbortReason: 7}, &pb.TCPData{SessionId: "a", Data: []byte("late")}))
	f.Add(frames(dataplane.EndAckFrame("a"), dataplane.EndDoneFrame("b"), dataplane.WindowFrame("a", 1<<20), dataplane.WindowFrame("nobody", 1)))
	f.Add(frames(&pb.TCPData{SessionId: "_heartbeat"}, &pb.TCPData{SessionId: "_fingerprint", Data: []byte("fp")}, &pb.TCPData{SessionId: "b", Close: true, Half: true}, &pb.TCPData{SessionId: "b", Close: true, Half: true}))
	f.Add(frames(&pb.TCPData{SessionId: "a", Data: make([]byte, 40000)}, &pb.TCPData{SessionId: "nobody", Data: make([]byte, 100)}))
	f.Fuzz(func(t *testing.T, wire []byte) {
		synctest.Test(t, func(t *testing.T) {
			d := NewTCPDispatcher(fake.TestLogger(), nil, nil)
			as := NewTCPAgentStream()
			stop := make(chan struct{})
			go func() { // the agent takes what the relay sends
				for {
					select {
					case <-as.SendCh:
					case <-stop:
						return
					}
				}
			}()
			sessions := map[string]*tcpSession{"a": newTCPSession(), "b": newTCPSession()}
			for id, s := range sessions {
				if !as.addSession(id, s) {
					t.Fatal("session not added")
				}
				as.openCredit(id, s)
			}
			for len(wire) >= 2 {
				n := int(wire[0])<<8 | int(wire[1])
				wire = wire[2:]
				if n > len(wire) {
					break
				}
				frame := &pb.TCPData{}
				err := proto.Unmarshal(wire[:n], frame)
				wire = wire[n:]
				if err != nil {
					continue
				}
				if d.recvFrame(as, frame, func(*pb.TCPData) {}) != nil {
					break // the stream ends: the agent broke the credit rules
				}
			}
			as.CloseAll() // the stream ended
			close(as.Done)
			synctest.Wait()
			close(stop)
		})
	})
}
