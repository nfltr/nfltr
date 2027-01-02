// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package session

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relay/proto/pb"
	"google.golang.org/protobuf/proto"
)

// TestEndedCallsKeepsAConcurrentCallersCalls: endedCallsMax calls cut
// mid-request at once are all remembered, so each one's later frames are
// dropped; the next forgets the oldest only, and a call's last frame
// forgets it.
func TestEndedCallsKeepsAConcurrentCallersCalls(t *testing.T) {
	t.Parallel()
	var e endedCalls
	if e.has("x") || e.len() != 0 {
		t.Fatal("an empty set holds something")
	}
	e.remove("x")
	id := func(i int) string { return fmt.Sprintf("call-%d", i) }
	for i := range endedCallsMax {
		e.add(id(i))
	}
	for i := range endedCallsMax {
		if !e.has(id(i)) {
			t.Fatalf("call %d of %d forgotten", i, endedCallsMax)
		}
	}
	e.add("one more")
	if e.has(id(0)) || !e.has(id(1)) || !e.has("one more") || e.len() != endedCallsMax {
		t.Fatalf("past the bound: %d held, the oldest %v, the next %v", e.len(), e.has(id(0)), e.has(id(1)))
	}
	e.remove(id(1))
	if e.has(id(1)) || e.len() != endedCallsMax-1 {
		t.Fatal("a call whose last frame came is still held")
	}
}

// largeStream is an HTTP agent that sends n response chunks of one payload,
// then ends.
type largeStream struct {
	n       int
	payload []byte
	sent    int
}

func (s *largeStream) Send(*pb.HTTPProxyRequest) error { return nil }
func (s *largeStream) Recv() (*pb.HTTPProxyResponse, error) {
	if s.sent == s.n {
		return nil, errors.New("agent left")
	}
	s.sent++
	return &pb.HTTPProxyResponse{Response: &pb.HTTPResponse{TransactionId: "t", Payload: s.payload}, Timestamps: &pb.Timestamps{}}, nil
}

// TestLargeResponseFramesPassTheQueueBound: an agent that answers with
// frames as large as the relay's message limit, or larger where an
// operator raised it, has every one delivered: recvQueueBytes only paces
// it.
func TestLargeResponseFramesPassTheQueueBound(t *testing.T) {
	t.Parallel()
	for _, size := range []int{4 << 20, recvQueueBytes, 2 * recvQueueBytes} {
		t.Run(fmt.Sprintf("%d MiB", size>>20), func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				d, cancel := newTestDispatcher(t)
				defer cancel()
				ticker := time.NewTicker(time.Hour)
				defer ticker.Stop()
				const frames = 200
				s := NewHTTPStream("agent-1", &largeStream{n: frames, payload: make([]byte, size)}, context.Background(), make(chan proto.Message, 1), ticker)
				var got atomic.Int64
				_ = receiveFrames(context.Background(), d, s, func(_ context.Context, in *pb.HTTPProxyResponse, _ time.Time) error {
					time.Sleep(time.Millisecond) // the processor is slower than the agent (the bubble's clock)
					got.Add(int64(len(in.Response.Payload)))
					return nil
				})
				if want := int64(frames * size); got.Load() != want {
					t.Fatalf("%d of %d bytes delivered", got.Load(), want)
				}
			})
		})
	}
}
