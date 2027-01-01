// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package session

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relay/proto/pb"
	"golang.org/x/time/rate"
	"google.golang.org/protobuf/proto"
)

// Hostile agents against the dispatcher's two receive loops: every frame an
// authenticated agent sends on its ConnectHTTP or AgentTunnel stream reaches
// processHTTPInput or processGRPCInput as it was decoded, on a goroutine of
// the relay's own (no gRPC handler above it recovers a panic there).

// httpInput runs one decoded frame of an HTTP agent through the receive
// loop's processor; a panic is the returned string.
func httpInput(d *Dispatcher, s *HTTPStream, in *pb.HTTPProxyResponse) (panicked string) {
	defer func() {
		if r := recover(); r != nil {
			panicked = fmt.Sprint(r)
		}
	}()
	_ = d.processHTTPInput(context.Background(), s, in, time.Now())
	return ""
}

// An HTTP agent's response frame that carries a transaction id and no
// timestamps is refused (checkResponse), never dereferenced: the receive
// loop is not under a recover, so a panic there would end the relay
// process for every agent and client.
func TestHostileHTTPAgentFrameWithoutTimestamps(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		d, cancel := newTestDispatcher(t)
		defer cancel()
		ticker := time.NewTicker(time.Minute) // never read: the stream's liveness ticker
		defer ticker.Stop()
		s := NewHTTPStream("agent-1", &mockHTTPStreamer{}, nil, make(chan proto.Message, 1), ticker)

		// The frame as a client writes it: 2 bytes of response (transaction id
		// "x") and nothing else. 5 bytes on the wire.
		wire, err := proto.Marshal(&pb.HTTPProxyResponse{Response: &pb.HTTPResponse{TransactionId: "x"}})
		if err != nil {
			t.Fatal(err)
		}
		in := &pb.HTTPProxyResponse{}
		if err := proto.Unmarshal(wire, in); err != nil {
			t.Fatal(err)
		}
		if p := httpInput(d, s, in); p != "" {
			t.Fatalf("a %d-byte frame from an authenticated HTTP agent panics the relay's receive loop: %s", len(wire), p)
		}
		if err := d.processHTTPInput(t.Context(), s, in, time.Now()); err == nil {
			t.Fatal("the frame was served, want the agent's session ended")
		}
	})
}

// FuzzHTTPAgentInput: any frame an HTTP agent can send, through the
// receive loop's processor. It must not panic.
func FuzzHTTPAgentInput(f *testing.F) {
	for _, m := range []*pb.HTTPProxyResponse{
		{},
		{Timestamps: &pb.Timestamps{}},
		{Response: &pb.HTTPResponse{TransactionId: "t", StatusCode: 200}, Timestamps: &pb.Timestamps{}, Routing: &pb.RoutingInfo{AgentId: "other"}},
		{Response: &pb.HTTPResponse{TransactionId: "t", Headers: map[string]*pb.HeaderValueList{"X-Nfltr-Relay-Agent-Gone": {HeaderValues: []string{"1"}}, "x-chunk-index": nil}}, Timestamps: &pb.Timestamps{}},
		{Move: pb.Move_MOVE_CONNECTED},
		{Labels: &pb.LabelUpdate{Labels: map[string]string{"a": "b"}}},
	} {
		b, err := proto.Marshal(m)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b)
	}
	ticker := time.NewTicker(time.Hour) //realclock: never read: the stream's liveness ticker
	f.Cleanup(ticker.Stop)
	f.Fuzz(func(t *testing.T, wire []byte) {
		in := &pb.HTTPProxyResponse{}
		if proto.Unmarshal(wire, in) != nil {
			return
		}
		d, cancel := newTestDispatcher(t)
		defer cancel()
		s := NewHTTPStream("agent-1", &mockHTTPStreamer{}, nil, make(chan proto.Message, 1), ticker)
		if p := httpInput(d, s, in); p != "" {
			t.Fatalf("an HTTP agent's frame panics the receive loop: %s", p)
		}
	})
}

// FuzzGRPCAgentInput: any frame a gRPC agent can send on its AgentTunnel
// stream, through the receive loop's processor (heartbeats, responses,
// drain, agent-to-agent calls, window updates, cancels). It must not
// panic, and must not leave more agent-to-agent state than the frames it
// sent.
func FuzzGRPCAgentInput(f *testing.F) {
	for _, m := range []*pb.TunnelFrame{
		{},
		{TransactionId: "t"},
		{TransactionId: "t", Timestamps: &pb.Timestamps{}},
		{TransactionId: "t", MessageType: agentDrainMessageType},
		{TransactionId: "t", Routing: &pb.RoutingInfo{TargetAgentId: "agent-1"}},
		{TransactionId: "t", Routing: &pb.RoutingInfo{TargetAgentId: "agent-2", DeadlineMs: 1}, Eom: true},
		{TransactionId: "t", MessageType: msgTypeCancel, Routing: &pb.RoutingInfo{TargetAgentId: "agent-2"}},
		{TransactionId: "t", MessageType: "a2a-window", Routing: &pb.RoutingInfo{TargetAgentId: "agent-2"}},
	} {
		b, err := proto.Marshal(m)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b, b)
	}
	f.Fuzz(func(t *testing.T, first, second []byte) {
		synctest.Test(t, func(t *testing.T) {
			d, cancel := newTestDispatcher(t)
			defer cancel()
			d.handoffStall = 50 * time.Millisecond
			d.TxnRegistry.Stall = 50 * time.Millisecond
			ctx, stop := context.WithCancel(context.Background())
			defer stop()
			sent := make(chan *pb.TunnelFrame, 64)
			go func() { // the agent reads what the relay answers
				for {
					select {
					case <-sent:
					case <-ctx.Done():
						return
					}
				}
			}()
			s := newTestGRPCStream("agent-1", &channelStreamer{sendCh: sent, ctx: ctx}, ctx)
			defer s.heartbeatsRecvThresholdTicker.Stop()
			d.Upstreams.Store("agent-1", s)
			for _, wire := range [][]byte{first, second, first} {
				in := &pb.TunnelFrame{}
				if proto.Unmarshal(wire, in) != nil {
					continue
				}
				_ = d.processGRPCInput(ctx, s, in, time.Now())
			}
			stop()
			synctest.Wait()
		})
	})
}

// An agent's agent-to-agent calls that the relay refuses (here: a call to
// itself) must leave nothing behind once refused. The relay remembers the
// transaction id of every call whose route ended before the agent sent the
// call's last frame (Stream.a2aEnded) until that frame comes, at most
// endedCallsMax of them, whatever their length. The agent reads every answer:
// this needs no stalled peer.
func TestHostileA2ARefusedCallsAreForgotten(t *testing.T) {
	t.Parallel()
	const calls, idLen, bound = 20000, 1024, 1024
	var kept int
	synctest.Test(t, func(t *testing.T) {
		d, cancel := newTestDispatcher(t)
		defer cancel()
		ctx, stop := context.WithCancel(context.Background())
		defer stop()
		sent := make(chan *pb.TunnelFrame, 64)
		answers := 0
		go func() { // the agent reads each refusal
			for {
				select {
				case <-sent:
					answers++
				case <-ctx.Done():
					return
				}
			}
		}()
		s := newTestGRPCStream("agent-a", &channelStreamer{sendCh: sent, ctx: ctx}, ctx)
		defer s.heartbeatsRecvThresholdTicker.Stop()
		d.Upstreams.Store("agent-a", s)

		pad := strings.Repeat("x", idLen-8)
		for i := range calls {
			// The first frame of a call, not its last (no EOM), to itself.
			frame := &pb.TunnelFrame{TransactionId: fmt.Sprintf("%08d%s", i, pad), Routing: &pb.RoutingInfo{TargetAgentId: "agent-a"}}
			if err := d.processGRPCInput(ctx, s, frame, time.Now()); err != nil {
				t.Fatal(err)
			}
		}
		synctest.Wait() // every route ended and answered
		if answers != calls {
			t.Fatalf("%d of %d calls answered", answers, calls)
		}
		open := 0
		d.a2aSessions.Range(func(string, *a2aSession) bool { open++; return true })
		if open != 0 {
			t.Fatalf("%d sessions still open", open)
		}
		kept = s.a2aEnded.len()
	})
	if kept > bound {
		t.Fatalf("after %d refused agent-to-agent calls (each answered, %d-byte transaction ids, %d bytes sent in all) the relay still remembers %d transaction ids on the agent's stream, want at most %d",
			calls, idLen, calls*idLen, kept, bound)
	}
}

// paddedStream is an HTTP agent that sends the same frame for ever; taken
// counts the frames the relay's receive loop took off the stream.
type paddedStream struct {
	ctx   context.Context
	frame func() *pb.HTTPProxyResponse
	taken int
}

func (s *paddedStream) Send(*pb.HTTPProxyRequest) error { return nil }
func (s *paddedStream) Recv() (*pb.HTTPProxyResponse, error) {
	if err := s.ctx.Err(); err != nil {
		return nil, err
	}
	s.taken++
	return s.frame(), nil
}

// An agent's frames wait for the receive loop's processor in a queue
// bounded in frames (rpc.recv_buffer_size, 1000 by default) and in bytes:
// the loop's reader takes no more off the gRPC stream past either. An HTTP agent holds its
// own processor with label updates (5 a second past a burst of 10): each
// frame is a valid label update with padding in a field the relay never
// reads. The queue is bounded in bytes too (recvQueueBytes).
func TestHostileAgentFramesQueuedByCountNotBytes(t *testing.T) {
	t.Parallel()
	const padding, bound = 64 << 10, 16 << 20 // bound: the relay's own gRPC connection window
	synctest.Test(t, func(t *testing.T) {
		d, cancel := newTestDispatcher(t)
		defer cancel()
		d.Config.RecvBufferSize = 1000 // rpc.recv_buffer_size's default
		ctx, stop := context.WithCancel(context.Background())
		defer stop()
		io := &paddedStream{ctx: ctx, frame: func() *pb.HTTPProxyResponse {
			return &pb.HTTPProxyResponse{
				Labels:  &pb.LabelUpdate{Labels: map[string]string{"a": "b"}},
				Routing: &pb.RoutingInfo{AgentId: string(make([]byte, padding))}, // overwritten or ignored: never read
			}
		}}
		ticker := time.NewTicker(time.Hour)
		defer ticker.Stop()
		s := NewHTTPStream("agent-1", io, ctx, make(chan proto.Message, 1), ticker)
		s.labelRate = rate.NewLimiter(labelUpdateRate, labelUpdateBurst) // as ConnectHTTP sets it
		done := make(chan struct{})
		go func() {
			defer close(done)
			_ = d.receiveFromHTTPAgent(ctx, s)
		}()
		synctest.Wait() // the processor waits for its label rate, the reader for room in the queue
		applied := labelUpdateBurst
		held := io.taken - applied
		size := proto.Size(io.frame())
		stop()
		<-done
		if held*size > bound {
			t.Fatalf("the relay took %d frames of %d bytes off one agent's stream and applied about %d: it holds %d frames, %d bytes, until its processor frees them at %v a second (at grpc.max_message_size, 8 MiB a frame: %d bytes); want at most %d bytes",
				io.taken, size, applied, held, held*size, float64(labelUpdateRate), held*(8<<20), bound)
		}
	})
}
