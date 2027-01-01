// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package session

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relay/proto/pb"
	"google.golang.org/grpc/codes"
)

// stallingStreamer is an agent that reads nothing: a Send to it waits for
// flow control its client never gives, until the stream ends.
type stallingStreamer struct{ ctx context.Context }

func (s *stallingStreamer) Send(*pb.TunnelFrame) error {
	<-s.ctx.Done()
	return s.ctx.Err()
}
func (s *stallingStreamer) Recv() (*pb.TunnelFrame, error) { <-s.ctx.Done(); return nil, s.ctx.Err() }
func (s *stallingStreamer) Context() context.Context       { return s.ctx }

// slowStreamer is an agent that takes one frame each time pause fires.
type slowStreamer struct {
	stallingStreamer
	pause func() <-chan time.Time
	took  func()
}

func (s *slowStreamer) Send(*pb.TunnelFrame) error {
	select {
	case <-s.pause():
		s.took()
		return nil
	case <-s.ctx.Done():
		return s.ctx.Err()
	}
}

func openSessions(d *Dispatcher) (n int) {
	d.a2aSessions.Range(func(string, *a2aSession) bool { n++; return true })
	return n
}

// An agent that calls and reads none of the answers keeps at most
// answersMax of them, no session and one goroutine, and its stream ends
// once it read none for the stall bound.
func TestHostileA2ACallsOfAnAgentThatReadsNothing(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		const calls, payload, bound = 5000, 16 << 10, 64
		d, cancel := newTestDispatcher(t)
		defer cancel()
		ctx, stop := context.WithCancel(context.Background())
		defer stop()
		s := newTestGRPCStream("agent-a", &stallingStreamer{ctx: ctx}, ctx)
		defer s.heartbeatsRecvThresholdTicker.Stop()
		d.Upstreams.Store("agent-a", s)

		start, taken := time.Now(), 0
		var err error
		for ; taken < calls && err == nil; taken++ {
			// A whole call in one frame (EOM), to itself: refused at once.
			frame := &pb.TunnelFrame{TransactionId: fmt.Sprintf("txn-%d", taken), Payload: make([]byte, payload), Eom: true, Routing: &pb.RoutingInfo{TargetAgentId: "agent-a"}}
			err = d.processGRPCInput(ctx, s, frame, time.Now())
			synctest.Wait()
			if open := openSessions(d); open > bound {
				t.Fatalf("an agent that reads nothing has %d agent-to-agent sessions open after %d calls, want at most %d", open, taken+1, bound)
			}
		}
		if !errors.Is(err, errAnswersUnread) {
			t.Fatalf("after %d calls whose answers nobody read: %v, want the stream ended (%v)", taken, err, errAnswersUnread)
		}
		if took := time.Since(start); taken > answersMax || took > d.handoffStall {
			t.Fatalf("the stream ended after %d calls and %v, want at most %d and %v", taken, took, answersMax, d.handoffStall)
		}
		t.Logf("the stream ended after %d calls, %d sessions open", taken, openSessions(d))
	})
}

// An agent that sends its heartbeats and takes nothing of one frame for the
// heartbeat threshold loses its stream at its next frame, never before.
func TestAgentThatTakesNothingEnds(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		d, cancel := newTestDispatcher(t)
		defer cancel()
		d.Config.HeartbeatRecvThreshold = 45 * time.Second
		ctx, stop := context.WithCancel(context.Background())
		defer stop()
		s := newTestGRPCStream("agent-a", &stallingStreamer{ctx: ctx}, ctx)
		defer s.heartbeatsRecvThresholdTicker.Stop()
		go func() { _ = s.Send(&pb.TunnelFrame{TransactionId: "t"}) }()
		synctest.Wait()
		time.Sleep(45 * time.Second)
		if err := d.processGRPCInput(ctx, s, &pb.TunnelFrame{}, time.Now()); err != nil {
			t.Fatalf("a heartbeat at the threshold: %v, want the stream kept", err)
		}
		time.Sleep(time.Second)
		if err := d.processGRPCInput(ctx, s, &pb.TunnelFrame{}, time.Now()); !errors.Is(err, errAgentReadsNothing) {
			t.Fatalf("a heartbeat past the threshold: %v, want %v", err, errAgentReadsNothing)
		}
	})
}

// A caller with openCallsMax calls awaiting their answers has each one
// routed and answered; one more is refused, its later frames dropped, and a
// call after the others ended is routed again.
func TestOpenCallsTakeAConcurrentCaller(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		d, cancel := newTestDispatcher(t)
		defer cancel()
		ctx, stop := context.WithCancel(context.Background())
		defer stop()
		toCaller := make(chan *pb.TunnelFrame, 2*openCallsMax)
		// Room for a frame and a cancel of every call, the one past the cap too:
		// a full channel holds the route's Send, and the bubble, for good.
		toTarget := make(chan *pb.TunnelFrame, 2*(openCallsMax+1))
		caller := newTestGRPCStream("agent-a", &channelStreamer{sendCh: toCaller, ctx: ctx}, ctx)
		target := newTestGRPCStream("agent-b", &channelStreamer{sendCh: toTarget, ctx: ctx}, ctx)
		defer caller.heartbeatsRecvThresholdTicker.Stop()
		defer target.heartbeatsRecvThresholdTicker.Stop()
		d.Upstreams.Store("agent-b", target)
		send := func(s *GRPCStream, f *pb.TunnelFrame) {
			t.Helper()
			if err := d.processGRPCInput(ctx, s, f, time.Now()); err != nil {
				t.Fatal(err)
			}
			synctest.Wait()
		}
		for i := range openCallsMax {
			send(caller, a2aFrame(fmt.Sprintf("txn-%d", i), "agent-a", "agent-b", true))
		}
		if got := len(toTarget); got != openCallsMax || len(toCaller) != 0 {
			t.Fatalf("%d of %d calls reached the target, %d were refused", got, openCallsMax, len(toCaller))
		}
		send(caller, a2aFrame("one-more", "agent-a", "agent-b", false))
		if len(toCaller) != 1 {
			t.Fatalf("the call past the cap got %d answers, want its refusal", len(toCaller))
		}
		if f := <-toCaller; f.GetTransactionId() != "one-more" || codes.Code(f.GetStatusCode()) != codes.ResourceExhausted {
			t.Fatalf("the call past the cap got %q %v, want ResourceExhausted", f.GetTransactionId(), codes.Code(f.GetStatusCode()))
		}
		for range openCallsMax {
			call := <-toTarget
			send(target, &pb.TunnelFrame{TransactionId: call.GetTransactionId(), Payload: []byte("answer"), Timestamps: &pb.Timestamps{}, Eom: true})
			if f := <-toCaller; f.GetTransactionId() != call.GetTransactionId() || string(f.GetPayload()) != "answer" {
				t.Fatalf("the caller got %q %q, want the answer of %q", f.GetTransactionId(), f.GetPayload(), call.GetTransactionId())
			}
		}
		if caller.calls.open != 0 || caller.calls.bytes != 0 {
			t.Fatalf("%d calls and %d bytes still counted after every call ended", caller.calls.open, caller.calls.bytes)
		}
		send(caller, a2aFrame("one-more", "agent-a", "agent-b", true)) // the refused call's last frame: no new call
		send(caller, a2aFrame("again", "agent-a", "agent-b", true))
		if f := <-toTarget; f.GetTransactionId() != "again" || len(toTarget) != 0 {
			t.Fatalf("the target got %q and %d more, want only the new call", f.GetTransactionId(), len(toTarget))
		}
	})
}

// A large upload to a target that reads slowly is paced at callsBytes, not
// cut: every frame arrives, none is refused.
func TestCallsBytesPaceALargeUpload(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		const frames, size = 40, 8 << 20
		d, cancel := newTestDispatcher(t)
		defer cancel()
		ctx, stop := context.WithCancel(context.Background())
		defer stop()
		toCaller := make(chan *pb.TunnelFrame, 4)
		caller := newTestGRPCStream("agent-a", &channelStreamer{sendCh: toCaller, ctx: ctx}, ctx)
		defer caller.heartbeatsRecvThresholdTicker.Stop()
		took, most := 0, 0
		target := newTestGRPCStream("agent-b", &slowStreamer{stallingStreamer: stallingStreamer{ctx: ctx}, pause: func() <-chan time.Time { return time.After(time.Second) }, took: func() {
			caller.calls.mu.Lock()
			most = max(most, caller.calls.bytes)
			caller.calls.mu.Unlock()
			took++
		}}, ctx)
		defer target.heartbeatsRecvThresholdTicker.Stop()
		d.Upstreams.Store("agent-b", target)
		payload := make([]byte, size) // one buffer in every frame: the count is of the frames
		for i := range frames {
			f := a2aFrame("upload", "agent-a", "agent-b", i == frames-1)
			f.Payload = payload
			if err := d.processGRPCInput(ctx, caller, f, time.Now()); err != nil {
				t.Fatal(err)
			}
		}
		time.Sleep(frames * time.Second)
		synctest.Wait()
		if took != frames || len(toCaller) != 0 {
			t.Fatalf("the target took %d of %d frames, the caller got %d answers", took, frames, len(toCaller))
		}
		if most > callsBytes || most < callsBytes/2 {
			t.Fatalf("the call held %d bytes at most, want near its bound and never past it (%d)", most, callsBytes)
		}
	})
}

// An agent that reads its answers never loses its stream to their bound:
// neither when every call it may have open ends at once, nor when it sends
// calls the relay refuses as fast as it can.
func TestAnswersReachACallerThatReads(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		const flood = 5 * answersMax
		d, cancel := newTestDispatcher(t)
		defer cancel()
		ctx, stop := context.WithCancel(context.Background())
		defer stop()
		toCaller := make(chan *pb.TunnelFrame)
		caller := newTestGRPCStream("agent-a", &channelStreamer{sendCh: toCaller, ctx: ctx}, ctx)
		defer caller.heartbeatsRecvThresholdTicker.Stop()
		targetCtx, disconnect := context.WithCancel(ctx)
		defer disconnect()
		target := newTestGRPCStream("agent-b", &channelStreamer{sendCh: make(chan *pb.TunnelFrame, openCallsMax), ctx: targetCtx}, targetCtx)
		defer target.heartbeatsRecvThresholdTicker.Stop()
		d.Upstreams.Store("agent-b", target)
		answered := map[string]codes.Code{}
		read := func(n int) {
			for range n {
				f := <-toCaller
				answered[f.GetTransactionId()] = codes.Code(f.GetStatusCode())
				time.Sleep(time.Millisecond) // a reader slower than the relay
			}
		}
		for i := range openCallsMax {
			if err := d.processGRPCInput(ctx, caller, a2aFrame(fmt.Sprintf("open-%d", i), "agent-a", "agent-b", true), time.Now()); err != nil {
				t.Fatal(err)
			}
		}
		synctest.Wait()
		disconnect()
		synctest.Wait()
		read(openCallsMax)
		if len(answered) != openCallsMax || answered["open-0"] != codes.Unavailable {
			t.Fatalf("%d of %d calls answered after their target left, the first %v", len(answered), openCallsMax, answered["open-0"])
		}
		sent := make(chan error, 1)
		go func() {
			for i := range flood {
				if err := d.processGRPCInput(ctx, caller, a2aFrame(fmt.Sprintf("refused-%d", i), "agent-a", "agent-a", true), time.Now()); err != nil {
					sent <- fmt.Errorf("call %d: %w", i, err)
					return
				}
			}
			sent <- nil
		}()
		read(flood)
		if err := <-sent; err != nil {
			t.Fatalf("an agent that reads its answers lost its stream: %v", err)
		}
		if len(answered) != openCallsMax+flood {
			t.Fatalf("%d calls answered, want %d", len(answered), openCallsMax+flood)
		}
	})
}
