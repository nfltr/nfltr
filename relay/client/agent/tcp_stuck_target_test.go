// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"context"
	"io"
	"log/slog"
	"net"
	"strconv"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relay/proto/pb"
	"github.com/nfltr/nfltr/relay/proto/wire/dataplane"
	"google.golang.org/grpc/metadata"
)

// fakeRelayStream is a ConnectTCP stream whose relay side the test plays:
// in carries the relay's frames, every frame the agent sends is recorded.
type fakeRelayStream struct {
	in   chan *pb.TCPData
	stop chan struct{} // closed: Recv ends the stream
	md   metadata.MD

	mu     sync.Mutex
	closed map[string]bool // sessions the agent closed
	grants int             // window frames the agent sent
}

func (s *fakeRelayStream) Recv() (*pb.TCPData, error) {
	select {
	case f := <-s.in:
		return f, nil
	case <-s.stop:
		return nil, io.EOF
	}
}

// feed sends the relay's frames until the stream is stopped.
func (s *fakeRelayStream) feed(f *pb.TCPData) {
	select {
	case s.in <- f:
	case <-s.stop:
	}
}

func (s *fakeRelayStream) Send(f *pb.TCPData) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case f.GetClose():
		s.closed[f.GetSessionId()] = true
	case f.GetSessionId() == dataplane.WindowSID:
		s.grants++
	}
	return nil
}

func (s *fakeRelayStream) Header() (metadata.MD, error) { return s.md, nil }

func (s *fakeRelayStream) wasClosed(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closed[id]
}

// stuckTarget accepts connections and never reads them.
func stuckTarget(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { _ = c.Close() })
		}
	}()
	return ln.Addr().String()
}

// memTargets dials sessions' targets in memory (sessionTargets.dial), for
// a synctest bubble: a target is the far end of a queue pipe (a reset
// reads link.ErrReset there, a clean end io.EOF), sent on its address's
// channel (at).
type memTargets struct {
	mu   sync.Mutex
	m    map[string]chan net.Conn
	over bool // closeUnread ran
}

func (n *memTargets) at(addr string) chan net.Conn {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.m == nil {
		n.m = map[string]chan net.Conn{}
	}
	if n.m[addr] == nil {
		n.m[addr] = make(chan net.Conn, 16)
	}
	return n.m[addr]
}

func (n *memTargets) dial(ctx context.Context, _, addr string) (net.Conn, error) {
	target, agentEnd := newQueuePipe()
	select {
	case n.at(addr) <- target:
		n.mu.Lock()
		over := n.over
		n.mu.Unlock()
		if over { // a session that dialled as its stream ended
			n.closeUnread()
		}
		return agentEnd, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// closeUnread closes the targets no one took, as a target's process that
// ends does (a stuck target's: its session's pump then ends).
func (n *memTargets) closeUnread() {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.over = true
	for _, ch := range n.m {
		for len(ch) > 0 {
			_ = (<-ch).Close()
		}
	}
}

// serveOne runs serve on one connection to addr, then closes it; it
// stops waiting for one at ctx's end.
func (n *memTargets) serveOne(ctx context.Context, addr string, serve func(net.Conn)) {
	go func() {
		select {
		case c := <-n.at(addr):
			defer c.Close() //nolint:errcheck
			serve(c)
		case <-ctx.Done():
		}
	}()
}

// sink reads one connection to addr and reports once it read n bytes.
func (n *memTargets) sink(addr string, size int) <-chan struct{} {
	got := make(chan struct{})
	go func() {
		c := <-n.at(addr)
		defer c.Close() //nolint:errcheck
		if _, err := io.CopyN(io.Discard, c, int64(size)); err == nil {
			close(got)
		}
	}()
	return got
}

// endsOf reads one connection to addr: got closes after its first byte,
// end has the error its reads ended with (nil: a clean end).
func (n *memTargets) endsOf(addr string) (got <-chan struct{}, end <-chan error) {
	g, e := make(chan struct{}), make(chan error, 1)
	go func() {
		c := <-n.at(addr)
		defer c.Close() //nolint:errcheck
		if _, err := io.ReadFull(c, make([]byte, 1)); err != nil {
			e <- err
			return
		}
		close(g)
		_, err := io.Copy(io.Discard, c)
		e <- err
	}()
	return g, e
}

// TestTCPTunnelStuckTargetDoesNotHoldTheReceiveLoop guards the agent's
// side of the stuck-client rule: a target
// that stops reading must not stop the stream's receive loop, which serves
// every session. With per-session credit (a relay that announced its
// window) the relay sends the stuck session at most the agent's window and
// the loop never waits; against a relay without credit the loop waits on
// the stuck session only for the stall bound, then resets it.
func TestTCPTunnelStuckTargetDoesNotHoldTheReceiveLoop(t *testing.T) {
	t.Parallel()
	const stall = 300 * time.Millisecond // sessionTargets.stall: the test's short bound
	for _, credit := range []bool{true, false} {
		t.Run("credit="+strconv.FormatBool(credit), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				st := &fakeRelayStream{in: make(chan *pb.TCPData), stop: make(chan struct{}), closed: map[string]bool{}}
				stuckBytes := 32 << 20 // past the gRPC queue and the target's socket buffers
				if credit {
					st.md = metadata.Pairs(dataplane.CreditHeader, strconv.Itoa(tcpDataWindow))
					stuckBytes = tcpDataWindow // all the agent's window allows
				}
				targets := &memTargets{}
				t.Cleanup(targets.closeUnread)
				ctx, cancel := context.WithCancel(context.Background())
				done := make(chan error, 1)
				go func() {
					done <- serveTCPStream(ctx, st, sessionTargets{stall: stall, dial: targets.dial}, nil, nil, slog.New(slog.DiscardHandler), nil, nil)
				}()
				defer func() { cancel(); close(st.stop); <-done }()
				sink, stuck := "127.0.0.1:1", "127.0.0.1:2" // the stuck target is never read
				got := targets.sink(sink, 1<<20)
				go func() {
					st.feed(&pb.TCPData{SessionId: "stuck", TargetAddr: stuck, Open: true})
					chunk := make([]byte, 64<<10)
					for sent := 0; sent < stuckBytes; sent += len(chunk) {
						st.feed(&pb.TCPData{SessionId: "stuck", Data: chunk})
					}
					st.feed(&pb.TCPData{SessionId: "other", TargetAddr: sink, Open: true})
					for range 16 {
						st.feed(&pb.TCPData{SessionId: "other", Data: chunk})
					}
				}()
				// Bounds only against a hang.
				select {
				case <-got:
				case <-bubbleAfter(time.Minute):
					t.Fatal("another session got nothing beside a stuck target: the receive loop waits on it")
				}
				if credit {
					if st.wasClosed("stuck") {
						t.Fatal("stuck session closed; want reset only without credit")
					}
					return
				}
				// Its close reaches the stream after the reset, which may come
				// after the other session's bytes reached their target.
				for deadline := time.Now().Add(time.Minute); !st.wasClosed("stuck"); bubbleSleep(time.Millisecond) {
					if time.Now().After(deadline) {
						t.Fatal("stuck session not closed; want reset without credit")
					}
				}
			})
		})
	}
}

// TestTCPTunnelCreditRefusesARelayPastTheWindow: a relay that sends a
// session more than the agent's window ends the stream. The bytes past
// the window come in the frame that fills it: a window split over two
// frames is a race the test lost (1 hang in about 4,000
// runs on Linux), since the session's pump may take the first frame into
// the target's socket buffer and acknowledge it (Credit.Consumed) before
// the receive loop reads the second, which is then within the window.
func TestTCPTunnelCreditRefusesARelayPastTheWindow(t *testing.T) {
	t.Parallel()
	st := &fakeRelayStream{in: make(chan *pb.TCPData, 4), stop: make(chan struct{}), closed: map[string]bool{},
		md: metadata.Pairs(dataplane.CreditHeader, strconv.Itoa(tcpDataWindow))}
	st.in <- &pb.TCPData{SessionId: "s", TargetAddr: stuckTarget(t), Open: true}
	st.in <- &pb.TCPData{SessionId: "s", Data: make([]byte, tcpDataWindow+1)}
	err := serveTCPStream(context.Background(), st, sessionTargets{}, nil, nil, slog.New(slog.DiscardHandler), nil, nil)
	if err == nil {
		t.Fatal("a relay past the window kept its stream")
	}
}

// TestTCPTunnelStreamLossResetsTargets: a session whose stream ends under
// it (the relay or the path to it lost: no close, no half close from the
// relay) resets its target, never ends it cleanly: the target must not
// take the client's bytes it got for the whole stream. Before the fix the
// stream's end closed the target's connection with a FIN.
func TestTCPTunnelStreamLossResetsTargets(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		targets := &memTargets{}
		got, end := targets.endsOf(memTargetAddr)
		st := &fakeRelayStream{in: make(chan *pb.TCPData), stop: make(chan struct{}), closed: map[string]bool{}}
		done := make(chan error, 1)
		go func() {
			done <- serveTCPStream(context.Background(), st, sessionTargets{dial: targets.dial}, nil, nil, slog.New(slog.DiscardHandler), nil, nil)
		}()
		st.feed(&pb.TCPData{SessionId: "s", TargetAddr: memTargetAddr, Open: true})
		st.feed(&pb.TCPData{SessionId: "s", Data: []byte("part of an upload")})
		select {
		case <-got:
		case <-bubbleAfter(10 * time.Second):
			t.Fatal("the target got nothing")
		}
		close(st.stop) // the stream ends under the session
		<-done
		select {
		case err := <-end:
			if err == nil {
				t.Fatal("the target read a clean end after the stream ended under its session")
			}
		case <-bubbleAfter(10 * time.Second):
			t.Fatal("the target's connection did not end with the stream")
		}
	})
}

// The relay's abort of a session (TCPData.abort: its client's connection
// was cut) reaches the target as a reset, never a clean end (relay-core
// spec/README.md finding 15; spec/AgentLink.tla AbortTyped, mutant
// relay-abort-as-eof).
func TestTCPTunnelRelayAbortResetsTarget(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		targets := &memTargets{}
		got, end := targets.endsOf(memTargetAddr)
		st := &fakeRelayStream{in: make(chan *pb.TCPData), stop: make(chan struct{}), closed: map[string]bool{}}
		done := make(chan error, 1)
		go func() {
			done <- serveTCPStream(context.Background(), st, sessionTargets{dial: targets.dial}, nil, nil, slog.New(slog.DiscardHandler), nil, nil)
		}()
		st.feed(&pb.TCPData{SessionId: "s", TargetAddr: memTargetAddr, Open: true})
		st.feed(&pb.TCPData{SessionId: "s", Data: []byte("part of an upload")})
		select {
		case <-got:
		case <-bubbleAfter(10 * time.Second):
			t.Fatal("the target got nothing")
		}
		st.feed(&pb.TCPData{SessionId: "s", Close: true, Abort: true})
		select {
		case err := <-end:
			if err == nil {
				t.Fatal("the target read a clean end after the relay aborted its session")
			}
		case <-bubbleAfter(10 * time.Second):
			t.Fatal("the target's connection did not end with the abort")
		}
		close(st.stop)
		<-done
	})
}
