// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relay/client/connend"
	"github.com/nfltr/nfltr/relay/client/nf1"
	"github.com/nfltr/nfltr/relay/proto/pb"
	"github.com/nfltr/nfltr/relay/proto/wire/agentservices"
	"github.com/nfltr/nfltr/relay/proto/wire/agentwire"
	"github.com/nfltr/nfltr/relay/proto/wire/dataplane"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

// moveRelay hands each ConnectHTTP stream to the test.
type moveRelay struct {
	pb.UnimplementedDispatcherServer
	streams chan grpc.BidiStreamingServer[pb.HTTPProxyResponse, pb.HTTPProxyRequest]
	refuse  atomic.Bool  // refuse every further stream
	refuseN atomic.Int32 // refuse this many further streams
	// refuseErr, when set, is what a refused stream ends with (else Unavailable).
	refuseErr error
	// ends, when set, gets each stream's end: closing it ends the stream,
	// as the relay ends one the agent moved off.
	ends   chan chan struct{}
	endErr error // what a stream ended through ends returns
	// stall: further streams get no headers until the agent gives up
	// on them; each one given up is sent on stalled.
	stall   atomic.Bool
	stalled chan struct{}
	// closed, when set, gets one event per relay-side connection closed.
	closed chan struct{}
}

func (f *moveRelay) ConnectHTTP(stream grpc.BidiStreamingServer[pb.HTTPProxyResponse, pb.HTTPProxyRequest]) error {
	if f.refuse.Load() || f.refuseN.Add(-1) >= 0 {
		if f.refuseErr != nil {
			return f.refuseErr
		}
		return status.Error(codes.Unavailable, "no replica")
	}
	if f.stall.Load() {
		<-stream.Context().Done()
		f.stalled <- struct{}{}
		return nil
	}
	_ = stream.SendHeader(metadata.Pairs(append(agentwire.WelcomePairs("v-test"), "x-resolved-agent-id", "resolved")...))
	f.streams <- stream
	if f.ends != nil {
		end := make(chan struct{})
		f.ends <- end
		select {
		case <-stream.Context().Done():
		case <-end:
		}
		return f.endErr
	}
	<-stream.Context().Done()
	return nil
}

func recvNonHeartbeat(t *testing.T, s grpc.BidiStreamingServer[pb.HTTPProxyResponse, pb.HTTPProxyRequest]) (*pb.HTTPProxyResponse, error) {
	t.Helper()
	for {
		m, err := s.Recv()
		if err != nil || m.GetResponse() != nil || m.GetMove() != pb.Move_MOVE_UNSPECIFIED {
			return m, err
		}
	}
}

// TestAgentMovesMakeBeforeBreak: on MOVE_RECONNECT the agent opens a new
// stream before it tells the old one MOVE_CONNECTED; a request the relay
// sent on the old stream before MOVE_DONE is answered there, and only then
// does the agent close the old stream, without redialling again.
func TestAgentMovesMakeBeforeBreak(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		settleAtEnd(t)
		backend := memHTTPServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			pause(300 * time.Millisecond) // in flight across MOVE_DONE
			_, _ = io.WriteString(w, "answered")
		}))
		f := &moveRelay{streams: make(chan grpc.BidiStreamingServer[pb.HTTPProxyResponse, pb.HTTPProxyRequest], 4)}
		n, stop := startMemMoveRelay(t, f)
		defer stop()
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		a := newMemAgent(n, Config{AgentID: "mover", Retries: 3, Logger: slog.New(slog.DiscardHandler), Routes: []Route{{Backend: "http://backend"}}, dialBackend: backend.DialContext})
		if err := a.Connect(ctx); err != nil {
			t.Fatal(err)
		}
		old := nextStream(t, f, "first connection")
		if md, _ := metadata.FromIncomingContext(old.Context()); len(md.Get(agentwire.MoveKey)) == 0 || md.Get(agentwire.MoveKey)[0] != "1" {
			t.Fatalf("agent did not advertise %s: %v", agentwire.MoveKey, md)
		}

		if err := old.Send(&pb.HTTPProxyRequest{Move: pb.Move_MOVE_RECONNECT}); err != nil {
			t.Fatal(err)
		}
		newStream := nextStream(t, f, "new connection")
		m, err := recvNonHeartbeat(t, old)
		if err != nil || m.GetMove() != pb.Move_MOVE_CONNECTED {
			t.Fatalf("old stream: got %v %v, want MOVE_CONNECTED after the new stream opened", m, err)
		}
		// A request already routed to the old stream, then MOVE_DONE.
		if err := old.Send(newTestProxyRequest(http.MethodGet, "/x")); err != nil {
			t.Fatal(err)
		}
		if err := old.Send(&pb.HTTPProxyRequest{Move: pb.Move_MOVE_DONE}); err != nil {
			t.Fatal(err)
		}
		m, err = recvNonHeartbeat(t, old)
		if err != nil || string(m.GetResponse().GetPayload()) != "answered" {
			t.Fatalf("in-flight request on the old stream: got %v %v, want its answer", m, err)
		}
		if m, err := recvNonHeartbeat(t, old); err != io.EOF {
			t.Fatalf("old stream after its last answer: got %v %v, want the agent to close it (EOF)", m, err)
		}
		select {
		case <-f.streams:
			t.Fatal("agent redialled after the move")
		case <-after(t, 500*time.Millisecond):
		}
		// The new stream serves.
		if err := newStream.Send(newTestProxyRequest(http.MethodGet, "/y")); err != nil {
			t.Fatal(err)
		}
		if m, err := recvNonHeartbeat(t, newStream); err != nil || string(m.GetResponse().GetPayload()) != "answered" {
			t.Fatalf("new stream: got %v %v", m, err)
		}
		if r := a.Stats().Reconnects; r.Move != 1 || r.Lost+r.Drain != 0 {
			t.Fatalf("reconnects %+v, want one move", r)
		}
	})
}

// TestAgentStaysWhenMoveFails: when the new connection cannot be made the
// agent keeps serving the old stream (until the relay lets it go).
func TestAgentStaysWhenMoveFails(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		settleAtEnd(t)
		backend := memHTTPServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "answered") }))
		f := &moveRelay{streams: make(chan grpc.BidiStreamingServer[pb.HTTPProxyResponse, pb.HTTPProxyRequest], 4)}
		n, stop := startMemMoveRelay(t, f)
		defer stop()
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		a := newMemAgent(n, Config{AgentID: "stayer", Retries: 1, Logger: slog.New(slog.DiscardHandler), Routes: []Route{{Backend: "http://backend"}}, dialBackend: backend.DialContext})
		if err := a.Connect(ctx); err != nil {
			t.Fatal(err)
		}
		old := nextStream(t, f, "first connection")
		f.refuse.Store(true) // every further connect fails
		if err := old.Send(&pb.HTTPProxyRequest{Move: pb.Move_MOVE_RECONNECT}); err != nil {
			t.Fatal(err)
		}
		pause(300 * time.Millisecond)
		if err := old.Send(newTestProxyRequest(http.MethodGet, "/x")); err != nil {
			t.Fatal(err)
		}
		if m, err := recvNonHeartbeat(t, old); err != nil || string(m.GetResponse().GetPayload()) != "answered" {
			t.Fatalf("old stream after a failed move: got %v %v, want it still served", m, err)
		}
	})
}

// TestAgentMovesWhenAskedAgainAfterAFailedMove: a move whose tries were
// all refused (a load balancer that still hands new connections to the
// replica moving the agent) leaves the agent on its old stream; when the
// relay asks again (its stay ended: relay-core spec/README.md finding 52)
// the agent dials again and moves.
func TestAgentMovesWhenAskedAgainAfterAFailedMove(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		settleAtEnd(t)
		f := &moveRelay{streams: make(chan grpc.BidiStreamingServer[pb.HTTPProxyResponse, pb.HTTPProxyRequest], 4)}
		n, stop := startMemMoveRelay(t, f)
		defer stop()
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		failed := make(chan struct{}, 1)
		logs := slog.New(slog.NewTextHandler(writerFunc(func(p []byte) (int, error) {
			if strings.Contains(string(p), "the new connection failed") {
				failed <- struct{}{}
			}
			return len(p), nil
		}), nil))
		a := newMemAgent(n, Config{AgentID: "mover", Retries: 1, Logger: logs})
		a.moveRetryFor = 300 * time.Millisecond
		if err := a.Connect(ctx); err != nil {
			t.Fatal(err)
		}
		old := nextStream(t, f, "first connection")
		f.refuse.Store(true)
		if err := old.Send(&pb.HTTPProxyRequest{Move: pb.Move_MOVE_RECONNECT}); err != nil {
			t.Fatal(err)
		}
		<-failed // every try of the first move refused
		f.refuse.Store(false)
		if err := old.Send(&pb.HTTPProxyRequest{Move: pb.Move_MOVE_RECONNECT}); err != nil {
			t.Fatal(err)
		}
		nextStream(t, f, "new connection on the second ask")
		if m, err := recvNonHeartbeat(t, old); err != nil || m.GetMove() != pb.Move_MOVE_CONNECTED {
			t.Fatalf("old stream: got %v %v, want MOVE_CONNECTED", m, err)
		}
		if r := a.Stats().Reconnects; r.Move != 2 {
			t.Fatalf("reconnects %+v, want two moves", r)
		}
	})
}

// writerFunc is an io.Writer.
type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

// TestAgentMoveRetriesRefusedConnections: a move's new connection that a
// replica refuses (it landed on the replica moving it, or on another one
// above the fleet's mean, which refuse new agents) is tried again, so the
// agent still moves make-before-break: one MOVE_CONNECTED, after the
// refusals.
func TestAgentMoveRetriesRefusedConnections(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		settleAtEnd(t)
		f := &moveRelay{streams: make(chan grpc.BidiStreamingServer[pb.HTTPProxyResponse, pb.HTTPProxyRequest], 4)}
		n, stop := startMemMoveRelay(t, f)
		defer stop()
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		a := newMemAgent(n, Config{AgentID: "mover", Retries: 3, Logger: slog.New(slog.DiscardHandler)})
		// The retries, not the move's window (moveRetryFor, which a starved
		// machine's three attempts can outlast) are what this checks.
		a.moveRetryFor = time.Minute
		if err := a.Connect(ctx); err != nil {
			t.Fatal(err)
		}
		old := nextStream(t, f, "first connection")
		f.refuseN.Store(3)
		if err := old.Send(&pb.HTTPProxyRequest{Move: pb.Move_MOVE_RECONNECT}); err != nil {
			t.Fatal(err)
		}
		nextStream(t, f, "new connection after three refusals")
		if m, err := recvNonHeartbeat(t, old); err != nil || m.GetMove() != pb.Move_MOVE_CONNECTED {
			t.Fatalf("old stream: got %v %v, want MOVE_CONNECTED", m, err)
		}
	})
}

// TestRevokedAgentStopsDuringAMove: a move's new connection the relay
// refuses Unauthenticated (the key was revoked) ends the agent at once with
// FatalAuth, not after moveRetryFor of retries; on MOVE_RECONNECT and on a
// let-go end (the revocation's cut seen as Canceled before the TCP tunnel's
// Unauthenticated). The relay's Revocation.tla model,
// NoRetryAfterRefusal.
func TestRevokedAgentStopsDuringAMove(t *testing.T) {
	t.Parallel()
	for _, letGo := range []bool{false, true} {
		t.Run(fmt.Sprintf("letGo=%v", letGo), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				settleAtEnd(t)
				f := &moveRelay{
					streams:   make(chan grpc.BidiStreamingServer[pb.HTTPProxyResponse, pb.HTTPProxyRequest], 4),
					refuseErr: status.Error(codes.Unauthenticated, "unknown credential"),
				}
				if letGo {
					f.ends = make(chan chan struct{}, 4)
					f.endErr = status.Error(codes.Canceled, "Canceled")
				}
				n, stop := startMemMoveRelay(t, f)
				defer stop()
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				a := newMemAgent(n, Config{AgentID: "revoked", Retries: 3, Logger: slog.New(slog.DiscardHandler)})
				a.moveRetryFor = time.Hour // only a fatal stop ends the move within the test
				if err := a.Connect(ctx); err != nil {
					t.Fatal(err)
				}
				old := nextStream(t, f, "first connection")
				f.refuse.Store(true)
				if letGo {
					close(<-f.ends)
				} else if err := old.Send(&pb.HTTPProxyRequest{Move: pb.Move_MOVE_RECONNECT}); err != nil {
					t.Fatal(err)
				}
				select {
				case <-a.Done():
				case <-after(t, 30*time.Second): // a hang: moveRetryFor is an hour
					t.Fatal("the revoked agent did not stop: the move retried a refusal")
				}
				if c := connend.FatalClass(a.Err()); c != connend.FatalAuth {
					t.Fatalf("Err %v: class %v, want FatalAuth", a.Err(), c)
				}
			})
		})
	}
}

func startMoveRelay(t *testing.T, f *moveRelay) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := grpc.NewServer()
	pb.RegisterDispatcherServer(srv, f)
	if f.closed != nil {
		ln = closeWatchListener{ln, f.closed}
	}
	go func() { _ = srv.Serve(ln) }()
	return ln.Addr().String(), srv.Stop
}

// startMemMoveRelay is startMoveRelay on an in-memory relay network
// (agents reach it through newMemAgent), for a synctest bubble.
func startMemMoveRelay(t *testing.T, f *moveRelay) (*relayNet, func()) {
	t.Helper()
	n := &relayNet{}
	l := newMemListener()
	n.mu.Lock()
	n.l = l
	n.mu.Unlock()
	srv := grpc.NewServer()
	pb.RegisterDispatcherServer(srv, f)
	var ln net.Listener = l
	if f.closed != nil {
		ln = closeWatchListener{ln, f.closed}
	}
	go func() { _ = srv.Serve(ln) }()
	return n, srv.Stop
}

func nextStream(t *testing.T, f *moveRelay, what string) grpc.BidiStreamingServer[pb.HTTPProxyResponse, pb.HTTPProxyRequest] {
	t.Helper()
	select {
	case s := <-f.streams:
		return s
	case <-after(t, 30*time.Second): // a hang: a starved machine takes seconds
		t.Fatalf("%s: no stream within 30 s", what)
		return nil
	}
}

// TestReplacedConnectionWaitsForItsTCPSessions: a connection another process
// took over (a rolling update's new pod: same agent ID and key) stays open
// until the TCP sessions it carries ended, as a connection the agent moved
// off does; other ends close it at once. The relay-side guard is
// nfltr-relay's TestTakeoverLetsOpenSessionsFinish.
func TestReplacedConnectionWaitsForItsTCPSessions(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		settleAtEnd(t)
		replaced := status.Error(codes.FailedPrecondition, "this session was replaced by a newer one with the same agent ID and key")
		for err, want := range map[error]bool{
			errMoved:                                true,
			fmt.Errorf("recv: %w", replaced):        true,
			status.Error(codes.Unavailable, "gone"): false,
			io.EOF:                                  false,
		} {
			if got := waitsForTCPSessions(err); got != want {
				t.Errorf("waitsForTCPSessions(%v) = %v, want %v", err, got, want)
			}
		}
		g := &tcpStreamGrowth{}
		g.active.Store(1)
		done := make(chan struct{})
		go func() { g.waitIdle(t.Context()); close(done) }()
		select {
		case <-done:
			t.Fatal("waitIdle returned while a session was open")
		case <-after(t, moveTCPQuiet+200*time.Millisecond):
		}
		g.active.Store(0)
		select {
		case <-done:
		case <-after(t, 5*time.Second):
			t.Fatal("waitIdle did not return once the last session ended")
		}
	})
}

// TestDrainContexts: with a drain, a stop (ctx ending) leaves the TCP
// tunnel's contexts and the cycle's running, with their values, until the
// cycle ends; without one they are ctx and streamCtx. End to end (nfltr up
// SIGTERM: the open session runs to its end, the agent leaves the relay at
// once): nfltr connect conformance TestAgentDrain.
func TestDrainContexts(t *testing.T) {
	t.Parallel()
	type key struct{}
	ctx, stop := context.WithCancel(context.Background())
	streamCtx := context.WithValue(ctx, key{}, "md")
	tcpCtx, tcpStreamCtx, cycleCtx, end := drainContexts(ctx, streamCtx, time.Second)
	stop()
	if tcpCtx.Err() != nil || tcpStreamCtx.Err() != nil || cycleCtx.Err() != nil {
		t.Fatal("a stop ended the drain's contexts")
	}
	if tcpStreamCtx.Value(key{}) != "md" {
		t.Fatal("the TCP stream's context lost the stream's values")
	}
	end()
	if tcpCtx.Err() == nil || tcpStreamCtx.Err() == nil {
		t.Fatal("end left the drain's contexts running")
	}
	ctx2, stop2 := context.WithCancel(context.Background())
	if c, s, cy, _ := drainContexts(ctx2, ctx2, 0); c != ctx2 || s != ctx2 || cy != ctx2 {
		t.Fatal("no drain: want ctx and streamCtx as they are")
	}
	stop2()
}

type closeWatchListener struct {
	net.Listener
	closed chan struct{}
}

func (l closeWatchListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &closeWatchConn{Conn: c, closed: l.closed}, nil
}

type closeWatchConn struct {
	net.Conn
	once   sync.Once
	closed chan struct{}
}

func (c *closeWatchConn) Close() error {
	c.once.Do(func() { c.closed <- struct{}{} })
	return c.Conn.Close()
}

// TestMoveGivesUpAStalledConnection: a move's new connection that the
// relay neither accepts nor refuses (a dial through a stalled path) is
// given up within moveRetryFor, as the relay gives up the move, and the
// agent keeps serving the old stream. Before: moveConnect waited on it for
// the agent's lifetime.
func TestMoveGivesUpAStalledConnection(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		settleAtEnd(t)
		backend := memHTTPServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "answered") }))
		f := &moveRelay{streams: make(chan grpc.BidiStreamingServer[pb.HTTPProxyResponse, pb.HTTPProxyRequest], 4), stalled: make(chan struct{}, 4)}
		n, stop := startMemMoveRelay(t, f)
		defer stop()
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		a := newMemAgent(n, Config{AgentID: "mover", Retries: 3, Logger: slog.New(slog.DiscardHandler), Routes: []Route{{Backend: "http://backend"}}, dialBackend: backend.DialContext})
		a.moveRetryFor = 500 * time.Millisecond
		if err := a.Connect(ctx); err != nil {
			t.Fatal(err)
		}
		old := nextStream(t, f, "first connection")
		f.stall.Store(true)
		if err := old.Send(&pb.HTTPProxyRequest{Move: pb.Move_MOVE_RECONNECT}); err != nil {
			t.Fatal(err)
		}
		select {
		case <-f.stalled:
		case <-after(t, 5*time.Second):
			t.Fatal("the stalled move connection was not given up within 5 s (moveRetryFor 500 ms)")
		}
		if err := old.Send(newTestProxyRequest(http.MethodGet, "/x")); err != nil {
			t.Fatal(err)
		}
		if m, err := recvNonHeartbeat(t, old); err != nil || string(m.GetResponse().GetPayload()) != "answered" {
			t.Fatalf("old stream after a given-up move: got %v %v, want it still served", m, err)
		}
	})
}

// TestRelayLetGoConnectsBeforeClosing: a connection the relay lets go
// without a move (a leaving replica that gave up moving the agent ends
// ConnectHTTP Canceled; a graceful stop) is not closed at once, which cut
// its TCP sessions: the agent connects again first and closes the old
// connection once its TCP sessions ended (waitIdle), as after a move.
func TestRelayLetGoConnectsBeforeClosing(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		settleAtEnd(t)
		f := &moveRelay{
			streams: make(chan grpc.BidiStreamingServer[pb.HTTPProxyResponse, pb.HTTPProxyRequest], 4),
			ends:    make(chan chan struct{}, 4),
			endErr:  status.Error(codes.Canceled, "Canceled"), // the relay's errServerRestarting on ConnectHTTP
			closed:  make(chan struct{}, 4),
		}
		n, stop := startMemMoveRelay(t, f)
		defer stop()
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		a := newMemAgent(n, Config{AgentID: "let-go", Retries: 3, Logger: slog.New(slog.DiscardHandler)})
		if err := a.Connect(ctx); err != nil {
			t.Fatal(err)
		}
		nextStream(t, f, "first connection")
		close(<-f.ends)
		nextStream(t, f, "new connection")
		select {
		case <-f.closed:
			t.Fatal("the old connection closed before the agent connected again")
		default:
		}
		select {
		case <-f.closed:
		case <-after(t, 5*time.Second):
			t.Fatal("the old connection was not closed once it carried no TCP session")
		}
		for err, want := range map[error]bool{
			nil:                                      true,
			io.EOF:                                   true,
			status.Error(codes.Canceled, "x"):        true,
			status.Error(codes.Unauthenticated, "x"): false,
		} {
			if got := relayLetGo(err); got != want {
				t.Errorf("relayLetGo(%v) = %v, want %v", err, got, want)
			}
		}
	})
}

// TestAgentStaysConnectedAcrossAMove: Connected is true while the agent
// holds an accepted connection, also after the relay ended the old one of a
// make-before-break move (the new one was accepted first), and false once
// the agent stopped. A flag set by each WithConnected call and cleared by
// its Done read false here: the old connection's Done closes last.
func TestAgentStaysConnectedAcrossAMove(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		settleAtEnd(t)
		f := &moveRelay{
			streams: make(chan grpc.BidiStreamingServer[pb.HTTPProxyResponse, pb.HTTPProxyRequest], 4),
			ends:    make(chan chan struct{}, 4),
			endErr:  status.Error(codes.Unavailable, "server restarting"),
		}
		n, stop := startMemMoveRelay(t, f)
		defer stop()
		dones := make(chan (<-chan struct{}), 4)
		a := newMemAgent(n, Config{AgentID: "mover", Retries: 3, Logger: slog.New(slog.DiscardHandler)},
			WithConnected(func(c Connection) (*Tunnel, error) { dones <- c.Done; return nil, nil }))
		if a.Connected() {
			t.Fatal("Connected before Connect")
		}
		if err := a.Connect(context.Background()); err != nil {
			t.Fatal(err)
		}
		if !a.Connected() {
			t.Fatal("not Connected after Connect")
		}
		old, oldEnd, oldDone := nextStream(t, f, "first connection"), <-f.ends, <-dones
		if err := old.Send(&pb.HTTPProxyRequest{Move: pb.Move_MOVE_RECONNECT}); err != nil {
			t.Fatal(err)
		}
		nextStream(t, f, "new connection")
		if m, err := recvNonHeartbeat(t, old); err != nil || m.GetMove() != pb.Move_MOVE_CONNECTED {
			t.Fatalf("old stream: got %v %v, want MOVE_CONNECTED", m, err)
		}
		close(oldEnd) // the old relay ends the stream, as a restarting one does
		select {
		case <-oldDone:
		case <-after(t, 10*time.Second):
			t.Fatal("the old connection did not end")
		}
		if !a.Connected() {
			t.Fatal("not Connected after the old connection of a move ended")
		}
		a.Close()
		if a.Connected() {
			t.Fatal("Connected after Close")
		}
	})
}

// TestCloseEndsEveryConnection: once Close returns, every connection the
// agent held has ended (its Done is closed) and Connected is false, also the
// old connection of a move the relay had not ended yet. Close waited only for
// the reconnect loop, which returned on the current cycle's result before
// that cycle's deferred live decrement and before the old cycle at all.
func TestCloseEndsEveryConnection(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		settleAtEnd(t)
		for i := range 20 {
			f := &moveRelay{
				streams: make(chan grpc.BidiStreamingServer[pb.HTTPProxyResponse, pb.HTTPProxyRequest], 4),
				ends:    make(chan chan struct{}, 4),
			}
			n, stop := startMemMoveRelay(t, f)
			dones := make(chan (<-chan struct{}), 4)
			a := newMemAgent(n, Config{AgentID: "mover", Retries: 3, Logger: slog.New(slog.DiscardHandler)},
				WithConnected(func(c Connection) (*Tunnel, error) { dones <- c.Done; return nil, nil }))
			if err := a.Connect(context.Background()); err != nil {
				t.Fatal(err)
			}
			old := nextStream(t, f, "first connection")
			if err := old.Send(&pb.HTTPProxyRequest{Move: pb.Move_MOVE_RECONNECT}); err != nil {
				t.Fatal(err)
			}
			nextStream(t, f, "new connection")
			if m, err := recvNonHeartbeat(t, old); err != nil || m.GetMove() != pb.Move_MOVE_CONNECTED {
				t.Fatalf("old stream: got %v %v, want MOVE_CONNECTED", m, err)
			}
			a.Close()
			if a.Connected() {
				t.Fatalf("run %d: Connected after Close", i)
			}
			for range 2 {
				select {
				case <-<-dones:
				default:
					t.Fatalf("run %d: a connection's Done is open after Close", i)
				}
			}
			stop()
		}
	})
}

// TestWaitIdleDrainsOnStop: a stop while a connection that ended (moved
// off, taken over) still carries a TCP session drains it for Config.Drain,
// as on a live connection, instead of cutting it at once (a rolling
// update's old pod cut its open streams at SIGTERM); the drain bounds the
// wait; without a drain the stop ends it.
func TestWaitIdleDrainsOnStop(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		settleAtEnd(t)
		stopped, stop := context.WithCancel(t.Context())
		stop()
		g := &tcpStreamGrowth{}
		g.active.Store(1)
		done := make(chan struct{})
		go func() {
			g.waitIdleDraining(stopped, time.Minute, time.Time{}, slog.New(slog.DiscardHandler))
			close(done)
		}()
		select {
		case <-done:
			t.Fatal("a stop cut the open session at once, want it drained")
		case <-after(t, moveTCPQuiet+200*time.Millisecond):
		}
		g.active.Store(0)
		select {
		case <-done:
		case <-after(t, 5*time.Second):
			t.Fatal("the drain did not end once the last session ended")
		}
		g.active.Store(1)
		start := time.Now()
		g.waitIdleDraining(stopped, 200*time.Millisecond, time.Time{}, slog.New(slog.DiscardHandler))
		if d := time.Since(start); d < 200*time.Millisecond || d > 10*time.Second {
			t.Fatalf("a drain of 200ms with a session open waited %s", d)
		}
		start = time.Now()
		g.waitIdleDraining(stopped, 0, time.Time{}, slog.New(slog.DiscardHandler))
		if d := time.Since(start); d > 5*time.Second {
			t.Fatalf("no drain: a stop ended the wait after %s, want at once", d)
		}
	})
}

// TestStopDrainsAsLongAsItSays (spec/AgentStop.tla NoEarlyReset, mutant
// drain-capped): a stop leaves the session open through the agent running
// for all of Config.Drain, also one longer than moveTCPBound, on a live
// connection and on one that ended before the stop (taken over, moved
// off), whose drain counts from the stop. Before, each was cut 30 s after
// it began to wait, whatever nfltr up --drain said.
func TestStopDrainsAsLongAsItSays(t *testing.T) {
	t.Parallel()
	const drain = 2 * time.Minute
	for _, tc := range []struct {
		name string
		stop time.Duration // the stop, after the connection's end; negative: none
		want time.Duration // how long the open session runs
	}{
		{"stopped at the end", 0, drain},
		{"stopped shortly before the bound", moveTCPBound - time.Second, moveTCPBound - time.Second + drain},
		{"not stopped", -1, moveTCPBound},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				ctx, stop := context.WithCancel(t.Context())
				defer stop()
				if tc.stop >= 0 {
					time.AfterFunc(tc.stop, stop)
				}
				g := &tcpStreamGrowth{}
				g.active.Store(1)
				start := time.Now()
				g.waitIdleDraining(ctx, drain, time.Time{}, slog.New(slog.DiscardHandler))
				if d := time.Since(start); d < tc.want || d > tc.want+time.Second {
					t.Errorf("the open session was cut after %s, want %s", d, tc.want)
				}
			})
		})
	}
	t.Run("a live connection", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			f := &drainRelay{moveRelay: moveRelay{streams: make(chan grpc.BidiStreamingServer[pb.HTTPProxyResponse, pb.HTTPProxyRequest], 1)}, ended: make(chan struct{})}
			n := &relayNet{}
			defer startMemRelay(n, f)()
			q := NewSessionQueue(0)
			defer q.Close() //nolint:errcheck
			table, err := NewServiceTable([]Service{{Name: "svc", Kind: agentservices.TCP, Queue: q}})
			if err != nil {
				t.Fatal(err)
			}
			ctx, stop := context.WithCancel(context.Background())
			defer stop()
			a := newMemAgent(n, Config{AgentID: "drains", Drain: drain, Logger: slog.New(slog.DiscardHandler)},
				WithConnected(func(Connection) (*Tunnel, error) { return &Tunnel{Services: table}, nil }))
			if err := a.Connect(ctx); err != nil {
				t.Fatal(err)
			}
			if _, err := q.Accept(); err != nil { // the open session: neither end closes it
				t.Fatal(err)
			}
			stopped := time.Now()
			stop()
			arrives(t, f.ended, "the end of the open session")
			if d := time.Since(stopped); d < drain || d > drain+time.Second {
				t.Errorf("the agent left its open session %s after the stop, want %s", d, drain)
			}
			arrives(t, a.Done(), "the agent's stop")
		})
	})
}

// TestAStopDoesNotWaitForAWatch: the one session left at an agent's stop is
// a client's watch, which lasts as long as that client's share: the agent
// ends it and leaves at once, not when its drain is over.
func TestAStopDoesNotWaitForAWatch(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := &drainRelay{moveRelay: moveRelay{streams: make(chan grpc.BidiStreamingServer[pb.HTTPProxyResponse, pb.HTTPProxyRequest], 1)}, ended: make(chan struct{})}
		n := &relayNet{}
		defer startMemRelay(n, f)()
		q := NewSessionQueue(0)
		defer q.Close() //nolint:errcheck
		lis, _, err := nf1.Mint("relay.example")
		if err != nil {
			t.Fatal(err)
		}
		table, err := newServiceTable([]Service{{Name: "svc", Kind: agentservices.TCP, Queue: q},
			{Name: "share", Kind: agentservices.TCP, Target: memEchoTarget, E2EE: agentservices.E2EEOn, NF1: lis, Direct: DirectOn}}, newMemHost().listen(t))
		if err != nil {
			t.Fatal(err)
		}
		d := table.directServer()
		defer closeTestDirect(d)
		ctx, stop := context.WithCancel(context.Background())
		defer stop()
		a := newMemAgent(n, Config{AgentID: "drains", Drain: 2 * time.Minute, Logger: slog.New(slog.DiscardHandler)},
			WithConnected(func(Connection) (*Tunnel, error) { return &Tunnel{Services: table}, nil }))
		if err := a.Connect(ctx); err != nil {
			t.Fatal(err)
		}
		s, err := q.Accept()
		if err != nil {
			t.Fatal(err)
		}
		word, _ := d.watches.add()
		go func() { // the session is the watch's (directServer.watch)
			for range word { //nolint:revive // until it is cut
			}
			_ = s.(interface{ Reset() error }).Reset() // whole, as the watch's stream closes
		}()
		stopped := time.Now()
		stop()
		arrives(t, a.Done(), "the agent's stop")
		if took := time.Since(stopped); took > 5*time.Second {
			t.Errorf("the agent stopped %v after it was told to, want at once: it waited for a watch", took)
		}
	})
}

// drainRelay opens one session on the agent's TCP stream and tells when
// that stream ended.
type drainRelay struct {
	moveRelay
	ended chan struct{}
}

func (f *drainRelay) ConnectTCP(stream grpc.BidiStreamingServer[pb.TCPData, pb.TCPData]) error {
	defer close(f.ended)
	_ = stream.SendHeader(metadata.Pairs(agentwire.WelcomePairs("v-test")...))
	if err := stream.Send(&pb.TCPData{SessionId: "s1", Open: true, TargetAddr: "svc"}); err != nil {
		return err
	}
	<-stream.Context().Done()
	return nil
}

// TestReplacedConnectionWaitsForDirectSessions (relay-core
// spec/Takeover.tla ReattachReachesHolder, mutant close-idle): a connection another process took over stays while this
// process still holds a session on a direct path (growth.held: the
// direct server's sessions not ended), since a re-attach of that session
// reaches this process only through it; it closes once they ended.
func TestReplacedConnectionWaitsForDirectSessions(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		settleAtEnd(t)
		d := &directServer{sessions: map[*directSession]struct{}{}}
		s := &directSession{}
		d.sessions[s] = struct{}{}
		g := &tcpStreamGrowth{held: d.holds}
		done := make(chan struct{})
		go func() { g.waitIdle(t.Context()); close(done) }()
		select {
		case <-done:
			t.Fatal("the replaced connection closed while a direct-path session was held")
		case <-after(t, moveTCPQuiet+200*time.Millisecond):
		}
		s.ended.Store(true)
		select {
		case <-done:
		case <-after(t, 5*time.Second):
			t.Fatal("the replaced connection stayed after its direct-path sessions ended")
		}
		if (*directServer)(nil).holds() {
			t.Fatal("no direct server holds a session")
		}
	})
}

// TestReconnectNamesItsProcess: an agent's first connection names its
// process, and each later one, after a loss or for a move, says that it is
// the same one coming again, so the relay can tell it that another process
// replaced it meanwhile (relay-core spec/Takeover.tla Reconnect). Told so at
// a reconnect it stops; told so at a move it keeps the connection it has,
// which hears it too.
func TestReconnectNamesItsProcess(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		settleAtEnd(t)
		f := &moveRelay{streams: make(chan grpc.BidiStreamingServer[pb.HTTPProxyResponse, pb.HTTPProxyRequest], 4), ends: make(chan chan struct{}, 4),
			endErr:    status.Error(codes.Unavailable, "lost"),
			refuseErr: status.Error(codes.FailedPrecondition, "this session was replaced by a newer one with the same agent ID and key")}
		n, stop := startMemMoveRelay(t, f)
		defer stop()
		a := newMemAgent(n, Config{AgentID: "again", Retries: 1, Logger: slog.New(slog.DiscardHandler)})
		if err := a.Connect(t.Context()); err != nil {
			t.Fatal(err)
		}
		var process string
		next := func(what string, again bool) grpc.BidiStreamingServer[pb.HTTPProxyResponse, pb.HTTPProxyRequest] {
			t.Helper()
			s := nextStream(t, f, what)
			md, _ := metadata.FromIncomingContext(s.Context())
			i := md.Get(agentwire.InstanceHeader)
			if len(i) != 1 || dataplane.ParseInstance(i).IsZero() || process != "" && i[0] != process {
				t.Fatalf("%s: process %q, want one, the same on each connection", what, i)
			}
			process = i[0]
			if got := len(md.Get(agentwire.ReconnectKey)) > 0; got != again {
				t.Fatalf("%s: comes again %v, want %v", what, got, again)
			}
			return s
		}
		next("the first connection", false)
		close(<-f.ends)
		s := next("after a loss", true)
		if err := s.Send(&pb.HTTPProxyRequest{Move: pb.Move_MOVE_RECONNECT}); err != nil {
			t.Fatal(err)
		}
		s = next("for a move", true)
		f.refuse.Store(true)
		if err := s.Send(&pb.HTTPProxyRequest{Move: pb.Move_MOVE_RECONNECT}); err != nil {
			t.Fatal(err)
		}
		pause(20 * time.Second)
		if !a.Connected() || a.Err() != nil {
			t.Fatalf("a move told that the process was replaced: connected %v, %v; want the connection kept", a.Connected(), a.Err())
		}
		<-f.ends // the connection it moved off
		close(<-f.ends)
		select {
		case <-a.Done():
		case <-after(t, time.Minute):
			t.Fatal("the agent goes on after the relay said that it was replaced")
		}
		if !connend.IsSessionReplaced(a.Err()) {
			t.Fatalf("the agent ended with %v, want the relay's word that it was replaced", a.Err())
		}
	})
}

// TestReplacedWhenLetGoStopsAtOnce: an agent whose connection the relay let
// go hears at its next one that another process replaced it. It has nothing
// to wait for but its sessions, and stops once they ended, not after the
// time a move has.
func TestReplacedWhenLetGoStopsAtOnce(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		settleAtEnd(t)
		f := &moveRelay{streams: make(chan grpc.BidiStreamingServer[pb.HTTPProxyResponse, pb.HTTPProxyRequest], 4), ends: make(chan chan struct{}, 4),
			refuseErr: status.Error(codes.FailedPrecondition, "this session was replaced by a newer one with the same agent ID and key")}
		n, stop := startMemMoveRelay(t, f)
		defer stop()
		a := newMemAgent(n, Config{AgentID: "again", Retries: 1, Logger: slog.New(slog.DiscardHandler)})
		if err := a.Connect(t.Context()); err != nil {
			t.Fatal(err)
		}
		nextStream(t, f, "the first connection")
		f.refuse.Store(true)
		began := time.Now()
		close(<-f.ends) // a clean end: the relay lets it go
		<-a.Done()
		if d := time.Since(began); d > 3*time.Second || !connend.IsSessionReplaced(a.Err()) {
			t.Fatalf("the agent ended after %s with %v, want the relay's word that it was replaced, at once", d, a.Err())
		}
	})
}
