// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package tunnelcli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nfltr/nfltr/internal/platform/stalltest"
	"github.com/nfltr/nfltr/relay/proto/pb"
	"github.com/nfltr/nfltr/relay/proto/wire/agentwire"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

// TestHTTPAgentMovesOffADrainingReplica: an nfltr http agent on a relay of
// two replicas behind one address, visited all along, while its replica
// drains (nfltr-relay v0.23+): the replica asks it to move
// (MOVE_RECONNECT), its new connection reaches the other replica, and it
// leaves the old one only once that one routes nothing more to it
// (make before break). No visit fails. An agent that does not move is let
// go when the drain window ends, failing the visits in flight and those
// until it is back.
func TestHTTPAgentMovesOffADrainingReplica(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(100 * time.Millisecond) // in flight across the move
		_, _ = io.WriteString(w, "ok")
	}))
	defer backend.Close()

	fleet := &replicaFleet{}
	a, b := fleet.start(t, "a"), fleet.start(t, "b")
	front := startFront(t, a.addr)

	ctx, cancel := context.WithCancel(context.Background())
	runDone := make(chan error, 1)
	cfg := &Config{Server: front.addr, AgentID: "web", Routes: backend.URL,
		Retries: 3, RetryWait: 1, Timeout: 5, HealthAddr: "127.0.0.1:0"}
	go func() { runDone <- Run(ctx, cfg) }()
	defer func() {
		cancel()
		select {
		case <-runDone:
		case <-stalltest.After(10 * time.Second):
			t.Error("Run did not return")
		}
	}()
	deadline := stalltest.NewDeadline(10 * time.Second)
	for fleet.owner() == nil {
		if deadline.Passed() {
			t.Fatal("the agent did not connect")
		}
		time.Sleep(10 * time.Millisecond)
	}

	var visits, failed atomic.Int64
	var firstErr atomic.Pointer[error]
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for v := range 4 {
		wg.Go(func() {
			for i := 0; ; i++ {
				select {
				case <-stop:
					return
				default:
				}
				visits.Add(1)
				if err := fleet.visit(fmt.Sprintf("v%d-%d", v, i)); err != nil {
					failed.Add(1)
					firstErr.CompareAndSwap(nil, &err)
				}
				time.Sleep(20 * time.Millisecond)
			}
		})
	}
	time.Sleep(500 * time.Millisecond)
	front.target.Store(&b.addr) // new connections reach the other replica
	// The window only bounds a hang: it ends long after an agent that
	// moves is off (a relay's own window is longer still). The test waits
	// for the move itself, not for a fixed time a starved machine outlasts
	// (a 1.5 s window cut a move still dialling under load).
	a.drain(30 * time.Second)
	deadline = stalltest.NewDeadline(30 * time.Second)
	for !fleet.movedOff("a") || visits.Load() < 50 {
		if deadline.Passed() {
			t.Fatalf("the agent did not move off replica a within 30s (%d visits)", visits.Load())
		}
		time.Sleep(10 * time.Millisecond)
	}
	close(stop)
	wg.Wait()

	if o := fleet.owner(); o == nil || o.replica != "b" {
		t.Fatalf("after the drain the agent is on %v, want replica b", o)
	}
	if n := failed.Load(); n > 0 {
		t.Fatalf("%d of %d visits failed during the drain (first: %v), want 0", n, visits.Load(), *firstErr.Load())
	}
	if visits.Load() < 50 {
		t.Fatalf("only %d visits", visits.Load())
	}
}

// TestReplicaOwnsAConnectionOnceItsHeaderIsOut: an agent acts on the
// stream's header (it reports itself connected, or tells its old replica it
// moved), so whoever asks the fleet from then on finds that connection.
func TestReplicaOwnsAConnectionOnceItsHeaderIsOut(t *testing.T) {
	t.Parallel()
	fleet := &replicaFleet{}
	s := &headerStream{ctx: t.Context(), onHeader: func() {
		// The lock held here makes the agent's side wait for the owner.
		if fleet.mu.TryLock() {
			defer fleet.mu.Unlock()
			if fleet.own == nil {
				t.Error("the agent has its header and the fleet no connection to it")
			}
		}
	}}
	if err := (&replica{name: "a", fleet: fleet}).ConnectHTTP(s); err != nil {
		t.Fatal(err)
	}
	if len(fleet.conns) != 1 {
		t.Fatalf("%d connections recorded, want 1", len(fleet.conns))
	}
}

// headerStream is an agent's stream that ends once its header was sent.
type headerStream struct {
	grpc.BidiStreamingServer[pb.HTTPProxyResponse, pb.HTTPProxyRequest]
	ctx      context.Context
	onHeader func()
}

func (s *headerStream) Context() context.Context { return s.ctx }

func (s *headerStream) SendHeader(metadata.MD) error { s.onHeader(); return nil }

func (s *headerStream) Recv() (*pb.HTTPProxyResponse, error) { return nil, io.EOF }

// replicaFleet is a relay of replicas as the agent's visitors see it: the
// agent's connection that currently gets its requests (owner), moved as
// the relay moves it.
type replicaFleet struct {
	mu    sync.Mutex
	own   *agentConn
	conns []*agentConn
}

type replica struct {
	pb.UnimplementedDispatcherServer
	name  string
	addr  string
	fleet *replicaFleet
}

func (f *replicaFleet) start(t *testing.T, name string) *replica {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r := &replica{name: name, addr: ln.Addr().String(), fleet: f}
	srv := grpc.NewServer()
	pb.RegisterDispatcherServer(srv, r)
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(srv.Stop)
	return r
}

type agentConn struct {
	replica string
	moves   bool
	stream  grpc.BidiStreamingServer[pb.HTTPProxyResponse, pb.HTTPProxyRequest]
	sendMu  sync.Mutex
	pending map[string]chan *pb.HTTPResponse // by transaction, under the fleet's lock
	kill    chan struct{}
	ended   bool
}

func (c *agentConn) send(m *pb.HTTPProxyRequest) error {
	c.sendMu.Lock()
	defer c.sendMu.Unlock()
	return c.stream.Send(m)
}

func (r *replica) ConnectHTTP(s grpc.BidiStreamingServer[pb.HTTPProxyResponse, pb.HTTPProxyRequest]) error {
	md, _ := metadata.FromIncomingContext(s.Context())
	c := &agentConn{replica: r.name, moves: len(md.Get(agentwire.MoveKey)) > 0, stream: s,
		pending: map[string]chan *pb.HTTPResponse{}, kill: make(chan struct{})}
	f := r.fleet
	// One step for whoever takes the lock: the agent acts on the header at
	// once, and a request sent before the header would go out without it.
	f.mu.Lock()
	if err := s.SendHeader(metadata.Pairs(append(agentwire.WelcomePairs("test"), "x-resolved-agent-id", "owner.web")...)); err != nil {
		f.mu.Unlock()
		return err
	}
	f.conns = append(f.conns, c)
	if f.own == nil {
		f.own = c
	}
	f.mu.Unlock()
	recvErr := make(chan error, 1)
	go func() {
		for {
			m, err := s.Recv()
			if err != nil {
				recvErr <- err
				return
			}
			switch {
			case m.GetMove() == pb.Move_MOVE_CONNECTED:
				f.moved(c)
			case m.GetResponse() != nil:
				f.mu.Lock()
				ch := c.pending[m.GetResponse().GetTransactionId()]
				delete(c.pending, m.GetResponse().GetTransactionId())
				f.mu.Unlock()
				if ch != nil {
					ch <- m.GetResponse()
				}
			}
		}
	}()
	var err error
	select {
	case <-recvErr: // the agent closed the stream (it moved off)
	case <-c.kill: // the replica lets the agent go
		err = status.Error(codes.Unavailable, "replica draining")
	case <-s.Context().Done():
	}
	f.mu.Lock()
	c.ended = true
	if f.own == c {
		f.own = nil
	}
	for txn, ch := range c.pending {
		close(ch)
		delete(c.pending, txn)
	}
	f.mu.Unlock()
	return err
}

// moved: the agent's new connection is up; the old one (from) gets
// nothing new and is told so.
func (f *replicaFleet) moved(from *agentConn) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range slices.Backward(f.conns) {
		if c != from && !c.ended {
			f.own = c
			break
		}
	}
	_ = from.send(&pb.HTTPProxyRequest{Move: pb.Move_MOVE_DONE})
}

// movedOff: the agent is owned on another replica and has closed every
// connection it had to replica name.
func (f *replicaFleet) movedOff(name string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.own == nil || f.own.replica == name {
		return false
	}
	for _, c := range f.conns {
		if c.replica == name && !c.ended {
			return false
		}
	}
	return true
}

func (f *replicaFleet) owner() *agentConn {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.own
}

// drain asks the replica's agents that move to move at once, and lets
// every agent still on it go when the window ends.
func (r *replica) drain(window time.Duration) {
	f := r.fleet
	f.mu.Lock()
	var on []*agentConn
	for _, c := range f.conns {
		if c.replica == r.name && !c.ended {
			on = append(on, c)
			if c.moves {
				_ = c.send(&pb.HTTPProxyRequest{Move: pb.Move_MOVE_RECONNECT})
			}
		}
	}
	f.mu.Unlock()
	time.AfterFunc(window, func() {
		for _, c := range on {
			close(c.kill)
		}
	})
}

// visit is one request to the agent, as the relay routes it.
func (f *replicaFleet) visit(txn string) error {
	ch := make(chan *pb.HTTPResponse, 1)
	f.mu.Lock()
	c := f.own
	if c == nil {
		f.mu.Unlock()
		return errors.New("no agent connected")
	}
	c.pending[txn] = ch
	err := c.send(&pb.HTTPProxyRequest{
		Request:    &pb.HTTPRequest{TransactionId: txn, Method: http.MethodGet, Url: "x", Headers: map[string]*pb.HeaderValueList{}},
		Timestamps: &pb.Timestamps{},
	})
	f.mu.Unlock()
	if err != nil {
		return fmt.Errorf("send on replica %s: %w", c.replica, err)
	}
	select {
	case resp, ok := <-ch:
		if !ok {
			return fmt.Errorf("replica %s ended the agent's stream with the visit in flight", c.replica)
		}
		if resp.GetStatusCode() != http.StatusOK || string(resp.GetPayload()) != "ok" {
			return fmt.Errorf("replica %s: %d %q", c.replica, resp.GetStatusCode(), resp.GetPayload())
		}
		return nil
	case <-stalltest.After(5 * time.Second):
		return fmt.Errorf("replica %s: no answer", c.replica)
	}
}

// front is the relay's one address: each new connection goes to target.
type front struct {
	addr   string
	target atomic.Pointer[string]
}

func startFront(t *testing.T, target string) *front {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	fr := &front{addr: ln.Addr().String()}
	fr.target.Store(&target)
	go func() {
		for {
			in, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer in.Close() //nolint:errcheck
				out, err := net.Dial("tcp", *fr.target.Load())
				if err != nil {
					return
				}
				defer out.Close() //nolint:errcheck
				go func() { _, _ = io.Copy(out, in) }()
				_, _ = io.Copy(in, out)
			}()
		}
	}()
	return fr
}
