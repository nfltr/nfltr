// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package session

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"testing"
	"testing/synctest"

	"github.com/nfltr/nfltr/relay/proto/pb"
	"github.com/nfltr/nfltr/relay/proto/wire/agentwire"
	"github.com/nfltr/nfltr/relaycore/broker"
	"github.com/nfltr/nfltr/relaycore/grpcfactory"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
)

// pipeListener is a net.Listener of in-memory connections (net.Pipe): a
// gRPC server and client over it block durably, so they run in a synctest
// bubble.
type pipeListener struct {
	conns chan net.Conn
	done  chan struct{}
	once  sync.Once
}

func newPipeListener() *pipeListener {
	return &pipeListener{conns: make(chan net.Conn), done: make(chan struct{})}
}

func (l *pipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *pipeListener) Close() error { l.once.Do(func() { close(l.done) }); return nil }

func (l *pipeListener) Addr() net.Addr { return pipeAddr{} }

func (l *pipeListener) dial(ctx context.Context, _ string) (net.Conn, error) {
	c, s := net.Pipe()
	select {
	case l.conns <- s:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

type pipeAddr struct{}

func (pipeAddr) Network() string { return "pipe" }
func (pipeAddr) String() string  { return "pipe" }

// pipeDispatcherClient is dialDispatcher(serveDispatcherAs(d, agentID)) over
// a pipeListener: call it in a synctest bubble.
func pipeDispatcherClient(t *testing.T, d *Dispatcher, agentID string) (pb.DispatcherClient, context.Context) {
	t.Helper()
	ln := newPipeListener()
	srv := grpc.NewServer(grpcfactory.ProtocolOptions(0)[1], grpc.WaitForHandlers(true), grpc.ChainStreamInterceptor(func(srv any, ss grpc.ServerStream, _ *grpc.StreamServerInfo, h grpc.StreamHandler) error {
		md, _ := metadata.FromIncomingContext(ss.Context())
		md = md.Copy()
		md.Set("x-apikey-agentID", agentID)
		return h(srv, identityStream{ss, testPrincipal(metadata.NewIncomingContext(ss.Context(), md))})
	}))
	pb.RegisterDispatcherServer(srv, d)
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(srv.Stop)
	conn, err := grpc.NewClient("passthrough:///pipe", grpc.WithContextDialer(ln.dial), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return pb.NewDispatcherClient(conn), metadata.NewOutgoingContext(t.Context(), metadata.Pairs(agentwire.Self().HelloPairs()...))
}

// agentStateLeft names the dispatcher's per-agent-id state still held for
// id.
func agentStateLeft(d *Dispatcher, id string) []string {
	var left []string
	has := func(name string, ok bool) {
		if ok {
			left = append(left, name)
		}
	}
	_, ok := d.Agents.Load(id)
	has("Agents", ok)
	_, ok = d.Upstreams.Load(id)
	has("Upstreams", ok)
	_, ok = d.AgentOwners.Load(id)
	has("AgentOwners", ok)
	_, ok = d.a2aSessions.Load(id)
	has("a2aSessions", ok)
	_, ok = d.movedAway.Load(id)
	has("movedAway", ok)
	_, ok = d.connecting.Load(id)
	has("connecting", ok)
	_, ok = d.lastSeenByAgentID.Load(id)
	has("lastSeenByAgentID", ok)
	_, ok = d.InventoryRefreshByAgentID.Load(id)
	has("InventoryRefreshByAgentID", ok)
	_, ok = d.agentTunnelCancels.Load(id)
	has("agentTunnelCancels", ok)
	return left
}

// An agent that leaves leaves nothing keyed by its id: once its session
// ended and the proxy's producer for it closed, the broker has forgotten
// its topic (CreateTopic makes it anew) and the dispatcher its per-id
// state. Before, every distinct agent id the relay had seen kept a topic
// and a closed consumer with its channel (about 1.9 KB) and, for an HTTP
// agent, its last-seen time (about 160 B), for good.
func TestAgentThatLeftLeavesNoTopic(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		d, cancel := newTestDispatcher(t)
		defer cancel()
		for i := range 5 {
			id := fmt.Sprintf("gone-agent-%d", i)
			client, ctx := pipeDispatcherClient(t, d, id)
			ctx, stop := context.WithCancel(ctx)
			s, err := client.ConnectHTTP(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := s.Header(); err != nil {
				t.Fatal(err)
			}
			p, err := d.broker.CreateProducer(broker.ProducerOptions{Topic: id}) // the proxy's, for a visit
			if err != nil {
				t.Fatal(err)
			}
			stop() // the agent goes
			// DeregisterAgent drops Agents first and the rest of the per-id
			// state after it (forgetAgent): wait for all of it, not Agents alone.
			synctest.Wait()
			if left := agentStateLeft(d, id); len(left) > 0 {
				t.Fatalf("%s: the dispatcher still keeps %v after the agent left", id, left)
			}
			_, err = p.SendProto(context.Background(), &pb.HTTPProxyRequest{Request: &pb.HTTPRequest{TransactionId: "late"}, Timestamps: &pb.Timestamps{}})
			if !errors.Is(err, broker.ErrNoConsumer) {
				t.Fatalf("%s: a send after the agent left: %v, want ErrNoConsumer", id, err)
			}
			p.Close() // the proxy drops it (AgentGone, or its cache expiry)
			if err := d.broker.CreateTopic(id, 0, false); err != nil {
				t.Fatalf("%s: the broker still keeps its topic: %v", id, err)
			}
		}
	})
}
