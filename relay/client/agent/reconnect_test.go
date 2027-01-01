// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"context"
	"log/slog"
	"net"
	"strings"
	"sync"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/internal/platform/stalltest"
	"github.com/nfltr/nfltr/relay/proto/pb"
	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"
)

// fakeRelay is a Dispatcher that holds every ConnectHTTP stream open and
// reports each one on connected.
type fakeRelay struct {
	pb.UnimplementedDispatcherServer
	connected chan struct{}
	names     chan string // when set: each stream's x-agent-id
}

func (f *fakeRelay) ConnectHTTP(stream grpc.BidiStreamingServer[pb.HTTPProxyResponse, pb.HTTPProxyRequest]) error {
	if f.names != nil {
		md, _ := metadata.FromIncomingContext(stream.Context())
		f.names <- strings.Join(md.Get("x-agent-id"), ",")
	}
	_ = stream.SendHeader(metadata.Pairs("x-resolved-agent-id", "resolved")) // the agent reads the stream headers first
	f.connected <- struct{}{}
	<-stream.Context().Done()
	return nil
}

// startFakeRelay serves f on addr ("127.0.0.1:0" for any port) until stop.
func startFakeRelay(t *testing.T, addr string, f *fakeRelay) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	srv := grpc.NewServer()
	pb.RegisterDispatcherServer(srv, f)
	go func() { _ = srv.Serve(ln) }()
	return ln.Addr().String(), srv.Stop
}

// relayNet is the in-memory network an agent's relay dials reach (its
// Config.dialTCP), for a synctest bubble: one relay listener at a time,
// any address; a dial while none listens is refused.
type relayNet struct {
	mu sync.Mutex
	l  *memListener
}

// relayAddr is the relay address agents on a relayNet dial.
const relayAddr = "127.0.0.1:9090"

func (n *relayNet) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	n.mu.Lock()
	l := n.l
	n.mu.Unlock()
	if l != nil {
		if c, err := l.DialContext(ctx, network, addr); err == nil {
			return c, nil
		}
	}
	return nil, &net.OpError{Op: "dial", Net: network, Err: syscall.ECONNREFUSED}
}

// serve serves srv on n until the returned stop (srv.Stop).
func (n *relayNet) serve(srv *grpc.Server) (stop func()) {
	l := newMemListener()
	n.mu.Lock()
	n.l = l
	n.mu.Unlock()
	go func() { _ = srv.Serve(l) }()
	return func() {
		n.mu.Lock()
		if n.l == l {
			n.l = nil
		}
		n.mu.Unlock()
		srv.Stop()
	}
}

// startMemRelay serves f on n until stop.
func startMemRelay(n *relayNet, f pb.DispatcherServer) (stop func()) {
	srv := grpc.NewServer()
	pb.RegisterDispatcherServer(srv, f)
	return n.serve(srv)
}

// newMemAgent is New(cfg) for a synctest bubble: its relay is on n and it
// watches no network changes (a kernel socket blocks the bubble).
func newMemAgent(n *relayNet, cfg Config, opts ...Option) *agent {
	cfg.ServerAddr, cfg.dialTCP = relayAddr, n.dial
	a := New(cfg, opts...).(*agent)
	a.netMonitor = func() (NetMonitor, error) { return nil, nil }
	return a
}

// waitConnected waits for f's next stream.
func waitConnected(t *testing.T, f *fakeRelay, within time.Duration, what string) time.Duration {
	t.Helper()
	start := time.Now()
	select {
	case <-f.connected:
		return time.Since(start)
	case <-stalltest.After(within): //realclock: real-socket smoke in TestAgentReconnectsUnderItsName; a bubble everywhere else
		t.Fatalf("%s: agent did not connect within %v", what, within)
		return 0
	}
}

// TestAgentReconnectsSoonAfterRelayRestart: a relay that restarts is back
// in well under a second; the agent must be too, not after a full
// --retry-wait (5 s by default: 6.7 s from restart to a working tunnel in
// the relay comparison benchmark). Retries: 1 also covers a reconnect
// attempt that gives up: the agent redials instead of running a
// connection cycle on the failed attempt's nil stream.
func TestAgentReconnectsSoonAfterRelayRestart(t *testing.T) {
	t.Parallel()
	for _, retries := range []int{12, 1} {
		synctest.Test(t, func(t *testing.T) {
			f := &fakeRelay{connected: make(chan struct{}, 4)}
			n := &relayNet{}
			stop := startMemRelay(n, f)
			ctx, cancel := context.WithCancel(context.Background())
			a := newMemAgent(n, Config{AgentID: "reconnect", Retries: retries, Logger: slog.New(slog.DiscardHandler)})
			if err := a.Connect(ctx); err != nil {
				t.Fatal(err)
			}
			waitConnected(t, f, 5*time.Second, "first connection")

			stop()                              // relay restart: down ...
			bubbleSleep(400 * time.Millisecond) // ... and back 0.4 s later
			stop = startMemRelay(n, f)
			if took := waitConnected(t, f, 10*time.Second, "after restart"); took > 2*time.Second {
				t.Errorf("retries=%d: reconnected %v after the relay came back; want under 2 s", retries, took)
			}
			// The relay sees the stream before the agent has its answer:
			// wait for the agent's count.
			synctest.Wait()
			if st := a.Stats(); st.Reconnects.Lost+st.Reconnects.Drain+st.Reconnects.Move != 1 || st.GRPC.Conns != 1 {
				t.Errorf("retries=%d: reconnects %+v, relay connections %d: want the one restart, one connection", retries, st.Reconnects, st.GRPC.Conns)
			}
			cancel()
			<-a.Done()
			stop()
		})
	}
}

// TestAgentReconnectsUnderItsName: the name an agent asks for (a machine's
// service) is what every connection sends, also after the relay resolved
// it to another id (its agent ref): a relay admits only a bound service
// as a name, so a reconnect under the resolved id would be refused.
func TestAgentReconnectsUnderItsName(t *testing.T) {
	t.Parallel()
	f := &fakeRelay{connected: make(chan struct{}, 4), names: make(chan string, 4)}
	addr, stop := startFakeRelay(t, "127.0.0.1:0", f)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	a := New(Config{ServerAddr: addr, AgentID: "svc", Retries: 12, Logger: slog.New(slog.DiscardHandler)})
	if err := a.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	waitConnected(t, f, 5*time.Second, "first connection")
	stop()
	_, stop = startFakeRelay(t, addr, f)
	defer stop()
	waitConnected(t, f, 10*time.Second, "after restart")
	for i, want := range []string{"svc", "svc"} {
		if got := <-f.names; got != want {
			t.Fatalf("connection %d sent x-agent-id %q, want %q", i+1, got, want)
		}
	}
	if a.AgentID() != "resolved" {
		t.Fatalf("AgentID() = %q, want the relay's resolved id", a.AgentID())
	}
}

// tcpRelay is a fakeRelay that also holds every ConnectTCP stream open and
// reports each one on tcp.
type tcpRelay struct {
	fakeRelay
	tcp chan struct{}
}

func (f *tcpRelay) ConnectTCP(stream grpc.BidiStreamingServer[pb.TCPData, pb.TCPData]) error {
	f.tcp <- struct{}{}
	<-stream.Context().Done()
	return nil
}

// TestAgentTCPTunnelFollowsReconnect: after a reconnect the TCP tunnel
// runs on the new connection, not the closed one of the cycle before.
func TestAgentTCPTunnelFollowsReconnect(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := &tcpRelay{fakeRelay{connected: make(chan struct{}, 1000)}, make(chan struct{}, 1000)}
		n := &relayNet{}
		stop := startMemRelay(n, f)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		a := newMemAgent(n, Config{AgentID: "tcp-reconnect", TCPTunnel: true, Logger: slog.New(slog.DiscardHandler)})
		if err := a.Connect(ctx); err != nil {
			t.Fatal(err)
		}
		for _, what := range []string{"first connection", "after the restart"} {
			select {
			case <-f.tcp:
			case <-bubbleAfter(30 * time.Second): // a correctness bound: the stale client never gets one
				t.Fatalf("%s: no ConnectTCP stream", what)
			}
			if what == "first connection" {
				stop()
				stop = startMemRelay(n, f)
			}
		}
		cancel()
		<-a.Done()
		stop()
	})
}
