// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"context"
	"log/slog"
	"net/http"
	"testing"
	"testing/synctest"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"

	"github.com/nfltr/nfltr/relay/proto/pb"
	"github.com/nfltr/nfltr/relay/proto/wire/agentservices"
	"github.com/nfltr/nfltr/relay/proto/wire/agentwire"
)

// readyRelay counts the TCP streams its agent opens.
type readyRelay struct {
	moveRelay
	opened chan struct{}
}

func (f *readyRelay) ConnectTCP(stream grpc.BidiStreamingServer[pb.TCPData, pb.TCPData]) error {
	_ = stream.SendHeader(metadata.Pairs(agentwire.WelcomePairs("v-test")...))
	f.opened <- struct{}{}
	<-stream.Context().Done()
	return nil
}

// arrives receives from ch, within 5 minutes of the bubble's clock: an agent
// that never gets there beats on for ever, and the bubble with it.
func arrives[T any](t *testing.T, ch <-chan T, what string) (v T) {
	t.Helper()
	select {
	case v = <-ch:
	case <-after(t, 5*time.Minute):
		t.Fatal("not in 5 minutes: " + what)
	}
	return v
}

// TestTunnelReadyHoldsItsStreams: a connection whose Tunnel is not ready
// answers its requests and opens no TCP stream until Ready returns; a stop
// or the connection's end ends the wait, and the next connection has its
// own.
func TestTunnelReadyHoldsItsStreams(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		settleAtEnd(t)
		f := &readyRelay{moveRelay: moveRelay{streams: make(chan grpc.BidiStreamingServer[pb.HTTPProxyResponse, pb.HTTPProxyRequest], 2),
			ends: make(chan chan struct{}, 2)}, opened: make(chan struct{}, 8)}
		n := &relayNet{}
		defer startMemRelay(n, f)()
		q := NewSessionQueue(0)
		defer q.Close() //nolint:errcheck
		table, err := NewServiceTable([]Service{{Name: "svc", Kind: agentservices.TCP, Queue: q}})
		if err != nil {
			t.Fatal(err)
		}
		backend := memHTTPServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
		ready, ended := make(chan struct{}), make(chan struct{}, 2)
		ctx, stop := context.WithCancel(context.Background())
		defer stop()
		a := newMemAgent(n, Config{AgentID: "waits", Drain: time.Hour, Logger: slog.New(slog.DiscardHandler),
			Routes: []Route{{Backend: "http://backend"}}, dialBackend: backend.DialContext},
			WithConnected(func(Connection) (*Tunnel, error) {
				return &Tunnel{Services: table, Ready: func(ctx context.Context) {
					select {
					case <-ready:
					case <-ctx.Done():
						ended <- struct{}{}
					}
				}}, nil
			}))
		if err := a.Connect(ctx); err != nil {
			t.Fatal(err)
		}
		request := func() {
			t.Helper()
			s := arrives(t, f.streams, "a connection")
			if err := s.Send(&pb.HTTPProxyRequest{Request: &pb.HTTPRequest{TransactionId: "r", Method: "GET", Url: "http://x/"}}); err != nil {
				t.Fatal(err)
			}
			at := time.Now()
			if m, err := recvNonHeartbeat(t, s); err != nil || m.GetResponse().GetStatusCode() != http.StatusNoContent || time.Since(at) > time.Second {
				t.Errorf("a request before Ready: %v, %v after %s, want its answer at once", m, err, time.Since(at))
			}
		}
		request()
		pause(time.Minute)
		close(<-f.ends) // the relay ends the first connection
		arrives(t, ended, "the end of the wait with its connection")
		request()
		pause(time.Minute)
		select {
		case <-f.opened:
			t.Fatal("a TCP stream opened before the tunnel was ready")
		default:
		}
		close(ready)
		at := time.Now()
		arrives(t, f.opened, "a TCP stream once the tunnel was ready")
		if d := time.Since(at); d > time.Second {
			t.Errorf("the TCP stream opened %s after the tunnel was ready", d)
		}
	})
	synctest.Test(t, func(t *testing.T) {
		settleAtEnd(t)
		f := &readyRelay{moveRelay: moveRelay{streams: make(chan grpc.BidiStreamingServer[pb.HTTPProxyResponse, pb.HTTPProxyRequest], 2)}, opened: make(chan struct{}, 8)}
		n := &relayNet{}
		defer startMemRelay(n, f)()
		ctx, stop := context.WithCancel(context.Background())
		defer stop()
		a := newMemAgent(n, Config{AgentID: "stops", Drain: time.Hour, Logger: slog.New(slog.DiscardHandler)},
			WithConnected(func(Connection) (*Tunnel, error) {
				return &Tunnel{RawTCP: true, Ready: func(ctx context.Context) { <-ctx.Done() }}, nil
			}))
		if err := a.Connect(ctx); err != nil {
			t.Fatal(err)
		}
		pause(time.Second)
		at := time.Now()
		stop()
		arrives(t, a.Done(), "the agent's stop")
		if d := time.Since(at); d > time.Minute || len(f.opened) > 0 {
			t.Errorf("a stop before the tunnel was ready took %s and opened %d streams", d, len(f.opened))
		}
	})
}
