// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package rpcclient

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relay/client/connend"
	"github.com/nfltr/nfltr/relay/proto/pb"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	grpcmd "google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
)

// registeringRelay accepts an AgentTunnel as the relay does: it registers
// the agent (after delay), then sends its headers; refuse refuses instead.
type registeringRelay struct {
	pb.UnimplementedDispatcherServer
	delay      time.Duration
	refuse     bool
	registered atomic.Bool
	header     grpcmd.MD // the accept headers (none when nil)
}

func (r *registeringRelay) AgentTunnel(s grpc.BidiStreamingServer[pb.TunnelFrame, pb.TunnelFrame]) error {
	if r.refuse {
		return status.Error(codes.PermissionDenied, "no")
	}
	sleep(r.delay)
	r.registered.Store(true)
	h := r.header
	if h == nil {
		h = grpcmd.MD{}
	}
	_ = s.SendHeader(h)
	<-s.Context().Done()
	return nil
}

func serveRelay(t *testing.T, r pb.DispatcherServer) string {
	t.Helper()
	srv := grpc.NewServer(grpc.Creds(insecure.NewCredentials()))
	pb.RegisterDispatcherServer(srv, r)
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)
	return lis.Addr().String()
}

// memRelay serves srv on an in-memory listener (made in the caller's
// synctest bubble) and is the DialOption that reaches it; the Dial target
// is then only a name.
func memRelay(t *testing.T, srv *grpc.Server) DialOption {
	t.Helper()
	lis := bufconn.Listen(1 << 20)
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)
	return func(o *dialOptions) {
		o.dialer = func(ctx context.Context, _, _ string) (net.Conn, error) { return lis.DialContext(ctx) }
	}
}

func memRelayOf(t *testing.T, r pb.DispatcherServer) DialOption {
	t.Helper()
	srv := grpc.NewServer(grpc.Creds(insecure.NewCredentials()))
	pb.RegisterDispatcherServer(srv, r)
	return memRelay(t, srv)
}

// memTarget is the Dial target of a memRelay.
const memTarget = "127.0.0.1:1"

// Dial returns once the relay has registered the agent (its accept
// headers), so a caller can route to the agent at once; a refused
// credential is Dial's error, of its fatal class.
func TestDialReturnsOnceTheRelayRegisteredTheAgent(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		r := &registeringRelay{delay: 300 * time.Millisecond}
		a, err := Dial(ctx, memTarget, memRelayOf(t, r), WithAgentID("x"), WithToken("k"), WithTLS(false))
		if err != nil {
			t.Fatal(err)
		}
		defer a.Close() //nolint:errcheck
		if !r.registered.Load() {
			t.Fatal("Dial returned before the relay registered the agent")
		}

		_, err = Dial(ctx, memTarget, memRelayOf(t, &registeringRelay{refuse: true}), WithAgentID("x"), WithToken("k"), WithTLS(false))
		if connend.FatalClass(err) != connend.FatalAuth {
			t.Fatalf("refused Dial: err = %v, want connend.FatalAuth", err)
		}
	})
}
