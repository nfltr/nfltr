// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package grpcauth

import (
	"context"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"

	"github.com/nfltr/nfltr/relay/client/connend"
	"github.com/nfltr/nfltr/relay/client/nf1"
	"github.com/nfltr/nfltr/relay/proto/pb"
	"github.com/nfltr/nfltr/relay/proto/wire/agentservices"
	"github.com/nfltr/nfltr/relaycore/core/identity"
	"github.com/nfltr/nfltr/relaycore/core/nf1anon"
)

// floods is a service whose stream sends until its send fails, as an
// agent's send loop writes its frames.
type floods struct {
	healthpb.UnimplementedHealthServer
	ended chan error
}

func (f floods) Watch(_ *healthpb.HealthCheckRequest, s healthpb.Health_WatchServer) error {
	for {
		if err := s.Send(&healthpb.HealthCheckResponse{}); err != nil {
			f.ended <- err
			return err
		}
	}
}

// TestAStreamThatStopsReadingEndsWithItsCredential: a stream whose client
// reads nothing, its handler waiting in a send, ends within endFlush of
// its credential's revocation, and says so, also to the client once it reads.
func TestAStreamThatStopsReadingEndsWithItsCredential(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		auth := identity.NewAuthenticator("accounts", &revocable{id: identity.NewMachineID()})
		deafStreamEnds(t, AuthStreamInterceptor(auth), []string{"x-nfltr-token", "k"}, func() {
			if n := auth.Revoke(identity.Key("accounts", "m")); n != 1 {
				t.Fatalf("revoke cut %d streams, want 1", n)
			}
		}, connend.IsCredentialEnded)
	})
}

// The same for a stream of an address with no account, ended by a report.
func TestADeafStreamOfAnAddressEndsWithAReport(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		r := nf1anon.New(nf1anon.Settings{Enabled: true, Lifetime: time.Hour, Max: 9, SourceMax: 9, SourceRate: 9, SourceBurst: 9}, []string{"relay.test"})
		l, _, err := nf1.Mint("relay.test")
		if err != nil {
			t.Fatal(err)
		}
		rid := l.Address().RID
		interceptor := NF1AnonStreamInterceptor(authFor(tokens{}), r)
		deafStreamEnds(t, func(srv any, ss grpc.ServerStream, _ *grpc.StreamServerInfo, h grpc.StreamHandler) error {
			return interceptor(srv, ss, &grpc.StreamServerInfo{FullMethod: pb.Dispatcher_ConnectHTTP_FullMethodName}, h)
		}, []string{
			agentservices.Header, agentservices.Format([]agentservices.Decl{{Name: "inbox", Kind: agentservices.TCP, E2EE: agentservices.E2EEOn, NF1: rid}}),
			agentservices.RegHeader, agentservices.FormatReg(rid, l.RegistrationProof()),
		}, func() { r.Bar(nf1anon.AgentID(rid), true) }, func(err error) bool { return status.Code(err) == codes.PermissionDenied })
	})
}

// deafStreamEnds holds a stream with interceptor, its handler waiting in a
// send to a client that reads nothing, and wants it ended (want) within
// endFlush of cut.
func deafStreamEnds(t *testing.T, held grpc.StreamServerInterceptor, md []string, cut func(), want func(error) bool) {
	t.Helper()
	lis := bufconn.Listen(1 << 20)
	answered := make(chan error, 1)
	srv := grpc.NewServer(grpc.StreamInterceptor(func(s any, ss grpc.ServerStream, i *grpc.StreamServerInfo, h grpc.StreamHandler) error {
		err := held(s, ss, i, h)
		answered <- err
		return err
	}))
	f := floods{ended: make(chan error, 1)}
	healthpb.RegisterHealthServer(srv, f)
	go func() { _ = srv.Serve(lis) }()
	defer srv.Stop()
	cc, err := grpc.NewClient("passthrough:///relay", grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return lis.DialContext(ctx) }))
	if err != nil {
		t.Fatal(err)
	}
	defer cc.Close() //nolint:errcheck
	client, err := healthpb.NewHealthClient(cc).Watch(metadata.AppendToOutgoingContext(t.Context(), md...), &healthpb.HealthCheckRequest{})
	if err != nil {
		t.Fatal(err)
	}
	synctest.Wait() // the handler waits for a client that reads nothing
	cut()
	select {
	case err := <-answered:
		if !want(err) {
			t.Errorf("the stream ended with %v, want its credential's end", err)
		}
	case <-time.After(2*time.Second + time.Millisecond):
		t.Fatal("the stream outlives its credential")
	}
	<-f.ended // the handler's send ends with the stream
	for err == nil {
		_, err = client.Recv()
	}
	if !want(err) {
		t.Errorf("the client that reads again is told %v, want its credential's end", err)
	}
}
