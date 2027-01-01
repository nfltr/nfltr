// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package grpcfactory

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"

	"github.com/nfltr/nfltr/internal/platform/stalltest"
	"github.com/nfltr/nfltr/relay/client/nf1"
	"github.com/nfltr/nfltr/relay/proto/pb"
	"github.com/nfltr/nfltr/relay/proto/wire/agentservices"
	"github.com/nfltr/nfltr/relay/proto/wire/agentwire"
	"github.com/nfltr/nfltr/relaycore/core/identity"
	"github.com/nfltr/nfltr/relaycore/core/nf1anon"
)

type panics struct {
	pb.UnimplementedDispatcherServer
}

func (panics) ConnectHTTP(pb.Dispatcher_ConnectHTTPServer) error { panic("a frame nobody expected") }

// anyToken is a provider that knows one token.
type anyToken struct{ machine identity.MachineID }

func (anyToken) Name() string { return "accounts" }

func (p anyToken) Authenticate(_ context.Context, c identity.Credential) (identity.Principal, error) {
	if c.Token != "k" {
		return identity.Principal{}, identity.ErrUnknownCredential
	}
	return identity.Principal{Owner: "o", Machine: p.machine, Subject: "m"}, nil
}

// A call whose handler panics ends with INTERNAL, which says nothing of the
// panic; the connection's next call is served. So does a stream held under a
// credential, or under an address with no account.
func TestPanicEndsOneCall(t *testing.T) {
	t.Parallel()
	auth := identity.NewAuthenticator("accounts", anyToken{identity.NewMachineID()})
	anon := nf1anon.New(nf1anon.Settings{Enabled: true, Lifetime: time.Hour, Max: 9, SourceMax: 9, SourceRate: 9, SourceBurst: 9}, []string{"relay.test"})
	l, _, err := nf1.Mint("relay.test")
	if err != nil {
		t.Fatal(err)
	}
	rid := l.Address().RID
	for name, tc := range map[string]struct {
		opts []GRPCServerOption
		md   []string
	}{
		"no credential": {},
		"credential":    {[]GRPCServerOption{WithAuthenticator(auth)}, []string{"x-nfltr-token", "k"}},
		"nf1anon": {[]GRPCServerOption{WithAuthenticator(auth), WithNF1Anon(anon)}, []string{
			agentservices.Header, agentservices.Format([]agentservices.Decl{{Name: "inbox", Kind: agentservices.TCP, E2EE: agentservices.E2EEOn, NF1: rid}}),
			agentservices.RegHeader, agentservices.FormatReg(rid, l.RegistrationProof())}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			panicEndsOneCall(t, tc.opts, tc.md)
		})
	}
}

func panicEndsOneCall(t *testing.T, opts []GRPCServerOption, md []string) {
	t.Helper()
	lis := bufconn.Listen(1 << 20)
	srv := NewGRPCServer(testLogger(), opts...)
	pb.RegisterDispatcherServer(srv, panics{})
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)
	conn, err := grpc.NewClient("passthrough://bufnet",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return lis.DialContext(ctx) }),
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	ctx, cancel := stalltest.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ctx = metadata.AppendToOutgoingContext(ctx, append(agentwire.Self().HelloPairs(), md...)...)
	for range 2 {
		s, err := pb.NewDispatcherClient(conn).ConnectHTTP(ctx)
		if err == nil {
			_, err = s.Recv()
		}
		if status.Code(err) != codes.Internal || strings.Contains(err.Error(), "nobody") {
			t.Fatalf("a call that panics: %v, want INTERNAL without the panic's text", err)
		}
	}
}
