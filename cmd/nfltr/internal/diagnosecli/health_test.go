// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package diagnosecli

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/nfltr/nfltr/internal/platform/nfltrtestbin"
	"github.com/nfltr/nfltr/relay/client/relaytrust"
	"github.com/nfltr/nfltr/relay/proto/wire/agentwire"
	"github.com/nfltr/nfltr/relay/proto/wire/dataplane"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/metadata"
)

type serving struct {
	healthpb.UnimplementedHealthServer
}

// serving answers as the relay does (relay-core grpcfactory): SERVING, with
// the protocol v1 Welcome.
func (serving) Check(ctx context.Context, _ *healthpb.HealthCheckRequest) (*healthpb.HealthCheckResponse, error) {
	_ = grpc.SetHeader(ctx, metadata.Pairs(agentwire.WelcomePairs("test")...))
	return &healthpb.HealthCheckResponse{Status: healthpb.HealthCheckResponse_SERVING}, nil
}

// The relay and another HTTPS server, both TLS and h2: only the relay's
// gRPC answers the health check, so a TLS dial that works no longer passes
// another server as the relay.
func TestCheckRelayGRPCTellsTheHTTPSPort(t *testing.T) {
	https := httptest.NewUnstartedServer(http.NotFoundHandler())
	https.EnableHTTP2 = true
	https.StartTLS()
	defer https.Close()
	t.Setenv(relaytrust.PinEnv, relaytrust.Fingerprint(https.Certificate().Raw))

	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	g := grpc.NewServer(grpc.Creds(credentials.NewTLS(&tls.Config{Certificates: https.TLS.Certificates})))
	healthpb.RegisterHealthServer(g, serving{})
	go func() { _ = g.Serve(lis) }()
	defer g.Stop()

	ctx := context.Background()
	if err := CheckRelayGRPC(ctx, lis.Addr().String(), true); err != nil {
		t.Fatalf("the gRPC port: %v", err)
	}
	// A gRPC server without the health service: not the relay's gRPC port.
	lis2, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	old := grpc.NewServer(grpc.Creds(credentials.NewTLS(&tls.Config{Certificates: https.TLS.Certificates})))
	go func() { _ = old.Serve(lis2) }()
	defer old.Stop()
	if err := CheckRelayGRPC(ctx, lis2.Addr().String(), true); !errors.Is(err, ErrNotRelayGRPC) {
		t.Fatalf("a gRPC server without the health service: %v, want ErrNotRelayGRPC", err)
	}
	httpsAddr := https.Listener.Addr().String()
	if err := CheckRelayGRPC(ctx, httpsAddr, true); !errors.Is(err, ErrNotRelayGRPC) {
		t.Fatalf("the HTTPS port: %v, want ErrNotRelayGRPC", err)
	}
	refused := "127.0.0.1:" + strconv.Itoa(nfltrtestbin.RefusedPort(t))
	if err := CheckRelayGRPC(ctx, refused, true); err == nil || errors.Is(err, ErrNotRelayGRPC) {
		t.Fatalf("a refused port: %v, want a connection error", err)
	}

	// The ladder's gRPC row asks it too.
	r, w, _ := os.Pipe()
	stdout := os.Stdout
	os.Stdout = w
	code := Ladder([]string{"--server", httpsAddr})
	os.Stdout = stdout
	_ = w.Close()
	var b bytes.Buffer
	_, _ = b.ReadFrom(r)
	if code != 2 {
		t.Fatalf("ladder on the HTTPS port: exit %d, want 2\n%s", code, b.String())
	}
	for _, line := range strings.Split(b.String(), "\n") {
		if strings.Contains(line, "gRPC channel") && !strings.Contains(line, "✗") {
			t.Fatalf("gRPC row passed on the HTTPS port: %q\n%s", line, b.String())
		}
	}
}

// TestCheckRelayGRPCOffersTheAgentALPN: the relay's one port hands a TLS
// connection to its gRPC only when the ClientHello offers
// dataplane.AgentALPN; without it the health check reaches the HTTP side
// (401). The ladder's dials share relayTLS.
func TestCheckRelayGRPCOffersTheAgentALPN(t *testing.T) {
	t.Parallel()
	https := httptest.NewUnstartedServer(http.NotFoundHandler())
	https.StartTLS()
	defer https.Close()
	pool := x509.NewCertPool()
	pool.AddCert(https.Certificate())

	offered := make(chan []string, 1)
	srvTLS := &tls.Config{Certificates: https.TLS.Certificates, GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
		select {
		case offered <- h.SupportedProtos:
		default:
		}
		return nil, nil
	}}
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	g := grpc.NewServer(grpc.Creds(credentials.NewTLS(srvTLS)))
	healthpb.RegisterHealthServer(g, serving{})
	go func() { _ = g.Serve(lis) }()
	defer g.Stop()

	cfg := relayTLS()
	cfg.RootCAs = pool // the test server's certificate, without the process-wide pin
	conn, err := grpc.NewClient(lis.Addr().String(), grpc.WithTransportCredentials(credentials.NewTLS(cfg)))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close() //nolint:errcheck
	if err := checkHealth(context.Background(), conn); err != nil {
		t.Fatalf("health check: %v", err)
	}
	if got := <-offered; !slices.Equal(got, dataplane.AgentNextProtos()) {
		t.Fatalf("ClientHello ALPN = %q, want %q", got, dataplane.AgentNextProtos())
	}
}
