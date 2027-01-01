// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package diagnosecli

import (
	"context"
	"errors"
	"fmt"

	"github.com/nfltr/nfltr/relay/client/connend"
	"github.com/nfltr/nfltr/relay/client/grpcclient"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/status"
)

// ErrNotRelayGRPC: the address answered, but not the health check the
// relay's gRPC answers (another HTTPS server, or an older relay).
var ErrNotRelayGRPC = errors.New("not the relay's gRPC")

// CheckRelayGRPC asks addr the standard gRPC health check, which the
// relay's gRPC answers without a credential (relay-core grpcfactory): a
// TLS dial alone cannot tell the relay from another HTTPS server, both TLS
// and h2. A connection error is returned as it is; an answer that is not
// SERVING wraps ErrNotRelayGRPC.
func CheckRelayGRPC(ctx context.Context, addr string, useTLS bool) error {
	creds := insecure.NewCredentials()
	if useTLS {
		creds = credentials.NewTLS(relayTLS())
	}
	conn, err := grpc.NewClient(addr, append([]grpc.DialOption{grpc.WithTransportCredentials(creds)}, grpcclient.ClientIdentity()...)...)
	if err != nil {
		return err
	}
	defer conn.Close() //nolint:errcheck
	return checkHealth(ctx, conn)
}

func checkHealth(ctx context.Context, conn grpc.ClientConnInterface) error {
	resp, err := healthpb.NewHealthClient(conn).Check(ctx, &healthpb.HealthCheckRequest{})
	switch c := status.Code(err); {
	case c == codes.Unavailable || c == codes.DeadlineExceeded || c == codes.Canceled:
		return err
	case connend.FatalClass(err) == connend.FatalVersion:
		// A relay's gRPC refusing this client's generation, or replying
		// without a Welcome (grpcclient.ClientIdentity): the refusal says
		// which side to update.
		return err
	case err != nil:
		return fmt.Errorf("%w (%s)", ErrNotRelayGRPC, status.Convert(err).Message())
	case resp.GetStatus() != healthpb.HealthCheckResponse_SERVING:
		return fmt.Errorf("%w (health %s)", ErrNotRelayGRPC, resp.GetStatus())
	}
	return nil
}
