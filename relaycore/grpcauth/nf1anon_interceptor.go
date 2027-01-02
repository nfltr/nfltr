// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package grpcauth

import (
	"context"
	"errors"
	"net"

	"github.com/nfltr/nfltr/relay/proto/pb"
	"github.com/nfltr/nfltr/relay/proto/wire/agentservices"
	"github.com/nfltr/nfltr/relaycore/core/identity"
	"github.com/nfltr/nfltr/relaycore/core/nf1anon"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
)

// NF1AnonStreamInterceptor registers an agent stream that no credential
// authenticated (it runs after AuthStreamInterceptor) and that declares
// only capability addresses, each with its registration proof, as
// anonymous (core/nf1anon
// section 1), when r takes such registrations: its ConnectHTTP counts
// against the anonymous caps, its other streams join that registration.
// Each is held under the anonymous principal until its NotAfter, when it
// ends Unavailable (the agent connects again: a new registration). Any
// other stream passes on as it came.
func NF1AnonStreamInterceptor(auth *identity.Authenticator, r *nf1anon.Registry) grpc.StreamServerInterceptor {
	return func(srv any, ss grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
		ctx := ss.Context()
		if _, ok := identity.FromContext(ctx); ok || auth == nil || !r.Enabled() {
			return handler(srv, ss)
		}
		var ip net.IP
		if p, ok := peer.FromContext(ctx); ok && p.Addr != nil {
			if host, _, err := net.SplitHostPort(p.Addr.String()); err == nil {
				ip = net.ParseIP(host)
			}
		}
		register := info.FullMethod == pb.Dispatcher_ConnectHTTP_FullMethodName
		p, release, err := r.Register(firstValue(ctx, agentservices.Header), metadata.ValueFromIncomingContext(ctx, agentservices.RegHeader), ip, register, firstValue(ctx, agentservices.ParkedHeader) == "1")
		if errors.Is(err, nf1anon.ErrNotAnonymous) {
			return handler(srv, ss)
		}
		if err != nil {
			return err
		}
		defer release()
		ctx, end := context.WithCancelCause(ctx)
		defer end(nil)
		for _, id := range nf1anon.Declared(firstValue(ctx, agentservices.Header)) {
			defer r.OnBar(id, func() { end(errBarred) })()
		}
		held := auth.Hold(ctx, p)
		defer held.Release()
		return serveHeld(held, srv, ss, handler, func(cause error) error {
			if errors.Is(cause, errBarred) {
				return errBarred
			}
			if errors.Is(cause, identity.ErrExpired) {
				return status.Error(codes.Unavailable, "nf1: the registration with no account reached its lifetime: connect again")
			}
			return nil
		})
	}
}

// errBarred ends the connections of an address that a report ended.
var errBarred = status.Error(codes.PermissionDenied, "nf1: this address was ended after a report")

// firstValue is the first value of the incoming metadata key, as first.
func firstValue(ctx context.Context, key string) string {
	if v := metadata.ValueFromIncomingContext(ctx, key); len(v) > 0 {
		return v[0]
	}
	return ""
}
