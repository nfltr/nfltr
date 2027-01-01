// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package grpcauth

import (
	"context"
	"net"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"

	"github.com/nfltr/nfltr/relay/client/nf1"
	"github.com/nfltr/nfltr/relay/proto/pb"
	"github.com/nfltr/nfltr/relay/proto/wire/agentservices"
	"github.com/nfltr/nfltr/relaycore/core/nf1anon"
)

// TestReportEndsTheConnection: the streams of an address with no account end
// when a report bars it, in either class, and it is told why, now and when it
// comes back.
func TestReportEndsTheConnection(t *testing.T) {
	t.Parallel()
	for _, parked := range []string{"", "1"} {
		r := nf1anon.New(nf1anon.Settings{Enabled: true, Lifetime: time.Hour, Max: 9, SourceMax: 9, SourceRate: 9, SourceBurst: 9,
			Parked: nf1anon.ParkedSettings{Enabled: true, Max: 9, SourceMax: 9, PrefixMax: 9, NewKeys: 9, NewKeyEvery: time.Hour, BucketBytes: 9, LegBytes: 9, Idle: time.Hour, Heartbeat: time.Minute}},
			[]string{"relay.test"})
		l, _, err := nf1.Mint("relay.test")
		if err != nil {
			t.Fatal(err)
		}
		rid := l.Address().RID
		md := metadata.Pairs(agentservices.Header, agentservices.Format([]agentservices.Decl{{Name: "inbox", Kind: agentservices.TCP, E2EE: agentservices.E2EEOn, NF1: rid}}),
			agentservices.RegHeader, agentservices.FormatReg(rid, l.RegistrationProof()), agentservices.ParkedHeader, parked)
		ctx := peer.NewContext(metadata.NewIncomingContext(t.Context(), md), &peer.Peer{Addr: &net.TCPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 1}})
		serve := NF1AnonStreamInterceptor(authFor(tokens{}), r)
		served := 0
		once := func() error {
			return serve(nil, &wrappedStream{ctx: ctx}, &grpc.StreamServerInfo{FullMethod: pb.Dispatcher_ConnectHTTP_FullMethodName}, func(_ any, ss grpc.ServerStream) error {
				served++
				if got := r.Parked(nf1anon.AgentID(rid)); got != (parked == "1") {
					t.Errorf("header %q: parked %v", parked, got)
				}
				r.Bar(nf1anon.AgentID(rid), true)
				select {
				case <-ss.Context().Done():
				default:
					t.Errorf("header %q: the stream lives on after the report", parked)
				}
				return context.Canceled
			})
		}
		for range 2 {
			if err := once(); status.Code(err) != codes.PermissionDenied {
				t.Errorf("header %q: %v, want PermissionDenied", parked, err)
			}
		}
		if served != 1 {
			t.Errorf("header %q: served %d times, want once: the report outlives the connection", parked, served)
		}
	}
}

// A report on an address that a connection declares beside its first one ends
// the connection too.
func TestReportEndsTheConnectionOfASecondAddress(t *testing.T) {
	t.Parallel()
	r := nf1anon.New(nf1anon.Settings{Enabled: true, Lifetime: time.Hour, Max: 9, SourceMax: 9, SourceRate: 9, SourceBurst: 9}, []string{"relay.test"})
	var decls []agentservices.Decl
	md, last := metadata.MD{}, ""
	for _, name := range []string{"a", "b"} {
		l, _, err := nf1.Mint("relay.test")
		if err != nil {
			t.Fatal(err)
		}
		rid := l.Address().RID
		decls = append(decls, agentservices.Decl{Name: name, Kind: agentservices.TCP, E2EE: agentservices.E2EEOn, NF1: rid})
		md.Append(agentservices.RegHeader, agentservices.FormatReg(rid, l.RegistrationProof()))
		last = nf1anon.AgentID(rid)
	}
	md.Set(agentservices.Header, agentservices.Format(decls))
	ctx := peer.NewContext(metadata.NewIncomingContext(t.Context(), md), &peer.Peer{Addr: &net.TCPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 1}})
	served := false
	err := NF1AnonStreamInterceptor(authFor(tokens{}), r)(nil, &wrappedStream{ctx: ctx}, &grpc.StreamServerInfo{FullMethod: pb.Dispatcher_ConnectHTTP_FullMethodName}, func(_ any, ss grpc.ServerStream) error {
		served = true
		r.Bar(last, true)
		select {
		case <-ss.Context().Done():
		default:
			t.Error("the stream lives on after the report")
		}
		return context.Canceled
	})
	if !served || status.Code(err) != codes.PermissionDenied {
		t.Errorf("served %v, %v, want PermissionDenied", served, err)
	}
}
