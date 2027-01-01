// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package nfnet

import (
	"context"
	"errors"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/nfltr/nfltr/internal/platform/stalltest"
	relayv1 "github.com/nfltr/nfltr/relay/proto/nfltr/relay/v1"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// A relay that registers no agent without an account (nf1.anon off)
// refuses a registration with no credential as PermissionDenied with the
// typed reason ERROR_REASON_UNAUTHENTICATED: Listen reports auth, not a
// reset.
func TestListenRefusedUnauthenticatedIsAuth(t *testing.T) {
	t.Parallel()
	st, err := status.New(codes.PermissionDenied, "no credential").WithDetails(&errdetails.ErrorInfo{
		Reason: relayv1.ErrorReason_ERROR_REASON_UNAUTHENTICATED.String(), Domain: "relay.nfltr.xyz"})
	if err != nil {
		t.Fatal(err)
	}
	got := listenError(t.Context(), fmt.Errorf("agent: %w", st.Err()))
	wantCode(t, "typed refusal", got, CodeAuth, relayv1.ErrorReason_ERROR_REASON_UNAUTHENTICATED.String())
}

// Where the agent's relay link cannot exist (a browser), Listen refuses at
// once with ErrNoRelayLink (CodeUsage), before any dial, instead of
// retrying until ctx ends ("not registered with the relay within ctx").
func TestListenWithoutRelayLinkRefusesAtOnce(t *testing.T) {
	t.Parallel()
	dialed := false
	cfg := Config{Relay: "nf1.example", Agent: "a", linkless: true, DialRelay: func(context.Context, string) (net.Conn, error) {
		dialed = true
		return nil, errors.New("dialed")
	}}
	start := stalltest.Start(t)
	l, err := Listen(t.Context(), cfg, "share", ListenOptions{})
	if l != nil || !errors.Is(err, ErrNoRelayLink) || CodeOf(err) != CodeUsage {
		t.Fatalf("Listen = %v, %v; want ErrNoRelayLink with CodeUsage", l, err)
	}
	if dialed || start.Ran() > time.Second {
		t.Fatalf("Listen dialed (%v) or took %v; want an immediate refusal", dialed, start.Ran())
	}
	if _, err := ListenPacket(t.Context(), cfg, "dns", ListenOptions{}); !errors.Is(err, ErrNoRelayLink) {
		t.Fatalf("ListenPacket = %v; want ErrNoRelayLink", err)
	}
}
