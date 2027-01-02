// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package session

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"testing"
	"testing/synctest"

	"github.com/nfltr/nfltr/relaycore/internal/platform/acceptloop/acceptlooptest"
)

// TestServeEndpointSurvivesAcceptError: an Accept error other than a
// closed listener (EMFILE) is retried, not the end of the endpoint.
func TestServeEndpointSurvivesAcceptError(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		d := NewTCPDispatcher(slog.New(slog.DiscardHandler), nil, nil)
		ln := acceptlooptest.New()
		ctx, cancel := context.WithCancel(t.Context())
		served := make(chan error, 1)
		go func() { served <- d.serveEndpoint(ctx, ln, TCPEndpoint{ListenAddr: "test", AgentID: "a"}) }()
		select { // a bubble deadlock fails the test if Accept is not called again
		case err := <-served:
			t.Fatalf("ServeEndpoint returned after one EMFILE: %v", err)
		case <-ln.Again:
		}
		cancel()
		if err := <-served; err != nil {
			t.Fatalf("ServeEndpoint after ctx end = %v, want nil", err)
		}
	})
}

// TestDataPlaneListenerSurvivesAcceptError: the agent port's listener (data
// connections, the agent link over TLS, gRPC) retries an EMFILE (backing
// off): gRPC's Accept reports only the listener's close.
func TestDataPlaneListenerSurvivesAcceptError(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		d := NewTCPDispatcher(slog.New(slog.DiscardHandler), nil, nil)
		ln := acceptlooptest.New()
		l := d.DataPlaneListener(ln)
		accepted := make(chan error, 1)
		go func() { _, err := l.Accept(); accepted <- err }()
		select { // a bubble deadlock fails the test if Accept is not called again
		case err := <-accepted:
			t.Fatalf("Accept returned after one EMFILE: %v", err)
		case <-ln.Again:
		}
		_ = ln.Close()
		if err := <-accepted; !errors.Is(err, net.ErrClosed) {
			t.Fatalf("Accept after close = %v, want net.ErrClosed", err)
		}
	})
}
