// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package session

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/nfltr/nfltr/internal/platform/stalltest"
	"github.com/nfltr/nfltr/relay/client/agent"
	"github.com/nfltr/nfltr/relay/proto/pb"
	"github.com/nfltr/nfltr/relay/proto/wire/dataplane"
	"github.com/nfltr/nfltr/relaycore/core/identity"
	"github.com/nfltr/nfltr/relaycore/grpcfactory"
	"github.com/nfltr/nfltr/relaycore/internal/platform/testcert"
	"github.com/nfltr/nfltr/relaycore/keyfile"
	"github.com/nfltr/nfltr/relaycore/tlsconfig"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

// TestRevokedAgentLinkCutAtOnce: a revocation ends the agent's primary
// stream with identity.ErrRevoked (grpcauth.AuthStreamInterceptor holds
// it); its agent link and every session on it end with it, not after the
// resume grace (the relay server's Revocation.tla LinkCutAtOnce: they ran
// on for agentLinkResumeGrace when the agent kept its link open). The
// revoked agent's token binds no link connection any more, and its
// reconnects are refused, so no new session opens.
func TestRevokedAgentLinkCutAtOnce(t *testing.T) {
	t.Parallel()
	d, cancel := newTestDispatcher(t)
	defer cancel()
	const id = "revoked-agent"
	logger := slog.New(slog.DiscardHandler)
	td := NewTCPDispatcher(logger, nil, nil)
	d.TCPDispatcher = td

	// The credential interceptor in small: every stream is held until
	// revoke cancels it with ErrRevoked (identity.Live.Cut); after that
	// the credential is refused (identity.Authenticator.Revoke).
	// A revoked agent need not close its own link: the agent never learns
	// its streams ended (quiet, until the test ends).
	quiet := make(chan struct{})
	defer close(quiet)
	var mu sync.Mutex
	var held []context.CancelCauseFunc
	revoked := false
	revoke := func() {
		mu.Lock()
		defer mu.Unlock()
		revoked = true
		for _, c := range held {
			c(identity.ErrRevoked)
		}
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	cert := testcert.Generate(t)
	lis := td.DataPlaneListener(tlsconfig.WrapGRPCListener(ln, &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}, NextProtos: []string{"h2"}}))
	srv := grpc.NewServer(grpcfactory.ProtocolOptions(0)[1], grpc.ChainStreamInterceptor(func(srv any, ss grpc.ServerStream, _ *grpc.StreamServerInfo, h grpc.StreamHandler) error {
		mu.Lock()
		if revoked {
			mu.Unlock()
			return status.Error(codes.Unauthenticated, identity.ErrRevoked.Error())
		}
		md, _ := metadata.FromIncomingContext(ss.Context())
		md = md.Copy()
		md.Set("x-apikey-agentID", id)
		ctx, c := context.WithCancelCause(testPrincipal(metadata.NewIncomingContext(ss.Context(), md)))
		held = append(held, c)
		mu.Unlock()
		err := h(srv, identityStream{ss, ctx})
		if context.Cause(ctx) == identity.ErrRevoked {
			<-quiet // the agent hears nothing: the relay alone must cut it
		}
		return err
	}))
	pb.RegisterDispatcherServer(srv, d)
	go func() { _ = srv.Serve(lis) }()
	defer srv.Stop()

	target := startTarget(t)
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	a := agent.New(agent.Config{ServerAddr: ln.Addr().String(), AgentID: id, TCPTunnel: true, Retries: 1, Logger: logger,
		TLS: true, TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13, InsecureSkipVerify: true, NextProtos: []string{"h2"}}}) // #nosec G402 -- test-only self-signed relay cert //nolint:gosec
	if err := a.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	defer a.Close() //nolint:errcheck

	s, old := dialOnLink(t, td, id, target)
	defer s.Close() //nolint:errcheck
	echoOn(t, s, "before the cut")

	if !td.carriesSessions(id) {
		t.Fatal("no session on the agent's link")
	}
	revoke()
	// The cut is complete once the primary left the relay's streams.
	waitUntil(t, func() bool { return !streamListed(td, id, old) }, func() string { return "the revoked primary is still listed" })
	if n := tokenConns(td, old.token); n > 0 {
		t.Errorf("the revoked agent's link keeps %d connections after the cut (resume grace)", n)
	}
	if _, err := td.Link.verify(old.token); err == nil {
		t.Error("the revoked agent's bind token still verifies at link hello")
	}
	// No byte relayed after the cut: the session is ended, well inside the grace.
	_ = stalltest.SetDeadline(s, 2*time.Second)
	_, _ = s.Write([]byte("after"))
	if n, err := s.Read(make([]byte, 5)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("the session on the revoked agent's link is still open (read %d, %v)", n, err)
	}
	// No new session: the revoked agent's reconnects are refused.
	c := dialEndpoint(t, td, id, target)
	defer c.Close() //nolint:errcheck
	_ = stalltest.SetDeadline(c, 5*time.Second)
	if _, err := c.Write(targetHeader('e', 0)); err == nil {
		if _, err := c.Write([]byte("new")); err == nil {
			if n, err := c.Read(make([]byte, 3)); err == nil {
				t.Fatalf("a new session to the revoked agent relayed %d bytes", n)
			}
		}
	}
}

// TestRevokedPrimaryBindsNoLink: between a cut and its primary's
// unregister (the token still bound), the revoked agent's token is
// refused at link hello (verify) and at bind: no connection, so no
// session, opens on it.
func TestRevokedPrimaryBindsNoLink(t *testing.T) {
	t.Parallel()
	td := NewTCPDispatcher(slog.New(slog.DiscardHandler), nil, nil)
	td.Link = &agentLink{d: td, Conns: map[string]map[io.Closer]linkConn{}, sessions: map[string]int{}}
	ctx, cut := context.WithCancelCause(t.Context())
	cut(identity.ErrRevoked)
	p := NewTCPAgentStream()
	p.agent, p.token, p.held = "revoked-agent", "revoked-token", ctx
	td.Mu.Lock()
	td.bound[p.token] = p
	td.Mu.Unlock()
	if _, err := td.Link.verify(p.token); err == nil {
		t.Error("link hello verified a revoked primary's token")
	}
	if _, err := td.Link.bind(p.token, io.NopCloser(nil), dataplane.AgentLinkTCP, ""); err == nil {
		t.Error("a connection bound to a revoked primary's token")
	}
	if n := tokenConns(td, p.token); n > 0 {
		t.Errorf("the revoked primary's token holds %d connections", n)
	}
}

// TestRevokedGracedLinkCutAtOnce: the agent's primary ended for another
// reason (its gRPC path broke; the relay noticed first), so its agent link
// waits in its resume grace with a session on it; then the agent's
// credential is revoked. The grace holds the credential (identity.HoldAgain):
// the cut closes the graced link and the session on it at once, not when
// the grace passes, and the revoked agent's token resumes nothing (the
// relay server's Revocation.tla GraceCutAtOnce).
func TestRevokedGracedLinkCutAtOnce(t *testing.T) {
	t.Parallel()
	d, cancel := newTestDispatcher(t)
	defer cancel()
	const id = "graced-agent"
	logger := slog.New(slog.DiscardHandler)
	td := NewTCPDispatcher(logger, nil, nil)
	d.TCPDispatcher = td

	// The credential interceptor in small, with the real hold
	// (grpcauth.AuthStreamInterceptor): drop ends the primary for a cause
	// that is no cut, and the agent hears nothing of it (quiet), so its
	// link stays open in the relay's grace.
	auth := identity.NewAuthenticator(keyfile.ProviderName)
	quiet := make(chan struct{})
	defer close(quiet)
	var mu sync.Mutex
	var held []context.CancelCauseFunc
	var key string
	dropped := false
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	cert := testcert.Generate(t)
	lis := td.DataPlaneListener(tlsconfig.WrapGRPCListener(ln, &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}, NextProtos: []string{"h2"}}))
	td.Link.graceFor = time.Hour // a cut that waits for the grace fails the test
	srv := grpc.NewServer(grpcfactory.ProtocolOptions(0)[1], grpc.ChainStreamInterceptor(func(srv any, ss grpc.ServerStream, _ *grpc.StreamServerInfo, h grpc.StreamHandler) error {
		mu.Lock()
		if dropped {
			mu.Unlock()
			return status.Error(codes.Unavailable, "no second primary in this test")
		}
		md, _ := metadata.FromIncomingContext(ss.Context())
		md = md.Copy()
		md.Set("x-apikey-agentID", id)
		ctx := testPrincipal(metadata.NewIncomingContext(ss.Context(), md))
		p, _ := identity.FromContext(ctx)
		key = p.Key()
		h0 := auth.Hold(ctx, p)
		defer h0.Release()
		ctx, c := context.WithCancelCause(h0)
		held = append(held, c)
		mu.Unlock()
		err := h(srv, identityStream{ss, ctx})
		<-quiet // the agent hears nothing: its link stays open
		return err
	}))
	pb.RegisterDispatcherServer(srv, d)
	go func() { _ = srv.Serve(lis) }()
	defer srv.Stop()

	target := startTarget(t)
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	a := agent.New(agent.Config{ServerAddr: ln.Addr().String(), AgentID: id, TCPTunnel: true, Retries: 1, Logger: logger,
		TLS: true, TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13, InsecureSkipVerify: true, NextProtos: []string{"h2"}}}) // #nosec G402 -- test-only self-signed relay cert //nolint:gosec
	if err := a.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	defer a.Close() //nolint:errcheck

	s, old := dialOnLink(t, td, id, target)
	defer s.Close() //nolint:errcheck
	echoOn(t, s, "before the drop")

	mu.Lock()
	dropped = true
	for _, c := range held {
		c(errors.New("the primary's gRPC path broke"))
	}
	mu.Unlock()
	waitUntil(t, func() bool { return !streamListed(td, id, old) }, func() string { return "the dropped primary is still listed" })
	td.Link.Mu.Lock()
	graced := td.Link.grace[old.token] != nil
	td.Link.Mu.Unlock()
	if !graced || tokenConns(td, old.token) == 0 {
		t.Fatal("the dropped primary's link is not in its resume grace")
	}
	echoOn(t, s, "in the grace") // the grace keeps the session

	auth.Revoke(key)
	// The cut is complete well inside the grace (an hour here).
	waitUntil(t, func() bool { return tokenConns(td, old.token) == 0 }, func() string { return "the graced link of the revoked agent is still up after the cut" })
	_ = stalltest.SetDeadline(s, 2*time.Second)
	_, _ = s.Write([]byte("after"))
	if n, err := s.Read(make([]byte, 5)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("the session on the revoked agent's graced link is still open (read %d, %v)", n, err)
	}
	if tok := td.resumeToken(id, old.token, 0); tok == old.token {
		t.Error("the revoked agent's token resumed its graced link")
	}
}
