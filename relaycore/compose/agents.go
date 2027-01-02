// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package compose

import (
	"context"
	"crypto/tls"
	"log/slog"
	"net"
	"net/http"
	"time"

	pb "github.com/nfltr/nfltr/relay/proto/pb"
	"github.com/nfltr/nfltr/relaycore/core/identity"
	"github.com/nfltr/nfltr/relaycore/core/session"
	"github.com/nfltr/nfltr/relaycore/grpcfactory"
	"golang.org/x/sync/errgroup"
	"google.golang.org/grpc"
)

// AgentPort is the agent port, the agent side of the relay's one public
// port (SplitAgents), as every composition serves it
// (Serve, and a larger relay composing its own): the dispatcher's gRPC
// server authenticated by Auth, the busy agents' TCP data connections
// taken off Listener, the agent link over QUIC beside it, and
// Core.ServeAgents until the drain lets the port stop.
type AgentPort struct {
	Core   *session.Core
	Logger *slog.Logger
	Auth   *identity.Authenticator
	// PeerCertificates lets the gRPC server see the client's certificate
	// (an mTLS identity provider).
	PeerCertificates bool
	Listener         net.Listener
	// QUIC, with QUICTLS, serves the agent link over QUIC
	// (agent_link.quic.listen); nil: none.
	QUIC    net.PacketConn
	QUICTLS *tls.Config
	// Connect is the /connect handler the proxy port serves: the QUIC
	// port takes the clients' data connection too
	// (dataplane.ConnectALPN); nil: agents only.
	Connect http.Handler
	// Fanout is HTTP ingress's (nil: none); WaitClients the client
	// sessions' drain (Core.StopGRPC).
	Fanout      func(context.Context) error
	Grace       time.Duration
	WaitClients func(bound time.Duration) time.Duration
	// GRPC, when set, is given the gRPC server once the port is set up,
	// before it accepts: a composition serving gRPC calls that reach its
	// HTTP side (a client without the agent ALPN) hands them to it (nil:
	// none). Composition.Run starts that side after it.
	GRPC func(*grpc.Server)
}

// Serve serves the port until ctx ends and the drain lets it stop. The
// data plane is taken off the listener first: the QUIC agent link needs
// it (TCPDispatcher.Link), so it comes before the QUIC link and before
// the gRPC server accepts (TestAgentLinkSurvivesReconnect).
func (p AgentPort) Serve(ctx context.Context) error { return p.serve(ctx, func() {}) }

// serve is Serve, calling ready once the port is set up: every part a call
// needs, on whichever side it arrives, is in place.
func (p AgentPort) serve(ctx context.Context, ready func()) error {
	opts := []grpcfactory.GRPCServerOption{grpcfactory.WithAuthenticator(p.Auth), grpcfactory.WithRelayID(p.Core.Dispatcher.RelayID), grpcfactory.WithNF1Anon(p.Core.NF1Anon())}
	if p.PeerCertificates {
		opts = append(opts, grpcfactory.WithPeerCertificates())
	}
	s := grpcfactory.NewGRPCServer(p.Logger, opts...)
	pb.RegisterDispatcherServer(s, p.Core.Dispatcher)
	l, c := p.Listener, p.Core
	var quic func(context.Context) error
	if c.TCPDispatcher != nil && l != nil {
		l = c.TCPDispatcher.DataPlaneListener(l)
		if p.QUIC != nil {
			var err error
			c.TCPDispatcher.ConnectQUIC = p.Connect
			if quic, err = c.TCPDispatcher.AgentLinkQUIC(p.QUIC, p.QUICTLS); err != nil {
				return err
			}
			p.Logger.Info("agent link: QUIC", "addr", p.QUIC.LocalAddr())
		}
	}
	accept := func(l net.Listener) error {
		if p.GRPC != nil {
			p.GRPC(s)
		}
		ready()
		return s.Serve(l)
	}
	serve := func(ctx context.Context) error {
		return c.ServeAgents(ctx, p.Logger, s, accept, l, p.Fanout, p.Grace, p.WaitClients)
	}
	if quic == nil {
		return serve(ctx)
	}
	eg, ctx := errgroup.WithContext(ctx)
	eg.Go(func() error { return quic(ctx) })
	eg.Go(func() error { return serve(ctx) })
	return eg.Wait()
}
