// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package agenttest reaches the agent's test seams.
package agenttest

import (
	"context"
	"crypto/tls"
	"net"

	"github.com/nfltr/nfltr/relay/client/internal/relaydial"
	"github.com/pion/transport/v5"
)

// WithDialRelay returns ctx such that an agent Connected with it (directly,
// or nfnet.Listen's agent) opens its plaintext connections to the relay
// (Config.TLS off, no TLSConfig) with dial instead of TCP, and watches no
// network change of this host: a relay on an in-memory network.
func WithDialRelay(ctx context.Context, dial func(ctx context.Context, network, addr string) (net.Conn, error)) context.Context {
	return relaydial.With(ctx, dial)
}

// WithDirectNet returns ctx such that nfnet.Listen with it, and a
// nfnet.Dialer's first direct dial of an nf1 address, or of an
// organisation's service, with it, open their
// direct paths' sockets with listen instead of UDP, offer each socket's own
// address as its only host candidate, ask no gateway for a port mapping
// and watch no network change of this host: direct paths on an in-memory
// network (memnettest.Net.ListenUDPAt; give IPv4 addresses in their 4-byte
// form, as quic-go's simnet routes by the IP's bytes).
func WithDirectNet(ctx context.Context, listen func() net.PacketConn) context.Context {
	return relaydial.WithUDP(ctx, listen)
}

// WithRelayQUIC returns ctx such that, with WithDirectNet's sockets too,
// the leg to a relay dialled in plaintext (WithDialRelay, a nfnet
// Config.DialRelay) rides QUIC as it does to a TLS relay: nfnet.Listen's
// agent races its agent link, and a nfnet.Dialer its nf1 data
// connections, over QUIC to addr (the relay's UDP host:port on the test's
// network, an IP in its 4-byte routing form's text) with tc, from sockets
// of WithDirectNet, against the plaintext TCP one; what QUIC failures
// they remember is their own, not the process's.
func WithRelayQUIC(ctx context.Context, addr string, tc *tls.Config) context.Context {
	return relaydial.WithRelayQUIC(ctx, addr, tc)
}

// WithFailingInterfaces returns ctx such that the direct paths
// nfnet.Listen and a nfnet.Dialer make with it list no interface address
// of this host, as on Android 11 and later (net.InterfaceAddrs refused):
// their host candidates are only a DeviceNet's (agent.WithDeviceNet).
func WithFailingInterfaces(ctx context.Context) context.Context {
	return relaydial.WithNoInterfaces(ctx)
}

// WithBrowserNet returns ctx such that a browser direct path served with
// it (client/p2p BrowserDirect.ServeBrowser) makes its WebRTC connection
// on n instead of the host's network: a test's in-memory network (pion's
// vnet) inside a synctest bubble.
func WithBrowserNet(ctx context.Context, n transport.Net) context.Context {
	return relaydial.WithRTCNet(ctx, n)
}

// WithPathPicks returns ctx such that a nfnet.Dialer's direct paths made
// with it call picked with each path choice that compared the direct and
// relay goodputs of a transfer (DirectClientConfig.Remaining): "stay" or
// "relay" on a direct path; a LAN path is never compared.
func WithPathPicks(ctx context.Context, picked func(verdict string)) context.Context {
	return relaydial.WithPicks(ctx, picked)
}
