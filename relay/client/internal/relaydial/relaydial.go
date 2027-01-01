// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package relaydial carries, in a context, the dialer an agent's Connect
// uses for its plaintext connections to the relay instead of TCP (a test's
// in-memory relay), and the sockets direct paths open instead of UDP (that
// network's). agenttest sets them; the agent and nfnet read them. It also
// holds the agent's constructors that read the sockets (ServiceTable,
// DirectClient), so that test seam adds nothing to the agent's API.
package relaydial

import (
	"context"
	"crypto/tls"
	"net"

	"github.com/nfltr/nfltr/relay/client/internal/relaynames"
	"github.com/nfltr/nfltr/relay/proto/wire/dataplane"
)

// Func opens a connection to addr on network.
type Func func(ctx context.Context, network, addr string) (net.Conn, error)

type key struct{}

// With returns ctx carrying dial.
func With(ctx context.Context, dial Func) context.Context {
	return context.WithValue(ctx, key{}, dial)
}

// From returns ctx's dialer, nil if none.
func From(ctx context.Context) Func {
	d, _ := ctx.Value(key{}).(Func)
	return d
}

// UDP opens a direct path's socket on a test's in-memory network.
type UDP func() net.PacketConn

type namesKey struct{}

// WithNames returns ctx carrying a Dialer's memory of its relay's addresses,
// for the direct client made with it.
func WithNames(ctx context.Context, n *relaynames.Names) context.Context {
	return context.WithValue(ctx, namesKey{}, n)
}

// NamesFrom returns ctx's memory of the relay's addresses, nil if none.
func NamesFrom(ctx context.Context) *relaynames.Names {
	n, _ := ctx.Value(namesKey{}).(*relaynames.Names)
	return n
}

type udpKey struct{}

// WithUDP returns ctx carrying udp.
func WithUDP(ctx context.Context, udp UDP) context.Context {
	return context.WithValue(ctx, udpKey{}, udp)
}

// UDPFrom returns ctx's direct-path sockets, nil if none.
func UDPFrom(ctx context.Context) UDP {
	u, _ := ctx.Value(udpKey{}).(UDP)
	return u
}

// RelayQUIC is a test relay's QUIC port: its UDP host:port on the test's
// network and the TLS to dial it with.
type RelayQUIC struct {
	Addr string
	TLS  *tls.Config
}

type relayQUICKey struct{}

// WithRelayQUIC returns ctx naming the QUIC port of a test's relay whose
// TCP side is dialled in plaintext (With): with ctx's UDP sockets
// (WithUDP), an agent's link and nfnet's nf1 data connections race QUIC
// to it from those sockets, as they do to a TLS relay.
func WithRelayQUIC(ctx context.Context, addr string, tc *tls.Config) context.Context {
	return context.WithValue(ctx, relayQUICKey{}, &RelayQUIC{Addr: addr, TLS: tc})
}

// RelayQUICFrom returns ctx's test relay's QUIC port when ctx carries it
// and UDP sockets, with those sockets; else nil.
func RelayQUICFrom(ctx context.Context) (*RelayQUIC, UDP) {
	q, _ := ctx.Value(relayQUICKey{}).(*RelayQUIC)
	udp := UDPFrom(ctx)
	if q == nil || udp == nil {
		return nil, nil
	}
	return q, udp
}

type noIfacesKey struct{}

// WithNoInterfaces returns ctx whose direct paths list no interface
// address of this host (a test of a platform that refuses the listing).
func WithNoInterfaces(ctx context.Context) context.Context {
	return context.WithValue(ctx, noIfacesKey{}, true)
}

// NoInterfaces: ctx's direct paths list no interface address.
func NoInterfaces(ctx context.Context) bool {
	b, _ := ctx.Value(noIfacesKey{}).(bool)
	return b
}

// ServiceTable and DirectClient are set by package agent: NewServiceTable
// (services is []agent.Service, the table an *agent.ServiceTable) and
// NewDirectClient (cfg is an agent.DirectClientConfig, the client an
// *agent.DirectClient) with their direct paths on ctx's UDP sockets if it
// carries them.
var (
	ServiceTable func(ctx context.Context, services any) (any, error)
	DirectClient func(ctx context.Context, cfg any) (any, error)
)

type controlKey struct{}

type reattachKey struct{}

// WithNF1Control returns ctx marking the nf1 open it carries as a direct
// path's control exchange (pb.TCPData.nf1_control): agent's DirectClient
// sets it on the opens of its control exchanges, nfnet's opens read it,
// so agent.NF1Route's Open needs no parameter of its own.
func WithNF1Control(ctx context.Context) context.Context {
	return context.WithValue(ctx, controlKey{}, true)
}

// NF1Control reports whether ctx marks a control exchange's open.
func NF1Control(ctx context.Context) bool {
	c, _ := ctx.Value(controlKey{}).(bool)
	return c
}

// WithNF1Reattach returns ctx marking the nf1 open it carries as a
// relayed re-attach (pb.TCPData.nf1_reattach): the relay opens it on a
// fresh connection of the agent's.
func WithNF1Reattach(ctx context.Context) context.Context {
	return context.WithValue(ctx, reattachKey{}, true)
}

// NF1Reattach reports whether ctx marks a re-attach's open.
func NF1Reattach(ctx context.Context) bool {
	c, _ := ctx.Value(reattachKey{}).(bool)
	return c
}

type watchKey struct{}

// WithNF1Watch returns ctx marking the nf1 open it carries as a share's watch
// (agent direct_word.go): it goes on a data connection of its own that counts
// among a source's extra ones, never on one opened ahead for a session.
func WithNF1Watch(ctx context.Context) context.Context {
	return context.WithValue(ctx, watchKey{}, true)
}

// NF1Watch reports whether ctx marks a watch's open.
func NF1Watch(ctx context.Context) bool {
	c, _ := ctx.Value(watchKey{}).(bool)
	return c
}

type instanceKey struct{}

// WithInstance returns ctx carrying the agent process a session's re-attach
// is for (pb.TCPData.instance): the relay opens it on a connection of that
// process or refuses it.
func WithInstance(ctx context.Context, i dataplane.Instance) context.Context {
	return context.WithValue(ctx, instanceKey{}, i)
}

// Instance is the process ctx's open is for; the zero instance: none.
func Instance(ctx context.Context) dataplane.Instance {
	i, _ := ctx.Value(instanceKey{}).(dataplane.Instance)
	return i
}

type rtcNetKey struct{}

// WithRTCNet returns ctx carrying n, the network a browser direct path's
// WebRTC connection uses (a test's in-memory network, a pion transport.Net).
// Untyped: the relay core links this package and must not link pion.
func WithRTCNet(ctx context.Context, n any) context.Context {
	return context.WithValue(ctx, rtcNetKey{}, n)
}

// RTCNetFrom returns ctx's WebRTC network, nil if none (the host's).
func RTCNetFrom(ctx context.Context) any {
	return ctx.Value(rtcNetKey{})
}

type pathLogKey struct{}

// WithPathLog returns ctx carrying l, an *agent.PathLog: the service table,
// the direct client and the agent made with ctx tell it their paths.
// Untyped: package agent imports this one.
func WithPathLog(ctx context.Context, l any) context.Context {
	return context.WithValue(ctx, pathLogKey{}, l)
}

// PathLogFrom returns ctx's path log, nil if none.
func PathLogFrom(ctx context.Context) any { return ctx.Value(pathLogKey{}) }

type picksKey struct{}

// WithPicks returns ctx such that a DirectClient made with it calls
// picked with each path choice that compared goodputs (a test's count;
// the agent's direct paths, pathpick.go).
func WithPicks(ctx context.Context, picked func(verdict string)) context.Context {
	return context.WithValue(ctx, picksKey{}, picked)
}

// PicksFrom is WithPicks' function (nil: none).
func PicksFrom(ctx context.Context) func(verdict string) {
	f, _ := ctx.Value(picksKey{}).(func(string))
	return f
}
