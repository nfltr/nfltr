// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package relaycoretest

import (
	"context"
	"encoding/json"
	"log/slog"
	"net"
	"testing"
	"time"

	"github.com/nfltr/link"
	"github.com/nfltr/link/peerlink"
	"github.com/nfltr/nfltr/relay/proto/wire/agentservices"
	"github.com/nfltr/nfltr/relay/proto/wire/dataplane"
	"github.com/nfltr/nfltr/relaycore/core/directory"
	"github.com/nfltr/nfltr/relaycore/core/identity"
	"github.com/nfltr/nfltr/relaycore/core/session"
	"github.com/nfltr/nfltr/relaycore/internal/replicahook"
	"github.com/nfltr/nfltr/relaycore/relaycoretest/memnettest"
)

// replicaLinkPort is where a sim replica takes the sessions its peers
// forward.
const replicaLinkPort = "7000"

// NewSimReplicas is NewSim for several replicas of one relay, one at each
// host (an IP): one directory for all of them, as replicas share Redis,
// one Key and Machine. A client of one replica reaches an agent connected
// to another: the session is forwarded on the replica link (link's
// peerlink, NameAuth: a trusted network) and served there as a hop of its
// chain (session.TCPDispatcher.ServeLinkTCP), as nfltr-relay's replicas
// do. dial makes the link's connections (n.Dial when nil): a test's
// middlebox on the replica hop. Call it inside the bubble; the test's
// cleanup stops them.
func NewSimReplicas(tb testing.TB, n *memnettest.Net, dial func(ctx context.Context, network, addr string) (net.Conn, error), hosts ...string) []*Relay {
	tb.Helper()
	if dial == nil {
		dial = n.Dial
	}
	dir := directory.NewMemoryCache()
	first := newKey(tb)
	out := make([]*Relay, 0, len(hosts))
	var drains []func(context.Context)
	tb.Cleanup(func() { // once every relay stopped (cleanups run last first)
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		for _, d := range drains {
			d(ctx)
		}
	})
	for _, host := range hosts {
		ln, err := n.Listen(net.JoinHostPort(host, replicaLinkPort))
		if err != nil {
			tb.Fatalf("relaycoretest: %v", err)
		}
		inv, err := directory.NewIPInventory(slog.New(slog.DiscardHandler), dir, time.Second, "", directory.GetStreamerCacheKey, directory.WithPodIP(host))
		if err != nil {
			tb.Fatalf("relaycoretest: %v", err)
		}
		l := &simLink{inv: inv}
		l.node, err = peerlink.New(peerlink.Config{
			Dial:     func(ctx context.Context, peer string) (net.Conn, error) { return dial(ctx, "tcp", peer) },
			Listener: ln,
			Link:     link.Config{Auth: link.NameAuth(host)},
		})
		if err != nil {
			tb.Fatalf("relaycoretest: %v", err)
		}
		l.ctl, err = peerlink.New(peerlink.Config{
			Dial: func(ctx context.Context, peer string) (net.Conn, error) { return dial(ctx, "tcp", peer) },
			Link: link.Config{Auth: link.NameAuth(host)},
		})
		if err != nil {
			tb.Fatalf("relaycoretest: %v", err)
		}
		served := make(chan error, 1)
		drains = append(drains, func(ctx context.Context) {
			_ = l.ctl.Drain(ctx)
			_ = l.node.Drain(ctx)
			select {
			case <-served:
			case <-ctx.Done():
			}
		})
		rep := &replicahook.Replica{Directory: dir, PodIP: host, Link: l, Serve: func(t *session.TCPDispatcher) {
			go func() {
				served <- l.node.Serve(func(_ string, open []byte, s peerlink.Session) { l.accept(t, open, s) })
			}()
		}}
		r := *first
		out = append(out, serveSim(tb, replicahook.With(context.Background(), rep), n, host, &r))
	}
	return out
}

// simLink is a sim replica's replica link.
type simLink struct {
	node *peerlink.Node
	ctl  *peerlink.Node        // control exchanges' sessions (TCPEndpoint.NF1Control): never behind another session's bytes
	inv  directory.IPInventory // where agents are, this replica's own reading as ""
}

// simOpen is the open of a session forwarded to an agent.
type simOpen struct {
	Agent, Target, Share, Client, Org string
	E2EE, Answer                      bool
	Caller                            identity.Principal
	NF1                               [agentservices.RIDSize]byte
	NF1Control, NF1Reattach           bool
	Instance                          dataplane.Instance
}

// DialRelay is session.PodDialer's: no RelayTunnel streams between sim
// replicas.
func (*simLink) DialRelay(context.Context, string, *slog.Logger) (*session.PodRelayStream, error) {
	return nil, session.ErrPeerLinkOff
}

// OpenAgent is session.TCPLinkOpener's: a session to ep's agent on the
// replica it is connected to.
func (l *simLink) OpenAgent(ctx context.Context, ep session.TCPEndpoint) (session.PeerSession, error) {
	host := ep.Replica
	if host == "" {
		var err error
		if host, err = l.inv.GetIP(ctx, ep.AgentID); err != nil {
			return nil, err
		}
	}
	b, err := json.Marshal(simOpen{Agent: ep.AgentID, Target: ep.TargetAddr, Share: ep.Share, Client: ep.ClientAddr, Org: ep.Org, E2EE: ep.E2EE, Answer: ep.Answer, Caller: ep.Caller, NF1: ep.NF1, NF1Control: ep.NF1Control, NF1Reattach: ep.NF1Reattach, Instance: ep.Instance})
	if err != nil {
		return nil, err
	}
	n := l.node
	if ep.NF1Control {
		n = l.ctl
	}
	return n.Open(ctx, net.JoinHostPort(host, replicaLinkPort), b)
}

func (l *simLink) accept(t *session.TCPDispatcher, open []byte, s peerlink.Session) {
	var o simOpen
	if json.Unmarshal(open, &o) != nil || o.Agent == "" {
		_ = s.Reset()
		return
	}
	t.ServeLinkTCP(s, session.TCPEndpoint{AgentID: o.Agent, TargetAddr: o.Target, Share: o.Share, ClientAddr: o.Client, Org: o.Org, E2EE: o.E2EE, Answer: o.Answer, Caller: o.Caller, NF1: o.NF1, NF1Control: o.NF1Control, NF1Reattach: o.NF1Reattach, Instance: o.Instance})
}
