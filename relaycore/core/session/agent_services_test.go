// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package session

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/proto/wire/agentservices"
	"github.com/nfltr/nfltr/relay/proto/wire/agentwire"
	"github.com/nfltr/nfltr/relaycore/core/directory"
	"github.com/nfltr/nfltr/relaycore/core/session/sessiontest/fake"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

func TestDeclaredServicesFailClosed(t *testing.T) {
	t.Parallel()
	ctx := func(vals ...string) context.Context {
		md := metadata.MD{}
		for _, v := range vals {
			md.Append(agentservices.Header, v)
		}
		return metadata.NewIncomingContext(context.Background(), md)
	}
	if d, err := declaredServices(ctx(), nil); d != nil || err != nil {
		t.Fatalf("no declaration: %v %v", d, err)
	}
	if d, err := declaredServices(ctx("web=http,db=tcp"), nil); err != nil || len(d) != 2 {
		t.Fatalf("declaration: %v %v", d, err)
	}
	for _, vals := range [][]string{{"web=http", "db=tcp"}, {"web"}, {"localhost:22=tcp"}, {""}} {
		if _, err := declaredServices(ctx(vals...), nil); status.Code(err) != codes.InvalidArgument {
			t.Errorf("%q: %v, want InvalidArgument", vals, err)
		}
	}
}

// claimInventory marks claimed once the session's inventory claim, a
// step between the accept and the agent's registration that a shared store
// (Redis) makes slow, is done.
type claimInventory struct {
	directory.IPInventory
	claimed *atomic.Bool
}

func (s claimInventory) SetIPWithAgentInfo(ctx context.Context, agentID string, labels map[string]string, capabilities []string, ttl time.Duration) error {
	err := s.IPInventory.SetIPWithAgentInfo(ctx, agentID, labels, capabilities, ttl)
	s.claimed.Store(true)
	return err
}

// headerProbe reports, at the relay's response header (the agent learns
// it is connected), whether ok held then.
type headerProbe struct {
	ok  func() bool
	got chan bool
}

func (h headerProbe) SendHeader(metadata.MD) error {
	select {
	case h.got <- h.ok():
	default:
	}
	return nil
}

// httpHeaderProbe and tunnelHeaderProbe are agent streams with a headerProbe.
type httpHeaderProbe struct {
	*mockConnectHTTPServer
	headerProbe
}

func (h httpHeaderProbe) SendHeader(md metadata.MD) error { return h.headerProbe.SendHeader(md) }

type tunnelHeaderProbe struct {
	*fake.MockAgentTunnelServer
	headerProbe
}

func (h tunnelHeaderProbe) SendHeader(md metadata.MD) error { return h.headerProbe.SendHeader(md) }

// TestConnectHTTPAcceptsOnceRegistered: an agent learns it is connected
// (ConnectHTTP's response header) only once the relay routes to it, so a
// share it requests for a declared service at once is never refused as
// "not connected here".
func TestConnectHTTPAcceptsOnceRegistered(t *testing.T) {
	t.Parallel()
	d, cancel := newTestDispatcher(t)
	defer cancel()
	var claimed atomic.Bool
	d.IPInventory = claimInventory{d.IPInventory, &claimed}
	ctx := testPrincipal(metadata.NewIncomingContext(context.Background(),
		fake.AgentMD(append([]string{"x-apikey-agentID", "svc-agent", "x-auth-method", "apikey", agentservices.Header, "web=http"}, agentwire.Self().HelloPairs()...)...)))
	registered := func() bool {
		services, connected := d.AgentServices("svc-agent")
		return claimed.Load() && connected && len(services) == 1
	}
	http := httpHeaderProbe{&mockConnectHTTPServer{ctx: ctx}, headerProbe{ok: registered, got: make(chan bool, 1)}}
	_ = d.ConnectHTTP(http) // its Recv ends the session at once
	if !accepted(http.got) {
		t.Fatal("ConnectHTTP accepted before the agent was registered")
	}

	// The same for an AgentTunnel (A2A) agent.
	var claimedA2A atomic.Bool
	d.StreamerIPInventory = claimInventory{d.StreamerIPInventory, &claimedA2A}
	a2a := tunnelHeaderProbe{&fake.MockAgentTunnelServer{Ctx: ctx}, headerProbe{got: make(chan bool, 1), ok: func() bool {
		_, ok := d.Upstreams.Load("svc-agent")
		return claimedA2A.Load() && ok
	}}}
	_ = d.AgentTunnel(a2a)
	if !accepted(a2a.got) {
		t.Fatal("AgentTunnel accepted before the agent was registered")
	}
}

// accepted reports a header sent (got) once the agent was registered.
func accepted(got chan bool) bool {
	select {
	case ok := <-got:
		return ok
	default:
		return false // no header at all
	}
}
