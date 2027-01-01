// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package session

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relay/client/agent"
	"github.com/nfltr/nfltr/relay/proto/pb"
	"github.com/nfltr/nfltr/relay/proto/wire/dataplane"
	"github.com/nfltr/nfltr/relaycore/internal/platform/tcprig"
	"google.golang.org/grpc/metadata"
)

// linkConns is how many agent-link connections the harness relay holds.
func linkConns(h *tunnelHarness) int {
	h.D.Link.Mu.Lock()
	defer h.D.Link.Mu.Unlock()
	n := 0
	for _, m := range h.D.Link.Conns {
		n += len(m)
	}
	return n
}

// TestAgentLinkUpForThePrimarysLife: on each transport an agent's link is
// up as soon as its primary registers, idle or not (its liveness is the
// agent's: LinkUp); sessions ride it, and it stays up while the agent idles
// between them, past what once retired it (auxIdle).
func TestAgentLinkUpForThePrimarysLife(t *testing.T) {
	t.Parallel()
	const auxIdle = 200 * time.Millisecond // its own
	for _, tc := range linkTransportAgents {
		t.Run(tc.transport, func(t *testing.T) {
			h := tcprig.StartTunnelHarnessWith(t, rigOptions, startTarget(t), nil, "", 0, relayCurrent, tc.ag, auxIdle)
			waitUntil(t, func() bool { return linkConns(h) == 1 },
				func() string {
					return fmt.Sprintf("idle agent holds %d agent-link connections, want its link up", linkConns(h))
				})
			if !h.D.LinkUp(harnessAgentID) {
				t.Fatal("LinkUp false with the link connected")
			}
			for round := range 2 {
				c := h.Dial(t)
				if _, err := c.Write(targetHeader('e', 0)); err != nil {
					t.Fatal(err)
				}
				_, _ = c.Write([]byte("x"))
				b := make([]byte, 1)
				if _, err := io.ReadFull(c, b); err != nil {
					t.Fatalf("round %d: %v", round, err)
				}
				if got := linkTransports(h); len(got) != 1 || got[0] != tc.transport {
					t.Fatalf("round %d: agent link on %v, want %s", round, got, tc.transport)
				}
				_ = c.Close()
				time.Sleep(3 * auxIdle) // idle past what once retired it //realclock: real-socket smoke: tcprig's relay and agent; nothing happens to wait for, only time that passes
				if n := linkConns(h); n != 1 {
					t.Fatalf("round %d: %d agent-link connections after idling, want the link kept", round, n)
				}
			}
			if h.Streams() != 1 {
				t.Errorf("%d frame streams, want the primary only", h.Streams())
			}
		})
	}
}

// TestAgentLinkIdleFleet: 20 idle agents on one relay each hold their
// agent link (one connection each), which a session to one of them rides.
func TestAgentLinkIdleFleet(t *testing.T) {
	t.Parallel()
	const agents = 20
	target := startTarget(t)
	h := startHarness(t, 0, relayCurrent, agentCurrent, func(ctx context.Context, client pb.DispatcherClient, dial agent.RelayDialer, logger *slog.Logger) {
		var wg sync.WaitGroup
		for i := range agents {
			wg.Go(func() {
				id := fmt.Sprintf("fleet-%d", i)
				if i == 0 {
					id = harnessAgentID // the one sessions go to
				}
				sctx := metadata.AppendToOutgoingContext(ctx, harnessAgentHeader, id)
				_ = agent.RunTCPTunnel(ctx, client, dial, sctx, "", logger)
			})
		}
		wg.Wait()
	}, func(ctx context.Context, d *TCPDispatcher, c net.Conn) {
		d.HandleConn(ctx, c, TCPEndpoint{AgentID: harnessAgentID, TargetAddr: target})
	})
	waitUntil(t, func() bool { return linkConns(h) == agents },
		func() string {
			return fmt.Sprintf("%d idle agents hold %d agent-link connections, want one each", agents, linkConns(h))
		})
	if err := echo(h, t, []byte("one agent")); err != nil {
		t.Fatal(err)
	}
	if n := linkConns(h); n != agents {
		t.Fatalf("%d agent-link connections after one agent's session, want %d", n, agents)
	}
}

// TestAgentLinkDialUnanswered: an agent that asked for the link but does
// not dial it: concurrent sessions send it one request and take the frame
// streams after agentLinkDialWait; later ones do not wait.
func TestAgentLinkDialUnanswered(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		l := newTestAgentLink(t)
		p := NewTCPAgentStream()
		p.agent, p.token = "agent", "silent-token"
		l.d.bound[p.token] = p
		p.link.asked = dataplane.AgentLinkTCP
		start := time.Now()
		var wg sync.WaitGroup
		for range 10 {
			wg.Go(func() {
				if _, _, ok, err := l.open(context.Background(), p, &pb.TCPData{TargetAddr: "x:1"}, false); ok || err != nil {
					t.Errorf("open: ok %v err %v, want the frame streams", ok, err)
				}
			})
		}
		wg.Wait()
		if d := time.Since(start); d != agentLinkDialWait {
			t.Errorf("sessions took the frame streams after %s, want %s", d, agentLinkDialWait)
		}
		if n := len(p.SendCh); n != 1 {
			t.Fatalf("%d frames to the agent, want one dial request", n)
		}
		if f := <-p.SendCh; f.GetSessionId() != dataplane.AgentLinkSID || string(f.GetData()) != dataplane.AgentLinkDial {
			t.Fatalf("frame %v, want the dial request", f)
		}
		start = time.Now()
		if _, _, ok, _ := l.open(context.Background(), p, &pb.TCPData{TargetAddr: "x:1"}, false); ok {
			t.Fatal("open on a link that never came up")
		}
		if d := time.Since(start); d != 0 {
			t.Errorf("a later session waited %s for the link", d)
		}
		if n := len(p.SendCh); n != 0 {
			t.Errorf("%d more requests to an agent that did not answer", n)
		}
	})
}

// TestAgentLinkEndsWithItsPort: closing the agent port's listener ends the
// agent link's TCP Node (its Serve, waiting in Accept) too.
func TestAgentLinkEndsWithItsPort(t *testing.T) {
	t.Parallel()
	d := NewTCPDispatcher(slog.New(slog.DiscardHandler), nil, nil)
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_ = d.DataPlaneListener(inner)
	_ = inner.Close()
	<-d.Link.ln.done // else the test's timeout: the agent link's listener is still open after its port closed
}
