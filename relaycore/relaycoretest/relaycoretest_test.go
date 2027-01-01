// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package relaycoretest_test

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/internal/platform/stalltest"
	"github.com/nfltr/nfltr/relay/client/agent"
	"github.com/nfltr/nfltr/relay/client/agent/agenttest"
	pb "github.com/nfltr/nfltr/relay/proto/pb"
	"github.com/nfltr/nfltr/relay/proto/wire/agentservices"
	"github.com/nfltr/nfltr/relay/proto/wire/dataplane"
	"github.com/nfltr/nfltr/relaycore/internal/platform/leakcheck"
	"github.com/nfltr/nfltr/relaycore/relaycoretest"
	"github.com/nfltr/nfltr/relaycore/relaycoretest/memnettest"
)

func TestMain(m *testing.M) { os.Exit(leakcheck.Run(m)) }

// newRelay is a relay core on n (relaycoretest.NewSim) at an address of
// its own: an IP, which gRPC's resolver takes without a DNS lookup.
func newRelay(t *testing.T, n *memnettest.Net) *relaycoretest.Relay {
	t.Helper()
	k := relays.Add(1)
	return relaycoretest.NewSim(t, n, fmt.Sprintf("10.0.%d.%d", k/250%250, k%250+1))
}

var relays atomic.Int64

// pause waits d on the clock of the test's synctest bubble.
func pause(d time.Duration) {
	ctx, cancel := context.WithTimeout(context.Background(), d)
	defer cancel()
	<-ctx.Done()
}

// echoService is a tcp service's target in this process that echoes each
// session's bytes, then closes it; t's end closes it.
func echoService(t testing.TB) *agent.SessionQueue {
	q := agent.NewSessionQueue(0)
	t.Cleanup(func() { _ = q.Close() })
	go func() {
		for c, err := q.Accept(); err == nil; c, err = q.Accept() {
			go func() { _, _ = io.Copy(c, c); _ = c.Close() }()
		}
	}()
	return q
}

// echoThrough connects an agent serving "echo" (echoService) to r on n
// and sends msg through r to it as a client of r's key; it returns what
// came back.
func echoThrough(tb testing.TB, n *memnettest.Net, r *relaycoretest.Relay, msg string) string {
	tb.Helper()
	table, err := agent.NewServiceTable([]agent.Service{{Name: "echo", Kind: agentservices.TCP, Queue: echoService(tb)}})
	if err != nil {
		tb.Fatalf("%v", err)
	}
	decl := agentservices.Format([]agentservices.Decl{{Name: "echo", Kind: agentservices.TCP}})
	a := agent.New(agent.Config{ServerAddr: r.GRPC, AgentID: "echo", Token: r.Key, Logger: slog.New(slog.DiscardHandler)},
		agent.WithMetadata(agentservices.Header, decl),
		agent.WithConnected(func(agent.Connection) (*agent.Tunnel, error) { return &agent.Tunnel{Services: table}, nil }))
	if err := a.Connect(agenttest.WithDialRelay(tb.Context(), n.Dial)); err != nil {
		tb.Fatalf("agent: %v", err)
	}
	tb.Cleanup(a.Close)
	nc, err := n.Dial(tb.Context(), "tcp", r.Proxy)
	if err != nil {
		tb.Fatalf("%v", err)
	}
	m, _, err := dataplane.Upgrade(tb.Context(), nc, "relay", r.Key, 1<<20)
	if err != nil {
		tb.Fatalf("upgrade: %v", err)
	}
	go func() { _ = m.Serve(nil) }()
	tb.Cleanup(func() { _ = m.Close() })
	for deadline := stalltest.NewDeadline(15 * time.Second); ; pause(50 * time.Millisecond) { // the agent registers its TCP stream just after Connect
		s, err := m.Open(&pb.TCPData{AgentId: r.Ref("echo"), TargetAddr: "echo"})
		if err == nil {
			buf := make([]byte, len(msg))
			if _, err = s.Write([]byte(msg)); err == nil {
				if _, err = io.ReadFull(s, buf); err == nil {
					_ = s.Close()
					return string(buf)
				}
			}
		}
		if deadline.Passed() {
			tb.Fatalf("no session through the relay: %v", err)
		}
	}
}

// TestNewCarriesBytes: two relays in one process each carry their own
// key's bytes to their agent.
func TestNewCarriesBytes(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		n := memnettest.NewNet(1)
		for i := range 2 {
			r := newRelay(t, n)
			if got := echoThrough(t, n, r, fmt.Sprint("hello ", i)); got != fmt.Sprint("hello ", i) {
				t.Fatalf("echoed %q", got)
			}
		}
	})
}
