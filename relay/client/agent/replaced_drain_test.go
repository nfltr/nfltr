// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"context"
	"log/slog"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/nfltr/nfltr/relay/proto/pb"
	"github.com/nfltr/nfltr/relay/proto/wire/agentservices"
	"github.com/nfltr/nfltr/relay/proto/wire/agentwire"
	"github.com/nfltr/nfltr/relay/proto/wire/dataplane"
)

// keepsRelay is a drainRelay that answers how long it keeps a replaced
// connection's sessions, and tells what the agent stated.
type keepsRelay struct {
	drainRelay
	keeps  time.Duration // 0: it answers nothing, as one from before the answer
	stated chan []string
}

func (f *keepsRelay) ConnectTCP(stream grpc.BidiStreamingServer[pb.TCPData, pb.TCPData]) error {
	defer close(f.ended)
	in, _ := metadata.FromIncomingContext(stream.Context())
	f.stated <- in.Get(dataplane.DrainForHeader)
	_ = stream.SendHeader(metadata.Pairs(append(agentwire.WelcomePairs("v-test"), dataplane.DrainForPairs(f.keeps)...)...))
	if err := stream.Send(&pb.TCPData{SessionId: "s1", Open: true, TargetAddr: "svc"}); err != nil {
		return err
	}
	<-stream.Context().Done()
	return nil
}

// TestStopSaysWhenTheRelayCutsSooner (relay-core spec/ReplacedDrain.tla
// KeepsWord): the agent states its drain to its relay, and a stop says so
// when the relay ends its open sessions before that drain does: the one of
// an agent another process took over, by what the relay answered it keeps
// them, or by the 30 s of a relay that answers nothing. A relay that keeps
// them long enough gets no word.
func TestStopSaysWhenTheRelayCutsSooner(t *testing.T) {
	t.Parallel()
	const old = 0
	for name, tc := range map[string]struct {
		drain, keeps time.Duration
		taken        time.Duration // from the takeover to the stop; negative: none
		says         []string      // parts of the one line it says; nil: none
	}{
		"taken over, kept for the drain":  {2 * time.Minute, 150 * time.Second, 10 * time.Second, nil},
		"taken over, past the bound":      {time.Hour, 630 * time.Second, 10 * time.Second, []string{"another process serves this agent now: if it reached another replica", `"sessions end within"=10m20s`, "the relay's limit"}},
		"taken over, an old relay":        {2 * time.Minute, old, 10 * time.Second, []string{"another process serves this agent now: if it reached another replica", `"sessions end within"=20s`, "update the relay"}},
		"taken over, a short drain":       {15 * time.Second, old, 10 * time.Second, nil},
		"stopped alone, kept":             {2 * time.Minute, 150 * time.Second, -1, nil},
		"stopped alone, an old relay":     {2 * time.Minute, old, -1, []string{"if another process takes this agent over at another replica", `"sessions end within"=30s`, "update the relay"}},
		"stopped alone, the default time": {5 * time.Second, old, -1, nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				settleAtEnd(t)
				f := &keepsRelay{keeps: tc.keeps, stated: make(chan []string, 1), drainRelay: drainRelay{ended: make(chan struct{}),
					moveRelay: moveRelay{streams: make(chan grpc.BidiStreamingServer[pb.HTTPProxyResponse, pb.HTTPProxyRequest], 1), ends: make(chan chan struct{}, 1),
						endErr: status.Error(codes.FailedPrecondition, "this session was replaced by a newer one with the same agent ID and key")}}}
				n := &relayNet{}
				srv := grpc.NewServer(grpc.KeepaliveEnforcementPolicy(keepalive.EnforcementPolicy{MinTime: 25 * time.Second, PermitWithoutStream: true})) // the relay's
				pb.RegisterDispatcherServer(srv, f)
				defer n.serve(srv)()
				q := NewSessionQueue(0)
				defer q.Close() //nolint:errcheck
				table, err := NewServiceTable([]Service{{Name: "svc", Kind: agentservices.TCP, Queue: q}})
				if err != nil {
					t.Fatal(err)
				}
				ctx, stop := context.WithCancel(context.Background())
				defer stop()
				var said lockedBuf
				a := newMemAgent(n, Config{AgentID: "rolls", Drain: tc.drain, Logger: slog.New(slog.NewTextHandler(&said, &slog.HandlerOptions{Level: slog.LevelWarn}))},
					WithConnected(func(Connection) (*Tunnel, error) { return &Tunnel{Services: table}, nil }))
				if err := a.Connect(ctx); err != nil {
					t.Fatal(err)
				}
				if got := dataplane.DrainFor(arrives(t, f.stated, "the TCP stream")); got != tc.drain {
					t.Errorf("the agent stated a drain of %s, want %s", got, tc.drain)
				}
				if _, err := q.Accept(); err != nil { // the open session: neither end closes it
					t.Fatal(err)
				}
				pause(time.Second)
				if tc.taken >= 0 {
					close(<-f.ends)
					pause(tc.taken)
				}
				at := time.Now()
				stop()
				select {
				case <-f.ended:
				case <-after(t, 2*time.Hour):
					t.Fatal("the agent held its session for two hours")
				}
				if d := time.Since(at); d < tc.drain || d > tc.drain+time.Second {
					t.Errorf("the agent left its open session %s after the stop, want %s", d, tc.drain)
				}
				arrives(t, a.Done(), "the agent's stop")
				var lines []string
				for l := range strings.Lines(said.String()) {
					if strings.Contains(l, "sessions end within") {
						lines = append(lines, l)
					}
				}
				if tc.says == nil && len(lines) > 0 || tc.says != nil && len(lines) != 1 {
					t.Fatalf("it said %q, want %q", lines, tc.says)
				}
				for _, part := range tc.says {
					if !strings.Contains(lines[0], part) {
						t.Errorf("it said %q, want %q in it", lines[0], part)
					}
				}
			})
		})
	}
}
