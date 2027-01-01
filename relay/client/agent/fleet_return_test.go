// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relay/proto/pb"
	"github.com/nfltr/nfltr/relay/proto/wire/agentwire"
	"google.golang.org/grpc"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/grpc/metadata"
)

// pacedNet is a relayNet whose relay finishes a bounded number of
// handshakes a second: a dial connects at once (the relay's port is
// open), and the relay answers the connection once it has done one
// handshake's work for it.
type pacedNet struct {
	mu sync.Mutex
	l  *pacedListener
}

// pacedListener is a pacedNet's relay: rate handshakes a second in all,
// worked on all at once when shared (a server with a goroutine per
// connection, its CPU split between them) and else one after the other in
// the order they came. It cannot tell a connection whose agent gave up
// from one that still waits, so that one gets the same work. A
// connection it has not answered limit after it came is dropped, as a
// relay's grpc.connection_timeout does (0: never).
type pacedListener struct {
	rate   float64
	shared bool
	limit  time.Duration
	ready  chan net.Conn
	wake   chan struct{}
	done   chan struct{}
	once   sync.Once

	mu       sync.Mutex
	open     []*pacedConn // by arrival
	work     float64      // shared: the handshakes' worth of work every open connection got since the start
	last     time.Time
	answered int // connections the relay finished a handshake for
	dropped  int // connections it dropped at limit
}

type pacedConn struct {
	c    net.Conn
	at   time.Time
	base float64 // shared: work when it came
	got  float64 // in turn: its own
}

func (n *pacedNet) dial(_ context.Context, network, _ string) (net.Conn, error) {
	n.mu.Lock()
	l := n.l
	n.mu.Unlock()
	if l != nil {
		select {
		case <-l.done:
		default:
			c, s := newMemConns()
			l.mu.Lock()
			l.advance()
			l.open = append(l.open, &pacedConn{c: s, at: time.Now(), base: l.work})
			l.mu.Unlock()
			select {
			case l.wake <- struct{}{}:
			default:
			}
			return c, nil
		}
	}
	return nil, &net.OpError{Op: "dial", Net: network, Err: syscall.ECONNREFUSED}
}

// advance does the relay's work since last; l.mu held.
func (l *pacedListener) advance() {
	now := time.Now()
	if n := len(l.open); n > 0 {
		did := l.rate * now.Sub(l.last).Seconds()
		if l.shared {
			l.work += did / float64(n)
		} else {
			l.open[0].got += did
		}
	}
	l.last = now
}

// run answers and drops connections as their time comes.
func (l *pacedListener) run() {
	const done = 1 - 1e-9
	for {
		l.mu.Lock()
		l.advance()
		next := time.Hour
		for len(l.open) > 0 {
			f := l.open[0]
			got := f.got
			if l.shared {
				got = l.work - f.base
			}
			if got >= done {
				l.open = l.open[1:]
				l.answered++
				l.ready <- f.c
				continue
			}
			if age := time.Since(f.at); l.limit > 0 && age >= l.limit {
				l.open = l.open[1:]
				l.dropped++
				_ = f.c.Close()
				continue
			}
			share := 1.0
			if l.shared {
				share = float64(len(l.open))
			}
			next = max(time.Duration((1-got)*share/l.rate*float64(time.Second)), time.Microsecond)
			if l.limit > 0 {
				next = min(next, max(l.limit-time.Since(f.at), time.Microsecond))
			}
			break
		}
		l.mu.Unlock()
		select {
		case <-l.wake:
		case <-bubbleAfter(next):
		case <-l.done:
			return
		}
	}
}

func (l *pacedListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ready:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *pacedListener) Close() error   { l.once.Do(func() { close(l.done) }); return nil }
func (l *pacedListener) Addr() net.Addr { return pipeAddr{} }

// serve serves f on n until the returned stop.
func (n *pacedNet) serve(f pb.DispatcherServer, l *pacedListener) (stop func()) {
	l.ready, l.wake, l.done, l.last = make(chan net.Conn, 1<<16), make(chan struct{}, 1), make(chan struct{}), time.Now()
	// A relay permits its agents' keepalive pings (grpcclient.KeepaliveParams).
	srv := grpc.NewServer(grpc.KeepaliveEnforcementPolicy(keepalive.EnforcementPolicy{MinTime: 30 * time.Second, PermitWithoutStream: true}))
	pb.RegisterDispatcherServer(srv, f)
	n.mu.Lock()
	n.l = l
	n.mu.Unlock()
	go l.run()
	go func() { _ = srv.Serve(l) }()
	return func() {
		n.mu.Lock()
		if n.l == l {
			n.l = nil
		}
		n.mu.Unlock()
		srv.Stop()
	}
}

// fleetRelay holds every agent's stream and notes when each agent came.
type fleetRelay struct {
	pb.UnimplementedDispatcherServer
	mu   sync.Mutex
	here map[string]time.Time
}

func (f *fleetRelay) ConnectHTTP(stream grpc.BidiStreamingServer[pb.HTTPProxyResponse, pb.HTTPProxyRequest]) error {
	md, _ := metadata.FromIncomingContext(stream.Context())
	id := ""
	if v := md.Get("x-agent-id"); len(v) > 0 {
		id = v[0]
	}
	_ = stream.SendHeader(metadata.Pairs(append(agentwire.WelcomePairs("test"), "x-resolved-agent-id", id)...))
	f.mu.Lock()
	if _, ok := f.here[id]; !ok {
		f.here[id] = time.Now()
	}
	f.mu.Unlock()
	<-stream.Context().Done()
	return nil
}

// since is when each agent came, after start, in order.
func (f *fleetRelay) since(start time.Time) []time.Duration {
	f.mu.Lock()
	defer f.mu.Unlock()
	var at []time.Duration
	for _, t := range f.here {
		at = append(at, t.Sub(start))
	}
	slices.Sort(at)
	return at
}

// TestFleetReturnsAfterARelayRestart: a relay restarts under 1,000 agents
// and can finish 50 handshakes a second (or 30), so it needs 20 s for all
// of them (33 s), and it gives each connection 10 s (its
// grpc.connection_timeout). Every agent is back within a bound, and the
// relay spends no handshake on an agent that gave the connection up.
//
// The bounds. Every agent's connection is at the relay within 1.5 s of
// its return (redials of a relay that refuses are a second apart at
// most, plus jitter) and ends, answered or dropped, 10 s later: 11.5 s.
// An agent whose connection was dropped for the nth time in a row dials
// again within 0.3 s (the gRPC connection's first backoff, which shows
// the connection ended) plus stallDelay(n), at most 10, 20, 40, 80,
// 160 s, and that connection ends within 10 s: round n ends 20.3, 30.3,
// 50.3, 90.3, 170.3 s after the one before.
//
//   - A relay that works on all its handshakes at once finishes one only
//     while fewer are open than it finishes in 10 s. Once a round's dials
//     are spread over twice the time it needs for the whole fleet (40 s
//     at 50 a second, 80 s at 30) they come at half its rate at most and
//     are answered as they come, but for one that meets the last of an
//     earlier round; the bound is the end of the round after: 11.5 +
//     20.3 + 30.3 + 50.3 + 90.3 s, 203 s, and 170.3 s more, 374 s, at 30.
//     (Seen: 49 s, and 123 to 186 s at 30. An argument, not a proof: the
//     waits are random.)
//   - A relay that takes them in turn answers the first 500 and drops at
//     most 500, which come again within 10.3 s and are answered within
//     10 s whenever they come: 11.5 + 10.3 + 10 s, 32 s. (Seen: 21 s.)
//
// Before, the agents dialled together again within a second of each
// timeout, every 10 s. The relay that works on all at once finished no
// handshake in 10 minutes (59,999 dropped); the relay that takes them in
// turn had all agents back after 30.5 s and finished 1,500 handshakes
// for them: every agent gave up the connection it waited on 8 s after
// the stop (a move's time, which a restart is not), 500 of them
// connections the relay then worked on.
func TestFleetReturnsAfterARelayRestart(t *testing.T) {
	t.Parallel()
	const limit = 10 * time.Second // the relay's time for a handshake; the agent waits longer (connectPatience)
	// Under the race detector a quarter of the fleet and of the relay's
	// rate, so the same times: 1,000 agents hold 2 GB there.
	agents := 1000
	if raceDetector {
		agents = 250
	}
	for name, c := range map[string]struct {
		rate   float64 // handshakes a second the restarted relay finishes for 1,000 agents
		shared bool
		within time.Duration
	}{
		"handshakes at once":        {50, true, 203 * time.Second},
		"handshakes in turn":        {50, false, 32 * time.Second},
		"fewer handshakes a second": {30, true, 374 * time.Second},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				n := &pacedNet{}
				first := &fleetRelay{here: map[string]time.Time{}}
				stop := n.serve(first, &pacedListener{rate: 1e6})
				ctx, cancel := context.WithCancel(context.Background())
				fleet := make([]*agent, agents)
				for i := range fleet {
					// The test's relay sends no heartbeat: the agents do not wait for one.
					cfg := Config{AgentID: fmt.Sprintf("agent-%d", i), HeartbeatRecvThreshold: -1, Logger: slog.New(slog.DiscardHandler)}
					cfg.ServerAddr, cfg.dialTCP = relayAddr, n.dial
					a := New(cfg).(*agent)
					a.netMonitor = func() (NetMonitor, error) { return nil, nil }
					if err := a.Connect(ctx); err != nil {
						t.Fatal(err)
					}
					fleet[i] = a
				}
				synctest.Wait()
				if got := len(first.since(time.Time{})); got != agents {
					t.Fatalf("%d of %d agents connected before the restart", got, agents)
				}

				stop()
				bubbleSleep(2 * time.Second)
				second := &fleetRelay{here: map[string]time.Time{}}
				l := &pacedListener{rate: c.rate * float64(agents) / 1000, shared: c.shared, limit: limit}
				stop = n.serve(second, l)
				back := time.Now()
				for waited := time.Duration(0); len(second.since(back)) < agents && waited < 10*time.Minute; waited += time.Second {
					bubbleSleep(time.Second)
				}
				at := second.since(back)
				l.mu.Lock()
				answered, dropped := l.answered, l.dropped
				l.mu.Unlock()
				switch {
				case len(at) < agents:
					t.Errorf("%d of %d agents back 10 minutes after the relay; it finished %d handshakes and dropped %d", len(at), agents, answered, dropped)
				default:
					t.Logf("agents back after the relay: half in %v, 99%% in %v, all in %v; it finished %d handshakes and dropped %d",
						at[agents/2].Truncate(time.Millisecond), at[agents*99/100].Truncate(time.Millisecond), at[agents-1].Truncate(time.Millisecond), answered, dropped)
					if at[agents-1] > c.within {
						t.Errorf("the last agent was back after %v; want all within %v", at[agents-1], c.within)
					}
					// One in a hundred for a connection answered at the
					// instant its agent's time for it ended.
					if answered > agents+agents/100 {
						t.Errorf("the relay finished %d handshakes for %d agents; want none for an agent that gave its connection up", answered, agents)
					}
				}
				cancel()
				for _, a := range fleet {
					<-a.Done()
				}
				stop()
			})
		})
	}
}

// TestConnectionCutAtOnceIsNoStall: a relay that takes a connection and
// ends it at once (a certificate it refuses, a connection limit) is
// redialled on the short schedule, one connection an attempt, not after
// the wait for a relay that left one unanswered: a first Connect's
// attempts end with their error within seconds.
func TestConnectionCutAtOnceIsNoStall(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		const attempts = 6
		var dials atomic.Int32
		cfg := Config{AgentID: "cut", Retries: attempts, Logger: slog.New(slog.DiscardHandler)}
		cfg.ServerAddr = relayAddr
		cfg.dialTCP = func(context.Context, string, string) (net.Conn, error) {
			dials.Add(1)
			c, s := newMemConns()
			_ = s.Close()
			return c, nil
		}
		a := New(cfg).(*agent)
		a.netMonitor = func() (NetMonitor, error) { return nil, nil }
		start := time.Now()
		err := a.Connect(t.Context())
		if err == nil {
			t.Fatal("connected to a relay that cuts every connection")
		}
		// Each attempt but the last: 0.3 s until the gRPC connection shows
		// the cut, and a redial delay of 375 ms at most.
		if took := time.Since(start); took > 4*time.Second {
			t.Errorf("%d attempts took %v; want the short redial schedule, under 4 s", attempts, took)
		}
		if got := dials.Load(); got != attempts {
			t.Errorf("%d connections for %d attempts; want one each", got, attempts)
		}
		if a.pace != (redialPace{}) {
			t.Errorf("%+v counted of connections cut at once; want none", a.pace)
		}
	})
}
