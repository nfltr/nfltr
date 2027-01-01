// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relay/proto/pb"
	"google.golang.org/grpc"
	"google.golang.org/grpc/keepalive"
)

// holeNet is a relayNet whose path can swallow what crosses it: a dial
// still connects (a proxy or a load balancer takes it, or the hole came
// just after), and the bytes and ends of each side reach the other only
// once the hole is over, as TCP sends them again.
type holeNet struct {
	relayNet
	mu    sync.Mutex
	up    chan struct{} // closed: nothing is held
	conns []net.Conn    // the agent's ends
}

// hole begins a hole of d and ends the agent's connections on its side
// only (it noticed); over is when the hole ends.
func (n *holeNet) hole(d time.Duration) (over time.Time) {
	up := make(chan struct{})
	n.mu.Lock()
	n.up = up
	conns := n.conns
	n.conns = nil
	n.mu.Unlock()
	time.AfterFunc(d, func() { close(up) })
	for _, c := range conns {
		_ = c.Close()
	}
	return time.Now().Add(d)
}

func (n *holeNet) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	far, err := n.relayNet.dial(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	agentEnd, near := newMemConns()
	n.mu.Lock()
	n.conns = append(n.conns, agentEnd)
	n.mu.Unlock()
	carry := func(dst, src net.Conn) {
		buf := make([]byte, 32<<10)
		for {
			k, err := src.Read(buf)
			n.mu.Lock()
			up := n.up
			n.mu.Unlock()
			<-up
			if k > 0 {
				if _, werr := dst.Write(buf[:k]); werr != nil {
					err = werr
				}
			}
			if err != nil {
				_ = dst.Close()
				_ = src.Close()
				return
			}
		}
	}
	go carry(far, near)
	go carry(near, far)
	return agentEnd, nil
}

// TestNetworkBackIsUsedAtOnce: an agent's network swallows its packets
// for a while and then passes them again. The agent has its relay back
// within 3 s of that, however long the hole was: the wait between dials
// that spreads a fleet over a busy relay (relayDials) is not for a path on
// which nothing was heard. Its connection under way then is answered at
// once, or the relay ended it at its limit (10 s) and the word of it comes
// now: a gRPC backoff (0.3 s) and a redial (relayoutage.RedialDelay, 1.5 s
// at most) later the next one is.
//
// A hole that ends 10 to 10.5 s after the agent's first connection into it
// is not among these: the word of the relay's end then comes when a busy
// relay's does, and the agent waits up to stallBackoff.
func TestNetworkBackIsUsedAtOnce(t *testing.T) {
	t.Parallel()
	const within = 3 * time.Second
	for hole := 4 * time.Second; hole <= 124*time.Second; hole += 1500 * time.Millisecond {
		t.Run(fmt.Sprint(hole), func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				up := make(chan struct{})
				close(up)
				n := &holeNet{up: up}
				srv := grpc.NewServer(grpc.ConnectionTimeout(10*time.Second),
					grpc.KeepaliveEnforcementPolicy(keepalive.EnforcementPolicy{MinTime: 30 * time.Second, PermitWithoutStream: true}))
				relay := &fleetRelay{here: map[string]time.Time{}}
				pb.RegisterDispatcherServer(srv, relay)
				stop := n.serve(srv)
				defer stop()
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				cfg := Config{AgentID: "a", HeartbeatRecvThreshold: -1, Logger: slog.New(slog.DiscardHandler)}
				cfg.ServerAddr, cfg.dialTCP = relayAddr, n.dial
				a := New(cfg).(*agent)
				a.netMonitor = func() (NetMonitor, error) { return nil, nil }
				if err := a.Connect(ctx); err != nil {
					t.Fatal(err)
				}
				synctest.Wait()
				relay.mu.Lock()
				clear(relay.here)
				relay.mu.Unlock()
				over := n.hole(hole)
				bubbleSleep(hole)
				for len(relay.since(over)) == 0 && time.Since(over) < 10*time.Minute {
					bubbleSleep(100 * time.Millisecond)
				}
				if at := relay.since(over); len(at) == 0 {
					t.Error("not back 10 minutes after the hole")
				} else if at[0] > within {
					t.Errorf("back %v after a hole of %v; want within %v", at[0], hole, within)
				}
				cancel()
				<-a.Done()
			})
		})
	}
}

// TestNetworkChangeRedialsAtOnce: an agent whose network has been away for
// minutes, with a connection made meanwhile that nothing will ever answer,
// dials when it hears that its network changed, not when that one's time
// (relayDials: up to 35 s) is over.
func TestNetworkChangeRedialsAtOnce(t *testing.T) {
	t.Parallel()
	for away := 2 * time.Minute; away < 4*time.Minute; away += 7 * time.Second {
		t.Run(fmt.Sprint(away), func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				up := make(chan struct{})
				close(up)
				n := &holeNet{up: up}
				srv := grpc.NewServer()
				relay := &fleetRelay{here: map[string]time.Time{}}
				pb.RegisterDispatcherServer(srv, relay)
				stop := n.serve(srv)
				defer stop()
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				cfg := Config{AgentID: "a", HeartbeatRecvThreshold: -1, Logger: slog.New(slog.DiscardHandler)}
				var gone atomic.Bool // what is dialed meanwhile connects and hears nothing, ever
				cfg.ServerAddr, cfg.dialTCP = relayAddr, func(ctx context.Context, network, addr string) (net.Conn, error) {
					if gone.Load() {
						c, far := newMemConns()
						go func() { _, _ = io.Copy(io.Discard, far) }()
						return c, nil
					}
					return n.dial(ctx, network, addr)
				}
				var dev DeviceNet
				a := New(cfg).(*agent)
				a.netMonitor = func() (NetMonitor, error) { return dev.monitor(nil), nil }
				a.hostAddrs = func() ([]netip.Addr, error) { return nil, errors.New("not read here") }
				if err := a.Connect(ctx); err != nil {
					t.Fatal(err)
				}
				gone.Store(true)
				n.hole(0)
				bubbleSleep(away)
				relay.mu.Lock()
				clear(relay.here)
				relay.mu.Unlock()
				gone.Store(false)
				back := time.Now()
				dev.Changed()
				bubbleSleep(time.Second)
				if at := relay.since(back); len(at) == 0 {
					t.Error("not back a second after the change")
				}
				cancel()
				<-a.Done()
			})
		})
	}
}

// TestNetworkThatKeepsChanging: a host whose network changes every two
// seconds still reaches a relay that takes ten to answer a connection.
func TestNetworkThatKeepsChanging(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		up := make(chan struct{})
		close(up)
		n := &holeNet{up: up}
		srv := grpc.NewServer()
		relay := &fleetRelay{here: map[string]time.Time{}}
		pb.RegisterDispatcherServer(srv, relay)
		stop := n.serve(srv)
		defer stop()
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		cfg := Config{AgentID: "a", HeartbeatRecvThreshold: -1, Logger: slog.New(slog.DiscardHandler)}
		var slow atomic.Bool
		cfg.ServerAddr, cfg.dialTCP = relayAddr, func(ctx context.Context, network, addr string) (net.Conn, error) {
			if slow.Load() {
				select {
				case <-bubbleAfter(10 * time.Second):
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			}
			return n.dial(ctx, network, addr)
		}
		var dev DeviceNet
		a := New(cfg).(*agent)
		a.netMonitor = func() (NetMonitor, error) { return dev.monitor(nil), nil }
		a.hostAddrs = func() ([]netip.Addr, error) { return nil, errors.New("not read here") }
		if err := a.Connect(ctx); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		relay.mu.Lock()
		clear(relay.here)
		relay.mu.Unlock()
		slow.Store(true)
		n.hole(0)
		lost := time.Now()
		for len(relay.since(lost)) == 0 && time.Since(lost) < 10*time.Minute {
			dev.Changed()
			bubbleSleep(2 * time.Second)
		}
		if at := relay.since(lost); len(at) == 0 {
			t.Error("not back in 10 minutes")
		} else if at[0] > 30*time.Second {
			t.Errorf("back after %v", at[0])
		}
		cancel()
		<-a.Done()
	})
}

// TestRedialPace: what the end of a connection that did not come up means
// for the next dial. Only the relay's own end of one it left unanswered is
// a busy relay's, and the redial at once of a network that is back is made
// once an outage: a fleet behind it is spread from then on.
func TestRedialPace(t *testing.T) {
	t.Parallel()
	const short = time.Second
	atOnce := 375 * time.Millisecond // relayoutage.RedialDelay's first, jitter included
	busyEnd := connEnds{waited: 10300 * time.Millisecond}
	silence := connEnds{waited: connectPatience, silent: true}
	for _, c := range []struct {
		name   string
		ends   []connEnds
		most   time.Duration // the last one's wait
		busy   bool
		stalls int
	}{
		{"cut at once", []connEnds{{waited: time.Second}}, short, false, 0},
		{"busy", []connEnds{busyEnd}, stallBackoff, true, 1},
		{"busy again", []connEnds{busyEnd, busyEnd}, 2 * stallBackoff, true, 2},
		{"silent", []connEnds{silence}, atOnce, false, 0},
		{"silent for long", []connEnds{silence, silence, silence}, atOnce, false, 0},
		{"the first word after a silence", []connEnds{silence, busyEnd}, atOnce, false, 0},
		{"a word held up", []connEnds{{waited: 12 * time.Second}}, atOnce, false, 0},
		{"busy after the network is back", []connEnds{silence, busyEnd, busyEnd}, stallBackoff, true, 1},
		{"a second silence", []connEnds{silence, busyEnd, silence, busyEnd}, stallBackoff, true, 1},
	} {
		var p redialPace
		var wait time.Duration
		var busy bool
		for _, e := range c.ends {
			wait, busy = p.ended(e, short)
		}
		if wait > c.most || busy != c.busy || p.stalls != c.stalls {
			t.Errorf("%s: wait %v, busy %v, %d stalls; want at most %v, %v, %d", c.name, wait, busy, p.stalls, c.most, c.busy, c.stalls)
		}
		for range 100 {
			if d := p.patience(); d < connectPatience || d >= 40*time.Second || !p.silent && d != connectPatience {
				t.Fatalf("%s: the next connection has %v; want %v, up to 40 s only after a silence (the keepalive ends it then)", c.name, d, connectPatience)
			}
		}
	}
}
