// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package selfhostedtest

import (
	"cmp"
	"context"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nfltr/nfltr/cmd/nfltr/internal/machinecli"
	"github.com/nfltr/nfltr/cmd/nfltr/internal/tunnelcli"
	"github.com/nfltr/nfltr/internal/platform/nfltrtestbin"
	"github.com/nfltr/nfltr/internal/platform/stalltest"
	"github.com/nfltr/nfltr/relay/client/agent"
	"github.com/nfltr/nfltr/relay/client/rpcclient"
	"github.com/nfltr/nfltr/relay/proto/wire/agentwire"
	"github.com/nfltr/nfltr/relaycore/core/identity"
)

// Silent relay death:
// each agent shape reaches the relay through its own black-hole proxy; the
// test black-holes every connection at once (bytes are read and dropped,
// nothing is closed: a relay that lost power, a NAT that dropped the
// mapping) while new connections still pass, then records per shape when
// the agent dialled again (detect) and when the relay had its new session
// (reconnect).
//
// TestSilentRelayDeathDetection runs every shape with the fast liveness
// preset (--keepalive fast: the agents ask for a 1.5s heartbeat) and checks
// each one redials within its bound, far below any gRPC keepalive. With
// NFLTR_SILENT_DEATH_MEASURE=1 it runs each preset of
// NFLTR_SILENT_DEATH_PRESETS (default "default") and reports the times;
// NFLTR_SILENT_DEATH_RELAY_BIN runs an nfltr-relay binary (another release)
// instead of this module's, and NFLTR_SILENT_DEATH_SOAK=<duration> first
// checks no agent reconnects while idle for that long.
func TestSilentRelayDeathDetection(t *testing.T) {
	measure := os.Getenv("NFLTR_SILENT_DEATH_MEASURE") != ""
	relayBin := os.Getenv("NFLTR_SILENT_DEATH_RELAY_BIN")
	if relayBin != "" && !measure {
		t.Skip("NFLTR_SILENT_DEATH_RELAY_BIN is for NFLTR_SILENT_DEATH_MEASURE=1")
	}
	presets := []string{"fast"}
	if measure {
		presets = strings.Split(cmp.Or(os.Getenv("NFLTR_SILENT_DEATH_PRESETS"), "default"), ",")
	}
	for _, preset := range presets {
		t.Run(preset, func(t *testing.T) {
			l, err := agentwire.ParseLiveness(preset)
			if err != nil {
				t.Fatal(err)
			}
			silentRelayDeath(t, l, measure, relayBin)
		})
	}
}

func silentRelayDeath(t *testing.T, liveness agentwire.Liveness, measure bool, relayBin string) {
	t.Setenv("TCP_ENABLED", "true")
	dataDir := filepath.Join(t.TempDir(), "relay")
	// The one port kernel-chosen, read back from ports.json (RelayPort).
	args := []string{"--data-dir", dataDir, "--listen", "127.0.0.1", "--http-port", "0"}
	if relayBin != "" {
		cmd := exec.Command(relayBin, append([]string{"serve"}, args...)...)
		cmd.Stdout, cmd.Stderr = io.Discard, io.Discard
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	} else {
		t.Cleanup(serveRelay(t, args, nil))
	}
	relayAddr, httpBase := enrolAdmin(t, dataDir, nfltrtestbin.RelayPort(t, dataDir))
	cert, certKey := nfltrtestbin.SelfSigned(t, t.TempDir())
	relayTLS := machinecli.ForRelay(relayAddr).RelayTLS(false) // the machine's certificate, the relay's pin
	ctx := t.Context()
	// Waited for before the relay stops: an agent left redialling would run
	// on into the next test (its dial reads net.DefaultResolver, trapDNS).
	var agents sync.WaitGroup
	t.Cleanup(agents.Wait)

	type shape struct {
		name  string
		start func(server string, redialed func())
	}
	shapes := []shape{
		{"http (nfltr http, share)", func(server string, _ func()) {
			cfg := &tunnelcli.Config{Server: server, TLS: true, AgentID: "sd-http", Routes: "http://127.0.0.1:9",
				HealthAddr: "127.0.0.1:0", Timeout: 60, Retries: 1000, RetryWait: 1, HTTPAddr: httpBase, Liveness: liveness}
			agents.Go(func() { _ = tunnelcli.Run(ctx, cfg) })
		}},
		{"e2ee (nfltr http --mode verified)", func(server string, _ func()) {
			cfg := &tunnelcli.Config{Server: server, TLS: true, AgentID: "sd-e2ee", Routes: "http://127.0.0.1:9",
				HealthAddr: "127.0.0.1:0", Timeout: 60, Retries: 1000, RetryWait: 1, HTTPAddr: httpBase,
				E2EE: true, E2EECert: cert, E2EEKey: certKey, Liveness: liveness}
			agents.Go(func() { _ = tunnelcli.Run(ctx, cfg) })
		}},
		{"tcp (pkg agent: nfltr serve, shell, grpc, wg)", func(server string, _ func()) {
			a := agent.New(agent.Config{ServerAddr: server, AgentID: "sd-tcp", TCPTunnel: true, TLSConfig: relayTLS,
				Liveness: liveness, Logger: slog.New(slog.DiscardHandler)})
			t.Cleanup(a.Close)
			if err := a.Connect(ctx); err != nil {
				t.Error(err)
			}
		}},
		{"a2a (rpcclient: nfltr node, hub, worker)", func(server string, redialed func()) {
			// As dialNode (nodecli) and the hub's dial: rpcclient with its
			// default keepalive, redialled once the connection ends.
			agents.Go(func() {
				for ctx.Err() == nil {
					a, err := rpcclient.Dial(ctx, server, rpcclient.WithAgentID("sd-a2a"), rpcclient.WithClientTLS(relayTLS), rpcclient.WithKeepalive(rpcclient.DefaultKeepaliveParams()),
						rpcclient.WithCapabilities("a2a"), rpcclient.WithLiveness(liveness))
					if err != nil {
						time.Sleep(250 * time.Millisecond)
						continue
					}
					redialed()
					select {
					case <-a.Done():
					case <-ctx.Done():
					}
					_ = a.Close()
				}
			})
		}},
	}

	type run struct {
		proxy *blackholeProxy
		dials atomic.Int64 // a2a only: successful dials
		last  atomic.Int64 // a2a only: unix nanos of the last successful dial
	}
	runs := make([]*run, len(shapes))
	for i, s := range shapes {
		r := &run{proxy: newBlackholeProxy(t, relayAddr)}
		runs[i] = r
		s.start(r.proxy.ln.Addr().String(), func() { r.dials.Add(1); r.last.Store(time.Now().UnixNano()) })
	}
	connected := func(i int, after time.Time) bool {
		if strings.HasPrefix(shapes[i].name, "a2a") {
			return runs[i].dials.Load() > 0 && time.Unix(0, runs[i].last.Load()).After(after)
		}
		at, ok := relayAgentSince(dataDir, strings.Fields(shapes[i].name)[0])
		if ok && at.IsZero() { // a relay before connected_at (v0.3.x): its new connection then
			return !runs[i].proxy.firstAcceptAfter(after).IsZero()
		}
		return ok && at.After(after)
	}
	for i, s := range shapes {
		for deadline := time.Now().Add(60 * time.Second); !connected(i, time.Time{}); time.Sleep(50 * time.Millisecond) {
			if time.Now().After(deadline) {
				b, _ := os.ReadFile(filepath.Join(dataDir, "ports.json"))
				t.Fatalf("%s: not connected within 60s (ports %s, relay has %d agents)", s.name, b, relayAgents(dataDir))
			}
		}
	}
	<-stalltest.After(2 * time.Second) // settled: E2EE TCP streams, first heartbeats
	if soak, _ := time.ParseDuration(os.Getenv("NFLTR_SILENT_DEATH_SOAK")); soak > 0 {
		// Before the black hole: idle agents keep their connections (no
		// keepalive refusal such as GOAWAY too_many_pings, no false silence).
		before := make([]int, len(runs))
		for i, r := range runs {
			before[i] = r.proxy.accepts()
		}
		time.Sleep(soak)
		for i, r := range runs {
			t.Logf("%-46s %d new connections in %s idle", shapes[i].name, r.proxy.accepts()-before[i], soak)
			if r.proxy.accepts() != before[i] {
				t.Errorf("%s reconnected while idle", shapes[i].name)
			}
		}
	}

	hole, clock := time.Now(), stalltest.Start(t)
	for _, r := range runs {
		r.proxy.blackhole()
	}
	bound := 10 * time.Second // the fast preset's 4.5s and a redial; every keepalive is 30s or more
	if measure {
		bound = 4 * time.Minute
	}
	detect := make([]time.Duration, len(shapes))
	reconnect := make([]time.Duration, len(shapes))
	for deadline := stalltest.NewDeadline(bound); !deadline.Passed(); time.Sleep(50 * time.Millisecond) {
		done := true
		for i, r := range runs {
			if detect[i] == 0 {
				if !r.proxy.firstAcceptAfter(hole).IsZero() {
					detect[i] = clock.Ran()
				}
			}
			if reconnect[i] == 0 && connected(i, hole) {
				reconnect[i] = clock.Ran()
			}
			// Both: the poller may lose the CPU between the two checks while
			// the agent's new connection is accepted and registers.
			done = done && detect[i] > 0 && reconnect[i] > 0
		}
		if done {
			break
		}
	}
	for i, s := range shapes {
		t.Logf("%-10s %-46s detect %6.1fs  reconnect %6.1fs", liveness, s.name, detect[i].Seconds(), reconnect[i].Seconds())
		if detect[i] == 0 || reconnect[i] == 0 {
			t.Errorf("%s: no reconnect within %s of the black hole", s.name, bound)
		}
	}
	if !measure {
		// Dead after the preset's interval + timeout from the last frame;
		// the redial follows within the reconnect schedule's first steps.
		within := liveness.DeadAfter(liveness.Interval) + 1500*time.Millisecond
		for i, s := range shapes {
			if reconnect[i] > within {
				t.Errorf("%s: reconnected %.1fs after the black hole, want within %s (%s)", s.name, reconnect[i].Seconds(), within, liveness)
			}
		}
	}
}

// relayAgentSince is when the relay's session of the agent whose id ends
// with name began (/api/v1/my/agents' connected_at).
func relayAgentSince(dataDir, name string) (time.Time, bool) {
	agents, ok := relayMyAgents(dataDir)
	if !ok {
		return time.Time{}, false
	}
	for _, a := range agents {
		if workerIDsEquivalent(a.AgentID, "sd-"+name) {
			return a.ConnectedAt, true
		}
	}
	return time.Time{}, false
}

// blackholeProxy forwards TCP connections to target until blackhole, after
// which the connections it holds read and drop every byte both ways and
// never close (a silent death); connections accepted afterwards pass.
type blackholeProxy struct {
	ln     net.Listener
	mu     sync.Mutex
	holes  []*atomic.Bool
	accept []time.Time
}

// TestBlackholeProxyEndsWithItsTest: a proxy still dialling when its test
// ends is waited for. Left running, its dial read net.DefaultResolver while
// the next test replaced it (trapDNS), a data race.
func TestBlackholeProxyEndsWithItsTest(t *testing.T) {
	t.Parallel()
	dialed := false // plain: under -race a proxy not waited for is reported
	t.Run("proxy", func(t *testing.T) {
		ln := &oneConnListener{conns: make(chan net.Conn, 1), closed: make(chan struct{})}
		c, _ := net.Pipe()
		ln.conns <- c
		dialing := make(chan struct{})
		serveBlackhole(t, ln, func() (net.Conn, error) {
			close(dialing)
			<-ln.closed // the test is over
			dialed = true
			return nil, net.ErrClosed
		})
		<-dialing
	})
	if !dialed {
		t.Error("the proxy ran on after its test ended")
	}
}

// oneConnListener accepts what conns holds, until it is closed.
type oneConnListener struct {
	net.Listener
	conns  chan net.Conn
	closed chan struct{}
}

func (l *oneConnListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *oneConnListener) Close() error { close(l.closed); return nil }

func newBlackholeProxy(t *testing.T, target string) *blackholeProxy {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	return serveBlackhole(t, ln, func() (net.Conn, error) { return net.Dial("tcp", target) })
}

// serveBlackhole is the proxy of ln's connections to what dial reaches.
func serveBlackhole(t *testing.T, ln net.Listener, dial func() (net.Conn, error)) *blackholeProxy {
	p := &blackholeProxy{ln: ln}
	var conns sync.WaitGroup // the accept loop and the connections' pipes
	t.Cleanup(func() { _ = ln.Close(); conns.Wait() })
	conns.Go(func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			up, err := dial()
			if err != nil {
				_ = c.Close()
				continue
			}
			hole := new(atomic.Bool)
			p.mu.Lock()
			p.holes, p.accept = append(p.holes, hole), append(p.accept, time.Now())
			p.mu.Unlock()
			conns.Add(2)
			closeBoth := sync.OnceFunc(func() { _ = c.Close(); _ = up.Close() })
			pipe := func(dst, src net.Conn) {
				defer conns.Done()
				buf := make([]byte, 32<<10)
				for {
					n, err := src.Read(buf)
					if err != nil {
						if src == up && hole.Load() {
							return // a silent death: the relay's close never reaches the agent
						}
						closeBoth()
						return
					}
					if hole.Load() {
						continue
					}
					if _, err := dst.Write(buf[:n]); err != nil {
						return
					}
				}
			}
			go pipe(up, c)
			go pipe(c, up)
			context.AfterFunc(t.Context(), closeBoth)
		}
	})
	return p
}

func (p *blackholeProxy) blackhole() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, h := range p.holes {
		h.Store(true)
	}
}

func (p *blackholeProxy) accepts() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.accept)
}

func (p *blackholeProxy) firstAcceptAfter(at time.Time) time.Time {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, a := range p.accept {
		if a.After(at) {
			return a
		}
	}
	return time.Time{}
}

// workerIDsEquivalent is the orchestrator.WorkerIDsEquivalent of nfltr-orch, which this
// test used before it left nfltr's module: two refs are one agent when
// equal, or when one is the bare service name of the other.
func workerIDsEquivalent(left, right string) bool {
	left, right = strings.TrimSpace(left), strings.TrimSpace(right)
	if left == "" || right == "" {
		return false
	}
	if left == right {
		return true
	}
	l, r := serviceOf(left), serviceOf(right)
	return l == r && (l == left || r == right)
}

func serviceOf(id string) string {
	if r, err := identity.ParseAgentRef(id); err == nil {
		return r.Service
	}
	return id
}
