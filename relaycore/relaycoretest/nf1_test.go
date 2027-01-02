// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package relaycoretest_test

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/link"
	"github.com/nfltr/nfltr/internal/platform/stalltest"
	"github.com/nfltr/nfltr/relay/client/agent"
	"github.com/nfltr/nfltr/relay/client/agent/agenttest"
	"github.com/nfltr/nfltr/relay/client/capaddr"
	"github.com/nfltr/nfltr/relay/client/nf1"
	relayv1 "github.com/nfltr/nfltr/relay/proto/nfltr/relay/v1"
	"github.com/nfltr/nfltr/relay/proto/pb"
	"github.com/nfltr/nfltr/relay/proto/wire/agentservices"
	"github.com/nfltr/nfltr/relay/proto/wire/dataplane"
	"github.com/nfltr/nfltr/relaycore/relaycoretest"
	"github.com/nfltr/nfltr/relaycore/relaycoretest/memnettest"
	"github.com/spf13/viper"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// switchProxy forwards n's streams at addr to a target it can change;
// Switch also cuts every connection it carries (a relay restart, as its
// agents see it).
type switchProxy struct {
	addr   string
	mu     sync.Mutex
	target string
	conns  map[net.Conn]bool
}

var proxies atomic.Int64

func newSwitchProxy(t *testing.T, n *memnettest.Net, target string) *switchProxy {
	k := proxies.Add(1)
	addr := fmt.Sprintf("10.1.%d.%d:8443", k/250%250, k%250+1)
	ln, err := n.Listen(addr)
	if err != nil {
		t.Fatal(err)
	}
	p := &switchProxy{addr: addr, target: target, conns: map[net.Conn]bool{}}
	var wg sync.WaitGroup
	t.Cleanup(func() { _ = ln.Close(); p.Switch(""); wg.Wait() })
	wg.Go(func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			p.mu.Lock()
			target := p.target
			p.mu.Unlock()
			up, err := n.Dial(context.Background(), "tcp", target)
			if err != nil {
				_ = c.Close()
				continue
			}
			p.mu.Lock()
			if p.target != target { // switched meanwhile: cut, as Switch would have
				p.mu.Unlock()
				_ = c.Close()
				_ = up.Close()
				continue
			}
			p.conns[c], p.conns[up] = true, true
			p.mu.Unlock()
			wg.Go(func() { _, _ = io.Copy(up, c); _ = up.Close() })
			wg.Go(func() { _, _ = io.Copy(c, up); _ = c.Close() })
		}
	})
	return p
}

func (p *switchProxy) Switch(target string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.target = target
	for c := range p.conns {
		_ = c.Close()
		delete(p.conns, c)
	}
}

// nf1Agent is an agent serving "clip" (an echo) under a fresh capability
// address at whatever relay grpc forwards to, its key read from keyFile.
type nf1Agent struct {
	l     *nf1.Listener
	key   ed25519.PrivateKey
	agent agent.Agent
}

func startNF1Agent(t *testing.T, n *memnettest.Net, grpcAddr, keyFile string) nf1Agent {
	t.Helper()
	l, key, err := nf1.Mint("relay.test")
	if err != nil {
		t.Fatal(err)
	}
	a, err := connectNF1Agent(t, n, grpcAddr, keyFile, "clip", l, l.RegistrationProof())
	if err != nil {
		t.Fatal(err)
	}
	return nf1Agent{l: l, key: key, agent: a}
}

// connectNF1Agent connects agent agentID serving l's address with the
// registration proof reg (nil: none).
func connectNF1Agent(t *testing.T, n *memnettest.Net, grpcAddr, keyFile, agentID string, l *nf1.Listener, reg []byte, more ...string) (agent.Agent, error) {
	t.Helper()
	table, err := agent.NewServiceTable([]agent.Service{{Name: "clip", Kind: agentservices.TCP, E2EE: agentservices.E2EEOn, Queue: echoService(t), NF1: l}})
	if err != nil {
		t.Fatal(err)
	}
	decl := agentservices.Format([]agentservices.Decl{{Name: "clip", Kind: agentservices.TCP, E2EE: agentservices.E2EEOn, NF1: l.Address().RID}})
	md := append([]string{agentservices.Header, decl}, more...)
	if reg != nil {
		md = append(md, agentservices.RegHeader, agentservices.FormatReg(l.Address().RID, reg))
	}
	a := agent.New(agent.Config{ServerAddr: grpcAddr, AgentID: agentID, TokenFile: keyFile, Logger: slog.New(slog.DiscardHandler)},
		agent.WithMetadata(md...),
		agent.WithConnected(func(agent.Connection) (*agent.Tunnel, error) { return &agent.Tunnel{Services: table}, nil }))
	if err := a.Connect(agenttest.WithDialRelay(t.Context(), n.Dial)); err != nil {
		a.Close()
		return nil, err
	}
	t.Cleanup(a.Close)
	return a, nil
}

func writeKey(t *testing.T, file, key string) {
	t.Helper()
	if err := os.WriteFile(file, []byte(key), 0o600); err != nil {
		t.Fatal(err)
	}
}

// dialUntil dials addr until it is served (the agent registers its TCP
// stream just after Connect), every 500 ms (under nf1.source_rate).
func dialUntil(t *testing.T, addr capaddr.Address, opts nf1.Options) net.Conn {
	t.Helper()
	for deadline := time.Now().Add(30 * time.Second); ; pause(500 * time.Millisecond) {
		ctx, cancel := stalltest.WithTimeout(t.Context(), 10*time.Second)
		c, err := nf1.Dial(ctx, addr, opts)
		cancel()
		if err == nil {
			return c
		}
		if !errors.Is(err, nf1.ErrNotServed) || time.Now().After(deadline) {
			t.Fatalf("dial: %v", err)
		}
	}
}

func echoes(t *testing.T, c net.Conn) {
	t.Helper()
	if _, err := c.Write([]byte("nf1")); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 3)
	if _, err := io.ReadFull(c, b); err != nil || string(b) != "nf1" {
		t.Fatalf("echo %q, %v", b, err)
	}
}

// enableNF1 turns nf1 on for host relay.test with addressMax open sessions
// per address for the relays the test starts, and off again once they
// stopped. viper is not safe to change under a running relay: call it
// before relaycoretest.New.
func enableNF1(t *testing.T, addressMax int) {
	viper.Set("nf1.enabled", true)
	viper.Set("nf1.hosts", []string{"relay.test:443"}) // as an operator may write it: config.NF1Hosts
	viper.Set("nf1.address_max", addressMax)
	t.Cleanup(func() { // runs after New's cleanups
		viper.Set("nf1.enabled", false)
		viper.Set("nf1.hosts", nil)
		viper.Set("nf1.address_max", 64)
	})
}

// TestNF1Disabled: a relay that serves no addresses (nf1.enabled off, the
// default) refuses an upgrade with no credential (401) and Dial answers
// ErrNotServed (exit 3), as for an unknown address.
func TestNF1Disabled(t *testing.T) {
	t.Parallel()
	r := relaycoretest.New(t)
	nc, err := net.Dial("tcp", r.Proxy)
	if err != nil {
		t.Fatal(err)
	}
	defer nc.Close() //nolint:errcheck
	var nu *dataplane.NoUpgradeError
	if _, _, err := dataplane.Upgrade(t.Context(), nc, "relay.test", "", 1<<20); !errors.As(err, &nu) || nu.Status != http.StatusUnauthorized {
		t.Fatalf("an anonymous upgrade: %v, want 401", err)
	}
	l, _, err := nf1.Mint("relay.test")
	if err != nil {
		t.Fatal(err)
	}
	_, err = nf1.Dial(t.Context(), l.Address(), nf1.Options{DialRelay: func(ctx context.Context, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", r.Proxy)
	}})
	if !errors.Is(err, nf1.ErrNotServed) {
		t.Fatalf("dial = %v, want ErrNotServed", err)
	}
}

// TestNF1EndToEnd: an
// agent serves a service under a capability address; a client with no
// credential dials the address and its bytes reach the service; another
// server's pin, another address's secret and an unknown rid are refused
// with their typed errors (exit 7, 10, 3); a connection with no
// credential opens nothing else; a
// relay restart drops the registration and the agent's reconnect brings it
// back.
func TestNF1EndToEnd(t *testing.T) {
	//serial: sets nf1.* in the process-global viper config every running relay core reads (no per-relay config to inject)
	synctest.Test(t, func(t *testing.T) {
		n := memnettest.NewNet(1)
		enableNF1(t, 64)
		r1 := newRelay(t, n)
		grpc := newSwitchProxy(t, n, r1.GRPC)
		keyFile := filepath.Join(t.TempDir(), "key")
		writeKey(t, keyFile, r1.Key)
		ag := startNF1Agent(t, n, grpc.addr, keyFile)
		l, key := ag.l, ag.key
		relay := r1
		opts := nf1.Options{DialRelay: func(ctx context.Context, _ string) (net.Conn, error) {
			return n.Dial(ctx, "tcp", relay.Proxy)
		}}
		dial := func(addr capaddr.Address) (net.Conn, error) {
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			return nf1.Dial(ctx, addr, opts)
		}
		echoed := func() {
			t.Helper()
			c := dialUntil(t, l.Address(), opts)
			defer c.Close() //nolint:errcheck
			echoes(t, c)
		}
		echoed()

		other, _, err := nf1.Mint("relay.test")
		if err != nil {
			t.Fatal(err)
		}
		wrongPin := other.Address()
		wrongPin.RID = l.Address().RID // routed to l, which is not its key
		spki, _ := x509.MarshalPKIXPublicKey(key.Public())
		wrongSecret, err := capaddr.New("relay.test", spki) // l's key, another secret
		if err != nil {
			t.Fatal(err)
		}
		wrongSecret.RID = l.Address().RID
		unknown := l.Address()
		unknown.RID[0] ^= 0xff
		for _, tc := range []struct {
			name string
			addr capaddr.Address
			want error
		}{{"pin", wrongPin, capaddr.ErrPin}, {"secret", wrongSecret, capaddr.ErrProof}, {"unknown", unknown, nf1.ErrNotServed}} {
			if c, err := dial(tc.addr); !errors.Is(err, tc.want) {
				if c != nil {
					_ = c.Close()
				}
				t.Errorf("%s: dial = %v, want %v", tc.name, err, tc.want)
			}
		}

		// A connection with no credential opens nf1 sessions only.
		nc, err := n.Dial(t.Context(), "tcp", relay.Proxy)
		if err != nil {
			t.Fatal(err)
		}
		m, _, err := dataplane.Upgrade(t.Context(), nc, "relay.test", "", 1<<20)
		if err != nil {
			t.Fatal(err)
		}
		go func() { _ = m.Serve(nil) }()
		s, err := m.Open(&pb.TCPData{AgentId: relay.Ref("clip"), TargetAddr: "clip", E2Ee: true, Answer: true})
		if err == nil {
			err = s.Answered(t.Context())
		}
		var abort *link.Abort
		if !errors.As(err, &abort) || abort.Code != dataplane.AbortCode(relayv1.ErrorReason_ERROR_REASON_UNAUTHENTICATED) {
			t.Errorf("an anonymous keyed open: %v, want UNAUTHENTICATED", err)
		}
		_ = m.Close()

		// The relay restarts (a new one, its store empty): the agent reconnects
		// there and registers the address again.
		r2 := newRelay(t, n)
		writeKey(t, keyFile, r2.Key)
		relay = r2
		grpc.Switch(r2.GRPC)
		echoed()
	})
}

// TestNF1CapsAndNotServed: the address's open-session cap refuses (exit 4)
// and frees its count when a session ends; an offline agent's address
// answers exactly as an unknown one (no enumeration, exit 3).
func TestNF1CapsAndNotServed(t *testing.T) {
	//serial: sets nf1.* in the process-global viper config every running relay core reads (no per-relay config to inject)
	synctest.Test(t, func(t *testing.T) {
		n := memnettest.NewNet(1)
		enableNF1(t, 1)
		r := newRelay(t, n)
		keyFile := filepath.Join(t.TempDir(), "key")
		writeKey(t, keyFile, r.Key)
		ag := startNF1Agent(t, n, r.GRPC, keyFile)
		opts := nf1.Options{DialRelay: func(ctx context.Context, _ string) (net.Conn, error) {
			return n.Dial(ctx, "tcp", r.Proxy)
		}}
		first := dialUntil(t, ag.l.Address(), opts)
		echoes(t, first)
		if c, err := nf1.Dial(t.Context(), ag.l.Address(), opts); !errors.Is(err, nf1.ErrRefused) {
			if c != nil {
				_ = c.Close()
			}
			t.Fatalf("a second session over address_max: %v, want ErrRefused", err)
		}
		_ = first.Close()
		var second net.Conn
		for deadline := time.Now().Add(10 * time.Second); second == nil; time.Sleep(500 * time.Millisecond) {
			c, err := nf1.Dial(t.Context(), ag.l.Address(), opts)
			switch {
			case err == nil:
				second = c
			case !errors.Is(err, nf1.ErrRefused) || time.Now().After(deadline):
				t.Fatalf("after the first session ended: %v", err)
			}
		}
		echoes(t, second)
		_ = second.Close()

		unknown := ag.l.Address()
		unknown.RID[0] ^= 0xff
		_, errUnknown := nf1.Dial(t.Context(), unknown, opts)
		ag.agent.Close()
		// Until the relay knows the agent gone: meanwhile a dial may still
		// reach it, hit the cap (the last session's count frees once the relay
		// sees it end) or lose the agent mid-open. A different final answer
		// (an enumeration) fails at the deadline with it.
		var errOffline error
		for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(500 * time.Millisecond) {
			var c net.Conn
			if c, errOffline = nf1.Dial(t.Context(), ag.l.Address(), opts); errors.Is(errOffline, nf1.ErrNotServed) {
				break
			}
			if c != nil {
				_ = c.Close()
			}
		}
		if !errors.Is(errUnknown, nf1.ErrNotServed) || errOffline == nil || errOffline.Error() != errUnknown.Error() {
			t.Fatalf("offline %v, unknown %v: want one answer", errOffline, errUnknown)
		}
	})
}

// TestNF1ControlLeavesTheSessionItsPlace: the control session of a direct
// path opens beside the session it is for, and may come first. It is
// admitted only while a session's place stays free after it, in every count
// both meet: at one place it is refused and the session is up, relayed; at
// two both are up; and the last place of two is a session's, never a
// control session's (spec/AccountLimit.tla ControlLeavesRoom).
func TestNF1ControlLeavesTheSessionItsPlace(t *testing.T) {
	//serial: sets nf1.* in the process-global viper config every running relay core reads (no per-relay config to inject)
	for _, tc := range []struct{ max, rate string }{ // a count of open sessions, or a rate's burst
		{max: "nf1.address_max"},
		{max: "nf1.address_burst", rate: "nf1.address_rate"},
		{max: "nf1.open_burst", rate: "nf1.open_rate"},
		{max: "security.conn_limit.account_max"},
		{max: "security.conn_limit.account_burst", rate: "security.conn_limit.account_rate"},
	} {
		controlLeavesPlace(t, tc.max, tc.rate, 1)
		controlLeavesPlace(t, tc.max, tc.rate, 2)
	}
}

// controlLeavesPlace is TestNF1ControlLeavesTheSessionItsPlace's row of the
// setting limit (a burst: of rate) at places.
func controlLeavesPlace(t *testing.T, limit, rate string, places int) {
	t.Run(fmt.Sprintf("%s %d", limit, places), func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			n := memnettest.NewNet(1)
			enableNF1(t, 64)
			set := func(key string, v any) {
				was := viper.Get(key)
				viper.Set(key, v)
				t.Cleanup(func() { viper.Set(key, was) })
			}
			set(limit, places)
			if rate != "" {
				set(rate, 10) // full again well before the next step
			}
			r := newRelay(t, n)
			keyFile := filepath.Join(t.TempDir(), "key")
			writeKey(t, keyFile, r.Key)
			ag := startNF1Agent(t, n, r.GRPC, keyFile)
			opts := nf1.Options{DialRelay: func(ctx context.Context, _ string) (net.Conn, error) {
				return n.Dial(ctx, "tcp", r.Proxy)
			}}
			up := dialUntil(t, ag.l.Address(), opts) // the agent is registered
			echoes(t, up)
			_ = up.Close()
			time.Sleep(10 * time.Second) // its count is free

			control := func() error { return openNF1Control(t, n, r, ag.l.Address()) }
			if err := control(); places == 1 && !overLimit(err) || places == 2 && err != nil {
				t.Errorf("a control session that came first: %v", err)
			}
			c, err := nf1.Dial(t.Context(), ag.l.Address(), opts)
			if err != nil {
				t.Fatalf("the session after its control session: %v", err)
			}
			defer c.Close() //nolint:errcheck
			echoes(t, c)
			if err := control(); !overLimit(err) {
				t.Errorf("a control session with no place left after it: %v, want it refused", err)
			}
		})
	})
}

// openNF1Control opens a control session to addr at r, on a data connection
// of its own: answered (nil) or refused.
func openNF1Control(t *testing.T, n *memnettest.Net, r *relaycoretest.Relay, addr capaddr.Address) error {
	t.Helper()
	nc, err := n.Dial(t.Context(), "tcp", r.Proxy)
	if err != nil {
		t.Fatal(err)
	}
	m, _, err := dataplane.Upgrade(t.Context(), nc, "relay.test", "", 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	go func() { _ = m.Serve(nil) }()
	s, err := m.Open(&pb.TCPData{Nf1Rid: addr.RID[:], E2Ee: true, Answer: true, Nf1Control: true})
	if err != nil {
		t.Fatal(err)
	}
	return s.Answered(t.Context())
}

// overLimit reports whether err is the relay's refusal of an open over one
// of its limits.
func overLimit(err error) bool {
	abort, ok := errors.AsType[*link.Abort](err)
	return ok && abort.Code == dataplane.AbortCode(relayv1.ErrorReason_ERROR_REASON_LIMIT_EXCEEDED)
}

// TestNF1CrowdKeepsHalfTheBurst: visitors who come at once each open a
// control session beside their session, and every control session may come
// first. They spend only the first half of each rate's burst, so half a
// burst of visitors is admitted: ten at the default 20 of an address
// (spec/AccountLimit.tla ControlLeavesHalf).
func TestNF1CrowdKeepsHalfTheBurst(t *testing.T) {
	//serial: sets nf1.* in the process-global viper config every running relay core reads (no per-relay config to inject)
	const burst, visitors = 20, 10
	for _, rate := range []string{"nf1.address", "nf1.open", "security.conn_limit.account"} {
		t.Run(rate, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				n := memnettest.NewNet(1)
				enableNF1(t, 64)
				set := func(key string, v any) {
					was := viper.Get(key)
					viper.Set(key, v)
					t.Cleanup(func() { viper.Set(key, was) })
				}
				for _, other := range []string{"nf1.address", "nf1.open", "nf1.source"} { // only rate's burst is met
					set(other+"_burst", 1000)
				}
				set("nf1.source_max", 1000)
				set(rate+"_burst", burst)
				set(rate+"_rate", 0.5) // full again before the crowd comes, and no token while it does
				r := newRelay(t, n)
				keyFile := filepath.Join(t.TempDir(), "key")
				writeKey(t, keyFile, r.Key)
				ag := startNF1Agent(t, n, r.GRPC, keyFile)
				opts := nf1.Options{DialRelay: func(ctx context.Context, _ string) (net.Conn, error) {
					return n.Dial(ctx, "tcp", r.Proxy)
				}}
				up := dialUntil(t, ag.l.Address(), opts) // the agent is registered
				echoes(t, up)
				_ = up.Close()
				time.Sleep(time.Minute)

				admitted := 0
				for range burst {
					switch err := openNF1Control(t, n, r, ag.l.Address()); {
					case err == nil:
						admitted++
					case !overLimit(err):
						t.Fatalf("a control session: %v", err)
					}
				}
				if admitted != burst-visitors {
					t.Errorf("%d control sessions admitted of a burst of %d, want %d", admitted, burst, burst-visitors)
				}
				for i := range visitors {
					c, err := nf1.Dial(t.Context(), ag.l.Address(), opts)
					if err != nil {
						t.Fatalf("visitor %d of %d after the control sessions: %v", i+1, visitors, err)
					}
					defer c.Close() //nolint:errcheck
				}
			})
		})
	}
}

// TestNF1TwoServersEndToEnd: an address holder declaring the address under its own agent is
// refused at its start, with no proof or another key's; two of the owner's
// agents with one key file both serve it, and it stays served while either
// is up.
func TestNF1TwoServersEndToEnd(t *testing.T) {
	//serial: sets nf1.* in the process-global viper config every running relay core reads (no per-relay config to inject)
	synctest.Test(t, func(t *testing.T) {
		n := memnettest.NewNet(1)
		enableNF1(t, 64)
		r := newRelay(t, n)
		keyFile := filepath.Join(t.TempDir(), "key")
		writeKey(t, keyFile, r.Key)
		first := startNF1Agent(t, n, r.GRPC, keyFile)
		opts := nf1.Options{DialRelay: func(ctx context.Context, _ string) (net.Conn, error) {
			return n.Dial(ctx, "tcp", r.Proxy)
		}}
		served := func() {
			t.Helper()
			c := dialUntil(t, first.l.Address(), opts)
			defer c.Close() //nolint:errcheck
			echoes(t, c)
		}
		served()

		other, _, err := nf1.Mint("relay.test")
		if err != nil {
			t.Fatal(err)
		}
		for name, reg := range map[string][]byte{"no proof": nil, "another key's proof": other.RegistrationProof()} {
			if _, err := connectNF1Agent(t, n, r.GRPC, keyFile, "holder", first.l, reg); status.Code(err) != codes.InvalidArgument {
				t.Errorf("an address holder's declaration, %s: %v, want InvalidArgument", name, err)
			}
		}
		served()

		copied, err := nf1.NewListener(first.l.Address(), first.key) // a copy of the key file
		if err != nil {
			t.Fatal(err)
		}
		second, err := connectNF1Agent(t, n, r.GRPC, keyFile, "clip2", copied, copied.RegistrationProof())
		if err != nil {
			t.Fatal(err)
		}
		served()
		first.agent.Close()
		served()
		if _, err := connectNF1Agent(t, n, r.GRPC, keyFile, "clip", first.l, first.l.RegistrationProof()); err != nil {
			t.Fatal(err)
		}
		second.Close()
		served()
	})
}
