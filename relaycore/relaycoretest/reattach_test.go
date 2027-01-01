// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package relaycoretest_test

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/internal/platform/stalltest"
	"github.com/nfltr/nfltr/relay/client/agent"
	"github.com/nfltr/nfltr/relay/client/agent/agenttest"
	"github.com/nfltr/nfltr/relay/client/connend"
	"github.com/nfltr/nfltr/relay/client/nf1"
	"github.com/nfltr/nfltr/relay/client/nfnet"
	"github.com/nfltr/nfltr/relay/client/orgid"
	"github.com/nfltr/nfltr/relaycore/relaycoretest"
	"github.com/nfltr/nfltr/relaycore/relaycoretest/memnettest"
	"github.com/nfltr/quic-go/testutils/simnet"
)

// reattachRig is a relay (or two replicas), processes that serve one
// service through it and a client, all of this package's real parts on an
// in-memory network, UDP included: spec/Takeover.tla with real sessions.
type reattachRig struct {
	n      *memnettest.Net
	rs     []*relaycoretest.Relay
	udp    *cutRouter
	addr   *nf1.Listener              // the nf1 address served; nil: an organisation's service
	org    map[string]*orgid.Identity // the machines by name: the service's, laptop
	cfg    nfnet.Config               // the client's
	d      *nfnet.Dialer
	client *switchProxy // the client's connections to its relay
	direct bool
	// dialRelay is how a process that serves dials its relay.
	dialRelay func(ctx context.Context, network, addr string) (net.Conn, error)
}

// newReattachRig is a rig of kind (org, nf1) whose client reaches relay
// at of replicas; direct: its sessions' direct paths work (else UDP
// carries nothing: they stay relayed).
func newReattachRig(t *testing.T, kind string, direct bool, replicas, at int) *reattachRig {
	t.Helper()
	t.Cleanup(func() { pause(time.Minute) }) // last: an ended session stays findable for the detach bound (30 s)
	n := memnettest.NewNet(1)
	r := &reattachRig{n: n, dialRelay: n.Dial, direct: direct, udp: &cutRouter{nodes: map[string]simnet.PacketReceiver{}, dead: map[string]bool{}, down: !direct}}
	n.Router = r.udp
	if replicas == 1 {
		r.rs = []*relaycoretest.Relay{newRelay(t, n)}
	} else {
		r.rs = relaycoretest.NewSimReplicas(t, n, nil, "10.9.0.1", "10.9.0.2")
	}
	r.client = newSwitchProxy(t, n, r.rs[at].Proxy)
	cfg := nfnet.Config{Relay: r.rs[at].Proxy, Plaintext: true, DialRelay: func(ctx context.Context, _ string) (net.Conn, error) {
		return n.Dial(ctx, "tcp", r.client.addr)
	}}
	if kind == "nf1" {
		l, _, err := nf1.Mint("relay.test")
		if err != nil {
			t.Fatal(err)
		}
		r.addr = l
	} else {
		r.org = orgOf(t, r.rs[0].Ref("chat"), "laptop") // the machine named as the relay names its agent
		cfg.Token, cfg.Org = r.rs[0].Key, r.org["laptop"]
	}
	r.cfg = cfg
	r.d = r.dialer(t)
	return r
}

// dialer is a client machine's.
func (r *reattachRig) dialer(t *testing.T) *nfnet.Dialer {
	t.Helper()
	d, err := nfnet.NewDialer(r.cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	return d
}

// serving is one process: it answers each session with its name, then
// echoes.
type serving struct {
	name  string
	r     *reattachRig
	l     *nfnet.Listener
	relay *switchProxy          // its connections to its relay
	home  string                // that relay
	ended atomic.Pointer[error] // why it stopped serving by itself
	mu    sync.Mutex
	socks []net.Addr
}

var socks atomic.Uint32

// resetConn is a connection whose loss is a reset, which an agent never
// takes for its relay letting it go, as it does a clean end.
type resetConn struct{ net.Conn }

func (c resetConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if err == io.EOF {
		err = syscall.ECONNRESET
	}
	return n, err
}

// serve starts process name serving the rig's service as agent on relay
// at; a second one of the same agent takes it over.
func (r *reattachRig) serve(t *testing.T, agentID, name string, at int) *serving {
	t.Helper()
	p := &serving{name: name, r: r, home: r.rs[at].GRPC, relay: newSwitchProxy(t, r.n, r.rs[at].GRPC)}
	cfg := nfnet.Config{Relay: r.rs[at].Proxy, AgentRelay: p.relay.addr, Agent: agentID, Token: r.rs[at].Key, Plaintext: true}
	o := nfnet.ListenOptions{Direct: nfnet.DirectOn, Address: r.addr}
	if r.addr == nil {
		cfg.Org = r.org[r.rs[0].Ref("chat")]
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	ctx = agenttest.WithDirectNet(agenttest.WithDialRelay(ctx, r.dialRelay), r.sock(func(a net.Addr) {
		p.mu.Lock()
		p.socks = append(p.socks, a)
		p.mu.Unlock()
	}))
	l, err := nfnet.Listen(ctx, cfg, "chat", o)
	if err != nil {
		t.Fatalf("process %s: %v", name, err)
	}
	p.l = l
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				p.ended.Store(&err)
				return
			}
			go func() {
				defer c.Close() //nolint:errcheck
				if _, err := fmt.Fprintln(c, name); err == nil {
					_, _ = io.Copy(c, c)
				}
			}()
		}
	}()
	return p
}

func (r *reattachRig) sock(made func(net.Addr)) func() net.PacketConn {
	return func() net.PacketConn {
		k := socks.Add(1)
		a := &net.UDPAddr{IP: net.IPv4(10, 8, byte(k>>8), byte(k)).To4(), Port: 4000} // simnet keys a socket by its IP's bytes, and a candidate's are 4
		made(a)
		return r.n.ListenUDPAt(a)
	}
}

// exit is the process's death: its connections end, its sockets take and
// send nothing.
func (p *serving) exit() {
	p.r.udp.kill(p.socks)
	p.relay.Switch("")
}

// talk is a client's session, on the path the rig asks for.
type talk struct {
	*nfnet.Conn
	by string // the process that serves it
	in *bufio.Reader
}

func (r *reattachRig) dial(t *testing.T) *talk { return r.dialBy(t, r.d) }

func (r *reattachRig) dialBy(t *testing.T, d *nfnet.Dialer) *talk {
	t.Helper()
	ctx, cancel := stalltest.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	ctx = agenttest.WithDirectNet(ctx, r.sock(func(net.Addr) {}))
	o := nfnet.DialOptions{Direct: nfnet.DirectOn}
	target := nfnet.Target{Kind: nfnet.AgentTarget, Agent: r.rs[0].Ref("chat"), Service: "chat"}
	if r.addr != nil {
		target = nfnet.Target{Kind: nfnet.AddressTarget, Address: r.addr.Address()}
	}
	c, err := d.DialTarget(ctx, target, o)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	t.Cleanup(func() { _ = c.Reset() })
	s := &talk{Conn: c, in: bufio.NewReader(c)}
	_ = stalltest.SetDeadline(c, 20*time.Second)
	by, err := s.in.ReadString('\n')
	if err != nil {
		t.Fatalf("a new session: %v", err)
	}
	_ = stalltest.SetDeadline(c, 0)
	s.by = by[:len(by)-1]
	return s
}

// settled waits for the session's direct path, there for three seconds,
// when the rig has them.
func (r *reattachRig) settled(t *testing.T, s *talk) {
	t.Helper()
	want := agent.PathRelayed
	if r.direct {
		want = agent.PathDirect
	}
	for range 300 {
		held := 0
		for held < 30 && s.Info().Path == want {
			pause(100 * time.Millisecond)
			held++
		}
		if held == 30 {
			return
		}
		pause(100 * time.Millisecond)
	}
	t.Fatalf("the session's path is %q, want %q", s.Info().Path, want)
}

// losePath ends the path the session is on, for good if a direct one.
func (r *reattachRig) losePath() {
	if r.direct {
		r.udp.cut()
		return
	}
	r.client.Switch(r.client.target)
}

// goesOn checks that s's bytes still go both ways, the first within a
// direct connection's silence (4.5 s) and one open. It returns after how long.
func (r *reattachRig) goesOn(t *testing.T, s *talk, what string) time.Duration {
	t.Helper()
	bound := 1500 * time.Millisecond
	if r.direct {
		bound += 4500 * time.Millisecond
	}
	began := stalltest.Start(t)
	_ = stalltest.SetDeadline(s, bound)
	for i := range 3 {
		line := fmt.Sprintf("%s %d\n", what, i)
		if _, err := io.WriteString(s, line); err != nil {
			t.Fatalf("%s: write after %s: %v", what, began.Ran(), err)
		}
		if got, err := s.in.ReadString('\n'); err != nil || got != line {
			t.Fatalf("%s: the session after %s: %q, %v; want it to go on within %s", what, began.Ran(), got, err, bound)
		}
	}
	_ = stalltest.SetDeadline(s, 0) // one that passes resets the session
	d := began.Ran()
	t.Logf("%s: the session went on after %s", what, d)
	return d
}

// ends checks that s ends by the relay's word that its process is gone,
// not at the client's 30 s.
func (r *reattachRig) ends(t *testing.T, s *talk) {
	t.Helper()
	bound := 5 * time.Second
	if r.direct {
		bound += 5 * time.Second
	}
	began := stalltest.Start(t)
	_ = stalltest.SetDeadline(s, 20*time.Second)
	_, err := s.in.ReadByte()
	if err == nil || errors.Is(err, io.EOF) {
		t.Fatalf("a session whose process exited: %v, want a reset", err)
	}
	if d := began.Ran(); d > bound {
		t.Fatalf("a session whose process exited ended after %s, want within %s (%v)", d, bound, err)
	}
	if !errors.Is(err, agent.ErrHolderGone) {
		t.Fatalf("a session whose process exited ended with %v, want %v", err, agent.ErrHolderGone)
	}
	t.Logf("ended after %s: %v", began.Ran(), err)
}

// wantNew checks that a client's first session goes to process by.
func (r *reattachRig) wantNew(t *testing.T, by string) {
	t.Helper()
	s := r.dialBy(t, r.dialer(t))
	if s.by != by {
		t.Fatalf("a new session went to process %s, want %s", s.by, by)
	}
	_ = s.Close()
}

// reattachRow is one way a session's process comes to be another than the
// one the relay sends new sessions to.
type reattachRow struct {
	name     string
	replicas int
	nf1Only  bool
	run      func(t *testing.T, r *reattachRig)
}

var reattachRows = []reattachRow{
	{name: "takeover", run: func(t *testing.T, r *reattachRig) {
		old := r.serve(t, "chat", "old", 0)
		s := r.dial(t)
		r.settled(t, s)
		r.serve(t, "chat", "new", 0)
		pause(2 * time.Second)
		r.wantNew(t, "new")
		fresh := r.dial(t) // the client that has a connection to the old process
		if s.by != old.name || fresh.by != "new" {
			t.Fatalf("sessions of %s and %s, want old and new", s.by, fresh.by)
		}
		r.settled(t, fresh)
		r.losePath()
		r.goesOn(t, s, "after the takeover")
		r.goesOn(t, fresh, "the new process's")
		if r.direct { // and direct again, to the process that holds each
			r.udp.restore() // while the old process drains, at most 30 s
			r.settled(t, s)
			r.settled(t, fresh)
			// at once: a punch with the new process ends in a reset, or now
			// and then in a way back seconds later
			if d := r.goesOn(t, s, "direct again"); d > 500*time.Millisecond {
				t.Fatalf("direct again, the session went on only after %s", d)
			}
		}
		r.wantNew(t, "new")
	}},
	{name: "exit", run: func(t *testing.T, r *reattachRig) {
		old := r.serve(t, "chat", "old", 0)
		s := r.dial(t)
		r.settled(t, s)
		r.serve(t, "chat", "new", 0)
		pause(2 * time.Second)
		old.exit()
		r.ends(t, s)
		r.wantNew(t, "new")
	}},
	{name: "redial", run: func(t *testing.T, r *reattachRig) {
		old := r.serve(t, "chat", "old", 0)
		s := r.dial(t)
		r.settled(t, s)
		r.serve(t, "chat", "new", 0)
		pause(2 * time.Second)
		for range 3 { // each connection the old process dials is found
			old.relay.Switch(old.home)
			pause(2 * time.Second)
			r.wantNew(t, "new")
		}
		r.losePath()
		r.goesOn(t, s, "after the old process dialled again")
		r.wantNew(t, "new")
	}},
	{name: "replaced unseen", run: func(t *testing.T, r *reattachRig) { r.replacedUnseen(t, 0) }},
	{name: "replaced unseen after a reset", run: func(t *testing.T, r *reattachRig) { // refused at a redial, not at a move
		r.dialRelay = func(ctx context.Context, network, addr string) (net.Conn, error) {
			c, err := r.n.Dial(ctx, network, addr)
			return resetConn{c}, err
		}
		r.replacedUnseen(t, 0)
	}},
	{name: "two agents", nf1Only: true, run: func(t *testing.T, r *reattachRig) {
		r.serve(t, "chat", "first", 0)
		one := r.dial(t)
		r.settled(t, one)
		r.serve(t, "chat2", "second", 0)
		var two *talk
		for range 40 { // the relay picks one of the address's agents a dial
			if two = r.dial(t); two.by == "second" {
				break
			}
			_ = two.Close()
			pause(time.Second) // within the relay's rate of one client address
		}
		if one.by != "first" || two.by != "second" {
			t.Fatalf("sessions of %s and %s, want one of each agent", one.by, two.by)
		}
		r.settled(t, two)
		r.losePath()
		var wg sync.WaitGroup
		for _, s := range []*talk{one, two} {
			wg.Go(func() { r.goesOn(t, s, "held by "+s.by) })
		}
		wg.Wait()
	}},
	{name: "takeover on another replica", replicas: 2, run: func(t *testing.T, r *reattachRig) {
		r.serve(t, "chat", "old", 0)
		s := r.dial(t)
		r.settled(t, s)
		r.serve(t, "chat", "new", 1)
		pause(2 * time.Second)
		r.losePath()
		r.goesOn(t, s, "after the takeover")
	}},
	{name: "replaced unseen on another replica", replicas: 2, run: func(t *testing.T, r *reattachRig) { r.replacedUnseen(t, 1) }},
	{name: "exit on another replica", replicas: 2, run: func(t *testing.T, r *reattachRig) {
		old := r.serve(t, "chat", "old", 0)
		s := r.dial(t)
		r.settled(t, s)
		r.serve(t, "chat", "new", 1)
		pause(2 * time.Second)
		old.exit()
		r.ends(t, s)
	}},
}

// replacedUnseen: a process loses its relay before another one takes the
// agent over on relay at, so it never hears that it was replaced. Back in
// reach, it hears it, leaves the name with the new one and finishes the
// session it holds on a direct path.
func (r *reattachRig) replacedUnseen(t *testing.T, at int) {
	old := r.serve(t, "chat", "old", 0)
	var s *talk
	if r.direct {
		s = r.dial(t)
		r.settled(t, s)
	}
	old.relay.Switch("")
	pause(2 * time.Second)
	fresh := r.serve(t, "chat", "new", at)
	old.relay.Switch(old.home)
	pause(8 * time.Second)
	r.wantNew(t, "new")
	if r.direct {
		r.losePath()
		r.goesOn(t, s, "held by the replaced process")
	}
	pause(40 * time.Second) // past its drain
	r.wantNew(t, "new")
	if err := fresh.ended.Load(); err != nil {
		t.Fatalf("the new process ended: %v", *err)
	}
	if err := old.ended.Load(); err == nil || !connend.IsSessionReplaced(*err) {
		t.Fatalf("the old process: %v, want the relay's word that it was replaced", err)
	}
}

func runReattach(t *testing.T, kind string, parallel bool) {
	for _, row := range reattachRows {
		if row.nf1Only && kind != "nf1" {
			continue
		}
		for at := range max(row.replicas, 1) {
			for _, direct := range []bool{false, true} {
				path := "relayed"
				if direct {
					path = "direct"
				}
				name := row.name + "/" + path
				if row.replicas > 1 {
					name += fmt.Sprintf("/client at replica %d", at)
				}
				t.Run(name, func(t *testing.T) {
					if parallel {
						t.Parallel()
					}
					synctest.Test(t, func(t *testing.T) {
						if !parallel {
							enableNF1(t, 64)
						}
						row.run(t, newReattachRig(t, kind, direct, max(row.replicas, 1), at))
					})
				})
			}
		}
	}
}

// TestReattachReachesItsProcess: an organisation session whose path died
// goes on with the process that holds it, wherever new sessions go: after
// a takeover, while the old process finishes its sessions, also when that
// one lost its relay connection and dialled again (the agent's name stays
// with the new one), on one relay and across replicas. Once the process
// exited the session ends at the relay's word, long before the client's
// 30 s (spec/Takeover.tla ReattachReachesHolder, NameStaysWithNewest,
// GoneEndsPromptly; mutants route-to-newest, redial-unnamed,
// redial-takes-name, gone-stalls).
func TestReattachReachesItsProcess(t *testing.T) {
	t.Parallel()
	runReattach(t, "org", true)
}

// TestReattachReachesItsProcessNF1 is TestReattachReachesItsProcess for an
// nf1 address, which two agents may serve at once.
func TestReattachReachesItsProcessNF1(t *testing.T) {
	//serial: sets nf1.* in the process-global viper config every running relay core reads (no per-relay config to inject)
	runReattach(t, "nf1", false)
}

// cutRouter is the UDP network: it delivers after 5 ms, nothing once cut,
// nothing to or from a dead process's sockets.
type cutRouter struct {
	mu    sync.Mutex
	nodes map[string]simnet.PacketReceiver
	dead  map[string]bool
	down  bool
}

func (r *cutRouter) AddNode(a net.Addr, rcv simnet.PacketReceiver) {
	r.mu.Lock()
	r.nodes[a.String()] = rcv
	r.mu.Unlock()
}

func (r *cutRouter) SendPacket(p simnet.Packet) error {
	r.mu.Lock()
	lost := r.down || r.dead[p.From.String()] || r.dead[p.To.String()]
	rcv := r.nodes[p.To.String()]
	r.mu.Unlock()
	if !lost && rcv != nil {
		time.AfterFunc(5*time.Millisecond, func() { rcv.RecvPacket(p) })
	}
	return nil
}

func (r *cutRouter) cut() {
	r.mu.Lock()
	r.down = true
	r.mu.Unlock()
}

func (r *cutRouter) restore() {
	r.mu.Lock()
	r.down = false
	r.mu.Unlock()
}

func (r *cutRouter) kill(as []net.Addr) {
	r.mu.Lock()
	for _, a := range as {
		r.dead[a.String()] = true
	}
	r.mu.Unlock()
}
