// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"math/rand/v2" // nosemgrep: math-random-used -- a seeded fault schedule a test replays, not a secret
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relay/client/agent"
	"github.com/nfltr/nfltr/relay/client/agent/agenttest"
	"github.com/nfltr/nfltr/relay/client/nfnet"
	"github.com/nfltr/nfltr/relaycore/relaycoretest"
	"github.com/nfltr/nfltr/relaycore/relaycoretest/anonrelaytest"
	"github.com/nfltr/nfltr/relaycore/relaycoretest/memnettest"
	"github.com/nfltr/nfltr/send/xfer"
	qsim "github.com/nfltr/quic-go/testutils/simnet"
	"github.com/spf13/viper"
)

// TestSimSendPathsNF1 is nfltr-send (serve --once, receive) on every path
// of an nf1 address under every fault, in a testing/synctest bubble: the
// relay is relay-core's (relaycoretest.NewSim on an in-memory network),
// every connection to it (the sender's agent link, both sides' data
// connections) through an anonrelaytest.Lossy at 1 MiB/s, 20 ms each way;
// the direct path is quic-go's simnet (agenttest.WithDirectNet, 20 ms
// each way). Each cell ends with the received file's SHA-256 the sent
// one's, both exits 0 (for a receiver restart, the killed receive
// non-zero and the next one from what it kept), the paths receive
// reports right and no goroutine left.
//
// Paths are TestSimSendPaths' (cmd/nfltr/internal/anoncli): relayed
// (--direct off), direct (direct from the start; the fault hits the
// direct path), fallback (direct first, the direct path dies for good at
// a third, the fault hits the relay at half), upgrade (the direct path is
// down until a third, the session moves direct, the fault hits it at two
// thirds), chained (relayed, the client on one replica of the relay and
// the sender's agent on another: the session forwarded on the replica
// link, relaycoretest.NewSimReplicas) and chained-fallback (fallback with
// the relay path chained); relayed-quic and chained-quic are relayed and
// chained with the parties' legs racing QUIC to the relay, as they do
// outside a test (the other rows' relay has no QUIC port: TCP legs), the
// fault hitting their datagrams too (no cut: QUIC has no connection to
// reset). Faults are its too: none; loss 1, 5, 10, 20 % throughout on the
// faulted network (a chained path's replica link is a relay
// connection: the fault hits that hop too); a blackout of 1.5 s or 10 s; a cut (every relay
// connection and every direct mapping open ends); the receiver killed
// and run again. SENDPATHS_SEED and SENDPATHS_SEEDS pick the seeds as
// there. A session to an address served with an account opens relayed;
// its direct path's control exchange runs on the agent's control
// connection (relay pb.TCPData.nf1_control), never behind the bulk data
// queued on its other relay connection, so upgrade moves direct before
// half the file.
func TestSimSendPathsNF1(t *testing.T) {
	t.Parallel()
	first, err := strconv.ParseUint(os.Getenv("SENDPATHS_SEED"), 10, 64)
	if err != nil {
		first = 1
	}
	n, err := strconv.ParseUint(os.Getenv("SENDPATHS_SEEDS"), 10, 64)
	if err != nil {
		n = 1
	}
	// On every run, not once a process: with -count the serial tests before
	// the next run clear these keys (anonRelay's cleanup).
	viper.Set("nf1.enabled", true)
	viper.Set("nf1.hosts", []string{"relay.test"})
	viper.Set("nf1.anon.enabled", true)
	for _, p := range nf1Paths {
		for _, f := range nf1Faults {
			if f.cut && nf1QUIC(p) {
				continue
			}
			t.Run(p+"/"+f.name, func(t *testing.T) {
				t.Parallel()
				for seed := first; seed < first+n; seed++ {
					t.Run(strconv.FormatUint(seed, 10), func(t *testing.T) {
						t.Parallel()
						// A session one end reset lingers up to the agent's
						// detach bound (30 s), answering its peer's streams
						// with the reset (pathswitch Abort), then ends: the
						// bubble waits that out before it checks that no
						// goroutine is left (deferred: a failed run's
						// message is not lost to the bubble's deadlock panic).
						synctest.Test(t, func(t *testing.T) { defer time.Sleep(nf1Linger); nf1PathRun(t, seed, p, f) })
						if t.Failed() {
							t.Logf("replay: cd send/cmd/nfltr-send && SENDPATHS_SEED=%d SENDPATHS_SEEDS=1 go test -count=1 -run '^TestSimSendPathsNF1$/^%s$/^%s$' .", seed, p, f.name)
						}
					})
				}
			})
		}
	}
}

// TestSimSendPathsNF1's paths.
const (
	nf1Relayed  = "relayed"
	nf1Direct   = "direct"
	nf1Fallback = "fallback"
	nf1Upgrade  = "upgrade"
	nf1Chained  = "chained"
	nf1ChainedF = "chained-fallback"
	nf1RelayedQ = "relayed-quic"
	nf1ChainedQ = "chained-quic"
)

var nf1Paths = []string{nf1Relayed, nf1Direct, nf1Fallback, nf1Upgrade, nf1Chained, nf1ChainedF, nf1RelayedQ, nf1ChainedQ}

// nf1QUIC: the parties' legs to the relay race QUIC against TCP.
func nf1QUIC(path string) bool { return path == nf1RelayedQ || path == nf1ChainedQ }

// nf1RelayFaulted: the cell's fault hits the relay's connections (else
// the direct path).
func nf1RelayFaulted(path string) bool {
	return nf1Relay(path) || nf1Fall(path)
}

// nf1Chain: the client's relay is another replica than the agent's.
func nf1Chain(path string) bool {
	return path == nf1Chained || path == nf1ChainedF || path == nf1ChainedQ
}

// nf1Relay: the session never goes direct (--direct off).
func nf1Relay(path string) bool { return path == nf1Relayed || path == nf1Chained || nf1QUIC(path) }

// nf1Fall: the direct path dies for good and the session falls back.
func nf1Fall(path string) bool { return path == nf1Fallback || path == nf1ChainedF }

type nf1Fault struct {
	name     string
	loss     float64
	blackout time.Duration
	cut      bool
	restart  bool
}

var nf1Faults = []nf1Fault{
	{name: "none"},
	{name: "loss-1", loss: 0.01}, {name: "loss-5", loss: 0.05}, {name: "loss-10", loss: 0.10}, {name: "loss-20", loss: 0.20},
	{name: "blackout-short", blackout: 1500 * time.Millisecond},
	{name: "blackout-long", blackout: 10 * time.Second},
	{name: "cut", cut: true},
	{name: "restart", restart: true},
}

// nf1PathsBound bounds a run (bubble time); nf1Tries is receive's
// --tries default.
const (
	nf1PathsBound = 30 * time.Minute
	nf1Tries      = 10
	nf1Linger     = 31 * time.Second
)

// counted is a connection whose reads add to n.
type counted struct {
	net.Conn
	n func(int)
}

func (c counted) Read(b []byte) (int, error) {
	k, err := c.Conn.Read(b)
	c.n(k)
	return k, err
}

// nf1Net is a run's direct path: quic-go's simnet sockets, it their
// Router (20 ms each way): the loss now (in millionths), down (a
// blackout, or the direct path gone), each socket by address.
type nf1Net struct {
	mu     sync.Mutex
	loss   atomic.Uint64
	down   atomic.Bool
	nodes  map[string]qsim.PacketReceiver
	rng    *rand.Rand
	port   int
	pcs    []*nf1PC
	sent   int
	lost   int
	direct int64 // the sender's datagram bytes sent
}

// AddNode is qsim.Router's (n.mu held: listenLocked).
func (n *nf1Net) AddNode(addr net.Addr, r qsim.PacketReceiver) { n.nodes[addr.String()] = r }

// SendPacket is qsim.Router's: the packet arrives 20 ms later unless it
// is lost, the path is down or no one holds its address (a mapping gone).
func (n *nf1Net) SendPacket(p qsim.Packet) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.sent++
	if l := float64(n.loss.Load()) / 1e6; n.down.Load() || l > 0 && n.rng.Float64() < l {
		n.lost++
		return nil
	}
	if r := n.nodes[p.To.String()]; r != nil {
		time.AfterFunc(20*time.Millisecond, func() { r.RecvPacket(p) })
	}
	return nil
}

func (n *nf1Net) listenLocked() *qsim.SimConn {
	n.port++
	// A 4-byte IPv4 address: simnet routes by the IP's bytes.
	return qsim.NewSimConn(&net.UDPAddr{IP: net.IPv4(10, 8, byte(n.port>>8), byte(n.port)).To4(), Port: 443}, n)
}

// listen is a WithDirectNet listen for one process: sender's writes
// count as the sender's direct bytes, read's reads go to read, and once
// dead its sockets are closed.
func (n *nf1Net) listen(sender bool, read func(int), dead *atomic.Bool) func() net.PacketConn {
	return func() net.PacketConn {
		n.mu.Lock()
		defer n.mu.Unlock()
		pc := &nf1PC{n: n, cur: n.listenLocked(), sender: sender, read: read}
		if dead != nil && dead.Load() {
			_ = pc.cur.Close()
		}
		n.pcs = append(n.pcs, pc)
		return pc
	}
}

// each runs f on every socket opened so far.
func (n *nf1Net) each(f func(*nf1PC)) {
	n.mu.Lock()
	pcs := slices.Clone(n.pcs)
	n.mu.Unlock()
	for _, pc := range pcs {
		f(pc)
	}
}

func (n *nf1Net) stats() string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return fmt.Sprintf("%d sockets, %d packets sent, %d lost, the sender's %d bytes", len(n.pcs), n.sent, n.lost, n.direct)
}

func (n *nf1Net) directBytes() int64 {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.direct
}

// nf1PC is a direct path's socket on n; rebind moves it to a new address
// (a NAT's new mapping).
type nf1PC struct {
	n      *nf1Net
	sender bool
	read   func(int)
	mu     sync.Mutex
	cur    *qsim.SimConn
	rd     time.Time
	closed bool
}

// nf1Leg is a party's socket of its QUIC legs to the relay (a plain
// net.PacketConn: quic-go writes past WriteTo on anything more); its reads
// add to read.
type nf1Leg struct {
	net.PacketConn
	read func(int)
}

func (l nf1Leg) ReadFrom(b []byte) (int, net.Addr, error) {
	k, a, err := l.PacketConn.ReadFrom(b)
	if l.read != nil {
		l.read(k)
	}
	return k, a, err
}

func (p *nf1PC) socket() *qsim.SimConn {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.cur
}

func (p *nf1PC) rebind() {
	p.mu.Lock()
	o, closed := p.cur, p.closed
	p.mu.Unlock()
	if closed {
		return
	}
	p.n.mu.Lock()
	c := p.n.listenLocked()
	delete(p.n.nodes, o.LocalAddr().String())
	p.n.mu.Unlock()
	p.mu.Lock()
	p.cur = c
	_ = c.SetReadDeadline(p.rd)
	p.mu.Unlock()
	_ = o.Close() // a read on it ends; ReadFrom goes on with the new one
}

func (p *nf1PC) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		c := p.socket()
		k, a, err := c.ReadFrom(b)
		p.mu.Lock()
		moved, closed := p.cur != c, p.closed
		p.mu.Unlock()
		if err != nil && moved && !closed {
			continue
		}
		if p.read != nil {
			p.read(k)
		}
		return k, a, err
	}
}

func (p *nf1PC) WriteTo(b []byte, to net.Addr) (int, error) {
	if p.sender {
		p.n.mu.Lock()
		p.n.direct += int64(len(b))
		p.n.mu.Unlock()
	}
	return p.socket().WriteTo(b, to)
}

func (p *nf1PC) Close() error {
	p.mu.Lock()
	p.closed = true
	c := p.cur
	p.mu.Unlock()
	return c.Close()
}

func (p *nf1PC) LocalAddr() net.Addr              { return p.socket().LocalAddr() }
func (p *nf1PC) SetDeadline(t time.Time) error    { return p.SetReadDeadline(t) }
func (p *nf1PC) SetWriteDeadline(time.Time) error { return nil }
func (p *nf1PC) SetReadDeadline(t time.Time) error {
	p.mu.Lock()
	p.rd = t
	c := p.cur
	p.mu.Unlock()
	return c.SetReadDeadline(t)
}

// nf1Blackout downs dn for d (bubble time).
func nf1Blackout(ctx context.Context, dn *nf1Net, d time.Duration) {
	dn.down.Store(true)
	go func() {
		w, cancel := context.WithTimeout(ctx, d)
		defer cancel()
		<-w.Done()
		dn.down.Store(false)
	}()
}

func nf1PathRun(t *testing.T, seed uint64, p string, f nf1Fault) {
	rng := rand.New(rand.NewPCG(seed, 0x4e)) // #nosec G404 -- a seeded test schedule
	size := 1<<20 + rng.IntN(2<<20)
	if nf1Fall(p) || p == nf1Upgrade {
		// More than the relay's 8 MiB credit: the bulk data saturates the
		// agent's relay connection while the session's control exchange
		// sets its direct path up on the agent's control connection.
		size = 12<<20 + rng.IntN(2<<20)
	}
	var relayLoss float64
	dn := &nf1Net{nodes: map[string]qsim.PacketReceiver{},
		rng: rand.New(rand.NewPCG(seed, 0x47))} // #nosec G404 -- a seeded test schedule
	if nf1RelayFaulted(p) {
		relayLoss = f.loss
	} else {
		dn.loss.Store(uint64(f.loss * 1e6))
	}
	mode := nfnet.DirectOn
	if nf1Relay(p) {
		mode = nfnet.DirectOff
	}
	nw := memnettest.NewNet(seed)
	lossy := anonrelaytest.NewLossy(seed, relayLoss, 20*time.Millisecond)
	lossy.SetRate(1 << 20)
	t.Cleanup(lossy.Stop)
	dial := lossy.HTTPClient(nw).Transport.(*http.Transport).DialContext
	var legs *anonrelaytest.LossRouter // the datagrams of the legs to the relay (nf1QUIC)
	if nf1QUIC(p) {
		legs = anonrelaytest.NewLossRouter(seed, relayLoss, 20*time.Millisecond)
		legs.SetRate(1<<20, 0)
		nw.Router, nw.RelayQUIC = legs, true
	}
	// r is the agent's relay, rr the receiver's: on a chained path two
	// replicas, the session forwarded on the replica link (hop: its bytes).
	var hop atomic.Int64
	var r, rr *relaycoretest.Relay
	if nf1Chain(p) {
		rs := relaycoretest.NewSimReplicas(t, nw, func(ctx context.Context, network, addr string) (net.Conn, error) {
			c, err := dial(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			return counted{c, func(k int) { hop.Add(int64(k)) }}, nil
		}, "10.0.0.1", "10.0.0.2")
		r, rr = rs[1], rs[0]
	} else {
		r = relaycoretest.NewSim(t, nw, "10.0.0.1")
		rr = r
	}

	src := filepath.Join(t.TempDir(), "big")
	must(t, os.Mkdir(src, 0o755))
	b := make([]byte, size)
	for i := range b {
		b[i] = byte(rng.Uint32())
	}
	must(t, os.WriteFile(filepath.Join(src, "big.bin"), b, 0o644))
	want := sha256.Sum256(b)
	// Beside it two files whose names differ in case only: both arrive, the
	// second under another name where the disk takes them for one.
	photos := []string{filepath.Join(t.TempDir(), "Photo.jpg"), filepath.Join(t.TempDir(), "photo.jpg")}
	for i, p := range photos {
		must(t, os.WriteFile(p, []byte{byte(seed), byte(i)}, 0o644))
	}
	names := []string{"Photo.jpg", "photo.jpg"}
	if _, err := os.Stat(filepath.Join(filepath.Dir(photos[0]), names[1])); err == nil {
		names[1] = "photo (1).jpg"
	}
	desc := fmt.Sprintf("seed %d (nf1 %s/%s, %d bytes)", seed, p, f.name, size)
	if p == nf1Upgrade {
		dn.down.Store(true)
	}

	base, cancel := context.WithTimeout(agenttest.WithDialRelay(context.Background(), dial), nf1PathsBound)
	defer cancel()
	// party is a party's context: its sockets the direct path's, or its QUIC legs' to rl.
	var legUDP atomic.Int64 // bytes the receiver's legs brought as datagrams
	var socks atomic.Uint32
	party := func(rl *relaycoretest.Relay, read func(int), dead *atomic.Bool, direct func() net.PacketConn) context.Context {
		if legs == nil {
			return agenttest.WithDirectNet(base, direct)
		}
		return agenttest.WithRelayQUIC(agenttest.WithDirectNet(base, func() net.PacketConn {
			k := socks.Add(1)
			// blocking: one that drops past 32 datagrams waiting loses by
			// this machine's scheduling
			pc := nf1Leg{qsim.NewBlockingSimConn(&net.UDPAddr{IP: net.IPv4(10, 9, byte(k>>8), byte(k)).To4(), Port: 443}, legs), read}
			if dead != nil && dead.Load() {
				_ = pc.Close()
			}
			return pc
		}), rl.QUIC, rl.QUICTLS)
	}
	ctx := party(r, nil, nil, dn.listen(true, nil, nil))
	scfg := nfnet.Config{Relay: "relay.test", AgentRelay: r.GRPC, Plaintext: true, Token: r.Key}
	if p == nf1Direct {
		scfg.Token = "" // served with no account: direct paths only
	}
	s, err := xfer.NewSource(append([]string{src}, photos...))
	must(t, err)
	pr, pw := io.Pipe()
	var serr bytes.Buffer
	scode, served := make(chan int, 1), make(chan struct{})
	go func() {
		defer close(served)
		scode <- serve(ctx, scfg, mode, nil, s, true, "", pw, &serr)
		_ = pw.Close()
	}()
	// A failed run stops the sender and waits for it while the bubble's
	// clock still moves (it stops once the test's goroutine returned).
	t.Cleanup(func() { cancel(); <-served })
	addr, err := readLine(pr)
	if err != nil {
		t.Fatalf("%s: no address (serve exit %d): %s", desc, <-scode, serr.String())
	}
	go func() { _, _ = io.Copy(io.Discard, pr) }()
	tg, err := nfnet.ParseTarget(addr)
	must(t, err)

	to := t.TempDir()
	var crashed string
	var got atomic.Int64
	var third, gone, fault sync.Once
	var gotDirect, gotRelay, relayMark atomic.Int64
	var movedAt atomic.Int64 // the bytes received when the first direct byte came; 0: none
	var dead atomic.Bool
	var mu sync.Mutex
	var conns []net.Conn
	var trigger func()
	// The fault: relayed and direct at half the file; upgrade (the direct
	// path up at a third) once 1 MiB came direct (a direct path the fault
	// ends is tried again only a punch backoff, 20 s, later: past the
	// file's end); fallback (the direct
	// path gone for good once 1 MiB came direct) once 512 KiB more came
	// relayed.
	read := func(k int, direct bool) {
		n := got.Add(int64(k))
		d, r := gotDirect.Load(), gotRelay.Load()
		if direct {
			movedAt.CompareAndSwap(0, n)
			d = gotDirect.Add(int64(k))
		} else {
			r = gotRelay.Add(int64(k))
		}
		var hit bool
		switch p {
		case nf1Relayed, nf1Direct, nf1Chained, nf1RelayedQ, nf1ChainedQ:
			hit = 2*n > int64(size)
		case nf1Upgrade:
			if 3*n > int64(size) {
				third.Do(func() { dn.down.Store(false) })
			}
			hit = d > 1<<20
		case nf1Fallback, nf1ChainedF:
			if d > 1<<20 {
				gone.Do(func() { relayMark.Store(r); dn.down.Store(true) })
			}
			hit = d > 1<<20 && r > relayMark.Load()+512<<10
		}
		if hit {
			fault.Do(trigger)
		}
	}
	readDirect := func(k int) { read(k, true) }
	readLeg := func(k int) { legUDP.Add(int64(k)); read(k, false) }
	rctx, kill := context.WithCancel(party(rr, readLeg, &dead, dn.listen(false, readDirect, &dead)))
	cfg := nfnet.Config{Relay: tg.Address.Relay, Plaintext: true, DialRelay: func(ctx context.Context, _ string) (net.Conn, error) {
		if dead.Load() {
			return nil, fmt.Errorf("this process is dead")
		}
		c, err := dial(ctx, "tcp", rr.Proxy)
		if err != nil {
			return nil, err
		}
		mu.Lock()
		conns = append(conns, c)
		mu.Unlock()
		return counted{c, func(k int) { read(k, false) }}, nil
	}}
	var fired atomic.Bool
	trigger = func() {
		fired.Store(true)
		switch {
		case f.restart:
			crashed = snapshot(t, to) // what the receiver's death leaves on disk
			dead.Store(true)
			mu.Lock()
			for _, c := range conns {
				_ = c.Close()
			}
			mu.Unlock()
			dn.each(func(pc *nf1PC) {
				if !pc.sender {
					_ = pc.Close()
				}
			})
			kill()
		case f.cut:
			lossy.Cut()
			dn.each((*nf1PC).rebind)
		case f.blackout > 0 && nf1RelayFaulted(p):
			lossy.Blackout(f.blackout)
			if legs != nil {
				legs.SetLoss(1)
				time.AfterFunc(f.blackout, func() { legs.SetLoss(0) })
			}
		case f.blackout > 0:
			nf1Blackout(base, dn, f.blackout)
		}
	}
	var rout bytes.Buffer
	rcode := receiveTo(rctx, &rout, cfg, tg, mode, to, nf1Tries, 4, true, 0)
	kill()
	info := func() string {
		return fmt.Sprintf("sender %q; relay %s; replica link %d bytes; QUIC legs %d bytes; direct path %s", serr.String(), lossy.Stats(), hop.Load(), legUDP.Load(), dn.stats())
	}
	if base.Err() != nil {
		t.Fatalf("%s: not done within %v: receive exit %d %q; %s", desc, nf1PathsBound, rcode, rout.String(), info())
	}
	if (f.restart || f.cut || f.blackout > 0) && !fired.Load() {
		t.Fatalf("%s: the fault never hit: the receiver read %d bytes; %s", desc, got.Load(), info())
	}
	if f.restart {
		if rcode == 0 {
			t.Fatalf("%s: the killed receive exited 0: %q", desc, rout.String())
		}
		must(t, os.RemoveAll(to)) // the dying receiver's cleanup never ran
		must(t, os.Rename(crashed, to))
		cfg.DialRelay = func(ctx context.Context, _ string) (net.Conn, error) { return dial(ctx, "tcp", rr.Proxy) }
		rout.Reset()
		rcode = receiveTo(party(rr, func(int) {}, nil, dn.listen(false, nil, nil)), &rout, cfg, tg, mode, to, nf1Tries, 4, true, 0)
	}
	if rcode != 0 {
		t.Fatalf("%s: receive exit %d: %q; %s", desc, rcode, rout.String(), info())
	}
	if c := <-scode; c != 0 {
		t.Fatalf("%s: serve --once exit %d: %q", desc, c, serr.String())
	}
	g, err := os.ReadFile(filepath.Join(to, "big", "big.bin"))
	must(t, err)
	if sha256.Sum256(g) != want {
		t.Fatalf("%s: the received file's SHA-256 is not the sent one's (%d bytes, want %d)", desc, len(g), size)
	}
	for i, n := range names {
		if g, err := os.ReadFile(filepath.Join(to, n)); err != nil || !bytes.Equal(g, []byte{byte(seed), byte(i)}) {
			t.Fatalf("%s: %s: %x, %v: not the file sent", desc, n, g, err)
		}
	}
	es, _ := os.ReadDir(to)
	for _, e := range es {
		if e.Name() != "big" && !slices.Contains(names, e.Name()) {
			t.Fatalf("%s: %s is left in the receive's directory", desc, e.Name())
		}
	}
	if nf1Chain(p) && hop.Load() < int64(size)/4 {
		t.Fatalf("%s: the replica link carried %d bytes: the session was not forwarded relay to relay; %s", desc, hop.Load(), info())
	}
	if nf1QUIC(p) && f.loss == 0 && !f.restart && f.blackout == 0 && legUDP.Load() < int64(size) {
		t.Fatalf("%s: the receiver's legs did not ride QUIC; %s", desc, info())
	}
	if f.restart {
		return // the second receive's paths are its own
	}
	paths := receivedPaths(t, rout.String())
	direct := slices.Index(paths, agent.PathDirect)
	switch {
	case nf1Relay(p) && (direct >= 0 || dn.directBytes() > 0):
		t.Fatalf("%s: a --direct off receive went direct: paths %q; %s", desc, paths, info())
	case !nf1Relay(p) && direct < 0:
		t.Fatalf("%s: the session never went direct: paths %q; %s", desc, paths, info())
	case nf1Fall(p) && !slices.Contains(paths[direct:], agent.PathRelayed+"/"+agent.ReasonDirectLost):
		t.Fatalf("%s: the session never moved back to the relay after its direct path died: paths %q; %s", desc, paths, info())
	case p == nf1Direct && direct != 0:
		t.Fatalf("%s: a session to an address served with no account opened relayed: paths %q; %s", desc, paths, info())
	case p == nf1Upgrade && direct == 0:
		t.Fatalf("%s: the session opened direct with its direct path down: paths %q; %s", desc, paths, info())
	case p == nf1Upgrade && 2*movedAt.Load() > int64(size):
		// the direct path is up at a third: the move's setup must not wait
		// behind the bulk data queued on the agent's relay connection
		t.Fatalf("%s: the session moved direct only after %d of %d bytes, want before half; paths %q; %s", desc, movedAt.Load(), size, paths, info())
	case p == nf1Upgrade && dn.directBytes() < 1<<20:
		t.Fatalf("%s: the sender sent %d bytes on the direct path, want at least 1 MiB; paths %q; %s", desc, dn.directBytes(), paths, info())
	}
}

// receivedPaths is the paths of receive --json's last line.
func receivedPaths(t *testing.T, out string) []string {
	t.Helper()
	lines := strings.Split(strings.TrimSpace(out), "\n")
	var v struct{ Paths []string }
	if err := json.Unmarshal([]byte(lines[len(lines)-1]), &v); err != nil {
		t.Fatalf("receive --json's last line: %v: %q", err, out)
	}
	return v.Paths
}

// snapshot copies dir's tree to a new directory beside it.
func snapshot(t *testing.T, dir string) string {
	to := dir + ".crashed"
	err := filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		dst := filepath.Join(to, rel)
		if d.IsDir() {
			return os.MkdirAll(dst, 0o755)
		}
		b, err := os.ReadFile(p) // #nosec G304 -- the test's own directory
		if err != nil {
			return err
		}
		return os.WriteFile(dst, b, 0o644)
	})
	must(t, err)
	return to
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
