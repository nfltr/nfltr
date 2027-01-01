// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"fmt"
	"io"
	"math/rand/v2" // nosemgrep: math-random-used -- a seeded fault schedule a test replays, not a secret
	"net"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relay/client/agent/agenttest"
	"github.com/nfltr/nfltr/relay/client/nfnet"
	"github.com/nfltr/nfltr/relay/proto/wire/dataplane"
	"github.com/nfltr/nfltr/relaycore/relaycoretest"
	"github.com/nfltr/nfltr/relaycore/relaycoretest/anonrelaytest"
	"github.com/nfltr/nfltr/relaycore/relaycoretest/memnettest"
	qsim "github.com/nfltr/quic-go/testutils/simnet"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// TestPipePaths: a whole pipe (listen and dial, run's exit status) in a
// synctest bubble: the relay is relaycoretest's relay core on a memnettest
// network, each end's carrier to it a TCP-like middlebox
// (anonrelaytest.Lossy: 20 ms one way, lost segments retransmitted), the
// direct path quic-go's simnet (20 ms one way) on the ends' own sockets
// (agenttest.WithDirectNet). Each end's stdin is paced seeded bytes,
// the listener's the shorter, so its direction ends (half close) while
// the dialler's goes on. Rows (paths):
//   - direct: the listener serves with no account: direct only.
//   - relay: an account's listener, a dial with direct paths off.
//   - fallback: the session opens relayed and moves direct at once; at a
//     third of the dialler's bytes (or once it is direct, if later: a
//     punch lost to loss is retried 20 s on) the direct path goes down for
//     good and the session moves back to the relay; the fault waits for it.
//   - upgrade: the direct path is down until a third: the session stays
//     relayed until a punch after that gets through, then moves direct.
//
// Columns (faults), at two thirds, on the path the session is on then
// (loss throughout, on both paths): none; loss 1, 5, 10, 20 %; a blackout of
// 1.5 s (short) and of a minute (long: past every liveness, a relayed
// session's 15 s included, and a re-attach's 30 s); a cut (the carriers
// reset, or the direct path down for good); the serving end killed (its
// carriers reset, its socket gone, then the process stopped), after which
// a new listener serves a new dial. Nothing carries a pipe on: there are
// no chained relays (an nf1 session runs through the one relay its
// address names).
//
// Every run: an end exits 0 only with every byte of both directions
// delivered exactly, both stdouts closed and its peer holding all it
// sent when it exits; a fault that ends the only path the session has
// then is a non-zero exit at the dialler, every other fault is ridden
// out (both exit 0, the dialler's stdout ended before its stdin); the
// session took the row's paths; both ends exit within pathsBound; and
// no goroutine is left; with 20 seeds or more, a cell the session should
// ride out has 90 % of its seeds ride it out (the direct row's loss cells
// may lose their one path). PIPE_PATHS_SEED and PIPE_PATHS_SEEDS (per
// cell; default 2, make test-paths 50) pick the seeds; a failure prints
// its replay command.
func TestPipePaths(t *testing.T) {
	t.Parallel()
	first := envUint("PIPE_PATHS_SEED", 1)
	n := envUint("PIPE_PATHS_SEEDS", 2)
	for _, p := range pathRows {
		t.Run(p.name, func(t *testing.T) {
			for _, f := range pathFaults {
				t.Run(f.name, func(t *testing.T) {
					t.Parallel()
					var rode uint64
					for seed := first; seed < first+n; seed++ {
						ok := t.Run(strconv.FormatUint(seed, 10), func(t *testing.T) {
							synctest.Test(t, func(t *testing.T) {
								if pathRun(t, seed, p, f) {
									rode++
								}
							})
						})
						if !ok {
							t.Fatalf("seed %d failed; replay: cd pipe/cmd/nfltr-pipe && PIPE_PATHS_SEED=%d PIPE_PATHS_SEEDS=1 go test -count=1 -run '^TestPipePaths$/^%s$/^%s$' .", seed, seed, p.name, f.name)
						}
					}
					// a direct-only session may lose its one path to loss
					// (each such seed checked as a fatal fault's); most ride
					// it out
					if n >= 20 && 10*rode < 9*n && !pathFatal(p, f) {
						t.Fatalf("%d of %d seeds rode the fault out: want 90 %%", rode, n)
					}
				})
			}
		})
	}
}

// TestPipeFallbackAfterHalfClose: on TestPipePaths' network, the
// listener's direction ends (its END sent, not yet taken) as the direct
// path goes down for good, and the dialler re-attaches on the relay, here
// 300 ms away: the move takes the direct connection's liveness (4.5 s)
// and the re-attach's round trips, and the session rides it out like any
// other fallback, both ends exiting 0 with every byte.
func TestPipeFallbackAfterHalfClose(t *testing.T) {
	t.Parallel()
	p := pathRow{name: "fallback", account: true, direct: true, lost: true, relayDelay: 300 * time.Millisecond, atEnd: true}
	for seed := uint64(1); seed <= 3; seed++ {
		t.Run(strconv.FormatUint(seed, 10), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) { pathRun(t, seed, p, pathFault{name: "none"}) })
		})
	}
}

// TestPipeLastAckLost: on TestPipePaths' network, all that one end sends on
// the direct path is lost for a while from the end of the other's stdin, the
// longer: its acknowledgement of the other's end is lost while it, which
// holds every byte, closes and exits. It stays until the other has that
// acknowledgement, and both exit 0. The listener's comes again on the same
// path; the dialler's loss outlasts the path, and the relay brings it.
func TestPipeLastAckLost(t *testing.T) {
	t.Parallel()
	for _, p := range []pathRow{
		{name: "upgrade", account: true, direct: true, mute: "listen", muteFor: 2 * time.Second},
		{name: "direct", direct: true, mute: "listen", muteFor: 2 * time.Second},
		{name: "upgrade", account: true, direct: true, mute: "dial", muteFor: 2500 * time.Millisecond},
	} {
		t.Run(p.name+"/"+p.mute, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) { pathRun(t, 1, p, pathFault{name: "none"}) })
		})
	}
}

// TestPipeDialRightAfterListen: a dial the moment the listener printed
// its address opens the session, however late the relay took the
// listener's data stream (its ConnectTCP held 3 s, as a lost segment
// under loss holds it): the address is dialable once printed.
func TestPipeDialRightAfterListen(t *testing.T) {
	t.Parallel()
	for _, p := range []pathRow{{name: "relay", account: true, holdTCP: 3 * time.Second}, {name: "direct", direct: true, holdTCP: 3 * time.Second}} {
		t.Run(p.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) { pathRun(t, 1, p, pathFault{name: "none"}) })
		})
	}
}

func envUint(k string, def uint64) uint64 {
	if v, err := strconv.ParseUint(os.Getenv(k), 10, 64); err == nil {
		return v
	}
	return def
}

type pathRow struct {
	name    string
	account bool // the listener serves with the relay's key (else with no account: direct only)
	direct  bool // the dial takes direct paths
	lost    bool // the direct path goes down for good at a third
	// mute is the end ("listen", "dial") whose packets on the direct path are
	// lost for muteFor from the other's stdin end (TestPipeLastAckLost)
	mute    string
	muteFor time.Duration
	late    bool // the direct path is down until a third
	// relayDelay is the carriers' one-way delay (0: 20 ms); atEnd: the
	// direct path goes down for good as the listener's stdin ends (its END
	// not yet acknowledged), not at a third
	relayDelay time.Duration
	atEnd      bool
	// holdTCP: the listener's ConnectTCP streams reach the relay this
	// late (their HEADERS held, and the connection's writes behind them)
	holdTCP time.Duration
}

var pathRows = []pathRow{
	{name: "direct", direct: true},
	{name: "relay", account: true},
	{name: "fallback", account: true, direct: true, lost: true},
	{name: "upgrade", account: true, direct: true, late: true},
}

type pathFault struct {
	name     string
	loss     float64
	blackout time.Duration
	cut      bool
	kill     bool
}

var pathFaults = []pathFault{
	{name: "none"},
	{name: "loss-1", loss: 0.01}, {name: "loss-5", loss: 0.05}, {name: "loss-10", loss: 0.10}, {name: "loss-20", loss: 0.20},
	{name: "blackout-short", blackout: 1500 * time.Millisecond},
	{name: "blackout-long", blackout: time.Minute},
	{name: "cut", cut: true},
	{name: "kill", kill: true},
}

// pathsBound bounds a run (bubble time): the paced streams take about
// a minute (two for upgrade, whose first punch backs off 20 s), a fault
// adds its blackout, a liveness and a redial.
const pathsBound = 6 * time.Minute

// pathNet is a run's network: the relay, each end's carriers to it, the
// direct path's router.
type pathNet struct {
	n       *memnettest.Net
	r       *relaycoretest.Relay
	udp     *pathRouter
	carrier [2]*anonrelaytest.Lossy // the listener's, the dialler's
	socks   atomic.Uint32
}

func newPathNet(t *testing.T, seed uint64, loss float64, relayDelay time.Duration) *pathNet {
	n := memnettest.NewNet(seed)
	pn := &pathNet{n: n, udp: newPathRouter(seed, loss, 20*time.Millisecond)}
	n.Router = pn.udp
	pn.r = relaycoretest.NewSim(t, n, relayHost)
	for i := range pn.carrier {
		pn.carrier[i] = anonrelaytest.NewLossy(seed+uint64(i)<<32, loss, cmp.Or(relayDelay, 20*time.Millisecond))
		t.Cleanup(pn.carrier[i].Stop)
	}
	return pn
}

// end is the context an end runs with: its carriers through c (refused
// once killed), its direct paths on sockets of its own (added to socks).
func (pn *pathNet) end(ctx context.Context, c *anonrelaytest.Lossy, killed *atomic.Bool, socks *sockSet) context.Context {
	return pn.endHold(ctx, c, killed, socks, 0)
}

// endHold is end whose ConnectTCP streams reach the relay hold late.
func (pn *pathNet) endHold(ctx context.Context, c *anonrelaytest.Lossy, killed *atomic.Bool, socks *sockSet, hold time.Duration) context.Context {
	carry := pn.carry(c, killed)
	ctx = agenttest.WithDialRelay(ctx, func(ctx context.Context, network, addr string) (net.Conn, error) {
		nc, err := carry(ctx, network, addr)
		if err != nil || hold == 0 {
			return nc, err
		}
		return holdConnectTCP(nc, hold), nil
	})
	return agenttest.WithDirectNet(ctx, func() net.PacketConn {
		k := pn.socks.Add(1)
		// 4-byte IPs: simnet's routers key a socket by its IP's bytes, and
		// a candidate's are 4
		a := &net.UDPAddr{IP: net.IPv4(10, 8, byte(k>>8), byte(k)).To4(), Port: 4000}
		socks.add(a)
		return pn.n.ListenUDPAt(a)
	})
}

// holdConnectTCP is nc whose writes reach the far end as written, but for
// the HTTP/2 HEADERS of a ConnectTCP stream: those, and the writes behind
// them, wait hold first. A connection that is not HTTP/2 (the agent
// link's, its control connection's: dataplane.AgentLinkMagic first) has
// its first write held so, then passes as written.
func holdConnectTCP(nc net.Conn, hold time.Duration) net.Conn {
	pr, pw := io.Pipe()
	go func() {
		defer nc.Close()
		var buf [len(http2.ClientPreface)]byte
		if _, err := io.ReadFull(pr, buf[:len(dataplane.AgentLinkMagic)]); err != nil {
			return
		}
		if string(buf[:len(dataplane.AgentLinkMagic)]) == dataplane.AgentLinkMagic {
			wait, stop := context.WithTimeout(context.Background(), hold)
			<-wait.Done()
			stop()
			if _, err := nc.Write(buf[:len(dataplane.AgentLinkMagic)]); err == nil {
				_, _ = io.Copy(nc, pr)
			}
			return
		}
		if _, err := io.ReadFull(pr, buf[len(dataplane.AgentLinkMagic):]); err != nil {
			return
		}
		if _, err := nc.Write(buf[:]); err != nil {
			return
		}
		fr := http2.NewFramer(nil, pr)
		dec := hpack.NewDecoder(4096, nil)
		for {
			fh, err := fr.ReadFrameHeader()
			if err != nil {
				return
			}
			raw := make([]byte, 9+fh.Length)
			if _, err := io.ReadFull(pr, raw[9:]); err != nil {
				return
			}
			hdr := raw[9:]
			copy(raw, []byte{byte(fh.Length >> 16), byte(fh.Length >> 8), byte(fh.Length), byte(fh.Type), byte(fh.Flags),
				byte(fh.StreamID >> 24), byte(fh.StreamID >> 16), byte(fh.StreamID >> 8), byte(fh.StreamID)})
			if fh.Type == http2.FrameHeaders {
				if fh.Flags.Has(http2.FlagHeadersPadded) {
					hdr = hdr[1 : len(hdr)-int(hdr[0])]
				}
				if fh.Flags.Has(http2.FlagHeadersPriority) {
					hdr = hdr[5:]
				}
				fields, err := dec.DecodeFull(hdr)
				if err != nil {
					return
				}
				for _, f := range fields {
					if f.Name == ":path" && strings.HasSuffix(f.Value, "/ConnectTCP") {
						wait, stop := context.WithTimeout(context.Background(), hold)
						<-wait.Done()
						stop()
					}
				}
			}
			if _, err := nc.Write(raw); err != nil {
				return
			}
		}
	}()
	return heldConn{nc, pw}
}

// heldConn is a net.Conn whose writes go through a holdConnectTCP pipe.
type heldConn struct {
	net.Conn
	w *io.PipeWriter
}

func (c heldConn) Write(p []byte) (int, error) { return c.w.Write(p) }
func (c heldConn) Close() error                { _ = c.w.Close(); return c.Conn.Close() }

// carry dials the relay through c, refused once killed.
func (pn *pathNet) carry(c *anonrelaytest.Lossy, killed *atomic.Bool) func(ctx context.Context, network, addr string) (net.Conn, error) {
	dial := c.HTTPClient(pn.n).Transport.(*http.Transport).DialContext
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		if killed.Load() {
			return nil, &net.OpError{Op: "dial", Net: "sim", Err: os.ErrDeadlineExceeded}
		}
		return dial(ctx, network, addr)
	}
}

// dialCfg is a dialler's configuration: its relay connections through c.
func (pn *pathNet) dialCfg(c *anonrelaytest.Lossy, killed *atomic.Bool) nfnet.Config {
	carry := pn.carry(c, killed)
	return nfnet.Config{Relay: relayHost, Plaintext: true, DialRelay: func(ctx context.Context, _ string) (net.Conn, error) {
		return carry(ctx, "tcp", pn.r.Proxy)
	}}
}

// sockSet is the sockets an end opened.
type sockSet struct {
	mu sync.Mutex
	as []net.Addr
}

func (s *sockSet) add(a net.Addr) {
	s.mu.Lock()
	s.as = append(s.as, a)
	s.mu.Unlock()
}

func (s *sockSet) all() []net.Addr {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]net.Addr(nil), s.as...)
}

// pathRouter is the direct path's network: loss of the datagrams lost
// (seeded), the rest delivered delay later; nothing while down, nothing
// to or from a dead socket.
type pathRouter struct {
	mu    sync.Mutex
	rng   *rand.Rand
	loss  float64
	delay time.Duration
	down  bool
	dead  map[string]bool
	muted map[string]bool // what these sockets send is lost
	nodes map[string]qsim.PacketReceiver
}

func newPathRouter(seed uint64, loss float64, delay time.Duration) *pathRouter {
	return &pathRouter{rng: rand.New(rand.NewPCG(seed, 0x50)), loss: loss, delay: delay, dead: map[string]bool{}, muted: map[string]bool{}, nodes: map[string]qsim.PacketReceiver{}} // #nosec G404 -- a seeded test schedule
}

func (r *pathRouter) AddNode(a net.Addr, rcv qsim.PacketReceiver) {
	r.mu.Lock()
	r.nodes[a.String()] = rcv
	r.mu.Unlock()
}

func (r *pathRouter) SendPacket(p qsim.Packet) error {
	r.mu.Lock()
	lost := r.down || r.muted[p.From.String()] || r.dead[p.From.String()] || r.dead[p.To.String()] || r.loss > 0 && r.rng.Float64() < r.loss
	rcv := r.nodes[p.To.String()]
	r.mu.Unlock()
	if !lost && rcv != nil {
		time.AfterFunc(r.delay, func() { rcv.RecvPacket(p) })
	}
	return nil
}

func (r *pathRouter) setDown(d bool) {
	r.mu.Lock()
	r.down = d
	r.mu.Unlock()
}

// blackout drops everything for d from now.
func (r *pathRouter) blackout(d time.Duration) {
	r.setDown(true)
	time.AfterFunc(d, func() { r.setDown(false) })
}

// mute drops what the sockets as send, for d from now.
func (r *pathRouter) mute(as []net.Addr, d time.Duration) {
	set := func(on bool) {
		r.mu.Lock()
		defer r.mu.Unlock()
		for _, a := range as {
			r.muted[a.String()] = on
		}
	}
	set(true)
	time.AfterFunc(d, func() { set(false) })
}

func (r *pathRouter) kill(as []net.Addr) {
	r.mu.Lock()
	for _, a := range as {
		r.dead[a.String()] = true
	}
	r.mu.Unlock()
}

// pacedReader is an end's stdin: b, chunk bytes every gap (bubble time).
type pacedReader struct {
	b     []byte
	chunk int
	gap   time.Duration
	next  time.Time
	ended atomic.Int64 // when it read its end (UnixNano)
	onEnd func()       // nil: none; run at its end, before the EOF returns
}

func (p *pacedReader) Read(b []byte) (int, error) {
	if len(p.b) == 0 {
		if p.ended.CompareAndSwap(0, time.Now().UnixNano()) && p.onEnd != nil {
			p.onEnd()
		}
		return 0, io.EOF
	}
	if d := time.Until(p.next); d > 0 {
		ctx, cancel := context.WithTimeout(context.Background(), d)
		<-ctx.Done()
		cancel()
	}
	p.next = time.Now().Add(p.gap)
	k := copy(b, p.b[:min(len(p.b), p.chunk)])
	p.b = p.b[k:]
	return k, nil
}

// pathOut is an end's stdout: what came, whether it was closed, and a
// hook on the count so far.
type pathOut struct {
	mu       sync.Mutex
	b        bytes.Buffer
	closed   bool
	closedAt time.Time
	on       func(n int)
}

func (o *pathOut) Write(p []byte) (int, error) {
	o.mu.Lock()
	o.b.Write(p)
	n, on := o.b.Len(), o.on
	o.mu.Unlock()
	if on != nil {
		on(n)
	}
	return len(p), nil
}

func (o *pathOut) Close() error {
	o.mu.Lock()
	o.closed, o.closedAt = true, time.Now()
	o.mu.Unlock()
	return nil
}

func (o *pathOut) len() int {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.b.Len()
}

func (o *pathOut) got() ([]byte, bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	return bytes.Clone(o.b.Bytes()), o.closed
}

// pathEnd is one end's run: its stdin, stdout, exit status and stderr.
type pathEnd struct {
	name    string
	in      []byte
	stdin   *pacedReader
	out     *pathOut
	code    chan int
	peer    atomic.Pointer[pathEnd]
	peerGot atomic.Int64 // what its peer's stdout held when it exited
	mu      sync.Mutex
	stderr  bytes.Buffer
}

// pathRec is the paths a dialler's session took, in order (its open
// and path events').
type pathRec struct {
	mu    sync.Mutex
	paths []string
}

func (r *pathRec) event(ev nfnet.Event) {
	if ev.Kind != "path" && ev.Kind != "open" {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if n := len(r.paths); n == 0 || r.paths[n-1] != ev.Path {
		r.paths = append(r.paths, ev.Path)
	}
}

func (r *pathRec) list() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.paths...)
}

func (e *pathEnd) Write(p []byte) (int, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.stderr.Write(p)
}

func (e *pathEnd) log() string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return strings.TrimSpace(e.stderr.String())
}

// startPathEnd runs an end over stdin in (paced), its stdout and stderr
// kept; on (may be nil) sees its stdout's count, onEnd (may be nil) runs
// at its stdin's end.
func startPathEnd(ctx context.Context, name string, in []byte, chunk int, gap time.Duration, on func(int), onEnd func(), run func(context.Context, stdio) int) *pathEnd {
	e := &pathEnd{name: name, in: in, stdin: &pacedReader{b: in, chunk: chunk, gap: gap, onEnd: onEnd}, out: &pathOut{on: on}, code: make(chan int, 1)}
	e.peerGot.Store(-1)
	go func() {
		c := run(ctx, stdio{in: e.stdin, out: e.out, log: e})
		if p := e.peer.Load(); p != nil {
			e.peerGot.Store(int64(p.out.len()))
		}
		e.code <- c
	}()
	return e
}

// pathAddr waits for the listener's address on its stderr.
func pathAddr(t *testing.T, l *pathEnd) string {
	for {
		sc := bufio.NewScanner(strings.NewReader(l.log()))
		for sc.Scan() {
			if s := sc.Text(); strings.HasPrefix(s, "nf1") {
				return s
			}
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
		select {
		case c := <-l.code:
			cancel()
			t.Fatalf("listen exited %d before its address: %s", c, l.log())
		case <-ctx.Done():
		}
		cancel()
	}
}

// seeded is n bytes of rng.
func seeded(rng *rand.Rand, n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(rng.Uint32())
	}
	return b
}

// pathRun is one seed's run of row p, fault f.
func pathRun(t *testing.T, seed uint64, p pathRow, f pathFault) (rodeOut bool) {
	rng := rand.New(rand.NewPCG(seed, 0x70)) // #nosec G404 -- a seeded test schedule
	ctx, cancel := context.WithTimeout(t.Context(), pathsBound)
	// Last (the relay and the carriers stop before it): an end that reset
	// its session lingers, answering its peer's streams with the reset,
	// for the detach bound (30 s), and the bubble's clock moves only while
	// this goroutine waits, so wait that out; a goroutine left after it is
	// a leak (the bubble fails).
	t.Cleanup(func() {
		cancel()
		linger, stop := context.WithTimeout(context.Background(), 2*time.Minute)
		defer stop()
		<-linger.Done()
	})
	pn := newPathNet(t, seed, f.loss, p.relayDelay)
	span := time.Minute
	if p.late {
		span = 2 * time.Minute // the first punch's backoff (20 s) and the move inside the middle third
		pn.udp.setDown(true)
	}
	// the dialler's stdin is the longer: the fault lands while both
	// directions flow or only its own does (the other half closed)
	up, down := seeded(rng, 384<<10+rng.IntN(256<<10)), seeded(rng, 64<<10+rng.IntN(320<<10))
	if p.mute == "dial" {
		up, down = down, up
	}
	const chunk = 4 << 10
	gap := span / time.Duration(max(len(up), len(down))/chunk+1)

	var lkilled, dkilled atomic.Bool
	var lsocks, dsocks sockSet
	lctx, lstop := context.WithCancel(ctx)
	defer lstop()
	rec := &pathRec{} // the dialler's paths
	var third, twoThirds sync.Once
	var thirdDone atomic.Bool
	progress := func(n int) { // the listener's stdout: the dialler's bytes so far
		// fallback loses its direct path only once the session took it (a
		// punch lost to loss is retried 20 s later, maybe past a third)
		if 3*n > len(up) && (!p.lost || p.atEnd || slices.Contains(rec.list(), "direct")) {
			third.Do(func() {
				switch {
				case p.lost && !p.atEnd:
					pn.udp.setDown(true)
				case p.late:
					pn.udp.setDown(false)
				}
				thirdDone.Store(true)
			})
		}
		if 3*n > 2*len(up) && thirdDone.Load() {
			twoThirds.Do(func() { pathFaultNow(pn, p, f, &lkilled, &lsocks, lstop) })
		}
	}
	var lend func()
	if p.atEnd {
		lend = func() { pn.udp.setDown(true) }
	}
	var dend func()
	switch p.mute {
	case "listen":
		dend = func() { pn.udp.mute(lsocks.all(), p.muteFor) }
	case "dial":
		lend = func() { pn.udp.mute(dsocks.all(), p.muteFor) }
	}
	lcfg := nfnet.Config{Relay: relayHost, AgentRelay: pn.r.GRPC, Plaintext: true}
	if p.account {
		lcfg.Token = pn.r.Key
	}
	l := startPathEnd(pn.endHold(lctx, pn.carrier[0], &lkilled, &lsocks, p.holdTCP), "listen", down, chunk, gap, progress, lend, func(ctx context.Context, sio stdio) int {
		return listen(ctx, lcfg, nfnet.DirectOn, !p.account, sio)
	})
	tg, err := nfnet.ParseTarget(pathAddr(t, l))
	if err != nil {
		t.Fatal(err)
	}
	dmode := nfnet.DirectOff
	if p.direct {
		dmode = nfnet.DirectOn
	}
	dcfg := pn.dialCfg(pn.carrier[1], &dkilled)
	dcfg.Events = rec.event
	if os.Getenv("PIPE_PATHS_LOG") != "" {
		dcfg.Events = func(ev nfnet.Event) {
			t.Logf("dial event %s %s %s %s", time.Now().Format("15:04:05.000"), ev.Kind, ev.Path, ev.Reason)
			rec.event(ev)
		}
	}
	d := startPathEnd(pn.end(ctx, pn.carrier[1], &dkilled, &dsocks), "dial", up, chunk, gap, nil, dend, func(ctx context.Context, sio stdio) int {
		return dial(ctx, dcfg, tg, dmode, sio)
	})
	d.peer.Store(l)
	l.peer.Store(d)

	desc := fmt.Sprintf("seed %d (%s/%s, up %d down %d bytes)", seed, p.name, f.name, len(up), len(down))
	codes := map[string]int{}
	select {
	case codes["dial"] = <-d.code:
	case <-ctx.Done():
		t.Fatalf("%s: dial has not exited within %v; dial: %s; listen: %s", desc, pathsBound, d.log(), l.log())
	}
	// A dial that failed before its session opened leaves the listener
	// listening (an address waits for its one session): stopped, it says
	// so. A listener that held the session ends with it, on its own.
	held, stop := context.WithTimeout(ctx, 2*time.Minute)
	defer stop()
	select {
	case codes["listen"] = <-l.code:
	case <-held.Done():
		lstop()
		if codes["listen"] = <-l.code; !strings.Contains(l.log(), "stopped before a session opened") {
			t.Fatalf("%s: listen held a session the dialler left (exit %d) for 2 min: dial: %s; listen: %s", desc, codes["dial"], d.log(), l.log())
		}
	}
	if os.Getenv("PIPE_PATHS_LOG") != "" {
		t.Logf("%s: exits %v at %v; dial: %s; listen: %s", desc, codes, time.Now().Format(time.TimeOnly), d.log(), l.log())
	}
	pathCheck(t, desc, p, f, d, l, codes, rec.list())
	if f.kill { // the serving end restarted: a new listener serves a new dial
		pathRestart(t, ctx, pn, seed)
	}
	return codes["dial"] == 0
}

// pathFaultNow strikes f on the path p's session is on now.
func pathFaultNow(pn *pathNet, p pathRow, f pathFault, lkilled *atomic.Bool, lsocks *sockSet, lstop context.CancelFunc) {
	onDirect := p.direct && !p.lost // fallback is on the relay by now
	switch {
	case f.blackout > 0 && onDirect:
		pn.udp.blackout(f.blackout)
	case f.blackout > 0:
		for _, c := range pn.carrier {
			c.Blackout(f.blackout)
		}
	case f.cut && onDirect:
		pn.udp.setDown(true)
	case f.cut:
		for _, c := range pn.carrier {
			c.Cut()
		}
	case f.kill:
		// a killed process: its connections reset, its socket gone, and
		// nothing more from it (its stop's reset reaches nobody)
		lkilled.Store(true)
		pn.udp.kill(lsocks.all())
		pn.carrier[0].Cut()
		lstop()
	}
}

// pathFatal: f ends the only path p's session has at the fault.
func pathFatal(p pathRow, f pathFault) bool {
	switch {
	case f.kill:
		return true
	case f.cut:
		return !p.account || !p.direct // direct only, or relayed only
	case f.blackout > 45*time.Second:
		// past every liveness (a relayed session's link: 15 s): fatal
		// unless the session has its other path then (upgrade: the relay)
		return !p.late
	}
	return false
}

// pathCheck asserts a run's outcome; paths (nil: not checked) are the
// dialler's.
func pathCheck(t *testing.T, desc string, p pathRow, f pathFault, d, l *pathEnd, codes map[string]int, paths []string) {
	t.Helper()
	dgot, dclosed := d.out.got()
	lgot, lclosed := l.out.got()
	whole := bytes.Equal(lgot, d.in) && bytes.Equal(dgot, l.in)
	report := func(why string) {
		t.Fatalf("%s: %s: exits dial %d listen %d; listener got %d/%d bytes (stdout closed %v), dialler %d/%d (closed %v); dialler's paths %q; dial: %s; listen: %s",
			desc, why, codes["dial"], codes["listen"], len(lgot), len(d.in), lclosed, len(dgot), len(l.in), dclosed, paths, d.log(), l.log())
	}
	for _, e := range []*pathEnd{d, l} {
		if codes[e.name] != 0 {
			continue
		}
		if !whole || !dclosed || !lclosed {
			report(e.name + " exited 0 without every byte delivered exactly and both stdouts closed")
		}
		if got := e.peerGot.Load(); got != int64(len(e.in)) {
			report(fmt.Sprintf("%s exited 0 when its peer had taken %d of its %d bytes", e.name, got, len(e.in)))
		}
	}
	fatal := pathFatal(p, f)
	if f.loss > 0 && !p.account && codes["dial"] != 0 {
		fatal = true // a direct-only session's one path, lost to loss (counted against the cell's floor)
	}
	switch {
	case fatal && codes["dial"] == 0:
		report("the dialler exited 0 though the session's only path ended")
	case !fatal && (codes["dial"] != 0 || codes["listen"] != 0):
		report("a fault the session should ride out ended it")
	case !fatal && p.mute != "dial" && !d.out.closedAt.Before(time.Unix(0, d.stdin.ended.Load())):
		// the listener's stdin is the shorter: its end reached the
		// dialler's stdout while the dialler's stdin still went (half close)
		report("the dialler's stdout did not end before its own stdin")
	}
	if paths == nil || fatal {
		return
	}
	want := map[string][]string{"direct": {"direct"}, "relay": {"relayed"}, "fallback": {"relayed", "direct", "relayed"}, "upgrade": {"relayed", "direct"}}[p.name]
	if len(paths) < len(want) || !slices.Equal(paths[:len(want)], want) {
		report(fmt.Sprintf("the session's paths do not start %q", want))
	}
}

// pathRestart: after the kill, a new listener on the same network serves
// a new dial, byte-exact both ways.
func pathRestart(t *testing.T, ctx context.Context, pn *pathNet, seed uint64) {
	rng := rand.New(rand.NewPCG(seed, 0x72))             // #nosec G404 -- a seeded test schedule
	up, down := seeded(rng, 64<<10), seeded(rng, 32<<10) // the listener's the shorter: half close
	var killed atomic.Bool
	var socks sockSet
	lcfg := nfnet.Config{Relay: relayHost, AgentRelay: pn.r.GRPC, Plaintext: true, Token: pn.r.Key}
	l := startPathEnd(pn.end(ctx, pn.carrier[0], &killed, &socks), "listen", down, 4<<10, 10*time.Millisecond, nil, nil, func(ctx context.Context, sio stdio) int {
		return listen(ctx, lcfg, nfnet.DirectOn, false, sio)
	})
	tg, err := nfnet.ParseTarget(pathAddr(t, l))
	if err != nil {
		t.Fatal(err)
	}
	d := startPathEnd(pn.end(ctx, pn.carrier[1], &killed, &socks), "dial", up, 4<<10, 10*time.Millisecond, nil, nil, func(ctx context.Context, sio stdio) int {
		return dial(ctx, pn.dialCfg(pn.carrier[1], &killed), tg, nfnet.DirectOn, sio)
	})
	d.peer.Store(l)
	l.peer.Store(d)
	codes := map[string]int{"dial": <-d.code, "listen": <-l.code}
	pathCheck(t, fmt.Sprintf("seed %d restart", seed), pathRow{name: "restart", account: true}, pathFault{}, d, l, codes, nil)
}
