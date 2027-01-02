// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package relayleg tests the leg to the relay end to end: nfnet's two
// halves through a relay core, in a package of its own because every test
// here needs the process's nf1 settings on (relaycoretest's own tests
// turn them on and off) and relay/client links no relay code.
package relayleg

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"hash"
	"io"
	"math/rand/v2" // nosemgrep: math-random-used -- a seeded test payload, not a secret
	"net"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/internal/platform/stalltest"
	"github.com/nfltr/nfltr/relay/client/agent/agenttest"
	"github.com/nfltr/nfltr/relay/client/nf1"
	"github.com/nfltr/nfltr/relay/client/nfnet"
	"github.com/nfltr/nfltr/relaycore/relaycoretest"
	"github.com/nfltr/nfltr/relaycore/relaycoretest/anonrelaytest"
	"github.com/nfltr/nfltr/relaycore/relaycoretest/memnettest"
	qsimnet "github.com/nfltr/quic-go/testutils/simnet"
	"github.com/spf13/viper"
)

// The leg to the relay, end to end in a bubble: one nfnet.Listen and one
// nfnet Dialer of its nf1 address through a relay core whose public port
// serves QUIC beside its (plaintext) TCP side, the session relayed (no
// direct path forms: legRouter). Each party's leg is a path of
// legRTT round trip: its datagrams through a LossRouter, its TCP
// connections through a Lossy capped at what TCP reaches on that path.

const (
	legRelayHost = "10.1.0.1" // an address no ListenUDP socket of the Net takes
	legRTT       = 150 * time.Millisecond
	// legTCPHandshake is what a TLS-over-TCP connection takes before its
	// first byte and the in-memory network's does not: two round trips
	// (TCP's, TLS 1.3's).
	legTCPHandshake = 2 * legRTT
	// legLinger outlasts pathswitch's Detach (30 s): a framed session's
	// end lingers that long, and the bubble's clock stops when the test
	// returns.
	legLinger = 31 * time.Second
)

var legSettings sync.Once

// legRouter carries the datagrams to and from the relay through its
// LossRouter and drops every other one (peer to peer: no direct path),
// and all of them once blocked.
type legRouter struct {
	*anonrelaytest.LossRouter
	relay   string
	blocked atomic.Bool
}

func (r *legRouter) SendPacket(p qsimnet.Packet) error {
	if r.blocked.Load() || p.To.String() != r.relay && p.From.String() != r.relay {
		return nil
	}
	return r.LossRouter.SendPacket(p)
}

// legBytes counts one party's bytes on its legs to the relay: its TCP
// connections' and its sockets' datagrams', each way; conns: the TCP
// connections it made.
type legBytes struct{ tcpIn, tcpOut, udpIn, udpOut, conns atomic.Int64 }

func (b *legBytes) String() string {
	return fmt.Sprintf("tcp in %d out %d, udp in %d out %d", b.tcpIn.Load(), b.tcpOut.Load(), b.udpIn.Load(), b.udpOut.Load())
}

type legConn struct {
	net.Conn
	b *legBytes
}

func (c legConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.b.tcpIn.Add(int64(n))
	return n, err
}

func (c legConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	c.b.tcpOut.Add(int64(n))
	return n, err
}

// legSocket is a plain net.PacketConn (quic-go writes past WriteTo on
// anything more).
type legSocket struct {
	net.PacketConn
	b *legBytes
}

func (s legSocket) ReadFrom(p []byte) (int, net.Addr, error) {
	n, a, err := s.PacketConn.ReadFrom(p)
	s.b.udpIn.Add(int64(n))
	return n, a, err
}

func (s legSocket) WriteTo(p []byte, a net.Addr) (int, error) {
	s.b.udpOut.Add(int64(len(p)))
	return s.PacketConn.WriteTo(p, a)
}

// legWait waits d on the bubble's clock.
func legWait(d time.Duration) {
	ctx, cancel := context.WithTimeout(context.Background(), d)
	defer cancel()
	<-ctx.Done()
}

// legLab is the relay, the two parties' networks and their byte counts.
type legLab struct {
	router   *legRouter
	relay    *relaycoretest.Relay
	lis, dia legBytes // the listener's (it sends) and the dialer's (it receives)
	sockets  atomic.Uint32
	lctx     context.Context
	dctx     context.Context
	dial     func(ctx context.Context, b *legBytes) (net.Conn, error)
}

// newLegLab starts the relay and the paths: loss of the datagrams lost,
// each TCP connection capped at tcpRate bytes a second each way (0: no
// cap). quic: the parties know the relay's QUIC port
// (agenttest.WithRelayQUIC); without it they are the plaintext sims'
// parties, TCP only.
func newLegLab(t *testing.T, seed uint64, loss float64, tcpRate int64, quic bool) *legLab {
	t.Helper()
	legSettings.Do(func() { // never undone: every lab sets the same
		viper.Set("nf1.enabled", true)
		viper.Set("nf1.hosts", []string{"relay.test"})
	})
	lab := &legLab{router: &legRouter{LossRouter: anonrelaytest.NewLossRouter(seed, loss, legRTT/2), relay: legRelayHost + ":443"}}
	nw := memnettest.NewNet(seed)
	nw.RelayQUIC = true
	nw.Router = lab.router
	lab.relay = relaycoretest.NewSim(t, nw, legRelayHost)
	if lab.relay.QUIC != lab.router.relay {
		t.Fatalf("the relay's QUIC port is %q, want %s", lab.relay.QUIC, lab.router.relay)
	}
	tcp := anonrelaytest.NewLossy(seed, 0, legRTT/2)
	tcp.SetRate(tcpRate)
	t.Cleanup(tcp.Stop)
	via := tcp.HTTPClient(nw).Transport.(*http.Transport).DialContext
	lab.dial = func(ctx context.Context, b *legBytes) (net.Conn, error) {
		w, cancel := context.WithTimeout(ctx, legTCPHandshake)
		defer cancel()
		<-w.Done()
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		c, err := via(ctx, "tcp", lab.relay.Proxy)
		if err != nil {
			return nil, err
		}
		b.conns.Add(1)
		return legConn{c, b}, nil
	}
	party := func(ctx context.Context, b *legBytes) context.Context {
		// Sockets that hold what arrives until it is read: one of
		// nw.ListenUDP drops past 32 datagrams waiting, which is loss by
		// the test machine's scheduling, not the router's.
		ctx = agenttest.WithDirectNet(ctx, func() net.PacketConn {
			k := lab.sockets.Add(1)
			ip := net.IPv4(10, 2, byte(k>>8), byte(k)).To4()
			return legSocket{qsimnet.NewBlockingSimConn(&net.UDPAddr{IP: ip, Port: 443}, nw.Router), b}
		})
		if quic {
			ctx = agenttest.WithRelayQUIC(ctx, lab.relay.QUIC, lab.relay.QUICTLS)
		}
		return ctx
	}
	lab.lctx = party(agenttest.WithDialRelay(t.Context(), func(ctx context.Context, _, _ string) (net.Conn, error) {
		return lab.dial(ctx, &lab.lis)
	}), &lab.lis)
	lab.dctx = party(t.Context(), &lab.dia)
	return lab
}

// legRun is one transfer's outcome.
type legRun struct {
	dialTook time.Duration // the Dial that opened the session
	took     time.Duration // from the session's open to its last byte
	got      int64
	same     bool          // the bytes read are the bytes written
	readErr  error         // the dialer's read (nil: a clean end)
	writeErr error         // the listener's write
	stall    time.Duration // the longest wait between two reads after the first at call
	half     int64         // the bytes read once half of them were, halfAt after the open
	halfAt   time.Duration
	progress []int64 // the bytes read by the end of each second
	blocked  time.Time
	ended    time.Duration // from at's call to the read's end
	events   []string      // the parties' path and agent events
}

func (r legRun) mb() []int64 {
	mb := make([]int64, len(r.progress))
	for i, b := range r.progress {
		mb[i] = b / 1e6
	}
	return mb
}

// steady is the rate of the second half of the bytes: past the
// connections' start.
func (r legRun) steady() float64 {
	return float64(r.got-r.half) / 1e6 / (r.took - r.halfAt).Seconds()
}

func (r legRun) rate() float64 { return float64(r.got) / 1e6 / r.took.Seconds() }

// run serves an nf1 address, dials it and sends size bytes from the
// listener to the dialer; at is called once, by the reader, when it has
// read 30 % of them.
func (lab *legLab) run(t *testing.T, seed uint64, size int64, mode nfnet.DirectMode, at func()) legRun {
	t.Helper()
	nl, _, err := nf1.Mint("relay.test")
	if err != nil {
		t.Fatal(err)
	}
	lctx, cancel := context.WithTimeout(lab.lctx, 30*time.Second)
	defer cancel()
	var res legRun
	var emu sync.Mutex
	var evs []string
	events := func(who string) func(nfnet.Event) {
		return func(e nfnet.Event) {
			emu.Lock()
			defer emu.Unlock()
			if e.Kind == "path" || e.Kind == "agent" {
				evs = append(evs, fmt.Sprintf("%s %s %s %s at %v", who, e.Kind, e.Path, e.Reason, time.Now().Format("05.000")))
			}
		}
	}
	l, err := nfnet.Listen(lctx, nfnet.Config{Relay: "relay.test", AgentRelay: lab.relay.GRPC, Agent: "leg", Token: lab.relay.Key, Plaintext: true, Events: events("listener")},
		"leg", nfnet.ListenOptions{Address: nl, Direct: mode})
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer l.Close() //nolint:errcheck
	d, err := nfnet.NewDialer(nfnet.Config{Plaintext: true, Events: events("dialer"), DialRelay: func(ctx context.Context, _ string) (net.Conn, error) {
		return lab.dial(ctx, &lab.dia)
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close() //nolint:errcheck

	var wsum hash.Hash = sha256.New()
	written := make(chan struct{})
	go func() {
		defer close(written)
		ac, err := l.Accept()
		if err != nil {
			res.writeErr = err
			return
		}
		rng := rand.NewChaCha8([32]byte{byte(seed), 0x4c})
		buf := make([]byte, 256<<10)
		for left := size; left > 0 && res.writeErr == nil; left -= int64(len(buf)) {
			buf = buf[:min(int64(len(buf)), left)]
			_, _ = rng.Read(buf)
			wsum.Write(buf)
			_, res.writeErr = ac.Write(buf)
		}
		if res.writeErr == nil {
			res.writeErr = ac.(*nfnet.Conn).CloseWrite()
		}
		_, _ = io.Copy(io.Discard, ac) // the dialer's end
		_ = ac.Close()
	}()

	// The address is the relay's once the agent registered it: a dial
	// before that is refused as not served.
	var c *nfnet.Conn
	for try := 0; c == nil; try++ {
		start := time.Now()
		ctx, cancel := stalltest.WithTimeout(lab.dctx, 20*time.Second)
		c, err = d.Dial(ctx, l.Address(), nfnet.DialOptions{Direct: mode})
		cancel()
		res.dialTook = time.Since(start)
		if err != nil {
			if try == 20 {
				t.Fatalf("Dial: %v", err)
			}
			legWait(500 * time.Millisecond)
		}
	}
	start := time.Now()
	rsum := sha256.New()
	buf := make([]byte, 256<<10)
	var called bool
	last := start
	for {
		k, err := c.Read(buf)
		now := time.Now()
		if called && k > 0 {
			res.stall = max(res.stall, now.Sub(last))
		}
		last = now
		rsum.Write(buf[:k])
		res.got += int64(k)
		if k > 0 {
			res.took = now.Sub(start)
		}
		if res.half == 0 && 2*res.got >= size {
			res.half, res.halfAt = res.got, now.Sub(start)
		}
		for sec := int(now.Sub(start) / time.Second); len(res.progress) <= sec; {
			res.progress = append(res.progress, res.got-int64(k))
		}
		if at != nil && !called && 10*res.got >= 3*size {
			called = true
			res.blocked = now
			at()
		}
		if err != nil {
			if !errors.Is(err, io.EOF) {
				res.readErr = err
			}
			res.ended = now.Sub(res.blocked)
			break
		}
	}
	_ = c.Close()
	_ = l.Close() // ends the writer where the session did not
	<-written
	emu.Lock()
	res.events = append([]string(nil), evs...)
	emu.Unlock()
	res.same = res.got == size && [32]byte(rsum.Sum(nil)) == [32]byte(wsum.Sum(nil))
	return res
}

// wantQUIC: both halves' bytes rode datagrams, not their TCP connections.
func (lab *legLab) wantQUIC(t *testing.T, size int64) {
	t.Helper()
	if lab.lis.udpOut.Load() < size || lab.lis.tcpOut.Load() > size/8 {
		t.Errorf("the listener's leg did not ride QUIC: %s", &lab.lis)
	}
	if lab.dia.udpIn.Load() < size || lab.dia.tcpIn.Load() > size/8 {
		t.Errorf("the dialer's leg did not ride QUIC: %s", &lab.dia)
	}
}

// TestRelayLegQUICUnderLoss: on a path of 150 ms round trip that loses
// 1 % or 3 % of its packets, where TCP reaches 0.17 or 0.08 MB/s (the
// measured rates: the TCP legs' cap here), a relayed nf1 session's two
// legs to the relay ride QUIC and carry 64 MiB byte for byte at 5 MB/s
// or more on the bubble's clock once the connections started (the second
// half of the bytes). The whole transfer's rate has the start in it, and
// at 3 % a start that lost early ramps for 5 s instead of 2.5 s: its
// floor is whole. Which packets are lost changes with the goroutines'
// order, run by run, and one transfer can fall under a floor, on an idle
// machine too (the clock is the bubble's), so three are measured. The
// second halves vary a little each time (at 3 % about 1 in 100 is under 5):
// their floor is for the three's bytes over their time. A start that loses
// much is rare and takes 15 s more: the whole's floor is for the median.
// Every one of the three must arrive whole, over QUIC.
func TestRelayLegQUICUnderLoss(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		loss    float64
		tcpRate int64
		whole   float64
	}{{"1pct", 0.01, 170_000, 5}, {"3pct", 0.03, 80_000, 2.5}} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var all legRun // the three transfers' bytes and times, summed
			var whole []float64
			for seed := uint64(1); seed <= 3 && !t.Failed(); seed++ {
				synctest.Test(t, func(t *testing.T) {
					const size = 64 << 20
					lab := newLegLab(t, seed, tc.loss, tc.tcpRate, true)
					res := lab.run(t, seed, size, nfnet.DirectOff, nil)
					t.Logf("%.2f MB/s, second half %.2f MB/s (%d bytes in %v, dial %v); listener %s; dialer %s; MB read by each second %v",
						res.rate(), res.steady(), res.got, res.took, res.dialTook, &lab.lis, &lab.dia, res.mb())
					if res.readErr != nil || res.writeErr != nil || !res.same {
						t.Fatalf("the transfer: %d of %d bytes, same %v, read %v, write %v", res.got, int64(size), res.same, res.readErr, res.writeErr)
					}
					lab.wantQUIC(t, size)
					whole = append(whole, res.rate())
					all.got, all.took = all.got+res.got, all.took+res.took
					all.half, all.halfAt = all.half+res.half, all.halfAt+res.halfAt
				})
			}
			if t.Failed() {
				return
			}
			if all.steady() < 5 {
				t.Errorf("goodput of the second halves %.2f MB/s, want 5 or more", all.steady())
			}
			slices.Sort(whole)
			if whole[1] < tc.whole {
				t.Errorf("goodput %.2f MB/s, want a median of %.1f or more", whole, tc.whole)
			}
		})
	}
}

// TestRelayLegUDPBlocked: where every datagram is dropped, both legs are
// TCP ones: the session opens after the race's head start and TCP's grace
// for QUIC, once, and its transfer has what TCP carries (capped at 1.5 MB/s here).
func TestRelayLegUDPBlocked(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		const size = 16 << 20
		lab := newLegLab(t, 1, 0, 1_500_000, true)
		lab.router.blocked.Store(true)
		res := lab.run(t, 1, size, nfnet.DirectOff, nil)
		t.Logf("%.2f MB/s (%d bytes in %v, dial %v); listener %s; dialer %s", res.rate(), res.got, res.took, res.dialTook, &lab.lis, &lab.dia)
		if res.readErr != nil || res.writeErr != nil || !res.same {
			t.Fatalf("the transfer: %d of %d bytes, same %v, read %v, write %v", res.got, int64(size), res.same, res.readErr, res.writeErr)
		}
		if lab.lis.udpIn.Load() != 0 || lab.dia.udpIn.Load() != 0 || lab.lis.tcpOut.Load() < size || lab.dia.tcpIn.Load() < size {
			t.Errorf("the legs did not ride TCP: listener %s; dialer %s", &lab.lis, &lab.dia)
		}
		if res.rate() < 0.99 {
			t.Errorf("goodput %.2f MB/s, want 0.99 or more", res.rate())
		}
		// The dial of parties that never race (no QUIC port known), on
		// the same paths: the race adds the head start (300 ms) and TCP's
		// grace for QUIC (twice its dial's two round trips of 150 ms), once.
		base := newLegLab(t, 1, 0, 1_500_000, false)
		plain := base.run(t, 1, 1<<20, nfnet.DirectOff, nil)
		if plain.readErr != nil || !plain.same {
			t.Fatalf("the TCP-only transfer: %d bytes, same %v, read %v", plain.got, plain.same, plain.readErr)
		}
		t.Logf("dial %v, without the race %v", res.dialTook, plain.dialTook)
		if limit := plain.dialTook + 300*time.Millisecond + 600*time.Millisecond + 10*time.Millisecond; res.dialTook > limit {
			t.Errorf("the dial took %v, want at most %v (the head start and the grace once)", res.dialTook, limit)
		}
	})
}

// runK serves an nf1 address and dials it k times at once, as a
// transfer's sessions are (xfer's K); each session carries each bytes
// from the listener to the dialer. It returns the goodput of them all,
// MB/s from the first session's open to the last byte, and what the
// dialer's RelayOnTCP said once the first was open.
func (lab *legLab) runK(t *testing.T, k int, each int64) (rate float64, onTCP bool) {
	t.Helper()
	nl, _, err := nf1.Mint("relay.test")
	if err != nil {
		t.Fatal(err)
	}
	lctx, cancel := context.WithTimeout(lab.lctx, 30*time.Second)
	defer cancel()
	l, err := nfnet.Listen(lctx, nfnet.Config{Relay: "relay.test", AgentRelay: lab.relay.GRPC, Agent: "leg", Token: lab.relay.Key, Plaintext: true},
		"leg", nfnet.ListenOptions{Address: nl, Direct: nfnet.DirectOff})
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer l.Close() //nolint:errcheck
	d, err := nfnet.NewDialer(nfnet.Config{Plaintext: true, DialRelay: func(ctx context.Context, _ string) (net.Conn, error) {
		return lab.dial(ctx, &lab.dia)
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close() //nolint:errcheck
	// session i's bytes: the dialer names i in its first byte
	fill := func(i byte, w io.Writer) error {
		rng := rand.NewChaCha8([32]byte{i, 0x4b})
		buf := make([]byte, 64<<10)
		for left := each; left > 0; left -= int64(len(buf)) {
			buf = buf[:min(int64(len(buf)), left)]
			_, _ = rng.Read(buf)
			if _, err := w.Write(buf); err != nil {
				return err
			}
		}
		return nil
	}
	var served sync.WaitGroup
	go func() {
		for {
			ac, err := l.Accept()
			if err != nil {
				return
			}
			served.Go(func() {
				defer ac.Close() //nolint:errcheck
				var id [1]byte
				if _, err := io.ReadFull(ac, id[:]); err != nil {
					return
				}
				if fill(id[0], ac) == nil {
					_ = ac.(*nfnet.Conn).CloseWrite()
				}
				_, _ = io.Copy(io.Discard, ac) // the dialer's end
			})
		}
	}()
	dial := func() (*nfnet.Conn, error) {
		ctx, cancel := stalltest.WithTimeout(lab.dctx, 20*time.Second)
		defer cancel()
		return d.Dial(ctx, l.Address(), nfnet.DialOptions{Direct: nfnet.DirectOff})
	}
	// The address is the relay's once the agent registered it.
	first, err := dial()
	for try := 0; err != nil; try++ {
		if try == 20 {
			t.Fatalf("Dial: %v", err)
		}
		legWait(500 * time.Millisecond)
		first, err = dial()
	}
	target, err := nfnet.ParseTarget(l.Address())
	if err != nil {
		t.Fatal(err)
	}
	onTCP = d.RelayOnTCP(lab.dctx, target)
	start := time.Now()
	errs := make([]error, k)
	var wg sync.WaitGroup
	for i := range k {
		wg.Go(func() {
			c := first
			if i > 0 {
				if c, errs[i] = dial(); errs[i] != nil {
					return
				}
			}
			defer c.Close() //nolint:errcheck
			if _, errs[i] = c.Write([]byte{byte(i)}); errs[i] != nil {
				return
			}
			got, want := sha256.New(), sha256.New()
			n, err := io.Copy(got, c)
			_ = fill(byte(i), want)
			if err != nil || n != each || [32]byte(got.Sum(nil)) != [32]byte(want.Sum(nil)) {
				errs[i] = fmt.Errorf("session %d: %d of %d bytes, read %v, or not the bytes written", i, n, each, err)
			}
		})
	}
	wg.Wait()
	took := time.Since(start)
	_ = l.Close()
	served.Wait()
	if err := errors.Join(errs...); err != nil {
		t.Fatal(err)
	}
	return float64(int64(k)*each) / 1e6 / took.Seconds(), onTCP
}

// TestRelayLegUDPBlockedSessionsSpread: where every datagram is dropped,
// a transfer's sessions each ride a TCP connection of their own on both
// legs, the listener's too, so the transfer moves at the sum of them: 8
// sessions, each connection capped at what one TCP connection carries at
// 150 ms and 1 % or 3 % loss (0.13 and 0.07 MB/s, measured), move 6 times
// that or more. On the listener's one agent-link connection they shared
// one connection's rate. The dialer says its leg rides TCP (RelayOnTCP),
// which is what a receive opens 8 sessions on.
func TestRelayLegUDPBlockedSessionsSpread(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		tcpRate int64
	}{{"1pct", 130_000}, {"3pct", 70_000}} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				const k, each = 8, 1 << 20
				lab := newLegLab(t, 1, 0, tc.tcpRate, true)
				lab.router.blocked.Store(true)
				rate, onTCP := lab.runK(t, k, each)
				t.Logf("%.2f MB/s over %d sessions; listener %s; dialer %s", rate, k, &lab.lis, &lab.dia)
				if lab.lis.udpIn.Load() != 0 || lab.dia.udpIn.Load() != 0 || lab.lis.tcpOut.Load() < k*each {
					t.Errorf("the legs did not ride TCP: listener %s; dialer %s", &lab.lis, &lab.dia)
				}
				if !onTCP {
					t.Error("RelayOnTCP false where every datagram is dropped")
				}
				if want := 6 * float64(tc.tcpRate) / 1e6; rate < want {
					t.Errorf("goodput %.2f MB/s, want %.2f or more", rate, want)
				}
				legWait(legLinger)
			})
		})
	}
}

// TestRelayLegLaterSessionKeepsItsOwnConnection: once two sessions were open
// at a time where every datagram is dropped, each later one rides a connection
// of its own, though no other is open any more: a receiver that closed the
// sessions that crawled is never put back on the connection they crawled on.
func TestRelayLegLaterSessionKeepsItsOwnConnection(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		defer legWait(legLinger)
		lab := newLegLab(t, 1, 0, 0, true)
		lab.router.blocked.Store(true)
		nl, _, err := nf1.Mint("relay.test")
		if err != nil {
			t.Fatal(err)
		}
		l, err := nfnet.Listen(lab.lctx, nfnet.Config{Relay: "relay.test", AgentRelay: lab.relay.GRPC, Agent: "leg", Token: lab.relay.Key, Plaintext: true},
			"leg", nfnet.ListenOptions{Address: nl, Direct: nfnet.DirectOff})
		if err != nil {
			t.Fatalf("Listen: %v", err)
		}
		defer l.Close() //nolint:errcheck
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				go func() {
					_, _ = io.Copy(c, c)
					_ = c.Close()
				}()
			}
		}()
		d, err := nfnet.NewDialer(nfnet.Config{Plaintext: true, DialRelay: func(ctx context.Context, _ string) (net.Conn, error) {
			return lab.dial(ctx, &lab.dia)
		}})
		if err != nil {
			t.Fatal(err)
		}
		defer d.Close()          //nolint:errcheck
		legWait(5 * time.Second) // the agent registered the address, its link is up
		// open is a session that carried a byte both ways, and how many
		// connections the listener made for it.
		open := func() (*nfnet.Conn, int64) {
			had := lab.lis.conns.Load()
			ctx, cancel := context.WithTimeout(lab.dctx, 20*time.Second)
			defer cancel()
			c, err := d.Dial(ctx, l.Address(), nfnet.DialOptions{Direct: nfnet.DirectOff})
			if err != nil {
				t.Fatalf("Dial: %v", err)
			}
			b := []byte{1}
			if _, err := c.Write(b); err != nil {
				t.Fatal(err)
			}
			if _, err := io.ReadFull(c, b); err != nil {
				t.Fatal(err)
			}
			return c, lab.lis.conns.Load() - had
		}
		first, _ := open() // may bring the link up
		second, own := open()
		if own != 1 {
			t.Fatalf("a session beside another: %d connections made, want 1", own)
		}
		for range 3 {
			_, _ = first.Close(), second.Close()
			legWait(legLinger)
			if first, own = open(); own != 1 {
				t.Fatalf("a later session, alone: %d connections made, want 1", own)
			}
		}
		_ = first.Close()
	})
}

// TestRelayLegOnQUICIsNotOnTCP: where UDP passes, RelayOnTCP is false: a
// receive keeps its few sessions, and the relay opens no connection for a
// session of its own.
func TestRelayLegOnQUICIsNotOnTCP(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		const k, each = 4, 1 << 20
		lab := newLegLab(t, 1, 0, 130_000, true)
		_, onTCP := lab.runK(t, k, each)
		if onTCP {
			t.Error("RelayOnTCP true with both legs on QUIC")
		}
		lab.wantQUIC(t, k*each)
		legWait(legLinger)
	})
}

// TestRelayLegUDPBlockedMidTransfer: a session framed for path moves
// (Direct on; no direct path forms) starts on QUIC legs; at 30 % of its
// bytes every datagram starts being dropped. Both legs come back on TCP
// and the transfer ends byte for byte, the program seeing no error.
func TestRelayLegUDPBlockedMidTransfer(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		defer legWait(legLinger)
		const size = 64 << 20
		lab := newLegLab(t, 1, 0, 0, true)
		var lis, dia [2]int64 // at the block: the listener's TCP and UDP out, the dialer's in
		res := lab.run(t, 1, size, nfnet.DirectOn, func() {
			lab.router.blocked.Store(true)
			lis = [2]int64{lab.lis.tcpOut.Load(), lab.lis.udpOut.Load()}
			dia = [2]int64{lab.dia.tcpIn.Load(), lab.dia.udpIn.Load()}
		})
		t.Logf("blocked at %s, stall %v; %.2f MB/s (%d bytes in %v); listener %s; dialer %s; events %q", res.blocked.Format("05.000"), res.stall, res.rate(), res.got, res.took, &lab.lis, &lab.dia, res.events)
		if res.readErr != nil || res.writeErr != nil || !res.same {
			t.Fatalf("the transfer: %d of %d bytes, same %v, read %v, write %v", res.got, int64(size), res.same, res.readErr, res.writeErr)
		}
		if lis[1] < size*3/10 || dia[1] < size*3/10 || lis[0] > size/8 || dia[0] > size/8 {
			t.Errorf("the legs did not start on QUIC: at the block the listener sent tcp %d udp %d, the dialer got tcp %d udp %d", lis[0], lis[1], dia[0], dia[1])
		}
		const rest = size / 2 // of the 70 % left, what the legs' windows held at the block aside
		if lab.lis.tcpOut.Load()-lis[0] < rest || lab.dia.tcpIn.Load()-dia[0] < rest {
			t.Errorf("the legs did not end on TCP: listener %s; dialer %s", &lab.lis, &lab.dia)
		}
		// The stall: the dialer's QUIC connection's liveness
		// (link.LivenessFast: 4.5 s), then its re-attach on a TCP
		// connection, which the agent answers on a fresh connection of
		// its own (the race's head start, TCP's handshake): each a few
		// round trips.
		if res.stall > 10*time.Second {
			t.Errorf("the transfer stalled %v", res.stall)
		}
	})
}

// TestRelayLegUDPBlockedMidTransferUnframed: a session not framed for
// path moves (Direct off) whose QUIC legs die mid-transfer ends: its
// reader gets an error of CodeReset within the QUIC connection's
// liveness, never a hang.
func TestRelayLegUDPBlockedMidTransferUnframed(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		const size = 64 << 20
		lab := newLegLab(t, 1, 0, 0, true)
		res := lab.run(t, 1, size, nfnet.DirectOff, func() { lab.router.blocked.Store(true) })
		t.Logf("read %d bytes, then %v after %v", res.got, res.readErr, res.ended)
		if res.readErr == nil || res.got >= size {
			t.Fatalf("the read ended with %v after %d of %d bytes", res.readErr, res.got, int64(size))
		}
		if code := nfnet.CodeOf(res.readErr); code != nfnet.CodeReset {
			t.Errorf("the read's error has code %d, want CodeReset: %v", code, res.readErr)
		}
		// the QUIC connection's liveness (link.LivenessFast: 4.5 s)
		if res.ended > 5*time.Second {
			t.Errorf("the read ended %v after the block", res.ended)
		}
	})
}
