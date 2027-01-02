// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package nfnet

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/link/peerlink"
	"github.com/nfltr/link/peerlink/quiclink"
	"github.com/nfltr/link/simnet"
	"github.com/nfltr/nfltr/relay/client/internal/quicfirst"
	"github.com/nfltr/nfltr/relay/client/internal/quicfirst/quicfirsttest"
	"github.com/nfltr/nfltr/relay/client/internal/relaydial"
	"github.com/nfltr/nfltr/relay/client/nf1"
	"github.com/nfltr/nfltr/relay/proto/pb"
	"github.com/nfltr/nfltr/relay/proto/wire/dataplane"
	"github.com/nfltr/quic-go"
)

// raceConn is a race side's connection: closed says the race closed it.
type raceConn struct {
	net.Conn
	closed atomic.Bool
}

func (c *raceConn) Close() error { c.closed.Store(true); return nil }

// sideSpec is how one side's dial goes: up after wait (ctx's end first:
// its error; negative: never), with err or a connection.
type sideSpec struct {
	wait time.Duration
	err  error
}

// raceSide is one side's dial; calls counts its dials.
type raceSide struct {
	sideSpec
	conn  raceConn
	calls atomic.Int32
}

func (s *raceSide) dial(ctx context.Context) (net.Conn, error) {
	s.calls.Add(1)
	if s.wait < 0 { // never up
		<-ctx.Done()
		return nil, ctx.Err()
	}
	wctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), s.wait)
	defer cancel()
	select {
	case <-wctx.Done():
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	if s.err != nil {
		return nil, s.err
	}
	return &s.conn, nil
}

// bubbleWait waits d on the bubble's clock.
func bubbleWait(d time.Duration) {
	ctx, cancel := context.WithTimeout(context.Background(), d)
	defer cancel()
	<-ctx.Done()
}

// TestRelayRace is the rule of an nf1 data connection's dial: QUIC at
// once, TCP after the head start or as soon as QUIC failed, the first up
// wins and the other is closed unused, but TCP up first waits for QUIC
// twice as long as its own dial took; a network where QUIC's dial failed
// is remembered, one whose relay refused it is not.
func TestRelayRace(t *testing.T) {
	t.Parallel()
	const key = "net"
	errQ, errT := errors.New("quic down"), errors.New("tcp down")
	for name, tc := range map[string]struct {
		quic, tcp  sideSpec
		failedPre  bool          // the network's QUIC failure is remembered before the dial
		closeAt    time.Duration // > 0: the Dialer closes then
		want       string        // "quic", "tcp" or "" (the dial fails with TCP's error)
		at         time.Duration // when the dial returns
		quicCalls  int32
		tcpCalls   int32
		remembered bool // after every side ended
		loserShut  bool // the losing side's connection was closed
	}{
		"quic up first":            {quic: sideSpec{wait: 50 * time.Millisecond}, want: "quic", at: 50 * time.Millisecond, quicCalls: 1},
		"quic fails fast":          {quic: sideSpec{wait: 10 * time.Millisecond, err: errQ}, tcp: sideSpec{wait: 20 * time.Millisecond}, want: "tcp", at: 30 * time.Millisecond, quicCalls: 1, tcpCalls: 1, remembered: true},
		"quic slow":                {quic: sideSpec{wait: time.Second}, tcp: sideSpec{wait: 20 * time.Millisecond}, want: "tcp", at: quicfirst.HeadStart + 60*time.Millisecond, quicCalls: 1, tcpCalls: 1, loserShut: true},
		"quic up in tcp's grace":   {quic: sideSpec{wait: quicfirst.HeadStart + 850*time.Millisecond}, tcp: sideSpec{wait: 300 * time.Millisecond}, want: "quic", at: quicfirst.HeadStart + 850*time.Millisecond, quicCalls: 1, tcpCalls: 1, loserShut: true},
		"quic fails in the grace":  {quic: sideSpec{wait: quicfirst.HeadStart + 350*time.Millisecond, err: errQ}, tcp: sideSpec{wait: 300 * time.Millisecond}, want: "tcp", at: quicfirst.HeadStart + 350*time.Millisecond, quicCalls: 1, tcpCalls: 1, remembered: true},
		"quic up after the grace":  {quic: sideSpec{wait: quicfirst.HeadStart + 950*time.Millisecond}, tcp: sideSpec{wait: 300 * time.Millisecond}, want: "tcp", at: quicfirst.HeadStart + 900*time.Millisecond, quicCalls: 1, tcpCalls: 1, loserShut: true},
		"quic wins a started tcp":  {quic: sideSpec{wait: quicfirst.HeadStart + 50*time.Millisecond}, tcp: sideSpec{wait: 200 * time.Millisecond}, want: "quic", at: quicfirst.HeadStart + 50*time.Millisecond, quicCalls: 1, tcpCalls: 1},
		"udp blocked":              {quic: sideSpec{wait: -1}, tcp: sideSpec{wait: 20 * time.Millisecond}, want: "tcp", at: quicfirst.HeadStart + 60*time.Millisecond, quicCalls: 1, tcpCalls: 1, remembered: true},
		"udp blocked, dialer shut": {quic: sideSpec{wait: -1}, tcp: sideSpec{wait: 20 * time.Millisecond}, closeAt: time.Second, want: "tcp", at: quicfirst.HeadStart + 60*time.Millisecond, quicCalls: 1, tcpCalls: 1},
		"failure remembered":       {quic: sideSpec{}, tcp: sideSpec{wait: 20 * time.Millisecond}, failedPre: true, want: "tcp", at: 20 * time.Millisecond, tcpCalls: 1, remembered: true},
		"relay refused quic":       {quic: sideSpec{wait: 10 * time.Millisecond, err: fmt.Errorf("%w: no such protocol", errQUICRefused)}, tcp: sideSpec{wait: 20 * time.Millisecond}, want: "tcp", at: 30 * time.Millisecond, quicCalls: 1, tcpCalls: 1},
		"tcp fails, quic up late":  {quic: sideSpec{wait: time.Second}, tcp: sideSpec{err: errT}, want: "quic", at: time.Second, quicCalls: 1, tcpCalls: 1},
		"both fail":                {quic: sideSpec{wait: 10 * time.Millisecond, err: errQ}, tcp: sideSpec{wait: 20 * time.Millisecond, err: errT}, at: 30 * time.Millisecond, quicCalls: 1, tcpCalls: 1, remembered: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				var failures sync.Map
				if tc.failedPre {
					quicfirst.Failed(&failures, key, time.Now())
				}
				life, shut := context.WithCancel(context.Background())
				defer shut()
				if tc.closeAt > 0 {
					stop := time.AfterFunc(tc.closeAt, shut)
					defer stop.Stop()
				}
				start := time.Now()
				quic, tcp := &raceSide{sideSpec: tc.quic}, &raceSide{sideSpec: tc.tcp}
				nc, err := relayRace{quic: quic.dial, tcp: tcp.dial, life: life, failures: &failures, key: key}.dial(t.Context())
				if d := time.Since(start); d != tc.at {
					t.Errorf("the dial returned after %v, want %v", d, tc.at)
				}
				var won, lost *raceSide
				switch tc.want {
				case "quic":
					won, lost = quic, tcp
				case "tcp":
					won, lost = tcp, quic
				default:
					if !errors.Is(err, errT) || errors.Is(err, errQ) {
						t.Errorf("err = %v, want TCP's alone", err)
					}
				}
				if won != nil && (err != nil || nc != net.Conn(&won.conn)) {
					t.Fatalf("dial = %v, %v, want the %s connection", nc, err, tc.want)
				}
				bubbleWait(2 * nf1QUICDialBound) // every side ended
				if q, tcp := quic.calls.Load(), tcp.calls.Load(); q != tc.quicCalls || tcp != tc.tcpCalls {
					t.Errorf("dials: quic %d, tcp %d; want %d, %d", q, tcp, tc.quicCalls, tc.tcpCalls)
				}
				if got := quicfirst.FailedRecently(&failures, key); got != tc.remembered {
					t.Errorf("the network's QUIC failure remembered: %v, want %v", got, tc.remembered)
				}
				if won != nil && won.conn.closed.Load() {
					t.Error("the race closed its winner")
				}
				if lost != nil && lost.conn.closed.Load() != tc.loserShut {
					t.Errorf("the loser's connection closed: %v, want %v", lost.conn.closed.Load(), tc.loserShut)
				}
			})
		})
	}
}

// TestRelayRaceOneLostDatagramStaysOnQUIC: one lost datagram of QUIC's
// handshake, whichever it is, does not put the data connection on TCP.
// At a 150 ms round trip the lost one is sent again only about 450 ms
// later (three round trips, RFC 9002), just after TCP, started at the
// head start, is up; and a leg that TCP won stays on it, at a tenth of
// QUIC's rate on a lossy path.
func TestRelayRaceOneLostDatagramStaysOnQUIC(t *testing.T) {
	t.Parallel()
	const rtt = 150 * time.Millisecond
	for name, path := range map[string]struct{ out, in int32 }{
		"none":            {},
		"client's first":  {out: 1},
		"client's second": {out: 2},
		"client's third":  {out: 3},
		"relay's first":   {in: 1},
		"relay's second":  {in: 2},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				r := newQUICNF1Relay(t)
				d, err := NewDialer(r.cfg)
				if err != nil {
					t.Fatal(err)
				}
				defer d.Close() //nolint:errcheck
				p := &quicfirsttest.Path{PacketConn: r.net.Listen("198.51.100.2:40000"), RTT: rtt, DropOut: path.out, DropIn: path.in}
				ctx := relaydial.WithUDP(t.Context(), func() net.PacketConn { return p })
				race := d.nf1Race(ctx, quicNF1RelayAddr, nil)
				tcp := &raceSide{sideSpec: sideSpec{wait: 2 * rtt}} // TCP's handshake and TLS's
				race.tcp = tcp.dial
				start := time.Now()
				nc, err := race.dial(ctx)
				if err != nil {
					t.Fatal(err)
				}
				if _, ok := nc.(*quicConn); !ok {
					t.Errorf("the data connection is on TCP after %v, want QUIC", time.Since(start))
				}
				_ = nc.Close()
				bubbleWait(2 * nf1QUICDialBound) // every side ended
				if (path.out > 0 || path.in > 0) && !p.Dropped() {
					t.Error("the path lost no datagram")
				}
			})
		})
	}
}

// TestRelayRaceOneHeadStartPerSilentNetwork: while a QUIC dial that TCP
// outran has no answer, a further dial on that network starts TCP
// beside QUIC at once and takes it with no grace, so a network that drops
// UDP silently costs a process one head start and grace, not one per dial (a share's session, then its
// direct path's exchange, then each re-attach); once that QUIC dial ended
// up, the next dial waits for QUIC again.
func TestRelayRaceOneHeadStartPerSilentNetwork(t *testing.T) {
	t.Parallel()
	const key = "net"
	for name, tc := range map[string]struct {
		quic   time.Duration // each dial's QUIC is up after it; negative: never
		second time.Duration // when the second dial returns
		third  time.Duration // when a dial after the first's QUIC ended returns
	}{
		"udp blocked":   {quic: -1, second: 20 * time.Millisecond, third: 20 * time.Millisecond}, // the third: the failure is remembered
		"quic up later": {quic: time.Second, second: 20 * time.Millisecond, third: quicfirst.HeadStart + 60*time.Millisecond},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				var failures sync.Map
				life, shut := context.WithCancel(context.Background())
				defer shut()
				dial := func() (time.Duration, *raceSide) {
					quic, tcp := &raceSide{sideSpec: sideSpec{wait: tc.quic}}, &raceSide{sideSpec: sideSpec{wait: 20 * time.Millisecond}}
					start := time.Now()
					nc, err := relayRace{quic: quic.dial, tcp: tcp.dial, life: life, failures: &failures, key: key}.dial(t.Context())
					if err != nil || nc != net.Conn(&tcp.conn) {
						t.Fatalf("dial = %v, %v, want the tcp connection", nc, err)
					}
					return time.Since(start), quic
				}
				if d, _ := dial(); d != quicfirst.HeadStart+60*time.Millisecond {
					t.Errorf("the first dial returned after %v, want the head start, TCP's 20ms and QUIC's grace of 40ms", d)
				}
				d, quic := dial()
				if d != tc.second {
					t.Errorf("the second dial returned after %v, want %v: the first's QUIC is still unanswered", d, tc.second)
				}
				if quic.calls.Load() != 1 {
					t.Error("the second dial did not try QUIC beside TCP")
				}
				bubbleWait(2 * nf1QUICDialBound) // every QUIC dial ended
				if d, _ := dial(); d != tc.third {
					t.Errorf("a dial after the QUIC dials ended returned after %v, want %v", d, tc.third)
				}
			})
		})
	}
}

// TestNF1QUICOnlyWhereUDPIsTheWayOut: no QUIC to a plaintext relay,
// behind an HTTP proxy, or through Config.DialRelay unless a test's
// network gives the socket (and names the relay by its address: nothing
// resolves a name there).
func TestNF1QUICOnlyWhereUDPIsTheWayOut(t *testing.T) {
	t.Parallel()
	dialRelay := func(context.Context, string) (net.Conn, error) { return nil, errors.New("unused") }
	udp := relaydial.WithUDP(t.Context(), func() net.PacketConn { return nil })
	for name, tc := range map[string]struct {
		cfg   Config
		ctx   context.Context
		relay string
		proxy *url.URL
		want  bool
	}{
		"the host's network":           {ctx: t.Context(), relay: "relay.example:443", want: true},
		"plaintext":                    {cfg: Config{Plaintext: true}, ctx: t.Context(), relay: "relay.example:80"},
		"an http proxy":                {ctx: t.Context(), relay: "relay.example:443", proxy: &url.URL{Scheme: "http", Host: "proxy.example:3128"}},
		"DialRelay":                    {cfg: Config{DialRelay: dialRelay}, ctx: t.Context(), relay: "198.51.100.1:443"},
		"DialRelay and a test's UDP":   {cfg: Config{DialRelay: dialRelay}, ctx: udp, relay: "198.51.100.1:443", want: true},
		"a test's UDP, a relay's name": {cfg: Config{DialRelay: dialRelay}, ctx: udp, relay: "relay.example:443"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			d, err := NewDialer(tc.cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer d.Close() //nolint:errcheck
			if r := d.nf1Race(tc.ctx, tc.relay, tc.proxy); (r.quic != nil) != tc.want || r.tcp == nil {
				t.Errorf("QUIC tried: %v, want %v (tcp set: %v)", r.quic != nil, tc.want, r.tcp != nil)
			}
		})
	}
}

// quicNF1Relay is a relay's /connect over QUIC in a bubble: a quiclink
// Node on a socket of net at addr taking dataplane.ConnectALPN, whose
// sessions with header dataplane.ConnectProto answer the upgrade and
// refuse every open; ended gets one value per data connection that ended.
// The returned Config reaches it over QUIC only (its TCP dial fails, and
// counts in tcp).
type quicNF1Relay struct {
	net   *simnet.Datagrams
	cfg   Config
	tcp   atomic.Int32
	ended chan struct{}
	socks atomic.Int32
	mute  atomic.Bool // the upgrade is never answered; the connection lives on
	takes atomic.Bool // sessions are answered
	reset atomic.Bool // sessions are reset unanswered, as by a relay that takes no data connection there
}

const quicNF1RelayAddr = "198.51.100.1:443"

func newQUICNF1Relay(t *testing.T) *quicNF1Relay {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "relay"}, IPAddresses: []net.IP{net.IPv4(198, 51, 100, 1)},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(der)
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	r := &quicNF1Relay{net: simnet.NewDatagrams(1, simnet.DatagramFaults{}), ended: make(chan struct{}, 4)}
	node, err := quiclink.New(quiclink.Config{PacketConn: r.net.Listen(quicNF1RelayAddr),
		ServedPeer: func(q *quic.Conn) (string, error) { return q.RemoteAddr().String(), nil }, // no client certificate: each connection its own peer
		TLS:        &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, MinVersion: tls.VersionTLS13, NextProtos: []string{dataplane.ConnectALPN}}})
	if err != nil {
		t.Fatal(err)
	}
	served := make(chan struct{})
	go func() {
		defer close(served)
		_ = node.Serve(func(_ string, header []byte, s peerlink.Session) {
			defer func() { _ = s.Reset(); r.ended <- struct{}{} }()
			if string(header) != dataplane.ConnectProto || r.reset.Load() {
				return
			}
			if _, err := http.ReadRequest(bufio.NewReader(s)); err != nil {
				return
			}
			if r.mute.Load() {
				_, _ = io.Copy(io.Discard, s)
				return
			}
			mux, err := dataplane.Accept(context.Background(), s, dataWindow, "allow")
			if err != nil {
				return
			}
			_ = mux.Serve(func(_ *pb.TCPData, s *dataplane.Session) {
				if r.takes.Load() {
					_ = s.Accept()
				}
				_, _ = io.Copy(s, s)
				_ = s.Close()
			})
		})
	}()
	t.Cleanup(func() {
		done, cancel := context.WithCancel(context.Background())
		cancel()
		_ = node.Drain(done)
		<-served
	})
	r.cfg = Config{RelayTLS: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
		DialRelay: func(context.Context, string) (net.Conn, error) {
			r.tcp.Add(1)
			return nil, &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("no TCP in this test")}
		}}
	return r
}

// ctx is a dial's context: its QUIC sockets are the relay's network's.
func (r *quicNF1Relay) ctx(t *testing.T) context.Context {
	return relaydial.WithUDP(t.Context(), func() net.PacketConn {
		return r.net.Listen(fmt.Sprintf("198.51.100.2:%d", 40000+r.socks.Add(1)))
	})
}

// TestNF1UpgradeOverQUIC: an nf1 data connection rides QUIC where UDP
// passes: the unchanged upgrade and mux on a quiclink session, a session
// through it, and its Close ends the session and the QUIC connection (the
// bubble fails on a goroutine left).
func TestNF1UpgradeOverQUIC(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		r := newQUICNF1Relay(t)
		d, err := NewDialer(r.cfg)
		if err != nil {
			t.Fatal(err)
		}
		defer d.Close() //nolint:errcheck
		l, _, err := nf1.Mint(quicNF1RelayAddr)
		if err != nil {
			t.Fatal(err)
		}
		mux, err := d.nf1Upgrade(r.ctx(t), l.Address(), false)
		if err != nil {
			t.Fatalf("nf1Upgrade over QUIC: %v", err)
		}
		if n := r.tcp.Load(); n != 0 {
			t.Errorf("%d TCP dials beside a QUIC connection that came up at once, want 0", n)
		}
		served := make(chan struct{})
		go func() { defer close(served); _ = mux.Serve(nil) }()
		s, err := mux.Open(&pb.TCPData{})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.Write([]byte("ping")); err != nil {
			t.Fatal(err)
		}
		got := make([]byte, 4)
		if _, err := io.ReadFull(s, got); err != nil || string(got) != "ping" {
			t.Fatalf("echo through the QUIC data connection: %q, %v", got, err)
		}
		_ = s.Close()
		_ = mux.Close()
		<-served
		<-r.ended // the relay's session ended with the data connection
	})
}

// TestNF1QUICDeathIsRemembered: a QUIC data connection whose UDP path died
// ends within the liveness bound, and the next data connection to that
// relay dials TCP at once: no QUIC attempt, no head start.
func TestNF1QUICDeathIsRemembered(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		r := newQUICNF1Relay(t)
		d, err := NewDialer(r.cfg)
		if err != nil {
			t.Fatal(err)
		}
		defer d.Close() //nolint:errcheck
		l, _, err := nf1.Mint(quicNF1RelayAddr)
		if err != nil {
			t.Fatal(err)
		}
		mux, err := d.nf1Upgrade(r.ctx(t), l.Address(), false)
		if err != nil {
			t.Fatalf("nf1Upgrade over QUIC: %v", err)
		}
		r.net.SetDown(true)
		down := time.Now()
		_ = mux.Serve(nil) // until the connection died
		if dead := time.Since(down); dead > 6*time.Second {
			t.Errorf("the data connection outlived its UDP path by %v, want within the liveness bound", dead)
		}
		_ = mux.Close()
		start := time.Now()
		if _, err := d.nf1Upgrade(r.ctx(t), l.Address(), false); err == nil {
			t.Fatal("nf1Upgrade with no path up succeeded")
		}
		if n, took := r.tcp.Load(), time.Since(start); n != 1 || took != 0 {
			t.Errorf("after the QUIC death: %d TCP dials after %v, want 1 at once", n, took)
		}
		if n := r.socks.Load(); n != 1 {
			t.Errorf("%d QUIC sockets opened, want 1 (none after the death)", n)
		}
		r.net.SetDown(false)
		<-r.ended
	})
}

// TestNF1QUICEndedBeforeTheAnswerFallsToTCP: a QUIC connection that came
// up and ended before the relay's answer to the upgrade is not the dial's
// error: TCP is tried, and its outcome stands.
func TestNF1QUICEndedBeforeTheAnswerFallsToTCP(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		r := newQUICNF1Relay(t)
		r.reset.Store(true)
		d, err := NewDialer(r.cfg)
		if err != nil {
			t.Fatal(err)
		}
		defer d.Close() //nolint:errcheck
		l, _, err := nf1.Mint(quicNF1RelayAddr)
		if err != nil {
			t.Fatal(err)
		}
		_, err = d.nf1Upgrade(r.ctx(t), l.Address(), false)
		if e, ok := errors.AsType[*Error](err); !ok || !e.Unopened || r.tcp.Load() != 1 {
			t.Fatalf("nf1Upgrade = %v after %d TCP dials, want TCP's dial error after 1", err, r.tcp.Load())
		}
		<-r.ended
	})
}

// TestNF1QUICThatNeverAnswersFallsToTCP: a relay's QUIC connection comes up
// and lives (its pings are answered), but nothing answers on its stream, be
// it the upgrade or the session's open. TCP is tried within the dial's bound
// where no session was asked for yet, and by the next dial in any case.
func TestNF1QUICThatNeverAnswersFallsToTCP(t *testing.T) {
	t.Parallel()
	for _, k := range []struct {
		name string
		mute bool          // no upgrade either
		tcp  int32         // TCP dials in the first dial
		took time.Duration // ... which takes no longer
	}{{"upgrade", true, 1, 6 * time.Second}, {"session", false, 0, 20 * time.Second}} {
		t.Run(k.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				r := newQUICNF1Relay(t)
				r.mute.Store(k.mute)
				d, err := NewDialer(r.cfg)
				if err != nil {
					t.Fatal(err)
				}
				defer d.Close() //nolint:errcheck
				l, _, err := nf1.Mint(quicNF1RelayAddr)
				if err != nil {
					t.Fatal(err)
				}
				dial := func() time.Duration {
					start := time.Now()
					ctx, cancel := context.WithTimeout(r.ctx(t), 20*time.Second)
					defer cancel()
					if _, _, err := d.nf1Open(ctx, l.Address(), true, false); err == nil {
						t.Fatal("a session of a relay that never answers")
					}
					return time.Since(start)
				}
				if took, n := dial(), r.tcp.Load(); took > k.took || n != k.tcp {
					t.Errorf("the first dial took %v and tried TCP %d times, want at most %v and %d", took, n, k.took, k.tcp)
				}
				if took, n := dial(), r.tcp.Load(); took > time.Second || n != k.tcp+1 {
					t.Errorf("the next dial took %v, %d TCP dials in all, want TCP at once", took, n)
				}
				<-r.ended
			})
		})
	}
}

// TestNF1SilentAgentKeepsQUIC: the relay answered a session over QUIC; a
// later one has no answer, as its agent is silent (a phone that suspended
// the app). The next dial is over QUIC again, never TCP.
func TestNF1SilentAgentKeepsQUIC(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		r := newQUICNF1Relay(t)
		d, err := NewDialer(r.cfg)
		if err != nil {
			t.Fatal(err)
		}
		defer d.Close() //nolint:errcheck
		l, _, err := nf1.Mint(quicNF1RelayAddr)
		if err != nil {
			t.Fatal(err)
		}
		for _, takes := range []bool{true, false, true} {
			r.takes.Store(takes)
			ctx, cancel := context.WithTimeout(r.ctx(t), 10*time.Second)
			ls, mux, err := d.nf1Open(ctx, l.Address(), true, false)
			cancel()
			if (err == nil) != takes {
				t.Fatalf("the agent answers: %v; the open: %v", takes, err)
			}
			if err == nil {
				d.dropMux(mux, false)
				_ = ls.Close()
			}
			<-r.ended
		}
		if n := r.tcp.Load(); n != 0 {
			t.Errorf("%d TCP dials, want none: the relay answers over QUIC", n)
		}
	})
}

// TestNF1RelayAddress: an address's relay is a name or an IP address, with or
// without its port.
func TestNF1RelayAddress(t *testing.T) {
	t.Parallel()
	d := &Dialer{}
	for relay, want := range map[string]string{
		"relay.example": "relay.example:443", "relay.example:8443": "relay.example:8443", "192.0.2.1": "192.0.2.1:443",
		"[::1]": "[::1]:443", "[::1]:8443": "[::1]:8443", "[2001:db8::1]": "[2001:db8::1]:443",
	} {
		l, _, err := nf1.Mint(relay)
		if err != nil {
			t.Fatal(relay, err)
		}
		if got := d.nf1HostPort(l.Address()); got != want {
			t.Errorf("%s is dialled at %s, want %s", relay, got, want)
		}
	}
}
