// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package nfnet

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nfltr/link"
	"github.com/nfltr/link/peerlink"
	"github.com/nfltr/link/peerlink/quiclink"
	"github.com/nfltr/nfltr/relay/client/agent"
	"github.com/nfltr/nfltr/relay/client/internal/quicfirst"
	"github.com/nfltr/nfltr/relay/client/internal/relaydial"
	"github.com/nfltr/nfltr/relay/proto/wire/dataplane"
	"github.com/nfltr/quic-go"
)

// An nf1 data connection's leg to the relay rides QUIC where UDP passes
// (its congestion control and loss recovery are ours, not a middlebox's
// TCP), TCP else. Each data connection is dialled by a race, the agent
// link's rule (RFC 8305 section 5): QUIC at once, TCP after
// quicfirst.HeadStart or as soon as QUIC failed (at once while a QUIC
// dial on that network that TCP outran is still unanswered: a network
// that drops UDP silently costs one head start, not one per dial); the
// first up wins, except that TCP up first waits quicfirst.Grace for QUIC
// (not beside an unanswered QUIC dial, as above), and
// the other is closed before the upgrade request is sent on it, so the
// relay never sees two data connections of one race. A network where
// QUIC's dial failed, or a QUIC data connection's path died, goes straight
// to TCP for quicfirst.FailureTTL (the memory the agent link shares); a
// relay that refused QUIC was reached over UDP and is not remembered.

// The QUIC data connection's session window starts at nf1QUICWindow and
// grows to nf1QUICMaxWindow while its reader keeps up (quiclink's
// auto-tuning): the mux's credit window above it is dataWindow (4 MiB), so
// 16 MiB never holds a session back (4 MiB a round trip is 26 MB/s at
// 150 ms), and a stalled reader's stays small.
const (
	nf1QUICWindow    = 1 << 20
	nf1QUICMaxWindow = 16 << 20
)

// nf1QUICDialBound bounds a data connection's QUIC dial (the handshake and
// the session): a dial TCP outran goes on until it, so that a network that
// drops UDP silently is remembered and the next dial skips the head start.
const nf1QUICDialBound = 5 * time.Second

// errQUICRefused marks a QUIC dial the relay answered and refused (it
// serves no data connections over QUIC): UDP passes, nothing to remember.
var errQUICRefused = errors.New("the relay refused the QUIC data connection")

// relayRace is one data connection's dial to its relay.
type relayRace struct {
	quic func(context.Context) (net.Conn, error) // nil: TCP only
	tcp  func(context.Context) (net.Conn, error)
	life context.Context // the Dialer's: ends a QUIC dial that TCP outran
	// failures remembers, under key (the network), that QUIC failed there;
	// key "": nothing is remembered.
	failures *sync.Map
	key      string
}

// dial runs the race under ctx. A QUIC failure is never its error while
// TCP can be tried: with both failing, TCP's stands.
func (r relayRace) dial(ctx context.Context) (net.Conn, error) {
	if r.quic == nil || r.key != "" && quicfirst.FailedRecently(r.failures, r.key) {
		return r.tcp(ctx)
	}
	type result struct {
		nc  net.Conn
		err error
	}
	qch, tch := make(chan result, 1), make(chan result, 1)
	qctx, qcancel := context.WithTimeout(r.life, nf1QUICDialBound)
	stop := context.AfterFunc(ctx, qcancel) // while the race runs, the caller's end is QUIC's too
	headStart := quicfirst.HeadStart
	if quicfirst.Unanswered(r.failures, r.key) {
		headStart = 0 // TCP outran another dial's QUIC there, still unanswered: nothing to wait for
	}
	began := time.Now()
	go func() {
		nc, err := r.quic(qctx)
		// a dial cut short (the caller's end, the Dialer's Close) says
		// nothing of the network
		if err != nil && r.key != "" && !errors.Is(err, errQUICRefused) && !errors.Is(qctx.Err(), context.Canceled) {
			quicfirst.Failed(r.failures, r.key, began)
		}
		qcancel()
		qch <- result{nc, err}
	}()
	tctx, tcancel := context.WithCancel(ctx)
	defer tcancel()
	head := time.NewTimer(headStart)
	defer head.Stop()
	started := false
	var tcpAt time.Time // when TCP's dial started
	startTCP := func() {
		started, tcpAt = true, time.Now()
		go func() {
			nc, err := r.tcp(tctx)
			tch <- result{nc, err}
		}()
	}
	var q, t *result
	var grace <-chan time.Time // TCP is up, and waits for QUIC until then
	waited := headStart == 0   // TCP waits for QUIC no longer
	for {
		select {
		case <-grace:
			waited = true
		case <-head.C:
			startTCP()
		case x := <-qch:
			q = &x
			if x.err != nil && t == nil && head.Stop() { // TCP at once
				startTCP()
			}
		case x := <-tch:
			t = &x
		}
		switch {
		case q != nil && q.err == nil:
			stop()
			if t != nil && t.err == nil {
				_ = t.nc.Close()
			}
			if started && t == nil { // TCP's connection, if its dial was under way
				go func() {
					if x := <-tch; x.err == nil {
						_ = x.nc.Close()
					}
				}()
			}
			return q.nc, nil
		case t != nil && t.err == nil && q == nil && !waited:
			g := time.NewTimer(quicfirst.Grace(time.Since(tcpAt)))
			defer g.Stop()
			grace = g.C
		case t != nil && t.err == nil:
			stop() // QUIC's dial goes on to its bound: failing, it is remembered
			if q == nil {
				ended := quicfirst.Outrun(r.failures, r.key)
				go func() {
					x := <-qch
					ended()
					if x.err == nil {
						_ = x.nc.Close()
					}
				}()
			}
			return t.nc, nil
		case q != nil && t != nil:
			stop()
			return nil, t.err
		}
	}
}

// nf1Race is the race of a data connection to the relay at hostport;
// proxy is the HTTP proxy the environment names for it. QUIC is not tried
// to a plaintext relay (QUIC is TLS only), where a proxy is the way out,
// or through Config.DialRelay (the caller's own way there) unless ctx
// carries a test's network (relaydial.WithUDP: the QUIC sockets are its,
// the relay named by its address, and the failures remembered are this
// Dialer's own, not the process's) or a test relay's QUIC port.
func (d *Dialer) nf1Race(ctx context.Context, hostport string, proxy *url.URL) relayRace {
	r := relayRace{life: d.life, failures: &quicfirst.Failures, tcp: func(ctx context.Context) (net.Conn, error) {
		nc, err := d.dialRelay(ctx, hostport)
		if err != nil || d.cfg.Plaintext {
			return nc, err
		}
		tc := tls.Client(nc, d.nf1TLS(hostport))
		if err := tc.HandshakeContext(ctx); err != nil {
			_ = nc.Close()
			return nil, err
		}
		return tc, nil
	}}
	// A test's relay with a QUIC port (relaydial.WithRelayQUIC): raced
	// though its TCP side is plaintext, and by the session's later opens
	// too (a re-attach's context is not the dial's).
	if q, udp := relaydial.RelayQUICFrom(ctx); q != nil {
		d.testQUIC.CompareAndSwap(nil, &testQUIC{q, udp})
	}
	if dev := agent.DeviceNetFrom(ctx); dev != nil && (d.testQUIC.Load() != nil || relaydial.UDPFrom(ctx) != nil) {
		dev.ForgetQUIC(&d.quicFailed)
	}
	if t := d.testQUIC.Load(); t != nil {
		r.failures, r.key = &d.quicFailed, t.Addr
		r.quic = func(ctx context.Context) (net.Conn, error) {
			return d.nf1QUIC(ctx, t.Addr, t.TLS, t.udp, r.failures, r.key)
		}
		return r
	}
	udp := relaydial.UDPFrom(ctx)
	if d.cfg.Plaintext || proxy != nil || d.cfg.DialRelay != nil && udp == nil {
		return r
	}
	if udp != nil {
		if _, err := netip.ParseAddrPort(hostport); err != nil {
			return r
		}
		r.failures, r.key = &d.quicFailed, hostport
	} else if at, err := d.names.Resolve(ctx, hostport); err == nil {
		r.key = quicfirst.NetworkKey(at.Addr().String(), int(at.Port()))
	}
	r.quic = func(ctx context.Context) (net.Conn, error) {
		return d.nf1QUIC(ctx, hostport, d.nf1TLS(hostport), udp, r.failures, r.key)
	}
	return r
}

// testQUIC is a test relay's QUIC port and the sockets to dial it from.
type testQUIC struct {
	*relaydial.RelayQUIC
	udp relaydial.UDP
}

// nf1QUIC makes the QUIC side's connection to the relay at hostport: a
// quiclink session (dataplane.ConnectProto) on a QUIC connection and a
// Node of its own, which end with it; the upgrade runs on it as on a TLS
// connection. Its liveness is link.LivenessFast: a UDP path that died
// ends it within 4.5 s, and is remembered in failures under key, so the
// session's re-attach (or the caller's next dial) goes to TCP at once.
func (d *Dialer) nf1QUIC(ctx context.Context, hostport string, tc *tls.Config, udp relaydial.UDP, failures *sync.Map, key string) (net.Conn, error) {
	tc = tc.Clone()
	tc.MinVersion = tls.VersionTLS13
	tc.NextProtos = []string{dataplane.ConnectALPN}
	var q atomic.Pointer[quic.Conn]
	var reached atomic.Bool // the relay answered: its refusal is no UDP failure
	n, err := quiclink.New(quiclink.Config{
		Dial: func(ctx context.Context, _ string, qc *quic.Config) (*quic.Conn, error) {
			c, err := d.dialQUIC(ctx, udp, hostport, tc, qc)
			reached.Store(err == nil || remoteEnd(err))
			q.Store(c)
			return c, err
		},
		Liveness:  link.LivenessFast,
		Window:    nf1QUICWindow,
		MaxWindow: nf1QUICMaxWindow,
	})
	if err != nil {
		return nil, err
	}
	s, err := n.Open(ctx, hostport, []byte(dataplane.ConnectProto))
	if err != nil {
		drainNow(n)
		if reached.Load() {
			err = errors.Join(errQUICRefused, err)
		}
		return nil, err
	}
	return &quicConn{Session: s, n: n, q: q.Load(), failures: failures, key: key, began: time.Now()}, nil
}

// remoteEnd reports whether err is the relay's own answer.
func remoteEnd(err error) bool {
	var ae *quic.ApplicationError
	var te *quic.TransportError
	return errors.As(err, &ae) && ae.Remote || errors.As(err, &te) && te.Remote
}

// dialQUIC is quic.DialAddr to the relay's known address (names), or, on a
// test's network, from a socket of it that closes with the connection.
func (d *Dialer) dialQUIC(ctx context.Context, udp relaydial.UDP, hostport string, tc *tls.Config, qc *quic.Config) (*quic.Conn, error) {
	if udp == nil {
		at, err := d.names.Resolve(ctx, hostport)
		if err != nil {
			return nil, err
		}
		c, err := quic.DialAddr(ctx, at.String(), tc, qc)
		if err != nil && !remoteEnd(err) && !errors.Is(ctx.Err(), context.Canceled) {
			d.names.Failed(hostport, at)
		}
		return c, err
	}
	ap, err := netip.ParseAddrPort(hostport)
	if err != nil {
		return nil, err
	}
	pc := udp()
	c, err := quic.Dial(ctx, pc, net.UDPAddrFromAddrPort(ap), tc, qc)
	if err != nil {
		_ = pc.Close()
		return nil, err
	}
	context.AfterFunc(c.Context(), func() { _ = pc.Close() })
	return c, nil
}

// quicConn is a data connection over QUIC: its Close (the mux's) resets
// the session and closes its QUIC connection, as closing a TCP one ends
// both.
type quicConn struct {
	peerlink.Session
	n        *quiclink.Node
	q        *quic.Conn // n's one
	once     sync.Once
	failures *sync.Map // where a path that died is remembered, under key ("": not)
	key      string
	began    time.Time
}

// Read notes a connection that ended because nothing arrived (quiclink's
// liveness, QUIC's idle timeout): its network's UDP failed. Here, at the
// mux's read, and not at the connection's end: whoever re-opens on that
// error finds it remembered.
func (c *quicConn) Read(p []byte) (int, error) {
	n, err := c.Session.Read(p)
	var ae *quic.ApplicationError
	var idle *quic.IdleTimeoutError
	if err != nil && c.key != "" && (errors.As(err, &idle) || errors.As(err, &ae) && !ae.Remote && ae.ErrorCode == quiclink.CodeDeadPeer) {
		quicfirst.Failed(c.failures, c.key, c.began)
	}
	return n, err
}

func (c *quicConn) Close() error {
	err := c.Session.Reset()
	c.once.Do(func() { drainNow(c.n) })
	return err
}

// drainNow closes n's connection at once.
func drainNow(n *quiclink.Node) {
	done, cancel := context.WithCancel(context.Background())
	cancel()
	_ = n.Drain(done)
}
