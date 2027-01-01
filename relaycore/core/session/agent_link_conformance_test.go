// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package session

import (
	"context"
	"crypto/tls"
	"io"
	"log/slog"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/link"
	"github.com/nfltr/link/peerlink"
	"github.com/nfltr/link/peerlink/peerlinktest"
	"github.com/nfltr/link/peerlink/quiclink"
	"github.com/nfltr/link/simnet"
	"github.com/nfltr/nfltr/internal/platform/stalltest"
	"github.com/nfltr/nfltr/relay/proto/wire/dataplane"
	"github.com/nfltr/nfltr/relaycore/internal/platform/testcert"
	"github.com/nfltr/nfltr/relaycore/platform/connlimit"
	"github.com/nfltr/quic-go"
)

// agentLinkTestToken binds the conformance pairs' agent (a primary stream
// that exists only in the dispatcher's table).
const agentLinkTestToken = "conformance-token"

func newTestAgentLink(t *testing.T) *agentLink {
	t.Helper()
	d := NewTCPDispatcher(slog.New(slog.DiscardHandler), nil, nil)
	d.bound[agentLinkTestToken] = &tcpAgentStream{agent: "agent", token: agentLinkTestToken}
	return newAgentLink(d, &net.TCPAddr{})
}

// TestAgentLinkConformanceTCP runs peerlink's suite with the relay's TCP
// agent-link Node as A (it opens sessions on the connections B dialled)
// and an agent's Node as B: the magic after the dial, the bind token in
// the hello, liveness default.
func TestAgentLinkConformanceTCP(t *testing.T) {
	t.Parallel()
	peerlinktest.Run(t, func(t *testing.T) peerlinktest.Pair {
		l := newTestAgentLink(t)
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ln.Close() })
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go func() { // as route does on the agent port, deadline included:
					// a connection the proxy cut or black-holed before the
					// magic must not block here past the test (leakcheck)
					_ = c.SetReadDeadline(time.Now().Add(DataPlaneSniffTimeout))
					head := make([]byte, len(dataplane.AgentLinkMagic))
					if _, err := io.ReadFull(c, head); err != nil || string(head) != dataplane.AgentLinkMagic {
						_ = c.Close()
						return
					}
					_ = c.SetReadDeadline(time.Time{})
					l.serveConn(c)
				}()
			}
		}()
		px := peerlinktest.NewProxy(t, ln.Addr().String())
		b := mustNode(peerlink.New(peerlink.Config{
			Dial: func(ctx context.Context, _ string) (net.Conn, error) {
				nc, err := (&net.Dialer{}).DialContext(ctx, "tcp", px.Addr())
				if err == nil {
					_, err = nc.Write([]byte(dataplane.AgentLinkMagic))
				}
				return nc, err
			},
			Connect: []string{"relay"},
			Link:    link.Config{Auth: dataplane.BindToken(agentLinkTestToken), Liveness: link.LivenessDefault},
			Pool:    link.PoolConfig{Min: 1},
		}))
		return peerlinktest.Pair{
			A: l.tcp, B: b, AName: "relay", BName: agentLinkTestToken, Reverse: true,
			DeadAfter: b.DeadAfter(),
			BlackHole: px.BlackHole, Cut: px.Cut, Throttle: px.Throttle,
		}
	})
}

// TestAgentLinkConformanceQUIC is the suite with the relay's QUIC Node as
// A (peers named by the hello on their first stream) and an agent's
// quiclink Node as B.
func TestAgentLinkConformanceQUIC(t *testing.T) {
	t.Parallel()
	cert := testcert.Generate(t)
	peerlinktest.Run(t, func(t *testing.T) peerlinktest.Pair {
		l := newTestAgentLink(t)
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = pc.Close() })
		// Through the per-source packet filter, loopback not exempt, as
		// AgentLinkQUIC wraps the relay's socket: quic-go keeps its
		// batched reads through it.
		pc = connlimit.WrapPacketConn(pc, connlimit.PacketConfig{Listener: "test", Rate: 1e9, Burst: 1e9})
		if err := l.listenQUIC(pc, &tls.Config{Certificates: []tls.Certificate{cert}}); err != nil {
			t.Fatal(err)
		}
		px := peerlinktest.NewUDPProxy(t, pc.LocalAddr().String())
		b := mustNode(quiclink.New(quiclink.Config{
			Dial: func(ctx context.Context, _ string, qc *quic.Config) (*quic.Conn, error) {
				tc := &tls.Config{InsecureSkipVerify: true, NextProtos: []string{quiclink.ALPNEndAck}} //nolint:gosec // test-only self-signed relay cert
				return dialAgentLinkQUIC(ctx, px.Addr(), tc, qc, agentLinkTestToken)
			},
			Connect:  []string{"relay"},
			Liveness: link.LivenessDefault,
		}))
		return peerlinktest.Pair{
			A: l.quic, B: b, AName: "relay", BName: agentLinkTestToken, Reverse: true,
			DeadAfter: max(l.quic.DeadAfter(), b.DeadAfter()),
			BlackHole: px.BlackHole, Cut: px.Cut, Throttle: px.Throttle,
		}
	})
}

// dialAgentLinkQUIC dials as the agent does: QUIC, then the token's hello
// on the first stream.
func dialAgentLinkQUIC(ctx context.Context, addr string, tc *tls.Config, qc *quic.Config, token string) (*quic.Conn, error) {
	q, err := quic.DialAddr(ctx, addr, tc, qc)
	if err != nil {
		return nil, err
	}
	return helloAgentLinkQUIC(ctx, q, token)
}

// helloAgentLinkQUIC sends the token's hello on q's first stream, as the
// agent does once its QUIC connection is up.
func helloAgentLinkQUIC(ctx context.Context, q *quic.Conn, token string) (*quic.Conn, error) {
	st, err := q.OpenStreamSync(ctx)
	if err == nil {
		_ = stalltest.SetDeadline(st, 5*time.Second)
		err = dataplane.WriteLinkHello(st, token)
		_ = st.Close()
	}
	if err != nil {
		_ = q.CloseWithError(0, "")
		return nil, err
	}
	return q, nil
}

// TestAgentLinkRefusesUnknownToken: neither transport binds a token no
// primary issued.
func TestAgentLinkRefusesUnknownToken(t *testing.T) {
	t.Parallel()
	l := newTestAgentLink(t)
	if _, err := l.verify("nope"); err == nil {
		t.Fatal("unknown token verified")
	}
	if _, err := (agentLinkTokens{l}).Verify(context.Background(), tls.ConnectionState{}, link.MethodToken, []byte("nope")); err == nil {
		t.Fatal("TCP: unknown token verified")
	}
	cert := testcert.Generate(t)
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if err := l.listenQUIC(pc, &tls.Config{Certificates: []tls.Certificate{cert}}); err != nil {
		t.Fatal(err)
	}
	go func() { _ = l.serveQUIC() }()
	t.Cleanup(func() {
		done, cancel := context.WithCancel(context.Background())
		cancel()
		_ = l.quic.Drain(done)
	})
	ctx, cancel := stalltest.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	tc := &tls.Config{InsecureSkipVerify: true, NextProtos: []string{quiclink.ALPNEndAck}} //nolint:gosec // test-only self-signed relay cert
	if _, err := dialAgentLinkQUIC(ctx, pc.LocalAddr().String(), tc, l.quic.QUICConfig(), "nope"); err == nil {
		t.Fatal("QUIC: unknown token bound")
	}
}

// TestAgentLinkQUICEndAckInterop: the relay's QUIC
// agent link negotiates quiclink.ALPNEndAck and the relay's
// CloseWriteSync waits for the agent's acknowledgement, the session's
// bytes and half close crossing.
func TestAgentLinkQUICEndAckInterop(t *testing.T) {
	t.Parallel()
	cert := testcert.Generate(t)
	for _, c := range []struct {
		name  string
		offer []string
		want  string
	}{
		{"agent", []string{quiclink.ALPNEndAck}, quiclink.ALPNEndAck},
	} {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				n := simnet.NewDatagrams(1, simnet.DatagramFaults{Delay: time.Millisecond})
				l := simAgentLinkQUIC(t, n, cert)
				tr := simQUICTransport(t, n, simAgentAddr)
				negotiated := make(chan string, 1)
				b := mustNode(quiclink.New(quiclink.Config{
					Dial: func(ctx context.Context, _ string, qc *quic.Config) (*quic.Conn, error) {
						tc := &tls.Config{InsecureSkipVerify: true, NextProtos: c.offer} //nolint:gosec // test-only self-signed relay cert
						q, err := tr.Dial(ctx, simRelayAddr, tc, qc)
						if err == nil {
							q, err = helloAgentLinkQUIC(ctx, q, agentLinkTestToken)
						}
						if err == nil {
							select {
							case negotiated <- q.ConnectionState().TLS.NegotiatedProtocol:
							default:
							}
						}
						return q, err
					},
					Connect:  []string{"relay"},
					Liveness: link.LivenessDefault,
				}))
				go func() {
					_ = b.Serve(func(_ string, _ []byte, s peerlink.Session) { // an echo
						defer s.Close() //nolint:errcheck
						_, _ = io.Copy(s, s)
						_ = s.CloseWrite()
					})
				}()
				t.Cleanup(func() {
					done, cancel := context.WithCancel(context.Background())
					cancel()
					_ = b.Drain(done)
				})
				select {
				case got := <-negotiated:
					if got != c.want {
						t.Fatalf("negotiated %q, want %q", got, c.want)
					}
				case <-time.After(10 * time.Second):
					t.Fatal("the agent never connected")
				}
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				var s peerlink.Session
				for s == nil {
					var err error
					if s, err = l.quic.Open(ctx, agentLinkTestToken, []byte("echo")); err != nil {
						if ctx.Err() != nil {
							t.Fatal(err)
						}
						time.Sleep(time.Millisecond) // the bind may lag the agent's dial
					}
				}
				defer s.Close() //nolint:errcheck
				ea, ok := s.(interface {
					CloseWriteSync() error
				})
				if !ok {
					t.Fatalf("the relay's session %T is no quiclink session", s)
				}
				if _, err := s.Write([]byte("ping")); err != nil {
					t.Fatal(err)
				}
				if err := ea.CloseWriteSync(); err != nil {
					t.Fatalf("CloseWriteSync: %v", err)
				}
				if got, err := io.ReadAll(s); err != nil || string(got) != "ping" {
					t.Fatalf("echo %q, %v", got, err)
				}
			})
		})
	}
}

// simRelayAddr and simAgentAddr are the relay's and an agent's sockets on
// a simnet network.
var (
	simRelayAddr = &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 4433}
	simAgentAddr = &net.UDPAddr{IP: net.IPv4(127, 0, 0, 2), Port: 50000}
)

// simUDP is a simnet socket whose address is a *net.UDPAddr (listenQUIC
// takes its port); simnet routes by its String.
type simUDP struct {
	*simnet.Socket
	addr *net.UDPAddr
}

func (s simUDP) LocalAddr() net.Addr { return s.addr }

// ReadFrom names the sender by a *net.UDPAddr, as a kernel socket does
// (stunserve.Answer answers only UDP addresses).
func (s simUDP) ReadFrom(b []byte) (int, net.Addr, error) {
	n, a, err := s.Socket.ReadFrom(b)
	if a != nil {
		if ua, rerr := net.ResolveUDPAddr("udp", a.String()); rerr == nil {
			return n, ua, err
		}
	}
	return n, a, err
}

func listenSimUDP(t *testing.T, n *simnet.Datagrams, addr *net.UDPAddr) net.PacketConn {
	t.Helper()
	s := n.Listen(addr.String())
	t.Cleanup(func() { _ = s.Close() })
	return simUDP{s, addr}
}

// simAgentLinkQUIC is the relay's QUIC agent link serving on n at
// simRelayAddr (n runs in the caller's synctest bubble); it drains at the
// test's end.
func simAgentLinkQUIC(t *testing.T, n *simnet.Datagrams, cert tls.Certificate) *agentLink {
	t.Helper()
	l := newTestAgentLink(t)
	if err := l.listenQUIC(listenSimUDP(t, n, simRelayAddr), &tls.Config{Certificates: []tls.Certificate{cert}}); err != nil {
		t.Fatal(err)
	}
	served := make(chan struct{})
	go func() { defer close(served); _ = l.serveQUIC() }()
	t.Cleanup(func() {
		done, cancel := context.WithCancel(context.Background())
		cancel()
		_ = l.quic.Drain(done)
		<-served
	})
	return l
}

// simQUICTransport is a QUIC transport on n's socket at addr.
func simQUICTransport(t *testing.T, n *simnet.Datagrams, addr *net.UDPAddr) *quic.Transport {
	t.Helper()
	tr := &quic.Transport{Conn: listenSimUDP(t, n, addr)}
	t.Cleanup(func() { _ = tr.Close() })
	return tr
}
