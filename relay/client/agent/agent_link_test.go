// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/link"
	"github.com/nfltr/link/peerlink"
	"github.com/nfltr/link/peerlink/quiclink"
	"github.com/nfltr/link/simnet"
	"github.com/nfltr/nfltr/internal/platform/stalltest"
	"github.com/nfltr/nfltr/relay/client/internal/quicfirst"
	"github.com/nfltr/nfltr/relay/client/internal/quicfirst/quicfirsttest"
	"github.com/nfltr/nfltr/relay/proto/pb"
	"github.com/nfltr/nfltr/relay/proto/wire/dataplane"
	"github.com/nfltr/quic-go"
	"google.golang.org/grpc/metadata"
)

const testLinkToken = "tok-agent-link"

// fakeLinkRelay is the relay's side of the agent link as nfltr-relay
// runs it: a peerlink.Node taking TCP connections that start with the
// magic, and a quiclink.Node naming peers by their hello; both open
// sessions on the connections the agent dialled.
type fakeLinkRelay struct {
	tcp         *peerlink.Node
	quic        *quiclink.Node
	tcpLn       *memListener      // the TCP side's connections
	udp         *simnet.Datagrams // the QUIC side's network
	udpAddr     *net.UDPAddr      // the relay's socket on it
	udpFailures sync.Map          // its dialers' QUIC failures per network (quicfirst.NetworkKey: the local IP, shared by every test)
	transports  []*quic.Transport // the agents' QUIC sockets (under tcpMu), closed at the end
	clientTC    *tls.Config
	accepted    atomic.Int32 // agent-link connections taken, both transports
	refuse      atomic.Int32 // QUIC connections still to refuse, as another replica does
	slowRefusal atomic.Int64 // how long a refusal takes, as a loaded machine's does

	poolFull atomic.Bool // the relay's QUIC pool holds no more connections: each is refused before its handshake

	refuseTCP atomic.Bool // TCP connections are refused, as another replica does
	tcpMu     sync.Mutex
	tcpConns  []net.Conn    // the TCP connections taken
	tcpDown   chan struct{} // one per TCP agent-link connection that ended, as the relay's Node saw it
	quicBound atomic.Int32  // agent-link QUIC connections it bound
}

// downObserver tells the fake relay a TCP agent-link connection ended.
type downObserver struct {
	link.NopObserver
	r *fakeLinkRelay
}

func (o downObserver) ConnDown(link.Identity, error) {
	select {
	case o.r.tcpDown <- struct{}{}:
	default:
	}
}

// cutTCP closes every TCP agent-link connection the relay took, as a lost
// connection (the relay's replica leaving, the network) ends it.
func (r *fakeLinkRelay) cutTCP() {
	r.tcpMu.Lock()
	defer r.tcpMu.Unlock()
	for _, c := range r.tcpConns {
		_ = c.Close()
	}
	r.tcpConns = nil
}

// chanListener hands route's connections to the TCP Node.
type chanListener struct {
	conns chan net.Conn
	addr  net.Addr
	done  chan struct{}
}

func (l *chanListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}
func (l *chanListener) Close() error   { close(l.done); return nil }
func (l *chanListener) Addr() net.Addr { return l.addr }

type tokenVerifier struct{}

func (tokenVerifier) Hello(context.Context, tls.ConnectionState) (byte, []byte, error) {
	return 0, nil, errors.New("not dialled")
}
func (tokenVerifier) Verify(_ context.Context, _ tls.ConnectionState, m byte, p []byte) (link.Identity, error) {
	if m != link.MethodToken || string(p) != testLinkToken {
		return link.Identity{}, errors.New("unknown token")
	}
	return link.Identity{Subject: "agent"}, nil
}

func newFakeLinkRelay(t *testing.T) *fakeLinkRelay {
	return newFakeLinkRelayALPNs(t, agentLinkALPNs(false))
}

// linkPorts numbers the fake relays' and agents' UDP ports: unique in the
// process.
var linkPorts atomic.Int32

func nextLinkPort() int { return 20000 + int(linkPorts.Add(1)) }

// newFakeLinkRelayALPNs is newFakeLinkRelay whose QUIC side offers alpns.
// It runs in memory, for a synctest bubble: TLS over a memListener, QUIC
// over link's simnet.Datagrams (r.udp; the agent's QUIC dials from a
// socket of it, QUICDialer.Transport).
func newFakeLinkRelayALPNs(t *testing.T, alpns []string) *fakeLinkRelay {
	t.Helper()
	cert, _, err := generateSelfSignedCert("relay.test")
	if err != nil {
		t.Fatal(err)
	}
	stc := &tls.Config{Certificates: []tls.Certificate{*cert}, MinVersion: tls.VersionTLS13}
	leaf, _ := x509.ParseCertificate(cert.Certificate[0])
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	r := &fakeLinkRelay{clientTC: &tls.Config{RootCAs: pool, ServerName: leaf.DNSNames[0], MinVersion: tls.VersionTLS13},
		tcpDown: make(chan struct{}, 16), udp: simnet.NewDatagrams(1, simnet.DatagramFaults{}), tcpLn: newMemListener()}

	ln := tls.NewListener(r.tcpLn, stc)
	cl := &chanListener{conns: make(chan net.Conn), addr: ln.Addr(), done: make(chan struct{})}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				magic := make([]byte, len(dataplane.AgentLinkMagic))
				if _, err := io.ReadFull(c, magic); err != nil || string(magic) != dataplane.AgentLinkMagic {
					_ = c.Close()
					return
				}
				if r.refuseTCP.Load() {
					_ = c.Close()
					return
				}
				r.accepted.Add(1)
				r.tcpMu.Lock()
				r.tcpConns = append(r.tcpConns, c)
				r.tcpMu.Unlock()
				select {
				case cl.conns <- c:
				case <-cl.done:
					_ = c.Close()
				}
			}()
		}
	}()
	r.tcp = mustNode(peerlink.New(peerlink.Config{Listener: cl, Link: link.Config{Auth: tokenVerifier{}}, Observer: func(string) link.Observer { return downObserver{r: r} }}))

	r.udpAddr = &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: nextLinkPort()}
	pc := r.udp.Listen(r.udpAddr.String())
	qtc := stc.Clone()
	qtc.NextProtos = alpns
	qtr := &quic.Transport{Conn: pc, ConnContext: func(ctx context.Context, _ *quic.ClientInfo) (context.Context, error) {
		if r.poolFull.Load() {
			return nil, errors.New("the pool is full")
		}
		return ctx, nil
	}}
	r.transports = append(r.transports, qtr)
	r.quic = mustNode(quiclink.New(quiclink.Config{Transport: qtr, TLS: qtc, ServedPeer: func(q *quic.Conn) (string, error) {
		ctx, cancel := stalltest.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		st, err := q.AcceptStream(ctx)
		if err != nil {
			return "", err
		}
		defer st.Close() //nolint:errcheck
		tok, err := dataplane.ReadLinkHello(st)
		if err == nil && r.refuse.Add(-1) >= 0 {
			bubbleSleep(time.Duration(r.slowRefusal.Load()))
			_ = q.CloseWithError(0x2, "no tcp stream of this agent to bind to")
			return "", errors.New("refused")
		}
		ok := err == nil && tok == testLinkToken
		_ = dataplane.AnswerLinkHello(st, ok)
		if !ok {
			return "", errors.New("unknown token")
		}
		r.accepted.Add(1)
		r.quicBound.Add(1)
		return "agent", nil
	}}))
	go func() { _ = r.tcp.Serve(func(_ string, _ []byte, s peerlink.Session) { _ = s.Close() }) }()
	go func() { _ = r.quic.Serve(func(_ string, _ []byte, s peerlink.Session) { _ = s.Close() }) }()
	t.Cleanup(func() {
		done, cancel := context.WithCancel(context.Background())
		cancel()
		_ = r.tcp.Drain(done)
		_ = r.quic.Drain(done)
		_ = ln.Close()
		_ = pc.Close()
		r.tcpMu.Lock()
		trs := r.transports
		r.tcpMu.Unlock()
		for _, tr := range trs {
			_ = tr.Close()
		}
	})
	return r
}

// dialer is the agent's RelayDialer toward r: TLS over r's memListener,
// QUIC from a socket of r's network of its own.
func (r *fakeLinkRelay) dialer(transport string) RelayDialer {
	sock := r.udp.Listen(net.JoinHostPort("127.0.0.1", strconv.Itoa(nextLinkPort())))
	tr := &quic.Transport{Conn: sock}
	r.tcpMu.Lock()
	r.transports = append(r.transports, tr)
	r.tcpMu.Unlock()
	return RelayDialer{
		Data: func(ctx context.Context) (net.Conn, error) {
			c, err := r.tcpLn.DialContext(ctx, "tcp", "relay")
			if err != nil {
				return nil, err
			}
			tc := tls.Client(c, r.clientTC)
			if err := tc.HandshakeContext(ctx); err != nil {
				_ = c.Close()
				return nil, err
			}
			return tc, nil
		},
		QUIC:      &QUICDialer{Host: "127.0.0.1", TLS: r.clientTC, Transport: tr, failures: &r.udpFailures},
		Transport: transport,
		Liveness:  link.LivenessFast,
	}
}

// won returns the relay's Link of the transport the agent's link came up
// on, as the agent reports it (its "agent link connected" record on the
// logger linkWinner made): TransportAuto races QUIC and TCP, and either
// wins under load. (Probing the relay's Links instead took a QUIC loser
// the relay had accepted, before the agent closed it, for the winner.)
func (r *fakeLinkRelay) won(t *testing.T, winner <-chan string) peerlink.Link {
	t.Helper()
	select {
	case transport := <-winner:
		if transport == TransportQUIC {
			return r.quic
		}
		return r.tcp
	case <-bubbleAfter(10 * time.Second):
		t.Fatal("the agent's link came up on neither transport")
		return nil
	}
}

// linkWinner is a logger for the agent and the transport of each agent
// link it connects, in order.
func linkWinner() (*slog.Logger, <-chan string) {
	h := winnerHandler{Handler: slog.Default().Handler(), ch: make(chan string, 16)}
	return slog.New(h), h.ch
}

type winnerHandler struct {
	slog.Handler
	ch chan string
}

func (h winnerHandler) Handle(ctx context.Context, r slog.Record) error {
	if r.Message == "agent link connected" {
		r.Attrs(func(a slog.Attr) bool {
			if a.Key == "transport" {
				h.ch <- a.Value.String()
			}
			return true
		})
	}
	return h.Handler.Handle(ctx, r)
}

func (h winnerHandler) WithAttrs(as []slog.Attr) slog.Handler {
	return winnerHandler{Handler: h.Handler.WithAttrs(as), ch: h.ch}
}

func (h winnerHandler) WithGroup(name string) slog.Handler {
	return winnerHandler{Handler: h.Handler.WithGroup(name), ch: h.ch}
}

// open opens a session to the agent on whichever Link has its connection.
func (r *fakeLinkRelay) open(t *testing.T, node peerlink.Link, open *pb.TCPData) net.Conn {
	t.Helper()
	h, err := dataplane.OpenHeader(open)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := stalltest.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	s, err := node.Open(ctx, "agent", h)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() }) // a refused one too (link debug mode reports it)
	return s
}

// wsBackend answers an upgrade with 101 and echoes the switched bytes, in
// memory (in a synctest bubble).
func wsBackend(t *testing.T) *memListener {
	return memHTTPServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Upgrade") == "" {
			_, _ = io.WriteString(w, "plain "+r.URL.Path)
			return
		}
		conn, brw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer conn.Close() //nolint:errcheck
		_, _ = brw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
		_ = brw.Flush()
		_, _ = io.Copy(conn, brw)
	}))
}

// TestAgentLinkSessions: on each transport the relay's sessions reach a raw
// target, the HTTP tunnel, and a WebSocket through it.
func TestAgentLinkSessions(t *testing.T) {
	t.Parallel()
	for _, transport := range []string{TransportTCP, TransportQUIC, TransportAuto} {
		t.Run(transport, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ws := wsBackend(t)
				h, err := NewTunnelHandler(Config{AgentID: "agent", Routes: []Route{{Backend: "http://backend"}}, dialBackend: ws.DialContext})
				if err != nil {
					t.Fatal(err)
				}
				r := newFakeLinkRelay(t)
				offer := dataplane.AgentLinkOffer{TCP: true, QUIC: true, QUICPort: r.udpAddr.Port}
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				st := &stats{}
				ls := &linkSessions{ctx: ctx, targets: sessionTargets{forwardAddr: memTargetAddr, http: h, dial: memEcho(t)}, logger: slog.Default(), growth: &tcpStreamGrowth{stats: st}}
				served := make(chan bool, 1)
				logger, winner := linkWinner()
				go func() { served <- runAgentLink(ctx, r.dialer(transport), testLinkToken, offer, ls, logger) }()
				node := r.won(t, winner)
				s := r.open(t, node, &pb.TCPData{TargetAddr: "ignored:1"})
				if _, err := s.Write([]byte("ping")); err != nil {
					t.Fatal(err)
				}
				buf := make([]byte, 4)
				if _, err := io.ReadFull(s, buf); err != nil || string(buf) != "ping" {
					t.Fatalf("raw echo %q %v", buf, err)
				}
				_ = s.Close()

				s = r.open(t, node, &pb.TCPData{TargetAddr: dataplane.HTTPSessionTarget})
				_, _ = io.WriteString(s, "GET /x HTTP/1.1\r\nHost: a\r\n\r\n")
				br := bufio.NewReader(s)
				resp, err := http.ReadResponse(br, nil)
				if err != nil {
					t.Fatal(err)
				}
				body, _ := io.ReadAll(resp.Body)
				if string(body) != "plain /x" {
					t.Fatalf("http body %q", body)
				}
				_, _ = io.WriteString(s, "GET /ws HTTP/1.1\r\nHost: a\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
				resp, err = http.ReadResponse(br, nil)
				if err != nil || resp.StatusCode != http.StatusSwitchingProtocols {
					t.Fatalf("upgrade: %v %v", resp, err)
				}
				_, _ = io.WriteString(s, "frame")
				buf = make([]byte, 5)
				if _, err := io.ReadFull(br, buf); err != nil || string(buf) != "frame" {
					t.Fatalf("ws echo %q %v", buf, err)
				}
				_ = s.Close()

				cancel()
				select {
				case ok := <-served:
					if !ok {
						t.Fatal("the agent link never connected")
					}
				case <-bubbleAfter(10 * time.Second):
					t.Fatal("runAgentLink did not return after its primary ended")
				}
				// Stats: the transport that bound counted both sessions; QUIC
				// its bytes too, kept after its Node ended.
				got := st.snapshot(0)
				bound := got.TCP
				if node == r.quic {
					bound = got.QUIC
					if bound.BytesIn == 0 || bound.BytesOut == 0 {
						t.Errorf("QUIC bytes %+v", bound)
					}
				}
				if bound.SessionsOpened < 2 {
					t.Errorf("sessions counted %+v", got)
				}
			})
		})
	}
}

// TestAgentLinkUDPBlocked: auto with QUIC black-holed takes TCP after the
// head start, and remembers the network's failure.
func TestAgentLinkUDPBlocked(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		r := newFakeLinkRelay(t)
		p := nextLinkPort() // QUIC black-holed: no socket at the offered port
		offer := dataplane.AgentLinkOffer{TCP: true, QUIC: true, QUICPort: p}
		key := quicfirst.NetworkKey("127.0.0.1", p)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		st := &stats{}
		ls := &linkSessions{ctx: ctx, targets: sessionTargets{forwardAddr: memTargetAddr, dial: memEcho(t)}, logger: slog.Default(), growth: &tcpStreamGrowth{stats: st}}
		start := time.Now()
		go runAgentLink(ctx, r.dialer(TransportAuto), testLinkToken, offer, ls, slog.Default())
		s := r.open(t, r.tcp, &pb.TCPData{TargetAddr: "x:1"})
		if d := time.Since(start); d < quicfirst.HeadStart {
			t.Errorf("TCP up after %s, before the head start", d)
		}
		_, _ = s.Write([]byte("ok"))
		buf := make([]byte, 2)
		if _, err := io.ReadFull(s, buf); err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(dataHelloTimeout + 5*time.Second)
		for !quicfirst.FailedRecently(&r.udpFailures, key) {
			if time.Now().After(deadline) {
				t.Fatal("the QUIC failure was not remembered")
			}
			bubbleSleep(50 * time.Millisecond)
		}
		if q, tc := r.dialer(TransportAuto).linkPlan(offer); !q || !tc {
			t.Fatalf("plan %v %v", q, tc)
		}
		if f := st.snapshot(0).Fallbacks; f.QUICToTCP != 1 {
			t.Errorf("fallbacks %+v, want one QUIC to TCP", f)
		}
	})
}

// slowTCP makes d's TCP dials take wait more, and returns the connections
// they made.
func slowTCP(d *RelayDialer, wait time.Duration) <-chan net.Conn {
	made, data := make(chan net.Conn, 4), d.Data
	d.Data = func(ctx context.Context) (net.Conn, error) {
		select {
		case <-bubbleAfter(wait):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		nc, err := data(ctx)
		if err == nil {
			made <- nc
		}
		return nc, err
	}
	return made
}

// TestAgentLinkOneLostDatagramStaysOnQUIC: one lost datagram of QUIC's
// handshake, whichever it is, does not put the agent link on TCP (the
// nf1 data connection's rule: nfnet's
// TestRelayRaceOneLostDatagramStaysOnQUIC).
func TestAgentLinkOneLostDatagramStaysOnQUIC(t *testing.T) {
	t.Parallel()
	const rtt = 150 * time.Millisecond
	for name, path := range map[string]struct{ out, in int32 }{
		"none":            {},
		"client's first":  {out: 1},
		"client's second": {out: 2},
		"client's third":  {out: 3},
		"relay's first":   {in: 1},
		"relay's second":  {in: 2},
		"relay's third":   {in: 3},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				r := newFakeLinkRelay(t)
				d := r.dialer(TransportAuto)
				p := &quicfirsttest.Path{PacketConn: r.udp.Listen(net.JoinHostPort("127.0.0.1", strconv.Itoa(nextLinkPort()))), RTT: rtt, DropOut: path.out, DropIn: path.in}
				tr := &quic.Transport{Conn: p}
				defer tr.Close() //nolint:errcheck
				d.QUIC.Transport = tr
				tcp := slowTCP(&d, 2*rtt) // TCP's handshake and TLS's
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				ls := &linkSessions{ctx: ctx, targets: sessionTargets{forwardAddr: memTargetAddr, dial: memEcho(t)}, logger: slog.Default()}
				logger, winner := linkWinner()
				start := time.Now()
				ended := make(chan struct{})
				go func() {
					defer close(ended)
					runAgentLink(ctx, d, testLinkToken, dataplane.AgentLinkOffer{TCP: true, QUIC: true, QUICPort: r.udpAddr.Port}, ls, logger)
				}()
				if r.won(t, winner) != peerlink.Link(r.quic) {
					t.Fatalf("the agent link is on TCP after %v, want QUIC", time.Since(start))
				}
				bubbleSleep(dataHelloTimeout) // every side ended
				if (path.out > 0 || path.in > 0) && !p.Dropped() {
					t.Error("the path lost no datagram")
				}
				select {
				case nc := <-tcp:
					if _, err := nc.Write([]byte{0}); err == nil {
						t.Error("TCP's connection was left open")
					}
				default:
				}
				cancel()
				<-ended
			})
		})
	}
}

// TestAgentLinkRaceLoserNeverBinds: however late QUIC's handshake ends
// around the end of TCP's grace, the relay binds a QUIC connection only
// when QUIC carries the link: one it bound takes sessions at once, and the
// race's loser closed under them ("no nf1 service at this address" for a
// share just opened, on a path that lost two datagrams of the handshake).
func TestAgentLinkRaceLoserNeverBinds(t *testing.T) {
	t.Parallel()
	const dial = 50 * time.Millisecond // TCP is up at 350 ms, its grace over at 450 ms
	won := map[bool]*atomic.Int32{true: {}, false: {}}
	t.Run("rtt", func(t *testing.T) {
		for rtt := 200 * time.Millisecond; rtt <= 700*time.Millisecond; rtt += 25 * time.Millisecond {
			t.Run(rtt.String(), func(t *testing.T) {
				t.Parallel()
				synctest.Test(t, func(t *testing.T) {
					r := newFakeLinkRelay(t)
					d := r.dialer(TransportAuto)
					tr := &quic.Transport{Conn: &quicfirsttest.Path{PacketConn: r.udp.Listen(net.JoinHostPort("127.0.0.1", strconv.Itoa(nextLinkPort()))), RTT: rtt}}
					defer tr.Close() //nolint:errcheck
					d.QUIC.Transport = tr
					slowTCP(&d, dial)
					ctx, cancel := context.WithCancel(context.Background())
					ls := &linkSessions{ctx: ctx, targets: sessionTargets{forwardAddr: memTargetAddr, dial: memEcho(t)}, logger: slog.Default()}
					logger, winner := linkWinner()
					ended := make(chan struct{})
					go func() {
						defer close(ended)
						runAgentLink(ctx, d, testLinkToken, dataplane.AgentLinkOffer{TCP: true, QUIC: true, QUICPort: r.udpAddr.Port}, ls, logger)
					}()
					quicWon := r.won(t, winner) == peerlink.Link(r.quic)
					won[quicWon].Add(1)
					bubbleSleep(dataHelloTimeout) // the loser's dial ended
					if n := r.quicBound.Load(); (n > 0) != quicWon {
						t.Errorf("the relay bound %d QUIC connections; QUIC carries the link: %v", n, quicWon)
					}
					if quicfirst.FailedRecently(&r.udpFailures, quicfirst.NetworkKey("127.0.0.1", r.udpAddr.Port)) {
						t.Error("a QUIC dial that only lost the race was remembered as a UDP failure")
					}
					cancel()
					<-ended
				})
			})
		}
	})
	if won[true].Load() == 0 || won[false].Load() == 0 {
		t.Errorf("QUIC won %d races and TCP %d: the sweep misses the grace's end", won[true].Load(), won[false].Load())
	}
}

// TestAgentLinkGraceEndsOnTCP: TCP up first waits for QUIC twice as long
// as its own dial took, and no longer once QUIC failed; then it carries
// the link.
func TestAgentLinkGraceEndsOnTCP(t *testing.T) {
	t.Parallel()
	const dial = 150 * time.Millisecond
	for name, tc := range map[string]struct{ quicFails, at time.Duration }{
		"udp blocked":             {at: quicfirst.HeadStart + 3*dial},
		"quic fails in the grace": {quicFails: quicfirst.HeadStart + 2*dial, at: quicfirst.HeadStart + 2*dial},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				r := newFakeLinkRelay(t)
				d := r.dialer(TransportAuto)
				slowTCP(&d, dial)
				if tc.quicFails > 0 {
					time.AfterFunc(tc.quicFails, func() { _ = d.QUIC.Transport.Close() })
				}
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				ls := &linkSessions{ctx: ctx, targets: sessionTargets{forwardAddr: memTargetAddr, dial: memEcho(t)}, logger: slog.Default()}
				logger, winner := linkWinner()
				start := time.Now()
				// QUIC black-holed: no socket at the offered port
				go runAgentLink(ctx, d, testLinkToken, dataplane.AgentLinkOffer{TCP: true, QUIC: true, QUICPort: nextLinkPort()}, ls, logger)
				if r.won(t, winner) != peerlink.Link(r.tcp) {
					t.Fatal("the agent link is on QUIC with UDP blocked")
				}
				if d := time.Since(start); d != tc.at {
					t.Errorf("the agent link was up after %v, want %v", d, tc.at)
				}
				s := r.open(t, r.tcp, &pb.TCPData{TargetAddr: "x:1"})
				_, _ = s.Write([]byte("ok"))
				if _, err := io.ReadFull(s, make([]byte, 2)); err != nil {
					t.Fatal(err)
				}
				bubbleSleep(dataHelloTimeout) // QUIC's dial ended
			})
		})
	}
}

// TestAgentLinkBothFail: a race whose TCP dial failed and then its QUIC
// dial too ends, with no link.
func TestAgentLinkBothFail(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		r := newFakeLinkRelay(t)
		d := r.dialer(TransportAuto)
		d.Data = func(context.Context) (net.Conn, error) { return nil, errors.New("tcp down") }
		ctx, cancel := context.WithTimeout(context.Background(), 2*dataHelloTimeout)
		defer cancel()
		ls := &linkSessions{ctx: ctx, targets: sessionTargets{forwardAddr: memTargetAddr, dial: memEcho(t)}, logger: slog.Default()}
		up := make(chan bool, 1)
		go func() { // QUIC black-holed: no socket at the offered port
			up <- runAgentLink(ctx, d, testLinkToken, dataplane.AgentLinkOffer{TCP: true, QUIC: true, QUICPort: nextLinkPort()}, ls, slog.Default())
		}()
		select {
		case ok := <-up:
			if ok {
				t.Error("a link came up with both transports down")
			}
		case <-ctx.Done():
			t.Fatal("the race did not end after both dials failed")
		}
	})
}

// TestAgentLinkQUICRefusedRedials: QUIC connections refused by a relay
// replica that does not hold the agent's primary (behind a load balancer)
// are redialled until one binds, and the network's UDP is not marked
// failed. TCP waits for the redials only when the first refusal came
// within QUIC's head start; under load it may already race, and win.
func TestAgentLinkQUICRefusedRedials(t *testing.T) {
	t.Parallel() // waits on timers and peers, not the CPU: overlaps the others
	// slow: the refusals outlast QUIC's head start, so TCP races and wins.
	for name, slow := range map[string]time.Duration{"fast": 0, "slow": quicfirst.HeadStart + 50*time.Millisecond} {
		t.Run(name, func(t *testing.T) { synctest.Test(t, func(t *testing.T) { testQUICRefusedRedials(t, slow) }) })
	}
}

func testQUICRefusedRedials(t *testing.T, slow time.Duration) {
	r := newFakeLinkRelay(t)
	r.refuse.Store(5)
	r.slowRefusal.Store(int64(slow))
	offer := dataplane.AgentLinkOffer{TCP: true, QUIC: true, QUICPort: r.udpAddr.Port}
	key := quicfirst.NetworkKey("127.0.0.1", r.udpAddr.Port)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ls := &linkSessions{ctx: ctx, targets: sessionTargets{forwardAddr: memTargetAddr, dial: memEcho(t)}, logger: slog.Default()}
	logger, winner := linkWinner()
	go runAgentLink(ctx, r.dialer(TransportAuto), testLinkToken, offer, ls, logger)
	node := r.won(t, winner)
	s := r.open(t, node, &pb.TCPData{TargetAddr: "x:1"})
	_, _ = s.Write([]byte("ok"))
	buf := make([]byte, 2)
	if _, err := io.ReadFull(s, buf); err != nil {
		t.Fatal(err)
	}
	bubbleSleep(dataHelloTimeout) // the loser's dial ended
	// QUIC redials until one binds, unless TCP won meanwhile: then it binds
	// none. A TCP loser's connection may be taken too.
	want, quicWon := int32(1), node == peerlink.Link(r.quic)
	if n := r.refuse.Load(); quicWon && n >= 0 {
		t.Fatalf("%d refusals left", n+1)
	}
	if n := r.quicBound.Load(); (n > 0) != quicWon {
		t.Fatalf("the relay bound %d QUIC connections; QUIC carries the link: %v", n, quicWon)
	}
	if quicfirst.FailedRecently(&r.udpFailures, key) {
		t.Fatal("a refusal was remembered as a UDP failure")
	}
	if n := r.accepted.Load(); n < want || n > 2 {
		t.Fatalf("%d agent-link connections taken, want %d to 2", n, want)
	}
}

// TestAgentLinkQUICRebind: a session on QUIC survives the agent's address
// changing mid-session (a NAT rebinding).
func TestAgentLinkQUICRebind(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		r := newFakeLinkRelay(t)
		px := newMemUDPProxy(t, r.udp, r.udpAddr)
		p := px.port
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		ls := &linkSessions{ctx: ctx, targets: sessionTargets{forwardAddr: memTargetAddr, dial: memEcho(t)}, logger: slog.Default()}
		go runAgentLink(ctx, r.dialer(TransportQUIC), testLinkToken, dataplane.AgentLinkOffer{QUIC: true, QUICPort: p}, ls, slog.Default())
		s := r.open(t, r.quic, &pb.TCPData{TargetAddr: "x:1"})
		buf := make([]byte, 64<<10)
		for i := range 6 {
			if i == 3 {
				px.Rebind()
			}
			if _, err := s.Write(buf); err != nil {
				t.Fatalf("write %d: %v", i, err)
			}
			if _, err := io.ReadFull(s, buf); err != nil {
				t.Fatalf("read %d: %v", i, err)
			}
		}
		_ = s.Close()
	})
}

func TestParseTransport(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{"": TransportTCP, "tcp": "tcp", "quic": "quic", "auto": "auto"} {
		if got, err := ParseTransport(in); err != nil || got != want {
			t.Errorf("%q: %q %v", in, got, err)
		}
	}
	if _, err := ParseTransport("udp"); err == nil {
		t.Error("udp accepted")
	}
}

// TestLazyAgentLink: on each transport the agent dials its link only when
// the relay asks (concurrent asks: one dial), and the relay's sessions
// ride it.
func TestLazyAgentLink(t *testing.T) {
	t.Parallel()
	for _, transport := range []string{TransportTCP, TransportQUIC, TransportAuto} {
		t.Run(transport, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r := newFakeLinkRelay(t)
				md := metadata.Pairs(tcpBindHeader, testLinkToken, dataplane.AgentLinkHeader, "tcp,quic",
					dataplane.AgentLinkQUICHeader, strconv.Itoa(r.udpAddr.Port))
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				ls := &linkSessions{ctx: ctx, targets: sessionTargets{forwardAddr: memTargetAddr, dial: memEcho(t)}, logger: slog.Default()}
				logger, winner := linkWinner()
				z := newLazyLink(ctx, r.dialer(transport), func() (metadata.MD, error) { return md, nil }, ls, logger)
				defer func() { cancel(); z.end() }()
				bubbleSleep(200 * time.Millisecond)
				if n := r.accepted.Load(); n != 0 {
					t.Fatalf("%d agent-link connections before the relay asked", n)
				}
				var wg sync.WaitGroup
				for range 8 {
					wg.Go(func() { z.control(dataplane.AgentLinkDial) })
				}
				wg.Wait()
				node := r.won(t, winner)
				s := r.open(t, node, &pb.TCPData{TargetAddr: "x:1"})
				_, _ = s.Write([]byte("ping"))
				buf := make([]byte, 4)
				if _, err := io.ReadFull(s, buf); err != nil || string(buf) != "ping" {
					t.Fatalf("echo %q %v", buf, err)
				}
				_ = s.Close()
				// auto's race may also take its loser's connection.
				if n := r.accepted.Load(); n < 1 || n > 1 && (transport != TransportAuto || n > 2) {
					t.Fatalf("%d agent-link connections, want one for the asks", n)
				}
			})
		})
	}
}

// mustNode panics on a node configuration the test got wrong.
func mustNode[N any](n N, err error) N {
	if err != nil {
		panic(err)
	}
	return n
}

// TestAgentLinkUpOnlyWhileBound: the agent counts its link up (and leaves
// the relay's heartbeats unanswered: the relay takes its liveness from the
// link, agentwire.LinkLivenessKey) only while the relay has a connection
// of it bound, as the relay counts it (nfltr-relay's TCPDispatcher.LinkUp).
// A link whose connections the relay refuses (one dialled through a load
// balancer to another replica, which holds no stream of the agent) or cut
// while the Node redials is down: before the fix the agent took the Node
// serving for the link up, answered no heartbeat, and the relay ended the
// agent at its receive threshold (the kind soak's heartbeat timeout, whose
// stream loss ended a held session).
func TestAgentLinkUpOnlyWhileBound(t *testing.T) {
	t.Parallel()
	up := func(g *tcpStreamGrowth) bool { return g.linkUp() }
	waitUp := func(t *testing.T, g *tcpStreamGrowth, want bool, why string) {
		t.Helper()
		deadline := stalltest.NewDeadline(5 * time.Second)
		for up(g) != want {
			if deadline.Passed() {
				t.Fatalf("link up = %v, want %v: %s", !want, want, why)
			}
			bubbleSleep(10 * time.Millisecond)
		}
	}
	start := func(t *testing.T, r *fakeLinkRelay, token string) *tcpStreamGrowth {
		md := metadata.Pairs(tcpBindHeader, token, dataplane.AgentLinkHeader, "tcp")
		ctx, cancel := context.WithCancel(context.Background())
		g := &tcpStreamGrowth{}
		ls := &linkSessions{ctx: ctx, targets: sessionTargets{forwardAddr: memTargetAddr, dial: memEcho(t)}, logger: slog.Default(), growth: g}
		z := newLazyLink(ctx, r.dialer(TransportTCP), func() (metadata.MD, error) { return md, nil }, ls, slog.Default())
		t.Cleanup(func() { cancel(); z.end() })
		z.control(dataplane.AgentLinkDial)
		return g
	}
	t.Run("refused", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			g := start(t, newFakeLinkRelay(t), "another-replicas-token")
			bubbleSleep(time.Second) // the Node's handshakes refused, redialling
			if up(g) {
				t.Fatal("link up while the relay refuses every connection of it")
			}
		})
	})
	t.Run("cut", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			r := newFakeLinkRelay(t)
			g := start(t, r, testLinkToken)
			waitUp(t, g, true, "the relay bound the link")
			r.refuseTCP.Store(true)
			r.cutTCP()
			waitUp(t, g, false, "the relay's connection was cut and redials are refused")
			r.refuseTCP.Store(false)
			waitUp(t, g, true, "the Node redialled and the relay bound it")
		})
	})
}

// memUDPProxy forwards UDP between its socket (port) on a simnet network
// and a target there, from a socket Rebind replaces (a NAT rebinding).
type memUDPProxy struct {
	nw     *simnet.Datagrams
	front  *simnet.Socket
	target net.Addr
	port   int

	mu     sync.Mutex
	back   *simnet.Socket
	client net.Addr
}

func newMemUDPProxy(t *testing.T, nw *simnet.Datagrams, target net.Addr) *memUDPProxy {
	p := &memUDPProxy{nw: nw, target: target, port: nextLinkPort()}
	p.front = nw.Listen(net.JoinHostPort("127.0.0.1", strconv.Itoa(p.port)))
	p.Rebind()
	go func() {
		b := make([]byte, 64<<10)
		for {
			n, from, err := p.front.ReadFrom(b)
			if err != nil {
				return
			}
			p.mu.Lock()
			p.client = from
			back := p.back
			p.mu.Unlock()
			_, _ = back.WriteTo(b[:n], p.target)
		}
	}()
	t.Cleanup(func() {
		_ = p.front.Close()
		p.mu.Lock()
		_ = p.back.Close()
		p.mu.Unlock()
	})
	return p
}

// Rebind sends on from a socket of a new port.
func (p *memUDPProxy) Rebind() {
	back := p.nw.Listen(net.JoinHostPort("127.0.0.1", strconv.Itoa(nextLinkPort())))
	p.mu.Lock()
	old := p.back
	p.back = back
	p.mu.Unlock()
	if old != nil {
		_ = old.Close()
	}
	go func() {
		b := make([]byte, 64<<10)
		for {
			n, _, err := back.ReadFrom(b)
			if err != nil {
				return
			}
			p.mu.Lock()
			client := p.client
			p.mu.Unlock()
			_, _ = p.front.WriteTo(b[:n], client)
		}
	}()
}

func echoServer(t *testing.T) string {
	t.Helper()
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
			go func() { _, _ = io.Copy(c, c); _ = c.Close() }()
		}
	}()
	return ln.Addr().String()
}
