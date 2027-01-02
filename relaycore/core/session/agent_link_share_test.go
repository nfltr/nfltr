// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package session

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/link/peerlink"
	"github.com/nfltr/link/peerlink/quiclink"
	"github.com/nfltr/link/simnet"
	"github.com/nfltr/quic-go"
	"google.golang.org/grpc/metadata"

	"github.com/nfltr/nfltr/relay/proto/wire/dataplane"
	"github.com/nfltr/nfltr/relaycore/core/anonshare"
	"github.com/nfltr/nfltr/relaycore/internal/platform/testcert"
)

// simSharePort is an agent link served by l.d.ShareLink on the UDP port of
// a share relay's carriers at simRelayAddr, offered.
func simSharePort(t *testing.T, n *simnet.Datagrams, l *agentLink) *anonshare.QUICCarriers {
	t.Helper()
	sl := l.d.ShareLink
	q, err := anonshare.ListenQUIC(anonshare.QUICConfig{PacketConn: listenSimUDP(t, n, simRelayAddr), TLS: &tls.Config{Certificates: []tls.Certificate{testcert.Generate(t)}}, Budget: 64 << 20,
		Named: map[string]func(*quic.Conn) (string, error){dataplane.AgentLinkALPN: sl.Peer}})
	if err != nil {
		t.Fatal(err)
	}
	served := make(chan struct{})
	go func() {
		defer close(served)
		_ = q.Serve(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "carrier") }))
	}()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = q.Close(ctx)
		<-served
	})
	sl.Offer(q.Node(), simRelayAddr.Port)
	return q
}

// newSharedTestLink is newTestAgentLink whose dispatcher has a ShareLink.
func newSharedTestLink(t *testing.T) *agentLink {
	t.Helper()
	d := newTestAgentLink(t).d
	d.ShareLink = &ShareLink{}
	return newAgentLink(d, &net.TCPAddr{})
}

// offerTo is what l's relay offers a primary that asks for its agent link.
func offerTo(t *testing.T, l *agentLink) dataplane.AgentLinkOffer {
	t.Helper()
	ctx := metadata.NewIncomingContext(t.Context(), metadata.Pairs(dataplane.AgentLinkHeader, dataplane.AgentLinkTCP))
	md := l.ask(ctx, l.d.bound[agentLinkTestToken])
	return dataplane.ParseAgentLinkOffer(md.Get(dataplane.AgentLinkHeader), md.Get(dataplane.AgentLinkQUICHeader))
}

// TestShareLinkOffer: the agent link on a shared socket is offered by the
// word an earlier agent does not read (it is dialled with another ALPN),
// while its socket serves and the link does not drain, and never beside a
// QUIC port of the agent link's own.
func TestShareLinkOffer(t *testing.T) {
	t.Parallel()
	tcp := dataplane.AgentLinkOffer{TCP: true}
	shared := dataplane.AgentLinkOffer{TCP: true, QUIC: true, QUICPort: simRelayAddr.Port, Shared: true}
	l := newSharedTestLink(t)
	check := func(when string, want dataplane.AgentLinkOffer) {
		t.Helper()
		if got := offerTo(t, l); got != want {
			t.Errorf("%s: offered %+v, want %+v", when, got, want)
		}
	}
	check("before the socket serves", tcp)
	node := mustNode(quiclink.New(quiclink.Config{Dial: func(context.Context, string, *quic.Config) (*quic.Conn, error) {
		return nil, net.ErrClosed
	}}))
	l.d.ShareLink.Offer(node, simRelayAddr.Port)
	check("while it serves", shared)
	md := l.ask(metadata.NewIncomingContext(t.Context(), metadata.Pairs(dataplane.AgentLinkHeader, dataplane.AgentLinkTCP)), l.d.bound[agentLinkTestToken])
	if w := md.Get(dataplane.AgentLinkHeader); !slices.Equal(w, []string{"tcp,quic-alpn"}) {
		t.Errorf("the offer's words %q: an earlier agent must read no QUIC in them", w)
	}
	l.d.ShareLink.Offer(nil, 0)
	check("once it ended", tcp)
	l.d.ShareLink.Offer(node, simRelayAddr.Port)
	l.quic, l.port, l.offer = node, 8443, nil // set before any agent asks
	check("beside the agent link's own QUIC port", dataplane.AgentLinkOffer{TCP: true, QUIC: true, QUICPort: 8443})
	l.quic, l.port, l.offer = nil, 0, nil
	l.drain()
	check("while the agent link drains", tcp)
}

// TestShareLinkBinds: on the share port a connection of the agent link's
// ALPN binds with its primary's token and no other, and the relay's
// sessions reach it, whole both ways; a carrier's connection with the same
// token binds nothing, an ALPN nobody serves gets no connection, and the
// agent link's drain leaves the port to its others (spec/SharePort.tla
// ClassOnly, OthersGoOn).
func TestShareLinkBinds(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		n := simnet.NewDatagrams(1, simnet.DatagramFaults{Delay: time.Millisecond})
		l := newSharedTestLink(t)
		q := simSharePort(t, n, l)
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		bound := func() (k int) {
			synctest.Wait()
			l.Mu.Lock()
			defer l.Mu.Unlock()
			for _, c := range l.Conns[agentLinkTestToken] {
				if c.Transport != dataplane.AgentLinkQUIC {
					t.Errorf("bound over %s", c.Transport)
				}
				k++
			}
			return k
		}
		dial := func(port int, alpn string) (*quic.Conn, error) {
			tr := simQUICTransport(t, n, &net.UDPAddr{IP: simAgentAddr.IP, Port: port})
			return tr.Dial(ctx, simRelayAddr, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{alpn}}, q.Node().QUICConfig()) //nolint:gosec // test-only self-signed relay cert
		}
		if c, err := dial(1, "nfltr-unknown/1"); err == nil {
			t.Fatalf("an ALPN nobody serves got a connection (%q)", c.ConnectionState().TLS.NegotiatedProtocol)
		}
		forged, err := dial(2, dataplane.AgentLinkALPN)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := helloAgentLinkQUIC(ctx, forged, "forged"); err == nil {
			t.Fatal("a token no primary issued bound")
		}
		select {
		case <-forged.Context().Done():
		case <-ctx.Done():
			t.Fatal("a token no primary issued kept its connection")
		}
		carrier, err := dial(3, quiclink.ALPNEndAck)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := helloAgentLinkQUIC(ctx, carrier, agentLinkTestToken); err == nil {
			t.Fatal("a carrier's connection bound with an agent's token")
		}
		time.Sleep(time.Second)
		if k := bound(); k != 0 {
			t.Fatalf("%d connections bound by a forged token or a carrier's ALPN", k)
		}
		_ = carrier.CloseWithError(0, "")

		tr := simQUICTransport(t, n, simAgentAddr)
		agent := mustNode(quiclink.New(quiclink.Config{Connect: []string{"relay"}, Dial: func(ctx context.Context, _ string, qc *quic.Config) (*quic.Conn, error) {
			c, err := tr.Dial(ctx, simRelayAddr, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{dataplane.AgentLinkALPN}}, qc) //nolint:gosec // test-only self-signed relay cert
			if err != nil {
				return nil, err
			}
			return helloAgentLinkQUIC(ctx, c, agentLinkTestToken)
		}}))
		go func() { // an echo
			_ = agent.Serve(func(_ string, _ []byte, s peerlink.Session) { _, _ = io.Copy(s, s); _ = s.Close() })
		}()
		t.Cleanup(func() {
			done, cancel := context.WithCancel(context.Background())
			cancel()
			_ = agent.Drain(done)
		})
		time.Sleep(time.Second)
		if k := bound(); k != 1 {
			t.Fatalf("%d connections bound by the primary's token, want 1", k)
		}
		l.Mu.Lock()
		node := l.quicNode()
		l.Mu.Unlock()
		s, err := node.Open(ctx, agentLinkTestToken, []byte("x"))
		if err != nil {
			t.Fatal(err)
		}
		const msg = "the share's bytes"
		if _, err := io.WriteString(s, msg); err != nil {
			t.Fatal(err)
		}
		_ = s.CloseWrite()
		if b, err := io.ReadAll(s); err != nil || string(b) != msg {
			t.Fatalf("read %q, %v; want %q", b, err, msg)
		}
		_ = s.Close()

		l.drain()
		time.Sleep(time.Second)
		l.Mu.Lock()
		node = l.quicNode()
		l.Mu.Unlock()
		if node != nil {
			t.Error("a draining agent link opens sessions on the shared port")
		}
		if c, err := dial(4, quiclink.ALPNEndAck); err != nil {
			t.Errorf("a carrier's connection after the agent link drained: %v", err)
		} else {
			_ = c.CloseWithError(0, "")
		}
	})
}

// TestShareLinkWindow: what a share's sender sends on the one connection of
// its link, all its sessions together, is not held by the relay's receive
// window on a long path: over 100 MB/s at a round trip of 100 ms.
func TestShareLinkWindow(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		const sessions, warm, each = 4, 40 << 20, 75 << 20
		n := simnet.NewDatagrams(1, simnet.DatagramFaults{Delay: 50 * time.Millisecond})
		l := newSharedTestLink(t)
		simSharePort(t, n, l)
		tr := simQUICTransport(t, n, simAgentAddr)
		agent := mustNode(quiclink.New(quiclink.Config{Connect: []string{"relay"}, Dial: func(ctx context.Context, _ string, qc *quic.Config) (*quic.Conn, error) {
			c, err := tr.Dial(ctx, simRelayAddr, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{dataplane.AgentLinkALPN}}, qc) //nolint:gosec // test-only self-signed relay cert
			if err != nil {
				return nil, err
			}
			return helloAgentLinkQUIC(ctx, c, agentLinkTestToken)
		}}))
		go func() {
			_ = agent.Serve(func(_ string, _ []byte, s peerlink.Session) {
				_, _ = io.CopyN(s, zeros{}, each)
				_ = s.Close()
			})
		}()
		t.Cleanup(func() {
			done, cancel := context.WithCancel(context.Background())
			cancel()
			_ = agent.Drain(done)
		})
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()
		time.Sleep(time.Second) // the bind
		l.Mu.Lock()
		node := l.quicNode()
		l.Mu.Unlock()
		var wg sync.WaitGroup
		var rate atomic.Int64
		for range sessions {
			wg.Go(func() {
				s, err := node.Open(ctx, agentLinkTestToken, []byte("x"))
				if err != nil {
					t.Error(err)
					return
				}
				if _, err := io.CopyN(io.Discard, s, warm); err != nil {
					t.Error(err)
				}
				began := time.Now()
				if _, err := io.CopyN(io.Discard, s, each-warm); err != nil {
					t.Error(err)
				}
				rate.Add(int64(float64(each-warm) / time.Since(began).Seconds()))
				_ = s.Close()
			})
		}
		wg.Wait()
		if r := float64(rate.Load()) / 1e6; r < 100 {
			t.Errorf("%.0f MB/s over the link's connection at 100 ms, want over 100", r)
		} else {
			t.Logf("%.0f MB/s", r)
		}
	})
}

type zeros struct{}

func (zeros) Read(p []byte) (int, error) { return len(p), nil }
