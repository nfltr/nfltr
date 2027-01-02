// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package session

import (
	"bufio"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/link/peerlink"
	"github.com/nfltr/link/peerlink/quiclink"
	"github.com/nfltr/link/simnet"
	"github.com/nfltr/nfltr/relay/proto/wire/dataplane"
	"github.com/nfltr/nfltr/relaycore/internal/platform/testcert"
	"github.com/nfltr/nfltr/relaycore/platform/connectquic"
	"github.com/nfltr/quic-go"
)

// TestAgentLinkQUICServesConnect: the agent link's QUIC port takes a
// client's data connection (dataplane.ConnectALPN, no bind token): its
// ConnectProto session is a connection of the /connect handler, whose
// request comes from the client's UDP address over the connection's TLS.
// Nothing else passes: any other session of a client is reset, as is a
// ConnectProto session of an agent; a client's connection is no agent's
// (the relay opens nothing toward it), and one that opens no session is
// closed.
func TestAgentLinkQUICServesConnect(t *testing.T) {
	t.Parallel()
	cert := testcert.Generate(t)
	synctest.Test(t, func(t *testing.T) {
		n := simnet.NewDatagrams(1, simnet.DatagramFaults{Delay: time.Millisecond})
		l := newTestAgentLink(t)
		l.connect = connectquic.New(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.TLS == nil || r.TLS.NegotiatedProtocol != dataplane.ConnectALPN {
				http.Error(w, "no TLS state", http.StatusInternalServerError)
				return
			}
			_, _ = io.WriteString(w, r.RemoteAddr)
		}))
		if err := l.listenQUIC(listenSimUDP(t, n, simRelayAddr), &tls.Config{Certificates: []tls.Certificate{cert}}); err != nil {
			t.Fatal(err)
		}
		served := make(chan struct{})
		go func() { defer close(served); _ = l.serveQUIC() }()
		t.Cleanup(func() { // the /connect server ends with the Node: no goroutine of it is left in the bubble
			done, cancel := context.WithCancel(context.Background())
			cancel()
			_ = l.quic.Drain(done)
			<-served
		})
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		var toPeer atomic.Int32 // sessions the relay opened toward a peer
		// node is a peer's Node from its own socket: an agent's (its
		// token's hello) or a client's (alpn alone).
		node := func(addr *net.UDPAddr, alpn, token string) *quiclink.Node {
			tr := simQUICTransport(t, n, addr)
			b := mustNode(quiclink.New(quiclink.Config{Dial: func(ctx context.Context, _ string, qc *quic.Config) (*quic.Conn, error) {
				q, err := tr.Dial(ctx, simRelayAddr, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{alpn}}, qc) //nolint:gosec // test-only self-signed relay cert
				if err == nil && token != "" {
					q, err = helloAgentLinkQUIC(ctx, q, token)
				}
				return q, err
			}}))
			go func() { _ = b.Serve(func(_ string, _ []byte, s peerlink.Session) { toPeer.Add(1); _ = s.Reset() }) }()
			t.Cleanup(func() {
				done, cancel := context.WithCancel(context.Background())
				cancel()
				_ = b.Drain(done)
			})
			return b
		}
		open := func(b *quiclink.Node, header string) peerlink.Session {
			t.Helper()
			s, err := b.Open(ctx, "relay", []byte(header))
			if err != nil {
				t.Fatalf("open %q: %v", header, err)
			}
			t.Cleanup(func() { _ = s.Close() })
			return s
		}
		reset := func(who string, s peerlink.Session) {
			t.Helper()
			if b, err := io.ReadAll(s); err == nil {
				t.Fatalf("%s: the session ended cleanly (%q), want a reset", who, b)
			}
		}

		client := node(simAgentAddr, dataplane.ConnectALPN, "")
		s := open(client, dataplane.ConnectProto)
		if _, err := io.WriteString(s, "GET /connect/ HTTP/1.1\r\nHost: relay\r\n\r\n"); err != nil {
			t.Fatal(err)
		}
		res, err := http.ReadResponse(bufio.NewReader(s), nil)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(res.Body)
		if res.StatusCode != http.StatusOK || string(body) != simAgentAddr.String() {
			t.Fatalf("the handler's answer: %d %q, want the client's UDP address %s", res.StatusCode, body, simAgentAddr)
		}
		reset("a client's session with another header", open(client, "nfltr-share/1"))

		agentAddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 3), Port: 50000}
		agent := node(agentAddr, quiclink.ALPNEndAck, agentLinkTestToken)
		reset("an agent's ConnectProto session", open(agent, dataplane.ConnectProto))
		reset("an agent's own session", open(agent, "echo"))

		// The client's connection is bound as no agent's: the agent's
		// token names the one connection the relay opens sessions on.
		l.Mu.Lock()
		bound := len(l.Conns)
		l.Mu.Unlock()
		if bound != 1 {
			t.Fatalf("%d tokens hold agent-link connections, want the agent's alone", bound)
		}
		rs, err := l.quic.Open(ctx, agentLinkTestToken, []byte("to the agent"))
		if err != nil {
			t.Fatal(err)
		}
		reset("the relay's session to the agent", rs)
		_ = rs.Close()
		if got := toPeer.Load(); got != 1 {
			t.Fatalf("the relay opened %d sessions toward its peers, want 1 (the agent's)", got)
		}

		// A client's connection that opens no session holds nothing.
		idleTr := simQUICTransport(t, n, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 4), Port: 50000})
		q, err := idleTr.Dial(ctx, simRelayAddr, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{dataplane.ConnectALPN}}, client.QUICConfig()) //nolint:gosec // test-only self-signed relay cert
		if err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		select {
		case <-q.Context().Done():
		case <-ctx.Done():
		}
		if d := time.Since(start); d > 11*time.Second { // before any liveness verdict
			t.Fatalf("a client's connection with no session stayed open %v", d)
		}
	})
}
