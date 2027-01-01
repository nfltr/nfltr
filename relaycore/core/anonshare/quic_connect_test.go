// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build !js

package anonshare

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
	"github.com/nfltr/nfltr/relay/proto/wire/dataplane"
	"github.com/nfltr/nfltr/relaycore/internal/platform/testcert"
	"github.com/nfltr/nfltr/relaycore/platform/connectquic"
	"github.com/nfltr/nfltr/relaycore/relaycoretest/memnettest"
	"github.com/nfltr/quic-go"
)

// TestQUICCarriersServeConnect: the share port's QUIC carriers take a
// client's data connection too (QUICConfig.ALPNs, Peer, Session set from
// a connectquic.Server, as the relay sets them): its ConnectProto session
// is a connection of the /connect handler, from the client's UDP address,
// and never of the carrier route; its session with the carriers' header
// is reset, as is a carrier peer's ConnectProto session, while a carrier
// peer's own session still reaches the carrier route.
func TestQUICCarriersServeConnect(t *testing.T) {
	t.Parallel()
	cert := testcert.Generate(t)
	synctest.Test(t, func(t *testing.T) {
		n := memnettest.NewNet(1)
		relayUDP := &net.UDPAddr{IP: net.IPv4(10, 0, 0, 1).To4(), Port: 443}
		pc := n.ListenUDPAt(relayUDP)
		t.Cleanup(func() { _ = pc.Close() })
		cs := connectquic.New(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, "connect "+r.RemoteAddr)
		}))
		q, err := ListenQUIC(QUICConfig{PacketConn: pc, TLS: &tls.Config{Certificates: []tls.Certificate{cert}}, Budget: quicBudgetOf(t),
			ALPNs: []string{dataplane.ConnectALPN}, Peer: cs.Peer, Session: cs.Session})
		if err != nil {
			t.Fatal(err)
		}
		var carriers atomic.Int32
		go func() {
			_ = q.Serve(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				carriers.Add(1)
				_, _ = io.WriteString(w, "carrier")
			}))
		}()
		t.Cleanup(func() {
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			_ = q.Close(ctx)
			cs.Close()
		})
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		// get is the answer to a request on a session a peer offering
		// alpn opens with header from a socket of its own; ok false: the
		// relay reset the session.
		get := func(alpn, header string) (body, from string, ok bool) {
			t.Helper()
			sock := n.ListenUDP()
			tr := &quic.Transport{Conn: sock}
			client, err := quiclink.New(quiclink.Config{Dial: func(ctx context.Context, _ string, qc *quic.Config) (*quic.Conn, error) {
				return tr.Dial(ctx, relayUDP, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{alpn}}, qc) //nolint:gosec // test-only self-signed relay cert
			}})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				done, cancel := context.WithCancel(context.Background())
				cancel()
				_ = client.Drain(done)
				_ = tr.Close()
			})
			go func() { _ = client.Serve(func(_ string, _ []byte, s peerlink.Session) { _ = s.Reset() }) }()
			s, err := client.Open(ctx, "relay", []byte(header))
			if err != nil {
				t.Fatalf("open %q as %q: %v", header, alpn, err)
			}
			defer s.Close() //nolint:errcheck
			if _, err := io.WriteString(s, "GET /connect/ HTTP/1.1\r\nHost: relay\r\n\r\n"); err != nil {
				return "", "", false
			}
			res, err := http.ReadResponse(bufio.NewReader(s), nil)
			if err != nil {
				return "", "", false
			}
			b, _ := io.ReadAll(res.Body)
			return string(b), sock.LocalAddr().String(), true
		}
		if body, from, ok := get(dataplane.ConnectALPN, dataplane.ConnectProto); !ok || body != "connect "+from {
			t.Fatalf("a client's data connection: %q, %v; want the /connect handler's answer to %s", body, ok, from)
		}
		if body, _, ok := get(dataplane.ConnectALPN, CarrierProto); ok {
			t.Fatalf("a client's session with the carriers' header was served: %q", body)
		}
		if body, _, ok := get(quiclink.ALPNEndAck, dataplane.ConnectProto); ok {
			t.Fatalf("a carrier peer's ConnectProto session was served: %q", body)
		}
		if body, _, ok := get(quiclink.ALPNEndAck, CarrierProto); !ok || body != "carrier" || carriers.Load() != 1 {
			t.Fatalf("a carrier's session: %q, %v, %d requests on the carrier route; want its one", body, ok, carriers.Load())
		}
	})
}
