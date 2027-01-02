// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build !js

package anonshare

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/link/peerlink"
	"github.com/nfltr/link/peerlink/quiclink"
	"github.com/nfltr/nfltr/relaycore/internal/platform/testcert"
	"github.com/nfltr/nfltr/relaycore/relaycoretest/memnettest"
	"github.com/nfltr/quic-go"
)

// TestQUICCarriersNamed: a protocol whose connections the relay opens
// sessions on (QUICConfig.Named) shares the carriers' port: its connection
// is named by its hook, or closed by it, and the relay's session toward the
// name reaches it; a session it opens itself is reset, with the carriers'
// header too, so it reaches no carrier route; and it is charged to the
// carriers' pool before its handshake: with room for one leg a second is
// refused, until the first ends (spec/SharePort.tla ClassOnly, WithinPool,
// Accounted).
func TestQUICCarriersNamed(t *testing.T) {
	t.Parallel()
	cert := testcert.Generate(t)
	synctest.Test(t, func(t *testing.T) {
		const alpn = "named/1"
		n := memnettest.NewNet(1)
		relayUDP := &net.UDPAddr{IP: net.IPv4(10, 0, 0, 1).To4(), Port: 443}
		pc := n.ListenUDPAt(relayUDP)
		t.Cleanup(func() { _ = pc.Close() })
		var refuse atomic.Bool
		q, err := ListenQUIC(QUICConfig{PacketConn: pc, TLS: &tls.Config{Certificates: []tls.Certificate{cert}}, Budget: legCost,
			Named: map[string]func(*quic.Conn) (string, error){alpn: func(*quic.Conn) (string, error) {
				if refuse.Load() {
					return "", errors.New("refused")
				}
				return "agent", nil
			}}})
		if err != nil {
			t.Fatal(err)
		}
		var carriers atomic.Int32
		go func() { _ = q.Serve(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { carriers.Add(1) })) }()
		t.Cleanup(func() {
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			_ = q.Close(ctx)
		})
		ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
		defer cancel()
		peer := func() *quiclink.Node {
			tr := &quic.Transport{Conn: n.ListenUDP()}
			p, err := quiclink.New(quiclink.Config{Dial: func(ctx context.Context, _ string, qc *quic.Config) (*quic.Conn, error) {
				return tr.Dial(ctx, relayUDP, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{alpn}}, qc) //nolint:gosec // test-only self-signed relay cert
			}})
			if err != nil {
				t.Fatal(err)
			}
			go func() {
				_ = p.Serve(func(_ string, h []byte, s peerlink.Session) { _, _ = s.Write(h); _ = s.Close() })
			}()
			t.Cleanup(func() {
				done, cancel := context.WithCancel(context.Background())
				cancel()
				_ = p.Drain(done)
				_ = tr.Close()
			})
			return p
		}
		// answered reports whether the relay left a session p opens open: a
		// reset one reads an error before its end.
		answered := func(p *quiclink.Node, header string) bool {
			octx, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			s, err := p.Open(octx, "relay", []byte(header))
			if err != nil {
				return false
			}
			defer s.Close() //nolint:errcheck
			_, _ = io.WriteString(s, "GET / HTTP/1.1\r\nHost: relay\r\n\r\n")
			_, err = io.ReadAll(s)
			return err == nil
		}
		a := peer()
		for _, h := range []string{CarrierProto, "other"} {
			if answered(a, h) || carriers.Load() != 0 {
				t.Fatalf("a named peer's own session %q was served (%d on the carrier route)", h, carriers.Load())
			}
		}
		s, err := q.Node().Open(ctx, "agent", []byte("toward the agent"))
		if err != nil {
			t.Fatal(err)
		}
		if b, err := io.ReadAll(s); err != nil || string(b) != "toward the agent" {
			t.Fatalf("the relay's session toward the named peer: %q, %v", b, err)
		}
		_ = s.Close()

		if q.Room() {
			t.Fatal("the pool has room beside a named connection that fills it")
		}
		raw := func() (*quic.Conn, error) {
			tr := &quic.Transport{Conn: n.ListenUDP()}
			t.Cleanup(func() { _ = tr.Close() })
			dctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			return tr.Dial(dctx, relayUDP, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{alpn}}, nil) //nolint:gosec // test-only self-signed relay cert
		}
		var te *quic.TransportError
		if _, err := raw(); !errors.As(err, &te) || !te.Remote {
			t.Fatalf("a second connection past the pool: %v, want the relay's refusal", err)
		}
		// Its hello is two datagrams, each refused by itself: the second, late,
		// would take the room the drain frees.
		synctest.Wait()
		done, stop := context.WithCancel(context.Background())
		stop()
		_ = a.Drain(done)
		// Its close may not reach the relay (now and then, by the order of the
		// peer's goroutines): the idle timeout, 15 s, gives the room back then.
		for end := time.Now().Add(20 * time.Second); !q.Room() && time.Now().Before(end); {
			time.Sleep(100 * time.Millisecond)
		}
		refuse.Store(true)
		c, err := raw()
		if err != nil {
			t.Fatalf("a connection once the pool had room again: %v", err)
		}
		select {
		case <-c.Context().Done(): // refused by its hook, not by its idle timeout
			var ae *quic.ApplicationError
			if err := context.Cause(c.Context()); !errors.As(err, &ae) || ae.ErrorMessage != "refused" {
				t.Fatalf("a connection its hook refused ended with %v, want the hook's reason", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("a connection its hook refused stayed open")
		}
	})
}
