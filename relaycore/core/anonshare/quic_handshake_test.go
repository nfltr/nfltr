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
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/link/peerlink/quiclink"
	"github.com/nfltr/nfltr/relaycore/internal/platform/testcert"
	"github.com/nfltr/nfltr/relaycore/relaycoretest/memnettest"
	"github.com/nfltr/quic-go"
)

// bareCarriers serves h's carriers on n's 10.0.0.1:443 with a pool of legs
// legs until the test ends.
func bareCarriers(t *testing.T, n *memnettest.Net, cert tls.Certificate, legs int64, h http.Handler) (*QUICCarriers, *net.UDPAddr) {
	t.Helper()
	at := &net.UDPAddr{IP: net.IPv4(10, 0, 0, 1).To4(), Port: 443}
	pc := n.ListenUDPAt(at)
	t.Cleanup(func() { _ = pc.Close() })
	q, err := ListenQUIC(QUICConfig{PacketConn: pc, TLS: &tls.Config{Certificates: []tls.Certificate{cert}}, Budget: legs * legCost})
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = q.Serve(h) }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = q.Close(ctx)
	})
	return q, at
}

// dialBare is a QUIC connection to at from pc that opens nothing.
func dialBare(ctx context.Context, t *testing.T, pc net.PacketConn, at net.Addr, qc *quic.Config) (*quic.Conn, error) {
	tr := &quic.Transport{Conn: pc}
	t.Cleanup(func() { _ = tr.Close() })
	return tr.Dial(ctx, at, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{quiclink.ALPNEndAck}}, qc) //nolint:gosec // test-only self-signed relay cert
}

// unheard is the socket of a forged source: the relay's answers go
// elsewhere.
type unheard struct{ net.PacketConn }

func (u unheard) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		if _, _, err := u.PacketConn.ReadFrom(p); err != nil {
			return 0, nil, err
		}
	}
}

// TestForgedSourcesLeaveThePoolItsRoom: hellos from addresses that never
// answer take a bounded part of the QUIC pool, and a party that does
// answer still gets its leg.
func TestForgedSourcesLeaveThePoolItsRoom(t *testing.T) {
	t.Parallel()
	cert := testcert.Generate(t)
	synctest.Test(t, func(t *testing.T) {
		const legs = 64
		n := memnettest.NewNet(1)
		q, at := bareCarriers(t, n, cert, legs, http.NotFoundHandler())
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		defer cancel()
		for i := range byte(2 * legs) {
			pc := n.ListenUDPAt(&net.UDPAddr{IP: net.IPv4(10, 9, 0, i+1).To4(), Port: 4000})
			go func() { _, _ = dialBare(ctx, t, unheard{pc}, at, nil) }()
		}
		time.Sleep(time.Second)
		if !q.Room() {
			t.Error("forged sources fill the QUIC pool")
		}
		if _, err := dialBare(ctx, t, n.ListenUDP(), at, nil); err != nil {
			t.Errorf("a party that answers, beside forged sources: %v", err)
		}
		<-ctx.Done()
		synctest.Wait()
	})
}

// TestALegThatOpensNothingEnds: a finished handshake that opens no session
// keeps its part of the pool for openWait; one whose carrier runs is not
// timed.
func TestALegThatOpensNothingEnds(t *testing.T) {
	t.Parallel()
	cert := testcert.Generate(t)
	synctest.Test(t, func(t *testing.T) {
		n := memnettest.NewNet(1)
		over := make(chan struct{})
		q, at := bareCarriers(t, n, cert, 2, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			<-over
			_, _ = io.WriteString(w, "done")
		}))
		bare := make(chan *quic.Conn, 1)
		party := func(opens bool) *quiclink.Node {
			p, err := quiclink.New(quiclink.Config{Dial: func(ctx context.Context, _ string, qc *quic.Config) (*quic.Conn, error) {
				c, err := dialBare(ctx, t, n.ListenUDP(), at, qc)
				if err == nil && !opens {
					bare <- c
					return nil, errors.New("opens nothing")
				}
				return c, err
			}})
			if err != nil {
				t.Fatal(err)
			}
			return p
		}
		busy := party(true)
		defer func() {
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			_ = busy.Drain(ctx)
		}()
		s, err := busy.Open(t.Context(), "relay", []byte(CarrierProto))
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.WriteString(s, "GET / HTTP/1.1\r\nHost: relay\r\nConnection: close\r\n\r\n")
		_, _ = party(false).Open(t.Context(), "relay", []byte(CarrierProto))
		idle := <-bare // its keep-alives hold it past every idle timeout
		select {
		case <-idle.Context().Done():
		case <-time.After(11 * time.Second):
			t.Error("a leg that opened nothing is still held")
		}
		time.Sleep(20 * time.Second)
		if !q.Room() {
			t.Error("the leg's part of the pool did not come back")
		}
		close(over)
		if b, err := io.ReadAll(s); err != nil || len(b) == 0 {
			t.Errorf("the running carrier read %q, %v", b, err)
		}
		_ = s.Close()
		_ = idle.CloseWithError(0, "")
	})
}
