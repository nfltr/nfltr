// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/link"
	"github.com/nfltr/link/peerlink"
	"github.com/nfltr/link/peerlink/quiclink"
	"github.com/nfltr/quic-go"
)

// Sessions that end by an abort give their place on the connection back,
// whoever aborts and however early: after 10,000 of them one QUIC
// connection still opens a session that carries bytes both ways. (A
// connection admits link.DefaultMaxSessions at once: a place lost per
// abort would stop it after that many.)
func TestAbortedSessionsGiveTheirPlaceBack(t *testing.T) {
	t.Parallel()
	const aborts, atOnce = 10_000, 100
	if aborts < 4*link.DefaultMaxSessions {
		t.Fatalf("%d aborts do not pass the limit of %d sessions often enough", aborts, link.DefaultMaxSessions)
	}
	synctest.Test(t, func(t *testing.T) {
		h := newMemHost()
		pc := h.listen(t)
		tr := &quic.Transport{Conn: h.listen(t)}
		defer tr.Close() //nolint:errcheck
		srvTLS := &tls.Config{MinVersion: tls.VersionTLS13, NextProtos: []string{quiclink.ALPNEndAck},
			Certificates: []tls.Certificate{newTestOrg(t).machine(t, "web", nil, time.Hour, false)}}
		a, err := quiclink.New(quiclink.Config{PacketConn: pc, TLS: srvTLS, Liveness: link.LivenessFast,
			ServedPeer: func(*quic.Conn) (string, error) { return "laptop", nil }})
		if err != nil {
			t.Fatal(err)
		}
		var dials atomic.Int32
		b, err := quiclink.New(quiclink.Config{Liveness: link.LivenessFast,
			Dial: func(ctx context.Context, _ string, qc *quic.Config) (*quic.Conn, error) {
				dials.Add(1)
				return tr.Dial(ctx, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: pc.port}, &tls.Config{MinVersion: tls.VersionTLS13, InsecureSkipVerify: true, // #nosec G402 -- a test's own pair
					NextProtos: []string{quiclink.ALPNEndAck}}, qc)
			}})
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			_ = a.Serve(func(_ string, header []byte, s peerlink.Session) {
				go func() {
					if string(header) == "server aborts" {
						_ = s.Reset()
						return
					}
					if _, err := io.Copy(s, s); err != nil {
						_ = s.Reset()
						return
					}
					_ = s.Close()
				}()
			})
		}()
		abort := func(i int) error {
			kind := []string{"at once", "after bytes", "server aborts"}[i%3]
			s, err := b.Open(t.Context(), "web", []byte(kind))
			if err != nil {
				return err
			}
			switch kind {
			case "after bytes":
				if _, err := s.Write([]byte("x")); err == nil {
					_, _ = io.ReadFull(s, make([]byte, 1))
				}
			case "server aborts":
				if _, err := io.ReadAll(s); err == nil {
					return errors.New("the server's abort read as a clean end")
				}
			}
			return s.Reset()
		}
		var next atomic.Int32
		var wg sync.WaitGroup
		for range atOnce {
			wg.Go(func() {
				for i := int(next.Add(1)); i <= aborts; i = int(next.Add(1)) {
					if err := abort(i); err != nil {
						t.Errorf("abort %d: %v", i, err)
						return
					}
				}
			})
		}
		wg.Wait()
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		// As many at once as a connection admits: every place is back.
		held := make([]peerlink.Session, link.DefaultMaxSessions)
		for i := range held {
			if held[i], err = b.Open(ctx, "web", nil); err != nil {
				t.Fatalf("session %d after %d aborts: %v", i, aborts, err)
			}
		}
		for _, s := range held {
			if _, err := s.Write([]byte("hello")); err != nil {
				t.Fatal(err)
			}
			_ = s.CloseWrite()
			if got, err := io.ReadAll(s); err != nil || string(got) != "hello" {
				t.Fatalf("after %d aborts a session carries %q, %v", aborts, got, err)
			}
			_ = s.Close()
		}
		if n := dials.Load(); n != 1 {
			t.Errorf("%d connections, want the first to serve them all", n)
		}
		_ = b.Drain(ctx)
		_ = a.Drain(ctx)
	})
}
