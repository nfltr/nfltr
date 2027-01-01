// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package connect

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/link"
	"github.com/nfltr/link/peerlink"
	"github.com/nfltr/link/peerlink/quiclink"
	relayv1 "github.com/nfltr/nfltr/relay/proto/nfltr/relay/v1"
	"github.com/nfltr/nfltr/relay/proto/pb"
	"github.com/nfltr/nfltr/relay/proto/wire/agentservices"
	"github.com/nfltr/nfltr/relay/proto/wire/dataplane"
	"github.com/nfltr/nfltr/relaycore/core/identity"
	"github.com/nfltr/nfltr/relaycore/core/session"
	"github.com/nfltr/nfltr/relaycore/internal/platform/testcert"
	"github.com/nfltr/nfltr/relaycore/platform/connectquic"
	"github.com/nfltr/nfltr/relaycore/relaycoretest/memnettest"
	"github.com/nfltr/quic-go"
)

// TestDrainEndsAQUICDataConnection: a data connection that rides QUIC
// (connectquic: the frontend is its handler, as it is the TCP port's) is
// one of the frontend's Clients like a TCP one: the relay's drain sends
// both GOAWAY and ends both, each client's Serve returning the same way,
// and an nf1 open on a QUIC data connection made during the drain is
// answered RELAY_DRAINING, as on TCP (TestNF1OpenWhileDrainingIsDraining).
func TestDrainEndsAQUICDataConnection(t *testing.T) {
	t.Parallel()
	cert := testcert.Generate(t)
	synctest.Test(t, func(t *testing.T) {
		n := memnettest.NewNet(1)
		f := &Frontend{Logger: slog.New(slog.DiscardHandler), Core: &session.Core{
			Dispatcher:    &session.Dispatcher{}, // no nf1 index: no agent serves an address here
			TCPDispatcher: session.NewTCPDispatcher(slog.New(slog.DiscardHandler), nil, nil),
			Reach:         func(context.Context, identity.Principal, session.Target) (string, string, error) { return "", "", nil },
		},
			Config: func() Config { return Config{Enabled: true, E2EEPolicy: "allow", NF1: true} },
			Caller: func(*http.Request) (identity.Principal, error) { return identity.Principal{}, nil },
		}
		ln, err := n.Listen("10.0.0.1:443")
		if err != nil {
			t.Fatal(err)
		}
		srv := &http.Server{Handler: f, ReadHeaderTimeout: 10 * time.Second}
		go func() { _ = srv.Serve(ln) }()
		t.Cleanup(func() { _ = srv.Close() })

		relayUDP := &net.UDPAddr{IP: net.IPv4(10, 0, 0, 1).To4(), Port: 443}
		cs := connectquic.New(f)
		relay, err := quiclink.New(quiclink.Config{
			PacketConn: n.ListenUDPAt(relayUDP),
			TLS:        &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}, NextProtos: []string{dataplane.ConnectALPN}},
			ServedPeer: func(q *quic.Conn) (string, error) {
				name, _ := cs.Peer(q)
				return name, nil
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			_ = relay.Serve(func(peer string, header []byte, s peerlink.Session) {
				if !cs.Session(peer, header, s) {
					_ = s.Reset()
				}
			})
		}()
		t.Cleanup(func() {
			done, cancel := context.WithCancel(context.Background())
			cancel()
			_ = relay.Drain(done)
			cs.Close()
		})
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		dialQUIC := func() net.Conn {
			t.Helper()
			tr := &quic.Transport{Conn: n.ListenUDP()}
			client, err := quiclink.New(quiclink.Config{Dial: func(ctx context.Context, _ string, qc *quic.Config) (*quic.Conn, error) {
				return tr.Dial(ctx, relayUDP, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{dataplane.ConnectALPN}}, qc) //nolint:gosec // test-only self-signed relay cert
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
			s, err := client.Open(ctx, "relay", []byte(dataplane.ConnectProto))
			if err != nil {
				t.Fatal(err)
			}
			return s.(net.Conn)
		}
		dialTCP := func() net.Conn {
			t.Helper()
			nc, err := n.Dial(ctx, "tcp", "10.0.0.1:443")
			if err != nil {
				t.Fatal(err)
			}
			return nc
		}
		upgrade := func(nc net.Conn) *dataplane.Mux {
			t.Helper()
			mux, _, err := dataplane.Upgrade(ctx, nc, "relay", "", session.TCPDataWindow)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = mux.Close() })
			return mux
		}
		// Each client serves its data connection until the relay ends it.
		ended := map[string]chan error{"tcp": make(chan error, 1), "quic": make(chan error, 1)}
		for name, dial := range map[string]func() net.Conn{"tcp": dialTCP, "quic": dialQUIC} {
			mux := upgrade(dial())
			go func() { ended[name] <- mux.Serve(nil) }()
		}
		synctest.Wait() // both upgraded connections are the frontend's Clients
		f.Clients.Drain(time.Now().Add(5 * time.Second))
		ends := map[string]string{}
		for name, ch := range ended {
			select {
			case err := <-ch:
				ends[name] = errString(err)
			case <-ctx.Done():
				t.Fatalf("the %s data connection outlived the relay's drain", name)
			}
		}
		if ends["quic"] != ends["tcp"] {
			t.Fatalf("the drain ended the QUIC data connection with %q, the TCP one with %q", ends["quic"], ends["tcp"])
		}

		// The open goes out before the client reads the relay's GOAWAY
		// (Serve not yet running): the open crosses it.
		mux := upgrade(dialQUIC())
		s, err := mux.Open(&pb.TCPData{Nf1Rid: bytes.Repeat([]byte{1}, agentservices.RIDSize), E2Ee: true, Answer: true})
		if err != nil {
			t.Fatal(err)
		}
		go func() { _ = mux.Serve(nil) }()
		var a *link.Abort
		if err := s.Answered(ctx); !errors.As(err, &a) {
			t.Fatalf("the open's answer: %v; want a refusal", err)
		}
		if reason, _ := dataplane.AbortReason(a); reason != relayv1.ErrorReason_ERROR_REASON_RELAY_DRAINING {
			t.Fatalf("draining: %v; want RELAY_DRAINING", reason)
		}
	})
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
