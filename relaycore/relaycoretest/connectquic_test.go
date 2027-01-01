// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package relaycoretest_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"net"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/link/peerlink/quiclink"
	"github.com/nfltr/nfltr/relay/client/nf1"
	"github.com/nfltr/nfltr/relay/proto/wire/dataplane"
	"github.com/nfltr/nfltr/relaycore/relaycoretest"
	"github.com/nfltr/nfltr/relaycore/relaycoretest/memnettest"
	"github.com/nfltr/quic-go"
)

// dialConnectQUIC is a client's data connection to r over QUIC before its
// upgrade: a QUIC connection from a socket of n offering
// dataplane.ConnectALPN alone, no hello, and one session with header
// dataplane.ConnectProto, which carries the upgrade request and then the
// link as a TCP connection does.
func dialConnectQUIC(ctx context.Context, t *testing.T, n *memnettest.Net, r *relaycoretest.Relay) (net.Conn, error) {
	t.Helper()
	ua, err := net.ResolveUDPAddr("udp", r.QUIC)
	if err != nil {
		t.Fatal(err)
	}
	ua.IP = ua.IP.To4() // n's UDP routes by the IP's bytes
	tr := &quic.Transport{Conn: n.ListenUDP()}
	tc := r.QUICTLS.Clone()
	tc.NextProtos = []string{dataplane.ConnectALPN}
	node, err := quiclink.New(quiclink.Config{Dial: func(ctx context.Context, _ string, qc *quic.Config) (*quic.Conn, error) {
		return tr.Dial(ctx, ua, tc, qc)
	}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		done, cancel := context.WithCancel(context.Background())
		cancel()
		_ = node.Drain(done)
		_ = tr.Close()
	})
	s, err := node.Open(ctx, r.QUIC, []byte(dataplane.ConnectProto))
	if err != nil {
		return nil, err
	}
	return s.(net.Conn), nil
}

// TestNF1OverQUIC: a client with no credential reaches an agent's
// capability address on a data connection that rides QUIC to the relay's
// agent-link port (dataplane.ConnectALPN): the upgrade and the link are
// the TCP ones, and 1 MiB echoes byte for byte.
func TestNF1OverQUIC(t *testing.T) {
	//serial: sets nf1.* in the process-global viper config every running relay core reads (no per-relay config to inject)
	synctest.Test(t, func(t *testing.T) {
		n := memnettest.NewNet(1)
		n.RelayQUIC = true
		enableNF1(t, 64)
		r := relaycoretest.NewSim(t, n, "10.1.0.1") // an address no ListenUDP socket of n takes
		if r.QUIC == "" {
			t.Fatal("the sim relay serves no QUIC")
		}
		keyFile := filepath.Join(t.TempDir(), "key")
		writeKey(t, keyFile, r.Key)
		ag := startNF1Agent(t, n, r.GRPC, keyFile)
		dials := 0
		c := dialUntil(t, ag.l.Address(), nf1.Options{DialRelay: func(ctx context.Context, _ string) (net.Conn, error) {
			dials++
			return dialConnectQUIC(ctx, t, n, r)
		}})
		defer c.Close() //nolint:errcheck
		if dials == 0 {
			t.Fatal("the session did not ride the QUIC data connection")
		}
		sent := make([]byte, 1<<20)
		_, _ = rand.Read(sent)
		go func() { _, _ = c.Write(sent) }()
		got := make([]byte, len(sent))
		_ = c.SetReadDeadline(time.Now().Add(60 * time.Second))
		if _, err := io.ReadFull(c, got); err != nil {
			t.Fatalf("the echo: %v", err)
		}
		if !bytes.Equal(got, sent) {
			t.Fatal("the echo differs from what was sent")
		}
	})
}
