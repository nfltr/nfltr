// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"os"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/nfltr/relay/client/tlsend"
	"github.com/nfltr/nfltr/relay/proto/wire/dataplane"
)

// TestOrgSessionTellsByItsName: the four pairs of an organisation session's
// ends, this version's and one's of the release before, whose names lack
// InstanceALPNSuffix. The agent says its instance only to a client that
// negotiated the name with it, an old client gets the bytes it had, and
// either way the session echoes. Machine, group and datagram names alike
// (mutants told-to-an-old-client, awaited-from-an-old-agent, told-to-none).
func TestOrgSessionTellsByItsName(t *testing.T) {
	t.Parallel()
	for _, proto := range []string{MachineALPN("web", "pg"), GroupALPN("pg", "db"), DatagramALPN(MachineALPN("web", "pg"))} {
		for _, gossip := range []bool{false, true} {
			for _, oldAgent := range []bool{false, true} {
				for _, oldClient := range []bool{false, true} {
					orgPair(t, proto, gossip, oldAgent, oldClient)
				}
			}
		}
	}
}

func orgPair(t *testing.T, proto string, gossip, oldAgent, oldClient bool) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) {
		settleAtEnd(t)
		o := newTestOrg(t)
		srv, cli := o.machine(t, "web", []string{"db"}, time.Hour, false), o.machine(t, "cli", []string{"db"}, time.Hour, false)
		what := func() string {
			return proto + map[bool]string{true: " with the head exchange's name"}[gossip] + map[bool]string{true: ", an old agent"}[oldAgent] + map[bool]string{true: ", an old client"}[oldClient]
		}
		serve := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{srv}, NextProtos: sessionProtos(proto, gossip)}
		dial := &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: o.pool, ServerName: "web.org.internal", Certificates: []tls.Certificate{cli}}
		BindNameTLS(dial, []string{proto}, gossip)
		if oldAgent {
			serve.NextProtos = withoutInstance(serve.NextProtos)
		}
		if oldClient {
			dial.NextProtos = withoutInstance(dial.NextProtos)
		}
		want := 0
		if !oldAgent && !oldClient {
			want = dataplane.InstanceSize
		}
		// open is a session up at both ends, not framed at the client.
		open := func() (*orgConn, *directServer) {
			s, c := memPipe(t)
			d := &directServer{instance: dataplane.NewInstance(), detach: time.Second, sessions: map[*directSession]struct{}{}, quic: map[string][]byte{}}
			go func() {
				tc := tlsend.Server(s, serve)
				if err := tc.Handshake(); err != nil {
					return // the client says why
				}
				relayed, pc := frameOrgSession(s, tc, nil, d, nil)
				defer relayed.Abort()
				_, _ = io.Copy(pc, pc)
				_ = pc.Close()
			}()
			tc := newOrgConn(c, dial)
			if err := tc.tc.HandshakeContext(context.Background()); err != nil {
				t.Fatalf("%s: %v", what(), err)
			}
			if err := checkNegotiated(tc.ConnectionState(), proto); err != nil {
				t.Fatalf("%s: %v", what(), err)
			}
			return tc, d
		}
		tc, d := open()
		_ = tc.tc.SetReadDeadline(time.Now().Add(time.Second))
		b := make([]byte, 64)
		if n, err := io.ReadFull(tc.tc, b); n != want || !errors.Is(err, os.ErrDeadlineExceeded) || want > 0 && !slices.Equal(b[:n], d.instance.Bytes()) {
			t.Errorf("%s: the agent's first bytes are %x (%v), want %d", what(), b[:n], err, want)
		}
		_ = tc.tc.Reset()

		tc, d = open()
		if _, err := io.WriteString(tc, "ping"); err != nil {
			t.Fatalf("%s: %v", what(), err)
		}
		if _, err := io.ReadFull(tc, b[:4]); err != nil || string(b[:4]) != "ping" {
			t.Fatalf("%s: read %q, %v", what(), b[:4], err)
		}
		if i := tc.ds.first.told.instance(); (want > 0) != (i == d.instance) || want == 0 && !i.IsZero() {
			t.Errorf("%s: the client took instance %v", what(), i)
		}
		_ = tc.Close()
	})
}
