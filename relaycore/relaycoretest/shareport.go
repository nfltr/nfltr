// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package relaycoretest

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/proto/wire/dataplane"
	"github.com/nfltr/nfltr/relaycore/core/anonshare"
	"github.com/nfltr/nfltr/relaycore/core/session"
	"github.com/nfltr/nfltr/relaycore/internal/replicahook"
	"github.com/nfltr/nfltr/relaycore/platform/connectquic"
	"github.com/nfltr/quic-go"
)

// simQUICPool is a sim share port's memory for QUIC legs: more than a
// test's connections take.
const simQUICPool = 256 << 20

// answerQAD tells a QAD connection its own address, as a relay's port does.
func answerQAD(q *quic.Conn) {
	defer q.CloseWithError(0, "") //nolint:errcheck
	st, err := q.OpenUniStream()
	if err != nil {
		return
	}
	_, _ = st.Write([]byte(q.RemoteAddr().String()))
	_ = st.Close()
	select {
	case <-q.Context().Done():
	case <-time.After(5 * time.Second):
	}
}

// sharePort serves pc as a share relay serves its UDP port
// (memnettest.Net.ShareQUIC): the share carriers' Node, on it the agent
// link by its ALPN (session.ShareLink) and the clients' data connection.
// No share is on it: a sim's share relays are anonrelaytest's.
func sharePort(tb testing.TB, pc net.PacketConn, tc *tls.Config) replicahook.SharePort {
	done := make(chan struct{})
	tb.Cleanup(func() { <-done }) // before pc closes, after the relay stopped (cleanups run last first)
	return func(ctx context.Context, link *session.ShareLink, connect http.Handler) {
		defer close(done)
		cs := connectquic.New(connect)
		defer cs.Close()
		q, err := anonshare.ListenQUIC(anonshare.QUICConfig{PacketConn: pc, TLS: tc, Budget: simQUICPool,
			ALPNs: []string{dataplane.ConnectALPN}, Peer: cs.Peer, Session: cs.Session,
			Other: map[string]func(*quic.Conn){"nfltr-qad/1": answerQAD},
			Named: map[string]func(*quic.Conn) (string, error){dataplane.AgentLinkALPN: link.Peer}})
		if err != nil {
			tb.Errorf("relaycoretest: the share port: %v", err)
			return
		}
		link.Offer(q.Node(), pc.LocalAddr().(*net.UDPAddr).Port)
		served := make(chan struct{})
		go func() { defer close(served); _ = q.Serve(http.NotFoundHandler()) }()
		<-ctx.Done()
		link.Offer(nil, 0)
		cctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = q.Close(cctx)
		<-served
	}
}
