// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"context"
	"crypto/tls"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/internal/relaydial"
	"github.com/nfltr/nfltr/relay/client/internal/relaynames"
	"github.com/nfltr/nfltr/relay/proto/wire/dataplane"
	"github.com/nfltr/quic-go"
)

// TestRelayNameLookedUpOnce: a direct path's address checks and an agent's link take the relay's
// address its Dialer looked up, one that gave nothing is left out next time,
// and a changed network forgets them.
func TestRelayNameLookedUpOnce(t *testing.T) {
	t.Parallel()
	silent, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	_, port, _ := net.SplitHostPort(silent.LocalAddr().String())
	relay := net.JoinHostPort("relay.example", port)

	var asked atomic.Int32
	names := relaynames.New(func(context.Context, string) ([]netip.Addr, error) {
		asked.Add(1)
		return []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("127.0.0.2")}, nil
	})
	next := func(when, want string, lookups int32) {
		t.Helper()
		at, err := names.Resolve(t.Context(), relay)
		if err != nil || at.Addr().String() != want || asked.Load() != lookups {
			t.Errorf("%s: %v (%v) after %d lookups, want %s after %d", when, at, err, asked.Load(), want, lookups)
		}
	}
	next("the Dialer's own", "127.0.0.1", 1)

	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx := relaydial.WithNames(relaydial.WithUDP(t.Context(), func() net.PacketConn { return pc }), names)
	d, err := newDirectClientContext(ctx, DirectClientConfig{})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	qctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer cancel()
	if a, err := d.ep.QAD(qctx, relay, &tls.Config{ServerName: "relay.example"}); err == nil {
		t.Fatalf("an address from nobody: %v", a)
	}
	next("after a check nobody answered", "127.0.0.2", 1)
	p, _ := strconv.Atoi(port)
	l := &agentLink{logger: slog.New(slog.DiscardHandler), offer: dataplane.AgentLinkOffer{QUICPort: p}, dial: RelayDialer{QUIC: &QUICDialer{Host: "relay.example", TLS: &tls.Config{}, Transport: d.ep.tr, names: names}}}
	if key := l.dial.QUIC.networkKey(t.Context(), p); key == "" {
		t.Error("the agent link knows no network to its relay")
	}
	lctx, stop := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer stop()
	if _, err := l.dialQUIC(lctx, &quic.Config{}, nil); err == nil {
		t.Fatal("an agent link to nobody")
	}
	next("after an agent link nobody answered", "127.0.0.1", 2)
	d.ep.forgetNAT()
	next("after the network changed", "127.0.0.1", 3)
}
