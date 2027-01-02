// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package nfnet

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nfltr/nfltr/relay/client/internal/relaynames"
)

// TestOneLookupForAStart: a Dialer's connections to its relay over UDP share
// one lookup of its name, and go to the name's next address once one took no
// connection. On this machine's loopback, where nothing answers.
func TestOneLookupForAStart(t *testing.T) {
	t.Parallel()
	silent, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	_, port, _ := net.SplitHostPort(silent.LocalAddr().String())
	relay := net.JoinHostPort("relay.example", port)

	d := dialer(t, Config{Relay: relay})
	var asked atomic.Int32
	d.names = relaynames.New(func(context.Context, string) ([]netip.Addr, error) {
		asked.Add(1)
		return []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("::1")}, nil
	})
	first := func() string {
		at, err := d.names.Resolve(t.Context(), relay)
		if err != nil {
			t.Fatal(err)
		}
		return at.Addr().String()
	}

	r := d.nf1Race(t.Context(), relay, nil)
	if r.key != "127.0.0.1" || r.quic == nil {
		t.Fatalf("the race: key %q, over UDP %v; want this machine's address", r.key, r.quic != nil)
	}
	stopped, stop := context.WithCancel(t.Context())
	time.AfterFunc(50*time.Millisecond, stop)
	if _, err := r.quic(stopped); err == nil {
		t.Fatal("a connection to nobody")
	}
	if got := first(); got != "127.0.0.1" {
		t.Errorf("after a dial its caller stopped: %s next, want the same address", got)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer cancel()
	if _, err := r.quic(ctx); err == nil || errors.Is(err, context.Canceled) {
		t.Fatalf("a connection to nobody: %v", err)
	}
	if got := first(); got != "::1" {
		t.Errorf("after a dial nobody answered: %s next, want the name's other address", got)
	}
	if n := asked.Load(); n != 1 {
		t.Errorf("%d lookups, want 1", n)
	}
}
