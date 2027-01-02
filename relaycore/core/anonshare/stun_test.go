// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build !js

package anonshare

import (
	"net"
	"testing"
	"testing/synctest"

	"github.com/nfltr/nfltr/relaycore/core/relaylist"
	"github.com/nfltr/nfltr/relaycore/relaycoretest/stuntest"
)

// TestSharePortAnswersSTUN: a client that asks the STUN address the relay
// list advertises for a share relay (relaylist Relay.STUNAddr: the URL's
// port) gets a Binding success naming its own address as the relay saw it
// (XOR-MAPPED-ADDRESS), from the share port's UDP socket the QUIC carriers
// already listen on (stunserve.ServeNonQUIC on their Transport): no port
// of its own. Mutants: anonshare-stun-not-served (ServeNonQUIC never
// started) and relaylist-stun-url-port (another port advertised).
func TestSharePortAnswersSTUN(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		qr := newQUICRelay(t, true)
		synctest.Wait() // the relay serves (until then quic-go drops non-QUIC datagrams; a client retransmits)
		r := relaylist.Relay{URL: qr.cl.Base, STUN: 443}
		to, err := net.ResolveUDPAddr("udp", r.STUNAddr())
		if err != nil {
			t.Fatal(err)
		}
		pc := qr.net.ListenUDP()
		t.Cleanup(func() { _ = pc.Close() })
		got := stuntest.Binding(t, pc, to)
		if want := pc.LocalAddr().(*net.UDPAddr); !got.IP.Equal(want.IP) || got.Port != want.Port {
			t.Fatalf("STUN at %s mapped %s; want the client's own %s", to, got, want)
		}
	})
}
