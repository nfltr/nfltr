// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"io"
	"net"
	"net/netip"
	"runtime"
	"testing"
	"testing/synctest"
)

// TestPathLogOffers: the kinds of address are told apart (a carrier's
// shared range is no public address), and two ends are on one public
// address by their IPv4 or their IPv6 /64, never by a local one.
func TestPathLogOffers(t *testing.T) {
	t.Parallel()
	as := func(ss ...string) (out []netip.AddrPort) {
		for _, s := range ss {
			out = append(out, netip.AddrPortFrom(netip.MustParseAddr(s), 1))
		}
		return out
	}
	for _, c := range []struct {
		name         string
		mine, theirs []netip.AddrPort
		own, peer    PathOffer
		one, two     bool
	}{
		{"none", nil, nil, PathOffer{}, PathOffer{}, false, false},
		{"one IPv4", as("192.168.1.2", "198.51.100.7"), as("192.168.1.3", "::ffff:198.51.100.7"), PathOffer{Local: true, Public: true}, PathOffer{Local: true, Public: true}, true, false},
		{"two", as("198.51.100.7"), as("198.51.100.8"), PathOffer{Public: true}, PathOffer{Public: true}, false, true},
		{"one /64", as("2001:db8:1:2::3", "198.51.100.7"), as("2001:db8:1:2::9", "198.51.100.8"), PathOffer{Public: true, IPv6: true}, PathOffer{Public: true, IPv6: true}, true, false},
		{"other families", as("2001:db8:1:2::3"), as("198.51.100.8"), PathOffer{Public: true, IPv6: true}, PathOffer{Public: true}, false, false},
		{"local only", as("fe80::1", "fd00::1", "10.0.0.1", "100.64.3.4"), as("10.0.0.1"), PathOffer{Local: true}, PathOffer{Local: true}, false, false},
	} {
		p := &PathLog{}
		p.offered(c.mine, c.theirs, nil, nil)
		f := p.Facts()
		if f.Own != c.own || f.Peer != c.peer || f.OnePublic != c.one || f.TwoPublic != c.two {
			t.Errorf("%s: %+v", c.name, f)
		}
	}
}

// TestPathLogRelayTCP: a TCP connection's round trip and packets are read
// from the system while it lives, and what was read last stays in the sum
// once it closed.
func TestPathLogRelayTCP(t *testing.T) {
	t.Parallel()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close() //nolint:errcheck
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { _, _ = io.Copy(c, c); _ = c.Close() }()
		}
	}()
	p := &PathLog{}
	var last PathLeg
	for i := range 2 {
		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		p.RelayTCP(c)
		b := make([]byte, 100<<10)
		go c.Write(make([]byte, len(b))) //nolint:errcheck
		if _, err := io.ReadFull(c, b); err != nil {
			t.Fatal(err)
		}
		f := p.Facts()
		if len(f.Relay) != 1 || f.Relay[0].Conns != i+1 || f.Relay[0].Transport != TransportTCP {
			t.Fatalf("%d connections: %+v", i+1, f.Relay)
		}
		if l := f.Relay[0]; (runtime.GOOS == "linux" || runtime.GOOS == "darwin") && (l.Sent <= last.Sent || l.Arrived <= last.Arrived || runtime.GOOS == "linux" && l.RTT == 0) {
			t.Fatalf("after connection %d %+v, before it %+v", i+1, l, last)
		}
		last = f.Relay[0]
		_ = c.Close()
	}
	if l := p.Facts().Relay[0]; l != last || len(p.relay) != 0 && runtime.GOOS == "linux" {
		t.Errorf("closed connections: %+v, last read %+v, %d held", l, last, len(p.relay))
	}
}

// TestPathLogOfARound: both ends' logs tell a round nobody answered: the
// attempts, the client's reason, both NAT kinds and what each offered.
func TestPathLogOfARound(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		settleAtEnd(t)
		r, drop, _ := dropRig(t, 0, rigMem)
		drop.drop.Store(true)
		client, server := &PathLog{}, &PathLog{}
		r.d.cfg.paths = client
		srv := r.l.targets.services.direct
		srv.paths = server
		r.d.ep.edm.Store(edmHard)
		srv.ep.edm.Store(edmHard)
		_, _, events := r.session(t)
		waitPath(t, events, PathRelayed)
		if f := client.Facts(); f.Attempts != punchAttempts || f.Rounds != 1 || f.Reason != ReasonNoAnswer || f.NAT != NATHard || f.PeerNAT != NATHard || f.Guessed || !f.Own.Local || !f.Peer.Local {
			t.Errorf("the client's: %+v", f)
		}
		if f := server.Facts(); f.Attempts != punchAttempts || f.Rounds != 0 || f.Reason != "" || f.NAT != NATHard || f.PeerNAT != NATHard || !f.Own.Local || !f.Peer.Local {
			t.Errorf("the server's: %+v", f)
		}
	})
}
