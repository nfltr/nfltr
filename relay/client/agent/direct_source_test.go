// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"net"
	"net/netip"
	"slices"
	"testing"

	"github.com/nfltr/link/peerlink/quiclink"
)

// macAddrs is a Mac's interface list a week after it joined its Wi-Fi: one
// stable IPv6 address, a temporary one per day (the newest, last, is the one
// macOS sends from; the others are deprecated), and a virtual machine's
// bridge.
var macAddrs = []string{
	"127.0.0.1/8", "::1/128", "fe80::1/64",
	"192.168.1.17/24",
	"2001:db8:1:1::275/64",
	"2001:db8:1:1::7001/64", "2001:db8:1:1::7002/64", "2001:db8:1:1::7003/64",
	"2001:db8:1:1::7004/64", "2001:db8:1:1::7005/64", "2001:db8:1:1::7006/64",
	"192.168.139.3/23", "fd07:b51a:1::3/64",
}

const macSource = "2001:db8:1:1::7006"

// macEndpoint is an endpoint on a host with macAddrs.
func macEndpoint(t *testing.T) *DirectEndpoint {
	t.Helper()
	e, err := NewDirectEndpoint()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = e.Close() })
	e.ifaces = func() ([]net.Addr, error) {
		var out []net.Addr
		for _, s := range macAddrs {
			ip, n, err := net.ParseCIDR(s)
			if err != nil {
				return nil, err
			}
			out = append(out, &net.IPNet{IP: ip, Mask: n.Mask})
		}
		return out, nil
	}
	e.source = func(to netip.AddrPort) (netip.Addr, bool) {
		if to.Addr().Is6() {
			return netip.MustParseAddr(macSource), true
		}
		return netip.MustParseAddr("192.168.1.17"), true
	}
	return e
}

func hasAddr(as []netip.AddrPort, want string) bool {
	return slices.ContainsFunc(as, func(a netip.AddrPort) bool { return a.Addr() == netip.MustParseAddr(want) })
}

// TestCandidatesNameTheSourceAddress: an end's packets leave from the
// address its routing picks, so a stateful IPv6 firewall in front of either
// end opens for that address alone; a list cut to MaxCandidates in the
// interfaces' order left it out on a computer with many addresses (a phone
// has few), and the pair stayed relayed. Both the agent's first candidates
// and the client's early ones name it.
func TestCandidatesNameTheSourceAddress(t *testing.T) {
	t.Parallel()
	refl := netip.MustParseAddrPort("203.0.113.5:4242")
	none := func() []netip.AddrPort { return nil }
	t.Run("agent", func(t *testing.T) {
		t.Parallel()
		first, _ := macEndpoint(t).gather(none, none)
		for _, want := range []string{macSource, "192.168.1.17"} {
			if !hasAddr(first, want) {
				t.Errorf("the offer %v leaves out %s, the address this host sends from", first, want)
			}
		}
	})
	t.Run("client", func(t *testing.T) {
		t.Parallel()
		d := &DirectClient{ep: macEndpoint(t)}
		d.known.Store(&refl)
		early := d.early()
		for _, want := range []string{macSource, "192.168.1.17"} {
			if !hasAddr(early, want) {
				t.Errorf("the early candidates %v leave out %s, the address this host sends from", early, want)
			}
		}
	})
}

// TestCandidatesLeaveRoomForLearnedOnes: the peer dials at most
// MaxCandidates addresses, the ones it learns from probes included, so a
// computer names one address per IPv6 network, not each day's: with its
// address check and port mapping there is still room for a learned one. Its
// other networks' addresses stay.
func TestCandidatesLeaveRoomForLearnedOnes(t *testing.T) {
	t.Parallel()
	got := macEndpoint(t).hostCandidates()
	if len(got)+2 >= quiclink.MaxCandidates {
		t.Fatalf("%d host candidates %v: with two slow ones no room is left within %d", len(got), got, quiclink.MaxCandidates)
	}
	for _, want := range []string{"192.168.139.3", "fd07:b51a:1::3"} {
		if !hasAddr(got, want) {
			t.Errorf("%v leaves out %s, another network's", got, want)
		}
	}
}

// TestCandidatesWithoutARoute: a host whose routing names no source (no
// default route), or one the list does not hold, keeps the list as it is.
func TestCandidatesWithoutARoute(t *testing.T) {
	t.Parallel()
	for name, src := range map[string]func(netip.AddrPort) (netip.Addr, bool){
		"no route": func(netip.AddrPort) (netip.Addr, bool) { return netip.Addr{}, false },
		"unlisted": func(netip.AddrPort) (netip.Addr, bool) { return netip.MustParseAddr("198.51.100.9"), true },
	} {
		e := macEndpoint(t)
		e.source = src
		if got := e.hostCandidates(); len(got) != 10 {
			t.Errorf("%s: %d candidates %v, want the 10 the interfaces list", name, len(got), got)
		}
	}
}
