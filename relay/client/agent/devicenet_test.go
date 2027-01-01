// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"net"
	"net/netip"
	"slices"
	"testing"
)

// fired: m reported a change (one at most is pending).
func fired(m NetMonitor) bool {
	select {
	case _, ok := <-m.Changes():
		return ok
	default:
		return false
	}
}

// TestDeviceNetChanges: a new list is a change, the same one is not,
// Changed always is; a closed monitor's channel closes and gets no more.
func TestDeviceNetChanges(t *testing.T) {
	t.Parallel()
	var n DeviceNet
	m := n.monitor(nil)
	a, b := netip.MustParseAddr("192.168.1.20"), netip.MustParseAddr("::ffff:10.0.0.7")
	n.SetAddrs([]netip.Addr{a, b})
	if !fired(m) {
		t.Fatal("a new list: no change")
	}
	n.SetAddrs([]netip.Addr{netip.MustParseAddr("10.0.0.7"), a}) // the same, unmapped and in another order
	if fired(m) {
		t.Fatal("the same list: a change")
	}
	if got, _ := n.list(); !slices.Equal(got, []netip.Addr{netip.MustParseAddr("10.0.0.7"), a}) {
		t.Fatalf("list %v", got)
	}
	n.SetAddrs([]netip.Addr{}) // none: a change from the list
	if !fired(m) {
		t.Fatal("an empty list: no change")
	}
	n.Changed()
	if !fired(m) {
		t.Fatal("Changed: no change")
	}
	_ = m.Close()
	n.Changed()
	if _, ok := <-m.Changes(); ok {
		t.Fatal("a closed monitor got a change")
	}
}

// TestDeviceNetHostCandidates: an endpoint with a device's list offers it
// on its socket's port, filtered as the interfaces' (no loopback, no
// link-local), also where the interfaces are refused; an empty list
// offers none; with no list, the interfaces'.
func TestDeviceNetHostCandidates(t *testing.T) {
	t.Parallel()
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	e, err := newDirectEndpoint(pc)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close() //nolint:errcheck
	port := e.ownAddr().Port()
	e.dev, e.noHost = &DeviceNet{}, true // Android: the listing refused
	if got := e.hostCandidates(); got != nil {
		t.Fatalf("no list, listing refused: %v", got)
	}
	e.dev.SetAddrs([]netip.Addr{netip.MustParseAddr("192.168.1.20"), netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("fe80::1"), netip.MustParseAddr("2001:db8::5")})
	want := []netip.AddrPort{netip.AddrPortFrom(netip.MustParseAddr("192.168.1.20"), port), netip.AddrPortFrom(netip.MustParseAddr("2001:db8::5"), port)}
	if got := e.hostCandidates(); !slices.Equal(got, want) {
		t.Fatalf("device's list: %v, want %v", got, want)
	}
	e.dev.SetAddrs([]netip.Addr{})
	if got := e.hostCandidates(); len(got) != 0 {
		t.Fatalf("empty list: %v", got)
	}
	e.dev.SetAddrs(nil)
	e.noHost = false
	ifs, err := net.InterfaceAddrs()
	if err != nil {
		t.Skip("this host refuses the interfaces:", err)
	}
	var as []netip.Addr
	for _, a := range ifs {
		if p, err := netip.ParsePrefix(a.String()); err == nil {
			as = append(as, p.Addr())
		}
	}
	if got, want := e.hostCandidates(), e.sourceFirst(hostsOn(as, port)); !slices.Equal(got, want) {
		t.Fatalf("no list: %v, want the interfaces' %v", got, want)
	}
}

// osMonitor is a NetMonitor a test fires; Close closes its channel.
type osMonitor struct{ *netSignal }

func (m osMonitor) Changes() <-chan struct{} { return m.ch }
func (m osMonitor) Close() error             { m.end(); return nil }

// TestDeviceNetListNeverHidesTheInterfaces: a list given to a host whose
// OS lists its interfaces (a desktop, the CLI: the desktop app's tests
// give 127.0.0.1) leaves its host candidates, its addresses and its OS
// monitor as they were. The list replaced them, so the desktop app's
// direct path to nfltr receive lost every host candidate (loopback is
// filtered) and the share stayed relayed.
func TestDeviceNetListNeverHidesTheInterfaces(t *testing.T) {
	t.Parallel()
	have, err := hostAddrs()
	if err != nil {
		t.Skip("this host refuses the interfaces:", err)
	}
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	e, err := newDirectEndpoint(pc)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close() //nolint:errcheck
	port := e.ownAddr().Port()
	e.dev = &DeviceNet{}
	e.dev.SetAddrs([]netip.Addr{netip.MustParseAddr("127.0.0.1")})
	got, want := e.hostCandidates(), e.sourceFirst(hostsOn(have, port))
	slices.SortFunc(got, netip.AddrPort.Compare)
	slices.SortFunc(want, netip.AddrPort.Compare)
	if !slices.Equal(got, want) {
		t.Fatalf("host candidates with a list: %v, want the interfaces' %v", got, want)
	}
	if got, _ := e.dev.Addrs(); !slices.Equal(got, have) {
		t.Fatalf("Addrs with a list: %v, want the interfaces' %v", got, have)
	}
	os := osMonitor{newNetSignal()}
	m := e.dev.monitor(os)
	os.fire()
	if _, ok := <-m.Changes(); !ok {
		t.Fatal("the OS monitor's change did not reach the device's monitor")
	}
	_ = m.Close()
	if _, ok := <-os.Changes(); ok {
		t.Fatal("closing the device's monitor left the OS monitor open")
	}
}
