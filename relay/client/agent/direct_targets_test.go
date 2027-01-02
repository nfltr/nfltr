// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"crypto/tls"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nfltr/quic-go"
)

// sentTo is a socket that notes where each datagram went, and when one went
// there first.
type sentTo struct {
	net.PacketConn
	mu sync.Mutex
	at map[netip.AddrPort]time.Time
}

func (s *sentTo) WriteTo(b []byte, a net.Addr) (int, error) {
	to := a.(*net.UDPAddr).AddrPort()
	to = netip.AddrPortFrom(to.Addr().Unmap(), to.Port())
	if !to.Addr().IsLoopback() {
		s.mu.Lock()
		if _, ok := s.at[to]; !ok {
			s.at[to] = time.Now()
		}
		s.mu.Unlock()
		return len(b), nil // the test's network has loopback alone
	}
	return s.PacketConn.WriteTo(b, a)
}

// to is every address something went to.
func (s *sentTo) to() (as []netip.AddrPort) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for a := range s.at {
		as = append(as, a)
	}
	slices.SortFunc(as, netip.AddrPort.Compare)
	return as
}

// most is the most addresses first sent to within one minute.
func (s *sentTo) most() (n int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, from := range s.at {
		in := 0
		for _, at := range s.at {
			if d := at.Sub(from); d >= 0 && d < time.Minute {
				in++
			}
		}
		n = max(n, in)
	}
	return n
}

// ifacesOf lists as as a host's interfaces do.
func ifacesOf(as ...string) func() ([]net.Addr, error) {
	return func() (out []net.Addr, _ error) {
		for _, a := range as {
			ip, n, err := net.ParseCIDR(a)
			if err != nil {
				return nil, err
			}
			out = append(out, &net.IPNet{IP: ip, Mask: n.Mask})
		}
		return out, nil
	}
}

// targetsRig is a rig whose two ends note where they send, no direct path
// between them: a round tries every address it was given.
func targetsRig(t *testing.T) (r *directRig, client, agent *sentTo, agentEP *DirectEndpoint, changed func()) {
	t.Helper()
	r, _, _, mon := watchedDropRig(t, time.Second)
	client = &sentTo{PacketConn: r.d.ep.pc, at: map[netip.AddrPort]time.Time{}}
	_ = r.d.ep.tr.Close() // it is idle
	r.d.ep.pc, r.d.ep.tr = client, &quic.Transport{Conn: client}
	table := r.l.targets.services
	old := table.direct
	deaf := &dropConn{c: r.host.listen(t)}
	deaf.drop.Store(true)
	agent = &sentTo{PacketConn: deaf, at: map[netip.AddrPort]time.Time{}}
	ep := &DirectEndpoint{pc: agent, tr: &quic.Transport{Conn: agent}, loopback: true}
	d, err := newDirectServerOn(ep, old.org, old.services, old.modes, old.logger)
	if err != nil {
		t.Fatal(err)
	}
	table.direct = d
	t.Cleanup(func() { closeTestDirect(d) })
	return r, client, agent, ep, mon.fire
}

// TestDirectPrivateTargetsAreOnOurNetworks: a peer names addresses of
// private networks this machine is not on, and its own networks'
// broadcasts: nothing is sent there, from the client nor from the agent. One
// on a network this machine has is tried, and so is a public one.
func TestDirectPrivateTargetsAreOnOurNetworks(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		settleAtEnd(t)
		r, client, agent, agentEP, _ := targetsRig(t)
		named := []netip.AddrPort{}
		for _, a := range []string{"192.168.1.50:7", "203.0.113.9:7", "192.168.77.1:80", "100.64.9.9:7", "192.168.1.255:7", "[fd00:77::1]:7"} {
			named = append(named, netip.MustParseAddrPort(a))
		}
		want := named[:2]
		for _, ep := range []*DirectEndpoint{r.d.ep, agentEP} {
			ep.ifaces, ep.hosts = ifacesOf("192.168.1.2/24", "fd00:1::2/64"), named
		}
		_, tc, events := r.session(t)
		go func() { _, _ = tc.Write([]byte("x")) }()
		failRounds(t, events, 1)
		for name, s := range map[string]*sentTo{"client": client, "agent": agent} {
			if got := s.to(); !slices.Equal(got, want) {
				t.Errorf("the %s sent to %v, want %v", name, got, want)
			}
		}
	})
}

// TestDirectPrivateNetworkOfTheOrganisation: two machines of an organisation
// whose relay is inside its private network, in different subnets of it: once
// the relay's answer said so, which comes after the first addresses went,
// each sends to every private address the other names, but to no broadcast of
// its own network, and not to more than maxTargets a minute.
func TestDirectPrivateNetworkOfTheOrganisation(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		settleAtEnd(t)
		r, client, agent, agentEP, _ := targetsRig(t)
		named := []netip.AddrPort{}
		for _, a := range []string{"10.9.0.4:7", "100.64.9.9:7", "192.168.77.1:80", "[fd00:77::1]:7", "192.168.1.255:7"} {
			named = append(named, netip.MustParseAddrPort(a))
		}
		want := named[:4]
		for _, ep := range []*DirectEndpoint{r.d.ep, agentEP} {
			ep.ifaces, ep.hosts = ifacesOf("192.168.1.2/24", "fd00:1::2/64"), named
		}
		r.d.cfg.OwnQAD = "no port"
		r.d.cfg.QADTLS = func(string) *tls.Config {
			time.AfterFunc(50*time.Millisecond, func() { agentEP.private.Store(true) })
			r.d.ep.private.Store(true)
			return &tls.Config{MinVersion: tls.VersionTLS13}
		}
		start := time.Now()
		_, tc, events := r.session(t)
		go func() { _, _ = tc.Write([]byte("x")) }()
		failRounds(t, events, 1)
		for name, s := range map[string]*sentTo{"client": client, "agent": agent} {
			if got := s.to(); !slices.Equal(got, want) {
				t.Errorf("the %s sent to %v, want %v", name, got, want)
			}
			for a, at := range s.at {
				if d := at.Sub(start); d >= r.d.punchBound {
					t.Errorf("the %s sent to %v after %v, not in the first try", name, a, d)
				}
			}
		}
		var many []netip.AddrPort
		for i := range 2 * maxTargets {
			many = append(many, netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 8, 0, byte(i + 1)}), 7))
		}
		if got := len(r.d.ep.aimOrg("another", many...)); got != maxTargets {
			t.Errorf("%d addresses of a private network in one minute, want %d", got, maxTargets)
		}
		if got := r.d.ep.aim("a stranger", many...); len(got) != 0 {
			t.Errorf("a stranger has this machine send to %v", got)
		}
	})
}

// TestDirectStrangerNamesNoPrivateNetwork: the client of an address is no
// machine of the organisation, whatever certificate it shows, and neither is
// who serves one: also in a private network neither end sends to a private
// address the other names.
func TestDirectStrangerNamesNoPrivateNetwork(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		settleAtEnd(t)
		r := newNF1Rig(t, DirectOn, rigMem)
		r.d.punchBound = time.Second
		named := []netip.AddrPort{netip.MustParseAddrPort("10.9.0.4:7"), netip.MustParseAddrPort("203.0.113.9:7")}
		want := named[1:]
		ends := map[string]*sentTo{}
		for name, ep := range map[string]*DirectEndpoint{"client": r.d.ep, "agent": r.l.targets.services.direct.ep} {
			s := &sentTo{PacketConn: &dropConn{c: ep.pc}, at: map[netip.AddrPort]time.Time{}}
			s.PacketConn.(*dropConn).drop.Store(true)
			_ = ep.tr.Close() // it is idle
			ep.pc, ep.tr = s, &quic.Transport{Conn: s}
			ep.ifaces, ep.hosts = ifacesOf("192.168.1.2/24"), named
			ep.private.Store(true)
			ends[name] = s
		}
		ds, tc := r.handshake(t)
		events := r.run(t, ds, tc)
		go func() { _, _ = tc.Write([]byte("x")) }()
		failRounds(t, events, 1)
		for name, s := range ends {
			if got := s.to(); !slices.Equal(got, want) {
				t.Errorf("the %s sent to %v, want %v", name, got, want)
			}
		}
	})
}

// TestDirectPrivateAddresses: which addresses are a private network's: never a
// link-local one (a cloud's metadata service has one).
func TestDirectPrivateAddresses(t *testing.T) {
	t.Parallel()
	for a, want := range map[string]bool{
		"10.1.2.3": true, "172.16.0.1": true, "192.168.0.1": true, "100.64.0.1": true, "fd00::1": true, "::ffff:10.1.2.3": true,
		"169.254.169.254": false, "fe80::1": false, "127.0.0.1": false, "224.0.0.1": false, "0.0.0.0": false, "203.0.113.1": false, "198.51.100.1": false, "2001:db8::1": false,
	} {
		if got := isPrivate(netip.MustParseAddr(a)); got != want {
			t.Errorf("%s is private: %v, want %v", a, got, want)
		}
	}
}

// TestDirectTargetsAMinuteAreBounded: a peer names other addresses in every
// exchange, and the networks change as often as they please: neither end
// sends to more than maxTargets new ones a minute.
func TestDirectTargetsAMinuteAreBounded(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		settleAtEnd(t)
		r, client, agent, agentEP, changed := targetsRig(t)
		var n atomic.Uint32
		for _, ep := range []*DirectEndpoint{r.d.ep, agentEP} {
			ep.ifaces = func() ([]net.Addr, error) {
				var as []string
				for range 6 {
					i := n.Add(1)
					as = append(as, fmt.Sprintf("198.18.%d.%d/32", i>>8&255, i&255))
				}
				return ifacesOf(as...)()
			}
		}
		_, tc, _ := r.session(t)
		go func() { _, _ = tc.Write([]byte("x")) }()
		for range 60 {
			pause(3 * time.Second)
			changed()
		}
		for name, s := range map[string]*sentTo{"client": client, "agent": agent} {
			got := s.most()
			t.Logf("the %s sent to %d new addresses in one minute", name, got)
			if got > maxTargets || got == 0 {
				t.Errorf("the %s sent to %d new addresses in one minute, want 1 to %d", name, got, maxTargets)
			}
		}
	})
}
