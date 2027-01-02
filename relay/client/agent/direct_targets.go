// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"
)

// Where a peer may have this machine send. The addresses of a punch are the
// peer's word, and what goes to them leaves from inside this machine's
// networks. So a private address counts only on a network this machine is on
// now, never that network's broadcast, and one peer names maxTargets
// addresses a minute at most. What that costs: two machines in different
// subnets of one routed private network, or behind one carrier's NAT, reach
// each other by their public addresses if the NAT sends such packets back
// in, else over the relay. An organisation with a relay inside its private
// network has no public addresses to fall back on: between two machines of it,
// each named to the other by its organisation's certificate, any private
// address counts (aimOrg) where the relay is at a private one and sees this
// machine at one. maxTargets holds there too.

const (
	// targetsEvery is the time maxTargets counts over.
	targetsEvery = time.Minute
	// maxTargets is how many addresses one peer has this machine send to in
	// targetsEvery: two rounds that name new ones in every attempt. A birthday
	// spray is one, its random ports bounded by birthdayProbes and
	// birthdayEvery.
	maxTargets = 32
	// maxStrangers is that of all the clients together that name themselves
	// by no certificate (a share's): as many as an agent keeps (askedMax),
	// each with a full list.
	maxStrangers = askedMax * 8
)

// targets are the addresses each peer had this machine send to lately. Safe
// for concurrent use.
type targets struct {
	mu sync.Mutex
	by map[string]map[netip.AddrPort]time.Time
}

// take reports whether peer may have a sent to, and counts it: one counted
// within targetsEvery is free.
func (t *targets) take(peer string, a netip.AddrPort) bool {
	now := time.Now()
	t.mu.Lock()
	defer t.mu.Unlock()
	for p, as := range t.by {
		for a, at := range as {
			if now.Sub(at) >= targetsEvery {
				delete(as, a)
			}
		}
		if len(as) == 0 {
			delete(t.by, p)
		}
	}
	as := t.by[peer]
	most := maxTargets
	if peer == "" {
		most = maxStrangers
	}
	if _, ok := as[a]; !ok && len(as) >= most {
		return false
	}
	if as == nil {
		if t.by == nil {
			t.by = map[string]map[netip.AddrPort]time.Time{}
		}
		as = map[netip.AddrPort]time.Time{}
		t.by[peer] = as
	}
	as[a] = now
	return true
}

// aim is those of as, addresses peer named, that this machine sends to.
func (e *DirectEndpoint) aim(peer string, as ...netip.AddrPort) (out []netip.AddrPort) {
	on := e.networks()
	for _, a := range as {
		if sendable(a.Addr(), on) && e.sent.take(peer, a) {
			out = append(out, a)
		}
	}
	return out
}

// aimOrg is aim for peer, a machine whose organisation certificate was
// checked: where the way to the relay is a private network (QAD), any address
// of a private one counts.
func (e *DirectEndpoint) aimOrg(peer string, as ...netip.AddrPort) (out []netip.AddrPort) {
	if !e.private.Load() {
		return e.aim(peer, as...)
	}
	on := e.networks()
	for _, a := range as {
		if (sendable(a.Addr(), on) || isPrivate(a.Addr()) && !broadcast(a.Addr(), on)) && e.sent.take(peer, a) {
			out = append(out, a)
		}
	}
	return out
}

// isPrivate: a is an address of a private network, or of a carrier's or an
// overlay's (RFC 6598). Never a link-local one, which no router passes on.
func isPrivate(a netip.Addr) bool {
	a = a.Unmap()
	return a.IsPrivate() || carrierShared.Contains(a)
}

// sendable: a is a public address, or one of the networks on; never the
// broadcast of one of them.
func sendable(a netip.Addr, on []netip.Prefix) bool {
	a = a.Unmap()
	inside := slices.ContainsFunc(on, func(n netip.Prefix) bool { return n.Contains(a) })
	return !broadcast(a, on) && (inside || isPublic(a) || a.IsLoopback()) // loopback: candidate's to refuse
}

// broadcast: a is the first or the last address of one of the networks on.
func broadcast(a netip.Addr, on []netip.Prefix) bool {
	a = a.Unmap()
	return slices.ContainsFunc(on, func(n netip.Prefix) bool {
		return n.Contains(a) && a.Is4() && n.Bits() < 31 && (a == n.Masked().Addr() || !n.Contains(a.Next()))
	})
}

// networks are the subnets this machine is on now: its interfaces'. A list
// that names addresses alone (a device's, a test's) gets the usual sizes; a
// public IPv4 address has none: its neighbours are anybody's.
func (e *DirectEndpoint) networks() []netip.Prefix {
	all, _ := e.subnets()
	return all
}

// subnets are networks, and those of them that are a LAN: on an interface
// that is no tunnel (a VPN's, however private its addresses).
func (e *DirectEndpoint) subnets() (all, lan []netip.Prefix) {
	if e.ifaces == nil && e.hosts == nil && !e.inMem && !e.noHost {
		if ifs, err := net.Interfaces(); err == nil {
			for _, i := range ifs {
				addrs, _ := i.Addrs()
				ps := prefixes(addrs)
				all = append(all, ps...)
				if i.Flags&net.FlagPointToPoint == 0 {
					lan = append(lan, ps...)
				}
			}
			return all, slices.Clip(lan)
		}
	}
	all = e.listed()
	for _, p := range all {
		if e.tunnel == nil || !e.tunnel(p) {
			lan = append(lan, p)
		}
	}
	return all, slices.Clip(lan)
}

func prefixes(addrs []net.Addr) (out []netip.Prefix) {
	for _, a := range addrs {
		if p, err := netip.ParsePrefix(a.String()); err == nil {
			out = append(out, p)
		}
	}
	return out
}

// listed is networks where the interfaces are not the system's to list.
func (e *DirectEndpoint) listed() (out []netip.Prefix) {
	usual := func(as []netip.Addr) {
		for _, a := range as {
			bits := 64
			if a = a.Unmap(); a.Is4() {
				bits = 24
				if isPublic(a) {
					bits = 32
				}
			}
			out = append(out, netip.PrefixFrom(a, bits))
		}
	}
	if e.ifaces == nil && (e.hosts != nil || e.inMem) {
		for _, a := range e.hostCandidates() {
			usual([]netip.Addr{a.Addr()})
		}
		return out
	}
	if !e.noHost {
		ifaces := net.InterfaceAddrs
		if e.ifaces != nil {
			ifaces = e.ifaces
		}
		if addrs, err := ifaces(); err == nil {
			return prefixes(addrs)
		}
	}
	as, _ := e.dev.list()
	usual(as)
	return slices.Clip(out)
}
