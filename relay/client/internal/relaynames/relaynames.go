// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

// Package relaynames keeps a relay's looked-up addresses for the time of a
// transfer's start. A share's start opens several connections to one relay
// (the sessions', the direct path's control session's, the address checks,
// the agent's link), and each looked its name up again, some twice: where
// the name server is slow (no cache on the device, a mobile network) the
// lookups stood one after the other in the way of the first byte and of the
// direct path.
package relaynames

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/nfltr/nfltr/relay/client/internal/quicfirst"
)

const (
	// kept is how long an answer is used: a start's connections come within
	// seconds, and a relay that moved is found again soon after.
	kept = time.Minute
	// lookupBound ends a lookup nobody waits for any more.
	lookupBound = 10 * time.Second
)

// Names is one Dialer's or agent's memory of its relays' addresses; nil
// looks every name up. The zero value is ready. Safe for concurrent use.
type Names struct {
	mu    sync.Mutex
	hosts map[string]*answer

	lookup func(ctx context.Context, host string) ([]netip.Addr, error) // nil: the system's resolver
	route  func(a netip.Addr, port int) string                          // tests (nil: quicfirst.NetworkKey)
}

// New is a Names that asks lookup, not the system's resolver (tests).
func New(lookup func(ctx context.Context, host string) ([]netip.Addr, error)) *Names {
	return &Names{lookup: lookup}
}

// answer is a host's addresses, or its lookup under way.
type answer struct {
	done  chan struct{} // closed once the rest is set
	addrs []netip.Addr
	err   error
	from  string // the local address of the route to addrs[0]: the network it was asked on
	at    time.Time
}

// Resolve is hostport's address to dial: the first IPv4 one, else the first,
// as net.ResolveUDPAddr picks, those that failed since the lookup left out.
// It looks the name up when no answer is known, the last one is over a
// minute old, all of its addresses failed, or this host reaches the address
// from another one of its own than it did (its network changed). Callers at
// once share one lookup.
func (n *Names) Resolve(ctx context.Context, hostport string) (netip.AddrPort, error) {
	host, p, err := net.SplitHostPort(hostport)
	if err != nil {
		return netip.AddrPort{}, err
	}
	port, err := strconv.ParseUint(p, 10, 16)
	if err != nil {
		return netip.AddrPort{}, &net.AddrError{Err: "invalid port", Addr: hostport}
	}
	if a, err := netip.ParseAddr(host); err == nil {
		return netip.AddrPortFrom(a, uint16(port)), nil
	}
	if n == nil {
		n = new(Names)
	}
	host = strings.ToLower(host)
	n.mu.Lock()
	a := n.hosts[host]
	if a == nil || n.stale(a, int(port)) {
		a = &answer{done: make(chan struct{})}
		if n.hosts == nil {
			n.hosts = map[string]*answer{}
		}
		n.hosts[host] = a
		go n.ask(context.WithoutCancel(ctx), a, host, int(port))
	}
	n.mu.Unlock()
	select {
	case <-a.done:
	case <-ctx.Done():
		return netip.AddrPort{}, ctx.Err()
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if a.err != nil {
		return netip.AddrPort{}, a.err
	}
	if len(a.addrs) == 0 { // all failed since: the next caller looks up
		return netip.AddrPort{}, &net.DNSError{Err: "no address left to try", Name: host}
	}
	return netip.AddrPortFrom(a.addrs[0], uint16(port)), nil
}

// stale reports whether a is over; n.mu held.
func (n *Names) stale(a *answer, port int) bool {
	select {
	case <-a.done:
	default:
		return false // under way
	}
	return a.err != nil || len(a.addrs) == 0 || time.Since(a.at) >= kept || n.routeTo(a.addrs[0], port) != a.from
}

// ask looks host up for a.
func (n *Names) ask(ctx context.Context, a *answer, host string, port int) {
	defer close(a.done)
	ctx, cancel := context.WithTimeout(ctx, lookupBound)
	defer cancel()
	lookup := n.lookup
	if lookup == nil {
		lookup = func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		}
	}
	as, err := lookup(ctx, host)
	if err == nil && len(as) == 0 {
		err = &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	if err != nil {
		a.err = err
		return
	}
	for i, x := range as {
		as[i] = x.Unmap()
	}
	slices.SortStableFunc(as, func(x, y netip.Addr) int { return x.BitLen() - y.BitLen() }) // IPv4 first
	a.addrs, a.from, a.at = as, n.routeTo(as[0], port), time.Now()
}

// routeTo is the local address packets to a leave from; "": no route.
func (n *Names) routeTo(a netip.Addr, port int) string {
	if n.route != nil {
		return n.route(a, port)
	}
	return quicfirst.NetworkKey(a.String(), port)
}

// Failed says no connection came up to a, which Resolve gave for hostport:
// the next caller gets the name's next address, or a new lookup after the
// last.
func (n *Names) Failed(hostport string, a netip.AddrPort) {
	host, _, err := net.SplitHostPort(hostport)
	if err != nil || n == nil {
		return
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	x := n.hosts[strings.ToLower(host)]
	if x == nil {
		return
	}
	select {
	case <-x.done:
	default:
		return // a newer lookup is under way
	}
	was := len(x.addrs)
	x.addrs = slices.DeleteFunc(x.addrs, func(y netip.Addr) bool { return y == a.Addr() })
	if len(x.addrs) != was && len(x.addrs) > 0 { // its route may be another interface's
		x.from = n.routeTo(x.addrs[0], int(a.Port()))
	}
}

// Forget drops every answer: this host's network changed.
func (n *Names) Forget() {
	if n == nil {
		return
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	n.hosts = nil
}
