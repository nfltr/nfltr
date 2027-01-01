// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"context"
	"net/netip"
	"sync"
	"time"

	"github.com/nfltr/link/peerlink/quiclink"
)

// An agent's public address is its relay's answer (QAD), one round trip
// away and more. Asked only as a client's request came, it followed the
// offer: the client's first packets then went to the addresses the offer
// had, and the punch waited for the answer to cross the relay. An agent that
// knows a client is about to ask (a share whose receiver just accepted) asks
// ahead (LearnAddress), and the offer has it. Nothing goes to the client
// before its request: the relay alone is asked, which sees the address of
// every packet of this machine's anyway.

const (
	// learnedFor is how old an answer may be and still go with an offer: a
	// NAT keeps an idle UDP mapping 30 s at least as a rule, and the offer's
	// own check, which runs as always, brings the one of now behind it.
	learnedFor = 30 * time.Second
	// learnedFresh is how old an answer may be for LearnAddress to ask
	// nothing: two calls a moment apart are one question.
	learnedFresh = 10 * time.Second
)

// learnedAddress is the last answer to LearnAddress. Safe for concurrent use.
type learnedAddress struct {
	mu     sync.Mutex
	relay  *qadTarget // the relay of the table's last tunnel
	from   string     // the answer's relay
	addr   netip.AddrPort
	at     time.Time
	asking bool
	net    uint64 // the host's network changes so far: an answer of an earlier one is dropped
}

// on names the relay to ask.
func (l *learnedAddress) on(relay *qadTarget) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.relay = relay
}

// begin is the relay to ask and the network it is asked from; ok is false
// with none, an answer that is fresh, or one still awaited.
func (l *learnedAddress) begin() (relay *qadTarget, net uint64, ok bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.relay == nil || l.asking || l.addr.IsValid() && l.from == l.relay.addr && time.Since(l.at) < learnedFresh {
		return nil, 0, false
	}
	l.asking = true
	return l.relay, l.net, true
}

// done takes from's answer (invalid: none came), asked from network net.
func (l *learnedAddress) done(from string, net uint64, a netip.AddrPort) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if net != l.net {
		return // forget let the next ask begin
	}
	l.asking = false
	if a.IsValid() {
		l.from, l.addr, l.at = from, a, time.Now()
	}
}

// forget drops the answer, and one still awaited: this host's network
// changed.
func (l *learnedAddress) forget() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.addr, l.asking = netip.AddrPort{}, false
	l.net++
}

// get is the address relay answered within learnedFor, if any: another
// relay's is never offered (directServer.control).
func (l *learnedAddress) get(relay string) (netip.AddrPort, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.addr, l.addr.IsValid() && l.from == relay && time.Since(l.at) < learnedFor
}

// learn asks the table's relay for this machine's public address, in the
// background.
func (d *directServer) learn() {
	relay, net, ok := d.learned.begin()
	if !ok {
		return
	}
	go func() {
		a, _ := d.ep.QAD(context.Background(), relay.addr, relay.tls) // its own bound; failed: the offer's check asks again
		d.learned.done(relay.addr, net, a)
	}()
}

// withLearned is cands and the address relay (nil: none) answered ahead,
// room for slow later ones left.
func (d *directServer) withLearned(cands []netip.AddrPort, relay *qadTarget, slow int) []netip.AddrPort {
	if relay == nil {
		return cands
	}
	a, ok := d.learned.get(relay.addr)
	if !ok {
		return cands
	}
	n := min(len(cands), quiclink.MaxCandidates-slow-1)
	return compactCandidates(append(cands[:n:n], a))
}

// LearnAddress asks the relay the table is served through for this
// machine's public address, so that the next direct path's offer has it: a
// client is about to ask for one. It returns at once, sends the client
// nothing, and does nothing while the last answer is fresh, on a network
// that has no relay yet, or with no direct service. A later call asks again
// once the answer is old or this host's network changed.
func (t *ServiceTable) LearnAddress() {
	if d := t.directServer(); d != nil {
		d.learn()
	}
}
