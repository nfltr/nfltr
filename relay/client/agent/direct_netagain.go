// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/nfltr/link/peerlink/quiclink"
)

// The agent's network changed (spec/PunchAgain.tla). Only a client begins a
// round, and nothing tells it of a change here: a permission given late, a
// better network joined. So the agent probes the clients of its last
// exchanges again, from its new network, with the tag and to the addresses
// of the exchange: what it sends in a round, which a client that does not
// listen between rounds drops. A NAT in front of the client may drop it too;
// a client that watches is told over the relay (direct_word.go), and for any
// other its backoff brings the next round, as before.

// probeWaits is when an exchange's probes go, each after the one before.
var probeWaits = []time.Duration{0, 200 * time.Millisecond, 500 * time.Millisecond, time.Second, 2 * time.Second}

// askedMax is how many of the last exchanges are probed again, askedFor how
// long after they began: the longest a client waits for its next round.
const (
	askedMax = 64
	askedFor = 10*time.Minute + directControlBound // 10 min: directBackoff's last
)

// askedPunch is one exchange as its probes need it.
type askedPunch struct {
	client string // peerKey's; "": a capability address's, with no certificate
	tag    []byte
	at     time.Time

	mu   sync.Mutex
	peer []netip.AddrPort
}

// add adds a later candidate of the client's.
func (a *askedPunch) add(p netip.AddrPort) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.peer) < quiclink.MaxCandidates {
		a.peer = append(a.peer, p)
	}
}

func (a *askedPunch) addrs() []netip.AddrPort {
	a.mu.Lock()
	defer a.mu.Unlock()
	return slices.Clone(a.peer)
}

// sameClient reports whether an exchange of client with peer comes from a's
// client: each attempt is one, and a client listens for the newest's tag
// alone. The lists of one client's attempts differ by the slow candidates
// only, so one holds the other.
func (a *askedPunch) sameClient(client string, peer []netip.AddrPort) bool {
	had := a.addrs()
	in := func(as, bs []netip.AddrPort) bool {
		return !slices.ContainsFunc(as, func(p netip.AddrPort) bool { return !slices.Contains(bs, p) })
	}
	return a.client == client && (in(had, peer) || in(peer, had))
}

// askedPunches are an agent's last exchanges, one a client, newest first:
// a client's endpoint queues 32 probes, and those of three rounds were more.
type askedPunches struct {
	mu   sync.Mutex
	last []*askedPunch
	// probing: a change's probes are going out; more: another change came
	// meanwhile, probed for once they are out
	probing, more bool
}

func (q *askedPunches) add(client string, tag []byte, peer []netip.AddrPort) *askedPunch {
	a := &askedPunch{client: client, tag: tag, at: time.Now(), peer: slices.Clone(peer)}
	if tag == nil {
		return a // a client could not tell its probes from another's
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	q.last = slices.DeleteFunc(q.last, func(o *askedPunch) bool { return o.sameClient(client, peer) })
	q.last = slices.Insert(q.last, 0, a)
	q.last = q.last[:min(len(q.last), askedMax)]
	return a
}

// live drops the exchanges too old to probe again and returns the rest.
func (q *askedPunches) live() []*askedPunch {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.last = slices.DeleteFunc(q.last, func(a *askedPunch) bool { return time.Since(a.at) > askedFor })
	return slices.Clone(q.last)
}

// begin reports whether the caller is the one to probe for a change.
func (q *askedPunches) begin() bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.probing {
		q.more = true
		return false
	}
	q.probing = true
	return true
}

// again reports whether a change came since the caller began.
func (q *askedPunches) again() bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.probing, q.more = q.more, false
	return q.probing
}

// netChanged is this agent's host's network changing: what was measured of
// its NAT is dropped, the clients that watch are told, and those of its last
// exchanges are probed again while it holds a session. One run of probes at a
// time, however often the network changes. d nil: no direct paths.
func (d *directServer) netChanged() {
	if d == nil || d.ep == nil {
		return
	}
	d.ep.forgetNAT()
	d.learned.forget()
	d.watches.changed()
	if !d.asked.begin() {
		return
	}
	go func() {
		for {
			for _, wait := range probeWaits {
				if wait > 0 {
					<-time.After(wait)
				}
				if !d.holds() {
					break
				}
				for _, a := range d.asked.live() {
					_ = d.ep.probe(d.ep.aim(a.client, a.addrs()...), a.tag) // an address with no route here: the others are probed
				}
			}
			if !d.asked.again() {
				return
			}
		}
	}()
}
