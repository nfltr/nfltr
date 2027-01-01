// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"cmp"
	"net"
	"net/netip"
	"slices"
	"sync"
	"syscall"
	"time"

	"github.com/nfltr/quic-go"
)

// PathLog collects what one transfer's end saw of its paths: its own
// connections to the relay, its direct ones, and how the tries for a
// direct path went (nfnet.Config.PathLog; one per Dialer or Listener).
// Facts tells it without an address. It is kept in memory and sent
// nowhere. Safe for concurrent use; a nil one collects nothing.
type PathLog struct {
	mu            sync.Mutex
	relay, direct []*pathConn
	gone          [2][]PathLeg // the ended connections' sums: the relay's, the direct ones'
	try           PathFacts    // its fields of the tries
	mine, theirs  []netip.Addr // the last exchange's
}

// PathFacts is what a PathLog collected so far. No address is in it.
type PathFacts struct {
	// Relay and Direct are this device's connections to the relay and to
	// the other device, one PathLeg per transport.
	Relay, Direct []PathLeg
	// Rounds and Attempts are the tries for a direct path: a round is up to
	// three attempts. The end that serves the session (a share's sender)
	// counts the attempts it was asked for, and no rounds.
	Rounds, Attempts int
	// Reason is why the last try left the session relayed (ReasonNoAnswer
	// and the others); "": it did not, or this end was not told (the end
	// that serves the session never is).
	Reason string
	// NAT and PeerNAT are the kinds of the two ends' NATs (NATEasy,
	// NATHard, NATUnknown) at the last attempt; "" before one.
	NAT, PeerNAT string
	// Own and Peer are the kinds of address each end offered at the last
	// attempt.
	Own, Peer PathOffer
	// OnePublic: the two ends came from one public address (IPv4, or one
	// IPv6 /64), so they are likely on one network; TwoPublic: from
	// different ones. Neither: not known, an end offered none.
	OnePublic, TwoPublic bool
	// Guessed: port guesses were tried for a hard NAT at one end (the
	// birthday spray).
	Guessed bool
}

// PathOffer is the kinds of address an end offered for a direct path.
type PathOffer struct {
	Local  bool // one of its local network
	Public bool // a public one, IPv4 or IPv6
	IPv6   bool // a public IPv6 one
}

// PathLeg is a device's connections of one transport on one leg, those
// that ended included.
type PathLeg struct {
	Transport string // TransportQUIC or TransportTCP
	Conns     int
	// RTT is the smoothed round trip of the connection that carried the
	// most, MinRTT its lowest; 0: this system does not say.
	RTT, MinRTT time.Duration
	// Sent is the packets this device sent, and Resent how many of them
	// were lost or sent again. What was lost on the way to this device is
	// the other end's to know.
	Sent, Resent uint64
	// Late is how much of what arrived over TCP came out of order, of
	// Arrived (packets on Linux, bytes on macOS and iOS): after a loss or a
	// reordering on the way to this device. QUIC does not say.
	Arrived, Late uint64
	carried       uint64 // what RTT was chosen by
}

// add is l with a connection's m.
func (l *PathLeg) add(m PathLeg) {
	l.Conns += m.Conns
	l.Sent += m.Sent
	l.Resent += m.Resent
	l.Arrived += m.Arrived
	l.Late += m.Late
	if m.RTT > 0 && (l.RTT == 0 || m.carried > l.carried) {
		l.RTT, l.MinRTT, l.carried = m.RTT, m.MinRTT, m.carried
	}
}

// pathConn is one connection of a leg and its last reading.
type pathConn struct {
	last PathLeg
	read func(*PathLeg) (more bool) // false: it ended
}

// addTo adds l to the sums in legs of its transport.
func addTo(legs []PathLeg, l PathLeg) []PathLeg {
	i := slices.IndexFunc(legs, func(x PathLeg) bool { return x.Transport == l.Transport })
	if i < 0 {
		return append(legs, l)
	}
	legs[i].add(l)
	return legs
}

// RelayTCP adds nc, a TCP connection of this device to the relay (or a TLS
// connection on one).
func (p *PathLog) RelayTCP(nc net.Conn) {
	if p == nil {
		return
	}
	var sc syscall.Conn
	for c := nc; c != nil && sc == nil; {
		switch u := c.(type) {
		case syscall.Conn:
			sc = u
		case interface{ NetConn() net.Conn }:
			c = u.NetConn()
		default:
			c = nil
		}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.relay = append(p.relay, &pathConn{last: PathLeg{Transport: TransportTCP, Conns: 1}, read: func(l *PathLeg) bool {
		return sc == nil || readTCP(sc, l)
	}})
}

// RelayQUIC adds q, a QUIC connection of this device to the relay.
func (p *PathLog) RelayQUIC(q *quic.Conn) {
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.relay = append(p.relay, quicPathConn(q))
}

// directQUIC adds q, a direct connection.
func (p *PathLog) directQUIC(q *quic.Conn) {
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.direct = append(p.direct, quicPathConn(q))
}

func quicPathConn(q *quic.Conn) *pathConn {
	return &pathConn{last: PathLeg{Transport: TransportQUIC, Conns: 1}, read: func(l *PathLeg) bool {
		more := q.Context().Err() == nil // before the reading: an ended one's is its last
		s := q.ConnectionStats()
		l.RTT, l.MinRTT, l.Sent, l.Resent, l.carried = s.SmoothedRTT, s.MinRTT, s.PacketsSent, s.PacketsLost, s.BytesSent+s.BytesReceived
		return more
	}}
}

// startRound is a round of attempts starting.
func (p *PathLog) startRound() {
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.try.Rounds++
}

// attempt is one more attempt.
func (p *PathLog) attempt() {
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.try.Attempts++
}

// offers starts an exchange's account: the last one's addresses go.
func (p *PathLog) offers() {
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.mine, p.theirs = nil, nil
}

// offered adds what the two ends offer, and the kinds of their NATs.
func (p *PathLog) offered(mine, theirs []netip.AddrPort, edm, peerEDM *bool) {
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, a := range mine {
		p.mine = append(p.mine, a.Addr().Unmap())
	}
	for _, a := range theirs {
		p.theirs = append(p.theirs, a.Addr().Unmap())
	}
	p.try.NAT, p.try.PeerNAT = natKind(edm), natKind(peerEDM)
}

// peerOffered adds a later address of the other end's.
func (p *PathLog) peerOffered(a netip.AddrPort) {
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.theirs = append(p.theirs, a.Addr().Unmap())
}

func (p *PathLog) guessed() {
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.try.Guessed = true
}

// on is a session's path event.
func (p *PathLog) on(e PathEvent) {
	if p == nil || e.Path == PathRelayed && e.Reason == ReasonRelayLost { // the relayed stream renewed: no word of a try
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.try.Reason = e.Reason
}

// Facts is what p collected so far, each connection read now, or as it was
// last read when it ended since: read Facts now and then while a transfer
// runs.
func (p *PathLog) Facts() PathFacts {
	if p == nil {
		return PathFacts{}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	f := p.try
	sum := func(conns *[]*pathConn, gone *[]PathLeg) []PathLeg {
		*conns = slices.DeleteFunc(*conns, func(c *pathConn) bool {
			if c.read(&c.last) {
				return false
			}
			*gone = addTo(*gone, c.last)
			return true
		})
		legs := slices.Clone(*gone)
		for _, c := range *conns {
			legs = addTo(legs, c.last)
		}
		return legs
	}
	f.Relay, f.Direct = sum(&p.relay, &p.gone[0]), sum(&p.direct, &p.gone[1])
	f.Own, f.Peer = offerOf(p.mine), offerOf(p.theirs)
	f.OnePublic, f.TwoPublic = samePublic(p.mine, p.theirs)
	return f
}

// carrierShared is RFC 6598's range between a carrier's NAT and its
// customers, whose addresses are no public ones.
var carrierShared = netip.MustParsePrefix("100.64.0.0/10")

// isPublic: a is reached from the internet by itself.
func isPublic(a netip.Addr) bool {
	return a.IsGlobalUnicast() && !a.IsPrivate() && !carrierShared.Contains(a)
}

func offerOf(as []netip.Addr) (o PathOffer) {
	for _, a := range as {
		if !isPublic(a) {
			o.Local = true
			continue
		}
		o.Public = true
		o.IPv6 = o.IPv6 || a.Is6()
	}
	return o
}

// samePublic compares the ends' public addresses, family by family: IPv4
// whole, IPv6 by its /64 (a machine's temporary addresses differ).
func samePublic(mine, theirs []netip.Addr) (one, two bool) {
	for _, a := range mine {
		for _, b := range theirs {
			if !isPublic(a) || !isPublic(b) || a.Is4() != b.Is4() {
				continue
			}
			bits := 64
			if a.Is4() {
				bits = 32
			}
			if p, err := a.Prefix(bits); err == nil && p.Contains(b) {
				return true, false
			}
			two = true
		}
	}
	return false, two
}

// known is every address e could offer by now: those it knows itself, the
// relay's word of it (last: the client's own check's).
func (e *DirectEndpoint) known(last *netip.AddrPort) []netip.AddrPort {
	out := slices.Clone(e.knownItself())
	if a := cmp.Or(e.lastQAD.Load(), last); a != nil {
		out = append(out, *a)
	}
	return out
}
