// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nfltr/link"
	"github.com/nfltr/link/peerlink"
	"github.com/nfltr/link/peerlink/quiclink"
	"github.com/nfltr/nfltr/relay/client/internal/quicfirst"
	"github.com/nfltr/nfltr/relay/client/internal/relaynames"
	"github.com/nfltr/nfltr/relay/client/relaytrust"
	"github.com/nfltr/nfltr/relay/proto/wire/dataplane"
	"github.com/nfltr/quic-go"
	"google.golang.org/grpc/metadata"
)

// The agent link (dataplane's package doc): the agent's sessions on a
// peerlink Link to its relay, over QUIC or link over TLS/TCP, the gRPC
// streams the fallback.

// Transports of the agent link (RelayDialer.Transport).
const (
	// TransportTCP: link over TLS/TCP to the relay's port.
	TransportTCP = "tcp"
	// TransportQUIC: QUIC to the relay's UDP port, TCP when that fails.
	TransportQUIC = "quic"
	// TransportAuto: QUIC and TCP raced (QUIC with a head start), and a
	// network where QUIC failed goes straight to TCP for a while.
	TransportAuto = "auto"
)

// Transports lists the transport values, for flag help.
var Transports = []string{TransportTCP, TransportQUIC, TransportAuto}

// ParseTransport validates a transport value; "" is TransportTCP.
func ParseTransport(s string) (string, error) {
	switch s {
	case "":
		return TransportTCP, nil
	case TransportTCP, TransportQUIC, TransportAuto:
		return s, nil
	}
	return "", fmt.Errorf("transport %q: want tcp, quic or auto", s)
}

// QUICDialer reaches the relay over QUIC: its host, and the TLS to dial it
// with (grpcclient.RelayTLS; QUIC has no plaintext).
type QUICDialer struct {
	Host string
	TLS  *tls.Config
	// Transport, when set, is the socket the agent link dials from (the
	// direct paths' DirectEndpoint); nil: a socket per connection.
	Transport *quic.Transport
	// socket, when set, is Transport now: the endpoint makes a new one when
	// its socket dies.
	socket func() *quic.Transport
	// udp opens another UDP socket on the same network (a share's link off
	// a bad route, link_route.go); nil: this host's.
	udp func() (net.PacketConn, error)
	// failures, when set, holds this dialer's QUIC failures per network;
	// nil: quicfirst.Failures, the process's (a test scopes its own).
	failures *sync.Map
	// names keeps the relay's looked-up addresses (Transport's endpoint's);
	// nil: each dial looks the name up.
	names *relaynames.Names
}

// networkKey is quicfirst.NetworkKey of q's relay; "": its name has no
// address now.
func (q *QUICDialer) networkKey(ctx context.Context, port int) string {
	at, err := q.names.Resolve(ctx, net.JoinHostPort(q.Host, strconv.Itoa(port)))
	if err != nil {
		return ""
	}
	return quicfirst.NetworkKey(at.Addr().String(), port)
}

// udpFailures is q's map of QUIC failures per network.
func (q *QUICDialer) udpFailures() *sync.Map {
	if q.failures != nil {
		return q.failures
	}
	return &quicfirst.Failures
}

// A relay that refuses a QUIC agent-link connection was reached over UDP:
// one that does not hold this agent's primary stream, say, behind a load
// balancer that spreads connections over replicas. The first connection
// is redialled then (a new one may land on the replica that holds it), up
// to quicRefusedAttempts times within dataHelloTimeout: a refusal takes
// about 2 RTTs, so 16 attempts take a few seconds at WAN RTTs and bind
// 1-(4/5)^16 = 97 % of agents on 5 replicas, 99.8 % on 3.
const (
	quicRefusedAttempts = 16
	quicRefusedWait     = 50 * time.Millisecond
)

// relayRefused reports whether err is a relay's refusal of a QUIC
// agent-link connection, which UDP reached (not a UDP failure).
func relayRefused(err error) bool {
	var ae *quic.ApplicationError
	return errors.Is(err, dataplane.ErrLinkHelloRefused) || errors.As(err, &ae) && ae.Remote
}

// quicAnswered reports whether err came from the relay over QUIC: a
// refusal (relayRefused), or its handshake refused (a full QUIC pool), and
// so no failure of UDP to remember.
func quicAnswered(err error) bool {
	var te *quic.TransportError
	return relayRefused(err) || errors.As(err, &te) && te.Remote
}

// linkRelayPeer is the relay's name on the agent's Link.
const linkRelayPeer = "relay"

// linkTransport is the transport the agent asks its relay for, "" for no
// agent link (it cannot dial one).
func (d RelayDialer) linkTransport() string {
	t, err := ParseTransport(d.Transport)
	if err != nil || d.Data == nil && d.QUIC == nil {
		return ""
	}
	return t
}

// linkPlan is what the agent tries for an offer: QUIC, TCP, both raced.
func (d RelayDialer) linkPlan(offer dataplane.AgentLinkOffer) (quicOK, tcpOK bool) {
	t := d.linkTransport()
	quicOK = t != TransportTCP && t != "" && offer.QUIC && d.QUIC != nil && (!offer.Shared || d.share)
	tcpOK = t != "" && offer.TCP && d.Data != nil
	return quicOK, tcpOK
}

// agentLink is one primary stream's agent link.
type agentLink struct {
	dial   RelayDialer
	token  string
	offer  dataplane.AgentLinkOffer
	logger *slog.Logger
	growth *tcpStreamGrowth // counts the connections bound (linkUp)

	tcpNode  *peerlink.Node
	quicNode *quiclink.Node
	preTCP   atomic.Pointer[net.Conn]  // the race's winner, for the Node's first dial
	preQUIC  atomic.Pointer[quic.Conn] // likewise
	refused  atomic.Bool               // the relay answered a QUIC dial and refused it: none follows (again)
	bound    atomic.Bool               // a QUIC connection of it was up (quicUp)
}

// runAgentLink connects the agent link of the primary whose token and
// offer these are, and serves its sessions with ls until ctx (the
// primary's) ends. It reports whether it connected; when not, the
// sessions stay on the gRPC streams.
func runAgentLink(ctx context.Context, dial RelayDialer, token string, offer dataplane.AgentLinkOffer, ls *linkSessions, logger *slog.Logger) bool {
	l, node := dialAgentLink(ctx, dial, token, offer, ls.growth, logger)
	if node == nil {
		return false
	}
	stop := context.AfterFunc(ctx, func() { drainNow(node) }) // the primary ended: so does its link
	defer stop()
	l.serve(node, ls.accept)
	return true
}

// dialAgentLink makes the agent link's first connection and returns the
// Node to serve it; node is nil when it could not connect (or the offer
// leaves nothing to try).
func dialAgentLink(ctx context.Context, dial RelayDialer, token string, offer dataplane.AgentLinkOffer, g *tcpStreamGrowth, logger *slog.Logger) (*agentLink, peerlink.Link) {
	quicOK, tcpOK := dial.linkPlan(offer)
	if !quicOK && !tcpOK {
		return nil, nil
	}
	l := &agentLink{dial: dial, token: token, offer: offer, logger: logger, growth: g}
	var err error
	l.tcpNode, err = peerlink.New(peerlink.Config{
		Dial:    l.dialTCPNode,
		Connect: []string{linkRelayPeer},
		Link: link.Config{
			Window: tcpDataWindow, MaxSessions: tcpDataMaxSessions, Liveness: dial.Liveness,
			Auth: dataplane.BindToken(token),
		},
		Pool:     link.PoolConfig{Min: 1, Backoff: linkBackoff},
		Observer: func(string) link.Observer { return g.st().observer(ObserveTCP, g.st().tcpC(), g, true) },
	})
	if err == nil {
		l.quicNode, err = quiclink.New(quiclink.Config{
			Dial:     l.dialQUICNode,
			Connect:  []string{linkRelayPeer},
			Liveness: dial.Liveness,
			Window:   tcpDataWindow, MaxSessions: tcpDataMaxSessions,
		})
	}
	var transport string
	if err == nil {
		transport, err = l.connect(ctx, quicOK, tcpOK)
	}
	if err != nil {
		if st := g.st(); st != nil {
			st.linkToGRPC.Add(1)
		}
		logger.Info("agent link unavailable; sessions stay on the gRPC streams", "error", err)
		return nil, nil
	}
	if st := g.st(); st != nil && quicOK && transport == TransportTCP {
		st.quicToTCP.Add(1)
	}
	logger.Info("agent link connected", "transport", transport)
	if transport == TransportQUIC {
		return l, l.quicNode
	}
	return l, l.tcpNode
}

// serve serves node's sessions with accept until it is drained, then closes a
// first connection its Node never took. A share's link on TCP goes on
// trying QUIC meanwhile (again).
func (l *agentLink) serve(node peerlink.Link, accept func(string, []byte, peerlink.Session)) {
	if node == peerlink.Link(l.quicNode) {
		defer l.growth.st().quicC().track(l.quicNode.Stats)()
	} else if quicOK, _ := l.dial.linkPlan(l.offer); quicOK && l.dial.share {
		ctx, cancel := context.WithCancel(context.Background())
		beside := make(chan struct{})
		go func() { defer close(beside); l.again(ctx, accept) }()
		defer func() { cancel(); <-beside }()
	}
	_ = node.Serve(accept)
	if nc := l.preTCP.Swap(nil); nc != nil {
		_ = (*nc).Close()
	}
	if q := l.preQUIC.Swap(nil); q != nil {
		_ = q.CloseWithError(quiclink.CodeDone, "closed")
	}
}

// drainNow drains node at once.
func drainNow(node peerlink.Link) {
	done, cancel := context.WithCancel(context.Background())
	cancel()
	_ = node.Drain(done)
}

// lazyLink is one primary stream's agent link, dialled when the relay
// asks (dataplane.AgentLinkDial on the primary): an agent that never
// needed one holds no link connection. Concurrent requests make one dial;
// a link that cannot connect is not tried again on this primary (failed
// closes), and its sessions stay on the gRPC streams. The Node's redialling while the link
// is up is link's (linkBackoff), as before.
type lazyLink struct {
	ctx    context.Context // the primary's
	park   *linkPark       // where the link waits for the next primary when this one ends; nil: none
	dial   RelayDialer
	header func() (metadata.MD, error) // the primary's response header
	ls     *linkSessions
	logger *slog.Logger
	failed chan struct{}

	mu      sync.Mutex
	node    peerlink.Link // the link up; nil when none
	token   string        // its bind token
	acc     *linkAccept   // what serves its sessions
	dialing bool
	gaveUp  bool
	ctl     peerlink.Link   // the control connection's Node (openControl); nil: none
	fresh   map[string]bool // the fresh connections held, by kind (openFresh)
}

func newLazyLink(ctx context.Context, dial RelayDialer, header func() (metadata.MD, error), ls *linkSessions, logger *slog.Logger) *lazyLink {
	z := &lazyLink{ctx: ctx, park: dial.park, dial: dial, header: header, ls: ls, logger: logger, failed: make(chan struct{})}
	traceANew(z)
	return z
}

// end is the primary's end, called once its context ended: a link that
// is up waits for the next primary to resume it (linkPark) while the agent
// runs on, its sessions going on; otherwise it closes. runTCPTunnel calls
// it before it returns, so the next primary finds the link parked
// (relay-core spec/README.md finding 43: it ran in context.AfterFunc's
// goroutine, after the next primary had read the park).
func (z *lazyLink) end() {
	z.dropControl()
	if z.park == nil || z.park.ctx.Err() != nil {
		z.close()
		return
	}
	z.mu.Lock()
	traceAEnd(z)
	node, token, acc := z.node, z.token, z.acc
	z.node = nil
	z.mu.Unlock()
	if node != nil { // its sessions dial in the agent's context (newLinkSessions)
		z.park.park(parkedLink{token: token, node: node, acc: acc})
	}
}

// linkAccept serves a link's sessions with the linkSessions of the
// primary that holds the link now (a resumed link changes primary).
type linkAccept struct{ ls atomic.Pointer[linkSessions] }

func (a *linkAccept) accept(peer string, header []byte, s peerlink.Session) {
	a.ls.Load().accept(peer, header, s)
}

// adopt makes node, the link a previous primary of token parked, this
// primary's: the relay resumed it (the primary's bind token is token). A
// primary that ended adopts nothing: the link goes back to the park for
// the next one (finding 44); one with a dial of its own out, or a link up,
// drains it.
func (z *lazyLink) adopt(p parkedLink) {
	z.mu.Lock()
	ended := z.ctx.Err() != nil
	ok := z.node == nil && !z.dialing && !ended
	if ok {
		z.node, z.token, z.acc = p.node, p.token, p.acc
		p.acc.ls.Store(z.ls)
	}
	if !ended {
		traceAAdopt(z, p.token, ok)
	}
	z.mu.Unlock()
	switch {
	case ended && z.park != nil:
		z.park.park(p)
	case !ok:
		drainNow(p.node)
	}
}

// control acts on the relay's agent-link control frame.
func (z *lazyLink) control(what string) {
	switch what {
	case dataplane.AgentLinkDial:
		z.open()
	case linkDialControl:
		z.openControl()
	default:
		if kind, ok := strings.CutPrefix(what, linkDialFresh); ok && strings.HasPrefix(kind, linkFreshSuffix) {
			z.openFresh(kind)
		}
	}
}

// linkDialControl, on dataplane.AgentLinkSID, asks for the link's
// control connection, bound with the bind token plus linkControlSuffix
// (relay-core's agentLinkDialControl, agentLinkControlSuffix).
const (
	linkDialControl   = "dial-control"
	linkControlSuffix = "/control"
	// linkDialFresh plus linkFreshSuffix and a number asks for a
	// re-attach's fresh connection (relay-core's agentLinkDialFresh,
	// agentLinkFreshSuffix), bound with the token plus that suffix and
	// number.
	linkDialFresh   = "dial-fresh"
	linkFreshSuffix = "/fresh/"
)

// openControl dials the link's control connection unless it has one: a
// TCP connection bound with the primary's token plus
// linkControlSuffix, on which the relay opens only direct
// paths' control exchanges, so their answers never queue behind the bulk
// data this agent sends on its other connections (relay spec
// PunchRound.tla Bulk). It lasts as long as the primary: its end drains
// it (end, close), never parked.
func (z *lazyLink) openControl() {
	z.mu.Lock()
	defer z.mu.Unlock()
	if z.ctl != nil || z.ctx.Err() != nil || z.dial.Data == nil {
		return
	}
	md, err := z.header()
	if err != nil {
		return
	}
	token := firstValue(md, tcpBindHeader)
	if token == "" {
		return
	}
	l := &agentLink{dial: z.dial, token: token, logger: z.logger}
	l.dial.paths = nil // it carries none of a transfer's bytes: a TCP leg beside the link's own would read as if it did
	node, err := peerlink.New(peerlink.Config{
		Dial:    l.dialTCPNode,
		Connect: []string{linkRelayPeer},
		Link: link.Config{
			Window: tcpDataWindow, MaxSessions: tcpDataMaxSessions, Liveness: z.dial.Liveness,
			Auth: dataplane.BindToken(token + linkControlSuffix),
		},
		Pool: link.PoolConfig{Min: 1, Backoff: linkBackoff},
	})
	if err != nil {
		return
	}
	z.ctl = node
	acc := &linkAccept{}
	acc.ls.Store(z.ls)
	go func() { _ = node.Serve(acc.accept) }()
}

// openFresh dials a re-attach's fresh connection, bound with the
// primary's token plus kind: the relay opens that one session on it, so
// the re-attached bulk never runs on a connection the session's earlier
// bulk data may still be queued on (relay spec PunchRound.tla
// NoSetupBehindBulk, mutant reattach-on-old). It is dialled once: the
// relay closes it when its session ends, and its Node drains then rather
// than dial it again. The relay asks again while it waits for one: a kind
// held already is not dialled twice, nor one past maxFreshConns at all (the
// relay's open then ends at its own bound).
func (z *lazyLink) openFresh(kind string) {
	z.mu.Lock()
	defer z.mu.Unlock()
	if z.ctx.Err() != nil || z.dial.Data == nil || z.fresh[kind] || len(z.fresh) >= maxFreshConns || len(kind) > maxFreshKind {
		return
	}
	md, err := z.header()
	if err != nil {
		return
	}
	token := firstValue(md, tcpBindHeader)
	if token == "" {
		return
	}
	l := &agentLink{dial: z.dial, token: token, logger: z.logger}
	var node peerlink.Link
	var dialled atomic.Bool
	ready := make(chan struct{})
	drain := sync.OnceFunc(func() { <-ready; drainNow(node) })
	once := func(ctx context.Context, peer string) (net.Conn, error) {
		if dialled.Swap(true) {
			go drain()
			return nil, errFreshOnce
		}
		return l.dialTCPNode(ctx, peer)
	}
	node, err = peerlink.New(peerlink.Config{
		Dial:    once,
		Connect: []string{linkRelayPeer},
		Link: link.Config{
			Window: tcpDataWindow, MaxSessions: 1, Liveness: z.dial.Liveness,
			Auth: dataplane.BindToken(token + kind),
		},
		Pool: link.PoolConfig{Min: 1, Backoff: linkBackoff},
	})
	if err != nil {
		return
	}
	close(ready)
	acc := &linkAccept{}
	acc.ls.Store(z.ls)
	stop := context.AfterFunc(z.ctx, drain) // the primary ended: so does it
	if z.fresh == nil {
		z.fresh = make(map[string]bool)
	}
	z.fresh[kind] = true
	go func() {
		defer stop()
		_ = node.Serve(acc.accept)
		z.mu.Lock()
		delete(z.fresh, kind)
		z.mu.Unlock()
	}()
}

// maxFreshKind is linkFreshSuffix and the longest number after it.
const maxFreshKind = len(linkFreshSuffix) + 20

// errFreshOnce: a fresh connection is dialled once (openFresh).
var errFreshOnce = errors.New("a re-attach's fresh connection is dialled once")

// dropControl drains the control connection, if any.
func (z *lazyLink) dropControl() {
	z.mu.Lock()
	node := z.ctl
	z.ctl = nil
	z.mu.Unlock()
	if node != nil {
		drainNow(node)
	}
}

// open dials the link unless it is up, being dialled, or failed.
func (z *lazyLink) open() {
	z.mu.Lock()
	defer z.mu.Unlock()
	if z.node != nil || z.dialing || z.gaveUp || z.ctx.Err() != nil {
		return
	}
	md, err := z.header()
	if err != nil {
		return
	}
	traceARegister(z, md)
	token := firstValue(md, tcpBindHeader)
	offer := dataplane.ParseAgentLinkOffer(md.Get(dataplane.AgentLinkHeader), md.Get(dataplane.AgentLinkQUICHeader))
	if token == "" {
		return
	}
	z.dialing = true
	traceADial(z)
	go z.run(token, offer)
}

func (z *lazyLink) run(token string, offer dataplane.AgentLinkOffer) {
	l, node := dialAgentLink(z.ctx, z.dial, token, offer, z.ls.growth, z.logger)
	z.mu.Lock()
	z.dialing = false
	if node == nil {
		if traceOn && z.ctx.Err() == nil {
			traceAGiveUp(z)
		}
		z.gaveUp = true
		z.mu.Unlock()
		close(z.failed)
		return
	}
	acc := &linkAccept{}
	acc.ls.Store(z.ls)
	retired := z.ctx.Err() != nil // the primary ended while it dialled
	if !retired {
		z.node, z.token, z.acc = node, token, acc
		traceABind(z, token)
	}
	z.mu.Unlock()
	if retired {
		drainNow(node)
	}
	l.serve(node, acc.accept)
	z.mu.Lock()
	if z.node == node {
		z.node = nil
	}
	z.mu.Unlock()
}

// close closes the link: the primary ended with no park to wait in.
func (z *lazyLink) close() {
	z.dropControl()
	z.mu.Lock()
	if traceOn && z.ctx.Err() != nil {
		traceAEnd(z) // the primary's end without a park
	}
	node := z.node
	if node != nil {
		traceADrain(z, z.token)
	}
	z.node = nil
	z.mu.Unlock()
	if node == nil {
		return
	}
	if !z.ls.growth.closing() {
		drainNow(node)
		return
	}
	// The process may exit next: what its sessions wrote last (an end, its
	// acknowledgement) is the relay's before that.
	ctx, cancel := context.WithTimeout(context.Background(), moveTCPQuiet)
	defer cancel()
	_ = node.Drain(ctx)
}

// An agent link outlives its primary stream (a connection that broke, as
// when the agent's address changes: TCP cannot follow, a QUIC link can)
// for the agent's next primary to resume: that primary asks for it
// (linkResumeHeader, the old bind token), and a relay that still holds the
// link answers with that token as the new primary's bind token, so the
// sessions open on the link go on and new ones ride it at once. A link
// the next primary does not resume (another replica, an older relay) or
// none comes for within linkParkTTL closes, as it did with its primary.
// The relay's guard: nfltr-relay's TestAgentLinkSurvivesReconnect.
//
// After the agent's host lost the address its TCP connections to the
// relay left from (watchNet closed them, none kept), no close of theirs
// reached the relay, which still holds the link's old TCP connection and
// places sessions on it. The next primary says how long ago the agent
// closed them (linkGoneHeader, in milliseconds), and a relay that knows
// the header closes the resumed token's TCP connections bound before
// then, ending their sessions at once rather than at the link's liveness
// bound (relay-core spec/Handoff.tla DeadRetired).
const (
	linkResumeHeader = "x-nfltr-agent-link-resume"
	linkGoneHeader   = "x-nfltr-agent-link-gone"
	linkParkTTL      = 10 * time.Second
)

// linkPark holds an agent's link between two of its primaries.
type linkPark struct {
	ctx   context.Context // the agent's
	mu    sync.Mutex
	link  parkedLink
	timer *time.Timer
	quic  atomic.Int32            // the link's QUIC connections up now, a share's (quicUp)
	again quicfirst.Again         // a share's QUIC dials beside its link's TCP connection, over all its links
	conns map[*quic.Conn]struct{} // the QUIC connections of the agent's links up now (keepQUIC), for touch
	gone  time.Time               // when watchNet closed every TCP connection to the relay; zero: not since a change kept one
}

// parkedLink is a link whose primary ended: its bind token, the link, and
// what serves its sessions.
type parkedLink struct {
	token string
	node  peerlink.Link
	acc   *linkAccept
}

// newLinkPark is an agent's park; the link in it closes when ctx (the
// agent's) ends.
func newLinkPark(ctx context.Context) *linkPark {
	p := &linkPark{ctx: ctx}
	context.AfterFunc(ctx, func() {
		if l := p.take(); l.node != nil {
			drainNow(l.node)
		}
	})
	return p
}

// park keeps l for linkParkTTL; a link parked before closes.
func (p *linkPark) park(l parkedLink) {
	if p.ctx.Err() != nil { // the agent stopped
		drainNow(l.node)
		return
	}
	p.mu.Lock()
	old := p.takeLocked()
	p.link = l
	p.timer = time.AfterFunc(linkParkTTL, func() {
		p.mu.Lock()
		var n peerlink.Link
		if p.link.node == l.node {
			traceAParkDrain(p, l.token)
			n = p.takeLocked().node
		}
		p.mu.Unlock()
		if n != nil {
			drainNow(n)
		}
	})
	p.mu.Unlock()
	if old.node != nil {
		drainNow(old.node)
	}
}

// keepQUIC counts q among the agent's links' connections until it ends.
func (p *linkPark) keepQUIC(q *quic.Conn) {
	if p == nil {
		return
	}
	p.mu.Lock()
	if p.conns == nil {
		p.conns = map[*quic.Conn]struct{}{}
	}
	p.conns[q] = struct{}{}
	p.mu.Unlock()
	context.AfterFunc(q.Context(), func() {
		p.mu.Lock()
		delete(p.conns, q)
		p.mu.Unlock()
	})
}

// touch sends something on each QUIC connection of the agent's links, once
// the host's network changed. The connection goes on from the new address,
// but the relay learns that address from the agent's next packet, and until
// then sends what it opens for the agent to the old one: up to
// Liveness.Interval on a link with nothing to send. A stream that ends before
// its first byte is the least quic-go sends at once; its far end drops it as
// any that names no session, and QUIC sends it again until it arrives.
func (p *linkPark) touch() {
	if p == nil {
		return
	}
	p.mu.Lock()
	qs := slices.Collect(maps.Keys(p.conns))
	p.mu.Unlock()
	for _, q := range qs {
		if st, err := q.OpenStream(); err == nil {
			st.CancelWrite(quiclink.CodeRefused)
			st.CancelRead(quiclink.CodeRefused)
		}
	}
}

// closeTCP runs closeConns, which closes the agent's TCP connections to the
// relay from an address its host lost (watchNet) and says how many it closed
// and how many it kept, and notes when it closed the last of them; with some
// kept the header is not sent. A redial takes the note (resumeHeaders) only
// once it is made: the close itself wakes the redial, which at a network
// change is due at once.
func (p *linkPark) closeTCP(closeConns func() (closed, kept int)) (closed, kept int) {
	if p == nil {
		return closeConns()
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if closed, kept = closeConns(); closed > 0 {
		p.gone = time.Time{}
		if kept == 0 {
			p.gone = time.Now()
		}
	}
	return closed, kept
}

// goneFor is how long ago the agent closed its TCP connections to the
// relay (closeTCP), 0 for not.
func (p *linkPark) goneFor() time.Duration {
	if p == nil {
		return 0
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.gone.IsZero() {
		return 0
	}
	return max(time.Since(p.gone), time.Millisecond)
}

// resumeHeaders are the metadata pairs a new primary sends to resume the
// parked link: its token, and linkGoneHeader once the agent closed its
// TCP connections to the relay; none without a parked link.
func (p *linkPark) resumeHeaders() []string {
	t := p.parked()
	if t == "" {
		return nil
	}
	kv := []string{linkResumeHeader, t}
	if d := p.goneFor(); d > 0 {
		kv = append(kv, linkGoneHeader, strconv.FormatInt(d.Milliseconds(), 10))
	}
	return kv
}

// parked is the token of the link parked, "" for none.
func (p *linkPark) parked() string {
	if p == nil {
		return ""
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.link.token
}

// take removes the parked link.
func (p *linkPark) take() parkedLink {
	if p == nil {
		return parkedLink{}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.takeLocked()
}

func (p *linkPark) takeLocked() parkedLink {
	l := p.link
	if p.timer != nil {
		p.timer.Stop()
	}
	p.link, p.timer = parkedLink{}, nil
	return l
}

// linkBackoff is the wait before redialling the relay after attempt
// failed dials.
func linkBackoff(attempt int) time.Duration {
	return min(100*time.Millisecond<<min(attempt-1, 6), 5*time.Second)
}

// connect makes the link's first connection: QUIC first when it may, TCP
// beside it after a head start (TransportAuto) or once it failed; TCP up
// first waits quicfirst.Grace for QUIC; the winner waits for its Node.
// The relay puts sessions on a connection as soon as it bound it, so QUIC
// wins the race before it sends its bind hello, not once that is answered,
// and once TCP won it never sends one (spec/RelayLeg.tla: the loser is
// closed before it carries a byte).
func (l *agentLink) connect(ctx context.Context, quicOK, tcpOK bool) (string, error) {
	key := ""
	if quicOK && l.dial.linkTransport() == TransportAuto {
		key = l.dial.QUIC.networkKey(ctx, l.offer.QUICPort)
		if key != "" && quicfirst.FailedRecently(l.dial.QUIC.udpFailures(), key) {
			quicOK = false
		}
	}
	if !quicOK {
		nc, err := l.dialTCP(ctx)
		if err != nil {
			return "", err
		}
		l.preTCP.Store(&nc)
		return TransportTCP, nil
	}
	headStart := quicfirst.HeadStart
	if l.dial.linkTransport() == TransportQUIC {
		headStart = -1 // TCP only once QUIC failed
	}
	type result struct {
		q   *quic.Conn
		nc  net.Conn
		err error
	}
	qch, tch := make(chan result, 1), make(chan result, 1)
	tctx, cancelTCP := context.WithCancel(ctx)
	defer cancelTCP()
	reached := make(chan struct{}) // closed when a relay refused QUIC: UDP works
	var won linkRace
	won.freed = make(chan struct{}, 1)
	began := time.Now()
	go func() {
		q, err := l.dialQUICFirst(ctx, &won, func() { close(reached) })
		qch <- result{q: q, err: err}
	}()
	var head <-chan time.Time
	if headStart >= 0 {
		t := time.NewTimer(headStart)
		defer t.Stop()
		head = t.C
	}
	tcpStarted := false
	var tcpAt time.Time       // when TCP's dial started
	var up net.Conn           // TCP's connection, while it waits for QUIC
	var grace <-chan struct{} // until then
	startTCP := func() {
		if tcpStarted || !tcpOK {
			return
		}
		tcpStarted, tcpAt = true, time.Now()
		go func() {
			nc, err := l.dialTCP(tctx)
			tch <- result{nc: nc, err: err}
		}()
	}
	var errs []error
	pending := 1
	for pending > 0 {
		select {
		case r := <-qch:
			pending--
			if r.err == nil {
				l.preQUIC.Store(r.q)
				if up != nil {
					_ = up.Close()
				} else if tcpStarted {
					go func() { // the loser's connection, if any
						if r := <-tch; r.err == nil {
							_ = r.nc.Close()
						}
					}()
				}
				return TransportQUIC, nil
			}
			l.logger.Info("agent link: QUIC failed", "error", r.err)
			l.refused.Store(quicAnswered(r.err))
			if key != "" && !quicAnswered(r.err) {
				quicfirst.Failed(l.dial.QUIC.udpFailures(), key, began)
			}
			errs = append(errs, fmt.Errorf("quic: %w", r.err))
			qch = nil
			if up != nil {
				l.preTCP.Store(&up)
				return TransportTCP, nil
			}
			if !tcpStarted && tcpOK {
				startTCP()
				pending++
			}
		case <-reached: // TCP waits for QUIC's redials
			reached, head = nil, nil
		case <-head:
			head = nil
			if !tcpStarted && tcpOK {
				startTCP()
				pending++
			}
		case r := <-tch:
			pending--
			tch = nil
			if r.err != nil {
				errs = append(errs, fmt.Errorf("tcp: %w", r.err))
				continue
			}
			up = r.nc
			if qch == nil {
				l.preTCP.Store(&up)
				return TransportTCP, nil
			}
			over := make(chan struct{})
			g := time.AfterFunc(quicfirst.Grace(time.Since(tcpAt)), func() { close(over) })
			defer g.Stop()
			grace = over
		case <-grace:
			// QUIC's hello may be out: its answer decides, or its end.
			grace = won.freed
			if !won.take() {
				continue
			}
			l.preTCP.Store(&up)
			go func() { // QUIC's outcome: remembered when it failed
				r := <-qch
				l.refused.Store(quicAnswered(r.err))
				if key != "" && !errors.Is(r.err, errRaceLost) && !quicAnswered(r.err) {
					quicfirst.Failed(l.dial.QUIC.udpFailures(), key, began)
				}
			}()
			return TransportTCP, nil
		}
	}
	return "", errors.Join(errs...)
}

// linkRace is which side of connect's race has the link: taken once, by
// QUIC before its bind hello or by TCP at its grace's end. QUIC gives it
// back when the hello came to nothing.
type linkRace struct {
	taken atomic.Bool
	freed chan struct{} // QUIC gave it back (one slot)
}

func (r *linkRace) take() bool { return r.taken.CompareAndSwap(false, true) }

func (r *linkRace) free() {
	r.taken.Store(false)
	select {
	case r.freed <- struct{}{}:
	default:
	}
}

// errRaceLost ends a QUIC dial that reached the relay after TCP won.
var errRaceLost = errors.New("agent link: TCP won the race")

// dialTCP opens an agent-link connection to the relay's port: TLS,
// then the magic; the link hello is the Node's.
func (l *agentLink) dialTCP(ctx context.Context) (net.Conn, error) {
	dctx, cancel := context.WithTimeout(ctx, dataHelloTimeout)
	defer cancel()
	nc, err := l.dial.Data(dctx)
	if err != nil {
		return nil, err
	}
	if d, ok := dctx.Deadline(); ok {
		_ = nc.SetWriteDeadline(d)
	}
	if _, err := nc.Write([]byte(dataplane.AgentLinkMagic)); err != nil {
		_ = nc.Close()
		return nil, err
	}
	_ = nc.SetWriteDeadline(time.Time{})
	return nc, nil
}

func (l *agentLink) dialTCPNode(ctx context.Context, _ string) (net.Conn, error) {
	if nc := l.preTCP.Swap(nil); nc != nil {
		l.dial.paths.RelayTCP(*nc)
		return *nc, nil
	}
	nc, err := l.dialTCP(ctx)
	if err == nil {
		l.dial.paths.RelayTCP(nc)
	}
	return nc, err
}

// agentLinkALPNs is what the agent offers on its QUIC agent link:
// quiclink.ALPNEndAck (its sessions' CloseWriteSync waits for the far end,
// through the relay's join).
// On a port the relay shares it is dataplane.AgentLinkALPN, which says the
// same of its sessions.
func agentLinkALPNs(shared bool) []string {
	if shared {
		return []string{dataplane.AgentLinkALPN}
	}
	return []string{quiclink.ALPNEndAck}
}

// dialQUIC dials the relay's UDP port and sends the bind token on the
// connection's first stream (dataplane.WriteLinkHello), once it has won
// (nil: it races nothing).
func (l *agentLink) dialQUIC(ctx context.Context, qc *quic.Config, won *linkRace) (*quic.Conn, error) {
	dctx, cancel := context.WithTimeout(ctx, dataHelloTimeout)
	defer cancel()
	tc := l.dial.QUIC.TLS.Clone()
	tc.NextProtos = agentLinkALPNs(l.offer.Shared)
	addr := net.JoinHostPort(l.dial.QUIC.Host, strconv.Itoa(l.offer.QUICPort))
	var q *quic.Conn
	var err error
	tr := l.dial.QUIC.Transport
	if now := l.dial.QUIC.socket; now != nil {
		tr = now()
	}
	udp := l.dial.QUIC.udp
	if udp == nil {
		udp = func() (net.PacketConn, error) { return listenUDP(0) }
	}
	end := func() {}
	if tr == nil && l.dial.share { // its own socket, for the link to come back to (routed)
		pc, err := udp()
		if err != nil {
			return nil, err
		}
		tr = &quic.Transport{Conn: pc}
		end = func() { _ = tr.Close(); _ = pc.Close() }
	}
	if tr != nil {
		var at netip.AddrPort
		if at, err = l.dial.QUIC.names.Resolve(dctx, addr); err == nil {
			if q, err = tr.Dial(dctx, net.UDPAddrFromAddrPort(at), tc, qc); err != nil && !relayRefused(err) && !errors.Is(dctx.Err(), context.Canceled) {
				l.dial.QUIC.names.Failed(addr, at)
			}
		}
	} else {
		q, err = quic.DialAddr(dctx, addr, tc, qc)
	}
	if err != nil {
		end()
		return nil, relaytrust.Explain(err)
	}
	context.AfterFunc(q.Context(), end)
	if won != nil && !won.take() {
		_ = q.CloseWithError(quiclink.CodeDone, "lost the race")
		return nil, errRaceLost
	}
	st, err := q.OpenStreamSync(dctx)
	if err == nil {
		if d, ok := dctx.Deadline(); ok {
			_ = st.SetDeadline(d)
		}
		err = dataplane.WriteLinkHello(st, l.token)
		_ = st.Close()
	}
	if err != nil {
		_ = q.CloseWithError(quiclink.CodeDone, "hello failed")
		if won != nil {
			won.free()
		}
		return nil, err
	}
	if l.dial.share {
		go (&routed{q: q, tr: tr, udp: udp}).keepRoute()
	}
	return q, nil
}

// dialQUICFirst dials the link's first QUIC connection, redialling one a
// relay refused (quicRefusedAttempts); reached is called at the first
// refusal. A shared port's refusal stands (a share's one relay: TCP starts
// at once). The Node's own redials (dialQUICNode) keep going with its
// backoff and remember no UDP failure.
func (l *agentLink) dialQUICFirst(ctx context.Context, won *linkRace, reached func()) (*quic.Conn, error) {
	deadline := time.Now().Add(dataHelloTimeout)
	for attempt := 1; ; attempt++ {
		q, err := l.dialQUIC(ctx, l.quicNode.QUICConfig(), won)
		if err == nil || !relayRefused(err) || l.offer.Shared || attempt == quicRefusedAttempts || time.Now().After(deadline) {
			return q, err
		}
		if attempt == 1 {
			reached()
		}
		l.logger.Debug("agent link: the relay refused QUIC; redialling", "attempt", attempt, "error", err)
		select {
		case <-time.After(quicRefusedWait):
		case <-ctx.Done():
			return nil, err
		}
	}
}

func (l *agentLink) dialQUICNode(ctx context.Context, _ string, qc *quic.Config) (*quic.Conn, error) {
	q := l.preQUIC.Swap(nil)
	if q == nil {
		var err error
		if q, err = l.dialQUIC(ctx, qc, nil); err != nil {
			return nil, err
		}
	}
	l.dial.paths.RelayQUIC(q)
	l.dial.park.keepQUIC(q)
	l.quicUp(q)
	// ponytail: counted from the hello sent, not the relay's answer: a
	// connection another replica refuses counts for its round trip.
	l.growth.linkConn(1)
	l.growth.st().quicC().conn(1)
	context.AfterFunc(q.Context(), func() {
		l.growth.linkConn(-1)
		l.growth.st().quicC().conn(-1)
	})
	return q, nil
}
